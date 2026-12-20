// Package alerts provides a domain-isolated encrypted notification channel vault,
// hardened pure-stdlib senders (Webhook, Telegram, Slack, Discord, SMTP), and an
// asynchronous rule evaluation engine with cooldown deduplication and history.
package alerts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/secrets"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	ChannelTypeWebhook  = "webhook"
	ChannelTypeTelegram = "telegram"
	ChannelTypeSlack    = "slack"
	ChannelTypeDiscord  = "discord"
	ChannelTypeSMTP     = "smtp"

	alertsKeyFile     = "alerts.key"
	alertsNextKeyFile = "alerts.key.next"
	alertsKeyLockFile = "alerts_key.lock"
	alertsEncFile     = "alerts.enc.json"
	alertsLockFile    = "alerts.lock"
	alertsAADPrefix   = "alert:"

	maxChannelName  = 64
	maxSMTPRecip    = 20
	smtpDefaultPort = 587
	smtpImplicitTLS = 465
)

var (
	// ErrVaultKeyMissing indicates alerts.enc.json exists while alerts.key is missing.
	ErrVaultKeyMissing = errors.New("alert vault master key alerts.key is missing while alerts.enc.json exists")
	// ErrVaultKeyCorrupt indicates alerts.key is corrupt or has unsafe permissions.
	ErrVaultKeyCorrupt = errors.New("alert vault master key alerts.key is corrupt or has unsafe permissions")
	// ErrChannelNotFound indicates the requested alert channel ID does not exist.
	ErrChannelNotFound = errors.New("alert channel not found")
	// ErrInvalidChannel indicates a channel definition failed validation.
	ErrInvalidChannel = errors.New("invalid alert channel configuration")

	channelIDRE     = regexp.MustCompile(`^alch_[a-f0-9]{16}$`)
	telegramTokenRE = regexp.MustCompile(`^\d{5,16}:[A-Za-z0-9_-]{16,128}$`)
)

// WebhookConfig holds signed HTTP webhook channel settings.
type WebhookConfig struct {
	URL           string `json:"url"`
	AllowLoopback *bool  `json:"allow_loopback,omitempty"`
	HMACSecret    string `json:"hmac_secret,omitempty"`
}

// TelegramConfig holds Telegram Bot API channel settings.
type TelegramConfig struct {
	BotToken string `json:"bot_token"`
	ChatID   string `json:"chat_id"`
}

// SlackConfig holds Slack incoming webhook settings.
type SlackConfig struct {
	WebhookURL string `json:"webhook_url"`
}

// DiscordConfig holds Discord webhook settings.
type DiscordConfig struct {
	WebhookURL string `json:"webhook_url"`
}

// SMTPConfig holds TLS-enforced SMTP email alert settings.
type SMTPConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	TLSMode  string   `json:"tls_mode,omitempty"` // "starttls" | "implicit"
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// ChannelInput specifies parameters for creating or updating an alert channel.
type ChannelInput struct {
	Name     string          `json:"name"`
	Type     string          `json:"type"`
	Enabled  *bool           `json:"enabled,omitempty"`
	Webhook  *WebhookConfig  `json:"webhook,omitempty"`
	Telegram *TelegramConfig `json:"telegram,omitempty"`
	Slack    *SlackConfig    `json:"slack,omitempty"`
	Discord  *DiscordConfig  `json:"discord,omitempty"`
	SMTP     *SMTPConfig     `json:"smtp,omitempty"`
}

// ChannelView is the redacted API-safe metadata view of a stored alert channel.
// It never contains plaintext secrets, bot tokens, SMTP passwords, or webhook queries/paths.
type ChannelView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	Enabled       bool   `json:"enabled"`
	MaskedSummary string `json:"masked_summary"`
	AllowLoopback bool   `json:"allow_loopback,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type channelPayload struct {
	Webhook  *WebhookConfig  `json:"webhook,omitempty"`
	Telegram *TelegramConfig `json:"telegram,omitempty"`
	Slack    *SlackConfig    `json:"slack,omitempty"`
	Discord  *DiscordConfig  `json:"discord,omitempty"`
	SMTP     *SMTPConfig     `json:"smtp,omitempty"`
}

type resolvedChannel struct {
	ID      string
	Name    string
	Type    string
	Enabled bool
	Payload channelPayload
}

type vaultFile struct {
	KeyVersion int            `json:"key_version"`
	Channels   []vaultChannel `json:"channels"`
}

type vaultChannel struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Enabled    bool   `json:"enabled"`
	KeyVersion int    `json:"key_version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// Vault stores alert channel credentials encrypted at rest in alerts.enc.json
// using its own isolated master key alerts.key and AAD prefix "alert:".
//
// Lock order invariant: ALWAYS acquire alerts.lock BEFORE alerts_key.lock.
type Vault struct {
	store *store.Store
	box   *secrets.SealedStore
}

func newAlertBox(st *store.Store) *secrets.SealedStore {
	box, err := secrets.New(secrets.Config{
		Store:       st,
		KeyFile:     alertsKeyFile,
		NextKeyFile: alertsNextKeyFile,
		KeyLockFile: alertsKeyLockFile,
		EncFile:     alertsEncFile,
		EncLockFile: alertsLockFile,
		AADPrefix:   alertsAADPrefix,
	})
	if err != nil {
		panic(err)
	}
	return box
}

// NewVault constructs an alert Vault isolated from ACME's secrets.key domain.
func NewVault(st *store.Store) *Vault {
	return &Vault{
		store: st,
		box:   newAlertBox(st),
	}
}

func (v *Vault) sealedBox() *secrets.SealedStore {
	if v.box != nil {
		return v.box
	}
	return newAlertBox(v.store)
}

func toSealedRecords(channels []vaultChannel) []secrets.Record {
	recs := make([]secrets.Record, len(channels))
	for i, ch := range channels {
		recs[i] = secrets.Record{
			ID:         ch.ID,
			Type:       ch.Type,
			KeyVersion: ch.KeyVersion,
			Nonce:      ch.Nonce,
			Ciphertext: ch.Ciphertext,
		}
	}
	return recs
}

func mapKeyErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, secrets.ErrKeyMissing) {
		return ErrVaultKeyMissing
	}
	if errors.Is(err, secrets.ErrKeyCorrupt) {
		return fmt.Errorf("%w: %w", ErrVaultKeyCorrupt, err)
	}
	return err
}

func (v *Vault) readFileLocked() (vf vaultFile, exists bool, err error) {
	err = v.store.ReadJSON(alertsEncFile, &vf)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return vaultFile{KeyVersion: 1, Channels: []vaultChannel{}}, false, nil
		}
		return vaultFile{}, true, err
	}
	if vf.KeyVersion <= 0 {
		vf.KeyVersion = 1
	}
	if vf.Channels == nil {
		vf.Channels = []vaultChannel{}
	}
	return vf, true, nil
}

func (v *Vault) encryptPayload(keyBytes []byte, id, typ string, p channelPayload) (nonceB64, ctB64 string, err error) {
	plain, err := json.Marshal(p)
	if err != nil {
		return "", "", err
	}
	return v.sealedBox().Encrypt(keyBytes, id, typ, plain)
}

func (v *Vault) decryptPayload(keyBytes []byte, rec vaultChannel) (channelPayload, error) {
	plain, err := v.sealedBox().Decrypt(keyBytes, secrets.Record{
		ID:         rec.ID,
		Type:       rec.Type,
		KeyVersion: rec.KeyVersion,
		Nonce:      rec.Nonce,
		Ciphertext: rec.Ciphertext,
	})
	if err != nil {
		return channelPayload{}, fmt.Errorf("decrypt alert channel %s: %w", rec.ID, err)
	}
	var out channelPayload
	if err := json.Unmarshal(plain, &out); err != nil {
		return channelPayload{}, fmt.Errorf("decode alert channel %s: %w", rec.ID, err)
	}
	return out, nil
}

// RecoverPendingRotation reconciles any crash-interrupted alerts.key.next rotation.
func (v *Vault) RecoverPendingRotation() error {
	box := v.sealedBox()
	err := box.RecoverPendingRotation(func() ([]secrets.Record, bool, error) {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return nil, exists, rerr
		}
		return toSealedRecords(vf.Channels), exists, nil
	})
	return mapKeyErr(err)
}

// RotateKey performs a 4-step crash-safe key rotation isolated to alerts.key.
func (v *Vault) RotateKey() error {
	box := v.sealedBox()
	err := box.RotateKey(
		func() (int, []secrets.Record, bool, error) {
			vf, exists, rerr := v.readFileLocked()
			if rerr != nil {
				return 0, nil, exists, rerr
			}
			return vf.KeyVersion, toSealedRecords(vf.Channels), exists, nil
		},
		func(newVersion int, rotated []secrets.Record) error {
			vf, _, rerr := v.readFileLocked()
			if rerr != nil {
				return rerr
			}
			if len(rotated) != len(vf.Channels) {
				return errors.New("rotated record count mismatch")
			}
			vf.KeyVersion = newVersion
			for i := range vf.Channels {
				vf.Channels[i].KeyVersion = rotated[i].KeyVersion
				vf.Channels[i].Nonce = rotated[i].Nonce
				vf.Channels[i].Ciphertext = rotated[i].Ciphertext
			}
			return v.store.WriteJSON(alertsEncFile, vf)
		},
	)
	return mapKeyErr(err)
}

// List returns redacted channel metadata for all configured alert channels.
func (v *Vault) List() ([]ChannelView, error) {
	var out []ChannelView
	box := v.sealedBox()
	err := box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			out = []ChannelView{}
			return nil
		}
		keyBytes, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		out = make([]ChannelView, 0, len(vf.Channels))
		for _, rec := range vf.Channels {
			p, derr := v.decryptPayload(keyBytes, rec)
			if derr != nil {
				return derr
			}
			out = append(out, buildChannelView(rec, p))
		}
		return nil
	})
	return out, err
}

// Get returns redacted channel metadata for one channel by ID.
func (v *Vault) Get(id string) (ChannelView, error) {
	if !channelIDRE.MatchString(id) {
		return ChannelView{}, ErrChannelNotFound
	}
	var view ChannelView
	box := v.sealedBox()
	err := box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			return ErrChannelNotFound
		}
		keyBytes, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		for _, rec := range vf.Channels {
			if rec.ID != id {
				continue
			}
			p, derr := v.decryptPayload(keyBytes, rec)
			if derr != nil {
				return derr
			}
			view = buildChannelView(rec, p)
			return nil
		}
		return ErrChannelNotFound
	})
	return view, err
}

// Create validates, encrypts, and stores a new alert channel.
func (v *Vault) Create(in ChannelInput) (ChannelView, error) {
	name, err := validateChannelName(in.Name)
	if err != nil {
		return ChannelView{}, err
	}
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	payload, err := normalizeAndValidateChannel(typ, channelPayload{
		Webhook:  in.Webhook,
		Telegram: in.Telegram,
		Slack:    in.Slack,
		Discord:  in.Discord,
		SMTP:     in.SMTP,
	})
	if err != nil {
		return ChannelView{}, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	var view ChannelView
	box := v.sealedBox()
	err = box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		keyBytes, kerr := box.LoadOrCreateKeyLocked(exists, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		id, ierr := newChannelID(vf.Channels)
		if ierr != nil {
			return ierr
		}
		nonceB64, ctB64, eerr := v.encryptPayload(keyBytes, id, typ, payload)
		if eerr != nil {
			return eerr
		}
		now := time.Now().UTC().Format(time.RFC3339)
		rec := vaultChannel{
			ID:         id,
			Name:       name,
			Type:       typ,
			Enabled:    enabled,
			KeyVersion: vf.KeyVersion,
			Nonce:      nonceB64,
			Ciphertext: ctB64,
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		vf.Channels = append(vf.Channels, rec)
		if werr := v.store.WriteJSON(alertsEncFile, vf); werr != nil {
			return werr
		}
		view = buildChannelView(rec, payload)
		return nil
	})
	return view, err
}

// Update modifies an existing alert channel, preserving omitted secret fields when
// the channel type stays unchanged.
func (v *Vault) Update(id string, in ChannelInput) (ChannelView, error) {
	if !channelIDRE.MatchString(id) {
		return ChannelView{}, ErrChannelNotFound
	}
	var view ChannelView
	box := v.sealedBox()
	err := box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			return ErrChannelNotFound
		}
		keyBytes, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		idx := -1
		for i := range vf.Channels {
			if vf.Channels[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrChannelNotFound
		}
		rec := vf.Channels[idx]
		existing, derr := v.decryptPayload(keyBytes, rec)
		if derr != nil {
			return derr
		}

		name := rec.Name
		if strings.TrimSpace(in.Name) != "" {
			var nerr error
			name, nerr = validateChannelName(in.Name)
			if nerr != nil {
				return nerr
			}
		}
		targetType := rec.Type
		if strings.TrimSpace(in.Type) != "" {
			targetType = strings.ToLower(strings.TrimSpace(in.Type))
		}
		incoming := channelPayload{
			Webhook:  in.Webhook,
			Telegram: in.Telegram,
			Slack:    in.Slack,
			Discord:  in.Discord,
			SMTP:     in.SMTP,
		}
		merged := incoming
		if targetType == rec.Type {
			merged = mergeChannelPayload(targetType, existing, incoming)
		}
		validated, verr := normalizeAndValidateChannel(targetType, merged)
		if verr != nil {
			return verr
		}

		enabled := rec.Enabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		nonceB64, ctB64, eerr := v.encryptPayload(keyBytes, rec.ID, targetType, validated)
		if eerr != nil {
			return eerr
		}
		rec.Name = name
		rec.Type = targetType
		rec.Enabled = enabled
		rec.KeyVersion = vf.KeyVersion
		rec.Nonce = nonceB64
		rec.Ciphertext = ctB64
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		vf.Channels[idx] = rec
		if werr := v.store.WriteJSON(alertsEncFile, vf); werr != nil {
			return werr
		}
		view = buildChannelView(rec, validated)
		return nil
	})
	return view, err
}

// Delete removes an alert channel by ID.
func (v *Vault) Delete(id string) error {
	if !channelIDRE.MatchString(id) {
		return ErrChannelNotFound
	}
	box := v.sealedBox()
	return box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			return ErrChannelNotFound
		}
		if _, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels)); kerr != nil {
			return mapKeyErr(kerr)
		}
		next := make([]vaultChannel, 0, len(vf.Channels))
		found := false
		for _, rec := range vf.Channels {
			if rec.ID == id {
				found = true
				continue
			}
			next = append(next, rec)
		}
		if !found {
			return ErrChannelNotFound
		}
		vf.Channels = next
		return v.store.WriteJSON(alertsEncFile, vf)
	})
}

func (v *Vault) resolveChannel(id string) (resolvedChannel, error) {
	if !channelIDRE.MatchString(id) {
		return resolvedChannel{}, ErrChannelNotFound
	}
	var out resolvedChannel
	box := v.sealedBox()
	err := box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists {
			return ErrChannelNotFound
		}
		keyBytes, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		for _, rec := range vf.Channels {
			if rec.ID != id {
				continue
			}
			p, derr := v.decryptPayload(keyBytes, rec)
			if derr != nil {
				return derr
			}
			out = resolvedChannel{
				ID:      rec.ID,
				Name:    rec.Name,
				Type:    rec.Type,
				Enabled: rec.Enabled,
				Payload: p,
			}
			return nil
		}
		return ErrChannelNotFound
	})
	return out, err
}

func (v *Vault) listResolvedEnabled(filterIDs []string) ([]resolvedChannel, error) {
	var allowed map[string]bool
	if len(filterIDs) > 0 {
		allowed = make(map[string]bool, len(filterIDs))
		for _, id := range filterIDs {
			allowed[id] = true
		}
	}
	var out []resolvedChannel
	box := v.sealedBox()
	err := box.WithLocks(func() error {
		vf, exists, rerr := v.readFileLocked()
		if rerr != nil {
			return rerr
		}
		if !exists || len(vf.Channels) == 0 {
			if exists {
				if _, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels)); kerr != nil {
					return mapKeyErr(kerr)
				}
			}
			return nil
		}
		keyBytes, kerr := box.LoadKeyLocked(true, toSealedRecords(vf.Channels))
		if kerr != nil {
			return mapKeyErr(kerr)
		}
		for _, rec := range vf.Channels {
			if !rec.Enabled {
				continue
			}
			if allowed != nil && !allowed[rec.ID] {
				continue
			}
			p, derr := v.decryptPayload(keyBytes, rec)
			if derr != nil {
				return derr
			}
			out = append(out, resolvedChannel{
				ID:      rec.ID,
				Name:    rec.Name,
				Type:    rec.Type,
				Enabled: rec.Enabled,
				Payload: p,
			})
		}
		return nil
	})
	return out, err
}

func newChannelID(existing []vaultChannel) (string, error) {
	used := make(map[string]bool, len(existing))
	for _, c := range existing {
		used[c.ID] = true
	}
	for i := 0; i < 8; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		id := "alch_" + hex.EncodeToString(b[:])
		if !used[id] {
			return id, nil
		}
	}
	return "", errors.New("failed to allocate unique alert channel ID")
}

func boolVal(p *bool) bool {
	return p != nil && *p
}

func boolPtr(v bool) *bool {
	return &v
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateChannelName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > maxChannelName || hasControlChars(name) {
		return "", fmt.Errorf("%w: invalid channel name", ErrInvalidChannel)
	}
	return name, nil
}

func normalizeAndValidateChannel(typ string, p channelPayload) (channelPayload, error) {
	switch typ {
	case ChannelTypeWebhook:
		return validateWebhookCfg(p.Webhook)
	case ChannelTypeTelegram:
		return validateTelegramCfg(p.Telegram)
	case ChannelTypeSlack:
		return validateSlackCfg(p.Slack)
	case ChannelTypeDiscord:
		return validateDiscordCfg(p.Discord)
	case ChannelTypeSMTP:
		return validateSMTPCfg(p.SMTP)
	default:
		return channelPayload{}, fmt.Errorf("%w: unsupported channel type %q", ErrInvalidChannel, typ)
	}
}

func validateWebhookCfg(in *WebhookConfig) (channelPayload, error) {
	if in == nil {
		return channelPayload{}, fmt.Errorf("%w: webhook config is required", ErrInvalidChannel)
	}
	endpoint := strings.TrimSpace(in.URL)
	allowLoopback := boolVal(in.AllowLoopback)
	policy := netguard.PolicyPublicOnly
	if allowLoopback {
		policy = netguard.PolicyPublicOrLoopback
	}
	if _, err := netguard.ValidateHTTPURL(endpoint, policy, allowLoopback); err != nil {
		return channelPayload{}, fmt.Errorf("%w: invalid webhook url: %w", ErrInvalidChannel, err)
	}
	key := strings.TrimSpace(in.HMACSecret)
	if hasControlChars(key) {
		return channelPayload{}, fmt.Errorf("%w: invalid webhook hmac_secret", ErrInvalidChannel)
	}
	return channelPayload{Webhook: &WebhookConfig{
		URL:           endpoint,
		AllowLoopback: boolPtr(allowLoopback),
		HMACSecret:    key,
	}}, nil
}

func validateTelegramCfg(in *TelegramConfig) (channelPayload, error) {
	if in == nil {
		return channelPayload{}, fmt.Errorf("%w: telegram config is required", ErrInvalidChannel)
	}
	tok := strings.TrimSpace(in.BotToken)
	chatID := strings.TrimSpace(in.ChatID)
	if !telegramTokenRE.MatchString(tok) {
		return channelPayload{}, fmt.Errorf("%w: invalid telegram bot_token format", ErrInvalidChannel)
	}
	if chatID == "" || len(chatID) > 64 || hasControlChars(chatID) || strings.ContainsAny(chatID, " \t") {
		return channelPayload{}, fmt.Errorf("%w: invalid telegram chat_id", ErrInvalidChannel)
	}
	return channelPayload{Telegram: &TelegramConfig{BotToken: tok, ChatID: chatID}}, nil
}

func validateSlackCfg(in *SlackConfig) (channelPayload, error) {
	if in == nil {
		return channelPayload{}, fmt.Errorf("%w: slack config is required", ErrInvalidChannel)
	}
	endpoint := strings.TrimSpace(in.WebhookURL)
	if _, err := netguard.ValidateHTTPURL(endpoint, netguard.PolicyPublicOnly, false); err != nil {
		return channelPayload{}, fmt.Errorf("%w: invalid slack webhook_url (must be public https)", ErrInvalidChannel)
	}
	return channelPayload{Slack: &SlackConfig{WebhookURL: endpoint}}, nil
}

func validateDiscordCfg(in *DiscordConfig) (channelPayload, error) {
	if in == nil {
		return channelPayload{}, fmt.Errorf("%w: discord config is required", ErrInvalidChannel)
	}
	endpoint := strings.TrimSpace(in.WebhookURL)
	if _, err := netguard.ValidateHTTPURL(endpoint, netguard.PolicyPublicOnly, false); err != nil {
		return channelPayload{}, fmt.Errorf("%w: invalid discord webhook_url (must be public https)", ErrInvalidChannel)
	}
	return channelPayload{Discord: &DiscordConfig{WebhookURL: endpoint}}, nil
}

func validateSMTPCfg(in *SMTPConfig) (channelPayload, error) {
	if in == nil {
		return channelPayload{}, fmt.Errorf("%w: smtp config is required", ErrInvalidChannel)
	}
	host := strings.TrimSpace(in.Host)
	if host == "" || len(host) > 253 || hasControlChars(host) || strings.ContainsAny(host, " \t/@?#") {
		return channelPayload{}, fmt.Errorf("%w: invalid smtp host", ErrInvalidChannel)
	}
	port := in.Port
	if port == 0 {
		port = smtpDefaultPort
	}
	if port < 1 || port > 65535 {
		return channelPayload{}, fmt.Errorf("%w: invalid smtp port", ErrInvalidChannel)
	}
	tlsMode := strings.ToLower(strings.TrimSpace(in.TLSMode))
	if tlsMode == "" {
		if port == smtpImplicitTLS {
			tlsMode = "implicit"
		} else {
			tlsMode = "starttls"
		}
	}
	if tlsMode != "starttls" && tlsMode != "implicit" {
		return channelPayload{}, fmt.Errorf("%w: smtp tls_mode must be starttls or implicit", ErrInvalidChannel)
	}
	if hasControlChars(in.Username) || hasControlChars(in.Password) {
		return channelPayload{}, fmt.Errorf("%w: smtp credentials contain control characters", ErrInvalidChannel)
	}
	fromAddr, err := parseStrictEmail(in.From)
	if err != nil {
		return channelPayload{}, fmt.Errorf("%w: invalid smtp from address", ErrInvalidChannel)
	}
	if len(in.To) == 0 || len(in.To) > maxSMTPRecip {
		return channelPayload{}, fmt.Errorf("%w: smtp requires 1..%d recipients", ErrInvalidChannel, maxSMTPRecip)
	}
	toList := make([]string, 0, len(in.To))
	for _, rawTo := range in.To {
		addr, rerr := parseStrictEmail(rawTo)
		if rerr != nil {
			return channelPayload{}, fmt.Errorf("%w: invalid smtp recipient address", ErrInvalidChannel)
		}
		toList = append(toList, addr)
	}
	return channelPayload{SMTP: &SMTPConfig{
		Host:     host,
		Port:     port,
		TLSMode:  tlsMode,
		Username: strings.TrimSpace(in.Username),
		Password: in.Password,
		From:     fromAddr,
		To:       toList,
	}}, nil
}

func parseStrictEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlChars(trimmed) {
		return "", errors.New("empty or invalid email")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || addr.Address == "" || hasControlChars(addr.Address) {
		return "", errors.New("invalid email address")
	}
	return addr.Address, nil
}

func mergeChannelPayload(typ string, existing, incoming channelPayload) channelPayload {
	switch typ {
	case ChannelTypeWebhook:
		return mergeWebhookPayload(existing, incoming)
	case ChannelTypeTelegram:
		return mergeTelegramPayload(existing, incoming)
	case ChannelTypeSlack:
		if incoming.Slack == nil || strings.TrimSpace(incoming.Slack.WebhookURL) == "" {
			return existing
		}
		return incoming
	case ChannelTypeDiscord:
		if incoming.Discord == nil || strings.TrimSpace(incoming.Discord.WebhookURL) == "" {
			return existing
		}
		return incoming
	case ChannelTypeSMTP:
		return mergeSMTPPayload(existing, incoming)
	default:
		return incoming
	}
}

func mergeWebhookPayload(existing, incoming channelPayload) channelPayload {
	if incoming.Webhook == nil {
		return existing
	}
	out := *incoming.Webhook
	if existing.Webhook != nil {
		if strings.TrimSpace(out.URL) == "" {
			out.URL = existing.Webhook.URL
		}
		if out.AllowLoopback == nil {
			out.AllowLoopback = boolPtr(boolVal(existing.Webhook.AllowLoopback))
		}
		if strings.TrimSpace(out.HMACSecret) == "" {
			out.HMACSecret = existing.Webhook.HMACSecret
		}
	}
	return channelPayload{Webhook: &out}
}

func mergeTelegramPayload(existing, incoming channelPayload) channelPayload {
	if incoming.Telegram == nil {
		return existing
	}
	out := *incoming.Telegram
	if existing.Telegram != nil {
		if strings.TrimSpace(out.BotToken) == "" {
			out.BotToken = existing.Telegram.BotToken
		}
		if strings.TrimSpace(out.ChatID) == "" {
			out.ChatID = existing.Telegram.ChatID
		}
	}
	return channelPayload{Telegram: &out}
}

func mergeSMTPPayload(existing, incoming channelPayload) channelPayload {
	if incoming.SMTP == nil {
		return existing
	}
	out := *incoming.SMTP
	if existing.SMTP != nil {
		if out.Host == "" {
			out.Host = existing.SMTP.Host
		}
		if out.Port == 0 {
			out.Port = existing.SMTP.Port
		}
		if out.TLSMode == "" {
			out.TLSMode = existing.SMTP.TLSMode
		}
		if out.Username == "" {
			out.Username = existing.SMTP.Username
		}
		if out.Password == "" {
			out.Password = existing.SMTP.Password
		}
		if out.From == "" {
			out.From = existing.SMTP.From
		}
		if len(out.To) == 0 {
			out.To = existing.SMTP.To
		}
	}
	return channelPayload{SMTP: &out}
}

func redactURLHostOnly(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "configured (••••)"
	}
	return u.Scheme + "://" + u.Host + "/•••"
}

func buildChannelView(rec vaultChannel, p channelPayload) ChannelView {
	view := ChannelView{
		ID:            rec.ID,
		Name:          rec.Name,
		Type:          rec.Type,
		Enabled:       rec.Enabled,
		MaskedSummary: "configured (••••)",
		CreatedAt:     rec.CreatedAt,
		UpdatedAt:     rec.UpdatedAt,
	}
	switch rec.Type {
	case ChannelTypeWebhook:
		if p.Webhook != nil {
			view.AllowLoopback = boolVal(p.Webhook.AllowLoopback)
			view.MaskedSummary = redactURLHostOnly(p.Webhook.URL)
		}
	case ChannelTypeTelegram:
		if p.Telegram != nil {
			view.MaskedSummary = "chat:" + p.Telegram.ChatID + " (token ••••)"
		}
	case ChannelTypeSlack:
		if p.Slack != nil {
			view.MaskedSummary = redactURLHostOnly(p.Slack.WebhookURL)
		}
	case ChannelTypeDiscord:
		if p.Discord != nil {
			view.MaskedSummary = redactURLHostOnly(p.Discord.WebhookURL)
		}
	case ChannelTypeSMTP:
		if p.SMTP != nil {
			view.MaskedSummary = p.SMTP.Host + ":" + strconv.Itoa(p.SMTP.Port) + " (" + p.SMTP.TLSMode + ") -> " + strconv.Itoa(len(p.SMTP.To)) + " recipient(s)"
		}
	}
	return view
}
