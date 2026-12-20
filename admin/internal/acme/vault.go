package acme

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	ProviderTypeCloudflare = "cloudflare"
	ProviderTypeAliyun     = "aliyun"
	ProviderTypeWebhook    = "webhook"

	secretsKeyFile       = "secrets.key"
	secretsNextKeyFile   = "secrets.key.next"
	secretsLockFile      = "secrets.lock"
	dnsProvidersFile     = "dns_providers.enc.json"
	dnsProvidersLockFile = "dns_providers.lock"

	vaultKeyBytes   = 32
	vaultNonceBytes = 12
	maxProviderName = 64
)

var (
	ErrVaultKeyMissing  = errors.New("vault master key secrets.key is missing while dns_providers.enc.json exists")
	ErrVaultKeyCorrupt  = errors.New("vault master key secrets.key is corrupt or has unsafe permissions")
	ErrProviderNotFound = errors.New("DNS provider not found")
	ErrProviderInUse    = errors.New("DNS provider is referenced by managed certificates")
	ErrInvalidProvider  = errors.New("invalid DNS provider configuration")

	cfZoneIDRE   = regexp.MustCompile(`^[A-Za-z0-9]{16,64}$`)
	providerIDRE = regexp.MustCompile(`^dp_[a-f0-9]{16}$`)
)

// CloudflareCredentials holds API token credentials for Cloudflare DNS-01.
type CloudflareCredentials struct {
	APIToken string `json:"api_token"`
	ZoneID   string `json:"zone_id,omitempty"`
}

// AliyunCredentials holds AccessKey credentials for Aliyun DNS-01 (ACS3-HMAC-SHA256).
type AliyunCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	AccessKeySecret string `json:"access_key_secret"`
	DomainName      string `json:"domain_name,omitempty"`
}

// WebhookCredentials holds endpoint and auth credentials for generic DNS-01 webhooks.
type WebhookCredentials struct {
	EndpointURL   string `json:"endpoint_url"`
	AllowLoopback *bool  `json:"allow_loopback,omitempty"`
	BearerToken   string `json:"bearer_token,omitempty"`
	HMACSecret    string `json:"hmac_secret,omitempty"`
}

func boolVal(p *bool) bool {
	return p != nil && *p
}

func boolPtr(v bool) *bool {
	return &v
}

// DNSProviderInput specifies parameters for creating or updating a DNS provider.
type DNSProviderInput struct {
	Name       string                 `json:"name"`
	Type       string                 `json:"type"`
	Cloudflare *CloudflareCredentials `json:"cloudflare,omitempty"`
	Aliyun     *AliyunCredentials     `json:"aliyun,omitempty"`
	Webhook    *WebhookCredentials    `json:"webhook,omitempty"`
}

// DNSProviderView is a redacted, API-safe view of a stored DNS provider.
// It never contains plaintext credentials or webhook query/userinfo components.
type DNSProviderView struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	ZoneHint      string `json:"zone_hint,omitempty"`
	MaskedSummary string `json:"masked_summary"`
	AllowLoopback bool   `json:"allow_loopback,omitempty"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
}

type providerPayload struct {
	Cloudflare *CloudflareCredentials `json:"cloudflare,omitempty"`
	Aliyun     *AliyunCredentials     `json:"aliyun,omitempty"`
	Webhook    *WebhookCredentials    `json:"webhook,omitempty"`
}

type vaultFile struct {
	KeyVersion int             `json:"key_version"`
	Providers  []vaultProvider `json:"providers"`
}

type vaultProvider struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	KeyVersion int    `json:"key_version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// Vault stores DNS provider credentials encrypted at rest using AES-256-GCM.
//
// Security model note: encrypting dns_providers.enc.json protects standalone
// backups or leaks of that JSON file. Any principal able to read the entire
// state_dir (including secrets.key) can decrypt the stored credentials.
//
// Lock order invariant: ALWAYS acquire dns_providers.lock BEFORE secrets.lock.
type Vault struct {
	store      *store.Store
	HTTPClient *http.Client // optional test override; nil enforces netguard policies
}

// NewVault constructs a Vault backed by st.
func NewVault(st *store.Store) *Vault {
	return &Vault{store: st}
}

func vaultAAD(id, typ string) []byte {
	return []byte(fmt.Sprintf("v1:%d:%s:%d:%s", len(id), id, len(typ), typ))
}

func newProviderID(existing []vaultProvider) (string, error) {
	used := make(map[string]bool, len(existing))
	for _, p := range existing {
		used[p.ID] = true
	}
	for i := 0; i < 8; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", fmt.Errorf("generate provider ID: %w", err)
		}
		id := "dp_" + hex.EncodeToString(b[:])
		if !used[id] {
			return id, nil
		}
	}
	return "", errors.New("failed to allocate unique provider ID")
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateProviderName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", fmt.Errorf("%w: name is required", ErrInvalidProvider)
	}
	if len(name) > maxProviderName {
		return "", fmt.Errorf("%w: name exceeds %d bytes", ErrInvalidProvider, maxProviderName)
	}
	if hasControlChars(name) {
		return "", fmt.Errorf("%w: name must not contain control characters", ErrInvalidProvider)
	}
	return name, nil
}

func normalizeAndValidatePayload(typ string, p providerPayload) (providerPayload, error) {
	switch typ {
	case ProviderTypeCloudflare:
		return validateCloudflarePayload(p)
	case ProviderTypeAliyun:
		return validateAliyunPayload(p)
	case ProviderTypeWebhook:
		return validateWebhookPayload(p)
	default:
		return providerPayload{}, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidProvider, typ)
	}
}

func validateCloudflarePayload(p providerPayload) (providerPayload, error) {
	if p.Cloudflare == nil {
		return providerPayload{}, fmt.Errorf("%w: cloudflare credentials are required", ErrInvalidProvider)
	}
	tok := strings.TrimSpace(p.Cloudflare.APIToken)
	zone := strings.TrimSpace(p.Cloudflare.ZoneID)
	if tok == "" || hasControlChars(tok) {
		return providerPayload{}, fmt.Errorf("%w: cloudflare api_token is required", ErrInvalidProvider)
	}
	if zone != "" && !cfZoneIDRE.MatchString(zone) {
		return providerPayload{}, fmt.Errorf("%w: invalid cloudflare zone_id", ErrInvalidProvider)
	}
	return providerPayload{Cloudflare: &CloudflareCredentials{APIToken: tok, ZoneID: zone}}, nil
}

func validateAliyunPayload(p providerPayload) (providerPayload, error) {
	if p.Aliyun == nil {
		return providerPayload{}, fmt.Errorf("%w: aliyun credentials are required", ErrInvalidProvider)
	}
	akID := strings.TrimSpace(p.Aliyun.AccessKeyID)
	akVal := strings.TrimSpace(p.Aliyun.AccessKeySecret)
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Aliyun.DomainName), "."))
	if akID == "" || hasControlChars(akID) || strings.ContainsAny(akID, " \t") {
		return providerPayload{}, fmt.Errorf("%w: aliyun access_key_id is required", ErrInvalidProvider)
	}
	if akVal == "" || hasControlChars(akVal) {
		return providerPayload{}, fmt.Errorf("%w: aliyun access_key_secret is required", ErrInvalidProvider)
	}
	if dom != "" {
		if err := config.ValidateDomain(dom); err != nil {
			return providerPayload{}, fmt.Errorf("%w: invalid aliyun domain_name: %w", ErrInvalidProvider, err)
		}
	}
	return providerPayload{Aliyun: &AliyunCredentials{AccessKeyID: akID, AccessKeySecret: akVal, DomainName: dom}}, nil
}

func validateWebhookPayload(p providerPayload) (providerPayload, error) {
	if p.Webhook == nil {
		return providerPayload{}, fmt.Errorf("%w: webhook credentials are required", ErrInvalidProvider)
	}
	endpoint := strings.TrimSpace(p.Webhook.EndpointURL)
	allowLoopback := boolVal(p.Webhook.AllowLoopback)
	policy := netguard.PolicyPublicOnly
	if allowLoopback {
		policy = netguard.PolicyPublicOrLoopback
	}
	if _, err := netguard.ValidateHTTPURL(endpoint, policy, allowLoopback); err != nil {
		return providerPayload{}, fmt.Errorf("%w: invalid webhook endpoint_url: %w", ErrInvalidProvider, err)
	}
	bearer := strings.TrimSpace(p.Webhook.BearerToken)
	hmacKey := strings.TrimSpace(p.Webhook.HMACSecret)
	if hasControlChars(bearer) {
		return providerPayload{}, fmt.Errorf("%w: webhook bearer_token contains control characters", ErrInvalidProvider)
	}
	if hasControlChars(hmacKey) {
		return providerPayload{}, fmt.Errorf("%w: webhook hmac_secret contains control characters", ErrInvalidProvider)
	}
	return providerPayload{Webhook: &WebhookCredentials{
		EndpointURL:   endpoint,
		AllowLoopback: boolPtr(allowLoopback),
		BearerToken:   bearer,
		HMACSecret:    hmacKey,
	}}, nil
}

func mergeProviderPayload(typ string, existing, incoming providerPayload) providerPayload {
	switch typ {
	case ProviderTypeCloudflare:
		if incoming.Cloudflare == nil {
			return existing
		}
		tok := strings.TrimSpace(incoming.Cloudflare.APIToken)
		if tok == "" && existing.Cloudflare != nil {
			tok = existing.Cloudflare.APIToken
		}
		zoneID := strings.TrimSpace(incoming.Cloudflare.ZoneID)
		if zoneID == "" && existing.Cloudflare != nil {
			zoneID = existing.Cloudflare.ZoneID
		}
		return providerPayload{Cloudflare: &CloudflareCredentials{
			APIToken: tok,
			ZoneID:   zoneID,
		}}
	case ProviderTypeAliyun:
		if incoming.Aliyun == nil {
			return existing
		}
		akID := strings.TrimSpace(incoming.Aliyun.AccessKeyID)
		akVal := strings.TrimSpace(incoming.Aliyun.AccessKeySecret)
		if akID == "" && existing.Aliyun != nil {
			akID = existing.Aliyun.AccessKeyID
		}
		if akVal == "" && existing.Aliyun != nil {
			akVal = existing.Aliyun.AccessKeySecret
		}
		domainName := strings.TrimSpace(incoming.Aliyun.DomainName)
		if domainName == "" && existing.Aliyun != nil {
			domainName = existing.Aliyun.DomainName
		}
		return providerPayload{Aliyun: &AliyunCredentials{
			AccessKeyID:     akID,
			AccessKeySecret: akVal,
			DomainName:      domainName,
		}}
	case ProviderTypeWebhook:
		if incoming.Webhook == nil {
			return existing
		}
		endpoint := strings.TrimSpace(incoming.Webhook.EndpointURL)
		if endpoint == "" && existing.Webhook != nil {
			endpoint = existing.Webhook.EndpointURL
		}
		allowLoopback := incoming.Webhook.AllowLoopback
		if allowLoopback == nil && existing.Webhook != nil {
			allowLoopback = boolPtr(boolVal(existing.Webhook.AllowLoopback))
		}
		bearer := strings.TrimSpace(incoming.Webhook.BearerToken)
		if bearer == "" && existing.Webhook != nil {
			bearer = existing.Webhook.BearerToken
		}
		hmacKey := strings.TrimSpace(incoming.Webhook.HMACSecret)
		if hmacKey == "" && existing.Webhook != nil {
			hmacKey = existing.Webhook.HMACSecret
		}
		return providerPayload{Webhook: &WebhookCredentials{
			EndpointURL:   endpoint,
			AllowLoopback: allowLoopback,
			BearerToken:   bearer,
			HMACSecret:    hmacKey,
		}}
	default:
		return incoming
	}
}

func redactWebhookURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "configured (••••)"
	}
	return u.Scheme + "://" + u.Host + "/•••"
}

func buildProviderView(rec vaultProvider, p providerPayload) DNSProviderView {
	view := DNSProviderView{
		ID:        rec.ID,
		Name:      rec.Name,
		Type:      rec.Type,
		CreatedAt: rec.CreatedAt,
		UpdatedAt: rec.UpdatedAt,
	}
	switch rec.Type {
	case ProviderTypeCloudflare:
		view.MaskedSummary = "configured (••••)"
		if p.Cloudflare != nil && p.Cloudflare.ZoneID != "" {
			view.ZoneHint = p.Cloudflare.ZoneID
			view.MaskedSummary = "configured (••••) · zone " + p.Cloudflare.ZoneID
		}
	case ProviderTypeAliyun:
		view.MaskedSummary = "••••"
		if p.Aliyun != nil {
			view.ZoneHint = p.Aliyun.DomainName
			if len(p.Aliyun.AccessKeyID) >= 8 {
				view.MaskedSummary = p.Aliyun.AccessKeyID[:4] + "****"
			}
		}
	case ProviderTypeWebhook:
		if p.Webhook != nil {
			view.AllowLoopback = boolVal(p.Webhook.AllowLoopback)
			view.MaskedSummary = redactWebhookURL(p.Webhook.EndpointURL)
		} else {
			view.MaskedSummary = "configured (••••)"
		}
	default:
		view.MaskedSummary = "configured (••••)"
	}
	return view
}

func loadRawKeyFile(keyPath string, encExists bool) ([]byte, error) {
	info, err := store.VerifyRegularNoHardlink(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if encExists {
				return nil, ErrVaultKeyMissing
			}
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: %w", ErrVaultKeyCorrupt, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: mode %04o must not be group/world accessible", ErrVaultKeyCorrupt, info.Mode().Perm())
	}
	keyBytes, _, rerr := store.ReadRegularBounded(keyPath, vaultKeyBytes+1)
	if rerr != nil {
		return nil, fmt.Errorf("%w: %w", ErrVaultKeyCorrupt, rerr)
	}
	if len(keyBytes) != vaultKeyBytes {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrVaultKeyCorrupt, vaultKeyBytes, len(keyBytes))
	}
	return keyBytes, nil
}

func canDecryptAllProviders(keyBytes []byte, providers []vaultProvider) bool {
	for _, rec := range providers {
		if _, err := decryptPayload(keyBytes, rec); err != nil {
			return false
		}
	}
	return true
}

func (v *Vault) recoverPendingKeyRotationLocked(vf vaultFile, encExists bool) ([]byte, error) {
	keyPath := v.store.Path(secretsKeyFile)
	nextKeyPath := v.store.Path(secretsNextKeyFile)
	if _, err := store.VerifyRegularNoHardlink(nextKeyPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return loadRawKeyFile(keyPath, encExists)
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrVaultKeyCorrupt, secretsNextKeyFile, err)
	}

	nextKey, nextErr := loadRawKeyFile(nextKeyPath, false)
	curKey, curErr := loadRawKeyFile(keyPath, encExists)

	if encExists && len(vf.Providers) > 0 {
		if nextErr == nil && canDecryptAllProviders(nextKey, vf.Providers) {
			if werr := store.AtomicWrite(keyPath, nextKey, 0o600); werr != nil {
				return nil, fmt.Errorf("finalize rotated %s: %w", secretsKeyFile, werr)
			}
			_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
			return nextKey, nil
		}
		if curErr == nil && canDecryptAllProviders(curKey, vf.Providers) {
			_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
			return curKey, nil
		}
		if curErr != nil {
			return nil, curErr
		}
		return nil, fmt.Errorf("%w: pending key rotation could not decrypt vault records", ErrVaultKeyCorrupt)
	}

	if curErr == nil {
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
		return curKey, nil
	}
	if encExists && nextErr == nil {
		if werr := store.AtomicWrite(keyPath, nextKey, 0o600); werr != nil {
			return nil, fmt.Errorf("finalize rotated %s: %w", secretsKeyFile, werr)
		}
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
		return nextKey, nil
	}
	if !encExists && errors.Is(curErr, os.ErrNotExist) {
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
	}
	return nil, curErr
}

// loadKeyLocked loads and validates secrets.key (recovering any crash-interrupted
// secrets.key.next rotation) while caller holds dns_providers.lock -> secrets.lock.
func (v *Vault) loadKeyLocked(vf vaultFile, encExists bool) ([]byte, error) {
	return v.recoverPendingKeyRotationLocked(vf, encExists)
}

// loadOrCreateKeyLocked loads an existing master key or creates a fresh one ONLY when neither file exists.
func (v *Vault) loadOrCreateKeyLocked(vf vaultFile, encExists bool) ([]byte, error) {
	keyBytes, err := v.loadKeyLocked(vf, encExists)
	if err == nil {
		return keyBytes, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Neither dns_providers.enc.json nor secrets.key exists on disk.
	fresh := make([]byte, vaultKeyBytes)
	if _, rerr := rand.Read(fresh); rerr != nil {
		return nil, fmt.Errorf("generate vault master key: %w", rerr)
	}
	if werr := store.AtomicWrite(v.store.Path(secretsKeyFile), fresh, 0o600); werr != nil {
		return nil, fmt.Errorf("write %s: %w", secretsKeyFile, werr)
	}
	return fresh, nil
}

func (v *Vault) readVaultFileLocked() (vf vaultFile, exists bool, err error) {
	err = v.store.ReadJSON(dnsProvidersFile, &vf)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return vaultFile{KeyVersion: 1, Providers: []vaultProvider{}}, false, nil
		}
		return vaultFile{}, true, err
	}
	if vf.KeyVersion <= 0 {
		vf.KeyVersion = 1
	}
	if vf.Providers == nil {
		vf.Providers = []vaultProvider{}
	}
	return vf, true, nil
}

func encryptPayload(keyBytes []byte, id, typ string, p providerPayload) (nonceB64, ctB64 string, err error) {
	plain, err := encodeJSON(p)
	if err != nil {
		return "", "", err
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, vaultNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	ct := gcm.Seal(nil, nonce, plain, vaultAAD(id, typ))
	return base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ct), nil
}

func decryptPayload(keyBytes []byte, rec vaultProvider) (providerPayload, error) {
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return providerPayload{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return providerPayload{}, err
	}
	nonce, err := base64.StdEncoding.DecodeString(rec.Nonce)
	if err != nil || len(nonce) != vaultNonceBytes {
		return providerPayload{}, fmt.Errorf("invalid nonce for provider %s", rec.ID)
	}
	ct, err := base64.StdEncoding.DecodeString(rec.Ciphertext)
	if err != nil {
		return providerPayload{}, fmt.Errorf("invalid ciphertext encoding for provider %s", rec.ID)
	}
	plain, err := gcm.Open(nil, nonce, ct, vaultAAD(rec.ID, rec.Type))
	if err != nil {
		return providerPayload{}, fmt.Errorf("decrypt provider %s: authentication failed", rec.ID)
	}
	var out providerPayload
	if err := decodeJSON(plain, &out); err != nil {
		return providerPayload{}, fmt.Errorf("decode provider %s credentials: %w", rec.ID, err)
	}
	return out, nil
}

// List returns redacted views for all configured DNS providers.
func (v *Vault) List() ([]DNSProviderView, error) {
	var out []DNSProviderView
	err := v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			if !exists || len(vf.Providers) == 0 {
				if exists {
					// Still fail closed if enc file exists without a valid key.
					if _, kerr := v.loadKeyLocked(vf, true); kerr != nil {
						return kerr
					}
				}
				out = []DNSProviderView{}
				return nil
			}
			keyBytes, kerr := v.loadKeyLocked(vf, true)
			if kerr != nil {
				return kerr
			}
			out = make([]DNSProviderView, 0, len(vf.Providers))
			for _, rec := range vf.Providers {
				p, derr := decryptPayload(keyBytes, rec)
				if derr != nil {
					return derr
				}
				out = append(out, buildProviderView(rec, p))
			}
			return nil
		})
	})
	return out, err
}

// Get returns a redacted view for one DNS provider by ID.
func (v *Vault) Get(id string) (DNSProviderView, error) {
	if !providerIDRE.MatchString(id) {
		return DNSProviderView{}, ErrProviderNotFound
	}
	var view DNSProviderView
	err := v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			if !exists {
				return ErrProviderNotFound
			}
			keyBytes, kerr := v.loadKeyLocked(vf, true)
			if kerr != nil {
				return kerr
			}
			for _, rec := range vf.Providers {
				if rec.ID == id {
					p, derr := decryptPayload(keyBytes, rec)
					if derr != nil {
						return derr
					}
					view = buildProviderView(rec, p)
					return nil
				}
			}
			return ErrProviderNotFound
		})
	})
	return view, err
}

// Create validates, encrypts, and stores a new DNS provider record.
func (v *Vault) Create(in DNSProviderInput) (DNSProviderView, error) {
	name, err := validateProviderName(in.Name)
	if err != nil {
		return DNSProviderView{}, err
	}
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	payload, err := normalizeAndValidatePayload(typ, providerPayload{
		Cloudflare: in.Cloudflare,
		Aliyun:     in.Aliyun,
		Webhook:    in.Webhook,
	})
	if err != nil {
		return DNSProviderView{}, err
	}

	var view DNSProviderView
	err = v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			keyBytes, kerr := v.loadOrCreateKeyLocked(vf, exists)
			if kerr != nil {
				return kerr
			}
			id, ierr := newProviderID(vf.Providers)
			if ierr != nil {
				return ierr
			}
			nonceB64, ctB64, eerr := encryptPayload(keyBytes, id, typ, payload)
			if eerr != nil {
				return eerr
			}
			now := time.Now().UTC().Format(time.RFC3339)
			rec := vaultProvider{
				ID:         id,
				Name:       name,
				Type:       typ,
				KeyVersion: vf.KeyVersion,
				Nonce:      nonceB64,
				Ciphertext: ctB64,
				CreatedAt:  now,
				UpdatedAt:  now,
			}
			vf.Providers = append(vf.Providers, rec)
			if werr := v.store.WriteJSON(dnsProvidersFile, vf); werr != nil {
				return werr
			}
			view = buildProviderView(rec, payload)
			return nil
		})
	})
	return view, err
}

// Update modifies an existing DNS provider record.
// Changing Type requires valid credentials for the new type. Keeping the same Type
// preserves existing encrypted credentials when incoming credential fields are empty.
func (v *Vault) Update(id string, in DNSProviderInput) (DNSProviderView, error) {
	if !providerIDRE.MatchString(id) {
		return DNSProviderView{}, ErrProviderNotFound
	}
	var view DNSProviderView
	err := v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			if !exists {
				return ErrProviderNotFound
			}
			keyBytes, kerr := v.loadKeyLocked(vf, true)
			if kerr != nil {
				return kerr
			}
			idx := -1
			for i := range vf.Providers {
				if vf.Providers[i].ID == id {
					idx = i
					break
				}
			}
			if idx < 0 {
				return ErrProviderNotFound
			}
			rec := vf.Providers[idx]
			existingPayload, derr := decryptPayload(keyBytes, rec)
			if derr != nil {
				return derr
			}

			name := rec.Name
			if strings.TrimSpace(in.Name) != "" {
				var nerr error
				name, nerr = validateProviderName(in.Name)
				if nerr != nil {
					return nerr
				}
			}

			targetType := rec.Type
			incoming := providerPayload{
				Cloudflare: in.Cloudflare,
				Aliyun:     in.Aliyun,
				Webhook:    in.Webhook,
			}
			if strings.TrimSpace(in.Type) != "" {
				targetType = strings.ToLower(strings.TrimSpace(in.Type))
			}

			var merged providerPayload
			if targetType != rec.Type {
				// Switching provider type strictly requires fresh credentials for the new type.
				merged = incoming
			} else {
				merged = mergeProviderPayload(targetType, existingPayload, incoming)
			}
			validated, verr := normalizeAndValidatePayload(targetType, merged)
			if verr != nil {
				return verr
			}

			nonceB64, ctB64, eerr := encryptPayload(keyBytes, rec.ID, targetType, validated)
			if eerr != nil {
				return eerr
			}
			rec.Name = name
			rec.Type = targetType
			rec.KeyVersion = vf.KeyVersion
			rec.Nonce = nonceB64
			rec.Ciphertext = ctB64
			rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			vf.Providers[idx] = rec
			if werr := v.store.WriteJSON(dnsProvidersFile, vf); werr != nil {
				return werr
			}
			view = buildProviderView(rec, validated)
			return nil
		})
	})
	return view, err
}

// Delete removes a DNS provider. It refuses with ErrProviderInUse if any entry
// in cert_meta.json references id unless force is true.
func (v *Vault) Delete(id string, force bool) error {
	if !providerIDRE.MatchString(id) {
		return ErrProviderNotFound
	}
	return v.store.LockFile(dnsProvidersLockFile, func() error {
		if !force {
			inUse, cerr := v.isProviderReferenced(id)
			if cerr != nil {
				return cerr
			}
			if inUse {
				return fmt.Errorf("%w: provider %s", ErrProviderInUse, id)
			}
		}
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			if !exists {
				return ErrProviderNotFound
			}
			if _, kerr := v.loadKeyLocked(vf, true); kerr != nil {
				return kerr
			}
			next := make([]vaultProvider, 0, len(vf.Providers))
			found := false
			for _, rec := range vf.Providers {
				if rec.ID == id {
					found = true
					continue
				}
				next = append(next, rec)
			}
			if !found {
				return ErrProviderNotFound
			}
			vf.Providers = next
			return v.store.WriteJSON(dnsProvidersFile, vf)
		})
	})
}

func (v *Vault) isProviderReferenced(id string) (bool, error) {
	inUse := false
	err := v.store.LockFile(certMetaLockFile, func() error {
		var meta certMetaFile
		rerr := v.store.ReadJSON(certMetaFilePath, &meta)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return nil
			}
			return rerr
		}
		for _, m := range meta.Certs {
			if m.DNSProviderID == id {
				inUse = true
				return nil
			}
		}
		return nil
	})
	return inUse, err
}

// ResolveProvider decrypts credentials internally and returns a ready-to-use DNSProvider
// alongside its redacted view without exposing plaintext credentials to callers.
func (v *Vault) ResolveProvider(id string) (DNSProvider, DNSProviderView, error) {
	if !providerIDRE.MatchString(id) {
		return nil, DNSProviderView{}, ErrProviderNotFound
	}
	var prov DNSProvider
	var view DNSProviderView
	err := v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			if !exists {
				return ErrProviderNotFound
			}
			keyBytes, kerr := v.loadKeyLocked(vf, true)
			if kerr != nil {
				return kerr
			}
			for _, rec := range vf.Providers {
				if rec.ID != id {
					continue
				}
				p, derr := decryptPayload(keyBytes, rec)
				if derr != nil {
					return derr
				}
				built, berr := v.buildDNSProvider(rec.Type, p)
				if berr != nil {
					return berr
				}
				prov = built
				view = buildProviderView(rec, p)
				return nil
			}
			return ErrProviderNotFound
		})
	})
	return prov, view, err
}

func (v *Vault) buildDNSProvider(typ string, p providerPayload) (DNSProvider, error) {
	switch typ {
	case ProviderTypeCloudflare:
		if p.Cloudflare == nil {
			return nil, fmt.Errorf("%w: missing cloudflare credentials", ErrInvalidProvider)
		}
		return &CloudflareProvider{
			apiToken:   p.Cloudflare.APIToken,
			zoneID:     p.Cloudflare.ZoneID,
			HTTPClient: v.HTTPClient,
		}, nil
	case ProviderTypeAliyun:
		if p.Aliyun == nil {
			return nil, fmt.Errorf("%w: missing aliyun credentials", ErrInvalidProvider)
		}
		return &AliyunProvider{
			accessKeyID:     p.Aliyun.AccessKeyID,
			accessKeySecret: p.Aliyun.AccessKeySecret,
			domainName:      p.Aliyun.DomainName,
			HTTPClient:      v.HTTPClient,
		}, nil
	case ProviderTypeWebhook:
		if p.Webhook == nil {
			return nil, fmt.Errorf("%w: missing webhook credentials", ErrInvalidProvider)
		}
		return &WebhookProvider{
			endpointURL:   p.Webhook.EndpointURL,
			allowLoopback: boolVal(p.Webhook.AllowLoopback),
			bearerToken:   p.Webhook.BearerToken,
			hmacKey:       p.Webhook.HMACSecret,
			HTTPClient:    v.HTTPClient,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidProvider, typ)
	}
}

// RotateKey re-encrypts all vault records using a freshly generated 32-byte key
// and increments key_version in a crash-safe order:
//  1. Write secrets.key.next (0600)
//  2. Atomically write re-encrypted dns_providers.enc.json (key_version+1)
//  3. Atomically promote secrets.key.next -> secrets.key (0600)
//  4. Remove secrets.key.next (best-effort; leftovers are recovered on next load)
func (v *Vault) RotateKey() error {
	return v.store.LockFile(dnsProvidersLockFile, func() error {
		return v.store.LockFile(secretsLockFile, func() error {
			vf, exists, rerr := v.readVaultFileLocked()
			if rerr != nil {
				return rerr
			}
			oldKey, kerr := v.loadKeyLocked(vf, exists)
			if kerr != nil {
				return kerr
			}
			decrypted := make([]providerPayload, len(vf.Providers))
			for i, rec := range vf.Providers {
				p, derr := decryptPayload(oldKey, rec)
				if derr != nil {
					return derr
				}
				decrypted[i] = p
			}

			newKey := make([]byte, vaultKeyBytes)
			if _, rer := rand.Read(newKey); rer != nil {
				return fmt.Errorf("generate rotated vault key: %w", rer)
			}
			newVersion := vf.KeyVersion + 1
			nextProviders := make([]vaultProvider, len(vf.Providers))
			for i, rec := range vf.Providers {
				nonceB64, ctB64, eerr := encryptPayload(newKey, rec.ID, rec.Type, decrypted[i])
				if eerr != nil {
					return eerr
				}
				rec.KeyVersion = newVersion
				rec.Nonce = nonceB64
				rec.Ciphertext = ctB64
				nextProviders[i] = rec
			}
			nextVF := vaultFile{
				KeyVersion: newVersion,
				Providers:  nextProviders,
			}

			keyPath := v.store.Path(secretsKeyFile)
			nextKeyPath := v.store.Path(secretsNextKeyFile)
			if werr := store.AtomicWrite(nextKeyPath, newKey, 0o600); werr != nil {
				return fmt.Errorf("write rotated %s: %w", secretsNextKeyFile, werr)
			}
			if werr := v.store.WriteJSON(dnsProvidersFile, nextVF); werr != nil {
				_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup; secrets.key was never overwritten
				return fmt.Errorf("persist rotated %s: %w", dnsProvidersFile, werr)
			}
			if werr := store.AtomicWrite(keyPath, newKey, 0o600); werr != nil {
				// Keep secrets.key.next so the next vault load finalizes promotion cleanly.
				return fmt.Errorf("promote rotated %s (will recover from %s on next load): %w", secretsKeyFile, secretsNextKeyFile, werr)
			}
			_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
			return nil
		})
	})
}
