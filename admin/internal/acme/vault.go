package acme

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/secrets"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	ProviderTypeCloudflare = "cloudflare"
	ProviderTypeAliyun     = "aliyun"
	ProviderTypeWebhook    = "webhook"
	ProviderTypeDNSPod     = "dnspod"
	ProviderTypeRoute53    = "route53"
	ProviderDNSPod         = ProviderTypeDNSPod
	ProviderRoute53        = ProviderTypeRoute53

	secretsKeyFile       = "secrets.key"
	secretsNextKeyFile   = "secrets.key.next"
	secretsLockFile      = "secrets.lock"
	dnsProvidersFile     = "dns_providers.enc.json"
	dnsProvidersLockFile = "dns_providers.lock"

	vaultKeyBytes   = secrets.KeyBytes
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

// DNSPodCredentials holds Tencent Cloud API v3 credentials for DNSPod DNS-01 (TC3-HMAC-SHA256).
type DNSPodCredentials struct {
	SecretID     string `json:"secret_id"`
	SecretKey    string `json:"secret_key"`
	Region       string `json:"region,omitempty"`
	DomainName   string `json:"domain_name,omitempty"`
	RecordLine   string `json:"record_line,omitempty"`
	RecordLineID string `json:"record_line_id,omitempty"`
}

// Route53Credentials holds AWS credentials for Route53 DNS-01 (SigV4).
type Route53Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	HostedZoneID    string `json:"hosted_zone_id,omitempty"`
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
	DNSPod     *DNSPodCredentials     `json:"dnspod,omitempty"`
	Route53    *Route53Credentials    `json:"route53,omitempty"`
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
	DNSPod     *DNSPodCredentials     `json:"dnspod,omitempty"`
	Route53    *Route53Credentials    `json:"route53,omitempty"`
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
	box        *secrets.SealedStore
	HTTPClient *http.Client // optional test override; nil enforces netguard policies
}

func newVaultBox(st *store.Store) *secrets.SealedStore {
	box, err := secrets.New(secrets.Config{
		Store:       st,
		KeyFile:     secretsKeyFile,
		NextKeyFile: secretsNextKeyFile,
		KeyLockFile: secretsLockFile,
		EncFile:     dnsProvidersFile,
		EncLockFile: dnsProvidersLockFile,
		AADPrefix:   "",
	})
	if err != nil {
		// All filenames are compile-time valid constants; only nil store can fail.
		panic(err)
	}
	return box
}

// NewVault constructs a Vault backed by st using a domain-isolated secrets.SealedStore.
func NewVault(st *store.Store) *Vault {
	return &Vault{
		store: st,
		box:   newVaultBox(st),
	}
}

func (v *Vault) sealedBox() *secrets.SealedStore {
	if v.box != nil {
		return v.box
	}
	return newVaultBox(v.store)
}

func vaultAAD(id, typ string) []byte {
	return secrets.FormatAAD("", id, typ)
}

func toSealedRecords(providers []vaultProvider) []secrets.Record {
	recs := make([]secrets.Record, len(providers))
	for i, p := range providers {
		recs[i] = secrets.Record{
			ID:         p.ID,
			Type:       p.Type,
			KeyVersion: p.KeyVersion,
			Nonce:      p.Nonce,
			Ciphertext: p.Ciphertext,
		}
	}
	return recs
}

func mapVaultKeyErr(err error) error {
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
	case ProviderTypeDNSPod:
		return validateDNSPodPayload(p)
	case ProviderTypeRoute53:
		return validateRoute53Payload(p)
	default:
		return providerPayload{}, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidProvider, typ)
	}
}

func validateDNSPodPayload(p providerPayload) (providerPayload, error) {
	if p.DNSPod == nil {
		return providerPayload{}, fmt.Errorf("%w: dnspod credentials are required", ErrInvalidProvider)
	}
	secretID := strings.TrimSpace(p.DNSPod.SecretID)
	secretKey := strings.TrimSpace(p.DNSPod.SecretKey)
	if secretID == "" || hasControlChars(secretID) || strings.ContainsAny(secretID, " \t") {
		return providerPayload{}, fmt.Errorf("%w: dnspod secret_id is required", ErrInvalidProvider)
	}
	if secretKey == "" || hasControlChars(secretKey) {
		return providerPayload{}, fmt.Errorf("%w: dnspod secret_key is required", ErrInvalidProvider)
	}
	rawRegion := strings.ToLower(strings.TrimSpace(p.DNSPod.Region))
	if rawRegion != "" && rawRegion != DNSPodRegionCN && rawRegion != DNSPodRegionIntl {
		return providerPayload{}, fmt.Errorf("%w: invalid dnspod region %q (expected cn or intl)", ErrInvalidProvider, rawRegion)
	}
	region := normalizeDNSPodRegion(rawRegion)
	dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.DNSPod.DomainName), "."))
	if dom != "" {
		if err := config.ValidateDomain(dom); err != nil {
			return providerPayload{}, fmt.Errorf("%w: invalid dnspod domain_name: %w", ErrInvalidProvider, err)
		}
	}
	line := strings.TrimSpace(p.DNSPod.RecordLine)
	lineID := strings.TrimSpace(p.DNSPod.RecordLineID)
	if hasControlChars(line) || len(line) > 64 {
		return providerPayload{}, fmt.Errorf("%w: invalid dnspod record_line", ErrInvalidProvider)
	}
	if hasControlChars(lineID) || len(lineID) > 32 {
		return providerPayload{}, fmt.Errorf("%w: invalid dnspod record_line_id", ErrInvalidProvider)
	}
	return providerPayload{DNSPod: &DNSPodCredentials{
		SecretID:     secretID,
		SecretKey:    secretKey,
		Region:       region,
		DomainName:   dom,
		RecordLine:   line,
		RecordLineID: lineID,
	}}, nil
}

func validateRoute53Payload(p providerPayload) (providerPayload, error) {
	if p.Route53 == nil {
		return providerPayload{}, fmt.Errorf("%w: route53 credentials are required", ErrInvalidProvider)
	}
	akID := strings.TrimSpace(p.Route53.AccessKeyID)
	akVal := strings.TrimSpace(p.Route53.SecretAccessKey)
	tok := strings.TrimSpace(p.Route53.SessionToken)
	zoneID := normalizeRoute53ZoneID(p.Route53.HostedZoneID)
	if akID == "" || hasControlChars(akID) || strings.ContainsAny(akID, " \t") {
		return providerPayload{}, fmt.Errorf("%w: route53 access_key_id is required", ErrInvalidProvider)
	}
	if akVal == "" || hasControlChars(akVal) {
		return providerPayload{}, fmt.Errorf("%w: route53 secret_access_key is required", ErrInvalidProvider)
	}
	if hasControlChars(tok) {
		return providerPayload{}, fmt.Errorf("%w: route53 session_token contains control characters", ErrInvalidProvider)
	}
	if zoneID != "" && !route53ZoneIDRE.MatchString(zoneID) {
		return providerPayload{}, fmt.Errorf("%w: invalid route53 hosted_zone_id", ErrInvalidProvider)
	}
	return providerPayload{Route53: &Route53Credentials{
		AccessKeyID:     akID,
		SecretAccessKey: akVal,
		SessionToken:    tok,
		HostedZoneID:    zoneID,
	}}, nil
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
	case ProviderTypeDNSPod:
		if incoming.DNSPod == nil {
			return existing
		}
		secretID := strings.TrimSpace(incoming.DNSPod.SecretID)
		secretKey := strings.TrimSpace(incoming.DNSPod.SecretKey)
		region := strings.TrimSpace(incoming.DNSPod.Region)
		dom := strings.TrimSpace(incoming.DNSPod.DomainName)
		line := strings.TrimSpace(incoming.DNSPod.RecordLine)
		lineID := strings.TrimSpace(incoming.DNSPod.RecordLineID)
		if existing.DNSPod != nil {
			if secretID == "" {
				secretID = existing.DNSPod.SecretID
			}
			if secretKey == "" {
				secretKey = existing.DNSPod.SecretKey
			}
			if region == "" {
				region = existing.DNSPod.Region
			}
			if dom == "" {
				dom = existing.DNSPod.DomainName
			}
			if line == "" {
				line = existing.DNSPod.RecordLine
			}
			if lineID == "" {
				lineID = existing.DNSPod.RecordLineID
			}
		}
		return providerPayload{DNSPod: &DNSPodCredentials{
			SecretID:     secretID,
			SecretKey:    secretKey,
			Region:       region,
			DomainName:   dom,
			RecordLine:   line,
			RecordLineID: lineID,
		}}
	case ProviderTypeRoute53:
		if incoming.Route53 == nil {
			return existing
		}
		akID := strings.TrimSpace(incoming.Route53.AccessKeyID)
		akVal := strings.TrimSpace(incoming.Route53.SecretAccessKey)
		tok := strings.TrimSpace(incoming.Route53.SessionToken)
		zoneID := strings.TrimSpace(incoming.Route53.HostedZoneID)
		if existing.Route53 != nil {
			if akID == "" {
				akID = existing.Route53.AccessKeyID
			}
			if akVal == "" {
				akVal = existing.Route53.SecretAccessKey
			}
			if tok == "" {
				tok = existing.Route53.SessionToken
			}
			if zoneID == "" {
				zoneID = existing.Route53.HostedZoneID
			}
		}
		return providerPayload{Route53: &Route53Credentials{
			AccessKeyID:     akID,
			SecretAccessKey: akVal,
			SessionToken:    tok,
			HostedZoneID:    zoneID,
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
	case ProviderTypeDNSPod:
		view.MaskedSummary = "••••"
		if p.DNSPod != nil {
			view.ZoneHint = p.DNSPod.DomainName
			prefix := "••••"
			if len(p.DNSPod.SecretID) >= 8 {
				prefix = p.DNSPod.SecretID[:4] + "****"
			}
			view.MaskedSummary = prefix + " · " + normalizeDNSPodRegion(p.DNSPod.Region)
		}
	case ProviderTypeRoute53:
		view.MaskedSummary = "••••"
		if p.Route53 != nil {
			view.ZoneHint = p.Route53.HostedZoneID
			if len(p.Route53.AccessKeyID) >= 8 {
				view.MaskedSummary = p.Route53.AccessKeyID[:4] + "****"
			}
		}
	default:
		view.MaskedSummary = "configured (••••)"
	}
	return view
}

// loadKeyLocked loads and validates secrets.key (recovering any crash-interrupted
// secrets.key.next rotation) for an existing encrypted store while caller holds
// dns_providers.lock -> secrets.lock.
func (v *Vault) loadKeyLocked(vf vaultFile) ([]byte, error) {
	keyBytes, err := v.sealedBox().LoadKeyLocked(true, toSealedRecords(vf.Providers))
	return keyBytes, mapVaultKeyErr(err)
}

// loadOrCreateKeyLocked loads an existing master key or creates a fresh one ONLY when neither file exists.
func (v *Vault) loadOrCreateKeyLocked(vf vaultFile, encExists bool) ([]byte, error) {
	keyBytes, err := v.sealedBox().LoadOrCreateKeyLocked(encExists, toSealedRecords(vf.Providers))
	return keyBytes, mapVaultKeyErr(err)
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
	return secrets.Seal(keyBytes, vaultAAD(id, typ), plain)
}

func decryptPayload(keyBytes []byte, rec vaultProvider) (providerPayload, error) {
	plain, err := secrets.Open(keyBytes, vaultAAD(rec.ID, rec.Type), rec.Nonce, rec.Ciphertext)
	if err != nil {
		return providerPayload{}, fmt.Errorf("decrypt provider %s: %w", rec.ID, err)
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
					if _, kerr := v.loadKeyLocked(vf); kerr != nil {
						return kerr
					}
				}
				out = []DNSProviderView{}
				return nil
			}
			keyBytes, kerr := v.loadKeyLocked(vf)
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
			keyBytes, kerr := v.loadKeyLocked(vf)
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
		DNSPod:     in.DNSPod,
		Route53:    in.Route53,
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
			keyBytes, kerr := v.loadKeyLocked(vf)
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
				DNSPod:     in.DNSPod,
				Route53:    in.Route53,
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
			if _, kerr := v.loadKeyLocked(vf); kerr != nil {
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
			keyBytes, kerr := v.loadKeyLocked(vf)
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
	case ProviderTypeDNSPod:
		if p.DNSPod == nil {
			return nil, fmt.Errorf("%w: missing dnspod credentials", ErrInvalidProvider)
		}
		return &DNSPodProvider{
			secretID:     p.DNSPod.SecretID,
			secretKey:    p.DNSPod.SecretKey,
			region:       normalizeDNSPodRegion(p.DNSPod.Region),
			domainName:   p.DNSPod.DomainName,
			recordLine:   p.DNSPod.RecordLine,
			recordLineID: p.DNSPod.RecordLineID,
			HTTPClient:   v.HTTPClient,
		}, nil
	case ProviderTypeRoute53:
		if p.Route53 == nil {
			return nil, fmt.Errorf("%w: missing route53 credentials", ErrInvalidProvider)
		}
		return &Route53Provider{
			accessKeyID:     p.Route53.AccessKeyID,
			secretAccessKey: p.Route53.SecretAccessKey,
			sessionToken:    p.Route53.SessionToken,
			hostedZoneID:    normalizeRoute53ZoneID(p.Route53.HostedZoneID),
			Store:           v.store,
			HTTPClient:      v.HTTPClient,
		}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported provider type %q", ErrInvalidProvider, typ)
	}
}

// RotateKey re-encrypts all vault records using a freshly generated 32-byte key
// and increments key_version in a crash-safe order via secrets.SealedStore:
//  1. Write secrets.key.next (0600)
//  2. Atomically write re-encrypted dns_providers.enc.json (key_version+1)
//  3. Atomically promote secrets.key.next -> secrets.key (0600)
//  4. Remove secrets.key.next (best-effort; leftovers are recovered on next load)
func (v *Vault) RotateKey() error {
	box := v.sealedBox()
	var vf vaultFile
	err := box.RotateKey(
		func() (int, []secrets.Record, bool, error) {
			var exists bool
			var rerr error
			vf, exists, rerr = v.readVaultFileLocked()
			if rerr != nil {
				return 0, nil, exists, rerr
			}
			return vf.KeyVersion, toSealedRecords(vf.Providers), exists, nil
		},
		func(newVersion int, rotated []secrets.Record) error {
			nextProviders := make([]vaultProvider, len(vf.Providers))
			for i, rec := range vf.Providers {
				rec.KeyVersion = newVersion
				rec.Nonce = rotated[i].Nonce
				rec.Ciphertext = rotated[i].Ciphertext
				nextProviders[i] = rec
			}
			return v.store.WriteJSON(dnsProvidersFile, vaultFile{
				KeyVersion: newVersion,
				Providers:  nextProviders,
			})
		},
	)
	return mapVaultKeyErr(err)
}
