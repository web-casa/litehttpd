// Package bundle implements LiteHTTPD's strictly typed, redacted configuration
// migration bundle (SchemaVersion 1) with a two-phase preview -> apply state machine.
//
// Security invariant (P0-5): BundleV1 contains NO raw OLS configuration files,
// NO vhconf/httpd_config directives, NO extprocessor executable paths, NO includes,
// and NO plaintext or hashed credentials.
package bundle

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/diff"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	// SchemaVersion is the only accepted migration bundle schema version.
	SchemaVersion = 1
	// MaxBundleBytes bounds raw JSON input size for Preview and ValidateApplyToken.
	MaxBundleBytes = 8 * 1024 * 1024
	// PreviewTTL is how long a generated PreviewToken remains valid.
	PreviewTTL = 15 * time.Minute
	// MinSigningKeyBytes is the minimum length required for PreviewToken HMAC-SHA256 signing keys.
	MinSigningKeyBytes = 32

	// CredentialKeepExisting keeps existing local access-list credentials untouched.
	CredentialKeepExisting = "keep_existing"
	// CredentialRequireReenter blocks blind apply when redacted credentials are present.
	CredentialRequireReenter = "require_reenter"
	// CredentialClear clears existing access-list credentials on apply.
	CredentialClear = "clear"

	maxSitesPerBundle       = 256
	maxAccessListsPerBundle = 128
	maxAlertRulesPerBundle  = 64
	maxBackendsPerSite      = 64
	maxRoutesPerSite        = 128
	maxDomainsPerSite       = 64
	maxListEntries          = 512
)

var (
	// ErrInvalidBundle indicates schema, size, unknown-field, or allowlist validation failure.
	ErrInvalidBundle = errors.New("invalid migration bundle")
	// ErrDriftDetected indicates bundle bytes, preview token, or target ETags drifted.
	ErrDriftDetected = errors.New("migration bundle preview drifted or expired")
	// ErrOverwriteRequired indicates colliding sites were not explicitly authorized in overwrite_sites.
	ErrOverwriteRequired = errors.New("overwrite authorization required for existing sites")
	// ErrCredentialsRequired indicates require_reenter policy blocked applying redacted credentials.
	ErrCredentialsRequired = errors.New("access list credentials must be re-entered locally")
	// ErrSigningKeyRequired indicates a server HMAC signing key is missing or shorter than MinSigningKeyBytes.
	ErrSigningKeyRequired = errors.New("preview token signing key must be at least 32 bytes")

	siteNameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	accessListIDRE = regexp.MustCompile(`^al_[a-f0-9]{12}$`)
	phpVersionRE   = regexp.MustCompile(`^lsphp\d{2}$`)
	safeIDRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

	allowedTemplates = map[string]bool{
		"static":    true,
		"wordpress": true,
		"proxy":     true,
	}
	allowedIPModes = map[string]bool{
		"off":   true,
		"allow": true,
		"deny":  true,
	}
	allowedPresets = map[string]bool{
		"private_rfc1918": true,
		"loopback":        true,
		"cloudflare_ipv4": true,
		"cloudflare_ipv6": true,
	}
	allowedHeaderPresets = map[string]bool{
		"":                true,
		"none":            true,
		"strict_security": true,
		"cors_api":        true,
		"hide_server":     true,
	}
	allowedRouteMatchTypes = map[string]bool{
		"prefix": true,
		"exact":  true,
	}
	allowedRouteActions = map[string]bool{
		"proxy":     true,
		"static":    true,
		"spa":       true,
		"php":       true,
		"redirect":  true,
		"websocket": true,
		"deny":      true,
	}
	allowedAlertRuleTypes = map[string]bool{
		"cert_expiring": true,
		"upstream_down": true,
		"ols_unhealthy": true,
		"defense_spike": true,
		"extapp_waitq":  true,
	}
	allowedDNSProviderTypes = map[string]bool{
		"cloudflare":   true,
		"aliyun":       true,
		"webhook":      true,
		"dnspod":       true,
		"route53":      true,
		"hetzner":      true,
		"porkbun":      true,
		"digitalocean": true,
	}
	allowedSeverities = map[string]bool{
		"info":     true,
		"warn":     true,
		"warning":  true,
		"critical": true,
	}
	redactedMarkers = []string{
		"[REDACTED]",
		"<REDACTED>",
		"••••",
		"****",
		"placeholder",
	}
)

// BundleV1 is the strongly typed, field-allowlisted LiteHTTPD migration bundle.
// It intentionally excludes raw OLS configs, filesystem paths, and secrets.
type BundleV1 struct {
	SchemaVersion    int                   `json:"schema_version"`
	PanelVersion     string                `json:"panel_version"`
	ExportedAt       string                `json:"exported_at"`
	Sites            []ExportedSite        `json:"sites"`
	AccessLists      []ExportedAccessList  `json:"access_lists"`
	DefensePolicies  []ExportedDefense     `json:"defense_policies"`
	AlertRules       []ExportedAlertRule   `json:"alert_rules"`
	DNSProviders     []ExportedDNSProvider `json:"dns_providers,omitempty"`
	ServerTuningSafe *SafeTuning           `json:"server_tuning_safe,omitempty"`
	Placeholders     BundlePlaceholders    `json:"placeholders"`
}

// ExportedBackend represents a typed upstream backend target without arbitrary directives.
type ExportedBackend struct {
	Scheme  string `json:"scheme"`
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`
	Weight  int    `json:"weight,omitempty"`
	Enabled bool   `json:"enabled"`
}

// ExportedRoute represents a typed HTTP routing rule without raw header injection.
type ExportedRoute struct {
	ID          string `json:"id"`
	MatchType   string `json:"match_type"`
	Path        string `json:"path"`
	Action      string `json:"action"`
	Upstream    string `json:"upstream,omitempty"`
	Target      string `json:"target,omitempty"`
	StripPrefix bool   `json:"strip_prefix,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
	WebSocket   bool   `json:"websocket,omitempty"`
}

// ExportedSite exports only safe, typed site parameters. It never carries raw
// vhconf, doc_root, vh_root, cert paths, extprocessor paths, or include directives.
type ExportedSite struct {
	Name          string            `json:"name"`
	Domains       []string          `json:"domains"`
	Template      string            `json:"template"`
	Profile       string            `json:"profile,omitempty"`
	Backends      []ExportedBackend `json:"backends,omitempty"`
	Routes        []ExportedRoute   `json:"routes,omitempty"`
	StreamingMode bool              `json:"streaming_mode,omitempty"`
	WebSocket     bool              `json:"websocket,omitempty"`
	WebSocketPath string            `json:"websocket_path,omitempty"`
	ForceHTTPS    bool              `json:"force_https,omitempty"`
	HeaderPreset  string            `json:"header_preset,omitempty"`
	AccessListID  string            `json:"access_list_id,omitempty"`
	PHPVersion    string            `json:"php_version,omitempty"`
	DefensePreset string            `json:"defense_preset,omitempty"`
	Enabled       bool              `json:"enabled"`
}

// ExportedBasicUser exports only non-sensitive username metadata.
type ExportedBasicUser struct {
	Username string `json:"username"`
}

// ExportedAPIKey exports only non-sensitive API key metadata.
type ExportedAPIKey struct {
	KeyID string `json:"key_id"`
	Label string `json:"label,omitempty"`
}

// ExportedEdgeJWT exports non-secret native EdgeJwtVerify metadata (Ed25519 public key or
// redacted HS256 secret file flag). Server filesystem paths are never exported.
type ExportedEdgeJWT struct {
	Enabled            bool   `json:"enabled"`
	Mode               string `json:"mode"`
	EdDSAPubKey        string `json:"eddsa_pub_key,omitempty"`
	HS256SecretFile    string `json:"hs256_secret_file,omitempty"`
	HasHS256SecretFile bool   `json:"has_hs256_secret_file,omitempty"`
	Issuer             string `json:"issuer,omitempty"`
	Audience           string `json:"audience,omitempty"`
	LeewaySec          int    `json:"leeway_sec,omitempty"`
	Header             string `json:"header,omitempty"`
}

// ExportedDNSProvider exports sanitized DNS-01 provider metadata without any tokens or secret keys.
type ExportedDNSProvider struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Enabled  bool   `json:"enabled"`
}

// ExportedAccessList exports IP rules and redacted auth metadata without any hashes or secrets.
type ExportedAccessList struct {
	ID                  string              `json:"id"`
	Name                string              `json:"name"`
	Description         string              `json:"description,omitempty"`
	IPMode              string              `json:"ip_mode"`
	IPCIDRs             []string            `json:"ip_cidrs,omitempty"`
	Presets             []string            `json:"presets,omitempty"`
	PathPrefixes        []string            `json:"path_prefixes,omitempty"`
	AuthRealmTitle      string              `json:"auth_realm_title,omitempty"`
	BasicUsers          []ExportedBasicUser `json:"basic_users,omitempty"`
	APIKeys             []ExportedAPIKey    `json:"api_keys,omitempty"`
	EdgeAuthMode        string              `json:"edge_auth_mode,omitempty"`
	EdgeAPIKeyHeader    string              `json:"edge_api_key_header,omitempty"`
	EdgeJWT             *ExportedEdgeJWT    `json:"edge_jwt,omitempty"`
	RedactedCredentials bool                `json:"redacted_credentials"`
	UpdatedAt           string              `json:"updated_at,omitempty"`
}

// ExportedDefense exports a site's typed 5D defense preset or policy (without PreservedLines).
type ExportedDefense struct {
	Site   string              `json:"site"`
	Preset string              `json:"preset,omitempty"`
	Policy *defense.SitePolicy `json:"policy,omitempty"`
}

// ExportedAlertRule exports non-secret alert rule configuration.
type ExportedAlertRule struct {
	ID          string   `json:"id"`
	Type        string   `json:"type"`
	Enabled     bool     `json:"enabled"`
	Threshold   int      `json:"threshold"`
	WindowSec   int      `json:"window_sec"`
	CooldownSec int      `json:"cooldown_sec"`
	Severity    string   `json:"severity"`
	ChannelIDs  []string `json:"channel_ids,omitempty"`
}

// SafeTuning contains only allowlisted numeric and boolean tuning options.
// It strictly excludes user/group, module paths, includes, and binary paths.
type SafeTuning struct {
	EnableGzip        *bool `json:"enable_gzip,omitempty"`
	GzipCompressLevel *int  `json:"gzip_compress_level,omitempty"`
	EnableBr          *bool `json:"enable_br,omitempty"`
	BrCompressLevel   *int  `json:"br_compress_level,omitempty"`
	EnableQUIC        *bool `json:"enable_quic,omitempty"`
	KeepAliveTimeout  *int  `json:"keep_alive_timeout,omitempty"`
	MaxKeepAliveReq   *int  `json:"max_keep_alive_req,omitempty"`
	MaxConnections    *int  `json:"max_connections,omitempty"`
	MaxSSLConnections *int  `json:"max_ssl_connections,omitempty"`
	ConnTimeout       *int  `json:"conn_timeout,omitempty"`
}

// BundlePlaceholders documents credentials and bindings omitted from export.
type BundlePlaceholders struct {
	HasRedactedAccessCredentials bool     `json:"has_redacted_access_credentials"`
	CredentialPolicyHint         string   `json:"credential_policy_hint"`
	RequiresTLSCertRebind        bool     `json:"requires_tls_cert_rebind"`
	RequiresAlertChannelSecrets  bool     `json:"requires_alert_channel_secrets"`
	RequiresDNSProviderSecrets   bool     `json:"requires_dns_provider_secrets"`
	EdgeJWTSecretFiles           []string `json:"edge_jwt_secret_files,omitempty"`
	Notes                        []string `json:"notes,omitempty"`
}

// StateProvider supplies the current typed state and target ETags for export and preview.
type StateProvider interface {
	ExportState(ctx context.Context) (BundleV1, map[string]string, error)
}

// StateApplier validates current ETags under caller locks and applies a validated bundle.
type StateApplier interface {
	CurrentETags(ctx context.Context) (map[string]string, error)
	ApplyBundle(ctx context.Context, b BundleV1, opts ApplyOptions) error
}

// PreviewOptions configures Preview behavior.
type PreviewOptions struct {
	CredentialPolicy string
	OverwriteSites   []string
	SigningKey       []byte
	Now              time.Time
}

// PreviewToken binds an import approval to exact bundle bytes, target ETags,
// overwrite authorization, credential policy, and an expiry timestamp.
type PreviewToken struct {
	BundleSHA256   string            `json:"bundle_sha256"`
	TargetETags    map[string]string `json:"target_etags"`
	OverwriteSites []string          `json:"overwrite_sites"`
	CredPolicy     string            `json:"credential_policy"`
	ExpiresAt      string            `json:"expires_at"`
	Digest         string            `json:"digest"`
}

// PreviewResult returns validation status, conflicts, diff output, and PreviewToken.
type PreviewResult struct {
	CanApply                  bool         `json:"can_apply"`
	CredentialPolicy          string       `json:"credential_policy"`
	Conflicts                 []string     `json:"conflicts"`
	UnauthorizedConflicts     []string     `json:"unauthorized_conflicts"`
	RequiresCredentialReentry bool         `json:"requires_credential_reentry"`
	Warnings                  []string     `json:"warnings,omitempty"`
	Diff                      diff.Result  `json:"diff"`
	PreviewToken              PreviewToken `json:"preview_token"`
}

// ApplyOptions configures Apply and StateApplier.ApplyBundle.
type ApplyOptions struct {
	CredentialPolicy string
	OverwriteSites   []string
	PreviewToken     PreviewToken
	SigningKey       []byte
	Now              time.Time
}

// Export builds a redacted, deterministic BundleV1 and serialized JSON bytes.
func Export(ctx context.Context, provider StateProvider, panelVersion string, now time.Time) (BundleV1, []byte, error) {
	if provider == nil {
		return BundleV1{}, nil, errors.New("state provider must not be nil")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	state, _, err := provider.ExportState(ctx)
	if err != nil {
		return BundleV1{}, nil, err
	}
	sanitized := sanitizeForExport(state, panelVersion, now)
	if verr := Validate(sanitized); verr != nil {
		return BundleV1{}, nil, fmt.Errorf("exported state failed validation: %w", verr)
	}
	data, err := json.MarshalIndent(sanitized, "", "  ")
	if err != nil {
		return BundleV1{}, nil, err
	}
	data = append(data, '\n')
	if len(data) > MaxBundleBytes {
		return BundleV1{}, nil, fmt.Errorf("%w: exported bundle exceeds %d bytes", ErrInvalidBundle, MaxBundleBytes)
	}
	return sanitized, data, nil
}

func sanitizeForExport(in BundleV1, panelVersion string, now time.Time) BundleV1 {
	out := BundleV1{
		SchemaVersion:    SchemaVersion,
		PanelVersion:     strings.TrimSpace(panelVersion),
		ExportedAt:       now.UTC().Format(time.RFC3339),
		Sites:            make([]ExportedSite, len(in.Sites)),
		AccessLists:      make([]ExportedAccessList, len(in.AccessLists)),
		DefensePolicies:  make([]ExportedDefense, len(in.DefensePolicies)),
		AlertRules:       make([]ExportedAlertRule, len(in.AlertRules)),
		ServerTuningSafe: in.ServerTuningSafe,
	}
	for i, s := range in.Sites {
		cp := s
		if len(s.Domains) > 0 {
			cp.Domains = append([]string(nil), s.Domains...)
		}
		if len(s.Backends) > 0 {
			cp.Backends = append([]ExportedBackend(nil), s.Backends...)
		}
		if len(s.Routes) > 0 {
			cp.Routes = make([]ExportedRoute, len(s.Routes))
			for j, rt := range s.Routes {
				if q := strings.IndexByte(rt.Target, '?'); q >= 0 {
					rt.Target = rt.Target[:q]
				}
				cp.Routes[j] = rt
			}
		}
		out.Sites[i] = cp
	}
	sort.Slice(out.Sites, func(i, j int) bool { return out.Sites[i].Name < out.Sites[j].Name })

	hasRedactedCreds := false
	var edgeJWTSecretFiles []string
	for i, al := range in.AccessLists {
		cp := al
		if len(cp.BasicUsers) > 0 || len(cp.APIKeys) > 0 {
			hasRedactedCreds = true
		}
		if al.EdgeJWT != nil {
			jwtCopy := *al.EdgeJWT
			if strings.EqualFold(strings.TrimSpace(jwtCopy.Mode), accesslist.EdgeJWTModeHS256File) &&
				(strings.TrimSpace(jwtCopy.HS256SecretFile) != "" || jwtCopy.HasHS256SecretFile) {
				jwtCopy.HS256SecretFile = ""
				jwtCopy.HasHS256SecretFile = true
				edgeJWTSecretFiles = append(edgeJWTSecretFiles, cp.ID)
			}
			cp.EdgeJWT = &jwtCopy
		}
		cp.RedactedCredentials = true
		out.AccessLists[i] = cp
	}
	sort.Slice(out.AccessLists, func(i, j int) bool { return out.AccessLists[i].ID < out.AccessLists[j].ID })
	sort.Strings(edgeJWTSecretFiles)

	if len(in.DNSProviders) > 0 {
		out.DNSProviders = make([]ExportedDNSProvider, len(in.DNSProviders))
		for i, p := range in.DNSProviders {
			out.DNSProviders[i] = ExportedDNSProvider{
				ID:       p.ID,
				Name:     p.Name,
				Provider: strings.ToLower(strings.TrimSpace(p.Provider)),
				Enabled:  p.Enabled,
			}
		}
		sort.Slice(out.DNSProviders, func(i, j int) bool { return out.DNSProviders[i].ID < out.DNSProviders[j].ID })
	}

	for i, d := range in.DefensePolicies {
		cp := ExportedDefense{
			Site:   d.Site,
			Preset: d.Preset,
		}
		if d.Policy != nil {
			pol := *d.Policy
			pol.PreservedLines = nil // Never export raw preserved .htaccess lines.
			cp.Policy = &pol
		}
		out.DefensePolicies[i] = cp
	}
	sort.Slice(out.DefensePolicies, func(i, j int) bool { return out.DefensePolicies[i].Site < out.DefensePolicies[j].Site })

	copy(out.AlertRules, in.AlertRules)
	sort.Slice(out.AlertRules, func(i, j int) bool { return out.AlertRules[i].ID < out.AlertRules[j].ID })

	notes := []string{
		"Raw OLS configuration files, executable paths, and private keys are never exported.",
		"Access list BasicAuth hashes and API keys are redacted; choose credential_policy on import.",
	}
	if len(edgeJWTSecretFiles) > 0 {
		notes = append(notes, "Edge JWT hs256_secret_file server paths are redacted on export; re-bind secret files locally on import.")
	}
	out.Placeholders = BundlePlaceholders{
		HasRedactedAccessCredentials: hasRedactedCreds,
		CredentialPolicyHint:         "keep_existing | require_reenter | clear",
		RequiresTLSCertRebind:        len(out.Sites) > 0,
		RequiresAlertChannelSecrets:  len(out.AlertRules) > 0,
		RequiresDNSProviderSecrets:   true,
		EdgeJWTSecretFiles:           edgeJWTSecretFiles,
		Notes:                        notes,
	}
	return out
}

// ParseStrict decodes rawJSON into BundleV1 rejecting oversize payloads, unknown
// fields (such as raw ols_configs/vhconf/extprocessor/include), and trailing tokens.
func ParseStrict(rawJSON []byte) (BundleV1, error) {
	if len(rawJSON) == 0 {
		return BundleV1{}, fmt.Errorf("%w: empty payload", ErrInvalidBundle)
	}
	if len(rawJSON) > MaxBundleBytes {
		return BundleV1{}, fmt.Errorf("%w: payload exceeds %d bytes", ErrInvalidBundle, MaxBundleBytes)
	}
	var b BundleV1
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return BundleV1{}, fmt.Errorf("%w: strict JSON decode failed: %w", ErrInvalidBundle, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return BundleV1{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidBundle)
	}
	if err := Validate(b); err != nil {
		return BundleV1{}, err
	}
	return b, nil
}

// Validate checks every allowlisted field in b.
func Validate(b BundleV1) error {
	if b.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d (expected %d)", ErrInvalidBundle, b.SchemaVersion, SchemaVersion)
	}
	if hasControlChars(b.PanelVersion) || len(b.PanelVersion) > 64 {
		return fmt.Errorf("%w: invalid panel_version", ErrInvalidBundle)
	}
	if err := validateSites(b.Sites); err != nil {
		return err
	}
	if err := validateAccessLists(b.AccessLists); err != nil {
		return err
	}
	if err := validateDefensePolicies(b.DefensePolicies); err != nil {
		return err
	}
	if err := validateAlertRules(b.AlertRules); err != nil {
		return err
	}
	if err := validateDNSProviders(b.DNSProviders); err != nil {
		return err
	}
	if b.ServerTuningSafe != nil {
		if err := validateSafeTuning(b.ServerTuningSafe); err != nil {
			return err
		}
	}
	return nil
}

func validateSites(sites []ExportedSite) error {
	if len(sites) > maxSitesPerBundle {
		return fmt.Errorf("%w: too many sites (%d > %d)", ErrInvalidBundle, len(sites), maxSitesPerBundle)
	}
	seen := make(map[string]bool, len(sites))
	for _, s := range sites {
		if !siteNameRE.MatchString(s.Name) || strings.Contains(s.Name, "..") {
			return fmt.Errorf("%w: invalid site name %q", ErrInvalidBundle, s.Name)
		}
		if seen[s.Name] {
			return fmt.Errorf("%w: duplicate site name %q", ErrInvalidBundle, s.Name)
		}
		seen[s.Name] = true
		if !allowedTemplates[s.Template] {
			return fmt.Errorf("%w: site %q has unsupported template %q", ErrInvalidBundle, s.Name, s.Template)
		}
		if len(s.Domains) == 0 || len(s.Domains) > maxDomainsPerSite {
			return fmt.Errorf("%w: site %q must have 1..%d domains", ErrInvalidBundle, s.Name, maxDomainsPerSite)
		}
		for _, d := range s.Domains {
			if err := config.ValidateDomain(d); err != nil {
				return fmt.Errorf("%w: site %q invalid domain %q: %w", ErrInvalidBundle, s.Name, d, err)
			}
		}
		if s.Profile != "" && (!safeIDRE.MatchString(s.Profile) || containsRedactedPlaceholder(s.Profile)) {
			return fmt.Errorf("%w: site %q invalid profile %q", ErrInvalidBundle, s.Name, s.Profile)
		}
		if !allowedHeaderPresets[s.HeaderPreset] {
			return fmt.Errorf("%w: site %q invalid header_preset %q", ErrInvalidBundle, s.Name, s.HeaderPreset)
		}
		if s.AccessListID != "" && !accessListIDRE.MatchString(s.AccessListID) {
			return fmt.Errorf("%w: site %q invalid access_list_id %q", ErrInvalidBundle, s.Name, s.AccessListID)
		}
		if s.PHPVersion != "" && !phpVersionRE.MatchString(s.PHPVersion) {
			return fmt.Errorf("%w: site %q invalid php_version %q", ErrInvalidBundle, s.Name, s.PHPVersion)
		}
		if s.DefensePreset != "" && (!safeIDRE.MatchString(s.DefensePreset) || hasControlChars(s.DefensePreset)) {
			return fmt.Errorf("%w: site %q invalid defense_preset %q", ErrInvalidBundle, s.Name, s.DefensePreset)
		}
		if s.WebSocketPath != "" && (!strings.HasPrefix(s.WebSocketPath, "/") || hasUnsafeRouteChars(s.WebSocketPath) || strings.Contains(s.WebSocketPath, "..")) {
			return fmt.Errorf("%w: site %q invalid websocket_path %q", ErrInvalidBundle, s.Name, s.WebSocketPath)
		}
		if err := validateBackends(s.Name, s.Backends); err != nil {
			return err
		}
		if err := validateRoutes(s.Name, s.Routes); err != nil {
			return err
		}
	}
	return nil
}

func validateBackends(siteName string, backends []ExportedBackend) error {
	if len(backends) > maxBackendsPerSite {
		return fmt.Errorf("%w: site %q has too many backends (%d)", ErrInvalidBundle, siteName, len(backends))
	}
	for _, be := range backends {
		scheme := strings.ToLower(strings.TrimSpace(be.Scheme))
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("%w: site %q backend scheme %q is not allowed (expected http or https)", ErrInvalidBundle, siteName, be.Scheme)
		}
		addr := strings.TrimSpace(be.Address)
		if addr == "" || hasControlChars(addr) || strings.ContainsAny(addr, "/\\ \t@?#") {
			return fmt.Errorf("%w: site %q invalid backend address %q", ErrInvalidBundle, siteName, be.Address)
		}
		if netguard.IsCloudMetadataHost(addr) {
			return fmt.Errorf("%w: site %q backend address %q is blocked (cloud metadata or obfuscated IP)", ErrInvalidBundle, siteName, be.Address)
		}
		if be.Port < 1 || be.Port > 65535 {
			return fmt.Errorf("%w: site %q invalid backend port %d", ErrInvalidBundle, siteName, be.Port)
		}
		if be.Weight < 0 || be.Weight > 1000 {
			return fmt.Errorf("%w: site %q invalid backend weight %d", ErrInvalidBundle, siteName, be.Weight)
		}
	}
	return nil
}

func validateRoutes(siteName string, routes []ExportedRoute) error {
	if len(routes) > maxRoutesPerSite {
		return fmt.Errorf("%w: site %q has too many routes (%d)", ErrInvalidBundle, siteName, len(routes))
	}
	for _, rt := range routes {
		if rt.ID != "" && !safeIDRE.MatchString(rt.ID) {
			return fmt.Errorf("%w: site %q invalid route id %q", ErrInvalidBundle, siteName, rt.ID)
		}
		if !allowedRouteMatchTypes[rt.MatchType] {
			return fmt.Errorf("%w: site %q invalid route match_type %q", ErrInvalidBundle, siteName, rt.MatchType)
		}
		if !strings.HasPrefix(rt.Path, "/") || hasUnsafeRouteChars(rt.Path) || strings.Contains(rt.Path, "..") {
			return fmt.Errorf("%w: site %q invalid route path %q", ErrInvalidBundle, siteName, rt.Path)
		}
		if !allowedRouteActions[rt.Action] {
			return fmt.Errorf("%w: site %q invalid route action %q", ErrInvalidBundle, siteName, rt.Action)
		}
		if rt.Upstream != "" && (!safeIDRE.MatchString(rt.Upstream) || hasControlChars(rt.Upstream)) {
			return fmt.Errorf("%w: site %q invalid route upstream %q", ErrInvalidBundle, siteName, rt.Upstream)
		}
		if rt.Target != "" {
			if hasUnsafeRouteChars(rt.Target) || len(rt.Target) > 512 {
				return fmt.Errorf("%w: site %q invalid route target", ErrInvalidBundle, siteName)
			}
			if err := validateRouteTarget(siteName, rt.Action, rt.Target); err != nil {
				return err
			}
		}
		if rt.StatusCode != 0 && (rt.StatusCode < 300 || rt.StatusCode > 599) {
			return fmt.Errorf("%w: site %q invalid route status_code %d", ErrInvalidBundle, siteName, rt.StatusCode)
		}
	}
	return nil
}

func validateAccessLists(lists []ExportedAccessList) error {
	if len(lists) > maxAccessListsPerBundle {
		return fmt.Errorf("%w: too many access_lists (%d)", ErrInvalidBundle, len(lists))
	}
	seen := make(map[string]bool, len(lists))
	for _, al := range lists {
		if !accessListIDRE.MatchString(al.ID) {
			return fmt.Errorf("%w: invalid access list id %q", ErrInvalidBundle, al.ID)
		}
		if seen[al.ID] {
			return fmt.Errorf("%w: duplicate access list id %q", ErrInvalidBundle, al.ID)
		}
		seen[al.ID] = true
		if err := validateAccessListEntry(al); err != nil {
			return err
		}
	}
	return nil
}

func validateAccessListEntry(al ExportedAccessList) error {
	if strings.TrimSpace(al.Name) == "" || len(al.Name) > 64 || hasControlChars(al.Name) {
		return fmt.Errorf("%w: access list %q invalid name", ErrInvalidBundle, al.ID)
	}
	if len(al.Description) > 256 || hasControlChars(al.Description) {
		return fmt.Errorf("%w: access list %q invalid description", ErrInvalidBundle, al.ID)
	}
	if err := accesslist.ValidateRealmTitle(al.AuthRealmTitle); err != nil {
		return fmt.Errorf("%w: access list %q %w", ErrInvalidBundle, al.ID, err)
	}
	if !allowedIPModes[al.IPMode] {
		return fmt.Errorf("%w: access list %q invalid ip_mode %q", ErrInvalidBundle, al.ID, al.IPMode)
	}
	if len(al.IPCIDRs) > maxListEntries || len(al.PathPrefixes) > maxListEntries || len(al.BasicUsers) > maxListEntries || len(al.APIKeys) > maxListEntries {
		return fmt.Errorf("%w: access list %q exceeds entry limit (%d)", ErrInvalidBundle, al.ID, maxListEntries)
	}
	if err := validateAccessListRules(al); err != nil {
		return err
	}
	if err := validateAccessListCreds(al); err != nil {
		return err
	}
	return validateAccessListEdgeAuth(al)
}

func validateAccessListRules(al ExportedAccessList) error {
	for _, raw := range al.IPCIDRs {
		if _, err := parseIPOrCIDR(raw); err != nil {
			return fmt.Errorf("%w: access list %q invalid ip_cidr %q: %w", ErrInvalidBundle, al.ID, raw, err)
		}
	}
	for _, p := range al.Presets {
		if !allowedPresets[p] {
			return fmt.Errorf("%w: access list %q invalid preset %q", ErrInvalidBundle, al.ID, p)
		}
	}
	if _, err := accesslist.NormalizePathPrefixes(al.PathPrefixes); err != nil {
		return fmt.Errorf("%w: access list %q %w", ErrInvalidBundle, al.ID, err)
	}
	return nil
}

func validateAccessListCreds(al ExportedAccessList) error {
	for _, u := range al.BasicUsers {
		if strings.TrimSpace(u.Username) == "" || len(u.Username) > 64 || hasControlChars(u.Username) || strings.Contains(u.Username, ":") || containsRedactedPlaceholder(u.Username) {
			return fmt.Errorf("%w: access list %q invalid basic_user %q", ErrInvalidBundle, al.ID, u.Username)
		}
	}
	for _, k := range al.APIKeys {
		if !safeIDRE.MatchString(k.KeyID) || containsRedactedPlaceholder(k.KeyID) {
			return fmt.Errorf("%w: access list %q invalid api_key id %q", ErrInvalidBundle, al.ID, k.KeyID)
		}
		if len(k.Label) > 64 || hasControlChars(k.Label) || containsRedactedPlaceholder(k.Label) {
			return fmt.Errorf("%w: access list %q invalid api_key label", ErrInvalidBundle, al.ID)
		}
	}
	if (len(al.BasicUsers) > 0 || len(al.APIKeys) > 0) && !al.RedactedCredentials {
		return fmt.Errorf("%w: access list %q with auth metadata must set redacted_credentials=true", ErrInvalidBundle, al.ID)
	}
	return nil
}

func validateAccessListEdgeAuth(al ExportedAccessList) error {
	edgeMode := strings.ToLower(strings.TrimSpace(al.EdgeAuthMode))
	if edgeMode != "" && edgeMode != accesslist.EdgeAuthModeOff && edgeMode != accesslist.EdgeAuthModeNative {
		return fmt.Errorf("%w: access list %q invalid edge_auth_mode %q", ErrInvalidBundle, al.ID, al.EdgeAuthMode)
	}
	if _, herr := accesslist.ValidateEdgeAPIKeyHeader(al.EdgeAPIKeyHeader); herr != nil {
		return fmt.Errorf("%w: access list %q %w", ErrInvalidBundle, al.ID, herr)
	}
	return validateExportedEdgeJWT(al.ID, al.EdgeJWT)
}

func validateExportedEdgeJWT(alID string, jwt *ExportedEdgeJWT) error {
	if jwt == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(jwt.Mode))
	if !jwt.Enabled && mode == "" {
		return nil
	}
	if mode == accesslist.EdgeJWTModeHS256File && strings.TrimSpace(jwt.HS256SecretFile) == "" && jwt.HasHS256SecretFile {
		if strings.TrimSpace(jwt.EdDSAPubKey) != "" {
			return fmt.Errorf("%w: access list %q eddsa_pub_key must be empty when edge_jwt mode is %q", ErrInvalidBundle, alID, accesslist.EdgeJWTModeHS256File)
		}
		if _, cerr := accesslist.ValidateEdgeJWTClaims(jwt.Issuer, jwt.Audience, jwt.LeewaySec, jwt.Header); cerr != nil {
			return fmt.Errorf("%w: access list %q %w", ErrInvalidBundle, alID, cerr)
		}
		return nil
	}
	jwtCfg := accesslist.EdgeJWTConfig{
		Enabled:         jwt.Enabled,
		Mode:            jwt.Mode,
		EdDSAPubKey:     jwt.EdDSAPubKey,
		HS256SecretFile: jwt.HS256SecretFile,
		Issuer:          jwt.Issuer,
		Audience:        jwt.Audience,
		LeewaySec:       jwt.LeewaySec,
		Header:          jwt.Header,
	}
	if jerr := accesslist.ValidateEdgeJWTConfig(&jwtCfg); jerr != nil {
		return fmt.Errorf("%w: access list %q %w", ErrInvalidBundle, alID, jerr)
	}
	return nil
}

func validateDNSProviders(providers []ExportedDNSProvider) error {
	if len(providers) > maxListEntries {
		return fmt.Errorf("%w: too many dns_providers (%d)", ErrInvalidBundle, len(providers))
	}
	seen := make(map[string]bool, len(providers))
	for _, p := range providers {
		if !safeIDRE.MatchString(p.ID) || containsRedactedPlaceholder(p.ID) {
			return fmt.Errorf("%w: invalid dns_provider id %q", ErrInvalidBundle, p.ID)
		}
		if seen[p.ID] {
			return fmt.Errorf("%w: duplicate dns_provider id %q", ErrInvalidBundle, p.ID)
		}
		seen[p.ID] = true
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 64 || hasControlChars(p.Name) {
			return fmt.Errorf("%w: dns_provider %q invalid name", ErrInvalidBundle, p.ID)
		}
		pt := strings.ToLower(strings.TrimSpace(p.Provider))
		if !allowedDNSProviderTypes[pt] {
			return fmt.Errorf("%w: dns_provider %q unsupported provider %q", ErrInvalidBundle, p.ID, p.Provider)
		}
	}
	return nil
}

func validateDefensePolicies(defs []ExportedDefense) error {
	if len(defs) > maxSitesPerBundle {
		return fmt.Errorf("%w: too many defense_policies (%d)", ErrInvalidBundle, len(defs))
	}
	seen := make(map[string]bool, len(defs))
	for _, d := range defs {
		if !siteNameRE.MatchString(d.Site) || strings.Contains(d.Site, "..") {
			return fmt.Errorf("%w: defense policy invalid site %q", ErrInvalidBundle, d.Site)
		}
		if seen[d.Site] {
			return fmt.Errorf("%w: duplicate defense policy for site %q", ErrInvalidBundle, d.Site)
		}
		seen[d.Site] = true
		if d.Preset != "" && (!safeIDRE.MatchString(d.Preset) || hasControlChars(d.Preset)) {
			return fmt.Errorf("%w: defense policy for site %q invalid preset %q", ErrInvalidBundle, d.Site, d.Preset)
		}
		if d.Policy != nil {
			if len(d.Policy.PreservedLines) > 0 {
				return fmt.Errorf("%w: defense policy for site %q must not contain raw preserved_lines", ErrInvalidBundle, d.Site)
			}
			for _, extra := range d.Policy.RateLimitExtra {
				if hasControlChars(extra) {
					return fmt.Errorf("%w: defense policy for site %q contains control chars in rate_limit_extra", ErrInvalidBundle, d.Site)
				}
			}
		}
	}
	return nil
}

func validateAlertRules(rules []ExportedAlertRule) error {
	if len(rules) > maxAlertRulesPerBundle {
		return fmt.Errorf("%w: too many alert_rules (%d)", ErrInvalidBundle, len(rules))
	}
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if !safeIDRE.MatchString(r.ID) {
			return fmt.Errorf("%w: invalid alert rule id %q", ErrInvalidBundle, r.ID)
		}
		if seen[r.ID] {
			return fmt.Errorf("%w: duplicate alert rule id %q", ErrInvalidBundle, r.ID)
		}
		seen[r.ID] = true
		if !allowedAlertRuleTypes[r.Type] {
			return fmt.Errorf("%w: alert rule %q unsupported type %q", ErrInvalidBundle, r.ID, r.Type)
		}
		if !allowedSeverities[r.Severity] {
			return fmt.Errorf("%w: alert rule %q unsupported severity %q", ErrInvalidBundle, r.ID, r.Severity)
		}
		if r.Threshold < 0 || r.Threshold > 1000000 || r.WindowSec < 0 || r.WindowSec > 86400 || r.CooldownSec < 0 || r.CooldownSec > 604800 {
			return fmt.Errorf("%w: alert rule %q has out-of-range numeric parameter", ErrInvalidBundle, r.ID)
		}
		for _, ch := range r.ChannelIDs {
			if !safeIDRE.MatchString(ch) {
				return fmt.Errorf("%w: alert rule %q invalid channel_id %q", ErrInvalidBundle, r.ID, ch)
			}
		}
	}
	return nil
}

func validateSafeTuning(t *SafeTuning) error {
	checks := []struct {
		name string
		val  *int
		min  int
		max  int
	}{
		{"gzip_compress_level", t.GzipCompressLevel, 1, 9},
		{"br_compress_level", t.BrCompressLevel, 1, 11},
		{"keep_alive_timeout", t.KeepAliveTimeout, 1, 300},
		{"max_keep_alive_req", t.MaxKeepAliveReq, 1, 100000},
		{"max_connections", t.MaxConnections, 10, 1000000},
		{"max_ssl_connections", t.MaxSSLConnections, 10, 1000000},
		{"conn_timeout", t.ConnTimeout, 1, 3600},
	}
	for _, c := range checks {
		if c.val != nil && (*c.val < c.min || *c.val > c.max) {
			return fmt.Errorf("%w: server_tuning_safe.%s=%d out of range [%d..%d]", ErrInvalidBundle, c.name, *c.val, c.min, c.max)
		}
	}
	return nil
}

// NormalizeCredentialPolicy returns the validated credential policy, defaulting empty to keep_existing.
func NormalizeCredentialPolicy(raw string) (string, error) {
	pol := strings.ToLower(strings.TrimSpace(raw))
	if pol == "" {
		return CredentialKeepExisting, nil
	}
	switch pol {
	case CredentialKeepExisting, CredentialRequireReenter, CredentialClear:
		return pol, nil
	default:
		return "", fmt.Errorf("%w: unsupported credential_policy %q", ErrInvalidBundle, raw)
	}
}

// Preview validates rawJSON strictly, detects colliding sites, produces a bounded
// unified diff against currentState, and issues a PreviewToken bound to bundle SHA-256,
// target ETags, authorized overwrite_sites, credential policy, and a 15-minute expiry.
func Preview(ctx context.Context, rawJSON []byte, currentState BundleV1, currentETags map[string]string, opts PreviewOptions) (PreviewResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return PreviewResult{}, ctx.Err()
	}
	if err := validateSigningKey(opts.SigningKey); err != nil {
		return PreviewResult{}, err
	}
	candidate, err := ParseStrict(rawJSON)
	if err != nil {
		return PreviewResult{}, err
	}
	credPolicy, err := NormalizeCredentialPolicy(opts.CredentialPolicy)
	if err != nil {
		return PreviewResult{}, err
	}
	now := opts.Now.UTC()
	if opts.Now.IsZero() {
		now = time.Now().UTC()
	}

	existingSites := make(map[string]bool, len(currentState.Sites))
	for _, s := range currentState.Sites {
		existingSites[s.Name] = true
	}
	for k := range currentETags {
		if strings.HasPrefix(k, "site:") {
			existingSites[strings.TrimPrefix(k, "site:")] = true
		}
	}
	existingALs := make(map[string]bool, len(currentState.AccessLists))
	for _, al := range currentState.AccessLists {
		existingALs[al.ID] = true
	}
	for k := range currentETags {
		if strings.HasPrefix(k, "access_list:") {
			existingALs[strings.TrimPrefix(k, "access_list:")] = true
		}
	}

	overwriteList, authOverwrite, err := normalizeOverwriteSites(opts.OverwriteSites)
	if err != nil {
		return PreviewResult{}, err
	}

	var conflicts []string
	var unauthorized []string
	for _, s := range candidate.Sites {
		if existingSites[s.Name] {
			conflicts = append(conflicts, s.Name)
			if !authOverwrite[s.Name] {
				unauthorized = append(unauthorized, s.Name)
			}
		}
	}
	sort.Strings(conflicts)
	sort.Strings(unauthorized)

	hasRedacted := bundleHasRedactedCredentials(candidate)
	var missingALs []string
	if credPolicy == CredentialKeepExisting {
		missingALs = bundleMissingCredsForKeepExisting(candidate, existingALs)
	}
	requiresReentry := (hasRedacted && credPolicy == CredentialRequireReenter) || len(missingALs) > 0

	var warnings []string
	if hasRedacted {
		switch credPolicy {
		case CredentialKeepExisting:
			if len(missingALs) > 0 {
				warnings = append(warnings, fmt.Sprintf("credential_policy=keep_existing cannot import redacted credentials for missing access list(s): %s; create them locally or use credential_policy=clear.", strings.Join(missingALs, ", ")))
			} else {
				warnings = append(warnings, "Redacted access list credentials will keep existing local secrets unchanged.")
			}
		case CredentialRequireReenter:
			warnings = append(warnings, "credential_policy=require_reenter requires re-entering access list credentials locally before apply.")
		case CredentialClear:
			warnings = append(warnings, "credential_policy=clear will remove existing access list credentials for imported lists.")
		}
	}
	if len(conflicts) > 0 {
		warnings = append(warnings, fmt.Sprintf("Import affects %d existing site(s): %s", len(conflicts), strings.Join(conflicts, ", ")))
	}

	curSan := sanitizeForExport(currentState, currentState.PanelVersion, time.Time{})
	curSan.ExportedAt = ""
	candSan := sanitizeForExport(candidate, candidate.PanelVersion, time.Time{})
	candSan.ExportedAt = ""

	curBytes, cerr := json.MarshalIndent(curSan, "", "  ")
	if cerr != nil {
		return PreviewResult{}, cerr
	}
	candBytes, merr := json.MarshalIndent(candSan, "", "  ")
	if merr != nil {
		return PreviewResult{}, merr
	}

	diffRes := diff.UnifiedContext(ctx, "current-state.json", "bundle-v1.json", string(curBytes)+"\n", string(candBytes)+"\n", diff.Options{})

	etagsCopy := copyMap(currentETags)
	bundleHash := sha256Hex(rawJSON)
	expiresAt := now.Add(PreviewTTL).UTC().Format(time.RFC3339)
	tok := PreviewToken{
		BundleSHA256:   bundleHash,
		TargetETags:    etagsCopy,
		OverwriteSites: overwriteList,
		CredPolicy:     credPolicy,
		ExpiresAt:      expiresAt,
	}
	tok.Digest = computePreviewTokenDigest(tok, opts.SigningKey)

	return PreviewResult{
		CanApply:                  len(unauthorized) == 0 && !requiresReentry,
		CredentialPolicy:          credPolicy,
		Conflicts:                 conflicts,
		UnauthorizedConflicts:     unauthorized,
		RequiresCredentialReentry: requiresReentry,
		Warnings:                  warnings,
		Diff:                      diffRes,
		PreviewToken:              tok,
	}, nil
}

// ValidateApplyToken is deprecated and fails closed because it lacks a server HMAC signing key.
// Use ValidateApplyTokenWithKey instead.
func ValidateApplyToken(_ PreviewToken, _ []byte, _ map[string]string, _ time.Time) (BundleV1, error) {
	return BundleV1{}, fmt.Errorf("%w: deprecated ValidateApplyToken requires signing key; use ValidateApplyTokenWithKey", ErrSigningKeyRequired)
}

// ValidateApplyTokenWithKey re-verifies a server-HMAC-signed PreviewToken, bundle bytes,
// current target ETags, expiry window, overwrite_sites authorization (strict format and dedup),
// and credential policy (including keep_existing against missing target access lists) before applying.
// Callers must invoke this while holding the authoritative state locks.
func ValidateApplyTokenWithKey(previewToken PreviewToken, rawJSON []byte, currentETags map[string]string, signingKey []byte, now time.Time) (BundleV1, error) {
	if err := validateSigningKey(signingKey); err != nil {
		return BundleV1{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	candidate, err := ParseStrict(rawJSON)
	if err != nil {
		return BundleV1{}, err
	}
	credPolicy, err := NormalizeCredentialPolicy(previewToken.CredPolicy)
	if err != nil {
		return BundleV1{}, err
	}
	authOverwrite, err := validateTokenOverwriteSites(previewToken.OverwriteSites)
	if err != nil {
		return BundleV1{}, err
	}
	if !equalHexDigest(previewToken.BundleSHA256, sha256Hex(rawJSON)) {
		return BundleV1{}, fmt.Errorf("%w: bundle_sha256 mismatch", ErrDriftDetected)
	}
	expectedDigest := computePreviewTokenDigest(previewToken, signingKey)
	if !equalHexDigest(previewToken.Digest, expectedDigest) {
		return BundleV1{}, fmt.Errorf("%w: preview token digest mismatch", ErrDriftDetected)
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(previewToken.ExpiresAt))
	if err != nil {
		return BundleV1{}, fmt.Errorf("%w: invalid expires_at timestamp", ErrDriftDetected)
	}
	if now.After(expiresAt) {
		return BundleV1{}, fmt.Errorf("%w: preview token expired at %s", ErrDriftDetected, previewToken.ExpiresAt)
	}
	if expiresAt.After(now.Add(PreviewTTL + time.Minute)) {
		return BundleV1{}, fmt.Errorf("%w: preview token expires_at exceeds maximum TTL", ErrDriftDetected)
	}
	if !equalStringMaps(previewToken.TargetETags, currentETags) {
		return BundleV1{}, fmt.Errorf("%w: target ETags changed since preview", ErrDriftDetected)
	}

	var missing []string
	for _, s := range candidate.Sites {
		if _, exists := currentETags["site:"+s.Name]; exists && !authOverwrite[s.Name] {
			missing = append(missing, s.Name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return BundleV1{}, fmt.Errorf("%w: %s", ErrOverwriteRequired, strings.Join(missing, ", "))
	}

	if credPolicy == CredentialRequireReenter && bundleHasRedactedCredentials(candidate) {
		return BundleV1{}, fmt.Errorf("%w: cannot blind-apply access lists with redacted credentials", ErrCredentialsRequired)
	}
	if credPolicy == CredentialKeepExisting {
		existingALs := make(map[string]bool)
		for k := range currentETags {
			if strings.HasPrefix(k, "access_list:") {
				existingALs[strings.TrimPrefix(k, "access_list:")] = true
			}
		}
		if missingALs := bundleMissingCredsForKeepExisting(candidate, existingALs); len(missingALs) > 0 {
			return BundleV1{}, fmt.Errorf("%w: missing local access list(s) for keep_existing: %s", ErrCredentialsRequired, strings.Join(missingALs, ", "))
		}
	}
	return candidate, nil
}

// Apply verifies the HMAC-signed preview token against live applier ETags and invokes applier.ApplyBundle.
func Apply(ctx context.Context, rawJSON []byte, applier StateApplier, opts ApplyOptions) error {
	if applier == nil {
		return errors.New("state applier must not be nil")
	}
	if err := validateSigningKey(opts.SigningKey); err != nil {
		return err
	}
	currentETags, err := applier.CurrentETags(ctx)
	if err != nil {
		return err
	}
	credPolicy, err := NormalizeCredentialPolicy(opts.CredentialPolicy)
	if err != nil {
		return err
	}
	tokenPolicy, err := NormalizeCredentialPolicy(opts.PreviewToken.CredPolicy)
	if err != nil {
		return err
	}
	if opts.CredentialPolicy != "" && credPolicy != tokenPolicy {
		return fmt.Errorf("%w: credential_policy changed since preview", ErrDriftDetected)
	}
	if len(opts.OverwriteSites) > 0 {
		want, _, oerr := normalizeOverwriteSites(opts.OverwriteSites)
		if oerr != nil {
			return oerr
		}
		got := sortedUnique(opts.PreviewToken.OverwriteSites)
		if !equalStringSlices(want, got) {
			return fmt.Errorf("%w: overwrite_sites changed since preview", ErrDriftDetected)
		}
	}
	validated, err := ValidateApplyTokenWithKey(opts.PreviewToken, rawJSON, currentETags, opts.SigningKey, opts.Now)
	if err != nil {
		return err
	}
	opts.CredentialPolicy = tokenPolicy
	return applier.ApplyBundle(ctx, validated, opts)
}

func validateSigningKey(key []byte) error {
	if len(key) < MinSigningKeyBytes {
		return fmt.Errorf("%w: got %d bytes", ErrSigningKeyRequired, len(key))
	}
	return nil
}

func normalizeOverwriteSites(in []string) (sorted []string, set map[string]bool, err error) {
	set = make(map[string]bool, len(in))
	sorted = make([]string, 0, len(in))
	for _, rawName := range in {
		name := strings.TrimSpace(rawName)
		if name == "" || set[name] {
			continue
		}
		if !siteNameRE.MatchString(name) || strings.Contains(name, "..") {
			return nil, nil, fmt.Errorf("%w: invalid overwrite_sites entry %q", ErrInvalidBundle, name)
		}
		set[name] = true
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	return sorted, set, nil
}

func validateTokenOverwriteSites(in []string) (map[string]bool, error) {
	set := make(map[string]bool, len(in))
	for _, rawName := range in {
		if rawName == "" || rawName != strings.TrimSpace(rawName) || !siteNameRE.MatchString(rawName) || strings.Contains(rawName, "..") {
			return nil, fmt.Errorf("%w: invalid overwrite_sites entry %q in preview token", ErrDriftDetected, rawName)
		}
		if set[rawName] {
			return nil, fmt.Errorf("%w: duplicate overwrite_sites entry %q in preview token", ErrDriftDetected, rawName)
		}
		set[rawName] = true
	}
	return set, nil
}

func bundleMissingCredsForKeepExisting(b BundleV1, existingALs map[string]bool) []string {
	var missing []string
	for _, al := range b.AccessLists {
		if al.RedactedCredentials && (len(al.BasicUsers) > 0 || len(al.APIKeys) > 0) && !existingALs[al.ID] {
			missing = append(missing, al.ID)
		}
	}
	sort.Strings(missing)
	return missing
}

func bundleHasRedactedCredentials(b BundleV1) bool {
	for _, al := range b.AccessLists {
		if al.RedactedCredentials && (len(al.BasicUsers) > 0 || len(al.APIKeys) > 0) {
			return true
		}
		if len(al.BasicUsers) > 0 || len(al.APIKeys) > 0 {
			return true
		}
	}
	return false
}

func computePreviewTokenDigest(t PreviewToken, signingKey []byte) string {
	var sb strings.Builder
	sb.WriteString("bundle-preview-v2-hmac\n")
	sb.WriteString(strings.ToLower(strings.TrimSpace(t.BundleSHA256)))
	sb.WriteByte('\n')
	sb.WriteString(strings.ToLower(strings.TrimSpace(t.CredPolicy)))
	sb.WriteByte('\n')
	sb.WriteString(strings.TrimSpace(t.ExpiresAt))
	sb.WriteByte('\n')

	keys := make([]string, 0, len(t.TargetETags))
	for k := range t.TargetETags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&sb, "etag:%d:%s=%d:%s\n", len(k), k, len(t.TargetETags[k]), t.TargetETags[k])
	}
	ov := sortedUnique(t.OverwriteSites)
	for _, s := range ov {
		fmt.Fprintf(&sb, "overwrite:%d:%s\n", len(s), s)
	}
	mac := hmac.New(sha256.New, signingKey)
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte(sb.String())) //nolint:errcheck // hash.Write never errors
	return hex.EncodeToString(mac.Sum(nil))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func equalHexDigest(a, b string) bool {
	ab := []byte(strings.ToLower(strings.TrimSpace(a)))
	bb := []byte(strings.ToLower(strings.TrimSpace(b)))
	return len(ab) == 64 && hmac.Equal(ab, bb)
}

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func sortedUnique(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func parseIPOrCIDR(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if strings.ContainsRune(s, '/') {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasUnsafeRouteChars(s string) bool {
	if strings.Contains(s, "<<<") {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return true
		}
		switch r {
		case '{', '}', '#', '"', ';':
			return true
		}
	}
	return false
}

// ValidateStaticSubpath ensures a bundle static/spa route target is a clean
// relative subpath inside the site's document root (no absolute paths, '$VAR',
// backslashes, drive/scheme colons, or '..' traversal segments).
func ValidateStaticSubpath(target string) error {
	if target == "" {
		return nil
	}
	if strings.HasPrefix(target, "/") || strings.ContainsAny(target, `\$:`) {
		return fmt.Errorf("static/spa target %q must be a relative subpath inside docRoot", target)
	}
	trimmed := strings.TrimRight(target, "/")
	if trimmed == "" || trimmed == "." {
		return fmt.Errorf("static/spa target %q must reference a subdirectory inside docRoot", target)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("static/spa target %q contains invalid path segment %q", target, seg)
		}
	}
	return nil
}

func validateRouteTarget(siteName, action, target string) error {
	lower := strings.ToLower(target)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "vbscript:") {
		return fmt.Errorf("%w: site %q route target uses forbidden scheme", ErrInvalidBundle, siteName)
	}
	if action == "static" || action == "spa" {
		if err := ValidateStaticSubpath(target); err != nil {
			return fmt.Errorf("%w: site %q %w", ErrInvalidBundle, siteName, err)
		}
		return nil
	}
	if action == "redirect" {
		if strings.HasPrefix(target, "//") || strings.HasPrefix(target, `/\`) || strings.HasPrefix(target, `\`) {
			return fmt.Errorf("%w: site %q redirect target must not be protocol-relative", ErrInvalidBundle, siteName)
		}
		u, err := url.Parse(target)
		if err != nil {
			return fmt.Errorf("%w: site %q invalid redirect target: %w", ErrInvalidBundle, siteName, err)
		}
		if u.Scheme != "" {
			scheme := strings.ToLower(u.Scheme)
			if (scheme != "http" && scheme != "https") || u.Host == "" {
				return fmt.Errorf("%w: site %q redirect target scheme %q is not allowed", ErrInvalidBundle, siteName, u.Scheme)
			}
		}
	}
	return nil
}

func containsRedactedPlaceholder(s string) bool {
	ls := strings.ToLower(s)
	for _, m := range redactedMarkers {
		if strings.Contains(ls, strings.ToLower(m)) {
			return true
		}
	}
	return false
}
