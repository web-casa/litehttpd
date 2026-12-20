// Package accesslist manages OLS-native Access Lists (IP allow/deny rules,
// Basic Auth users, and hashed API Keys) persisted under state_dir with pure
// Go stdlib SHA-512 crypt ($6$) hashing and $apr1$ compatibility.
package accesslist

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// LockName is the exclusive flock file guarding access_lists.json.
	// Strict global lock order: access_lists.lock -> sites.lock -> olsconf.lock.
	LockName = "access_lists.lock"
	// StoreFile is the persisted JSON filename inside state_dir.
	StoreFile = "access_lists.json"
	// HtpasswdFilename is placed outside web roots at <olsRoot>/conf/vhosts/<site>/lht_access.htpasswd.
	HtpasswdFilename = "lht_access.htpasswd" //nolint:gosec // G101: static filename constant, not a credential
	// RealmPrefix identifies OLS realm blocks managed by LiteHTTPD Access Lists.
	RealmPrefix = "lht_al_"

	IPModeOff   = "off"
	IPModeAllow = "allow"
	IPModeDeny  = "deny"

	DefaultMaxCacheSize = "200"
	DefaultCacheTimeout = "60"

	PresetPrivateRFC1918  = "private_rfc1918"
	PresetLoopback        = "loopback"
	PresetCloudflareIPv4  = "cloudflare_ipv4"
	PresetCloudflareIPv6  = "cloudflare_ipv6"
	maxRealmTitleLen      = 64
	maxAccessListNameLen  = 64
	maxDescriptionLen     = 256
	apiKeySecretByteCount = 32
)

var (
	// ErrValidation indicates malformed or rejected Access List input.
	ErrValidation = errors.New("validation error")
	// ErrNotFound indicates the requested Access List, user, or API key does not exist.
	ErrNotFound = errors.New("not found")
	// ErrConflict indicates a duplicate name, username, or ID conflict.
	ErrConflict = errors.New("conflict")
	// ErrReferenced indicates deletion was refused because one or more sites reference the list.
	ErrReferenced = errors.New("access list is referenced by sites")

	accessListIDRE = regexp.MustCompile(`^al_[a-f0-9]{12}$`)
	usernameRE     = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	siteNameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
	apiKeyIDRE     = regexp.MustCompile(`^lhtk_[a-f0-9]{8}$`)

	builtinPresets = map[string][]string{
		PresetPrivateRFC1918: {
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},
		PresetLoopback: {
			"127.0.0.0/8",
			"::1/128",
		},
		PresetCloudflareIPv4: {
			"173.245.48.0/20",
			"103.21.244.0/22",
			"103.22.200.0/22",
			"103.31.4.0/22",
			"141.101.64.0/18",
			"108.162.192.0/18",
			"190.93.240.0/20",
			"188.114.96.0/20",
			"197.234.240.0/22",
			"198.41.128.0/17",
			"162.158.0.0/15",
			"104.16.0.0/13",
			"104.24.0.0/14",
			"172.64.0.0/13",
			"131.0.72.0/22",
		},
		PresetCloudflareIPv6: {
			"2400:cb00::/32",
			"2606:4700::/32",
			"2803:f800::/32",
			"2405:b500::/32",
			"2405:8100::/32",
			"2a06:98c0::/29",
			"2c0f:f248::/32",
		},
	}

	orderedPresetNames = []string{
		PresetPrivateRFC1918,
		PresetLoopback,
		PresetCloudflareIPv4,
		PresetCloudflareIPv6,
	}
)

func validationf(format string, args ...any) error {
	all := make([]any, 0, len(args)+1)
	all = append(all, ErrValidation)
	all = append(all, args...)
	return fmt.Errorf("%w: "+format, all...)
}

// PresetNames returns the read-only list of built-in IP preset identifiers.
func PresetNames() []string {
	out := make([]string, len(orderedPresetNames))
	copy(out, orderedPresetNames)
	return out
}

// LookupPresetCIDRs returns a copy of the CIDR list for a built-in read-only preset.
func LookupPresetCIDRs(name string) ([]string, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	src, ok := builtinPresets[key]
	if !ok {
		return nil, false
	}
	out := make([]string, len(src))
	copy(out, src)
	return out, true
}

// BasicUser stores a Basic Auth principal with only its $6$ (or $apr1$) hash persisted.
type BasicUser struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash,omitempty"`
	Enabled      bool   `json:"enabled"`
	Note         string `json:"note,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
}

// APIKeyEntry stores a hashed API key principal suitable for HTTP Basic Auth.
type APIKeyEntry struct {
	ID        string `json:"id"`
	Label     string `json:"label,omitempty"`
	KeyHash   string `json:"key_hash,omitempty"`
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"created_at,omitempty"`
}

// CreatedAPIKey returns a newly generated API key's plaintext secret exactly once.
type CreatedAPIKey struct {
	Entry     APIKeyEntry `json:"entry"`
	Secret    string      `json:"secret"`
	BasicAuth string      `json:"basic_auth"`
}

// AccessList defines an OLS-native realm + accessControl gate template,
// with optional native Edge Auth (.htaccess EdgeApiKey / EdgeJwtVerify) support.
type AccessList struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	IPMode           string            `json:"ip_mode"`
	IPCIDRs          []string          `json:"ip_cidrs,omitempty"`
	Presets          []string          `json:"presets,omitempty"`
	BasicUsers       []BasicUser       `json:"basic_users,omitempty"`
	APIKeys          []APIKeyEntry     `json:"api_keys,omitempty"`
	PathPrefixes     []string          `json:"path_prefixes,omitempty"`
	AuthRealmTitle   string            `json:"auth_realm_title,omitempty"`
	EdgeAuthMode     string            `json:"edge_auth_mode,omitempty"`
	EdgeAPIKeyHeader string            `json:"edge_api_key_header,omitempty"`
	EdgeAPIKeys      []EdgeAPIKeyEntry `json:"edge_api_keys,omitempty"`
	EdgeJWT          *EdgeJWTConfig    `json:"edge_jwt,omitempty"`
	UpdatedAt        string            `json:"updated_at"`
}

// Sanitized returns a deep copy with all password, API key, and Edge API key hashes cleared.
func (a AccessList) Sanitized() AccessList {
	cp := a
	if a.IPCIDRs != nil {
		cp.IPCIDRs = append([]string(nil), a.IPCIDRs...)
	}
	if a.Presets != nil {
		cp.Presets = append([]string(nil), a.Presets...)
	}
	if a.PathPrefixes != nil {
		cp.PathPrefixes = append([]string(nil), a.PathPrefixes...)
	}
	if a.BasicUsers != nil {
		cp.BasicUsers = make([]BasicUser, len(a.BasicUsers))
		for i, u := range a.BasicUsers {
			u.PasswordHash = ""
			cp.BasicUsers[i] = u
		}
	}
	if a.APIKeys != nil {
		cp.APIKeys = make([]APIKeyEntry, len(a.APIKeys))
		for i, k := range a.APIKeys {
			k.KeyHash = ""
			cp.APIKeys[i] = k
		}
	}
	if a.EdgeAPIKeys != nil {
		cp.EdgeAPIKeys = make([]EdgeAPIKeyEntry, len(a.EdgeAPIKeys))
		for i, k := range a.EdgeAPIKeys {
			k.SHA256Hex = ""
			cp.EdgeAPIKeys[i] = k
		}
	}
	if a.EdgeJWT != nil {
		jwtCopy := *a.EdgeJWT
		jwtCopy.HasHS256Secret = jwtCopy.Mode == EdgeJWTModeHS256File && jwtCopy.HS256SecretFile != ""
		cp.EdgeJWT = &jwtCopy
	}
	return cp
}

// BasicUserInput carries plaintext credentials during creation/update only.
type BasicUserInput struct {
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Note     string `json:"note,omitempty"`
}

// CreateRequest defines inputs for creating a new Access List.
type CreateRequest struct {
	Name             string           `json:"name"`
	Description      string           `json:"description,omitempty"`
	IPMode           string           `json:"ip_mode,omitempty"`
	IPCIDRs          []string         `json:"ip_cidrs,omitempty"`
	Presets          []string         `json:"presets,omitempty"`
	BasicUsers       []BasicUserInput `json:"basic_users,omitempty"`
	APIKeyLabels     []string         `json:"api_key_labels,omitempty"`
	PathPrefixes     []string         `json:"path_prefixes,omitempty"`
	AuthRealmTitle   string           `json:"auth_realm_title,omitempty"`
	EdgeAuthMode     string           `json:"edge_auth_mode,omitempty"`
	EdgeAPIKeyHeader string           `json:"edge_api_key_header,omitempty"`
	EdgeJWT          *EdgeJWTConfig   `json:"edge_jwt,omitempty"`
}

// UpdateRequest defines inputs for updating an existing Access List.
// Nil slice fields preserve existing values; empty non-nil slices clear them.
// For BasicUsers, omitting Password preserves the existing user's stored hash.
type UpdateRequest struct {
	Name             *string          `json:"name,omitempty"`
	Description      *string          `json:"description,omitempty"`
	IPMode           *string          `json:"ip_mode,omitempty"`
	IPCIDRs          []string         `json:"ip_cidrs,omitempty"`
	Presets          []string         `json:"presets,omitempty"`
	BasicUsers       []BasicUserInput `json:"basic_users,omitempty"`
	PathPrefixes     []string         `json:"path_prefixes,omitempty"`
	AuthRealmTitle   *string          `json:"auth_realm_title,omitempty"`
	EdgeAuthMode     *string          `json:"edge_auth_mode,omitempty"`
	EdgeAPIKeyHeader *string          `json:"edge_api_key_header,omitempty"`
	EdgeJWT          *EdgeJWTConfig   `json:"edge_jwt,omitempty"`
}

type accessListStore struct {
	Lists []AccessList `json:"access_lists"`
}

// Manager persists Access Lists in state_dir/access_lists.json guarded by access_lists.lock.
// OnChange, when set, runs inside access_lists.lock after saving a mutation so callers can
// synchronize dependent sites while honoring access_lists.lock -> sites.lock -> olsconf.lock.
type Manager struct {
	Store    *store.Store
	OnChange func(ctx context.Context, list *AccessList) error
}

// ValidateID checks that id matches ^al_[a-f0-9]{12}$.
func ValidateID(id string) error {
	if !accessListIDRE.MatchString(id) {
		return validationf("invalid access list id %q", id)
	}
	return nil
}

// ValidateUsername ensures usernames are safe for htpasswd entries (no colons or whitespace).
func ValidateUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return validationf("invalid username %q (allowed: A-Z a-z 0-9 . _ @ -)", u)
	}
	return nil
}

// ValidateCIDROrIP parses and canonicalizes an IP address or CIDR block using net/netip.
func ValidateCIDROrIP(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", validationf("empty IP or CIDR entry")
	}
	if strings.ContainsRune(s, '/') {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", validationf("invalid CIDR %q: %w", raw, err)
		}
		if pfx.Addr().Zone() != "" {
			return "", validationf("scoped zone CIDR %q is not supported", raw)
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", validationf("invalid IP address %q: %w", raw, err)
	}
	if addr.Zone() != "" {
		return "", validationf("scoped zone IP %q is not supported", raw)
	}
	return addr.Unmap().String(), nil
}

// NormalizePathPrefixes validates and enforces trailing-slash boundary normalization
// (e.g. "/admin" -> "/admin/") so "/admin" never accidentally matches "/administrator".
func NormalizePathPrefixes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if raw == "" {
			return nil, validationf("path prefix must not be empty")
		}
		if !strings.HasPrefix(raw, "/") {
			return nil, validationf("path prefix %q must start with '/'", raw)
		}
		if strings.Contains(raw, "..") || strings.ContainsRune(raw, '\\') {
			return nil, validationf("path prefix %q must not contain '..' or backslash", raw)
		}
		for _, r := range raw {
			if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) || r == '{' || r == '}' || r == '#' || r == '?' {
				return nil, validationf("path prefix %q contains forbidden character", raw)
			}
		}
		if strings.Contains(raw, "//") {
			return nil, validationf("path prefix %q must not contain empty path segments '//'", raw)
		}
		for _, seg := range strings.Split(strings.Trim(raw, "/"), "/") {
			if seg == "." || seg == ".." {
				return nil, validationf("path prefix %q must not contain dot segments", raw)
			}
		}
		norm := raw
		if norm != "/" && !strings.HasSuffix(norm, "/") {
			norm += "/"
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out, nil
}

// HasAuth reports whether list has at least one enabled BasicUser or APIKeyEntry with a hash.
func HasAuth(list AccessList) bool {
	for _, u := range list.BasicUsers {
		if u.Enabled && u.PasswordHash != "" {
			return true
		}
	}
	for _, k := range list.APIKeys {
		if k.Enabled && k.KeyHash != "" {
			return true
		}
	}
	return false
}

// HasIPRules reports whether list enforces IP allow or deny filtering.
func HasIPRules(list AccessList) bool {
	mode := strings.ToLower(strings.TrimSpace(list.IPMode))
	if mode != IPModeAllow && mode != IPModeDeny {
		return false
	}
	return len(list.IPCIDRs) > 0 || len(list.Presets) > 0
}

// ExpandCIDRs expands built-in presets and explicit IPCIDRs into a validated, deduplicated slice.
func ExpandCIDRs(list AccessList) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) error {
		norm, err := ValidateCIDROrIP(raw)
		if err != nil {
			return err
		}
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
		return nil
	}
	for _, p := range list.Presets {
		cidrs, ok := LookupPresetCIDRs(p)
		if !ok {
			return nil, validationf("unknown IP preset %q", p)
		}
		for _, c := range cidrs {
			if err := add(c); err != nil {
				return nil, err
			}
		}
	}
	for _, c := range list.IPCIDRs {
		if err := add(c); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RenderHtpasswd formats all enabled BasicUsers and APIKeys as standard htpasswd lines.
func RenderHtpasswd(list AccessList) []byte {
	var b strings.Builder
	for _, u := range list.BasicUsers {
		if !u.Enabled || u.PasswordHash == "" {
			continue
		}
		if ValidateUsername(u.Username) != nil || strings.ContainsAny(u.PasswordHash, "\r\n\x00") {
			continue
		}
		b.WriteString(u.Username)
		b.WriteByte(':')
		b.WriteString(u.PasswordHash)
		b.WriteByte('\n')
	}
	for _, k := range list.APIKeys {
		if !k.Enabled || k.KeyHash == "" {
			continue
		}
		if !apiKeyIDRE.MatchString(k.ID) || strings.ContainsAny(k.KeyHash, "\r\n\x00") {
			continue
		}
		b.WriteString(k.ID)
		b.WriteByte(':')
		b.WriteString(k.KeyHash)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// BuildOLSConfig builds the managed OLS VHostRealm and AccessControl blocks for siteName.
// Returns nil realm when HasAuth(list) is false, and nil AccessControl when IPMode is "off".
func BuildOLSConfig(siteName string, list AccessList) (*olsconf.VHostRealm, *olsconf.AccessControl, error) {
	if !siteNameRE.MatchString(siteName) || strings.Contains(siteName, "..") {
		return nil, nil, validationf("invalid site name %q", siteName)
	}
	if err := ValidateID(list.ID); err != nil {
		return nil, nil, err
	}

	var realm *olsconf.VHostRealm
	if HasAuth(list) {
		realm = &olsconf.VHostRealm{
			Name:           RealmPrefix + list.ID,
			UserDBLocation: "$SERVER_ROOT/conf/vhosts/" + siteName + "/" + HtpasswdFilename,
			MaxCacheSize:   DefaultMaxCacheSize,
			CacheTimeout:   DefaultCacheTimeout,
		}
	}

	var ac *olsconf.AccessControl
	mode := strings.ToLower(strings.TrimSpace(list.IPMode))
	if mode == "" {
		mode = IPModeOff
	}
	switch mode {
	case IPModeOff:
	case IPModeAllow, IPModeDeny:
		cidrs, err := ExpandCIDRs(list)
		if err != nil {
			return nil, nil, err
		}
		if len(cidrs) == 0 {
			return nil, nil, validationf("ip_mode %q requires at least one CIDR/IP or preset", mode)
		}
		joined := strings.Join(cidrs, ", ")
		if mode == IPModeAllow {
			ac = &olsconf.AccessControl{
				Allow: joined,
				Deny:  "ALL",
			}
		} else {
			ac = &olsconf.AccessControl{
				Allow: "ALL",
				Deny:  joined,
			}
		}
	default:
		return nil, nil, validationf("invalid ip_mode %q (expected off, allow, or deny)", list.IPMode)
	}

	return realm, ac, nil
}

// List returns sanitized copies (hashes stripped) of all stored Access Lists.
func (m *Manager) List() ([]AccessList, error) {
	raw, err := m.loadRaw()
	if err != nil {
		return nil, err
	}
	out := make([]AccessList, len(raw))
	for i, al := range raw {
		out[i] = al.Sanitized()
	}
	return out, nil
}

// Get returns a sanitized copy (hashes stripped) of a single Access List.
func (m *Manager) Get(id string) (AccessList, error) {
	al, err := m.GetRaw(id)
	if err != nil {
		return AccessList{}, err
	}
	return al.Sanitized(), nil
}

// WithLock executes fn while holding access_lists.lock.
// Callers must honor the global lock order: access_lists.lock -> sites.lock -> olsconf.lock.
func (m *Manager) WithLock(ctx context.Context, fn func() error) error {
	return m.Store.LockFileWithContext(ctx, LockName, fn)
}

// GetRaw returns the persisted Access List including password/API-key hashes.
// Intended solely for internal OLS htpasswd rendering; never return directly over HTTP.
func (m *Manager) GetRaw(id string) (AccessList, error) {
	return m.GetRawLocked(id)
}

// GetRawLocked returns the persisted Access List including password/API-key hashes.
// Caller must already hold access_lists.lock (via WithLock).
func (m *Manager) GetRawLocked(id string) (AccessList, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, err
	}
	raw, err := m.loadRaw()
	if err != nil {
		return AccessList{}, err
	}
	for _, al := range raw {
		if al.ID == id {
			return al, nil
		}
	}
	return AccessList{}, ErrNotFound
}

// Create validates, hashes credentials with SHA-512 crypt ($6$), persists the new
// Access List, and returns a sanitized copy alongside one-time plaintext API keys.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (AccessList, []CreatedAPIKey, error) {
	var created AccessList
	var createdKeys []CreatedAPIKey

	err := m.Store.LockFileWithContext(ctx, LockName, func() error {
		lists, err := m.loadRaw()
		if err != nil {
			return err
		}
		al, keys, err := buildNewAccessList(req)
		if err != nil {
			return err
		}
		for _, existing := range lists {
			if strings.EqualFold(existing.Name, al.Name) {
				return fmt.Errorf("%w: access list named %q already exists", ErrConflict, al.Name)
			}
		}
		lists = append(lists, al)
		if err := m.saveRaw(lists); err != nil {
			return err
		}
		created = al.Sanitized()
		createdKeys = keys
		return nil
	})
	if err != nil {
		return AccessList{}, nil, err
	}
	return created, createdKeys, nil
}

// Update modifies an Access List under access_lists.lock and invokes OnChange (if set)
// to propagate updates to bound sites, rolling back access_lists.json if OnChange fails.
func (m *Manager) Update(ctx context.Context, id string, req UpdateRequest) (AccessList, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, err
	}
	var out AccessList
	err := m.Store.LockFileWithContext(ctx, LockName, func() error {
		lists, err := m.loadRaw()
		if err != nil {
			return err
		}
		idx := findIndex(lists, id)
		if idx < 0 {
			return ErrNotFound
		}
		prevLists := cloneLists(lists)
		prev := lists[idx]
		updated, err := applyUpdate(prev, req)
		if err != nil {
			return err
		}
		if err := ensureNotDegradedToOpen(prev, updated); err != nil {
			return err
		}
		for i, existing := range lists {
			if i != idx && strings.EqualFold(existing.Name, updated.Name) {
				return fmt.Errorf("%w: access list named %q already exists", ErrConflict, updated.Name)
			}
		}
		lists[idx] = updated
		if err := m.saveRaw(lists); err != nil {
			return err
		}
		if m.OnChange != nil {
			cp := updated
			if serr := m.OnChange(ctx, &cp); serr != nil {
				if rbErr := m.saveRaw(prevLists); rbErr != nil {
					return fmt.Errorf("sync access list %s: %w (rollback failed: %w)", id, serr, rbErr)
				}
				return fmt.Errorf("sync access list %s: %w", id, serr)
			}
		}
		out = updated.Sanitized()
		return nil
	})
	if err != nil {
		return AccessList{}, err
	}
	return out, nil
}

// Delete removes an Access List. It refuses deletion when referencedSites is non-empty
// unless force is true.
func (m *Manager) Delete(ctx context.Context, id string, referencedSites []string, force bool) error {
	if err := ValidateID(id); err != nil {
		return err
	}
	return m.WithLock(ctx, func() error {
		return m.DeleteLocked(id, referencedSites, force)
	})
}

// DeleteLocked removes an Access List while the caller already holds access_lists.lock
// (via WithLock). It refuses deletion when referencedSites is non-empty unless force is true.
func (m *Manager) DeleteLocked(id string, referencedSites []string, force bool) error {
	if err := ValidateID(id); err != nil {
		return err
	}
	if len(referencedSites) > 0 && !force {
		return fmt.Errorf("%w: %s is used by [%s]", ErrReferenced, id, strings.Join(referencedSites, ", "))
	}
	lists, err := m.loadRaw()
	if err != nil {
		return err
	}
	idx := findIndex(lists, id)
	if idx < 0 {
		return ErrNotFound
	}
	lists = append(lists[:idx], lists[idx+1:]...)
	return m.saveRaw(lists)
}

// AddBasicUser adds or updates a Basic Auth user (hashing the password with SHA-512 crypt).
func (m *Manager) AddBasicUser(ctx context.Context, id string, in BasicUserInput) (AccessList, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, err
	}
	return m.mutateAndSync(ctx, id, func(al *AccessList) error {
		username := strings.TrimSpace(in.Username)
		if err := ValidateUsername(username); err != nil {
			return err
		}
		if err := validateTextField("user note", in.Note, maxDescriptionLen); err != nil {
			return err
		}
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		existingIdx := -1
		for i, u := range al.BasicUsers {
			if u.Username == username {
				existingIdx = i
				break
			}
		}
		if existingIdx < 0 && in.Password == "" {
			return validationf("password is required for new user %q", username)
		}
		hash := ""
		if existingIdx >= 0 {
			hash = al.BasicUsers[existingIdx].PasswordHash
		}
		if in.Password != "" {
			var herr error
			hash, herr = HashPassword(in.Password)
			if herr != nil {
				return herr
			}
		}
		entry := BasicUser{
			Username:     username,
			PasswordHash: hash,
			Enabled:      enabled,
			Note:         strings.TrimSpace(in.Note),
			CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		}
		if existingIdx >= 0 {
			if al.BasicUsers[existingIdx].CreatedAt != "" {
				entry.CreatedAt = al.BasicUsers[existingIdx].CreatedAt
			}
			al.BasicUsers[existingIdx] = entry
		} else {
			al.BasicUsers = append(al.BasicUsers, entry)
		}
		return nil
	})
}

// RemoveBasicUser removes a Basic Auth user from an Access List.
func (m *Manager) RemoveBasicUser(ctx context.Context, id, username string) (AccessList, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, err
	}
	return m.mutateAndSync(ctx, id, func(al *AccessList) error {
		kept := make([]BasicUser, 0, len(al.BasicUsers))
		removed := false
		for _, u := range al.BasicUsers {
			if u.Username == username {
				removed = true
				continue
			}
			kept = append(kept, u)
		}
		if !removed {
			return ErrNotFound
		}
		al.BasicUsers = kept
		return nil
	})
}

// CreateAPIKey generates a new lhtk_<8hex> API key with 32 bytes of entropy,
// stores only its $6$ SHA-512 crypt hash, and returns the plaintext secret once.
func (m *Manager) CreateAPIKey(ctx context.Context, id, label string) (AccessList, CreatedAPIKey, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, CreatedAPIKey{}, err
	}
	if err := validateTextField("api key label", label, maxAccessListNameLen); err != nil {
		return AccessList{}, CreatedAPIKey{}, err
	}
	var created CreatedAPIKey
	updated, err := m.mutateAndSync(ctx, id, func(al *AccessList) error {
		var cerr error
		created, cerr = generateAPIKey(strings.TrimSpace(label))
		if cerr != nil {
			return cerr
		}
		al.APIKeys = append(al.APIKeys, created.Entry)
		return nil
	})
	if err != nil {
		return AccessList{}, CreatedAPIKey{}, err
	}
	created.Entry.KeyHash = ""
	return updated, created, nil
}

// RevokeAPIKey removes an API key entry by key ID and syncs dependent sites.
func (m *Manager) RevokeAPIKey(ctx context.Context, id, keyID string) (AccessList, error) {
	if err := ValidateID(id); err != nil {
		return AccessList{}, err
	}
	return m.mutateAndSync(ctx, id, func(al *AccessList) error {
		kept := make([]APIKeyEntry, 0, len(al.APIKeys))
		removed := false
		for _, k := range al.APIKeys {
			if k.ID == keyID {
				removed = true
				continue
			}
			kept = append(kept, k)
		}
		if !removed {
			return ErrNotFound
		}
		al.APIKeys = kept
		return nil
	})
}

func (m *Manager) mutateAndSync(ctx context.Context, id string, fn func(al *AccessList) error) (AccessList, error) {
	var out AccessList
	err := m.Store.LockFileWithContext(ctx, LockName, func() error {
		lists, err := m.loadRaw()
		if err != nil {
			return err
		}
		idx := findIndex(lists, id)
		if idx < 0 {
			return ErrNotFound
		}
		prev := cloneLists(lists)
		prevTarget := lists[idx]
		target := cloneAccessList(prevTarget)
		if err := fn(&target); err != nil {
			return err
		}
		if err := validateAccessList(&target); err != nil {
			return err
		}
		if err := ensureNotDegradedToOpen(prevTarget, target); err != nil {
			return err
		}
		target.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		lists[idx] = target
		if err := m.saveRaw(lists); err != nil {
			return err
		}
		if m.OnChange != nil {
			cp := target
			if serr := m.OnChange(ctx, &cp); serr != nil {
				if rbErr := m.saveRaw(prev); rbErr != nil {
					return fmt.Errorf("sync access list %s: %w (rollback failed: %w)", id, serr, rbErr)
				}
				return fmt.Errorf("sync access list %s: %w", id, serr)
			}
		}
		out = target.Sanitized()
		return nil
	})
	if err != nil {
		return AccessList{}, err
	}
	return out, nil
}

func buildNewAccessList(req CreateRequest) (AccessList, []CreatedAPIKey, error) {
	id, err := newAccessListID()
	if err != nil {
		return AccessList{}, nil, err
	}
	ipMode := strings.ToLower(strings.TrimSpace(req.IPMode))
	if ipMode == "" {
		ipMode = IPModeOff
	}
	users, err := buildBasicUsers(nil, req.BasicUsers)
	if err != nil {
		return AccessList{}, nil, err
	}
	keys := make([]APIKeyEntry, 0, len(req.APIKeyLabels))
	created := make([]CreatedAPIKey, 0, len(req.APIKeyLabels))
	for _, lbl := range req.APIKeyLabels {
		if verr := validateTextField("api key label", lbl, maxAccessListNameLen); verr != nil {
			return AccessList{}, nil, verr
		}
		ck, kerr := generateAPIKey(strings.TrimSpace(lbl))
		if kerr != nil {
			return AccessList{}, nil, kerr
		}
		keys = append(keys, ck.Entry)
		ck.Entry.KeyHash = ""
		created = append(created, ck)
	}
	al := AccessList{
		ID:               id,
		Name:             strings.TrimSpace(req.Name),
		Description:      strings.TrimSpace(req.Description),
		IPMode:           ipMode,
		IPCIDRs:          req.IPCIDRs,
		Presets:          req.Presets,
		BasicUsers:       users,
		APIKeys:          keys,
		PathPrefixes:     req.PathPrefixes,
		AuthRealmTitle:   strings.TrimSpace(req.AuthRealmTitle),
		EdgeAuthMode:     req.EdgeAuthMode,
		EdgeAPIKeyHeader: req.EdgeAPIKeyHeader,
		EdgeJWT:          cloneEdgeJWT(req.EdgeJWT),
		UpdatedAt:        time.Now().UTC().Format(time.RFC3339),
	}
	if err := validateAccessList(&al); err != nil {
		return AccessList{}, nil, err
	}
	return al, created, nil
}

func applyUpdate(cur AccessList, req UpdateRequest) (AccessList, error) {
	next := cloneAccessList(cur)
	if req.Name != nil {
		next.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		next.Description = strings.TrimSpace(*req.Description)
	}
	if req.IPMode != nil {
		mode := strings.ToLower(strings.TrimSpace(*req.IPMode))
		if mode == "" {
			mode = IPModeOff
		}
		next.IPMode = mode
	}
	if req.IPCIDRs != nil {
		next.IPCIDRs = append([]string(nil), req.IPCIDRs...)
	}
	if req.Presets != nil {
		next.Presets = append([]string(nil), req.Presets...)
	}
	if req.BasicUsers != nil {
		users, err := buildBasicUsers(cur.BasicUsers, req.BasicUsers)
		if err != nil {
			return AccessList{}, err
		}
		next.BasicUsers = users
	}
	if req.PathPrefixes != nil {
		next.PathPrefixes = append([]string(nil), req.PathPrefixes...)
	}
	if req.AuthRealmTitle != nil {
		next.AuthRealmTitle = strings.TrimSpace(*req.AuthRealmTitle)
	}
	if req.EdgeAuthMode != nil {
		next.EdgeAuthMode = normalizeEdgeAuthMode(*req.EdgeAuthMode)
	}
	if req.EdgeAPIKeyHeader != nil {
		next.EdgeAPIKeyHeader = *req.EdgeAPIKeyHeader
	}
	if req.EdgeJWT != nil {
		if !req.EdgeJWT.Enabled && strings.TrimSpace(req.EdgeJWT.Mode) == "" {
			next.EdgeJWT = nil
		} else {
			next.EdgeJWT = cloneEdgeJWT(req.EdgeJWT)
		}
	}
	if err := validateAccessList(&next); err != nil {
		return AccessList{}, err
	}
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return next, nil
}

func buildBasicUsers(existing []BasicUser, inputs []BasicUserInput) ([]BasicUser, error) {
	prevByName := make(map[string]BasicUser, len(existing))
	for _, u := range existing {
		prevByName[u.Username] = u
	}
	seen := make(map[string]bool, len(inputs))
	out := make([]BasicUser, 0, len(inputs))
	now := time.Now().UTC().Format(time.RFC3339)
	for _, in := range inputs {
		username := strings.TrimSpace(in.Username)
		if err := ValidateUsername(username); err != nil {
			return nil, err
		}
		if seen[username] {
			return nil, validationf("duplicate basic user %q", username)
		}
		seen[username] = true
		if err := validateTextField("user note", in.Note, maxDescriptionLen); err != nil {
			return nil, err
		}
		enabled := true
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		prev, existed := prevByName[username]
		hash := prev.PasswordHash
		createdAt := prev.CreatedAt
		if !existed || createdAt == "" {
			createdAt = now
		}
		if in.Password != "" {
			var herr error
			hash, herr = HashPassword(in.Password)
			if herr != nil {
				return nil, herr
			}
		} else if hash == "" {
			return nil, validationf("password is required for basic user %q", username)
		}
		out = append(out, BasicUser{
			Username:     username,
			PasswordHash: hash,
			Enabled:      enabled,
			Note:         strings.TrimSpace(in.Note),
			CreatedAt:    createdAt,
		})
	}
	return out, nil
}

func validateAccessList(al *AccessList) error {
	if err := ValidateID(al.ID); err != nil {
		return err
	}
	if al.Name == "" {
		return validationf("access list name is required")
	}
	if err := validateTextField("name", al.Name, maxAccessListNameLen); err != nil {
		return err
	}
	if err := validateTextField("description", al.Description, maxDescriptionLen); err != nil {
		return err
	}
	if err := ValidateRealmTitle(al.AuthRealmTitle); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(al.IPMode))
	if mode == "" {
		mode = IPModeOff
	}
	if mode != IPModeOff && mode != IPModeAllow && mode != IPModeDeny {
		return validationf("invalid ip_mode %q (expected off, allow, or deny)", al.IPMode)
	}
	al.IPMode = mode

	normPresets := make([]string, 0, len(al.Presets))
	seenPreset := make(map[string]bool, len(al.Presets))
	for _, p := range al.Presets {
		key := strings.ToLower(strings.TrimSpace(p))
		if _, ok := builtinPresets[key]; !ok {
			return validationf("unknown IP preset %q", p)
		}
		if !seenPreset[key] {
			seenPreset[key] = true
			normPresets = append(normPresets, key)
		}
	}
	if len(normPresets) == 0 {
		al.Presets = nil
	} else {
		al.Presets = normPresets
	}

	normCIDRs := make([]string, 0, len(al.IPCIDRs))
	seenCIDR := make(map[string]bool, len(al.IPCIDRs))
	for _, c := range al.IPCIDRs {
		norm, err := ValidateCIDROrIP(c)
		if err != nil {
			return err
		}
		if !seenCIDR[norm] {
			seenCIDR[norm] = true
			normCIDRs = append(normCIDRs, norm)
		}
	}
	if len(normCIDRs) == 0 {
		al.IPCIDRs = nil
	} else {
		al.IPCIDRs = normCIDRs
	}

	if al.IPMode != IPModeOff && len(al.IPCIDRs) == 0 && len(al.Presets) == 0 {
		return validationf("ip_mode %q requires at least one CIDR/IP or preset", al.IPMode)
	}

	prefixes, err := NormalizePathPrefixes(al.PathPrefixes)
	if err != nil {
		return err
	}
	al.PathPrefixes = prefixes
	if err := validateEdgeAuthFields(al); err != nil {
		return err
	}
	return nil
}

func ensureNotDegradedToOpen(prev, next AccessList) error {
	prevProtected := HasAuth(prev) || HasEdgeAuth(prev)
	nextProtected := HasAuth(next) || HasEdgeAuth(next) || HasIPRules(next)
	if prevProtected && !nextProtected {
		return fmt.Errorf("%w: cannot remove the last enabled credential while ip_mode is %q and no IP rules are configured; unbind sites or configure IP rules or another credential first", ErrConflict, next.IPMode)
	}
	return nil
}

func validateTextField(label, val string, maxLen int) error {
	if len(val) > maxLen {
		return validationf("%s exceeds max length %d", label, maxLen)
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return validationf("%s contains forbidden control character", label)
		}
	}
	return nil
}

// ValidateRealmTitle checks that an OLS authName realm title stays within bounds
// and contains no control characters or OLS config delimiters.
func ValidateRealmTitle(title string) error {
	if title == "" {
		return nil
	}
	if err := validateTextField("auth_realm_title", title, maxRealmTitleLen); err != nil {
		return err
	}
	if strings.ContainsAny(title, `"{}#\`) {
		return validationf("auth_realm_title contains forbidden config delimiter")
	}
	return nil
}

func newAccessListID() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate access list id: %w", err)
	}
	return "al_" + hex.EncodeToString(b[:]), nil
}

func generateAPIKey(label string) (CreatedAPIKey, error) {
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return CreatedAPIKey{}, fmt.Errorf("generate api key id: %w", err)
	}
	keyID := "lhtk_" + hex.EncodeToString(idBytes[:])

	var secretBytes [apiKeySecretByteCount]byte
	if _, err := rand.Read(secretBytes[:]); err != nil {
		return CreatedAPIKey{}, fmt.Errorf("generate api key secret: %w", err)
	}
	secret := base64.RawURLEncoding.EncodeToString(secretBytes[:])
	hash, err := HashPassword(secret)
	if err != nil {
		return CreatedAPIKey{}, err
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(keyID+":"+secret))
	return CreatedAPIKey{
		Entry: APIKeyEntry{
			ID:        keyID,
			Label:     label,
			KeyHash:   hash,
			Enabled:   true,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
		},
		Secret:    secret,
		BasicAuth: basic,
	}, nil
}

func (m *Manager) loadRaw() ([]AccessList, error) {
	var ds accessListStore
	if err := m.Store.ReadJSON(StoreFile, &ds); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []AccessList{}, nil
		}
		return nil, err
	}
	if ds.Lists == nil {
		return []AccessList{}, nil
	}
	return ds.Lists, nil
}

func (m *Manager) saveRaw(lists []AccessList) error {
	if lists == nil {
		lists = []AccessList{}
	}
	return m.Store.WriteJSON(StoreFile, accessListStore{Lists: lists})
}

func findIndex(lists []AccessList, id string) int {
	for i := range lists {
		if lists[i].ID == id {
			return i
		}
	}
	return -1
}

func cloneAccessList(a AccessList) AccessList {
	cp := a
	if a.IPCIDRs != nil {
		cp.IPCIDRs = append([]string(nil), a.IPCIDRs...)
	}
	if a.Presets != nil {
		cp.Presets = append([]string(nil), a.Presets...)
	}
	if a.PathPrefixes != nil {
		cp.PathPrefixes = append([]string(nil), a.PathPrefixes...)
	}
	if a.BasicUsers != nil {
		cp.BasicUsers = append([]BasicUser(nil), a.BasicUsers...)
	}
	if a.APIKeys != nil {
		cp.APIKeys = append([]APIKeyEntry(nil), a.APIKeys...)
	}
	if a.EdgeAPIKeys != nil {
		cp.EdgeAPIKeys = append([]EdgeAPIKeyEntry(nil), a.EdgeAPIKeys...)
	}
	cp.EdgeJWT = cloneEdgeJWT(a.EdgeJWT)
	return cp
}

func cloneLists(in []AccessList) []AccessList {
	out := make([]AccessList, len(in))
	for i, al := range in {
		out[i] = cloneAccessList(al)
	}
	return out
}
