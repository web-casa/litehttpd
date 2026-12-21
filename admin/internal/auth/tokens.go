package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

// API authorization scopes. ScopeAdmin implies all other scopes.
const (
	ScopeRead         = "read"
	ScopeDiagRead     = "diag:read"
	ScopeProxyWrite   = "proxy:write"
	ScopeCertWrite    = "cert:write"
	ScopeDefenseWrite = "defense:write"
	ScopeAdmin        = "admin"
)

// Principal kinds carried in authenticated request contexts.
const (
	PrincipalKindSession = "session"
	PrincipalKindToken   = "token"
)

const (
	apiTokensFile           = "api_tokens.json" //nolint:gosec // G101: relative state filename, not a credential
	apiTokensLock           = "api_tokens.lock" //nolint:gosec // G101: relative lock filename, not a credential
	apiTokenPrefix          = "lht_"
	apiTokenIDBytes         = 4
	apiTokenIDHexLen        = apiTokenIDBytes * 2
	apiTokenBodyBytes       = 32
	apiTokenBodyLen         = 43
	apiTokenTotalLen        = len(apiTokenPrefix) + apiTokenIDHexLen + 1 + apiTokenBodyLen
	MaxActiveAPITokens      = 64
	DefaultAPITokenTTL      = 90 * 24 * time.Hour
	MaxAPITokenTTL          = 365 * 24 * time.Hour
	tokenUsageFlushEvery    = 5 * time.Minute
	expiredRevokedRetention = 30 * 24 * time.Hour
	maxTokenNameRunes       = 64
)

var (
	ErrInvalidToken     = errors.New("invalid API token")
	ErrTokenExpired     = errors.New("API token expired")
	ErrTokenRevoked     = errors.New("API token revoked")
	ErrRateLimited      = errors.New("rate limit exceeded")
	ErrTooManyTokens    = errors.New("maximum number of active API tokens reached")
	ErrInvalidTokenName = errors.New("token name must be 1 to 64 printable characters")
	ErrInvalidTokenTTL  = errors.New("token TTL must be non-negative and at most 365 days")

	knownScopes = map[string]bool{
		ScopeRead:         true,
		ScopeDiagRead:     true,
		ScopeProxyWrite:   true,
		ScopeCertWrite:    true,
		ScopeDefenseWrite: true,
		ScopeAdmin:        true,
	}

	dummyTokenDigest = strings.Repeat("0", 64)
)

// TokenRateLimitError wraps ErrRateLimited with the authenticated Principal
// so callers can attribute per-token throttling accurately in audit logs.
type TokenRateLimitError struct {
	Principal Principal
}

func (e *TokenRateLimitError) Error() string {
	return ErrRateLimited.Error()
}

func (e *TokenRateLimitError) Unwrap() error {
	return ErrRateLimited
}

// Principal identifies an authenticated caller (browser session or API token).
type Principal struct {
	Kind          string   `json:"kind"`
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	Role          string   `json:"role,omitempty"`
	SiteScopeMode string   `json:"site_scope_mode,omitempty"`
	AllowedSites  []string `json:"allowed_sites,omitempty"`
	TOTPEnabled   bool     `json:"totp_enabled,omitempty"`
	SessionID     string   `json:"session_id,omitempty"`
	UserGen       uint64   `json:"user_gen,omitempty"`
	CSRFToken     string   `json:"-"`
}

// IsSiteRestricted reports whether the principal is restricted to a site subset.
func (p Principal) IsSiteRestricted() bool {
	return p.SiteScopeMode == SiteScopeRestricted && !p.HasScope(ScopeAdmin)
}

// CanAccessSite reports whether the principal may access siteName.
// Empty AllowedSites with SiteScopeRestricted grants access to zero sites.
func (p Principal) CanAccessSite(siteName string) bool {
	if p.HasScope(ScopeAdmin) {
		return true
	}
	switch p.SiteScopeMode {
	case SiteScopeAll:
		return true
	case SiteScopeRestricted:
		target := strings.ToLower(strings.TrimSpace(siteName))
		if target == "" {
			return false
		}
		for _, allowed := range p.AllowedSites {
			if strings.ToLower(strings.TrimSpace(allowed)) == target {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// IsSession reports whether the principal represents a cookie session.
func (p Principal) IsSession() bool {
	return p.Kind == PrincipalKindSession
}

// IsToken reports whether the principal represents a bearer API token.
func (p Principal) IsToken() bool {
	return p.Kind == PrincipalKindToken
}

// HasScope reports whether the principal grants scope. ScopeAdmin implies all scopes.
func (p Principal) HasScope(scope string) bool {
	if scope == "" {
		return false
	}
	for _, s := range p.Scopes {
		if s == ScopeAdmin || s == scope {
			return true
		}
	}
	return false
}

// AuditActor returns the stable actor string written to audit logs.
func (p Principal) AuditActor() string {
	if p.IsSession() {
		return p.Name
	}
	return fmt.Sprintf("token:%s:%s", p.ID, p.Name)
}

// SessionPrincipal converts a validated browser Session into an authoritative
// Principal using the live RBAC fields hydrated from users.json.
// Empty or unknown roles fail closed with zero scopes.
func SessionPrincipal(s Session) Principal {
	return Principal{
		Kind:          PrincipalKindSession,
		ID:            s.Username,
		Name:          s.Username,
		Scopes:        RoleScopes(s.Role),
		Role:          s.Role,
		SiteScopeMode: s.SiteScopeMode,
		AllowedSites:  copyStringSlice(s.AllowedSites),
		TOTPEnabled:   s.TOTPEnabled,
		SessionID:     s.ID,
		UserGen:       s.UserGen,
		CSRFToken:     s.CSRFToken,
	}
}

// AllScopes returns a fresh sorted slice of all valid scope names.
func AllScopes() []string {
	out := make([]string, 0, len(knownScopes))
	for s := range knownScopes {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ValidateScopes trims, deduplicates, sorts, and validates requested scopes.
func ValidateScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("at least one scope is required")
	}
	seen := make(map[string]bool, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		s := strings.TrimSpace(raw)
		if s == "" || !knownScopes[s] {
			return nil, fmt.Errorf("unknown scope %q", raw)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

type apiTokenRecord struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	HashSHA256 string   `json:"hash_sha256"`
	CreatedAt  string   `json:"created_at"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
	RevokedAt  string   `json:"revoked_at,omitempty"`
	Revoked    bool     `json:"revoked"`
}

type apiTokensStore struct {
	Tokens []apiTokenRecord `json:"tokens"`
}

// APITokenView exposes non-sensitive metadata for a persisted API token.
type APITokenView struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
	RevokedAt  string   `json:"revoked_at,omitempty"`
	Revoked    bool     `json:"revoked"`
}

func recordToView(rec apiTokenRecord) APITokenView {
	scopes := make([]string, len(rec.Scopes))
	copy(scopes, rec.Scopes)
	return APITokenView{
		ID:         rec.ID,
		Name:       rec.Name,
		Prefix:     "lht_" + rec.ID,
		Scopes:     scopes,
		CreatedAt:  rec.CreatedAt,
		ExpiresAt:  rec.ExpiresAt,
		LastUsedAt: rec.LastUsedAt,
		RevokedAt:  rec.RevokedAt,
		Revoked:    rec.Revoked,
	}
}

func validateTokenName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	count := utf8.RuneCountInString(trimmed)
	if count == 0 || count > maxTokenNameRunes {
		return "", ErrInvalidTokenName
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return "", ErrInvalidTokenName
		}
	}
	return trimmed, nil
}

func parseBearerFormat(value string) (id string, ok bool) {
	if len(value) != apiTokenTotalLen || !strings.HasPrefix(value, apiTokenPrefix) {
		return "", false
	}
	id = value[len(apiTokenPrefix) : len(apiTokenPrefix)+apiTokenIDHexLen]
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	sepIdx := len(apiTokenPrefix) + apiTokenIDHexLen
	if value[sepIdx] != '_' {
		return "", false
	}
	body := value[sepIdx+1:]
	decoded, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(decoded) != apiTokenBodyBytes {
		return "", false
	}
	return id, true
}

func generateTokenID(existing map[string]bool) (string, error) {
	var raw [apiTokenIDBytes]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		id := hex.EncodeToString(raw[:])
		if !existing[id] {
			return id, nil
		}
	}
	return "", errors.New("failed to allocate unique API token ID")
}

// CreateAPIToken creates a new scoped API token, persists only its SHA-256 digest,
// and returns the public metadata view alongside the one-time plaintext value.
func (m *Manager) CreateAPIToken(name string, scopes []string, ttl time.Duration) (APITokenView, string, error) {
	cleanName, err := validateTokenName(name)
	if err != nil {
		return APITokenView{}, "", err
	}
	normScopes, err := ValidateScopes(scopes)
	if err != nil {
		return APITokenView{}, "", err
	}
	if ttl < 0 || ttl > MaxAPITokenTTL {
		return APITokenView{}, "", ErrInvalidTokenTTL
	}
	if ttl == 0 {
		ttl = DefaultAPITokenTTL
	}

	var view APITokenView
	var issuedValue string
	err = m.store.LockFile(apiTokensLock, func() error {
		var ts apiTokensStore
		if rerr := m.store.ReadJSON(apiTokensFile, &ts); rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
			return rerr
		}
		now := m.nowFn()
		active := 0
		kept := make([]apiTokenRecord, 0, len(ts.Tokens)+1)
		existing := make(map[string]bool, len(ts.Tokens))
		for _, rec := range ts.Tokens {
			if shouldPruneTokenRecord(rec, now) {
				continue
			}
			existing[rec.ID] = true
			kept = append(kept, rec)
			expired, _ := isTokenExpired(rec, now)
			if !rec.Revoked && !expired {
				active++
			}
		}
		if active >= MaxActiveAPITokens {
			return ErrTooManyTokens
		}
		id, gerr := generateTokenID(existing)
		if gerr != nil {
			return gerr
		}
		var bodyBytes [apiTokenBodyBytes]byte
		if _, rerr := rand.Read(bodyBytes[:]); rerr != nil {
			return rerr
		}
		issuedValue = apiTokenPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(bodyBytes[:])
		rec := apiTokenRecord{
			ID:         id,
			Name:       cleanName,
			Scopes:     normScopes,
			HashSHA256: store.SHA256Hex([]byte(issuedValue)),
			CreatedAt:  now.Format(time.RFC3339),
			ExpiresAt:  now.Add(ttl).Format(time.RFC3339),
		}
		kept = append(kept, rec)
		ts.Tokens = kept
		if werr := m.store.WriteJSON(apiTokensFile, ts); werr != nil {
			issuedValue = ""
			return werr
		}
		view = recordToView(rec)
		return nil
	})
	if err != nil {
		return APITokenView{}, "", err
	}
	return view, issuedValue, nil
}

// ListAPITokens returns all persisted API token metadata with buffered LastUsedAt
// timestamps merged in memory. Token digests are never returned.
func (m *Manager) ListAPITokens() ([]APITokenView, error) {
	var ts apiTokensStore
	if err := m.store.ReadJSON(apiTokensFile, &ts); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []APITokenView{}, nil
		}
		return nil, err
	}
	m.tokenMu.Lock()
	pending := make(map[string]time.Time, len(m.tokenLastUsed))
	for id, usedAt := range m.tokenLastUsed {
		pending[id] = usedAt
	}
	m.tokenMu.Unlock()

	out := make([]APITokenView, 0, len(ts.Tokens))
	for _, rec := range ts.Tokens {
		view := recordToView(rec)
		if memTS, ok := pending[rec.ID]; ok {
			if view.LastUsedAt == "" {
				view.LastUsedAt = memTS.UTC().Format(time.RFC3339)
			} else if diskTS, perr := time.Parse(time.RFC3339, view.LastUsedAt); perr != nil || memTS.After(diskTS) {
				view.LastUsedAt = memTS.UTC().Format(time.RFC3339)
			}
		}
		out = append(out, view)
	}
	return out, nil
}

// RevokeAPIToken marks the token identified by id as revoked under api_tokens.lock.
func (m *Manager) RevokeAPIToken(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return store.ErrNotFound
	}
	return m.store.LockFile(apiTokensLock, func() error {
		var ts apiTokensStore
		if err := m.store.ReadJSON(apiTokensFile, &ts); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return store.ErrNotFound
			}
			return err
		}
		for i := range ts.Tokens {
			if ts.Tokens[i].ID == id {
				if !ts.Tokens[i].Revoked {
					ts.Tokens[i].Revoked = true
					ts.Tokens[i].RevokedAt = m.nowFn().Format(time.RFC3339)
					return m.store.WriteJSON(apiTokensFile, ts)
				}
				return nil
			}
		}
		return store.ErrNotFound
	})
}

func isTokenExpired(rec apiTokenRecord, now time.Time) (expired bool, exp time.Time) {
	if rec.ExpiresAt == "" {
		return false, time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339, rec.ExpiresAt)
	if err != nil {
		return true, time.Time{}
	}
	return !parsed.After(now), parsed
}

func shouldPruneTokenRecord(rec apiTokenRecord, now time.Time) bool {
	if rec.Revoked {
		if rec.RevokedAt != "" {
			if revokedAt, err := time.Parse(time.RFC3339, rec.RevokedAt); err == nil && now.Sub(revokedAt) > expiredRevokedRetention {
				return true
			}
		}
		return false
	}
	expired, exp := isTokenExpired(rec, now)
	return expired && !exp.IsZero() && now.Sub(exp) > expiredRevokedRetention
}

// ValidateBearerNoQuota verifies bearer token format, digest, revocation, and
// expiry without consuming apiLimiter or authLimiter quota (used on SSE ticks).
func (m *Manager) ValidateBearerNoQuota(bearerValue string) (Principal, error) {
	return m.validateBearerToken(bearerValue, m.nowFn())
}

func (m *Manager) validateBearerToken(bearerValue string, now time.Time) (Principal, error) {
	id, ok := parseBearerFormat(bearerValue)
	if !ok {
		return Principal{}, ErrInvalidToken
	}
	candidateDigest := store.SHA256Hex([]byte(bearerValue))

	m.tokenMu.Lock()
	rerr := m.refreshTokensCacheLocked()
	rec, found := m.tokensCache[id]
	m.tokenMu.Unlock()
	if rerr != nil {
		return Principal{}, ErrInvalidToken
	}

	if !found {
		_ = subtle.ConstantTimeCompare([]byte(candidateDigest), []byte(dummyTokenDigest))
		return Principal{}, ErrInvalidToken
	}
	if subtle.ConstantTimeCompare([]byte(candidateDigest), []byte(rec.HashSHA256)) != 1 {
		return Principal{}, ErrInvalidToken
	}
	if rec.Revoked {
		return Principal{}, ErrTokenRevoked
	}
	if expired, _ := isTokenExpired(rec, now); expired {
		return Principal{}, ErrTokenExpired
	}
	scopes := make([]string, len(rec.Scopes))
	copy(scopes, rec.Scopes)
	return Principal{
		Kind:          PrincipalKindToken,
		ID:            rec.ID,
		Name:          rec.Name,
		Scopes:        scopes,
		SiteScopeMode: SiteScopeAll,
	}, nil
}

// AuthenticateBearer validates a bearer API token in constant time, enforces per-IP
// auth failure rate limiting and per-token API rate limiting, and records throttled
// LastUsedAt timestamps in memory without holding any file lock.
func (m *Manager) AuthenticateBearer(bearerValue, remoteIP string) (Principal, error) {
	now := m.nowFn()
	if m.authLimiter.IsLimited(remoteIP, now) {
		return Principal{}, ErrRateLimited
	}
	failAuth := func(sentinel error) (Principal, error) {
		if !m.authLimiter.Allow(remoteIP, now) {
			return Principal{}, ErrRateLimited
		}
		return Principal{}, sentinel
	}

	principal, err := m.validateBearerToken(bearerValue, now)
	if err != nil {
		return failAuth(err)
	}
	if !m.apiLimiter.Allow("token:"+principal.ID, now) {
		return Principal{}, &TokenRateLimitError{Principal: principal}
	}

	m.tokenMu.Lock()
	if m.tokenLastUsed == nil {
		m.tokenLastUsed = make(map[string]time.Time)
	}
	m.tokenLastUsed[principal.ID] = now
	m.tokenMu.Unlock()

	return principal, nil
}

// FlushTokenUsage persists buffered LastUsedAt timestamps to api_tokens.json at most
// once every 5 minutes using a non-blocking guard.
func (m *Manager) FlushTokenUsage() error {
	now := m.nowFn()
	m.tokenMu.Lock()
	if len(m.tokenLastUsed) == 0 || m.tokenFlushing {
		m.tokenMu.Unlock()
		return nil
	}
	if !m.tokenLastFlush.IsZero() && now.Sub(m.tokenLastFlush) < tokenUsageFlushEvery {
		m.tokenMu.Unlock()
		return nil
	}
	pending := m.tokenLastUsed
	m.tokenLastUsed = make(map[string]time.Time)
	m.tokenFlushing = true
	m.tokenMu.Unlock()

	err := m.store.LockFile(apiTokensLock, func() error {
		var ts apiTokensStore
		if rerr := m.store.ReadJSON(apiTokensFile, &ts); rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return nil
			}
			return rerr
		}
		changed := false
		for i := range ts.Tokens {
			usedAt, ok := pending[ts.Tokens[i].ID]
			if !ok {
				continue
			}
			usedUTC := usedAt.UTC().Truncate(time.Second)
			if ts.Tokens[i].LastUsedAt != "" {
				if prev, perr := time.Parse(time.RFC3339, ts.Tokens[i].LastUsedAt); perr == nil && !usedUTC.After(prev) {
					continue
				}
			}
			ts.Tokens[i].LastUsedAt = usedUTC.Format(time.RFC3339)
			changed = true
		}
		if !changed {
			return nil
		}
		return m.store.WriteJSON(apiTokensFile, ts)
	})

	m.tokenMu.Lock()
	m.tokenFlushing = false
	if err != nil {
		if m.tokenLastUsed == nil {
			m.tokenLastUsed = make(map[string]time.Time)
		}
		for id, usedAt := range pending {
			if cur, ok := m.tokenLastUsed[id]; !ok || usedAt.After(cur) {
				m.tokenLastUsed[id] = usedAt
			}
		}
	} else {
		m.tokenLastFlush = now
	}
	m.tokenMu.Unlock()
	return err
}

func (m *Manager) refreshTokensCacheLocked() error {
	info, err := os.Stat(m.store.Path(apiTokensFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			m.tokensExists = false
			m.tokensCache = nil
			m.tokensLoaded = true
			m.tokensErr = nil
			m.tokensModTime = time.Time{}
			m.tokensSize = 0
			m.tokensIno = 0
			m.tokensDev = 0
			return nil
		}
		m.tokensExists = false
		m.tokensCache = nil
		m.tokensLoaded = false
		m.tokensErr = err
		m.tokensModTime = time.Time{}
		m.tokensSize = 0
		m.tokensIno = 0
		m.tokensDev = 0
		return err
	}
	var ino, dev uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = uint64(st.Ino) //nolint:unconvert // cross-platform: Stat_t.Ino/Dev width differs on darwin/arm64
		dev = uint64(st.Dev) //nolint:unconvert // cross-platform: Stat_t.Dev is int32 on darwin/arm64
	}
	if m.tokensLoaded && m.tokensExists && m.tokensErr == nil &&
		info.ModTime().Equal(m.tokensModTime) &&
		info.Size() == m.tokensSize &&
		ino == m.tokensIno &&
		dev == m.tokensDev {
		return nil
	}
	var ts apiTokensStore
	if rerr := m.store.ReadJSON(apiTokensFile, &ts); rerr != nil {
		if errors.Is(rerr, store.ErrNotFound) {
			m.tokensExists = false
			m.tokensCache = nil
			m.tokensLoaded = true
			m.tokensErr = nil
			m.tokensModTime = time.Time{}
			m.tokensSize = 0
			m.tokensIno = 0
			m.tokensDev = 0
			return nil
		}
		m.tokensExists = false
		m.tokensCache = nil
		m.tokensLoaded = false
		m.tokensErr = rerr
		m.tokensModTime = time.Time{}
		m.tokensSize = 0
		m.tokensIno = 0
		m.tokensDev = 0
		return rerr
	}
	cache := make(map[string]apiTokenRecord, len(ts.Tokens))
	for _, rec := range ts.Tokens {
		cache[rec.ID] = rec
	}
	m.tokensCache = cache
	m.tokensExists = true
	m.tokensLoaded = true
	m.tokensErr = nil
	m.tokensModTime = info.ModTime()
	m.tokensSize = info.Size()
	m.tokensIno = ino
	m.tokensDev = dev
	return nil
}
