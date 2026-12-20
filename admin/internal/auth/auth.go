// Package auth implements persistent Setup Token lifecycle, PBKDF2-SHA256
// password hashing with concurrency limiting, sessions, CSRF protection,
// IP allowlisting, and bounded per-IP sliding-window rate limiting.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	PBKDF2Iterations  = 600000
	PBKDF2KeyLen      = 32
	PBKDF2SaltLen     = 16
	MaxPBKDF2InFlight = 4

	SetupTokenBytes    = 32
	SetupTTL           = 30 * time.Minute
	SetupMaxFailures   = 10
	SessionCookieName  = "litehttpd_admin_session"
	SessionIdleTTL     = 24 * time.Hour
	SessionAbsoluteTTL = 7 * 24 * time.Hour
	MaxSessions        = 256
	MaxRateLimitKeys   = 4096

	usersFile    = "users.json"
	setupFile    = "setup.json"
	sessionsFile = "sessions.json"
	setupLock    = "setup.lock"
)

var (
	ErrSetupLocked     = errors.New("setup token is locked after too many failed attempts; run 'litehttpd-admin reset-setup'")
	ErrSetupExpired    = errors.New("setup token has expired; run 'litehttpd-admin reset-setup'")
	ErrSetupConsumed   = errors.New("setup has already been completed")
	ErrSetupInvalid    = errors.New("invalid setup token")
	ErrInvalidCreds    = errors.New("invalid username or password")
	ErrAuthBusy        = errors.New("authentication service busy; try again")
	ErrWeakPassword    = errors.New("password must be between 12 and 256 characters")
	ErrInvalidUsername = errors.New("username must match ^[a-zA-Z0-9._-]{3,32}$")
	ErrNoSession       = errors.New("authentication required")
	ErrBadCSRF         = errors.New("invalid or missing CSRF token")

	usernameRE = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
)

// SetupState persists the one-time setup token across daemon restarts.
type SetupState struct {
	Token          string `json:"token"`
	CreatedAt      string `json:"created_at"`
	ExpiresAt      string `json:"expires_at"`
	FailedAttempts int    `json:"failed_attempts"`
	Locked         bool   `json:"locked"`
	Consumed       bool   `json:"consumed"`
}

// SetupStatus is a safe public summary of setup state (never exposes token!).
type SetupStatus struct {
	NeedsSetup     bool   `json:"needs_setup"`
	Locked         bool   `json:"locked"`
	Expired        bool   `json:"expired"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	FailedAttempts int    `json:"failed_attempts"`
}

// UserRecord represents a stored admin account.
type UserRecord struct {
	Username    string `json:"username"`
	SaltHex     string `json:"salt_hex"`
	HashHex     string `json:"hash_hex"`
	Iterations  int    `json:"iterations"`
	CredVersion uint64 `json:"cred_version"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

type usersStore struct {
	Users map[string]UserRecord `json:"users"`
}

// Session represents an authenticated panel session.
type Session struct {
	Username    string    `json:"username"`
	CSRFToken   string    `json:"csrf_token"`
	CredVersion uint64    `json:"cred_version"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeen    time.Time `json:"last_seen"`
	ExpiresAt   time.Time `json:"expires_at"`
	RemoteIP    string    `json:"remote_ip,omitempty"`
}

type sessionsStore struct {
	Sessions map[string]Session `json:"sessions"` // keyed by hex(SHA256(rawSessionID))
}

// Manager coordinates setup tokens, PBKDF2 accounts, sessions, and defense checks.
type Manager struct {
	store       *store.Store
	pbkdf2Sem   chan struct{}
	pbkdf2Calls atomic.Int64
	dummySalt   []byte
	dummyHash   []byte
	nowFn       func() time.Time

	sessMu       sync.Mutex
	sessions     map[string]Session
	lastFlush    time.Time
	usersLoaded  bool
	usersExists  bool
	usersCache   map[string]UserRecord
	usersModTime time.Time
	usersSize    int64
	usersIno     uint64
	usersDev     uint64

	tokenMu        sync.Mutex
	tokenLastUsed  map[string]time.Time
	tokenLastFlush time.Time
	tokenFlushing  bool
	tokensLoaded   bool
	tokensExists   bool
	tokensCache    map[string]apiTokenRecord
	tokensModTime  time.Time
	tokensSize     int64
	tokensIno      uint64
	tokensDev      uint64

	policyMu  sync.RWMutex
	allowlist []netip.Prefix
	prefix    string

	authLimiter *RateLimiter
	apiLimiter  *RateLimiter
}

// NewManager initializes auth state and loads persisted sessions.
func NewManager(st *store.Store, allowlist []netip.Prefix, secretPrefix string) (*Manager, error) {
	dummySalt := make([]byte, PBKDF2SaltLen)
	dummyHash, err := pbkdf2.Key(sha256.New, "dummy-timing-guard", dummySalt, PBKDF2Iterations, PBKDF2KeyLen)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		store:         st,
		pbkdf2Sem:     make(chan struct{}, MaxPBKDF2InFlight),
		dummySalt:     dummySalt,
		dummyHash:     dummyHash,
		nowFn:         func() time.Time { return time.Now().UTC() },
		sessions:      make(map[string]Session),
		tokenLastUsed: make(map[string]time.Time),
		allowlist:     append([]netip.Prefix(nil), allowlist...),
		prefix:        secretPrefix,
		authLimiter:   NewRateLimiter(10, time.Minute, MaxRateLimitKeys),
		apiLimiter:    NewRateLimiter(120, time.Minute, MaxRateLimitKeys),
	}
	_ = m.loadSessionsLocked() //nolint:errcheck // missing/corrupt session cache starts empty
	return m, nil
}

// UpdatePolicy hot-updates IP allowlist and secret prefix.
func (m *Manager) UpdatePolicy(allowlist []netip.Prefix, secretPrefix string) {
	m.policyMu.Lock()
	m.allowlist = append([]netip.Prefix(nil), allowlist...)
	m.prefix = secretPrefix
	m.policyMu.Unlock()
}

// SecretPrefix returns the active hidden path prefix.
func (m *Manager) SecretPrefix() string {
	m.policyMu.RLock()
	defer m.policyMu.RUnlock()
	return m.prefix
}

// HasUsers reports whether at least one admin account exists in users.json.
func (m *Manager) HasUsers() (bool, error) {
	return m.hasUsers()
}

// EnsureSetupToken ensures setup.json exists when no users exist yet.
// Existing unexpired/locked/expired tokens are preserved across restarts!
// If users.json already has users, setup is always reported consumed even if
// a crash left an unconsumed setup.json behind.
func (m *Manager) EnsureSetupToken() (SetupState, error) {
	var out SetupState
	err := m.store.LockFile(setupLock, func() error {
		hasUsers, err := m.hasUsers()
		if err != nil {
			return err
		}
		if hasUsers {
			out = SetupState{Consumed: true}
			var cur SetupState
			if rerr := m.store.ReadJSON(setupFile, &cur); rerr == nil && cur.Consumed && cur.Token == "" {
				return nil
			}
			return m.store.WriteJSON(setupFile, out)
		}
		var cur SetupState
		err = m.store.ReadJSON(setupFile, &cur)
		if err == nil && cur.Token != "" {
			out = cur
			return nil
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		out, err = m.generateSetupState()
		if err != nil {
			return err
		}
		return m.store.WriteJSON(setupFile, out)
	})
	return out, err
}

// ResetSetup clears lockout and regenerates a fresh 32-byte setup token with 30m UTC expiry.
func (m *Manager) ResetSetup() (SetupState, error) {
	var out SetupState
	err := m.store.LockFile(setupLock, func() error {
		var err error
		out, err = m.generateSetupState()
		if err != nil {
			return err
		}
		return m.store.WriteJSON(setupFile, out)
	})
	return out, err
}

// ReadSetupState reads the persisted setup state (for CLI setup-token display).
func (m *Manager) ReadSetupState() (SetupState, error) {
	var st SetupState
	err := m.store.ReadJSON(setupFile, &st)
	return st, err
}

// SetupStatus returns non-sensitive status for the setup wizard UI.
func (m *Manager) SetupStatus() (SetupStatus, error) {
	hasUsers, err := m.hasUsers()
	if err != nil {
		return SetupStatus{}, err
	}
	if hasUsers {
		return SetupStatus{NeedsSetup: false}, nil
	}
	var st SetupState
	err = m.store.ReadJSON(setupFile, &st)
	if errors.Is(err, store.ErrNotFound) {
		return SetupStatus{NeedsSetup: true, Expired: true}, nil
	}
	if err != nil {
		return SetupStatus{}, err
	}
	expired := false
	if st.ExpiresAt != "" {
		if exp, perr := time.Parse(time.RFC3339, st.ExpiresAt); perr == nil && m.nowFn().After(exp) {
			expired = true
		}
	}
	return SetupStatus{
		NeedsSetup:     !st.Consumed,
		Locked:         st.Locked,
		Expired:        expired,
		ExpiresAt:      st.ExpiresAt,
		FailedAttempts: st.FailedAttempts,
	}, nil
}

// ConsumeSetup atomically validates the token (constant-time), creates the admin user,
// and marks the token consumed. Never called with URL query parameters!
// Password hashing (600k PBKDF2) runs ONLY after setup.lock is acquired and the token matches.
func (m *Manager) ConsumeSetup(token, username, password string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validatePassword(password); err != nil {
		return err
	}

	return m.store.LockFile(setupLock, func() error {
		hasUsers, err := m.hasUsers()
		if err != nil {
			return err
		}
		if hasUsers {
			return ErrSetupConsumed
		}
		var st SetupState
		if rerr := m.store.ReadJSON(setupFile, &st); rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return ErrSetupExpired
			}
			return rerr
		}
		if st.Consumed {
			return ErrSetupConsumed
		}
		if st.Locked {
			return ErrSetupLocked
		}
		exp, err := time.Parse(time.RFC3339, st.ExpiresAt)
		if err != nil || m.nowFn().After(exp) {
			return ErrSetupExpired
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(st.Token)) != 1 {
			st.FailedAttempts++
			if st.FailedAttempts >= SetupMaxFailures {
				st.Locked = true
			}
			if werr := m.store.WriteJSON(setupFile, st); werr != nil {
				return fmt.Errorf("persist setup failure state: %w", werr)
			}
			if st.Locked {
				return ErrSetupLocked
			}
			return ErrSetupInvalid
		}

		// Token verified: now compute PBKDF2-SHA256 hash.
		userRec, err := m.hashPassword(username, password)
		if err != nil {
			return err
		}
		userRec.CredVersion = 1

		var us usersStore
		if err := m.store.ReadJSON(usersFile, &us); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			us.Users = make(map[string]UserRecord)
		}
		if us.Users == nil {
			us.Users = make(map[string]UserRecord)
		}
		us.Users[username] = userRec
		if err := m.store.WriteJSON(usersFile, us); err != nil {
			return err
		}

		st.Consumed = true
		st.Token = ""
		return m.store.WriteJSON(setupFile, st)
	})
}

// Authenticate verifies username & password using constant-time PBKDF2-SHA256
// guarded by a concurrency semaphore of size MaxPBKDF2InFlight.
func (m *Manager) Authenticate(username, password string) error {
	username = strings.TrimSpace(username)
	if err := m.acquirePBKDF2(); err != nil {
		return err
	}
	defer m.releasePBKDF2()

	var us usersStore
	if err := m.store.ReadJSON(usersFile, &us); err != nil {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // dummy KDF for timing equalization
		return ErrInvalidCreds
	}
	rec, ok := us.Users[username]
	if !ok {
		_, _ = pbkdf2.Key(sha256.New, password, m.dummySalt, PBKDF2Iterations, PBKDF2KeyLen) //nolint:errcheck // dummy KDF for timing equalization
		return ErrInvalidCreds
	}
	salt, err1 := hex.DecodeString(rec.SaltHex)
	want, err2 := hex.DecodeString(rec.HashHex)
	iters := rec.Iterations
	if err1 != nil || err2 != nil || iters < 100000 || len(want) != PBKDF2KeyLen {
		return ErrInvalidCreds
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iters, PBKDF2KeyLen)
	if err != nil {
		return ErrInvalidCreds
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrInvalidCreds
	}
	return nil
}

// SetPassword creates or resets a user's password (used by CLI reset-password and API).
func (m *Manager) SetPassword(username, newPassword string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	rec, err := m.hashPassword(username, newPassword)
	if err != nil {
		return err
	}
	err = m.store.LockFile(setupLock, func() error {
		var us usersStore
		if rerr := m.store.ReadJSON(usersFile, &us); rerr != nil {
			if !errors.Is(rerr, store.ErrNotFound) {
				return rerr
			}
			us.Users = make(map[string]UserRecord)
		}
		if us.Users == nil {
			us.Users = make(map[string]UserRecord)
		}
		if prev, ok := us.Users[username]; ok {
			if prev.CreatedAt != "" {
				rec.CreatedAt = prev.CreatedAt
			}
			nextVer := prev.CredVersion
			if nextVer == 0 {
				nextVer = 1
			}
			rec.CredVersion = nextVer + 1
		} else {
			rec.CredVersion = 1
		}
		us.Users[username] = rec
		return m.store.WriteJSON(usersFile, us)
	})
	if err != nil {
		return err
	}
	m.RevokeUserSessions(username)
	return nil
}

// ListUsernames returns configured admin usernames (no secrets).
func (m *Manager) ListUsernames() ([]string, error) {
	var us usersStore
	if err := m.store.ReadJSON(usersFile, &us); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(us.Users))
	for k := range us.Users {
		out = append(out, k)
	}
	return out, nil
}

// CreateSession creates a 32-byte random session ID and CSRF token and returns raw sessionID + Session.
func (m *Manager) CreateSession(username, remoteIP string) (string, Session, error) {
	var sidBytes [32]byte
	if _, err := rand.Read(sidBytes[:]); err != nil {
		return "", Session{}, err
	}
	var csrfBytes [32]byte
	if _, err := rand.Read(csrfBytes[:]); err != nil {
		return "", Session{}, err
	}
	rawID := base64.RawURLEncoding.EncodeToString(sidBytes[:])
	now := m.nowFn()
	sess := Session{
		Username:  username,
		CSRFToken: hex.EncodeToString(csrfBytes[:]),
		CreatedAt: now,
		LastSeen:  now,
		ExpiresAt: now.Add(SessionAbsoluteTTL),
		RemoteIP:  remoteIP,
	}
	key := hashSessionID(rawID)

	m.sessMu.Lock()
	m.refreshUsersCacheLocked()
	if u, ok := m.usersCache[username]; ok {
		sess.CredVersion = u.CredVersion
	}
	m.pruneSessionsLocked(now)
	if len(m.sessions) >= MaxSessions {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range m.sessions {
			if oldestKey == "" || v.LastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.LastSeen
			}
		}
		delete(m.sessions, oldestKey)
	}
	m.sessions[key] = sess
	err := m.persistSessionsLocked(now)
	m.sessMu.Unlock()
	if err != nil {
		return "", Session{}, err
	}
	return rawID, sess, nil
}

// GetSession validates the session cookie, idle/absolute TTLs, and cross-process
// credential version (revoking immediately if CLI reset-password updated users.json).
func (m *Manager) GetSession(r *http.Request) (string, Session, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return "", Session{}, ErrNoSession
	}
	key := hashSessionID(c.Value)
	now := m.nowFn()

	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	sess, ok := m.sessions[key]
	if !ok {
		return "", Session{}, ErrNoSession
	}
	if !m.sessionValidLocked(key, sess, now) {
		return "", Session{}, ErrNoSession
	}
	sess.LastSeen = now
	m.sessions[key] = sess
	if now.Sub(m.lastFlush) > 5*time.Minute {
		_ = m.persistSessionsLocked(now) //nolint:errcheck // best-effort session cache flush
	}
	return key, sess, nil
}

// ValidateSession verifies the session cookie, TTLs, and cross-process credential
// version without extending idle LastSeen (ideal for SSE keepalive ticks).
func (m *Manager) ValidateSession(r *http.Request) (Session, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return Session{}, ErrNoSession
	}
	key := hashSessionID(c.Value)
	now := m.nowFn()

	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	sess, ok := m.sessions[key]
	if !ok {
		return Session{}, ErrNoSession
	}
	if !m.sessionValidLocked(key, sess, now) {
		return Session{}, ErrNoSession
	}
	return sess, nil
}

func (m *Manager) sessionValidLocked(key string, sess Session, now time.Time) bool {
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > SessionIdleTTL {
		delete(m.sessions, key)
		_ = m.persistSessionsLocked(now) //nolint:errcheck // best-effort session cache flush
		return false
	}
	m.refreshUsersCacheLocked()
	if m.usersExists {
		u, ok := m.usersCache[sess.Username]
		if !ok || sess.CredVersion != u.CredVersion {
			delete(m.sessions, key)
			_ = m.persistSessionsLocked(now) //nolint:errcheck // best-effort session cache flush
			return false
		}
	}
	return true
}

func (m *Manager) refreshUsersCacheLocked() {
	info, err := os.Stat(m.store.Path(usersFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			m.usersExists = false
			m.usersCache = nil
			m.usersLoaded = true
			m.usersModTime = time.Time{}
			m.usersSize = 0
			m.usersIno = 0
			m.usersDev = 0
		}
		return
	}
	var ino, dev uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = uint64(st.Ino) //nolint:unconvert // cross-platform: Stat_t.Ino/Dev width differs on darwin/arm64
		dev = uint64(st.Dev) //nolint:unconvert // cross-platform: Stat_t.Dev is int32 on darwin/arm64
	}
	if m.usersLoaded && m.usersExists &&
		info.ModTime().Equal(m.usersModTime) &&
		info.Size() == m.usersSize &&
		ino == m.usersIno &&
		dev == m.usersDev {
		return
	}
	var us usersStore
	if rerr := m.store.ReadJSON(usersFile, &us); rerr != nil {
		return
	}
	m.usersCache = us.Users
	m.usersExists = true
	m.usersLoaded = true
	m.usersModTime = info.ModTime()
	m.usersSize = info.Size()
	m.usersIno = ino
	m.usersDev = dev
}

// VerifyCSRF checks X-CSRF-Token in constant time against the session CSRF token.
func VerifyCSRF(r *http.Request, sess Session) error {
	hdr := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
	if hdr == "" || subtle.ConstantTimeCompare([]byte(hdr), []byte(sess.CSRFToken)) != 1 {
		return ErrBadCSRF
	}
	return nil
}

// RevokeSession removes a single session by cookie.
func (m *Manager) RevokeSession(r *http.Request) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return
	}
	key := hashSessionID(c.Value)
	m.sessMu.Lock()
	delete(m.sessions, key)
	_ = m.persistSessionsLocked(m.nowFn()) //nolint:errcheck // best-effort session cache flush
	m.sessMu.Unlock()
}

// RevokeUserSessions invalidates all active sessions belonging to username.
func (m *Manager) RevokeUserSessions(username string) {
	m.sessMu.Lock()
	for k, v := range m.sessions {
		if v.Username == username {
			delete(m.sessions, k)
		}
	}
	_ = m.persistSessionsLocked(m.nowFn()) //nolint:errcheck // best-effort session cache flush
	m.sessMu.Unlock()
}

// SetSessionCookie writes a hardened HttpOnly; Secure; SameSite=Strict cookie.
func SetSessionCookie(w http.ResponseWriter, rawID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    rawID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(SessionAbsoluteTTL.Seconds()),
	})
}

// ClearSessionCookie expires the session cookie.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// AllowRemoteIP verifies r.RemoteAddr against the configured IP/CIDR allowlist.
// Never trusts X-Forwarded-For to prevent IP spoofing!
func (m *Manager) AllowRemoteIP(r *http.Request) bool {
	m.policyMu.RLock()
	list := m.allowlist
	m.policyMu.RUnlock()
	if len(list) == 0 {
		return true
	}
	ipStr := RemoteIP(r)
	if ipStr == "unix" {
		return true
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range list {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// AllowAuthRequest applies strict rate limiting to login/setup endpoints.
func (m *Manager) AllowAuthRequest(ip string) bool {
	return m.authLimiter.Allow(ip, m.nowFn())
}

// AllowAPIRequest applies general API rate limiting.
func (m *Manager) AllowAPIRequest(ip string) bool {
	return m.apiLimiter.Allow(ip, m.nowFn())
}

// RemoteIP extracts the TCP peer IP (ignoring spoofable forwarded headers).
func RemoteIP(r *http.Request) string {
	ra := strings.TrimSpace(r.RemoteAddr)
	if ra == "" || ra == "@" {
		return "unix"
	}
	host, _, err := net.SplitHostPort(ra)
	if err != nil {
		if addr, perr := netip.ParseAddr(ra); perr == nil {
			return addr.Unmap().String()
		}
		return ra
	}
	if addr, perr := netip.ParseAddr(host); perr == nil {
		return addr.Unmap().String()
	}
	return host
}

func (m *Manager) acquirePBKDF2() error {
	select {
	case m.pbkdf2Sem <- struct{}{}:
		return nil
	case <-time.After(2 * time.Second):
		return ErrAuthBusy
	}
}

func (m *Manager) releasePBKDF2() {
	<-m.pbkdf2Sem
}

func (m *Manager) hashPassword(username, password string) (UserRecord, error) {
	if err := m.acquirePBKDF2(); err != nil {
		return UserRecord{}, err
	}
	defer m.releasePBKDF2()
	m.pbkdf2Calls.Add(1)

	salt := make([]byte, PBKDF2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return UserRecord{}, err
	}
	derived, err := pbkdf2.Key(sha256.New, password, salt, PBKDF2Iterations, PBKDF2KeyLen)
	if err != nil {
		return UserRecord{}, err
	}
	nowStr := m.nowFn().Format(time.RFC3339)
	return UserRecord{
		Username:   username,
		SaltHex:    hex.EncodeToString(salt),
		HashHex:    hex.EncodeToString(derived),
		Iterations: PBKDF2Iterations,
		CreatedAt:  nowStr,
		UpdatedAt:  nowStr,
	}, nil
}

func (m *Manager) generateSetupState() (SetupState, error) {
	var raw [SetupTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return SetupState{}, err
	}
	now := m.nowFn()
	return SetupState{
		Token:          base64.RawURLEncoding.EncodeToString(raw[:]),
		CreatedAt:      now.Format(time.RFC3339),
		ExpiresAt:      now.Add(SetupTTL).Format(time.RFC3339),
		FailedAttempts: 0,
		Locked:         false,
		Consumed:       false,
	}, nil
}

func (m *Manager) hasUsers() (bool, error) {
	var us usersStore
	if err := m.store.ReadJSON(usersFile, &us); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return len(us.Users) > 0, nil
}

func (m *Manager) loadSessionsLocked() error {
	var ss sessionsStore
	if err := m.store.ReadJSON(sessionsFile, &ss); err != nil {
		return err
	}
	if ss.Sessions != nil {
		m.sessions = ss.Sessions
		m.pruneSessionsLocked(m.nowFn())
	}
	return nil
}

func (m *Manager) pruneSessionsLocked(now time.Time) {
	for k, v := range m.sessions {
		if now.After(v.ExpiresAt) || now.Sub(v.LastSeen) > SessionIdleTTL {
			delete(m.sessions, k)
		}
	}
}

func (m *Manager) persistSessionsLocked(now time.Time) error {
	m.lastFlush = now
	return m.store.WriteJSON(sessionsFile, sessionsStore{Sessions: m.sessions})
}

func hashSessionID(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func validateUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return ErrInvalidUsername
	}
	return nil
}

func validatePassword(p string) error {
	if len(p) < 12 || len(p) > 256 {
		return ErrWeakPassword
	}
	return nil
}

// RateLimiter implements a bounded per-key sliding-window rate limiter with LRU eviction.
type RateLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxKeys int
	entries map[string]*rlEntry
	order   []string
}

type rlEntry struct {
	stamps []time.Time
}

// NewRateLimiter constructs a bounded sliding-window rate limiter.
func NewRateLimiter(limit int, window time.Duration, maxKeys int) *RateLimiter {
	if limit <= 0 {
		limit = 10
	}
	if maxKeys <= 0 {
		maxKeys = 1024
	}
	return &RateLimiter{
		limit:   limit,
		window:  window,
		maxKeys: maxKeys,
		entries: make(map[string]*rlEntry),
	}
}

// Allow reports whether key may proceed at timestamp now.
func (rl *RateLimiter) Allow(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	cutoff := now.Add(-rl.window)
	ent, ok := rl.entries[key]
	if !ok {
		if len(rl.entries) >= rl.maxKeys {
			evict := rl.order[0]
			rl.order = rl.order[1:]
			delete(rl.entries, evict)
		}
		ent = &rlEntry{}
		rl.entries[key] = ent
		rl.order = append(rl.order, key)
	} else {
		// Move key to back (MRU).
		for i, k := range rl.order {
			if k == key {
				copy(rl.order[i:], rl.order[i+1:])
				rl.order[len(rl.order)-1] = key
				break
			}
		}
	}

	keep := ent.stamps[:0]
	for _, ts := range ent.stamps {
		if ts.After(cutoff) {
			keep = append(keep, ts)
		}
	}
	ent.stamps = keep
	if len(ent.stamps) >= rl.limit {
		return false
	}
	ent.stamps = append(ent.stamps, now)
	return true
}

// IsLimited reports whether key has already reached its limit within the window
// without consuming a slot or mutating limiter state.
func (rl *RateLimiter) IsLimited(key string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	ent, ok := rl.entries[key]
	if !ok {
		return false
	}
	cutoff := now.Add(-rl.window)
	active := 0
	for _, ts := range ent.stamps {
		if ts.After(cutoff) {
			active++
		}
	}
	return active >= rl.limit
}

// FormatFingerprint returns a readable uppercase SHA-256 fingerprint string.
func FormatFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
