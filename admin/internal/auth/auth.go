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

	"github.com/web-casa/litehttpd/admin/internal/secrets"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	PBKDF2Iterations        = 600000
	PBKDF2KeyLen            = 32
	PBKDF2SaltLen           = 16
	MaxPBKDF2InFlight       = 4
	MaxLoginPBKDF2InFlight  = 3
	MaxAuthOpPBKDF2InFlight = 2

	SetupTokenBytes    = 32
	SetupTTL           = 30 * time.Minute
	SetupMaxFailures   = 10
	SessionCookieName  = "litehttpd_admin_session"
	SessionIdleTTL     = 24 * time.Hour
	SessionAbsoluteTTL = 7 * 24 * time.Hour
	MaxSessions        = 256
	MaxSessionsPerUser = 16
	MaxRateLimitKeys   = 4096

	loginBackoffThreshold = 5
	loginBackoffBase      = 2 * time.Second
	loginBackoffMax       = 5 * time.Minute

	usersFile    = "users.json"
	setupFile    = "setup.json"
	sessionsFile = "sessions.json"
	setupLock    = "setup.lock"
	sessionsLock = "sessions.lock"
)

var (
	ErrSetupLocked         = errors.New("setup token is locked after too many failed attempts; run 'litehttpd-admin reset-setup'")
	ErrSetupExpired        = errors.New("setup token has expired; run 'litehttpd-admin reset-setup'")
	ErrSetupConsumed       = errors.New("setup has already been completed")
	ErrSetupInvalid        = errors.New("invalid setup token")
	ErrInvalidCreds        = errors.New("invalid username or password")
	ErrAuthBusy            = errors.New("authentication service busy; try again")
	ErrWeakPassword        = errors.New("password must be between 12 and 256 characters")
	ErrInvalidUsername     = errors.New("username must match ^[a-zA-Z0-9._-]{3,32}$")
	ErrNoSession           = errors.New("authentication required")
	ErrBadCSRF             = errors.New("invalid or missing CSRF token")
	ErrSessionLimitReached = errors.New("maximum number of active sessions reached")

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

// UserRecord represents a stored panel account (Schema v2).
type UserRecord struct {
	Username           string             `json:"username"`
	UserGen            uint64             `json:"user_gen"`
	SaltHex            string             `json:"salt_hex"`
	HashHex            string             `json:"hash_hex"`
	Iterations         int                `json:"iterations"`
	CredVersion        uint64             `json:"cred_version"`
	Role               string             `json:"role"`
	Enabled            bool               `json:"enabled"`
	SiteScopeMode      string             `json:"site_scope_mode"`
	AllowedSites       []string           `json:"allowed_sites,omitempty"`
	TOTPEnabled        bool               `json:"totp_enabled"`
	TOTPLastStep       int64              `json:"totp_last_step,omitempty"`
	RecoveryCodeHashes []RecoveryCodeHash `json:"recovery_code_hashes,omitempty"`
	LastLoginAt        string             `json:"last_login_at,omitempty"`
	CreatedAt          string             `json:"created_at"`
	UpdatedAt          string             `json:"updated_at"`
}

type usersStore struct {
	SchemaVersion int                   `json:"schema_version"`
	NextUserGen   uint64                `json:"next_user_gen"`
	Users         map[string]UserRecord `json:"users"`
}

// Session represents an authenticated panel session.
// RBAC and MFA fields are hydrated live from authoritative usersCache on read.
type Session struct {
	ID          string    `json:"id,omitempty"`
	Username    string    `json:"username"`
	CSRFToken   string    `json:"csrf_token"`
	CredVersion uint64    `json:"cred_version"`
	UserGen     uint64    `json:"user_gen,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeen    time.Time `json:"last_seen"`
	ExpiresAt   time.Time `json:"expires_at"`
	RemoteIP    string    `json:"remote_ip,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	AuthMethod  string    `json:"auth_method,omitempty"`

	Role          string   `json:"-"`
	SiteScopeMode string   `json:"-"`
	AllowedSites  []string `json:"-"`
	TOTPEnabled   bool     `json:"-"`
}

type sessionsStore struct {
	Sessions map[string]Session `json:"sessions"` // keyed by hex(SHA256(rawSessionID))
}

// Manager coordinates setup tokens, PBKDF2 accounts, TOTP MFA, sessions, and defense checks.
//
// Global lock order (never invert):
//
//	setup.lock -> auth_totp.lock -> auth_totp_key.lock -> sessMu -> sessions.lock
//
// mfaMu is strictly a leaf lock.
type loginBackoffEntry struct {
	failures int
	until    time.Time
}

type Manager struct {
	store           *store.Store
	totpBox         *secrets.SealedStore
	loginPBKDF2Sem  chan struct{}
	authOpPBKDF2Sem chan struct{}
	pbkdf2Calls     atomic.Int64
	dummySalt       []byte
	dummyHash       []byte
	nowFn           func() time.Time
	writeUsersFn    func(usersStore) error
	writeSessionsFn func(sessionsStore) error

	sessMu          sync.Mutex
	sessions        map[string]Session
	lastFlush       time.Time
	sessionsLoaded  bool
	sessionsExists  bool
	sessionsErr     error
	sessionsModTime time.Time
	sessionsSize    int64
	sessionsIno     uint64
	sessionsDev     uint64
	usersLoaded     bool
	usersExists     bool
	usersSeen       bool
	usersErr        error
	usersCache      map[string]UserRecord
	usersModTime    time.Time
	usersSize       int64
	usersIno        uint64
	usersDev        uint64

	mfaMu         sync.Mutex
	pendingTOTP   map[string]pendingTOTPEntry
	mfaChallenges map[string]mfaChallengeEntry

	tokenMu        sync.Mutex
	tokenLastUsed  map[string]time.Time
	tokenLastFlush time.Time
	tokenFlushing  bool
	tokensLoaded   bool
	tokensExists   bool
	tokensErr      error
	tokensCache    map[string]apiTokenRecord
	tokensModTime  time.Time
	tokensSize     int64
	tokensIno      uint64
	tokensDev      uint64

	policyMu  sync.RWMutex
	allowlist []netip.Prefix
	prefix    string

	loginBackoffMu    sync.Mutex
	loginBackoff      map[string]loginBackoffEntry
	loginBackoffOrder []string

	authLimiter       *RateLimiter
	apiLimiter        *RateLimiter
	mfaAccountLimiter *RateLimiter
}

// NewManager initializes auth state and loads persisted sessions.
func NewManager(st *store.Store, allowlist []netip.Prefix, secretPrefix string) (*Manager, error) {
	totpBox, err := secrets.New(secrets.Config{
		Store:       st,
		KeyFile:     totpKeyFile,
		NextKeyFile: totpNextKeyFile,
		KeyLockFile: totpKeyLockFile,
		EncFile:     totpEncFile,
		EncLockFile: totpEncLockFile,
		AADPrefix:   totpAADPrefix,
	})
	if err != nil {
		return nil, err
	}
	dummySalt := make([]byte, PBKDF2SaltLen)
	dummyHash, err := pbkdf2.Key(sha256.New, "dummy-timing-guard", dummySalt, PBKDF2Iterations, PBKDF2KeyLen)
	if err != nil {
		return nil, err
	}
	m := &Manager{
		store:             st,
		totpBox:           totpBox,
		loginPBKDF2Sem:    make(chan struct{}, MaxLoginPBKDF2InFlight),
		authOpPBKDF2Sem:   make(chan struct{}, MaxAuthOpPBKDF2InFlight),
		dummySalt:         dummySalt,
		dummyHash:         dummyHash,
		nowFn:             func() time.Time { return time.Now().UTC() },
		sessions:          make(map[string]Session),
		pendingTOTP:       make(map[string]pendingTOTPEntry),
		mfaChallenges:     make(map[string]mfaChallengeEntry),
		tokenLastUsed:     make(map[string]time.Time),
		loginBackoff:      make(map[string]loginBackoffEntry),
		allowlist:         append([]netip.Prefix(nil), allowlist...),
		prefix:            secretPrefix,
		authLimiter:       NewRateLimiter(10, time.Minute, MaxRateLimitKeys),
		apiLimiter:        NewRateLimiter(120, time.Minute, MaxRateLimitKeys),
		mfaAccountLimiter: NewRateLimiter(MFAAccountMaxFailures, MFAAccountWindow, MaxRateLimitKeys),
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
	if st.Consumed {
		return SetupStatus{NeedsSetup: false}, nil
	}
	return SetupStatus{
		NeedsSetup:     true,
		Locked:         st.Locked,
		Expired:        expired,
		ExpiresAt:      st.ExpiresAt,
		FailedAttempts: st.FailedAttempts,
	}, nil
}

// ConsumeSetup atomically validates the token (constant-time), creates the admin user,
// and marks the token consumed. Never called with URL query parameters!
// Token verification runs before PBKDF2 (so invalid tokens never burn CPU), and
// PBKDF2 hashing runs outside setup.lock (matching CreateUser/SetPassword lock order).
func (m *Manager) ConsumeSetup(token, username, password string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validatePassword(password); err != nil {
		return err
	}

	// Phase 1: verify setup state and token under setup.lock without running PBKDF2.
	if err := m.store.LockFile(setupLock, func() error {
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
		if st.Token == "" || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(st.Token)) != 1 {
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
		return nil
	}); err != nil {
		return err
	}

	// Phase 2: compute PBKDF2-SHA256 hash outside setup.lock (matches CreateUser/SetPassword).
	userRec, err := m.hashPassword(username, password)
	if err != nil {
		return err
	}
	userRec.CredVersion = 1
	userRec.Role = RoleAdmin
	userRec.Enabled = true
	userRec.SiteScopeMode = SiteScopeAll

	// Phase 3: re-verify state and token under setup.lock and commit atomically.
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
		if st.Token == "" || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(st.Token)) != 1 {
			return ErrSetupInvalid
		}

		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
			return lerr
		}
		userRec.UserGen = allocNextUserGen(&us)
		us.Users[username] = userRec
		if err := m.writeUsersStoreLocked(us); err != nil {
			return err
		}

		st.Consumed = true
		st.Token = ""
		return m.store.WriteJSON(setupFile, st)
	})
}

// Authenticate verifies username & password using constant-time PBKDF2-SHA256
// guarded by a concurrency semaphore of size MaxAuthOpPBKDF2InFlight.
// Disabled accounts still run full PBKDF2 and return generic ErrInvalidCreds.
func (m *Manager) Authenticate(username, password string) error {
	username = strings.TrimSpace(username)
	_, err := m.verifyPasswordSnapshot(username, password)
	return err
}

// SetPassword resets an EXISTING user's password under setup.lock, mutating ONLY
// SaltHex, HashHex, Iterations, CredVersion++, and UpdatedAt.
// All RBAC, Enabled, SiteScopeMode, AllowedSites, UserGen, TOTP, and recovery code
// fields are strictly preserved. Nonexistent users return ErrUserNotFound.
func (m *Manager) SetPassword(username, newPassword string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	if err := validatePassword(newPassword); err != nil {
		return err
	}
	hashed, err := m.hashPassword(username, newPassword)
	if err != nil {
		return err
	}
	err = m.store.LockFile(setupLock, func() error {
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				return ErrUserNotFound
			}
			return lerr
		}
		prev, ok := us.Users[username]
		if !ok {
			return ErrUserNotFound
		}
		prev.SaltHex = hashed.SaltHex
		prev.HashHex = hashed.HashHex
		prev.Iterations = hashed.Iterations
		nextVer := prev.CredVersion
		if nextVer == 0 {
			nextVer = 1
		}
		prev.CredVersion = nextVer + 1
		prev.UpdatedAt = hashed.UpdatedAt
		us.Users[username] = prev
		return m.writeUsersStoreLocked(us)
	})
	if err != nil {
		return err
	}
	m.resetAllLoginBackoffForUser(username)
	m.clearUserMFATransient(username)
	m.RevokeUserSessions(username)
	return nil
}

// ListUsernames returns configured usernames (no secrets).
func (m *Manager) ListUsernames() ([]string, error) {
	us, err := m.loadUsersStoreLocked()
	if err != nil {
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

// CreateSession creates a 32-byte random session ID and CSRF token with default
// auth_method="password" and returns raw cookie value + Session.
func (m *Manager) CreateSession(username, remoteIP string) (string, Session, error) {
	return m.CreateSessionWithMeta(username, remoteIP, "", AuthMethodPassword)
}

// CreateSessionWithMeta creates a 32-byte random session cookie, public sess_<12hex>
// ID, and CSRF token bound to the user's current CredVersion and UserGen.
func (m *Manager) CreateSessionWithMeta(username, remoteIP, userAgent, authMethod string) (string, Session, error) {
	rawID, key, sess, err := m.newSessionDraft(username, remoteIP, userAgent, authMethod)
	if err != nil {
		return "", Session{}, err
	}
	now := sess.CreatedAt

	m.sessMu.Lock()
	m.refreshUsersCacheLocked()
	if m.usersErr == nil && m.usersExists {
		if u, ok := m.usersCache[username]; ok {
			sess.CredVersion = u.CredVersion
			sess.UserGen = u.UserGen
			sess.Role = u.Role
			sess.SiteScopeMode = u.SiteScopeMode
			sess.AllowedSites = copyStringSlice(u.AllowedSites)
			sess.TOTPEnabled = u.TOTPEnabled
		}
	}
	err = m.insertSessionLocked(key, &sess, now)
	m.sessMu.Unlock()
	if err != nil {
		return "", Session{}, err
	}
	return rawID, sess, nil
}

func (m *Manager) createSessionForUser(u UserRecord, remoteIP, userAgent, authMethod string) (string, Session, error) {
	rawID, key, sess, err := m.newSessionDraft(u.Username, remoteIP, userAgent, authMethod)
	if err != nil {
		return "", Session{}, err
	}
	sess.CredVersion = u.CredVersion
	sess.UserGen = u.UserGen
	sess.Role = u.Role
	sess.SiteScopeMode = u.SiteScopeMode
	sess.AllowedSites = copyStringSlice(u.AllowedSites)
	sess.TOTPEnabled = u.TOTPEnabled
	now := sess.CreatedAt

	m.sessMu.Lock()
	err = m.insertSessionLocked(key, &sess, now)
	m.sessMu.Unlock()
	if err != nil {
		return "", Session{}, err
	}
	return rawID, sess, nil
}

func (m *Manager) newSessionDraft(username, remoteIP, userAgent, authMethod string) (rawID, key string, sess Session, err error) {
	var sidBytes [32]byte
	if _, err = rand.Read(sidBytes[:]); err != nil {
		return "", "", Session{}, err
	}
	var csrfBytes [32]byte
	if _, err = rand.Read(csrfBytes[:]); err != nil {
		return "", "", Session{}, err
	}
	if authMethod == "" {
		authMethod = AuthMethodPassword
	}
	rawID = base64.RawURLEncoding.EncodeToString(sidBytes[:])
	now := m.nowFn()
	sess = Session{
		Username:   username,
		CSRFToken:  hex.EncodeToString(csrfBytes[:]),
		CreatedAt:  now,
		LastSeen:   now,
		ExpiresAt:  now.Add(SessionAbsoluteTTL),
		RemoteIP:   remoteIP,
		UserAgent:  SanitizeUserAgent(userAgent),
		AuthMethod: authMethod,
	}
	return rawID, hashSessionID(rawID), sess, nil
}

func (m *Manager) insertSessionLocked(key string, sess *Session, now time.Time) error {
	m.refreshUsersCacheLocked()
	roleOf := func(username string) string {
		if m.usersErr == nil && m.usersExists {
			if u, ok := m.usersCache[username]; ok {
				return u.Role
			}
		}
		return ""
	}
	return m.mutateSessionsLocked(now, func(disk map[string]Session) (bool, error) {
		pubID, gerr := generateSessionPublicID(disk)
		if gerr != nil {
			return false, gerr
		}
		sess.ID = pubID
		pruneSessionsMap(disk, now)
		if err := evictIfFullMap(disk, sess.Username, sess.Role, roleOf); err != nil {
			return false, err
		}
		disk[key] = *sess
		return true, nil
	})
}

func evictIfFullMap(sessions map[string]Session, incomingUsername, incomingRole string, roleLookup func(string) string) error {
	// First enforce per-user session cap by evicting the incoming user's oldest sessions.
	for {
		userCount := 0
		var oldestUserKey string
		var oldestUserTime time.Time
		for k, v := range sessions {
			if v.Username != incomingUsername {
				continue
			}
			userCount++
			if oldestUserKey == "" || v.LastSeen.Before(oldestUserTime) {
				oldestUserKey = k
				oldestUserTime = v.LastSeen
			}
		}
		if userCount < MaxSessionsPerUser {
			break
		}
		delete(sessions, oldestUserKey)
	}
	if len(sessions) < MaxSessions {
		return nil
	}
	// Never let a lower-privilege caller evict an active higher-privilege session.
	incomingRank := roleRank(incomingRole)
	var victimKey string
	var victimRank int
	var victimTime time.Time
	for k, v := range sessions {
		rName := v.Role
		if roleLookup != nil {
			rName = roleLookup(v.Username)
		}
		r := roleRank(rName)
		if r > incomingRank {
			continue
		}
		if victimKey == "" || r < victimRank || (r == victimRank && v.LastSeen.Before(victimTime)) {
			victimKey = k
			victimRank = r
			victimTime = v.LastSeen
		}
	}
	if victimKey == "" {
		return ErrSessionLimitReached
	}
	delete(sessions, victimKey)
	return nil
}

// GetSession validates the session cookie, idle/absolute TTLs, and cross-process
// credential version / user generation / enabled state, hydrating live RBAC fields.
func (m *Manager) GetSession(r *http.Request) (string, Session, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return "", Session{}, ErrNoSession
	}
	key := hashSessionID(c.Value)
	now := m.nowFn()

	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	m.refreshSessionsCacheLocked()
	if m.sessionsErr != nil {
		return "", Session{}, ErrNoSession
	}
	sess, ok := m.sessions[key]
	if !ok {
		return "", Session{}, ErrNoSession
	}
	if !m.sessionValidAndHydrateLocked(key, &sess, now) {
		return "", Session{}, ErrNoSession
	}
	sess.LastSeen = now
	m.sessions[key] = sess
	if now.Sub(m.lastFlush) > 5*time.Minute {
		_ = m.touchSessionLastSeenLocked(key, now) //nolint:errcheck // best-effort session cache flush
		if _, still := m.sessions[key]; !still {
			return "", Session{}, ErrNoSession
		}
	}
	return key, sess, nil
}

// ValidateSession verifies the session cookie, TTLs, and cross-process credential
// version / user generation / enabled state without extending idle LastSeen.
func (m *Manager) ValidateSession(r *http.Request) (Session, error) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return Session{}, ErrNoSession
	}
	key := hashSessionID(c.Value)
	now := m.nowFn()

	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	m.refreshSessionsCacheLocked()
	if m.sessionsErr != nil {
		return Session{}, ErrNoSession
	}
	sess, ok := m.sessions[key]
	if !ok {
		return Session{}, ErrNoSession
	}
	if !m.sessionValidAndHydrateLocked(key, &sess, now) {
		return Session{}, ErrNoSession
	}
	return sess, nil
}

func (m *Manager) sessionValidAndHydrateLocked(key string, sess *Session, now time.Time) bool {
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > SessionIdleTTL {
		delete(m.sessions, key)
		_ = m.deleteSessionKeyLocked(key, now) //nolint:errcheck // best-effort session cache flush
		return false
	}
	m.refreshUsersCacheLocked()
	if m.usersErr != nil {
		return false
	}
	if !m.usersExists {
		// Fail closed once setup.json exists or users.json was ever seen!
		if m.setupFileExists() || m.usersSeen {
			return false
		}
		return true
	}
	u, ok := m.usersCache[sess.Username]
	if !ok || !u.Enabled || sess.CredVersion != u.CredVersion || !sessionMatchesUserGen(*sess, u) {
		delete(m.sessions, key)
		_ = m.deleteSessionKeyLocked(key, now) //nolint:errcheck // best-effort session cache flush
		return false
	}
	sess.Role = u.Role
	sess.SiteScopeMode = u.SiteScopeMode
	sess.AllowedSites = copyStringSlice(u.AllowedSites)
	sess.TOTPEnabled = u.TOTPEnabled
	sess.UserGen = u.UserGen
	return true
}

func (m *Manager) sessionUserValidNoDeleteLocked(sess Session) bool {
	if m.usersErr != nil {
		return false
	}
	if !m.usersExists {
		return !m.setupFileExists() && !m.usersSeen
	}
	u, ok := m.usersCache[sess.Username]
	if !ok || !u.Enabled || sess.CredVersion != u.CredVersion || !sessionMatchesUserGen(sess, u) {
		return false
	}
	return true
}

func (m *Manager) setupFileExists() bool {
	_, err := os.Stat(m.store.Path(setupFile))
	return err == nil || !errors.Is(err, os.ErrNotExist)
}

func fileStatFingerprint(info os.FileInfo) (modTime time.Time, size int64, ino, dev uint64) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = uint64(st.Ino) //nolint:unconvert // cross-platform: Stat_t.Ino/Dev width differs on darwin/arm64
		dev = uint64(st.Dev) //nolint:unconvert // cross-platform: Stat_t.Dev is int32 on darwin/arm64
	}
	return info.ModTime(), info.Size(), ino, dev
}

func (m *Manager) refreshUsersCacheLocked() {
	info, err := os.Stat(m.store.Path(usersFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			m.usersExists = false
			m.usersErr = nil
			m.usersCache = nil
			m.usersLoaded = true
			m.usersModTime = time.Time{}
			m.usersSize = 0
			m.usersIno = 0
			m.usersDev = 0
			return
		}
		m.usersErr = err
		m.usersCache = nil
		m.usersLoaded = false
		return
	}
	modTime, size, ino, dev := fileStatFingerprint(info)
	if m.usersLoaded && m.usersExists && m.usersErr == nil &&
		modTime.Equal(m.usersModTime) &&
		size == m.usersSize &&
		ino == m.usersIno &&
		dev == m.usersDev {
		return
	}
	us, rerr := m.loadUsersStoreLocked()
	if rerr != nil {
		m.usersErr = rerr
		m.usersCache = nil
		m.usersLoaded = false
		return
	}
	m.usersCache = us.Users
	m.usersExists = true
	m.usersSeen = true
	m.usersErr = nil
	m.usersLoaded = true
	m.usersModTime = modTime
	m.usersSize = size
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

// RevokeSession removes a single session by cookie using locked read-modify-write.
func (m *Manager) RevokeSession(r *http.Request) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || c.Value == "" {
		return
	}
	key := hashSessionID(c.Value)
	m.sessMu.Lock()
	delete(m.sessions, key)
	_ = m.deleteSessionKeyLocked(key, m.nowFn()) //nolint:errcheck // best-effort session cache flush
	m.sessMu.Unlock()
}

// RevokeUserSessions invalidates all active sessions belonging to username using
// locked read-modify-write on sessions.json so concurrent processes never lose or
// resurrect unrelated sessions.
func (m *Manager) RevokeUserSessions(username string) {
	m.sessMu.Lock()
	for k, v := range m.sessions {
		if v.Username == username {
			delete(m.sessions, k)
		}
	}
	//nolint:errcheck // best-effort session cache flush; CredVersion bump already enforces revocation cross-process
	_ = m.mutateSessionsLocked(m.nowFn(), func(disk map[string]Session) (bool, error) {
		changed := false
		for k, v := range disk {
			if v.Username == username {
				delete(disk, k)
				changed = true
			}
		}
		return changed, nil
	})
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

func (m *Manager) acquireSem(sem chan struct{}) error {
	select {
	case sem <- struct{}{}:
		return nil
	case <-time.After(2 * time.Second):
		return ErrAuthBusy
	}
}

func (m *Manager) acquireLoginPBKDF2() error {
	return m.acquireSem(m.loginPBKDF2Sem)
}

func (m *Manager) releaseLoginPBKDF2() {
	<-m.loginPBKDF2Sem
}

func (m *Manager) acquireAuthOpPBKDF2() error {
	return m.acquireSem(m.authOpPBKDF2Sem)
}

func (m *Manager) releaseAuthOpPBKDF2() {
	<-m.authOpPBKDF2Sem
}

func loginBackoffKey(originKey, username string) string {
	u := strings.ToLower(strings.TrimSpace(username))
	if u == "" {
		return ""
	}
	ip := NormalizeRateLimitKey(strings.TrimSpace(originKey))
	return ip + "|" + u
}

func (m *Manager) isLoginBackoffActive(originKey, username string, now time.Time) bool {
	key := loginBackoffKey(originKey, username)
	if key == "" {
		return false
	}
	m.loginBackoffMu.Lock()
	defer m.loginBackoffMu.Unlock()
	ent, ok := m.loginBackoff[key]
	if !ok {
		return false
	}
	return now.Before(ent.until)
}

func (m *Manager) recordLoginFailure(originKey, username string, now time.Time) {
	key := loginBackoffKey(originKey, username)
	if key == "" {
		return
	}
	m.loginBackoffMu.Lock()
	defer m.loginBackoffMu.Unlock()
	if m.loginBackoff == nil {
		m.loginBackoff = make(map[string]loginBackoffEntry)
	}
	ent, ok := m.loginBackoff[key]
	if !ok {
		if len(m.loginBackoff) >= MaxRateLimitKeys {
			evict := m.loginBackoffOrder[0]
			m.loginBackoffOrder = m.loginBackoffOrder[1:]
			delete(m.loginBackoff, evict)
		}
		m.loginBackoffOrder = append(m.loginBackoffOrder, key)
	} else {
		moveKeyToBack(&m.loginBackoffOrder, key)
	}
	ent.failures++
	if ent.failures >= loginBackoffThreshold {
		shift := min(ent.failures-loginBackoffThreshold, 10)
		dur := loginBackoffBase * time.Duration(1<<shift)
		if dur > loginBackoffMax {
			dur = loginBackoffMax
		}
		ent.until = now.Add(dur)
	}
	m.loginBackoff[key] = ent
}

func (m *Manager) resetLoginBackoff(originKey, username string) {
	key := loginBackoffKey(originKey, username)
	if key == "" {
		return
	}
	m.loginBackoffMu.Lock()
	delete(m.loginBackoff, key)
	removeKeyFromOrder(&m.loginBackoffOrder, key)
	m.loginBackoffMu.Unlock()
}

func (m *Manager) resetAllLoginBackoffForUser(username string) {
	suffix := "|" + strings.ToLower(strings.TrimSpace(username))
	if suffix == "|" {
		return
	}
	m.loginBackoffMu.Lock()
	for k := range m.loginBackoff {
		if strings.HasSuffix(k, suffix) {
			delete(m.loginBackoff, k)
			removeKeyFromOrder(&m.loginBackoffOrder, k)
		}
	}
	m.loginBackoffMu.Unlock()
}

func moveKeyToBack(order *[]string, key string) {
	for i, k := range *order {
		if k == key {
			copy((*order)[i:], (*order)[i+1:])
			(*order)[len(*order)-1] = key
			return
		}
	}
	*order = append(*order, key)
}

func removeKeyFromOrder(order *[]string, key string) {
	for i, k := range *order {
		if k == key {
			copy((*order)[i:], (*order)[i+1:])
			*order = (*order)[:len(*order)-1]
			return
		}
	}
}

func (m *Manager) hashPassword(username, password string) (UserRecord, error) {
	if err := m.acquireAuthOpPBKDF2(); err != nil {
		return UserRecord{}, err
	}
	defer m.releaseAuthOpPBKDF2()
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

func (m *Manager) isSetupConsumed() (bool, error) {
	data, _, err := store.ReadRegularBounded(m.store.Path(setupFile), 4*1024*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return decodeSetupConsumed(data)
}

func (m *Manager) hasUsers() (bool, error) {
	us, err := m.loadUsersStoreLocked()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			consumed, cerr := m.isSetupConsumed()
			if cerr != nil {
				return false, fmt.Errorf("%w: cannot verify setup state: %w", ErrUsersStoreInvalid, cerr)
			}
			if consumed || m.totpEncFileExists() {
				return false, ErrUsersStoreMissing
			}
			return false, nil
		}
		return false, err
	}
	if len(us.Users) == 0 {
		consumed, cerr := m.isSetupConsumed()
		if cerr != nil {
			return false, fmt.Errorf("%w: cannot verify setup state: %w", ErrUsersStoreInvalid, cerr)
		}
		if consumed || m.totpEncFileExists() {
			return false, fmt.Errorf("%w: users map is empty on an initialized instance", ErrUsersStoreInvalid)
		}
		return false, nil
	}
	return true, nil
}

func (m *Manager) setSessionsCacheMetaLocked(info os.FileInfo, exists bool, err error) {
	m.sessionsExists = exists
	m.sessionsErr = err
	if info == nil || !exists || err != nil {
		m.sessionsLoaded = err == nil
		m.sessionsModTime = time.Time{}
		m.sessionsSize = 0
		m.sessionsIno = 0
		m.sessionsDev = 0
		return
	}
	modTime, size, ino, dev := fileStatFingerprint(info)
	m.sessionsLoaded = true
	m.sessionsModTime = modTime
	m.sessionsSize = size
	m.sessionsIno = ino
	m.sessionsDev = dev
}

func (m *Manager) refreshSessionsCacheLocked() {
	info, err := os.Stat(m.store.Path(sessionsFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			m.sessions = make(map[string]Session)
			m.setSessionsCacheMetaLocked(nil, false, nil)
			return
		}
		m.sessions = make(map[string]Session)
		m.setSessionsCacheMetaLocked(nil, false, err)
		return
	}
	modTime, size, ino, dev := fileStatFingerprint(info)
	if m.sessionsLoaded && m.sessionsExists && m.sessionsErr == nil &&
		modTime.Equal(m.sessionsModTime) &&
		size == m.sessionsSize &&
		ino == m.sessionsIno &&
		dev == m.sessionsDev {
		return
	}
	var ss sessionsStore
	if rerr := m.store.ReadJSON(sessionsFile, &ss); rerr != nil {
		if errors.Is(rerr, store.ErrNotFound) {
			m.sessions = make(map[string]Session)
			m.setSessionsCacheMetaLocked(nil, false, nil)
			return
		}
		m.sessions = make(map[string]Session)
		m.setSessionsCacheMetaLocked(nil, false, rerr)
		return
	}
	if ss.Sessions == nil {
		ss.Sessions = make(map[string]Session)
	}
	m.sessions = ss.Sessions
	m.setSessionsCacheMetaLocked(info, true, nil)
}

func (m *Manager) readSessionsDiskLocked() (sessions map[string]Session, exists bool, err error) {
	var ss sessionsStore
	if err = m.store.ReadJSON(sessionsFile, &ss); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return make(map[string]Session), false, nil
		}
		return nil, false, err
	}
	if ss.Sessions == nil {
		return make(map[string]Session), true, nil
	}
	return ss.Sessions, true, nil
}

func (m *Manager) mutateSessionsLocked(now time.Time, fn func(disk map[string]Session) (bool, error)) error {
	return m.store.LockFile(sessionsLock, func() error {
		disk, exists, err := m.readSessionsDiskLocked()
		if err != nil {
			return err
		}
		changed, fnErr := fn(disk)
		if fnErr != nil {
			return fnErr
		}
		if !changed {
			m.sessions = disk
			if exists {
				if info, serr := os.Stat(m.store.Path(sessionsFile)); serr == nil {
					m.setSessionsCacheMetaLocked(info, true, nil)
				} else {
					m.setSessionsCacheMetaLocked(nil, false, nil)
				}
			} else {
				m.setSessionsCacheMetaLocked(nil, false, nil)
			}
			return nil
		}
		payload := sessionsStore{Sessions: disk}
		var werr error
		if m.writeSessionsFn != nil {
			werr = m.writeSessionsFn(payload)
		} else {
			werr = m.store.WriteJSON(sessionsFile, payload)
		}
		if werr != nil {
			return werr
		}
		m.sessions = disk
		m.lastFlush = now
		if info, serr := os.Stat(m.store.Path(sessionsFile)); serr == nil {
			m.setSessionsCacheMetaLocked(info, true, nil)
		} else {
			m.setSessionsCacheMetaLocked(nil, true, nil)
		}
		return nil
	})
}

func (m *Manager) deleteSessionKeyLocked(key string, now time.Time) error {
	return m.mutateSessionsLocked(now, func(disk map[string]Session) (bool, error) {
		if _, ok := disk[key]; !ok {
			return false, nil
		}
		delete(disk, key)
		return true, nil
	})
}

func (m *Manager) touchSessionLastSeenLocked(key string, now time.Time) error {
	return m.mutateSessionsLocked(now, func(disk map[string]Session) (bool, error) {
		cur, ok := disk[key]
		if !ok {
			return false, nil
		}
		if now.After(cur.LastSeen) {
			cur.LastSeen = now
			disk[key] = cur
			return true, nil
		}
		return false, nil
	})
}

func (m *Manager) loadSessionsLocked() error {
	now := m.nowFn()
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	return m.mutateSessionsLocked(now, func(disk map[string]Session) (bool, error) {
		before := len(disk)
		pruneSessionsMap(disk, now)
		migrated := len(disk) != before
		used := make(map[string]bool, len(disk))
		for _, s := range disk {
			if s.ID != "" {
				used[s.ID] = true
			}
		}
		for k, s := range disk {
			changed := false
			if s.ID == "" {
				if id, gerr := generateUniqueSessionID(used); gerr == nil {
					s.ID = id
					changed = true
				}
			}
			if s.AuthMethod == "" {
				s.AuthMethod = AuthMethodPassword
				changed = true
			}
			if cleanUA := SanitizeUserAgent(s.UserAgent); cleanUA != s.UserAgent {
				s.UserAgent = cleanUA
				changed = true
			}
			if changed {
				disk[k] = s
				migrated = true
			}
		}
		return migrated, nil
	})
}

func pruneSessionsMap(sessions map[string]Session, now time.Time) {
	for k, v := range sessions {
		if now.After(v.ExpiresAt) || now.Sub(v.LastSeen) > SessionIdleTTL {
			delete(sessions, k)
		}
	}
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

// NormalizeRateLimitKey collapses IPv6 addresses to their /64 prefix so a
// single /64 allocation cannot bypass per-IP rate limiting via address rotation.
// Non-IP keys (e.g., "unix:0", "token:...", usernames) are returned unchanged.
func NormalizeRateLimitKey(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

// Allow reports whether key may proceed at timestamp now.
func (rl *RateLimiter) Allow(key string, now time.Time) bool {
	key = NormalizeRateLimitKey(key)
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
	key = NormalizeRateLimitKey(key)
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

// Reset clears recorded timestamps for key.
func (rl *RateLimiter) Reset(key string) {
	key = NormalizeRateLimitKey(key)
	rl.mu.Lock()
	delete(rl.entries, key)
	for i, k := range rl.order {
		if k == key {
			copy(rl.order[i:], rl.order[i+1:])
			rl.order = rl.order[:len(rl.order)-1]
			break
		}
	}
	rl.mu.Unlock()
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
