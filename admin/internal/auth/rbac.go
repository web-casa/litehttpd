package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

// UsersSchemaVersion is the current users.json schema version.
const UsersSchemaVersion = 2

// RBAC roles assigned to human panel accounts.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// Explicit site-scoping modes. Empty AllowedSites with SiteScopeRestricted
// grants access to zero sites (never silently widens to all sites).
const (
	SiteScopeAll        = "all"
	SiteScopeRestricted = "restricted"
)

// Session authentication method labels recorded on Session / SessionView.
const (
	AuthMethodPassword     = "password"
	AuthMethodTOTP         = "totp"
	AuthMethodRecoveryCode = "recovery_code"
)

const (
	sessionIDPrefix    = "sess_"
	sessionIDRandBytes = 6 // 12 lowercase hex chars
	maxUserAgentBytes  = 200
)

var (
	ErrUserNotFound      = errors.New("user not found")
	ErrUserExists        = errors.New("user already exists")
	ErrLastAdmin         = errors.New("cannot remove, disable, or demote the last enabled admin")
	ErrInvalidRole       = errors.New("role must be admin, operator, or viewer")
	ErrInvalidSiteScope  = errors.New("invalid site_scope_mode or allowed_sites configuration")
	ErrInvalidSiteName   = errors.New("invalid site name in allowed_sites")
	ErrUsersStoreInvalid = errors.New("users store schema is invalid")
	ErrUsersStoreMissing = errors.New("users store is missing on an initialized instance")
	ErrSessionNotFound   = errors.New("session not found")
	ErrForbidden         = errors.New("forbidden")

	siteNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
)

// RecoveryCodeHash stores a single salted SHA-256 hash of a recovery code.
type RecoveryCodeHash struct {
	SaltHex string `json:"salt_hex"`
	HashHex string `json:"hash_hex"`
}

// UserView is the sanitized public representation of an account (never contains
// password hashes, salts, or recovery code hashes).
type UserView struct {
	Username               string   `json:"username"`
	UserGen                uint64   `json:"user_gen"`
	Role                   string   `json:"role"`
	Enabled                bool     `json:"enabled"`
	SiteScopeMode          string   `json:"site_scope_mode"`
	AllowedSites           []string `json:"allowed_sites"`
	TOTPEnabled            bool     `json:"totp_enabled"`
	RecoveryCodesRemaining int      `json:"recovery_codes_remaining"`
	LastLoginAt            string   `json:"last_login_at,omitempty"`
	CreatedAt              string   `json:"created_at"`
	UpdatedAt              string   `json:"updated_at"`
}

// CreateUserRequest creates a new panel user with explicit RBAC and site scope.
type CreateUserRequest struct {
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	Role          string   `json:"role"`
	Enabled       *bool    `json:"enabled,omitempty"`
	SiteScopeMode string   `json:"site_scope_mode"`
	AllowedSites  []string `json:"allowed_sites"`
}

// UpdateUserRequest applies partial updates using tri-state pointer fields so
// omitted fields keep their persisted values and explicit empty slices clear sites.
type UpdateUserRequest struct {
	Role          *string   `json:"role,omitempty"`
	Enabled       *bool     `json:"enabled,omitempty"`
	SiteScopeMode *string   `json:"site_scope_mode,omitempty"`
	AllowedSites  *[]string `json:"allowed_sites,omitempty"`
}

// SessionView exposes non-sensitive metadata for an active session.
// Never exposes cookie SHA-256 keys or CSRF tokens.
type SessionView struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	AuthMethod string `json:"auth_method"`
	CreatedAt  string `json:"created_at"`
	LastSeen   string `json:"last_seen"`
	ExpiresAt  string `json:"expires_at"`
	IsCurrent  bool   `json:"is_current"`
}

// RoleScopes returns the capability scopes granted to role.
// Unknown or empty roles fail closed with nil.
func RoleScopes(role string) []string {
	switch role {
	case RoleAdmin:
		return []string{ScopeAdmin}
	case RoleOperator:
		return []string{ScopeRead, ScopeDiagRead, ScopeProxyWrite, ScopeCertWrite, ScopeDefenseWrite}
	case RoleViewer:
		return []string{ScopeRead}
	default:
		return nil
	}
}

func isValidRole(role string) bool {
	switch role {
	case RoleAdmin, RoleOperator, RoleViewer:
		return true
	default:
		return false
	}
}

func isValidSiteScopeMode(mode string) bool {
	return mode == SiteScopeAll || mode == SiteScopeRestricted
}

func normalizeSiteList(sites []string) ([]string, error) {
	if len(sites) == 0 {
		return []string{}, nil
	}
	seen := make(map[string]bool, len(sites))
	out := make([]string, 0, len(sites))
	for _, raw := range sites {
		s := strings.ToLower(strings.TrimSpace(raw))
		if !siteNameRE.MatchString(s) || strings.Contains(s, "..") {
			return nil, fmt.Errorf("%w: %q", ErrInvalidSiteName, raw)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

func validateRBACFields(role, mode string, sites []string) (normRole, normMode string, normSites []string, err error) {
	normRole = strings.TrimSpace(role)
	if !isValidRole(normRole) {
		return "", "", nil, ErrInvalidRole
	}
	normMode = strings.TrimSpace(mode)
	if !isValidSiteScopeMode(normMode) {
		return "", "", nil, ErrInvalidSiteScope
	}
	normSites, err = normalizeSiteList(sites)
	if err != nil {
		return "", "", nil, err
	}
	if normRole == RoleAdmin && (normMode != SiteScopeAll || len(normSites) > 0) {
		return "", "", nil, fmt.Errorf("%w: admin must have site_scope_mode=all and no allowed_sites", ErrInvalidSiteScope)
	}
	if normMode == SiteScopeAll && len(normSites) > 0 {
		return "", "", nil, fmt.Errorf("%w: allowed_sites must be empty when site_scope_mode=all", ErrInvalidSiteScope)
	}
	return normRole, normMode, normSites, nil
}

func decodeSetupConsumed(data []byte) (bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false, errors.New("setup state JSON must be an object")
	}
	var st SetupState
	if err := json.Unmarshal(trimmed, &st); err != nil {
		return false, fmt.Errorf("decode %s: %w", setupFile, err)
	}
	return st.Consumed, nil
}

func decodeStrictUsersStore(data []byte) (usersStore, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return usersStore{}, fmt.Errorf("%w: top-level JSON must be an object", ErrUsersStoreInvalid)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		return usersStore{}, fmt.Errorf("%w: invalid top-level object", ErrUsersStoreInvalid)
	}
	rawUsers, hasUsers := top["users"]
	if !hasUsers {
		return usersStore{}, fmt.Errorf("%w: missing users field", ErrUsersStoreInvalid)
	}
	usersTrimmed := bytes.TrimSpace(rawUsers)
	if len(usersTrimmed) == 0 || usersTrimmed[0] != '{' {
		return usersStore{}, fmt.Errorf("%w: users field must be an object", ErrUsersStoreInvalid)
	}
	var userEntries map[string]json.RawMessage
	if err := json.Unmarshal(usersTrimmed, &userEntries); err != nil || userEntries == nil {
		return usersStore{}, fmt.Errorf("%w: invalid users map", ErrUsersStoreInvalid)
	}
	for k, rawRec := range userEntries {
		rt := bytes.TrimSpace(rawRec)
		if len(rt) == 0 || rt[0] != '{' {
			return usersStore{}, fmt.Errorf("%w: user %q must be an object", ErrUsersStoreInvalid, k)
		}
	}
	if rawVer, hasVer := top["schema_version"]; hasVer {
		vt := bytes.TrimSpace(rawVer)
		var ver int
		if len(vt) == 0 || vt[0] == 'n' || json.Unmarshal(vt, &ver) != nil || ver < 1 || ver > UsersSchemaVersion {
			return usersStore{}, fmt.Errorf("%w: invalid schema_version %s", ErrUsersStoreInvalid, string(vt))
		}
	}
	var us usersStore
	if err := json.Unmarshal(trimmed, &us); err != nil {
		return usersStore{}, fmt.Errorf("%w: %w", ErrUsersStoreInvalid, err)
	}
	if err := parseAndValidateUsersStore(&us); err != nil {
		return usersStore{}, err
	}
	return us, nil
}

func parseAndValidateUsersStore(us *usersStore) error {
	if us.Users == nil {
		return fmt.Errorf("%w: missing users map", ErrUsersStoreInvalid)
	}
	if us.SchemaVersion < 0 || us.SchemaVersion > UsersSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %d", ErrUsersStoreInvalid, us.SchemaVersion)
	}
	if us.SchemaVersion < UsersSchemaVersion {
		return migrateLegacyUsersStore(us)
	}
	var maxGen uint64
	for key, rec := range us.Users {
		if err := validateV2UserRecord(key, &rec); err != nil {
			return err
		}
		if rec.UserGen > maxGen {
			maxGen = rec.UserGen
		}
		us.Users[key] = rec
	}
	if us.NextUserGen < maxGen {
		us.NextUserGen = maxGen
	}
	return nil
}

func migrateLegacyUsersStore(us *usersStore) error {
	var maxGen uint64
	for key, rec := range us.Users {
		if rec.Username == "" {
			rec.Username = key
		}
		if rec.Username != key {
			return fmt.Errorf("%w: key %q does not match username %q", ErrUsersStoreInvalid, key, rec.Username)
		}
		if rec.Role == "" {
			rec.Role = RoleAdmin
		}
		if rec.SiteScopeMode == "" {
			rec.SiteScopeMode = SiteScopeAll
		}
		// Legacy v1 users.json had no enabled field (Go zero value is false).
		rec.Enabled = true
		if rec.UserGen == 0 {
			rec.UserGen = 1
		}
		if rec.CredVersion == 0 {
			rec.CredVersion = 1
		}
		_, _, normSites, err := validateRBACFields(rec.Role, rec.SiteScopeMode, rec.AllowedSites)
		if err != nil {
			return fmt.Errorf("%w: user %q: %w", ErrUsersStoreInvalid, key, err)
		}
		rec.AllowedSites = normSites
		if rec.UserGen > maxGen {
			maxGen = rec.UserGen
		}
		us.Users[key] = rec
	}
	if us.NextUserGen < maxGen {
		us.NextUserGen = maxGen
	}
	return nil
}

func validateV2UserRecord(key string, rec *UserRecord) error {
	if rec.Username == "" {
		rec.Username = key
	}
	if rec.Username != key {
		return fmt.Errorf("%w: key %q does not match username %q", ErrUsersStoreInvalid, key, rec.Username)
	}
	if rec.UserGen == 0 {
		return fmt.Errorf("%w: user %q missing user_gen", ErrUsersStoreInvalid, key)
	}
	role, mode, sites, err := validateRBACFields(rec.Role, rec.SiteScopeMode, rec.AllowedSites)
	if err != nil {
		return fmt.Errorf("%w: user %q: %w", ErrUsersStoreInvalid, key, err)
	}
	rec.Role = role
	rec.SiteScopeMode = mode
	rec.AllowedSites = sites
	return nil
}

func (m *Manager) loadUsersStoreLocked() (usersStore, error) {
	data, _, err := store.ReadRegularBounded(m.store.Path(usersFile), 4*1024*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return usersStore{SchemaVersion: UsersSchemaVersion, Users: make(map[string]UserRecord)}, store.ErrNotFound
		}
		return usersStore{}, err
	}
	return decodeStrictUsersStore(data)
}

func (m *Manager) writeUsersStoreLocked(us usersStore) error {
	us.SchemaVersion = UsersSchemaVersion
	var maxGen uint64
	for _, rec := range us.Users {
		if rec.UserGen > maxGen {
			maxGen = rec.UserGen
		}
	}
	if us.NextUserGen < maxGen {
		us.NextUserGen = maxGen
	}
	if m.writeUsersFn != nil {
		return m.writeUsersFn(us)
	}
	return m.store.WriteJSON(usersFile, us)
}

func allocNextUserGen(us *usersStore) uint64 {
	var maxGen uint64
	for _, rec := range us.Users {
		if rec.UserGen > maxGen {
			maxGen = rec.UserGen
		}
	}
	if us.NextUserGen > maxGen {
		maxGen = us.NextUserGen
	}
	next := maxGen + 1
	us.NextUserGen = next
	return next
}

func enabledAdminCount(us usersStore) int {
	n := 0
	for _, rec := range us.Users {
		if rec.Role == RoleAdmin && rec.Enabled {
			n++
		}
	}
	return n
}

func userToView(rec UserRecord) UserView {
	sites := make([]string, len(rec.AllowedSites))
	copy(sites, rec.AllowedSites)
	return UserView{
		Username:               rec.Username,
		UserGen:                rec.UserGen,
		Role:                   rec.Role,
		Enabled:                rec.Enabled,
		SiteScopeMode:          rec.SiteScopeMode,
		AllowedSites:           sites,
		TOTPEnabled:            rec.TOTPEnabled,
		RecoveryCodesRemaining: len(rec.RecoveryCodeHashes),
		LastLoginAt:            rec.LastLoginAt,
		CreatedAt:              rec.CreatedAt,
		UpdatedAt:              rec.UpdatedAt,
	}
}

func copyStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func sitesNarrowed(prev, next []string) bool {
	if len(next) < len(prev) {
		return true
	}
	nextSet := make(map[string]bool, len(next))
	for _, s := range next {
		nextSet[s] = true
	}
	for _, s := range prev {
		if !nextSet[s] {
			return true
		}
	}
	return false
}

func roleRank(role string) int {
	switch role {
	case RoleAdmin:
		return 3
	case RoleOperator:
		return 2
	case RoleViewer:
		return 1
	default:
		return 0
	}
}

// PrincipalForSession resolves the authoritative live Principal for s by
// checking usersCache under sessMu.
func (m *Manager) PrincipalForSession(s Session) Principal {
	m.sessMu.Lock()
	m.refreshUsersCacheLocked()
	if m.usersErr == nil && m.usersExists {
		if u, ok := m.usersCache[s.Username]; ok && u.Enabled && sessionMatchesUserGen(s, u) {
			s.Role = u.Role
			s.SiteScopeMode = u.SiteScopeMode
			s.AllowedSites = copyStringSlice(u.AllowedSites)
			s.TOTPEnabled = u.TOTPEnabled
			s.UserGen = u.UserGen
		} else {
			s.Role = ""
			s.SiteScopeMode = ""
			s.AllowedSites = nil
			s.TOTPEnabled = false
		}
	}
	m.sessMu.Unlock()
	return SessionPrincipal(s)
}

// ListUsers returns sanitized metadata for all accounts sorted by username.
func (m *Manager) ListUsers() ([]UserView, error) {
	us, err := m.loadUsersStoreLocked()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []UserView{}, nil
		}
		return nil, err
	}
	out := make([]UserView, 0, len(us.Users))
	for _, rec := range us.Users {
		out = append(out, userToView(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out, nil
}

// GetUser returns sanitized metadata for username.
func (m *Manager) GetUser(username string) (UserView, error) {
	username = strings.TrimSpace(username)
	us, err := m.loadUsersStoreLocked()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return UserView{}, ErrUserNotFound
		}
		return UserView{}, err
	}
	rec, ok := us.Users[username]
	if !ok {
		return UserView{}, ErrUserNotFound
	}
	return userToView(rec), nil
}

// CreateUser adds a new account with strict RBAC and explicit site_scope_mode.
// Allocating a monotonically increasing UserGen prevents old sessions or MFA
// challenges from resurrecting if a deleted username is recreated.
func (m *Manager) CreateUser(req CreateUserRequest) (UserView, error) {
	username := strings.TrimSpace(req.Username)
	if err := validateUsername(username); err != nil {
		return UserView{}, err
	}
	if err := validatePassword(req.Password); err != nil {
		return UserView{}, err
	}
	role, mode, sites, err := validateRBACFields(req.Role, req.SiteScopeMode, req.AllowedSites)
	if err != nil {
		return UserView{}, err
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	hashed, err := m.hashPassword(username, req.Password)
	if err != nil {
		return UserView{}, err
	}

	var view UserView
	err = m.store.LockFile(setupLock, func() error {
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
			return lerr
		}
		if _, exists := us.Users[username]; exists {
			return ErrUserExists
		}
		rec := hashed
		rec.UserGen = allocNextUserGen(&us)
		rec.CredVersion = 1
		rec.Role = role
		rec.Enabled = enabled
		rec.SiteScopeMode = mode
		rec.AllowedSites = sites
		us.Users[username] = rec
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		view = userToView(rec)
		return nil
	})
	if err != nil {
		return UserView{}, err
	}
	return view, nil
}

// UpdateUser applies partial tri-state updates to an existing user.
// Disabling, demoting, or narrowing site scope bumps CredVersion and revokes sessions.
// Refuses disabling or demoting the last enabled admin.
func (m *Manager) UpdateUser(username string, req UpdateUserRequest) (UserView, error) {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return UserView{}, err
	}
	var view UserView
	var revoke bool
	err := m.store.LockFile(setupLock, func() error {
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
		next, shouldRevoke, aerr := applyUserPatch(us, prev, req)
		if aerr != nil {
			return aerr
		}
		next.UpdatedAt = m.nowFn().Format(time.RFC3339)
		us.Users[username] = next
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		revoke = shouldRevoke
		view = userToView(next)
		return nil
	})
	if err != nil {
		return UserView{}, err
	}
	if revoke {
		m.clearUserMFATransient(username)
		m.RevokeUserSessions(username)
	}
	return view, nil
}

func applyUserPatch(us usersStore, prev UserRecord, req UpdateUserRequest) (UserRecord, bool, error) {
	next := prev
	next.AllowedSites = copyStringSlice(prev.AllowedSites)

	if req.Role != nil {
		next.Role = *req.Role
	}
	if req.Enabled != nil {
		next.Enabled = *req.Enabled
	}
	if req.SiteScopeMode != nil {
		next.SiteScopeMode = *req.SiteScopeMode
	}
	if req.AllowedSites != nil {
		next.AllowedSites = copyStringSlice(*req.AllowedSites)
	}

	role, mode, sites, err := validateRBACFields(next.Role, next.SiteScopeMode, next.AllowedSites)
	if err != nil {
		return UserRecord{}, false, err
	}
	next.Role = role
	next.SiteScopeMode = mode
	next.AllowedSites = sites

	wasEnabledAdmin := prev.Role == RoleAdmin && prev.Enabled
	isEnabledAdmin := next.Role == RoleAdmin && next.Enabled
	if wasEnabledAdmin && !isEnabledAdmin && enabledAdminCount(us) <= 1 {
		return UserRecord{}, false, ErrLastAdmin
	}

	shouldRevoke := (prev.Enabled && !next.Enabled) ||
		roleRank(next.Role) < roleRank(prev.Role) ||
		(prev.SiteScopeMode == SiteScopeAll && next.SiteScopeMode == SiteScopeRestricted) ||
		(prev.SiteScopeMode == SiteScopeRestricted && next.SiteScopeMode == SiteScopeRestricted && sitesNarrowed(prev.AllowedSites, next.AllowedSites))

	if shouldRevoke {
		if next.CredVersion == 0 {
			next.CredVersion = 1
		}
		next.CredVersion++
	}
	return next, shouldRevoke, nil
}

// DeleteUser removes username from users.json (refusing to delete the last
// enabled admin), cleans its TOTP secret, and revokes all active sessions.
func (m *Manager) DeleteUser(username string) error {
	username = strings.TrimSpace(username)
	if err := validateUsername(username); err != nil {
		return err
	}
	var deleted bool
	var cleanupErr error
	err := m.store.LockFile(setupLock, func() error {
		us, lerr := m.loadUsersStoreLocked()
		if lerr != nil {
			if errors.Is(lerr, store.ErrNotFound) {
				return ErrUserNotFound
			}
			return lerr
		}
		rec, ok := us.Users[username]
		if !ok {
			return ErrUserNotFound
		}
		if rec.Role == RoleAdmin && rec.Enabled && enabledAdminCount(us) <= 1 {
			return ErrLastAdmin
		}
		if us.NextUserGen < rec.UserGen {
			us.NextUserGen = rec.UserGen
		}
		delete(us.Users, username)
		if werr := m.writeUsersStoreLocked(us); werr != nil {
			return werr
		}
		deleted = true
		// Clean up TOTP secret after users.json is updated (strict lock order).
		cleanupErr = m.deleteTOTPSecretBestEffortLocked(username)
		return nil
	})
	if err != nil {
		return err
	}
	if deleted {
		m.clearUserMFATransient(username)
		m.RevokeUserSessions(username)
	}
	return cleanupErr
}

// AdminResetPassword rotates an existing user's password while strictly preserving
// all RBAC, Enabled, SiteScopeMode, AllowedSites, UserGen, TOTP, and recovery code fields.
func (m *Manager) AdminResetPassword(username, newPassword string) error {
	return m.SetPassword(username, newPassword)
}

// ListSessions returns active valid sessions. Non-admin actors can see only their
// own sessions; admins can see all sessions or filter by username.
func (m *Manager) ListSessions(actor Principal, filterUser string) []SessionView {
	filterUser = strings.TrimSpace(filterUser)
	now := m.nowFn()
	isAdmin := actor.HasScope(ScopeAdmin)

	m.sessMu.Lock()
	m.refreshSessionsCacheLocked()
	if m.sessionsErr != nil {
		m.sessMu.Unlock()
		return []SessionView{}
	}
	m.refreshUsersCacheLocked()
	out := make([]SessionView, 0, len(m.sessions))
	for _, sess := range m.sessions {
		if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > SessionIdleTTL {
			continue
		}
		if !m.sessionUserValidNoDeleteLocked(sess) {
			continue
		}
		if !isAdmin && sess.Username != actor.Name {
			continue
		}
		if filterUser != "" && sess.Username != filterUser {
			continue
		}
		method := sess.AuthMethod
		if method == "" {
			method = AuthMethodPassword
		}
		out = append(out, SessionView{
			ID:         sess.ID,
			Username:   sess.Username,
			RemoteIP:   sess.RemoteIP,
			UserAgent:  sess.UserAgent,
			AuthMethod: method,
			CreatedAt:  sess.CreatedAt.UTC().Format(time.RFC3339),
			LastSeen:   sess.LastSeen.UTC().Format(time.RFC3339),
			ExpiresAt:  sess.ExpiresAt.UTC().Format(time.RFC3339),
			IsCurrent:  actor.SessionID != "" && sess.ID == actor.SessionID,
		})
	}
	m.sessMu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// RevokeSessionByID revokes an active session by its public sess_<12hex> ID and
// persists sessions.json atomically under sessions.lock. Non-admins may only revoke their own sessions.
func (m *Manager) RevokeSessionByID(actor Principal, sessionID string) error {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return ErrSessionNotFound
	}
	isAdmin := actor.HasScope(ScopeAdmin)

	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	return m.mutateSessionsLocked(m.nowFn(), func(disk map[string]Session) (bool, error) {
		for k, sess := range disk {
			if sess.ID != sessionID {
				continue
			}
			if !isAdmin && sess.Username != actor.Name {
				return false, ErrForbidden
			}
			delete(disk, k)
			return true, nil
		}
		return false, ErrSessionNotFound
	})
}

// RevokeOtherSessions revokes every session belonging to username except keepSessionID
// and persists sessions.json atomically under sessions.lock.
func (m *Manager) RevokeOtherSessions(username, keepSessionID string) (int, error) {
	revoked := 0
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	err := m.mutateSessionsLocked(m.nowFn(), func(disk map[string]Session) (bool, error) {
		for k, sess := range disk {
			if sess.Username != username {
				continue
			}
			if keepSessionID != "" && sess.ID == keepSessionID {
				continue
			}
			delete(disk, k)
			revoked++
		}
		return revoked > 0, nil
	})
	if err != nil {
		return revoked, err
	}
	return revoked, nil
}

func generateSessionPublicID(existing map[string]Session) (string, error) {
	used := make(map[string]bool, len(existing))
	for _, s := range existing {
		if s.ID != "" {
			used[s.ID] = true
		}
	}
	return generateUniqueSessionID(used)
}

func generateUniqueSessionID(used map[string]bool) (string, error) {
	var raw [sessionIDRandBytes]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		id := sessionIDPrefix + hex.EncodeToString(raw[:])
		if !used[id] {
			used[id] = true
			return id, nil
		}
	}
	return "", errors.New("failed to generate unique session ID")
}

// SanitizeUserAgent strips control characters and truncates ua safely to 200 UTF-8 bytes.
func SanitizeUserAgent(ua string) string {
	var b strings.Builder
	b.Grow(min(len(ua), maxUserAgentBytes))
	for _, r := range strings.TrimSpace(ua) {
		if r < 0x20 || r == 0x7f {
			continue
		}
		n := utf8.RuneLen(r)
		if n <= 0 {
			continue
		}
		if b.Len()+n > maxUserAgentBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sessionMatchesUserGen(sess Session, u UserRecord) bool {
	if sess.UserGen == u.UserGen {
		return true
	}
	// Allow pre-v3.4.0 migrated sessions (UserGen=0) only for generation-1 users.
	return sess.UserGen == 0 && u.UserGen == 1
}
