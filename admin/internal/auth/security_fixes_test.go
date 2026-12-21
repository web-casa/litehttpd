package auth

import (
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestConsumeSetupRejectsEmptyStoredToken(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if werr := st.WriteJSON(setupFile, SetupState{
		Token:     "",
		ExpiresAt: m.nowFn().Add(10 * time.Minute).Format(time.RFC3339),
	}); werr != nil {
		t.Fatal(werr)
	}
	if cerr := m.ConsumeSetup("", "admin", "StrongPassw0rd!123"); !errors.Is(cerr, ErrSetupInvalid) {
		t.Fatalf("expected ErrSetupInvalid on empty stored token, got %v", cerr)
	}
}

func TestTokensCacheFailClosedOnReadError(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	_, plaintext, err := m.CreateAPIToken("ci-token", []string{ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, verr := m.ValidateBearerNoQuota(plaintext); verr != nil {
		t.Fatalf("expected valid token before corruption, got %v", verr)
	}
	// Corrupt api_tokens.json so ReadJSON fails; cache MUST fail closed rather than trust stale memory.
	tokPath := st.Path(apiTokensFile)
	if werr := os.WriteFile(tokPath, []byte("{corrupt-json"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(tokPath, future, future)

	if _, verr := m.ValidateBearerNoQuota(plaintext); !errors.Is(verr, ErrInvalidToken) {
		t.Fatalf("expected fail-closed ErrInvalidToken on corrupt api_tokens.json, got %v", verr)
	}
}

func TestSeparatePBKDF2SemaphoresAndIPv6Slash64AndBackoff(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if cap(m.loginPBKDF2Sem) != MaxLoginPBKDF2InFlight {
		t.Fatalf("loginPBKDF2Sem cap=%d, want %d", cap(m.loginPBKDF2Sem), MaxLoginPBKDF2InFlight)
	}
	if cap(m.authOpPBKDF2Sem) != MaxAuthOpPBKDF2InFlight {
		t.Fatalf("authOpPBKDF2Sem cap=%d, want %d", cap(m.authOpPBKDF2Sem), MaxAuthOpPBKDF2InFlight)
	}
	// Filling loginPBKDF2Sem must NOT block authOpPBKDF2Sem.
	for i := 0; i < MaxLoginPBKDF2InFlight; i++ {
		m.loginPBKDF2Sem <- struct{}{}
	}
	if aerr := m.acquireAuthOpPBKDF2(); aerr != nil {
		t.Fatalf("expected authOpPBKDF2Sem independent of loginPBKDF2Sem, got %v", aerr)
	}
	m.releaseAuthOpPBKDF2()
	for i := 0; i < MaxLoginPBKDF2InFlight; i++ {
		<-m.loginPBKDF2Sem
	}

	// IPv6 /64 prefix collapsing prevents address rotation bypass.
	if got1, got2 := NormalizeRateLimitKey("2001:db8:abcd:1::1"), NormalizeRateLimitKey("2001:db8:abcd:1:ffff:ffff:ffff:ffff"); got1 != got2 || got1 != "2001:db8:abcd:1::/64" {
		t.Fatalf("expected IPv6 /64 collapse, got %q and %q", got1, got2)
	}
	if got := NormalizeRateLimitKey("::ffff:192.0.2.1"); got != "192.0.2.1" {
		t.Fatalf("expected IPv4-mapped IPv6 unmapped, got %q", got)
	}
	rl := NewRateLimiter(2, time.Minute, 16)
	now := time.Now().UTC()
	if !rl.Allow("2001:db8:1:2::1", now) || !rl.Allow("2001:db8:1:2::2", now) || rl.Allow("2001:db8:1:2::3", now) {
		t.Fatal("expected IPv6 /64 rotation to share rate limit bucket")
	}

	// Per-(normalizedIP, username) exponential backoff after consecutive failures.
	if m.isLoginBackoffActive("198.51.100.1", "alice", now) {
		t.Fatal("unexpected initial backoff")
	}
	for i := 0; i < loginBackoffThreshold; i++ {
		m.recordLoginFailure("198.51.100.1", "Alice", now)
	}
	if !m.isLoginBackoffActive("198.51.100.1", "alice", now.Add(time.Second)) {
		t.Fatal("expected backoff active after threshold failures for same IP+user")
	}
	// Different IP must NOT be locked out!
	if m.isLoginBackoffActive("203.0.113.9", "alice", now.Add(time.Second)) {
		t.Fatal("remote attacker IP must not lock out admin on a different IP")
	}
	// IPv6 /64 rotation shares the normalized IP backoff key.
	for i := 0; i < loginBackoffThreshold; i++ {
		m.recordLoginFailure("2001:db8:abcd:1::1", "alice", now)
	}
	if !m.isLoginBackoffActive("2001:db8:abcd:1::ffff", "alice", now.Add(time.Second)) {
		t.Fatal("expected IPv6 /64 addresses to share login backoff bucket")
	}
	if m.isLoginBackoffActive("198.51.100.1", "alice", now.Add(loginBackoffBase+time.Second)) {
		t.Fatal("expected backoff expired after base duration")
	}
	m.resetLoginBackoff("198.51.100.1", "alice")
	if m.isLoginBackoffActive("198.51.100.1", "alice", now) {
		t.Fatal("expected backoff cleared after reset")
	}
	m.resetAllLoginBackoffForUser("alice")
	if m.isLoginBackoffActive("2001:db8:abcd:1::1", "alice", now) {
		t.Fatal("expected resetAllLoginBackoffForUser to clear all IP entries for user")
	}
}

func TestEvictIfFullProtectsAdminAndEnforcesPerUserCap(t *testing.T) {
	now := time.Now().UTC()
	roles := map[string]string{
		"admin":  RoleAdmin,
		"op":     RoleOperator,
		"viewer": RoleViewer,
	}
	roleOf := func(u string) string { return roles[u] }

	// 1. Per-user cap evicts oldest session of same user before touching others.
	sessions := make(map[string]Session)
	for i := 0; i < MaxSessionsPerUser; i++ {
		sessions[fmt.Sprintf("op_%d", i)] = Session{
			Username: "op",
			LastSeen: now.Add(time.Duration(i) * time.Second),
		}
	}
	sessions["admin_0"] = Session{Username: "admin", LastSeen: now.Add(-10 * time.Hour)}
	if err := evictIfFullMap(sessions, "op", RoleOperator, roleOf); err != nil {
		t.Fatalf("expected per-user eviction success, got %v", err)
	}
	if _, ok := sessions["op_0"]; ok {
		t.Fatal("expected oldest op session evicted")
	}
	if _, ok := sessions["admin_0"]; !ok {
		t.Fatal("admin session must remain untouched during per-user eviction")
	}

	// 2. Global cap full of admins: viewer CANNOT evict any admin session!
	adminOnly := make(map[string]Session, MaxSessions)
	for i := 0; i < MaxSessions; i++ {
		adminOnly[fmt.Sprintf("adm_%d", i)] = Session{
			Username: "admin",
			LastSeen: now.Add(time.Duration(i) * time.Second),
		}
	}
	if err := evictIfFullMap(adminOnly, "viewer", RoleViewer, roleOf); !errors.Is(err, ErrSessionLimitReached) {
		t.Fatalf("expected ErrSessionLimitReached when viewer tries to evict admin, got %v", err)
	}
	if len(adminOnly) != MaxSessions {
		t.Fatalf("admin sessions were evicted! len=%d", len(adminOnly))
	}

	// 3. Global cap with 255 admins + 1 viewer: operator evicts viewer, NOT admin!
	mixed := make(map[string]Session, MaxSessions)
	for i := 0; i < MaxSessions-1; i++ {
		mixed[fmt.Sprintf("adm_%d", i)] = Session{
			Username: "admin",
			LastSeen: now.Add(-time.Duration(MaxSessions-i) * time.Second),
		}
	}
	mixed["viewer_newest"] = Session{Username: "viewer", LastSeen: now.Add(time.Hour)}
	if err := evictIfFullMap(mixed, "op", RoleOperator, roleOf); err != nil {
		t.Fatalf("expected operator to evict viewer slot, got %v", err)
	}
	if _, ok := mixed["viewer_newest"]; ok {
		t.Fatal("expected viewer session evicted before admin")
	}
	if _, ok := mixed["adm_0"]; !ok {
		t.Fatal("oldest admin session must NOT be evicted when viewer exists")
	}
}

func TestLoginBackoffIgnoresNonexistentUsers(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := m.nowFn()
	// Pre-populate a real user and fail its login from attacker IP.
	if _, cerr := m.CreateUser(CreateUserRequest{
		Username:      "realadmin",
		Password:      "StrongAdminPass!123",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	}); cerr != nil {
		t.Fatal(cerr)
	}
	for i := 0; i < loginBackoffThreshold; i++ {
		m.recordLoginFailure("198.51.100.77", "realadmin", now)
	}
	if _, exists, verr := m.verifyPasswordSnapshotWithSemEx("no-such-user", "wrongpass1234", m.acquireLoginPBKDF2, m.releaseLoginPBKDF2); !errors.Is(verr, ErrInvalidCreds) || exists {
		t.Fatalf("expected (exists=false, ErrInvalidCreds), got exists=%v err=%v", exists, verr)
	}
	// Verify AuthenticateLogin does NOT insert nonexistent user into loginBackoff.
	if _, lerr := m.AuthenticateLogin("ghost-user-999", "wrongpass1234", "198.51.100.88", "test"); !errors.Is(lerr, ErrInvalidCreds) {
		t.Fatalf("expected ErrInvalidCreds for ghost user, got %v", lerr)
	}
	m.loginBackoffMu.Lock()
	_, ghostTracked := m.loginBackoff[loginBackoffKey("198.51.100.88", "ghost-user-999")]
	_, realTracked := m.loginBackoff[loginBackoffKey("198.51.100.77", "realadmin")]
	m.loginBackoffMu.Unlock()
	if ghostTracked {
		t.Fatal("nonexistent username must NOT be tracked in loginBackoff map")
	}
	if !realTracked {
		t.Fatal("existing username backoff entry must remain intact")
	}
}
