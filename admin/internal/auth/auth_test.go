package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestSetupTokenPersistenceLockoutAndConsume(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	m.nowFn = func() time.Time { return now }

	s1, err := m.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	// Simulated restart must preserve the exact token and expiry.
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2.nowFn = func() time.Time { return now }
	s2, err := m2.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	if s1.Token != s2.Token || s1.ExpiresAt != s2.ExpiresAt {
		t.Fatalf("setup token reset across restart: %+v vs %+v", s1, s2)
	}

	// 10 failed attempts lock setup persistently.
	for i := 0; i < SetupMaxFailures-1; i++ {
		if cerr := m2.ConsumeSetup("wrong-token", "admin", "StrongPassw0rd!123"); !errors.Is(cerr, ErrSetupInvalid) {
			t.Fatalf("attempt %d: expected ErrSetupInvalid, got %v", i+1, cerr)
		}
	}
	if cerr := m2.ConsumeSetup("wrong-token", "admin", "StrongPassw0rd!123"); !errors.Is(cerr, ErrSetupLocked) {
		t.Fatalf("expected ErrSetupLocked on 10th failure, got %v", cerr)
	}
	// Even right token fails while locked.
	if cerr := m2.ConsumeSetup(s2.Token, "admin", "StrongPassw0rd!123"); !errors.Is(cerr, ErrSetupLocked) {
		t.Fatalf("expected ErrSetupLocked even with valid token, got %v", cerr)
	}

	// reset-setup unlocks & issues a new token.
	s3, err := m2.ResetSetup()
	if err != nil {
		t.Fatal(err)
	}
	if s3.Token == s2.Token {
		t.Fatal("expected fresh token after reset-setup")
	}

	// Expired token is rejected.
	m2.nowFn = func() time.Time { return now.Add(SetupTTL + time.Second) }
	if err := m2.ConsumeSetup(s3.Token, "admin", "StrongPassw0rd!123"); !errors.Is(err, ErrSetupExpired) {
		t.Fatalf("expected ErrSetupExpired, got %v", err)
	}

	// Reset clock, consume once succeeds, second consume fails.
	m2.nowFn = func() time.Time { return now }
	if err := m2.ConsumeSetup(s3.Token, "admin", "StrongPassw0rd!123"); err != nil {
		t.Fatalf("expected setup success, got %v", err)
	}
	if err := m2.ConsumeSetup(s3.Token, "admin", "StrongPassw0rd!123"); !errors.Is(err, ErrSetupConsumed) {
		t.Fatalf("expected ErrSetupConsumed, got %v", err)
	}

	// Password login + concurrent PBKDF2 safety (match Authenticate's
	// authOpPBKDF2Sem cap so slow 2-vCPU CI -race runners never hit the 2s
	// ErrAuthBusy DoS guard).
	var wg sync.WaitGroup
	for i := 0; i < MaxAuthOpPBKDF2InFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m2.Authenticate("admin", "StrongPassw0rd!123"); err != nil {
				t.Errorf("auth failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if err := m2.Authenticate("admin", "wrong-password"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("expected ErrInvalidCreds, got %v", err)
	}
}

func TestSessionCSRFAllowlistAndRateLimit(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pfx := netip.MustParsePrefix("10.0.0.0/8")
	m, err := NewManager(st, []netip.Prefix{pfx}, "/secret")
	if err != nil {
		t.Fatal(err)
	}

	// Allowlist must NOT trust X-Forwarded-For!
	rSpoof := httptest.NewRequest("GET", "/secret/api/v1/health", http.NoBody)
	rSpoof.RemoteAddr = "203.0.113.5:12345"
	rSpoof.Header.Set("X-Forwarded-For", "10.0.0.1")
	if m.AllowRemoteIP(rSpoof) {
		t.Fatal("allowlist trusted spoofed X-Forwarded-For")
	}
	rOK := httptest.NewRequest("GET", "/secret/api/v1/health", http.NoBody)
	rOK.RemoteAddr = "10.1.2.3:4567"
	if !m.AllowRemoteIP(rOK) {
		t.Fatal("expected 10.1.2.3 allowed")
	}

	// Session & CSRF.
	sid, sess, err := m.CreateSession("admin", "10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/v1/sites", http.NoBody)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sid})
	_, got, err := m.GetSession(req)
	if err != nil || got.Username != "admin" {
		t.Fatalf("GetSession failed: %v", err)
	}
	if err := VerifyCSRF(req, sess); !errors.Is(err, ErrBadCSRF) {
		t.Fatalf("expected ErrBadCSRF without header, got %v", err)
	}
	req.Header.Set("X-CSRF-Token", sess.CSRFToken)
	if err := VerifyCSRF(req, sess); err != nil {
		t.Fatalf("expected valid CSRF, got %v", err)
	}

	// Bounded rate limiter with eviction.
	rl := NewRateLimiter(2, time.Minute, 2)
	base := time.Now()
	if !rl.Allow("a", base) {
		t.Fatal("first request should be allowed")
	}
	if !rl.Allow("a", base) {
		t.Fatal("second request should be allowed")
	}
	if rl.Allow("a", base) {
		t.Fatal("third request should be rate limited")
	}
	_ = rl.Allow("b", base)
	_ = rl.Allow("c", base) // evicts "a"
	if !rl.Allow("a", base) {
		t.Fatal("expected evicted key to be allowed again")
	}
}

func TestCrossProcessSessionRevocation(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m1, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}

	if _, cerr := m1.CreateUser(CreateUserRequest{
		Username:      "admin",
		Password:      "InitialStrongPass!1",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	}); cerr != nil {
		t.Fatal(cerr)
	}
	sid, _, err := m1.CreateSession("admin", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sid})

	if _, _, err := m1.GetSession(req); err != nil {
		t.Fatalf("expected active session before reset: %v", err)
	}
	if _, err := m1.ValidateSession(req); err != nil {
		t.Fatalf("expected ValidateSession ok before reset: %v", err)
	}

	// Simulate CLI `litehttpd-admin reset-password` running in a separate process.
	if err := m2.SetPassword("admin", "RotatedStrongPass!2"); err != nil {
		t.Fatal(err)
	}

	// Running daemon (m1) must immediately reject the session via CredVersion check.
	if _, err := m1.ValidateSession(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected ValidateSession to revoke session after external reset, got %v", err)
	}
	if _, _, err := m1.GetSession(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected GetSession to revoke session after external reset, got %v", err)
	}
}

func TestSetupCrashResidueAndNoPBKDF2OnInvalidToken(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	setup, err := m.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}

	// Invalid setup token must NOT invoke PBKDF2.
	before := m.pbkdf2Calls.Load()
	if cerr := m.ConsumeSetup("wrong-token", "admin", "StrongPassw0rd!123"); !errors.Is(cerr, ErrSetupInvalid) {
		t.Fatalf("expected ErrSetupInvalid, got %v", cerr)
	}
	if got := m.pbkdf2Calls.Load(); got != before {
		t.Fatalf("invalid setup token burned PBKDF2: before=%d after=%d", before, got)
	}

	// Simulate crash between writing users.json and marking setup.json consumed.
	if _, cerr := m.CreateUser(CreateUserRequest{
		Username:      "admin",
		Password:      "ExistingStrongPass!1",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	}); cerr != nil {
		t.Fatal(cerr)
	}
	if werr := st.WriteJSON(setupFile, SetupState{
		Token:     setup.Token,
		CreatedAt: setup.CreatedAt,
		ExpiresAt: setup.ExpiresAt,
		Consumed:  false,
	}); werr != nil {
		t.Fatal(werr)
	}

	status, err := m.SetupStatus()
	if err != nil || status.NeedsSetup {
		t.Fatalf("expected NeedsSetup=false when users.json exists, got %+v err=%v", status, err)
	}
	ensured, err := m.EnsureSetupToken()
	if err != nil || !ensured.Consumed || ensured.Token != "" {
		t.Fatalf("expected EnsureSetupToken to return consumed and clear residue, got %+v err=%v", ensured, err)
	}
	if err := m.ConsumeSetup(setup.Token, "admin", "AnotherStrongPass!2"); !errors.Is(err, ErrSetupConsumed) {
		t.Fatalf("expected ErrSetupConsumed when users.json exists, got %v", err)
	}
}

func TestManagerHelpersCookiesAndRateLimiters(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "/p1")
	if err != nil {
		t.Fatal(err)
	}
	if m.SecretPrefix() != "/p1" {
		t.Fatalf("unexpected prefix: %q", m.SecretPrefix())
	}
	has, err := m.HasUsers()
	if err != nil || has {
		t.Fatalf("expected no users, got %v %v", has, err)
	}
	m.UpdatePolicy(nil, "/p2")
	if m.SecretPrefix() != "/p2" {
		t.Fatalf("unexpected updated prefix: %q", m.SecretPrefix())
	}
	if _, err = m.EnsureSetupToken(); err != nil {
		t.Fatal(err)
	}
	if ss, rerr := m.ReadSetupState(); rerr != nil || ss.Token == "" {
		t.Fatalf("ReadSetupState failed: %+v %v", ss, rerr)
	}
	if _, cerr := m.CreateUser(CreateUserRequest{
		Username:      "ops",
		Password:      "StrongOpsPassw0rd!9",
		Role:          RoleOperator,
		SiteScopeMode: SiteScopeAll,
	}); cerr != nil {
		t.Fatal(cerr)
	}
	users, err := m.ListUsernames()
	if err != nil || len(users) != 1 || users[0] != "ops" {
		t.Fatalf("unexpected users: %+v %v", users, err)
	}
	sid, _, err := m.CreateSession("ops", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	SetSessionCookie(rec, sid)
	if len(rec.Result().Cookies()) != 1 {
		t.Fatal("expected session cookie set")
	}
	rec2 := httptest.NewRecorder()
	ClearSessionCookie(rec2)
	if len(rec2.Result().Cookies()) != 1 || rec2.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("expected cleared cookie")
	}
	req := httptest.NewRequest("GET", "/p2/api/v1/auth/me", http.NoBody)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sid})
	m.RevokeSession(req)
	if _, _, gerr := m.GetSession(req); !errors.Is(gerr, ErrNoSession) {
		t.Fatalf("expected revoked session error, got %v", gerr)
	}
	if !m.AllowAuthRequest("127.0.0.1") || !m.AllowAPIRequest("127.0.0.1") {
		t.Fatal("expected initial requests allowed")
	}
	if fp := FormatFingerprint([]byte{0xab, 0xcd, 0xef}); fp == "" || len(fp) != 95 {
		t.Fatalf("unexpected fingerprint: %q", fp)
	}
}

func TestCrossProcessSessionLockPreservesUnrelatedSessions(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	now := base
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		now = ts
		clockMu.Unlock()
	}

	m1, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m1.nowFn = getNow

	for _, u := range []CreateUserRequest{
		{Username: "alice", Password: "AliceStrongPass!12", Role: RoleAdmin, SiteScopeMode: SiteScopeAll},
		{Username: "bob", Password: "BobStrongPassw0rd!1", Role: RoleOperator, SiteScopeMode: SiteScopeAll},
		{Username: "carol", Password: "CarolStrongPass!12", Role: RoleViewer, SiteScopeMode: SiteScopeAll},
	} {
		if _, cerr := m1.CreateUser(u); cerr != nil {
			t.Fatal(cerr)
		}
	}

	// Daemon m1 creates active sessions for alice (sA1, sA2) and bob (sB).
	sA1Raw, sA1, err := m1.CreateSession("alice", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sA2Raw, sA2, err := m1.CreateSession("alice", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	sBRaw, _, err := m1.CreateSession("bob", "10.0.0.3")
	if err != nil {
		t.Fatal(err)
	}

	// Independent CLI manager m2 starts with stale snapshot {sA1, sA2, sB}.
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2.nowFn = getNow

	// Daemon m1 revokes sA1 and creates sA3 AFTER m2 already loaded its snapshot.
	adminP := m1.PrincipalForSession(sA2)
	if rerr := m1.RevokeSessionByID(adminP, sA1.ID); rerr != nil {
		t.Fatal(rerr)
	}
	sA3Raw, sA3, err := m1.CreateSession("alice", "10.0.0.4")
	if err != nil {
		t.Fatal(err)
	}

	// CLI m2 runs AdminResetTOTP on bob. It must revoke bob's session WITHOUT
	// wiping alice's sA2/sA3 or resurrecting revoked sA1.
	if rerr := m2.AdminResetTOTP("bob"); rerr != nil {
		t.Fatalf("AdminResetTOTP bob failed: %v", rerr)
	}

	makeReq := func(raw string) *http.Request {
		req := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: raw})
		return req
	}

	// Fresh m3 simulates daemon restart reading sessions.json from disk.
	m3, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m3.nowFn = getNow

	for name, mgr := range map[string]*Manager{"m1": m1, "m2": m2, "m3": m3} {
		if _, verr := mgr.ValidateSession(makeReq(sBRaw)); !errors.Is(verr, ErrNoSession) {
			t.Fatalf("%s: expected bob session revoked, got %v", name, verr)
		}
		if _, verr := mgr.ValidateSession(makeReq(sA1Raw)); !errors.Is(verr, ErrNoSession) {
			t.Fatalf("%s: revoked sA1 was resurrected! got %v", name, verr)
		}
		if _, verr := mgr.ValidateSession(makeReq(sA2Raw)); verr != nil {
			t.Fatalf("%s: expected alice sA2 preserved, got %v", name, verr)
		}
		if _, verr := mgr.ValidateSession(makeReq(sA3Raw)); verr != nil {
			t.Fatalf("%s: expected alice sA3 preserved, got %v", name, verr)
		}
	}

	// Interleaved create (m1) and individual revocation (m2) preserve both operations.
	sCRaw, _, err := m1.CreateSession("carol", "10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if rerr := m2.RevokeSessionByID(adminP, sA2.ID); rerr != nil {
		t.Fatalf("m2 RevokeSessionByID sA2 failed: %v", rerr)
	}
	if _, verr := m1.ValidateSession(makeReq(sA2Raw)); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("m1 did not observe m2 revocation of sA2: %v", verr)
	}
	if _, verr := m2.ValidateSession(makeReq(sCRaw)); verr != nil {
		t.Fatalf("m2 revocation lost m1's newly created carol session: %v", verr)
	}

	// Periodic LastSeen flush in m1 (>5m) must NOT resurrect a session revoked by m2.
	sA4Raw, sA4, err := m1.CreateSession("alice", "10.0.0.6")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = m1.GetSession(makeReq(sA4Raw)); err != nil {
		t.Fatalf("warm m1 cache for sA4: %v", err)
	}
	if rerr := m2.RevokeSessionByID(adminP, sA4.ID); rerr != nil {
		t.Fatalf("m2 revoke sA4 failed: %v", rerr)
	}
	setNow(base.Add(10 * time.Minute))
	if _, _, err = m1.GetSession(makeReq(sA4Raw)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected revoked sA4 rejected during flush window, got %v", err)
	}
	if _, verr := m3.ValidateSession(makeReq(sA4Raw)); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected sA4 absent on disk after m1 flush window, got %v", verr)
	}
	// RevokeOtherSessions on m2 keeps sA3 and drops nothing else (carol stays valid).
	if revoked, rerr := m2.RevokeOtherSessions("alice", sA3.ID); rerr != nil || revoked != 0 {
		t.Fatalf("expected 0 other alice sessions revoked, got %d err=%v", revoked, rerr)
	}
	if _, verr := m1.ValidateSession(makeReq(sA3Raw)); verr != nil {
		t.Fatalf("expected sA3 kept after RevokeOtherSessions, got %v", verr)
	}
	if _, verr := m1.ValidateSession(makeReq(sCRaw)); verr != nil {
		t.Fatalf("expected carol session still valid, got %v", verr)
	}
}
