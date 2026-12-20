package auth

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func newTestManager(t *testing.T, base time.Time) (*Manager, *store.Store, *time.Time) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := base.UTC()
	m.nowFn = func() time.Time { return now }
	return m, st, &now
}

func TestPasswordResetPreservesRBACAndMFA(t *testing.T) {
	m, st, now := newTestManager(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	// Nonexistent user must be rejected without creating a record (P0-1).
	if err := m.SetPassword("ghost", "ValidPassw0rd!123"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound on empty store, got %v", err)
	}

	view, err := m.CreateUser(CreateUserRequest{
		Username:      "alice",
		Password:      "InitialPassw0rd!1",
		Role:          RoleOperator,
		SiteScopeMode: SiteScopeRestricted,
		AllowedSites:  []string{"Beta.Example", "alpha.example", "alpha.example"},
	})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if len(view.AllowedSites) != 2 || view.AllowedSites[0] != "alpha.example" || view.AllowedSites[1] != "beta.example" {
		t.Fatalf("unexpected normalized allowed_sites: %+v", view.AllowedSites)
	}

	// Enroll TOTP on alice.
	setup, err := m.BeginTOTPSetup("alice")
	if err != nil {
		t.Fatalf("BeginTOTPSetup failed: %v", err)
	}
	rawKey, err := base32NoPad.DecodeString(setup.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	code, err := ComputeTOTP(rawKey, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	rawCookie, _, recCodes, err := m.ConfirmTOTPEnable("alice", code, "", "198.51.100.1", "TestAgent/1.0")
	if err != nil {
		t.Fatalf("ConfirmTOTPEnable failed: %v", err)
	}
	if len(recCodes) != RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", RecoveryCodeCount, len(recCodes))
	}

	var before usersStore
	if rerr := st.ReadJSON(usersFile, &before); rerr != nil {
		t.Fatal(rerr)
	}
	bRec := before.Users["alice"]

	// Reset password must NOT clobber RBAC, Enabled, SiteScopeMode, AllowedSites, UserGen, TOTP, or RecoveryCodeHashes.
	if serr := m.AdminResetPassword("alice", "RotatedPassw0rd!2"); serr != nil {
		t.Fatalf("AdminResetPassword failed: %v", serr)
	}
	var after usersStore
	if rerr := st.ReadJSON(usersFile, &after); rerr != nil {
		t.Fatal(rerr)
	}
	aRec := after.Users["alice"]
	if aRec.UserGen != bRec.UserGen ||
		aRec.Role != RoleOperator ||
		!aRec.Enabled ||
		aRec.SiteScopeMode != SiteScopeRestricted ||
		strings.Join(aRec.AllowedSites, ",") != "alpha.example,beta.example" ||
		!aRec.TOTPEnabled ||
		aRec.TOTPLastStep != bRec.TOTPLastStep ||
		len(aRec.RecoveryCodeHashes) != RecoveryCodeCount ||
		aRec.CreatedAt != bRec.CreatedAt {
		t.Fatalf("SetPassword clobbered fields:\nbefore=%+v\nafter=%+v", bRec, aRec)
	}
	if aRec.CredVersion != bRec.CredVersion+1 {
		t.Fatalf("expected CredVersion incremented: before=%d after=%d", bRec.CredVersion, aRec.CredVersion)
	}

	// Old session must be revoked.
	req := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: rawCookie})
	if _, verr := m.ValidateSession(req); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected old session revoked after password reset, got %v", verr)
	}

	// Disabled user password reset preserves Enabled=false and login stays rejected.
	disabled := false
	if _, uerr := m.UpdateUser("alice", UpdateUserRequest{Enabled: &disabled}); uerr != nil {
		t.Fatal(uerr)
	}
	if serr := m.SetPassword("alice", "AnotherPassw0rd!3"); serr != nil {
		t.Fatal(serr)
	}
	gotAlice, err := m.GetUser("alice")
	if err != nil || gotAlice.Enabled {
		t.Fatalf("expected Enabled=false preserved, got %+v err=%v", gotAlice, err)
	}
	if err := m.Authenticate("alice", "AnotherPassw0rd!3"); !errors.Is(err, ErrInvalidCreds) {
		t.Fatalf("expected disabled user login rejected with ErrInvalidCreds, got %v", err)
	}

	// Nonexistent user on populated store still returns ErrUserNotFound.
	if err := m.SetPassword("nobody", "ValidPassw0rd!123"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for nonexistent user, got %v", err)
	}
}

func TestLegacyMigrationStrictV2AndFailClosedUsersStore(t *testing.T) {
	m, st, _ := newTestManager(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	// Write a legacy v1 users.json lacking schema_version, role, enabled, site_scope_mode, user_gen.
	legacy := `{
  "users": {
    "legacyadmin": {
      "username": "legacyadmin",
      "salt_hex": "00112233445566778899aabbccddeeff",
      "hash_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
      "iterations": 600000,
      "cred_version": 1,
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": "2026-01-01T00:00:00Z"
    }
  }
}`
	if err := store.AtomicWrite(st.Path(usersFile), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	users, err := m.ListUsers()
	if err != nil || len(users) != 1 {
		t.Fatalf("ListUsers legacy failed: %+v err=%v", users, err)
	}
	u := users[0]
	if u.Role != RoleAdmin || !u.Enabled || u.SiteScopeMode != SiteScopeAll || u.UserGen != 1 {
		t.Fatalf("unexpected migrated legacy user: %+v", u)
	}

	// Next write upgrades users.json to schema_version=2.
	if serr := m.SetPassword("legacyadmin", "UpgradedPassw0rd!1"); serr != nil {
		t.Fatal(serr)
	}
	var disk usersStore
	if rerr := st.ReadJSON(usersFile, &disk); rerr != nil || disk.SchemaVersion != UsersSchemaVersion || disk.NextUserGen < 1 {
		t.Fatalf("expected schema v2 persisted, got %+v err=%v", disk, rerr)
	}

	// Strict v2 rejections: empty/unknown role, unknown scope mode, admin with restricted sites, user_gen=0, future schema.
	badPayloads := []string{
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 1, "role": "", "enabled": true, "site_scope_mode": "all"}}}`,
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 1, "role": "super", "enabled": true, "site_scope_mode": "all"}}}`,
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 1, "role": "operator", "enabled": true, "site_scope_mode": ""}}}`,
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 1, "role": "admin", "enabled": true, "site_scope_mode": "restricted"}}}`,
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 1, "role": "admin", "enabled": true, "site_scope_mode": "all", "allowed_sites": ["a.example"]}}}`,
		`{"schema_version": 2, "users": {"a": {"username": "a", "user_gen": 0, "role": "viewer", "enabled": true, "site_scope_mode": "all"}}}`,
		`{"schema_version": 99, "users": {}}`,
	}
	for i, raw := range badPayloads {
		if werr := store.AtomicWrite(st.Path(usersFile), []byte(raw), 0o600); werr != nil {
			t.Fatal(werr)
		}
		if _, lerr := m.ListUsers(); !errors.Is(lerr, ErrUsersStoreInvalid) {
			t.Fatalf("payload %d: expected ErrUsersStoreInvalid, got %v", i, lerr)
		}
	}

	// Restore valid state, create setup.json + session, then verify P1-2 fail-closed on missing/corrupt users.json.
	if rerr := os.Remove(st.Path(usersFile)); rerr != nil {
		t.Fatal(rerr)
	}
	m2, st2, _ := newTestManager(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	setup, err := m2.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	if cerr := m2.ConsumeSetup(setup.Token, "rootadmin", "RootStrongPass!123"); cerr != nil {
		t.Fatal(cerr)
	}
	sid, _, err := m2.CreateSession("rootadmin", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sid})
	if _, _, err := m2.GetSession(req); err != nil {
		t.Fatalf("expected valid session before tampering: %v", err)
	}

	// Corrupt users.json -> must fail closed!
	if err := store.AtomicWrite(st2.Path(usersFile), []byte("{bad-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.ValidateSession(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected fail-closed on corrupt users.json, got %v", err)
	}
	if _, _, err := m2.GetSession(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected fail-closed GetSession on corrupt users.json, got %v", err)
	}

	// Delete users.json while setup.json exists -> must fail closed!
	if err := os.Remove(st2.Path(usersFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := m2.ValidateSession(req); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected fail-closed on missing users.json after init, got %v", err)
	}
}

func TestRBACSiteScopeUserGenAndLastAdmin(t *testing.T) {
	m, _, _ := newTestManager(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	// Create first enabled admin.
	a1, err := m.CreateUser(CreateUserRequest{
		Username:      "admin1",
		Password:      "AdminOnePassw0rd!1",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if a1.UserGen != 1 {
		t.Fatalf("expected UserGen=1, got %d", a1.UserGen)
	}

	// Reject admin with restricted site scope.
	if _, cerr := m.CreateUser(CreateUserRequest{
		Username:      "badadmin",
		Password:      "BadAdminPassw0rd!1",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeRestricted,
		AllowedSites:  []string{"one.example"},
	}); !errors.Is(cerr, ErrInvalidSiteScope) {
		t.Fatalf("expected ErrInvalidSiteScope for restricted admin, got %v", cerr)
	}

	// Last enabled admin cannot be deleted, disabled, or demoted.
	if derr := m.DeleteUser("admin1"); !errors.Is(derr, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin on delete, got %v", derr)
	}
	f := false
	if _, uerr := m.UpdateUser("admin1", UpdateUserRequest{Enabled: &f}); !errors.Is(uerr, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin on disable, got %v", uerr)
	}
	op := RoleOperator
	if _, uerr := m.UpdateUser("admin1", UpdateUserRequest{Role: &op}); !errors.Is(uerr, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin on demote, got %v", uerr)
	}

	// Empty allowed_sites with site_scope_mode="restricted" denies EVERY site (P1-6).
	zeroOp, err := m.CreateUser(CreateUserRequest{
		Username:      "zero-op",
		Password:      "ZeroOpPassw0rd!123",
		Role:          RoleOperator,
		SiteScopeMode: SiteScopeRestricted,
		AllowedSites:  []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if zeroOp.SiteScopeMode != SiteScopeRestricted || len(zeroOp.AllowedSites) != 0 {
		t.Fatalf("unexpected zero-op view: %+v", zeroOp)
	}
	zSid, _, err := m.CreateSession("zero-op", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	zReq := httptest.NewRequest("GET", "/api/v1/sites", http.NoBody)
	zReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: zSid})
	_, zSess, err := m.GetSession(zReq)
	if err != nil {
		t.Fatal(err)
	}
	zP := SessionPrincipal(zSess)
	if !zP.IsSiteRestricted() || zP.CanAccessSite("") || zP.CanAccessSite("example.com") {
		t.Fatalf("expected restricted empty AllowedSites to deny all sites: %+v", zP)
	}
	if !zP.HasScope(ScopeProxyWrite) || zP.HasScope(ScopeAdmin) {
		t.Fatalf("unexpected operator scopes: %+v", zP.Scopes)
	}

	// Tri-state PATCH: omitting AllowedSites keeps sites; explicit empty clears & revokes.
	modeRestricted := SiteScopeRestricted
	sitesTwo := []string{"site-a.example", "site-b.example"}
	if _, uerr := m.UpdateUser("zero-op", UpdateUserRequest{SiteScopeMode: &modeRestricted, AllowedSites: &sitesTwo}); uerr != nil {
		t.Fatal(uerr)
	}
	// Live Principal reflects updated AllowedSites immediately without re-login.
	liveP := m.PrincipalForSession(zSess)
	if !liveP.CanAccessSite("site-a.example") || liveP.CanAccessSite("site-c.example") {
		t.Fatalf("expected live Principal to allow site-a and deny site-c: %+v", liveP)
	}
	// Omitting AllowedSites keeps site-a and site-b.
	viewer := RoleViewer
	if u, uerr := m.UpdateUser("zero-op", UpdateUserRequest{Role: &viewer}); uerr != nil {
		t.Fatal(uerr)
	} else if len(u.AllowedSites) != 2 {
		t.Fatalf("omitted AllowedSites should persist, got %+v", u.AllowedSites)
	}
	// Role demotion revoked previous session!
	if _, verr := m.ValidateSession(zReq); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected demoted user session revoked, got %v", verr)
	}

	// Delete + recreate username allocates strictly higher UserGen so old sessions never resurrect.
	sidBeforeDel, _, err := m.CreateSession("zero-op", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	delReq := httptest.NewRequest("GET", "/api/v1/sites", http.NoBody)
	delReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sidBeforeDel})
	if derr := m.DeleteUser("zero-op"); derr != nil {
		t.Fatal(derr)
	}
	recreated, err := m.CreateUser(CreateUserRequest{
		Username:      "zero-op",
		Password:      "RecreatedPass!1234",
		Role:          RoleViewer,
		SiteScopeMode: SiteScopeAll,
	})
	if err != nil {
		t.Fatal(err)
	}
	if recreated.UserGen <= zeroOp.UserGen {
		t.Fatalf("expected monotonic UserGen > %d, got %d", zeroOp.UserGen, recreated.UserGen)
	}
	if _, err := m.ValidateSession(delReq); !errors.Is(err, ErrNoSession) {
		t.Fatalf("old session resurrected after delete+recreate: %v", err)
	}
}

func TestTOTPRFC6238VectorsAndReplayRejection(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test vectors (8 digits).
	key := []byte("12345678901234567890")
	vectors := []struct {
		ts   int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, tc := range vectors {
		got, err := computeHOTP(key, uint64(tc.ts/30), 8)
		if err != nil || got != tc.want {
			t.Fatalf("RFC 6238 ts=%d: got %q err=%v want %q", tc.ts, got, err, tc.want)
		}
	}

	// VerifyTOTPCode: +/-1 step window accepted, +/-2 rejected, replay rejected.
	now := time.Unix(1234567890, 0).UTC()
	curStep := now.Unix() / 30
	prevCode, _ := ComputeTOTP(key, now.Unix()-30)
	curCode, _ := ComputeTOTP(key, now.Unix())
	nextCode, _ := ComputeTOTP(key, now.Unix()+30)
	oldCode, _ := ComputeTOTP(key, now.Unix()-60)
	farCode, _ := ComputeTOTP(key, now.Unix()+60)

	if step, ok := VerifyTOTPCode(key, prevCode, now, 0); !ok || step != curStep-1 {
		t.Fatalf("expected prevCode accepted at step %d, got %d %v", curStep-1, step, ok)
	}
	if step, ok := VerifyTOTPCode(key, curCode, now, 0); !ok || step != curStep {
		t.Fatalf("expected curCode accepted at step %d, got %d %v", curStep, step, ok)
	}
	if step, ok := VerifyTOTPCode(key, nextCode, now, 0); !ok || step != curStep+1 {
		t.Fatalf("expected nextCode accepted at step %d, got %d %v", curStep+1, step, ok)
	}
	if _, ok := VerifyTOTPCode(key, oldCode, now, 0); ok {
		t.Fatal("expected -2 step code rejected")
	}
	if _, ok := VerifyTOTPCode(key, farCode, now, 0); ok {
		t.Fatal("expected +2 step code rejected")
	}
	if _, ok := VerifyTOTPCode(key, curCode, now, curStep); ok {
		t.Fatal("expected replayed same-step code rejected")
	}
	if _, ok := VerifyTOTPCode(key, prevCode, now, curStep); ok {
		t.Fatal("expected earlier-step code rejected after newer step used")
	}
	if _, ok := VerifyTOTPCode(key, "12ab56", now, 0); ok {
		t.Fatal("expected non-digit code rejected")
	}

	// Verify max otpauth:// URI length stays <= 148 bytes for 32-char username + 32-char Base32 secret.
	maxURI := FormatOTPAuthURI(DefaultTOTPIssuer, strings.Repeat("a", 32), strings.Repeat("A", 32))
	if len(maxURI) != 148 {
		t.Fatalf("expected max otpauth URI length 148, got %d (%q)", len(maxURI), maxURI)
	}
}

func TestTwoStageMFALoginRaceRateLimitRecoveryAndReconcile(t *testing.T) {
	m, st, now := newTestManager(t, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))

	if _, err := m.CreateUser(CreateUserRequest{
		Username:      "bob",
		Password:      "BobStrongPass!1234",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	}); err != nil {
		t.Fatal(err)
	}

	oldSID, _, err := m.CreateSession("bob", "198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	setup, err := m.BeginTOTPSetup("bob")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(setup.QRSVG, `<svg xmlns="http://www.w3.org/2000/svg"`) {
		t.Fatalf("unexpected QR SVG prefix: %q", setup.QRSVG[:min(60, len(setup.QRSVG))])
	}
	rawKey, err := base32NoPad.DecodeString(setup.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	code0, _ := ComputeTOTP(rawKey, now.Unix())
	newSID, newSess, recCodes, err := m.ConfirmTOTPEnable("bob", code0, oldSID, "198.51.100.1", "Browser/1.0")
	if err != nil {
		t.Fatalf("ConfirmTOTPEnable failed: %v", err)
	}
	if newSID == oldSID || newSess.AuthMethod != AuthMethodTOTP {
		t.Fatalf("expected rotated session with totp auth method, got %+v", newSess)
	}
	// Old session revoked on enable (anti-fixation).
	oldReq := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	oldReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: oldSID})
	if _, verr := m.ValidateSession(oldReq); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected old session revoked after TOTP enable, got %v", verr)
	}
	// Plaintext secret and recovery codes must NOT appear on disk.
	usersRaw, _ := os.ReadFile(st.Path(usersFile))
	encRaw, _ := os.ReadFile(st.Path(totpEncFile))
	if strings.Contains(string(encRaw), setup.SecretBase32) || strings.Contains(string(usersRaw), recCodes[0]) {
		t.Fatal("plaintext TOTP secret or recovery code leaked on disk")
	}
	// Recovery code format: 8 codes, XXXX-XXXX-XXXX-XXXX (80-bit Base32).
	rcRE := regexp.MustCompile(`^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$`)
	if len(recCodes) != RecoveryCodeCount {
		t.Fatalf("expected %d recovery codes, got %d", RecoveryCodeCount, len(recCodes))
	}
	for _, rc := range recCodes {
		if !rcRE.MatchString(rc) {
			t.Fatalf("invalid recovery code format: %q", rc)
		}
	}
	// Re-enrolling while already enabled must fail.
	if _, berr := m.BeginTOTPSetup("bob"); !errors.Is(berr, ErrTOTPAlreadyEnabled) {
		t.Fatalf("expected ErrTOTPAlreadyEnabled, got %v", berr)
	}

	// Stage 1 login requires MFA challenge and issues no session.
	lr, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "203.0.113.5", "UA/1")
	if err != nil || !lr.MFARequired || lr.ChallengeToken == "" || lr.Session != nil {
		t.Fatalf("unexpected MFA login result: %+v err=%v", lr, err)
	}
	// Wrong originKey rejected.
	*now = now.Add(30 * time.Second)
	code1, _ := ComputeTOTP(rawKey, now.Unix())
	if _, _, _, verr := m.VerifyMFAChallenge(lr.ChallengeToken, code1, "203.0.113.99", "UA/1"); !errors.Is(verr, ErrInvalidMFAChallenge) {
		t.Fatalf("expected originKey mismatch rejected, got %v", verr)
	}

	// Concurrent VerifyMFAChallenge race on SAME challenge + SAME valid TOTP code: EXACTLY 1 wins!
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, verr := m.VerifyMFAChallenge(lr.ChallengeToken, code1, "203.0.113.5", "UA/1"); verr == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner in concurrent VerifyMFAChallenge, got %d", wins.Load())
	}

	// Replay same TOTP code on a brand-new challenge must fail.
	lr2, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "203.0.113.5", "UA/2")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, verr := m.VerifyMFAChallenge(lr2.ChallengeToken, code1, "203.0.113.5", "UA/2"); !errors.Is(verr, ErrInvalidMFACode) {
		t.Fatalf("expected replayed TOTP code rejected, got %v", verr)
	}

	// Recovery code normalization + single-use consumption (8 -> 7).
	lowerRC := strings.ToLower(strings.ReplaceAll(recCodes[0], "-", " "))
	_, rcSess, rem, err := m.VerifyMFAChallenge(lr2.ChallengeToken, lowerRC, "203.0.113.5", "UA/2")
	if err != nil || rcSess.AuthMethod != AuthMethodRecoveryCode || rem != RecoveryCodeCount-1 {
		t.Fatalf("recovery code login failed: sess=%+v rem=%d err=%v", rcSess, rem, err)
	}
	lr3, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "203.0.113.5", "UA/3")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, verr := m.VerifyMFAChallenge(lr3.ChallengeToken, recCodes[0], "203.0.113.5", "UA/3"); !errors.Is(verr, ErrInvalidMFACode) {
		t.Fatalf("expected reused recovery code rejected, got %v", verr)
	}

	// Per-account cross-challenge MFA failure rate limit (10 failures across multiple challenges -> 11th ErrRateLimited).
	*now = now.Add(time.Minute)
	m.mfaAccountLimiter.Reset("bob")
	fails := 0
	for c := 0; c < 3 && fails < 10; c++ {
		ch, cerr := m.AuthenticateLogin("bob", "BobStrongPass!1234", "203.0.113.5", "UA/brute")
		if cerr != nil {
			t.Fatal(cerr)
		}
		for a := 0; a < 4 && fails < 10; a++ {
			if _, _, _, verr := m.VerifyMFAChallenge(ch.ChallengeToken, "000000", "203.0.113.5", "UA/brute"); !errors.Is(verr, ErrInvalidMFACode) {
				t.Fatalf("failure %d: expected ErrInvalidMFACode, got %v", fails+1, verr)
			}
			fails++
		}
	}
	chFinal, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "203.0.113.5", "UA/brute")
	if err != nil {
		t.Fatal(err)
	}
	validNow, _ := ComputeTOTP(rawKey, now.Unix())
	if _, _, _, verr := m.VerifyMFAChallenge(chFinal.ChallengeToken, validNow, "203.0.113.5", "UA/brute"); !errors.Is(verr, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after 10 cross-challenge failures, got %v", verr)
	}

	// Reset limiter and verify RegenerateRecoveryCodes + DisableTOTP.
	*now = now.Add(16 * time.Minute)
	regenCode, _ := ComputeTOTP(rawKey, now.Unix())
	newCodes, err := m.RegenerateRecoveryCodes("bob", "BobStrongPass!1234", regenCode)
	if err != nil || len(newCodes) != RecoveryCodeCount {
		t.Fatalf("RegenerateRecoveryCodes failed: len=%d err=%v", len(newCodes), err)
	}

	// Cross-process AdminResetTOTP immediately revokes live sessions on m and deletes encrypted secret.
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2.nowFn = func() time.Time { return *now }
	liveSID, _, err := m.CreateSession("bob", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	liveReq := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	liveReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: liveSID})
	if rerr := m2.AdminResetTOTP("bob"); rerr != nil {
		t.Fatalf("AdminResetTOTP failed: %v", rerr)
	}
	if _, verr := m.ValidateSession(liveReq); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected cross-process AdminResetTOTP to revoke session, got %v", verr)
	}
	bobView, err := m.GetUser("bob")
	if err != nil || bobView.TOTPEnabled || bobView.RecoveryCodesRemaining != 0 {
		t.Fatalf("expected TOTP cleared, got %+v err=%v", bobView, err)
	}
	// Orphan secret cleanup & missing-secret fail-closed check.
	if lerr := m.store.LockFile(setupLock, func() error {
		return m.putTOTPSecretLocked("bob", rawKey)
	}); lerr != nil {
		t.Fatal(lerr)
	}
	if rerr := m.ReconcileTOTPState(); rerr != nil {
		t.Fatalf("ReconcileTOTPState failed: %v", rerr)
	}
	var es totpEncStore
	if rerr := st.ReadJSON(totpEncFile, &es); rerr != nil {
		t.Fatal(rerr)
	}
	if len(es.Records) != 0 {
		t.Fatalf("expected orphan TOTP secret cleaned, got %d records", len(es.Records))
	}

	// Re-enable, then delete auth_totp.enc.json -> AuthenticateLogin MUST fail closed with ErrTOTPUnavailable!
	*now = now.Add(time.Minute)
	s2, err := m.BeginTOTPSetup("bob")
	if err != nil {
		t.Fatal(err)
	}
	rk2, _ := base32NoPad.DecodeString(s2.SecretBase32)
	c2, _ := ComputeTOTP(rk2, now.Unix())
	if _, _, _, cerr := m.ConfirmTOTPEnable("bob", c2, "", "127.0.0.1", "UA"); cerr != nil {
		t.Fatal(cerr)
	}
	if rerr := os.Remove(st.Path(totpEncFile)); rerr != nil {
		t.Fatal(rerr)
	}
	if _, aerr := m.AuthenticateLogin("bob", "BobStrongPass!1234", "127.0.0.1", "UA"); !errors.Is(aerr, ErrTOTPUnavailable) {
		t.Fatalf("expected fail-closed ErrTOTPUnavailable when secret missing, got %v", aerr)
	}
	if rerr := m.ReconcileTOTPState(); rerr != nil {
		t.Fatalf("ReconcileTOTPState with missing enabled secret should not panic/erase TOTPEnabled: %v", rerr)
	}
	// DisableTOTP via valid recovery code still fails closed on password-only or bad code.
	if derr := m.DisableTOTP("bob", "BobStrongPass!1234", "000000"); !errors.Is(derr, ErrTOTPUnavailable) {
		t.Fatalf("expected ErrTOTPUnavailable for TOTP disable with missing secret, got %v", derr)
	}
	// Re-enroll via AdminResetTOTP + fresh secret to test DisableTOTP with TOTP, RegenerateRecoveryCodes, and RecoverPendingTOTPRotation.
	if rerr := m.AdminResetTOTP("bob"); rerr != nil {
		t.Fatal(rerr)
	}
	*now = now.Add(time.Minute)
	s3, err := m.BeginTOTPSetup("bob")
	if err != nil {
		t.Fatal(err)
	}
	rk3, _ := base32NoPad.DecodeString(s3.SecretBase32)
	c3, _ := ComputeTOTP(rk3, now.Unix())
	_, _, rc3, err := m.ConfirmTOTPEnable("bob", c3, "", "127.0.0.1", "UA")
	if err != nil {
		t.Fatal(err)
	}
	// Concurrent replay across 2 separate challenges with the same TOTP code: EXACTLY 1 wins.
	chA, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "10.0.0.1", "UA")
	if err != nil {
		t.Fatal(err)
	}
	chB, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "10.0.0.1", "UA")
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(30 * time.Second)
	sharedCode, _ := ComputeTOTP(rk3, now.Unix())
	var crossWins atomic.Int32
	var wg2 sync.WaitGroup
	for _, tok := range []string{chA.ChallengeToken, chB.ChallengeToken} {
		wg2.Add(1)
		go func(tk string) {
			defer wg2.Done()
			if _, _, _, verr := m.VerifyMFAChallenge(tk, sharedCode, "10.0.0.1", "UA"); verr == nil {
				crossWins.Add(1)
			}
		}(tok)
	}
	wg2.Wait()
	if crossWins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner across two challenges sharing same TOTP code, got %d", crossWins.Load())
	}

	// RecoverPendingTOTPRotation succeeds cleanly with a leftover orphaned next key file.
	if werr := store.AtomicWrite(st.Path(totpNextKeyFile), make([]byte, 32), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := m.RecoverPendingTOTPRotation(); rerr != nil {
		t.Fatalf("RecoverPendingTOTPRotation failed: %v", rerr)
	}
	if _, serr := os.Stat(st.Path(totpNextKeyFile)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected orphaned %s removed, got err=%v", totpNextKeyFile, serr)
	}

	// Concurrent single recovery code consumption across 2 challenges: EXACTLY 1 wins.
	rcChA, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "10.0.0.2", "UA")
	if err != nil {
		t.Fatal(err)
	}
	rcChB, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "10.0.0.2", "UA")
	if err != nil {
		t.Fatal(err)
	}
	var rcWins atomic.Int32
	var wg3 sync.WaitGroup
	for _, tok := range []string{rcChA.ChallengeToken, rcChB.ChallengeToken} {
		wg3.Add(1)
		go func(tk string) {
			defer wg3.Done()
			if _, _, _, verr := m.VerifyMFAChallenge(tk, rc3[0], "10.0.0.2", "UA"); verr == nil {
				rcWins.Add(1)
			}
		}(tok)
	}
	wg3.Wait()
	if rcWins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner consuming recovery code concurrently, got %d", rcWins.Load())
	}

	// DisableTOTP with valid recovery code succeeds and revokes sessions.
	*now = now.Add(time.Minute)
	if derr := m.DisableTOTP("bob", "BobStrongPass!1234", rc3[1]); derr != nil {
		t.Fatalf("DisableTOTP via recovery code failed: %v", derr)
	}
	if derr := m.DisableTOTP("bob", "BobStrongPass!1234", rc3[2]); !errors.Is(derr, ErrTOTPNotEnabled) {
		t.Fatalf("expected ErrTOTPNotEnabled on second disable, got %v", derr)
	}
	// Password-only login works again after DisableTOTP.
	lrPlain, err := m.AuthenticateLogin("bob", "BobStrongPass!1234", "127.0.0.1", "UA/plain")
	if err != nil || lrPlain.MFARequired || lrPlain.Session == nil || lrPlain.RawCookie == "" {
		t.Fatalf("expected password-only login after DisableTOTP, got %+v err=%v", lrPlain, err)
	}
	// Create a second admin and delete bob while TOTP was re-enrolled (verifies DeleteUser cleans secret).
	if _, cerr := m.CreateUser(CreateUserRequest{Username: "backupadmin", Password: "BackupAdminPass!12", Role: RoleAdmin, SiteScopeMode: SiteScopeAll}); cerr != nil {
		t.Fatal(cerr)
	}
	s4, err := m.BeginTOTPSetup("bob")
	if err != nil {
		t.Fatal(err)
	}
	rk4, _ := base32NoPad.DecodeString(s4.SecretBase32)
	c4, _ := ComputeTOTP(rk4, now.Unix())
	if _, _, _, cerr := m.ConfirmTOTPEnable("bob", c4, "", "127.0.0.1", "UA"); cerr != nil {
		t.Fatal(cerr)
	}
	if derr := m.DeleteUser("bob"); derr != nil {
		t.Fatalf("DeleteUser bob failed: %v", derr)
	}
	if rerr := st.ReadJSON(totpEncFile, &es); rerr != nil {
		t.Fatal(rerr)
	}
	if len(es.Records) != 0 {
		t.Fatalf("expected bob's TOTP secret cleaned on DeleteUser, got %d records", len(es.Records))
	}
}

func TestActiveSessionManagementAndLegacyMigration(t *testing.T) {
	// Use current UTC time so NewManager's initial loadSessionsLocked prune check sees it as active.
	m, st, now := newTestManager(t, time.Now().UTC().Truncate(time.Second))

	if _, err := m.CreateUser(CreateUserRequest{Username: "admin", Password: "AdminPassw0rd!123", Role: RoleAdmin, SiteScopeMode: SiteScopeAll}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateUser(CreateUserRequest{Username: "op1", Password: "OperatorPass!1234", Role: RoleOperator, SiteScopeMode: SiteScopeAll}); err != nil {
		t.Fatal(err)
	}

	// Write a legacy sessions.json missing ID, AuthMethod, and containing control chars in UserAgent.
	exp := now.Add(time.Hour).Format(time.RFC3339)
	ls := now.Format(time.RFC3339)
	legacy := fmt.Sprintf(`{"sessions":{"deadbeef":{"username":"admin","csrf_token":"c1","cred_version":1,"created_at":%q,"last_seen":%q,"expires_at":%q,"remote_ip":"10.0.0.1","user_agent":"bad\nagent\u0007"}}}`, ls, ls, exp)
	if werr := store.AtomicWrite(st.Path(sessionsFile), []byte(legacy), 0o600); werr != nil {
		t.Fatal(werr)
	}
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2.nowFn = func() time.Time { return *now }

	var persisted sessionsStore
	if rerr := st.ReadJSON(sessionsFile, &persisted); rerr != nil {
		t.Fatal(rerr)
	}
	mig := persisted.Sessions["deadbeef"]
	if !strings.HasPrefix(mig.ID, "sess_") || len(mig.ID) != 17 || mig.AuthMethod != AuthMethodPassword || strings.ContainsAny(mig.UserAgent, "\n\x07") {
		t.Fatalf("legacy session migration failed: %+v", mig)
	}

	// Create two sessions for admin and one for op1.
	aSID1, aSess1, err := m2.CreateSessionWithMeta("admin", "10.0.0.2", strings.Repeat("X", 250), AuthMethodTOTP)
	if err != nil {
		t.Fatal(err)
	}
	if len(aSess1.UserAgent) != maxUserAgentBytes {
		t.Fatalf("expected truncated UA len %d, got %d", maxUserAgentBytes, len(aSess1.UserAgent))
	}
	_, aSess2, err := m2.CreateSessionWithMeta("admin", "10.0.0.3", "Firefox/130", AuthMethodPassword)
	if err != nil {
		t.Fatal(err)
	}
	opSID, opSess, err := m2.CreateSessionWithMeta("op1", "10.0.0.4", "Chrome/130", AuthMethodPassword)
	if err != nil {
		t.Fatal(err)
	}

	adminP := m2.PrincipalForSession(aSess1)
	opP := m2.PrincipalForSession(opSess)
	// Operator only sees own session.
	opList := m2.ListSessions(opP, "")
	if len(opList) != 1 || opList[0].Username != "op1" || !opList[0].IsCurrent {
		t.Fatalf("operator session list leaked or wrong: %+v", opList)
	}
	// Admin sees all 4 sessions (migrated + 2 admin + 1 op1) and filters work.
	allList := m2.ListSessions(adminP, "")
	if len(allList) != 4 {
		t.Fatalf("expected 4 sessions for admin, got %d", len(allList))
	}
	filtered := m2.ListSessions(adminP, "op1")
	if len(filtered) != 1 || filtered[0].ID != opSess.ID {
		t.Fatalf("expected filtered op1 session, got %+v", filtered)
	}
	// Operator cannot revoke admin's session.
	if rerr := m2.RevokeSessionByID(opP, aSess2.ID); !errors.Is(rerr, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when operator revokes admin session, got %v", rerr)
	}
	// Admin revoking op1's session succeeds and persists.
	if rerr := m2.RevokeSessionByID(adminP, opSess.ID); rerr != nil {
		t.Fatalf("admin RevokeSessionByID failed: %v", rerr)
	}
	opReq := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	opReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: opSID})
	if _, verr := m2.ValidateSession(opReq); !errors.Is(verr, ErrNoSession) {
		t.Fatalf("expected revoked op1 session rejected, got %v", verr)
	}
	// RevokeSessionByID edge cases.
	if rerr := m2.RevokeSessionByID(adminP, ""); !errors.Is(rerr, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for empty id, got %v", rerr)
	}
	if rerr := m2.RevokeSessionByID(adminP, "sess_000000000000"); !errors.Is(rerr, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for unknown id, got %v", rerr)
	}
	// RevokeOtherSessions keeps aSess1 and drops the other 2 admin sessions.
	revoked, err := m2.RevokeOtherSessions("admin", aSess1.ID)
	if err != nil || revoked != 2 {
		t.Fatalf("expected 2 revoked other sessions, got %d err=%v", revoked, err)
	}
	aReq := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
	aReq.AddCookie(&http.Cookie{Name: SessionCookieName, Value: aSID1})
	if _, err := m2.ValidateSession(aReq); err != nil {
		t.Fatalf("expected kept session still valid, got %v", err)
	}
}

// TestQRCodeIndependentDecodeAndSyndrome verifies the pure-stdlib QR SVG encoder
// across ALL Versions 1..10 (including 148B otpauth URI in V7 and 271B max in V10)
// using an independent SVG parser, BCH/Golay checker, GF(256) RS syndrome checker,
// and byte-mode payload decoder.
func TestQRCodeIndependentDecodeAndSyndrome(t *testing.T) {
	// Known ISO/IEC 18004 constants.
	if got := qrVersionInfoBits(7); got != 0x07C94 {
		t.Fatalf("V7 Golay(18,6) mismatch: got 0x%05X want 0x07C94", got)
	}
	if got := qrFormatInfoBits(qrFormatECLevelL, 0); got != 0x77C4 {
		t.Fatalf("EC=L mask=0 BCH(15,5) mismatch: got 0x%04X want 0x77C4", got)
	}

	payloads := []string{
		"hello",                  // V1-L (5B <= 17)
		strings.Repeat("B", 32),  // V2-L max
		strings.Repeat("C", 53),  // V3-L max
		strings.Repeat("D", 78),  // V4-L max
		strings.Repeat("E", 106), // V5-L max
		strings.Repeat("F", 134), // V6-L max (2 blocks)
		FormatOTPAuthURI(DefaultTOTPIssuer, strings.Repeat("u", 32), strings.Repeat("A", 32)), // V7-L (148B)
		strings.Repeat("H", 192), // V8-L max
		strings.Repeat("I", 230), // V9-L max
		strings.Repeat("J", 271), // V10-L max (16-bit len, 2x68 + 2x69 blocks!)
	}
	for idx, p := range payloads {
		svg, err := GenerateQRCodeSVG(p)
		if err != nil {
			t.Fatalf("payload %d (len=%d): encode failed: %v", idx+1, len(p), err)
		}
		if !strings.Contains(svg, `role="img"`) || !strings.Contains(svg, `aria-label="TOTP QR Code"`) {
			t.Fatalf("payload %d: missing accessibility attributes", idx+1)
		}
		decoded, ver, err := decodeAndVerifyQRSVG(svg)
		if err != nil {
			t.Fatalf("payload %d (len=%d): independent decode failed: %v", idx+1, len(p), err)
		}
		if ver != idx+1 {
			t.Fatalf("payload %d (len=%d): expected version %d, got %d", idx+1, len(p), idx+1, ver)
		}
		if string(decoded) != p {
			t.Fatalf("payload %d: decoded mismatch:\ngot:  %q\nwant: %q", idx+1, string(decoded), p)
		}
	}

	if _, err := GenerateQRCodeSVG(""); err == nil {
		t.Fatal("expected empty QR payload rejected")
	}
	if _, err := GenerateQRCodeSVG(strings.Repeat("Z", 272)); err == nil {
		t.Fatal("expected 272-byte QR payload rejected")
	}
}

func decodeAndVerifyQRSVG(svg string) (payload []byte, ver int, err error) {
	var parsed struct {
		ViewBox string `xml:"viewBox,attr"`
		Path    struct {
			D string `xml:"d,attr"`
		} `xml:"path"`
	}
	if uerr := xml.Unmarshal([]byte(svg), &parsed); uerr != nil {
		return nil, 0, fmt.Errorf("xml parse: %w", uerr)
	}
	vbParts := strings.Fields(parsed.ViewBox)
	if len(vbParts) != 4 {
		return nil, 0, fmt.Errorf("invalid viewBox %q", parsed.ViewBox)
	}
	dim, aerr := strconv.Atoi(vbParts[2])
	if aerr != nil || vbParts[2] != vbParts[3] {
		return nil, 0, fmt.Errorf("non-square viewBox %q", parsed.ViewBox)
	}
	full := make([][]bool, dim)
	for r := 0; r < dim; r++ {
		full[r] = make([]bool, dim)
	}
	runRE := regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)
	for _, m := range runRE.FindAllStringSubmatch(parsed.Path.D, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		w, _ := strconv.Atoi(m[3])
		for dx := 0; dx < w; dx++ {
			full[y][x+dx] = true
		}
	}
	// Assert 4-module quiet zone.
	for r := 0; r < dim; r++ {
		for c := 0; c < dim; c++ {
			if (r < qrQuietZone || r >= dim-qrQuietZone || c < qrQuietZone || c >= dim-qrQuietZone) && full[r][c] {
				return nil, 0, fmt.Errorf("dark module inside quiet zone at (%d,%d)", r, c)
			}
		}
	}
	size := dim - 2*qrQuietZone
	if (size-17)%4 != 0 {
		return nil, 0, fmt.Errorf("invalid QR size %d", size)
	}
	ver = (size - 17) / 4
	spec := qrSpecsL[ver-1]

	mat := newQRMatrix(size)
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			mat.modules[r][c] = full[r+qrQuietZone][c+qrQuietZone]
		}
	}
	// Verify finder patterns, timing patterns, and dark module.
	res := newQRMatrix(size)
	res.drawFunctionPatterns(spec)
	for r := 0; r < size; r++ {
		for c := 0; c < size; c++ {
			if !res.reserved[r][c] {
				continue
			}
			// Skip format slots (verified separately below) and version slots (verified separately below).
			if (r == 8 && (c <= 8 || c >= size-8)) || (c == 8 && (r <= 8 || r >= size-7)) {
				continue
			}
			if ver >= 7 && ((r >= size-11 && r <= size-9 && c <= 5) || (c >= size-11 && c <= size-9 && r <= 5)) {
				continue
			}
			if mat.modules[r][c] != res.modules[r][c] {
				return nil, ver, fmt.Errorf("function pattern mismatch at (%d,%d)", r, c)
			}
		}
	}
	// Verify version info for V7..V10.
	if ver >= 7 {
		wantV := qrVersionInfoBits(ver)
		var bl, tr uint32
		for i := 0; i < 18; i++ {
			a := size - 11 + i%3
			b := i / 3
			if mat.modules[a][b] {
				bl |= 1 << uint(i)
			}
			if mat.modules[b][a] {
				tr |= 1 << uint(i)
			}
		}
		if bl != wantV || tr != wantV {
			return nil, ver, fmt.Errorf("version info mismatch: bl=0x%05X tr=0x%05X want=0x%05X", bl, tr, wantV)
		}
	}
	// Verify both copies of BCH(15,5) format info.
	tlCoords := [15][2]int{
		{8, 0}, {8, 1}, {8, 2}, {8, 3}, {8, 4}, {8, 5}, {8, 7}, {8, 8},
		{7, 8}, {5, 8}, {4, 8}, {3, 8}, {2, 8}, {1, 8}, {0, 8},
	}
	var fmt1, fmt2 uint32
	for i := 0; i < 15; i++ {
		if mat.modules[tlCoords[i][0]][tlCoords[i][1]] {
			fmt1 |= 1 << uint(14-i)
		}
	}
	for i := 0; i < 7; i++ {
		if mat.modules[size-1-i][8] {
			fmt2 |= 1 << uint(14-i)
		}
	}
	for i := 0; i < 8; i++ {
		if mat.modules[8][size-8+i] {
			fmt2 |= 1 << uint(7-i)
		}
	}
	if fmt1 != fmt2 {
		return nil, ver, fmt.Errorf("format info copy mismatch: 0x%04X vs 0x%04X", fmt1, fmt2)
	}
	unmaskedFmt := fmt1 ^ qrFormatMask
	if int(unmaskedFmt>>13) != qrFormatECLevelL {
		return nil, ver, fmt.Errorf("unexpected EC level bits %d", unmaskedFmt>>13)
	}
	rem := unmaskedFmt
	for i := 14; i >= 10; i-- {
		if (rem>>uint(i))&1 == 1 {
			rem ^= uint32(qrFormatGen) << uint(i-10)
		}
	}
	if rem != 0 {
		return nil, ver, fmt.Errorf("format BCH syndrome non-zero: 0x%X", rem)
	}
	mask := int((unmaskedFmt >> 10) & 0x7)

	// Read interleaved codewords in zigzag order and unmask.
	totalBlocks := spec.g1Blocks + spec.g2Blocks
	totalCW := spec.totalData + totalBlocks*spec.ecPerBlock
	cw := make([]byte, totalCW)
	bitIdx := 0
	upward := true
	for col := size - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < size; step++ {
			r := size - 1 - step
			if !upward {
				r = step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if res.reserved[r][c] {
					continue
				}
				bit := mat.modules[r][c]
				if qrMaskPredicate(mask, r, c) {
					bit = !bit
				}
				if bitIdx < totalCW*8 && bit {
					cw[bitIdx/8] |= 1 << uint(7-(bitIdx%8))
				}
				bitIdx++
			}
		}
		upward = !upward
	}

	// De-interleave blocks & verify ALL GF(256) Reed-Solomon syndromes == 0!
	dataBlocks := make([][]byte, totalBlocks)
	ecBlocks := make([][]byte, totalBlocks)
	maxDataLen := spec.g1Data
	if spec.g2Blocks > 0 && spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	for i := 0; i < totalBlocks; i++ {
		sz := spec.g1Data
		if i >= spec.g1Blocks {
			sz = spec.g2Data
		}
		dataBlocks[i] = make([]byte, sz)
		ecBlocks[i] = make([]byte, spec.ecPerBlock)
	}
	pos := 0
	for col := 0; col < maxDataLen; col++ {
		for b := 0; b < totalBlocks; b++ {
			if col < len(dataBlocks[b]) {
				dataBlocks[b][col] = cw[pos]
				pos++
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < totalBlocks; b++ {
			ecBlocks[b][col] = cw[pos]
			pos++
		}
	}
	var allData []byte
	for b := 0; b < totalBlocks; b++ {
		fullBlk := append(append([]byte(nil), dataBlocks[b]...), ecBlocks[b]...)
		for s := 0; s < spec.ecPerBlock; s++ {
			var eval byte
			alpha := gfExp[s]
			for _, coef := range fullBlk {
				eval = gfMul(eval, alpha) ^ coef
			}
			if eval != 0 {
				return nil, ver, fmt.Errorf("block %d RS syndrome S_%d = %d != 0", b, s, eval)
			}
		}
		allData = append(allData, dataBlocks[b]...)
	}

	// Decode byte-mode bitstream.
	readBits := func(off, n int) uint32 {
		var v uint32
		for i := 0; i < n; i++ {
			b := (allData[(off+i)/8] >> uint(7-((off+i)%8))) & 1
			v = (v << 1) | uint32(b)
		}
		return v
	}
	if mode := readBits(0, 4); mode != 0b0100 {
		return nil, ver, fmt.Errorf("unexpected mode %b", mode)
	}
	countBits := 8
	if ver >= 10 {
		countBits = 16
	}
	length := int(readBits(4, countBits))
	bitOff := 4 + countBits
	out := make([]byte, length)
	for i := 0; i < length; i++ {
		out[i] = byte(readBits(bitOff+i*8, 8))
	}
	return out, ver, nil
}

func TestConfirmTOTPSafeRollbackOnWriteErrors(t *testing.T) {
	base := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	newEnrolled := func(t *testing.T) (*Manager, *store.Store, string, string, string) {
		t.Helper()
		m, st, _ := newTestManager(t, base)
		if _, err := m.CreateUser(CreateUserRequest{
			Username:      "alice",
			Password:      "AliceStrongPass!12",
			Role:          RoleAdmin,
			SiteScopeMode: SiteScopeAll,
		}); err != nil {
			t.Fatal(err)
		}
		oldSID, _, err := m.CreateSession("alice", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		setup, err := m.BeginTOTPSetup("alice")
		if err != nil {
			t.Fatal(err)
		}
		rawKey, err := base32NoPad.DecodeString(setup.SecretBase32)
		if err != nil {
			t.Fatal(err)
		}
		code, err := ComputeTOTP(rawKey, base.Unix())
		if err != nil {
			t.Fatal(err)
		}
		return m, st, oldSID, setup.EnrollmentID, code
	}

	makeReq := func(raw string) *http.Request {
		r := httptest.NewRequest("GET", "/api/v1/auth/me", http.NoBody)
		r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: raw})
		return r
	}

	t.Run("post_rename_sync_failure_preserves_secret_and_codes", func(t *testing.T) {
		m, st, oldSID, _, code := newEnrolled(t)
		syncErr := errors.New("sync dir failed after rename")
		m.writeUsersFn = func(us usersStore) error {
			if werr := st.WriteJSON(usersFile, us); werr != nil {
				return werr
			}
			return syncErr
		}
		rawCookie, _, codes, err := m.ConfirmTOTPEnable("alice", code, oldSID, "127.0.0.1", "UA")
		var partial *TOTPEnablePartialError
		if !errors.As(err, &partial) || !errors.Is(err, syncErr) {
			t.Fatalf("expected TOTPEnablePartialError wrapping syncErr, got %v", err)
		}
		if !partial.Committed || partial.SessionRotated || rawCookie != "" {
			t.Fatalf("unexpected partial state: %+v rawCookie=%q", partial, rawCookie)
		}
		if len(codes) != RecoveryCodeCount || len(partial.RecoveryCodes) != RecoveryCodeCount {
			t.Fatalf("expected %d recovery codes preserved, got %d / %d", RecoveryCodeCount, len(codes), len(partial.RecoveryCodes))
		}
		if _, kerr := m.loadTOTPSecretLocked("alice"); kerr != nil {
			t.Fatalf("expected TOTP secret preserved after post-rename sync failure, got %v", kerr)
		}
		if _, verr := m.ValidateSession(makeReq(oldSID)); !errors.Is(verr, ErrNoSession) {
			t.Fatalf("expected old session revoked after committed TOTP enable, got %v", verr)
		}
	})

	t.Run("corrupt_users_on_write_error_preserves_secret", func(t *testing.T) {
		m, st, oldSID, _, code := newEnrolled(t)
		diskErr := errors.New("write interrupted")
		m.writeUsersFn = func(_ usersStore) error {
			if werr := store.AtomicWrite(st.Path(usersFile), []byte("{corrupt"), 0o600); werr != nil {
				return werr
			}
			return diskErr
		}
		_, _, _, err := m.ConfirmTOTPEnable("alice", code, oldSID, "127.0.0.1", "UA")
		if !errors.Is(err, diskErr) {
			t.Fatalf("expected diskErr, got %v", err)
		}
		if _, kerr := m.loadTOTPSecretLocked("alice"); kerr != nil {
			t.Fatalf("expected TOTP secret preserved when users.json is unreadable, got %v", kerr)
		}
	})

	t.Run("pre_rename_failure_rolls_back_secret", func(t *testing.T) {
		m, _, oldSID, _, code := newEnrolled(t)
		diskErr := errors.New("disk full before rename")
		m.writeUsersFn = func(_ usersStore) error {
			return diskErr
		}
		_, _, _, err := m.ConfirmTOTPEnable("alice", code, oldSID, "127.0.0.1", "UA")
		if !errors.Is(err, diskErr) {
			t.Fatalf("expected diskErr, got %v", err)
		}
		if _, kerr := m.loadTOTPSecretLocked("alice"); !errors.Is(kerr, store.ErrNotFound) {
			t.Fatalf("expected uncommitted TOTP secret deleted, got %v", kerr)
		}
	})

	t.Run("session_rotation_failure_preserves_recovery_codes", func(t *testing.T) {
		m, _, oldSID, enrollID, code := newEnrolled(t)
		sessErr := errors.New("sessions disk full")
		m.writeSessionsFn = func(_ sessionsStore) error {
			return sessErr
		}
		rawCookie, _, codes, err := m.ConfirmTOTPEnableForEnrollment("alice", enrollID, code, oldSID, "127.0.0.1", "UA")
		var partial *TOTPEnablePartialError
		if !errors.As(err, &partial) || !errors.Is(err, sessErr) {
			t.Fatalf("expected TOTPEnablePartialError wrapping sessErr, got %v", err)
		}
		if !partial.Committed || partial.SessionRotated || rawCookie != "" {
			t.Fatalf("unexpected partial state: %+v rawCookie=%q", partial, rawCookie)
		}
		if len(codes) != RecoveryCodeCount || len(partial.RecoveryCodes) != RecoveryCodeCount {
			t.Fatalf("expected recovery codes preserved, got %d / %d", len(codes), len(partial.RecoveryCodes))
		}
		u, gerr := m.GetUser("alice")
		if gerr != nil || !u.TOTPEnabled {
			t.Fatalf("expected alice TOTPEnabled=true, got %+v err=%v", u, gerr)
		}
		if _, kerr := m.loadTOTPSecretLocked("alice"); kerr != nil {
			t.Fatalf("expected TOTP secret intact, got %v", kerr)
		}
	})
}

func TestFailClosedUsersStoreAndReconcileTOTPState(t *testing.T) {
	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	m, st, _ := newTestManager(t, base)

	setup, err := m.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	if cerr := m.ConsumeSetup(setup.Token, "admin", "AdminStrongPass!12"); cerr != nil {
		t.Fatal(cerr)
	}
	totpSetup, err := m.BeginTOTPSetup("admin")
	if err != nil {
		t.Fatal(err)
	}
	rawKey, _ := base32NoPad.DecodeString(totpSetup.SecretBase32)
	code, _ := ComputeTOTP(rawKey, base.Unix())
	if _, _, _, cerr := m.ConfirmTOTPEnable("admin", code, "", "127.0.0.1", "UA"); cerr != nil {
		t.Fatal(cerr)
	}
	origUsers, err := os.ReadFile(st.Path(usersFile))
	if err != nil {
		t.Fatal(err)
	}

	assertSecretIntact := func(label string) {
		t.Helper()
		if _, kerr := m.loadTOTPSecretLocked("admin"); kerr != nil {
			t.Fatalf("%s: expected TOTP secret preserved, got %v", label, kerr)
		}
	}

	// (a) Corrupt users.json -> ReconcileTOTPState, HasUsers, SetupStatus, EnsureSetupToken all fail closed.
	if werr := store.AtomicWrite(st.Path(usersFile), []byte("{bad-json"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := m.ReconcileTOTPState(); rerr == nil {
		t.Fatal("expected ReconcileTOTPState error on corrupt users.json")
	}
	assertSecretIntact("corrupt users.json")
	if _, herr := m.HasUsers(); herr == nil {
		t.Fatal("expected HasUsers error on corrupt users.json")
	}
	if ss, serr := m.SetupStatus(); serr == nil || ss.NeedsSetup {
		t.Fatalf("expected SetupStatus fail-closed on corrupt users.json, got %+v err=%v", ss, serr)
	}
	if _, eerr := m.EnsureSetupToken(); eerr == nil {
		t.Fatal("expected EnsureSetupToken error on corrupt users.json")
	}

	// (b) Missing users.json with consumed setup.json -> fail closed & secrets preserved.
	if rerr := os.Remove(st.Path(usersFile)); rerr != nil {
		t.Fatal(rerr)
	}
	if rerr := m.ReconcileTOTPState(); !errors.Is(rerr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing on ReconcileTOTPState, got %v", rerr)
	}
	assertSecretIntact("missing users.json with consumed setup.json")
	if _, herr := m.HasUsers(); !errors.Is(herr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing on HasUsers, got %v", herr)
	}
	if ss, serr := m.SetupStatus(); !errors.Is(serr, ErrUsersStoreMissing) || ss.NeedsSetup {
		t.Fatalf("expected SetupStatus fail-closed on missing users.json, got %+v err=%v", ss, serr)
	}
	if _, eerr := m.EnsureSetupToken(); !errors.Is(eerr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing on EnsureSetupToken, got %v", eerr)
	}
	if cerr := m.ConsumeSetup("anything", "hacker", "HackerStrongPass!1"); !errors.Is(cerr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing on ConsumeSetup, got %v", cerr)
	}

	// (c) Structurally invalid valid-JSON payloads ({}, null, {"users":null}, empty users map, etc.) -> fail closed.
	invalidJSONs := []string{
		`{}`,
		`null`,
		`{"users":null}`,
		`{"schema_version":2}`,
		`{"schema_version":0,"users":{}}`,
		`{"schema_version":2,"users":{"admin":null}}`,
		`{"schema_version":2,"users":{}}`,
	}
	for i, payload := range invalidJSONs {
		if werr := store.AtomicWrite(st.Path(usersFile), []byte(payload), 0o600); werr != nil {
			t.Fatal(werr)
		}
		if rerr := m.ReconcileTOTPState(); !errors.Is(rerr, ErrUsersStoreInvalid) {
			t.Fatalf("payload %d (%s): expected ErrUsersStoreInvalid on ReconcileTOTPState, got %v", i, payload, rerr)
		}
		assertSecretIntact(fmt.Sprintf("payload %d", i))
		if _, herr := m.HasUsers(); !errors.Is(herr, ErrUsersStoreInvalid) {
			t.Fatalf("payload %d (%s): expected ErrUsersStoreInvalid on HasUsers, got %v", i, payload, herr)
		}
		if ss, serr := m.SetupStatus(); !errors.Is(serr, ErrUsersStoreInvalid) || ss.NeedsSetup {
			t.Fatalf("payload %d (%s): expected SetupStatus fail-closed, got %+v err=%v", i, payload, ss, serr)
		}
		if _, eerr := m.EnsureSetupToken(); !errors.Is(eerr, ErrUsersStoreInvalid) {
			t.Fatalf("payload %d (%s): expected ErrUsersStoreInvalid on EnsureSetupToken, got %v", i, payload, eerr)
		}
	}

	// (d) Restore valid users.json -> ReconcileTOTPState succeeds and secret still works for login.
	if werr := store.AtomicWrite(st.Path(usersFile), origUsers, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := m.ReconcileTOTPState(); rerr != nil {
		t.Fatalf("expected ReconcileTOTPState ok after restore, got %v", rerr)
	}
	assertSecretIntact("after restore")
	lr, err := m.AuthenticateLogin("admin", "AdminStrongPass!12", "127.0.0.1", "UA")
	if err != nil || !lr.MFARequired {
		t.Fatalf("expected MFA login challenge after restore, got %+v err=%v", lr, err)
	}

	// (e) Fresh unconsumed setup.json + missing users.json + existing auth_totp.enc.json -> still fail closed.
	m2, st2, _ := newTestManager(t, base)
	if _, eerr := m2.EnsureSetupToken(); eerr != nil {
		t.Fatal(eerr)
	}
	encBytes, err := os.ReadFile(st.Path(totpEncFile))
	if err != nil {
		t.Fatal(err)
	}
	if werr := store.AtomicWrite(st2.Path(totpEncFile), encBytes, 0o600); werr != nil {
		t.Fatal(werr)
	}
	keyBytes, err := os.ReadFile(st.Path(totpKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if werr := store.AtomicWrite(st2.Path(totpKeyFile), keyBytes, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := m2.ReconcileTOTPState(); !errors.Is(rerr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing when totp store exists without users.json, got %v", rerr)
	}
	if _, herr := m2.HasUsers(); !errors.Is(herr, ErrUsersStoreMissing) {
		t.Fatalf("expected ErrUsersStoreMissing on HasUsers when totp store exists, got %v", herr)
	}
}

func TestTOTPEnrollmentIDAndLockContentionClockRefresh(t *testing.T) {
	base := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curNow := base
	setNow := func(ts time.Time) {
		clockMu.Lock()
		curNow = ts
		clockMu.Unlock()
	}
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	m, st, _ := newTestManager(t, base)
	m.nowFn = getNow
	if _, err := m.CreateUser(CreateUserRequest{
		Username:      "alice",
		Password:      "AliceStrongPass!12",
		Role:          RoleAdmin,
		SiteScopeMode: SiteScopeAll,
	}); err != nil {
		t.Fatal(err)
	}

	// (a) Superseded EnrollmentID is rejected cleanly.
	s1, err := m.BeginTOTPSetup("alice")
	if err != nil || s1.EnrollmentID == "" {
		t.Fatalf("expected non-empty EnrollmentID, got %+v err=%v", s1, err)
	}
	s2, err := m.BeginTOTPSetup("alice")
	if err != nil || s2.EnrollmentID == "" || s2.EnrollmentID == s1.EnrollmentID {
		t.Fatalf("expected distinct second EnrollmentID, got s1=%q s2=%q err=%v", s1.EnrollmentID, s2.EnrollmentID, err)
	}
	rk1, _ := base32NoPad.DecodeString(s1.SecretBase32)
	c1, _ := ComputeTOTP(rk1, base.Unix())
	if _, _, _, cerr := m.ConfirmTOTPEnableForEnrollment("alice", s1.EnrollmentID, c1, "", "127.0.0.1", "UA"); !errors.Is(cerr, ErrTOTPSetupMissing) {
		t.Fatalf("expected stale EnrollmentID rejected, got %v", cerr)
	}

	// (b) Interleaved begin while confirm waits on setup.lock rejects stale pending secret.
	rk2, _ := base32NoPad.DecodeString(s2.SecretBase32)
	c2, _ := ComputeTOTP(rk2, base.Unix())
	confirmErrCh := make(chan error, 1)
	err = st.LockFile(setupLock, func() error {
		go func() {
			_, _, _, cerr := m.ConfirmTOTPEnable("alice", c2, "", "127.0.0.1", "UA")
			confirmErrCh <- cerr
		}()
		time.Sleep(40 * time.Millisecond)
		// Simulate a newer BeginTOTPSetup winning setup.lock and replacing pendingTOTP.
		m.mfaMu.Lock()
		p := m.pendingTOTP["alice"]
		p.enrollmentID = "newer-enrollment-id"
		p.secret = []byte("01234567890123456789")
		m.pendingTOTP["alice"] = p
		m.mfaMu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if cerr := <-confirmErrCh; !errors.Is(cerr, ErrTOTPSetupMissing) {
		t.Fatalf("expected stale confirm rejected after concurrent pending replacement, got %v", cerr)
	}
	u, err := m.GetUser("alice")
	if err != nil || u.TOTPEnabled {
		t.Fatalf("expected TOTP NOT enabled after superseded confirm, got %+v err=%v", u, err)
	}

	// (c) Clock advances past TOTPPendingTTL while ConfirmTOTPEnable waits on setup.lock.
	s3, err := m.BeginTOTPSetup("alice")
	if err != nil {
		t.Fatal(err)
	}
	rk3, _ := base32NoPad.DecodeString(s3.SecretBase32)
	c3, _ := ComputeTOTP(rk3, base.Unix())
	expConfirmCh := make(chan error, 1)
	err = st.LockFile(setupLock, func() error {
		go func() {
			_, _, _, cerr := m.ConfirmTOTPEnableForEnrollment("alice", s3.EnrollmentID, c3, "", "127.0.0.1", "UA")
			expConfirmCh <- cerr
		}()
		time.Sleep(40 * time.Millisecond)
		setNow(base.Add(TOTPPendingTTL + time.Second))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if cerr := <-expConfirmCh; !errors.Is(cerr, ErrTOTPSetupMissing) {
		t.Fatalf("expected expired pending setup rejected after lock wait, got %v", cerr)
	}

	// Enable TOTP cleanly to test VerifyMFAChallenge clock refresh after setup.lock.
	s4, err := m.BeginTOTPSetup("alice")
	if err != nil {
		t.Fatal(err)
	}
	rk4, _ := base32NoPad.DecodeString(s4.SecretBase32)
	c4, _ := ComputeTOTP(rk4, getNow().Unix())
	if _, _, _, cerr := m.ConfirmTOTPEnableForEnrollment("alice", s4.EnrollmentID, c4, "", "127.0.0.1", "UA"); cerr != nil {
		t.Fatal(cerr)
	}

	// (d) Clock advances past MFAChallengeTTL while VerifyMFAChallenge waits on setup.lock.
	tMFA := getNow().Add(time.Minute)
	setNow(tMFA)
	ch1, err := m.AuthenticateLogin("alice", "AliceStrongPass!12", "10.0.0.1", "UA")
	if err != nil || !ch1.MFARequired {
		t.Fatalf("expected MFA challenge, got %+v err=%v", ch1, err)
	}
	mfaCode1, _ := ComputeTOTP(rk4, tMFA.Unix())
	expMFACh := make(chan error, 1)
	err = st.LockFile(setupLock, func() error {
		go func() {
			_, _, _, verr := m.VerifyMFAChallenge(ch1.ChallengeToken, mfaCode1, "10.0.0.1", "UA")
			expMFACh <- verr
		}()
		time.Sleep(40 * time.Millisecond)
		setNow(tMFA.Add(MFAChallengeTTL + time.Second))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if verr := <-expMFACh; !errors.Is(verr, ErrInvalidMFAChallenge) {
		t.Fatalf("expected expired MFA challenge rejected after lock wait, got %v", verr)
	}

	// (e) Clock advances past TOTP +/-1 step window while VerifyMFAChallenge waits on setup.lock.
	tWin := getNow().Add(time.Minute)
	setNow(tWin)
	ch2, err := m.AuthenticateLogin("alice", "AliceStrongPass!12", "10.0.0.2", "UA")
	if err != nil || !ch2.MFARequired {
		t.Fatalf("expected MFA challenge 2, got %+v err=%v", ch2, err)
	}
	staleCode, _ := ComputeTOTP(rk4, tWin.Unix())
	winMFACh := make(chan error, 1)
	err = st.LockFile(setupLock, func() error {
		go func() {
			_, _, _, verr := m.VerifyMFAChallenge(ch2.ChallengeToken, staleCode, "10.0.0.2", "UA")
			winMFACh <- verr
		}()
		time.Sleep(40 * time.Millisecond)
		setNow(tWin.Add(90 * time.Second)) // 3 steps later: challenge valid, TOTP code expired!
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if verr := <-winMFACh; !errors.Is(verr, ErrInvalidMFACode) {
		t.Fatalf("expected out-of-window TOTP code rejected after lock wait, got %v", verr)
	}
}
