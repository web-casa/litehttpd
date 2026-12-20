package auth

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestScopesAndPrincipal(t *testing.T) {
	all := AllScopes()
	if len(all) != 6 {
		t.Fatalf("expected 6 scopes, got %v", all)
	}
	// Mutating returned slice must not affect subsequent calls.
	all[0] = "tampered"
	if AllScopes()[0] == "tampered" {
		t.Fatal("AllScopes returned shared backing slice")
	}

	norm, err := ValidateScopes([]string{" proxy:write ", ScopeRead, ScopeRead})
	if err != nil {
		t.Fatalf("ValidateScopes failed: %v", err)
	}
	if len(norm) != 2 || norm[0] != ScopeProxyWrite || norm[1] != ScopeRead {
		t.Fatalf("unexpected normalized scopes: %v", norm)
	}
	if _, err := ValidateScopes(nil); err == nil {
		t.Fatal("expected empty scopes rejected")
	}
	if _, err := ValidateScopes([]string{""}); err == nil {
		t.Fatal("expected blank scope rejected")
	}
	if _, err := ValidateScopes([]string{"super:write"}); err == nil {
		t.Fatal("expected unknown scope rejected")
	}

	sessP := SessionPrincipal(Session{Username: "admin", Role: RoleAdmin, SiteScopeMode: SiteScopeAll, CSRFToken: "csrf-1"})
	if !sessP.IsSession() || sessP.IsToken() || sessP.AuditActor() != "admin" || sessP.CSRFToken != "csrf-1" {
		t.Fatalf("unexpected session principal: %+v", sessP)
	}
	if !sessP.HasScope(ScopeRead) || !sessP.HasScope(ScopeDefenseWrite) || sessP.HasScope("") {
		t.Fatalf("unexpected admin HasScope behavior for %+v", sessP)
	}
	if sessP.IsSiteRestricted() || !sessP.CanAccessSite("any.example") {
		t.Fatalf("expected admin unrestricted site access: %+v", sessP)
	}
	// Empty or unknown role must fail closed with zero scopes and zero site access.
	emptyP := SessionPrincipal(Session{Username: "ghost"})
	if len(emptyP.Scopes) != 0 || emptyP.HasScope(ScopeRead) || emptyP.CanAccessSite("any.example") {
		t.Fatalf("expected empty role to fail closed, got %+v", emptyP)
	}

	readP := Principal{Kind: PrincipalKindToken, ID: "deadbeef", Name: "ci-reader", Scopes: []string{ScopeRead}}
	if readP.IsSession() || !readP.IsToken() || readP.AuditActor() != "token:deadbeef:ci-reader" {
		t.Fatalf("unexpected token principal: %+v", readP)
	}
	if !readP.HasScope(ScopeRead) || readP.HasScope(ScopeDiagRead) || readP.HasScope(ScopeProxyWrite) || readP.HasScope(ScopeAdmin) {
		t.Fatalf("read scope should not grant diag:read/writes/admin: %+v", readP)
	}
}

func TestAPITokenLifecycleAuthAndThrottling(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	m.nowFn = func() time.Time { return now }

	// Empty list initially.
	list, err := m.ListAPITokens()
	if err != nil || len(list) != 0 {
		t.Fatalf("expected empty token list, got %+v err=%v", list, err)
	}

	// Validation rejections on create.
	if _, _, cerr := m.CreateAPIToken("", []string{ScopeRead}, 0); !errors.Is(cerr, ErrInvalidTokenName) {
		t.Fatalf("expected ErrInvalidTokenName for empty name, got %v", cerr)
	}
	if _, _, cerr := m.CreateAPIToken(strings.Repeat("a", 65), []string{ScopeRead}, 0); !errors.Is(cerr, ErrInvalidTokenName) {
		t.Fatalf("expected ErrInvalidTokenName for long name, got %v", cerr)
	}
	if _, _, cerr := m.CreateAPIToken("bad\nname", []string{ScopeRead}, 0); !errors.Is(cerr, ErrInvalidTokenName) {
		t.Fatalf("expected ErrInvalidTokenName for control char, got %v", cerr)
	}
	if _, _, cerr := m.CreateAPIToken("bad\x7fname", []string{ScopeRead}, 0); !errors.Is(cerr, ErrInvalidTokenName) {
		t.Fatalf("expected ErrInvalidTokenName for DEL char, got %v", cerr)
	}
	if _, _, cerr := m.CreateAPIToken("ok", []string{ScopeRead}, -time.Second); !errors.Is(cerr, ErrInvalidTokenTTL) {
		t.Fatalf("expected ErrInvalidTokenTTL for negative ttl, got %v", cerr)
	}
	if _, _, cerr := m.CreateAPIToken("ok", []string{ScopeRead}, MaxAPITokenTTL+time.Second); !errors.Is(cerr, ErrInvalidTokenTTL) {
		t.Fatalf("expected ErrInvalidTokenTTL for oversized ttl, got %v", cerr)
	}

	// Create valid token with default 90-day TTL.
	view, val, err := m.CreateAPIToken("  deploy-bot  ", []string{ScopeProxyWrite, ScopeRead}, 0)
	if err != nil {
		t.Fatalf("CreateAPIToken failed: %v", err)
	}
	if view.Name != "deploy-bot" || len(view.ID) != 8 || !strings.HasPrefix(val, "lht_"+view.ID+"_") || len(val) != apiTokenTotalLen {
		t.Fatalf("unexpected created token view=%+v len=%d", view, len(val))
	}
	if view.ExpiresAt != now.Add(DefaultAPITokenTTL).Format(time.RFC3339) {
		t.Fatalf("unexpected default expiry: %q", view.ExpiresAt)
	}

	// Plaintext token value must NEVER appear in api_tokens.json.
	rawBytes, rerr := os.ReadFile(st.Path(apiTokensFile))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(rawBytes), val) {
		t.Fatal("plaintext API token leaked into api_tokens.json")
	}

	// Authenticate valid token.
	p, err := m.AuthenticateBearer(val, "198.51.100.10")
	if err != nil {
		t.Fatalf("AuthenticateBearer failed: %v", err)
	}
	if !p.IsToken() || p.ID != view.ID || p.Name != "deploy-bot" || !p.HasScope(ScopeProxyWrite) || p.HasScope(ScopeAdmin) {
		t.Fatalf("unexpected principal: %+v", p)
	}

	// ListAPITokens merges buffered in-memory LastUsedAt even before FlushTokenUsage.
	list, err = m.ListAPITokens()
	if err != nil || len(list) != 1 || list[0].LastUsedAt != now.Format(time.RFC3339) {
		t.Fatalf("expected merged LastUsedAt in memory, got %+v err=%v", list, err)
	}

	// FlushTokenUsage writes on first flush, skips within 5m, writes again after 5m.
	if ferr := m.FlushTokenUsage(); ferr != nil {
		t.Fatalf("first FlushTokenUsage failed: %v", ferr)
	}
	disk1, _ := os.ReadFile(st.Path(apiTokensFile))
	if !strings.Contains(string(disk1), now.Format(time.RFC3339)) {
		t.Fatalf("expected first flush persisted LastUsedAt, got %s", disk1)
	}

	now = now.Add(2 * time.Minute)
	if _, aerr := m.AuthenticateBearer(val, "198.51.100.10"); aerr != nil {
		t.Fatalf("second auth failed: %v", aerr)
	}
	if ferr := m.FlushTokenUsage(); ferr != nil {
		t.Fatalf("throttled FlushTokenUsage failed: %v", ferr)
	}
	disk2, _ := os.ReadFile(st.Path(apiTokensFile))
	if strings.Contains(string(disk2), `"last_used_at": "`+now.Format(time.RFC3339)+`"`) {
		t.Fatal("FlushTokenUsage wrote before 5-minute throttle elapsed")
	}

	now = now.Add(4 * time.Minute) // +6m since first flush
	if _, aerr := m.AuthenticateBearer(val, "198.51.100.10"); aerr != nil {
		t.Fatalf("third auth failed: %v", aerr)
	}
	if ferr := m.FlushTokenUsage(); ferr != nil {
		t.Fatalf("post-window FlushTokenUsage failed: %v", ferr)
	}
	disk3, _ := os.ReadFile(st.Path(apiTokensFile))
	if !strings.Contains(string(disk3), `"last_used_at": "`+now.Format(time.RFC3339)+`"`) {
		t.Fatalf("expected LastUsedAt updated after throttle window, got %s", disk3)
	}

	// Mismatched body with valid ID fails with ErrInvalidToken.
	badBody := "lht_" + view.ID + "_" + strings.Repeat("A", 43)
	if _, aerr := m.AuthenticateBearer(badBody, "203.0.113.1"); !errors.Is(aerr, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for bad digest, got %v", aerr)
	}
	// Well-formed unknown ID fails with ErrInvalidToken.
	unknownID := "lht_00000000_" + strings.Repeat("A", 43)
	if _, aerr := m.AuthenticateBearer(unknownID, "203.0.113.2"); !errors.Is(aerr, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for unknown ID, got %v", aerr)
	}
	// Malformed formats fail with ErrInvalidToken.
	for _, bad := range []string{"", "not-a-token", "lht_ZZZZZZZZ_" + strings.Repeat("A", 43), "lht_abcdef01-" + strings.Repeat("A", 43), "lht_abcdef01_!!!"} {
		if _, aerr := m.AuthenticateBearer(bad, "203.0.113.3"); !errors.Is(aerr, ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for malformed %q, got %v", bad, aerr)
		}
	}

	// Expired token fails with ErrTokenExpired.
	shortView, shortVal, err := m.CreateAPIToken("short", []string{ScopeRead}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, aerr := m.AuthenticateBearer(shortVal, "203.0.113.4"); !errors.Is(aerr, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", aerr)
	}

	// Revoke missing token returns store.ErrNotFound.
	if rerr := m.RevokeAPIToken("nonexistent"); !errors.Is(rerr, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", rerr)
	}
	// Revoke active token succeeds and rejects subsequent auth with ErrTokenRevoked.
	if rerr := m.RevokeAPIToken(shortView.ID); rerr != nil {
		t.Fatalf("RevokeAPIToken failed: %v", rerr)
	}
	if rerr := m.RevokeAPIToken(shortView.ID); rerr != nil {
		t.Fatalf("idempotent RevokeAPIToken failed: %v", rerr)
	}
	if _, aerr := m.AuthenticateBearer(shortVal, "203.0.113.5"); !errors.Is(aerr, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked, got %v", aerr)
	}

	// Cross-process revocation detection via stat cache.
	m2, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	m2.nowFn = func() time.Time { return now }
	if rerr := m2.RevokeAPIToken(view.ID); rerr != nil {
		t.Fatalf("m2.RevokeAPIToken failed: %v", rerr)
	}
	if _, aerr := m.AuthenticateBearer(val, "203.0.113.6"); !errors.Is(aerr, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked across managers, got %v", aerr)
	}
}

func TestAPITokenMaxLimitRateLimitAndRace(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m.nowFn = func() time.Time { return now }

	var validVal string
	var firstID string
	for i := 0; i < MaxActiveAPITokens; i++ {
		v, val, cerr := m.CreateAPIToken(fmt.Sprintf("tok-%02d", i), []string{ScopeRead}, 0)
		if cerr != nil {
			t.Fatalf("CreateAPIToken #%d failed: %v", i, cerr)
		}
		if i == 0 {
			firstID = v.ID
			validVal = val
		}
	}
	if _, _, cerr := m.CreateAPIToken("overflow", []string{ScopeRead}, 0); !errors.Is(cerr, ErrTooManyTokens) {
		t.Fatalf("expected ErrTooManyTokens at cap %d, got %v", MaxActiveAPITokens, cerr)
	}

	// Revoking one frees a slot.
	if rerr := m.RevokeAPIToken(firstID); rerr != nil {
		t.Fatal(rerr)
	}
	newView, newVal, cerr := m.CreateAPIToken("replacement", []string{ScopeAdmin}, 0)
	if cerr != nil {
		t.Fatalf("expected slot freed after revoke, got %v", cerr)
	}
	_ = validVal

	// Auth failure rate limiter kicks in after 10 failures per IP and blocks even valid tokens.
	attackerIP := "203.0.113.99"
	for i := 0; i < 10; i++ {
		if _, aerr := m.AuthenticateBearer("bad", attackerIP); !errors.Is(aerr, ErrInvalidToken) {
			t.Fatalf("failure %d: expected ErrInvalidToken, got %v", i+1, aerr)
		}
	}
	if _, aerr := m.AuthenticateBearer(newVal, attackerIP); !errors.Is(aerr, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited after auth failure burst, got %v", aerr)
	}

	// Per-token API rate limiter allows 120 calls per minute then returns ErrRateLimited.
	for i := 0; i < 120; i++ {
		if _, aerr := m.AuthenticateBearer(newVal, "198.51.100.55"); aerr != nil {
			t.Fatalf("valid call %d failed: %v", i+1, aerr)
		}
	}
	if _, aerr := m.AuthenticateBearer(newVal, "198.51.100.55"); !errors.Is(aerr, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 121st token call, got %v", aerr)
	} else {
		var rle *TokenRateLimitError
		if !errors.As(aerr, &rle) || rle.Principal.ID != newView.ID || rle.Principal.AuditActor() != "token:"+newView.ID+":replacement" {
			t.Fatalf("expected TokenRateLimitError with principal attribution, got %T %+v", aerr, aerr)
		}
	}

	// ValidateBearerNoQuota succeeds even when apiLimiter is exhausted and never burns quota.
	for i := 0; i < 150; i++ {
		p, verr := m.ValidateBearerNoQuota(newVal)
		if verr != nil || p.ID != newView.ID {
			t.Fatalf("ValidateBearerNoQuota #%d failed: p=%+v err=%v", i+1, p, verr)
		}
	}

	// Concurrent authenticate + list + flush under -race.
	now = now.Add(2 * time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ip := fmt.Sprintf("198.51.100.%d", 100+idx)
			for j := 0; j < 10; j++ {
				if p, aerr := m.AuthenticateBearer(newVal, ip); aerr != nil || p.ID != newView.ID {
					t.Errorf("concurrent auth failed: p=%+v err=%v", p, aerr)
				}
				if _, lerr := m.ListAPITokens(); lerr != nil {
					t.Errorf("concurrent list failed: %v", lerr)
				}
				if ferr := m.FlushTokenUsage(); ferr != nil {
					t.Errorf("concurrent flush failed: %v", ferr)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestAPITokenExpiryExclusionAndPruning(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(st, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m.nowFn = func() time.Time { return now }

	revokedView, _, err := m.CreateAPIToken("old-revoked", []string{ScopeRead}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rerr := m.RevokeAPIToken(revokedView.ID); rerr != nil {
		t.Fatal(rerr)
	}

	// Fill remaining cap with short-lived 1-hour tokens.
	for i := 0; i < MaxActiveAPITokens; i++ {
		if _, _, cerr := m.CreateAPIToken(fmt.Sprintf("short-%02d", i), []string{ScopeRead}, time.Hour); cerr != nil {
			t.Fatalf("CreateAPIToken #%d failed: %v", i, cerr)
		}
	}
	// Advance past expiry (but < 30d): expired tokens must NOT count against MaxActiveAPITokens.
	now = now.Add(2 * time.Hour)
	if _, _, cerr := m.CreateAPIToken("after-expiry", []string{ScopeRead}, 45*24*time.Hour); cerr != nil {
		t.Fatalf("expected expired tokens excluded from active cap, got %v", cerr)
	}

	// Advance > 30d: old revoked and expired tokens must be pruned on CreateAPIToken.
	now = now.Add(35 * 24 * time.Hour)
	keptView, _, cerr := m.CreateAPIToken("fresh", []string{ScopeRead}, 30*24*time.Hour)
	if cerr != nil {
		t.Fatalf("CreateAPIToken after 35d failed: %v", cerr)
	}
	list, err := m.ListAPITokens()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("expected 2 retained tokens (after-expiry + fresh), got %d: %+v", len(list), list)
	}
	foundFresh := false
	for _, v := range list {
		if v.ID == revokedView.ID {
			t.Fatalf("expected old revoked token %s pruned", revokedView.ID)
		}
		if v.ID == keptView.ID {
			foundFresh = true
		}
	}
	if !foundFresh {
		t.Fatal("fresh token missing after prune")
	}
}
