package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func TestCrossReviewProxyAndSiteDetailRBACAndSnapshots(t *testing.T) {
	srv, cfg, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()

	// Create a proxy site.
	cRec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
		"name":   "px-rbac",
		"domain": "px.example.test",
		"target": "http://127.0.0.1:3000",
	}, adminCookie, adminCSRF, "")
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create proxy failed (%d): %s", cRec.Code, cRec.Body.String())
	}

	_, pwTok, err := srv.Auth.CreateAPIToken("pw-only-cr", []string{auth.ScopeProxyWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, pwDefTok, err := srv.Auth.CreateAPIToken("pw-def-cr", []string{auth.ScopeProxyWrite, auth.ScopeDefenseWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Non-admin CANNOT toggle Enabled on PUT /api/v1/proxies/{name}.
	falseVal := false
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/px-rbac", map[string]any{
		"enabled": falseVal,
	}, nil, "", "Bearer "+pwTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"required_scope":"admin"`) {
		t.Fatalf("non-admin enabled toggle expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Simulate stale sites.json by adding www.px.example.test directly in httpd_config.conf.
	httpdPath := cfg.OLSConfigPath()
	origHTTPD, err := os.ReadFile(httpdPath)
	if err != nil {
		t.Fatal(err)
	}
	mutHTTPD := strings.Replace(string(origHTTPD), "map                     px-rbac px.example.test", "map                     px-rbac px.example.test, www.px.example.test", 1)
	if mutHTTPD == string(origHTTPD) {
		mutHTTPD = strings.Replace(string(origHTTPD), "map px-rbac px.example.test", "map px-rbac px.example.test, www.px.example.test", 1)
	}
	if mutHTTPD == string(origHTTPD) {
		t.Fatalf("failed to mutate httpd_config.conf listener map:\n%s", string(origHTTPD))
	}
	if werr := os.WriteFile(httpdPath, []byte(mutHTTPD), 0o644); werr != nil {
		t.Fatal(werr)
	}

	// Non-admin submitting stale domain list (missing live www.px.example.test) MUST be rejected 403.
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/px-rbac", map[string]any{
		"domain": "px.example.test",
	}, nil, "", "Bearer "+pwTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"required_scope":"admin"`) {
		t.Fatalf("non-admin stale domain submit expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}

	// Non-admin updating ONLY target succeeds and MUST NOT rewrite global httpd_config.conf!
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/px-rbac", map[string]any{
		"target": "http://127.0.0.1:4000",
	}, nil, "", "Bearer "+pwTok); rec.Code != http.StatusOK {
		t.Fatalf("non-admin target update failed (%d): %s", rec.Code, rec.Body.String())
	}
	afterHTTPD, _ := os.ReadFile(httpdPath)
	if !strings.Contains(string(afterHTTPD), "www.px.example.test") {
		t.Fatalf("non-admin target update clobbered live httpd_config.conf binding:\n%s", string(afterHTTPD))
	}

	// 3. PUT /api/v1/sites/{name}/detail checks req.DefensePolicy for defense:write.
	detRec := doV32Req(h, http.MethodGet, "/api/v1/sites/px-rbac/detail", nil, adminCookie, "", "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("get detail failed (%d): %s", detRec.Code, detRec.Body.String())
	}
	var detResp struct {
		Detail olsconf.VHostDetail `json:"detail"`
	}
	if uerr := json.Unmarshal(detRec.Body.Bytes(), &detResp); uerr != nil {
		t.Fatal(uerr)
	}
	pol, _ := defense.Preset("monitor")
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/px-rbac/detail", map[string]any{
		"detail":         detResp.Detail,
		"defense_policy": pol,
	}, nil, "", "Bearer "+pwTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"required_scope":"defense:write"`) {
		t.Fatalf("detail PUT defense_policy without defense:write expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	// With defense:write, updating defense_policy succeeds!
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/px-rbac/detail", map[string]any{
		"detail":         detResp.Detail,
		"defense_policy": pol,
	}, nil, "", "Bearer "+pwDefTok); rec.Code != http.StatusOK {
		t.Fatalf("detail PUT defense_policy with defense:write failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 4. Non-admin detail PUT rejects AutoIndex/IndexFiles/UseServerIndex/AdminEmails/Expires.
	for _, tc := range []struct {
		name   string
		mutate func(*olsconf.VHostDetail)
	}{
		{"auto_index", func(d *olsconf.VHostDetail) { d.General.AutoIndex = "1" }},
		{"index_files", func(d *olsconf.VHostDetail) { d.General.IndexFiles = "evil.html" }},
		{"use_server_index", func(d *olsconf.VHostDetail) { d.General.UseServerIndex = "0" }},
		{"admin_emails", func(d *olsconf.VHostDetail) { d.General.AdminEmails = "evil@example.test" }},
		{"expires", func(d *olsconf.VHostDetail) { d.Expires.EnableExpires = "1" }},
	} {
		mod := detResp.Detail
		tc.mutate(&mod)
		if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/px-rbac/detail", map[string]any{
			"detail": mod,
		}, nil, "", "Bearer "+pwTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"required_scope":"admin"`) {
			t.Errorf("%s expected 403 admin, got %d: %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// 5. Multi-snapshot containing managed site .htaccess can be diffed & rolled back via API.
	pxSite, err := srv.Sites.Get("px-rbac")
	if err != nil {
		t.Fatal(err)
	}
	htPath := filepath.Join(pxSite.DocRoot, ".htaccess")
	if werr := os.WriteFile(htPath, []byte("# snap-orig\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	// Install fake lswsctrl + ProbeFn because RollbackMulti does not inherit SkipReload.
	lswsctrlPath := filepath.Join(cfg.OLSRoot, "bin", "lswsctrl")
	if merr := os.MkdirAll(filepath.Dir(lswsctrlPath), 0o755); merr != nil {
		t.Fatal(merr)
	}
	if werr := os.WriteFile(lswsctrlPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); werr != nil {
		t.Fatal(werr)
	}
	srv.OLS.ProbeFn = func(context.Context) error { return nil }
	snapRes, err := srv.OLS.ApplyMulti(context.Background(), olsconf.MultiApplyRequest{
		Changes:           []olsconf.FileChange{{Path: htPath, Content: []byte("# snap-new\n"), Perm: 0o644}},
		ExtraAllowedRoots: []string{pxSite.DocRoot},
		SkipReload:        true,
		Note:              "htaccess multi-snap",
	})
	if err != nil {
		t.Fatalf("ApplyMulti for .htaccess failed: %v", err)
	}
	diffRec := doV32Req(h, http.MethodGet, "/api/v1/ols/snapshots/multi/"+snapRes.SnapshotID+"/diff", nil, adminCookie, "", "")
	if diffRec.Code != http.StatusOK || !strings.Contains(diffRec.Body.String(), `"status":"modified"`) {
		t.Fatalf("multi snapshot diff for .htaccess failed (%d): %s", diffRec.Code, diffRec.Body.String())
	}
	rbRec := doV32Req(h, http.MethodPost, "/api/v1/ols/snapshots/multi/"+snapRes.SnapshotID+"/rollback", nil, adminCookie, adminCSRF, "")
	if rbRec.Code != http.StatusOK || !strings.Contains(rbRec.Body.String(), `"rolled_back":true`) {
		t.Fatalf("multi snapshot rollback for .htaccess failed (%d): %s", rbRec.Code, rbRec.Body.String())
	}
	restored, _ := os.ReadFile(htPath)
	if string(restored) != "# snap-orig\n" {
		t.Fatalf("expected restored .htaccess, got %q", string(restored))
	}
}

func TestHandleMFAVerifyMaps503Errors(t *testing.T) {
	srv, _, _, _ := newV32TestServer(t)
	h := srv.Handler()

	// Create a TOTP-enabled user and fill all MaxSessions with admins so VerifyMFAChallenge hits ErrSessionLimitReached.
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username:      "mfa503",
		Password:      "StrongMFA503Pass!1",
		Role:          auth.RoleViewer,
		SiteScopeMode: auth.SiteScopeAll,
	}); err != nil {
		t.Fatal(err)
	}
	setup, err := srv.Auth.BeginTOTPSetup("mfa503")
	if err != nil {
		t.Fatal(err)
	}
	rawKey, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	code, err := auth.ComputeTOTP(rawKey, time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, cerr := srv.Auth.ConfirmTOTPEnable("mfa503", code, "", "198.51.100.10", "test"); cerr != nil {
		t.Fatal(cerr)
	}
	// Login stage 1 to get challenge token.
	loginRec := doV32Req(h, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "mfa503",
		"password": "StrongMFA503Pass!1",
	}, nil, "", "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("stage-1 login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	var lr struct {
		ChallengeToken string `json:"challenge_token"`
	}
	if uerr := json.Unmarshal(loginRec.Body.Bytes(), &lr); uerr != nil {
		t.Fatal(uerr)
	}
	// Saturate session slots with admin sessions (so viewer cannot evict them!).
	for i := 0; i < auth.MaxSessions; i++ {
		if _, _, serr := srv.Auth.CreateSession("admin", "198.51.100.1"); serr != nil {
			// Per-user cap stops at 16 for a single admin username; create distinct admins below if needed.
			break
		}
	}
	// Fill remaining slots with distinct admin users so MaxSessions is truly reached.
	for u := 0; u < (auth.MaxSessions/auth.MaxSessionsPerUser)+1; u++ {
		uname := "admcap" + strings.Repeat("a", u%5) + string(rune('0'+u/5)) + string(rune('a'+(u%26)))
		if _, cerr := srv.Auth.CreateUser(auth.CreateUserRequest{
			Username:      uname,
			Password:      "StrongAdminCap!123",
			Role:          auth.RoleAdmin,
			SiteScopeMode: auth.SiteScopeAll,
		}); cerr != nil {
			continue
		}
		for s := 0; s < auth.MaxSessionsPerUser; s++ {
			if _, _, serr := srv.Auth.CreateSession(uname, "198.51.100.2"); serr != nil {
				break
			}
		}
	}
	// Use a fresh TOTP code for the next step (avoid replay of enrollment code).
	nextCode, err := auth.ComputeTOTP(rawKey, time.Now().UTC().Unix()+30)
	if err != nil {
		t.Fatal(err)
	}
	vRec := doV32Req(h, http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{
		"challenge_token": lr.ChallengeToken,
		"code":            nextCode,
	}, nil, "", "")
	if vRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 on ErrSessionLimitReached in handleMFAVerify, got %d: %s", vRec.Code, vRec.Body.String())
	}
}
