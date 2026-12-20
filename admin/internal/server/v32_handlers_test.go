package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func newV32TestServer(t *testing.T) (*Server, config.Config, *http.Cookie, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")

	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	initialConf := "httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n"
	if err := os.WriteFile(cfg.OLSConfigPath(), []byte(initialConf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OLSErrorLogPath(), []byte("[INFO] started\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv, err := New(cfg, "3.2.0-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true
	if err := srv.Auth.SetPassword("admin", "StrongV32Passphrase!9"); err != nil {
		t.Fatal(err)
	}

	h := srv.Handler()
	loginBody, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "StrongV32Passphrase!9",
	})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	cookie := loginRec.Result().Cookies()[0]
	var lr struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &lr); err != nil {
		t.Fatal(err)
	}
	return srv, cfg, cookie, lr.CSRF
}

func doV32Req(h http.Handler, method, target string, body any, cookie *http.Cookie, csrf, authHdr string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != nil {
		raw, _ := json.Marshal(body)
		req = httptest.NewRequest(method, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, http.NoBody)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestOpenAPIRouteParity(t *testing.T) {
	srv, _, cookie, _ := newV32TestServer(t)
	h := srv.Handler()

	// Unauthenticated request rejected.
	if rec := doV32Req(h, http.MethodGet, "/api/v1/openapi.json", nil, nil, "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated openapi.json, got %d", rec.Code)
	}

	// Read-scoped Bearer token succeeds and passes bidirectional parity check.
	_, tokVal, err := srv.Auth.CreateAPIToken("openapi-reader", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rec := doV32Req(h, http.MethodGet, "/api/v1/openapi.json", nil, nil, "", "Bearer "+tokVal)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/openapi.json, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := openapi.ValidateParity(rec.Body.Bytes(), srv.RouteDescriptors()); err != nil {
		t.Fatalf("OpenAPI route parity failed: %v", err)
	}
	if err := openapi.ValidateParity(rec.Body.Bytes(), DefaultRouteDescriptors()); err != nil {
		t.Fatalf("DefaultRouteDescriptors parity failed: %v", err)
	}

	// Cookie session also works.
	crec := doV32Req(h, http.MethodGet, "/api/v1/openapi.json", nil, cookie, "", "")
	if crec.Code != http.StatusOK {
		t.Fatalf("cookie GET /api/v1/openapi.json failed: %d", crec.Code)
	}
}

func TestBearerScopePermissionMatrix(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Seed a test site so site-scoped routes work.
	createRec := doV32Req(h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":     "matrix-site",
		"domain":   "matrix.example.test",
		"template": "static",
	}, cookie, csrf, "")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("seed site failed (%d): %s", createRec.Code, createRec.Body.String())
	}

	tokens := make(map[string]string)
	views := make(map[string]auth.APITokenView)
	for _, scope := range auth.AllScopes() {
		v, val, err := srv.Auth.CreateAPIToken("tok-"+strings.ReplaceAll(scope, ":", "-"), []string{scope}, time.Hour)
		if err != nil {
			t.Fatalf("create token for %s: %v", scope, err)
		}
		tokens[scope] = "Bearer " + val
		views[scope] = v
	}

	// 1. Authorization header NEVER falls back to valid Session Cookie.
	for _, badAuth := range []string{
		"Bearer invalid_value",
		"Basic dXNlcjpwYXNz",
		"Token something",
	} {
		rec := doV32Req(h, http.MethodGet, "/api/v1/sites", nil, cookie, "", badAuth)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 with bad Authorization %q even with valid cookie, got %d: %s", badAuth, rec.Code, rec.Body.String())
		}
	}
	// Multiple Authorization headers rejected even with valid cookie.
	multiReq := httptest.NewRequest(http.MethodGet, "/api/v1/sites", http.NoBody)
	multiReq.AddCookie(cookie)
	multiReq.Header.Add("Authorization", tokens[auth.ScopeAdmin])
	multiReq.Header.Add("Authorization", tokens[auth.ScopeRead])
	multiRec := httptest.NewRecorder()
	h.ServeHTTP(multiRec, multiReq)
	if multiRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for multiple Authorization headers, got %d", multiRec.Code)
	}

	// 2. Session-only routes reject even admin Bearer token!
	for _, sessPath := range []string{"/api/v1/auth/password", "/api/v1/auth/logout"} {
		rec := doV32Req(h, http.MethodPost, sessPath, map[string]string{
			"current_password": "StrongV32Passphrase!9",
			"new_password":     "AnotherStrongPass!99",
		}, nil, "", tokens[auth.ScopeAdmin])
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for admin bearer on session_only %s, got %d: %s", sessPath, rec.Code, rec.Body.String())
		}
	}

	// 3. CSRF enforced for cookie write, exempted for valid Bearer write.
	noCSRFRec := doV32Req(h, http.MethodPost, "/api/v1/defense/preview", map[string]any{
		"scope":  "matrix-site",
		"preset": "monitor",
	}, cookie, "", "")
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie write without CSRF, got %d", noCSRFRec.Code)
	}
	bearerWriteRec := doV32Req(h, http.MethodPost, "/api/v1/defense/preview", map[string]any{
		"scope":  "matrix-site",
		"preset": "monitor",
	}, nil, "", tokens[auth.ScopeDefenseWrite])
	if bearerWriteRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for defense:write bearer without CSRF, got %d: %s", bearerWriteRec.Code, bearerWriteRec.Body.String())
	}

	// 4. Positive + negative permission matrix across all 6 scopes.
	cases := []struct {
		scope    string
		method   string
		path     string
		body     any
		wantDeny bool
	}{
		// read
		{auth.ScopeRead, http.MethodGet, "/api/v1/auth/me", nil, false},
		{auth.ScopeRead, http.MethodGet, "/api/v1/sites", nil, false},
		{auth.ScopeRead, http.MethodGet, "/api/v1/dns-providers", nil, false},
		{auth.ScopeRead, http.MethodGet, "/api/v1/discover/containers", nil, false},
		{auth.ScopeRead, http.MethodGet, "/api/v1/certs", nil, false},
		{auth.ScopeRead, http.MethodGet, "/api/v1/logs", nil, true},
		{auth.ScopeRead, http.MethodGet, "/api/v1/audit-log", nil, true},
		{auth.ScopeRead, http.MethodPost, "/api/v1/diag/tls", map[string]any{"domain": "example.com", "skip_public": true}, true},
		{auth.ScopeRead, http.MethodPost, "/api/v1/proxies", map[string]any{"domain": "a.test", "target": "http://127.0.0.1:3000"}, true},
		{auth.ScopeRead, http.MethodPost, "/api/v1/certs/issue", map[string]any{"domain": "a.test"}, true},
		{auth.ScopeRead, http.MethodPut, "/api/v1/defense?scope=matrix-site", map[string]any{"preset": "monitor"}, true},
		{auth.ScopeRead, http.MethodGet, "/api/v1/settings", nil, true},
		{auth.ScopeRead, http.MethodGet, "/api/v1/tokens", nil, true},

		// diag:read
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/logs", nil, false},
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/audit-log", nil, false},
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/ols/config", nil, false},
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/htaccess/list", nil, false},
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/sites", nil, true},
		{auth.ScopeDiagRead, http.MethodPut, "/api/v1/htaccess/file", map[string]any{"site": "matrix-site", "content": ""}, true},
		{auth.ScopeDiagRead, http.MethodGet, "/api/v1/settings", nil, true},

		// proxy:write
		{auth.ScopeProxyWrite, http.MethodPut, "/api/v1/htaccess/file", map[string]any{"site": "matrix-site", "content": "# test\n"}, false},
		{auth.ScopeProxyWrite, http.MethodPut, "/api/v1/ols/server", map[string]any{}, true},
		{auth.ScopeProxyWrite, http.MethodPost, "/api/v1/ols/listeners", map[string]any{}, true},
		{auth.ScopeProxyWrite, http.MethodPost, "/api/v1/ols/reload", nil, true},
		{auth.ScopeProxyWrite, http.MethodPost, "/api/v1/certs/issue", map[string]any{"domain": "a.test"}, true},
		{auth.ScopeProxyWrite, http.MethodPost, "/api/v1/dns-providers", map[string]any{"name": "x", "type": "cloudflare"}, true},
		{auth.ScopeProxyWrite, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "x", "scopes": []string{"read"}}, true},

		// cert:write
		{auth.ScopeCertWrite, http.MethodPost, "/api/v1/certs/issue", map[string]any{"domains": []string{"*.example.com"}, "challenge": "http-01"}, false}, // 400 validation, NOT 403
		{auth.ScopeCertWrite, http.MethodPost, "/api/v1/sites/matrix-site/ssl/custom", map[string]any{"cert_pem": "", "key_pem": ""}, false},               // 400 validation, NOT 403
		{auth.ScopeCertWrite, http.MethodPost, "/api/v1/dns-providers", map[string]any{"name": "evil", "type": "webhook"}, true},
		{auth.ScopeCertWrite, http.MethodDelete, "/api/v1/dns-providers/dp_0123456789abcdef", nil, true},
		{auth.ScopeCertWrite, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "esc", "scopes": []string{"admin"}}, true},
		{auth.ScopeCertWrite, http.MethodPost, "/api/v1/sites", map[string]any{"name": "x"}, true},

		// defense:write
		{auth.ScopeDefenseWrite, http.MethodPost, "/api/v1/defense/preview", map[string]any{"scope": "matrix-site", "preset": "monitor"}, false},
		{auth.ScopeDefenseWrite, http.MethodPut, "/api/v1/defense?scope=matrix-site", map[string]any{"preset": "monitor"}, false},
		{auth.ScopeDefenseWrite, http.MethodPost, "/api/v1/sites", map[string]any{"name": "x"}, true},
		{auth.ScopeDefenseWrite, http.MethodPost, "/api/v1/dns-providers", map[string]any{"name": "x"}, true},
		{auth.ScopeDefenseWrite, http.MethodGet, "/api/v1/settings", nil, true},
		{auth.ScopeDefenseWrite, http.MethodPost, "/api/v1/tokens", map[string]any{"name": "x", "scopes": []string{"read"}}, true},

		// admin implies everything except session_only
		{auth.ScopeAdmin, http.MethodGet, "/api/v1/settings", nil, false},
		{auth.ScopeAdmin, http.MethodGet, "/api/v1/tokens", nil, false},
		{auth.ScopeAdmin, http.MethodGet, "/api/v1/sites", nil, false},
		{auth.ScopeAdmin, http.MethodGet, "/api/v1/logs", nil, false},
		{auth.ScopeAdmin, http.MethodPost, "/api/v1/defense/preview", map[string]any{"scope": "matrix-site", "preset": "monitor"}, false},
		{auth.ScopeAdmin, http.MethodPut, "/api/v1/htaccess/file", map[string]any{"site": "matrix-site", "content": "# admin\n"}, false},
	}

	for _, tc := range cases {
		rec := doV32Req(h, tc.method, tc.path, tc.body, nil, "", tokens[tc.scope])
		if tc.wantDeny {
			if rec.Code != http.StatusForbidden {
				t.Errorf("scope=%s %s %s: got %d, want 403 (body=%s)", tc.scope, tc.method, tc.path, rec.Code, rec.Body.String())
			}
		} else {
			if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
				t.Errorf("scope=%s %s %s: unexpectedly denied with %d (body=%s)", tc.scope, tc.method, tc.path, rec.Code, rec.Body.String())
			}
		}
	}

	// 5. Verify /api/v1/auth/me exposes principal metadata for Bearer token.
	meRec := doV32Req(h, http.MethodGet, "/api/v1/auth/me", nil, nil, "", tokens[auth.ScopeRead])
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"auth_kind":"token"`) || !strings.Contains(meRec.Body.String(), views[auth.ScopeRead].ID) {
		t.Fatalf("unexpected Bearer /auth/me response (%d): %s", meRec.Code, meRec.Body.String())
	}

	// 6. Audit log records token:<id>:<name> actor.
	wantActor := fmt.Sprintf("token:%s:%s", views[auth.ScopeDefenseWrite].ID, views[auth.ScopeDefenseWrite].Name)
	events, err := srv.Store.ReadAudit(100)
	if err != nil {
		t.Fatal(err)
	}
	foundActor := false
	foundDenied := false
	for _, ev := range events {
		if ev.Actor == wantActor && ev.Action == "defense_site_update" {
			foundActor = true
		}
		if strings.HasPrefix(ev.Actor, "token:") && ev.Action == "auth.scope_denied" {
			foundDenied = true
		}
	}
	if !foundActor {
		t.Fatalf("expected audit event with actor %q", wantActor)
	}
	if !foundDenied {
		t.Fatalf("expected audit event for auth.scope_denied")
	}

	// 7. Revoked token rejected with 401.
	if err := srv.Auth.RevokeAPIToken(views[auth.ScopeRead].ID); err != nil {
		t.Fatal(err)
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/sites", nil, nil, "", tokens[auth.ScopeRead]); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked token, got %d", rec.Code)
	}
}

func TestDNSProvidersAndTokensAndDiagTLSAndContainersHandlers(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// 1. Token CRUD via HTTP.
	badTTL := doV32Req(h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name":      "conflict-ttl",
		"scopes":    []string{auth.ScopeRead},
		"ttl_days":  1,
		"ttl_hours": 24,
	}, cookie, csrf, "")
	if badTTL.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both ttl_days and ttl_hours are set, got %d", badTTL.Code)
	}

	tokCreate := doV32Req(h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name":     "ci-bot",
		"scopes":   []string{auth.ScopeRead, auth.ScopeCertWrite},
		"ttl_days": 30,
	}, cookie, csrf, "")
	if tokCreate.Code != http.StatusCreated {
		t.Fatalf("token create failed (%d): %s", tokCreate.Code, tokCreate.Body.String())
	}
	var tcResp struct {
		Token     auth.APITokenView `json:"token"`
		Plaintext string            `json:"plaintext"`
	}
	if err := json.Unmarshal(tokCreate.Body.Bytes(), &tcResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tcResp.Plaintext, "lht_") {
		t.Fatalf("unexpected token format: %q", tcResp.Plaintext)
	}

	tokList := doV32Req(h, http.MethodGet, "/api/v1/tokens", nil, cookie, "", "")
	if tokList.Code != http.StatusOK || strings.Contains(tokList.Body.String(), tcResp.Plaintext) {
		t.Fatalf("token list failed or leaked plaintext (%d): %s", tokList.Code, tokList.Body.String())
	}

	tokDel := doV32Req(h, http.MethodDelete, "/api/v1/tokens/"+tcResp.Token.ID, nil, cookie, csrf, "")
	if tokDel.Code != http.StatusOK {
		t.Fatalf("token revoke failed (%d): %s", tokDel.Code, tokDel.Body.String())
	}

	// 2. DNS Provider CRUD + masking + test endpoint against loopback webhook + in-use protection.
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wh-ultra-secret-value" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer whSrv.Close()

	whURL := whSrv.URL + "/dns-hook?apikey=query-secret-never-echo"
	dpCreate := doV32Req(h, http.MethodPost, "/api/v1/dns-providers", map[string]any{
		"name": "local-hook",
		"type": acme.ProviderTypeWebhook,
		"webhook": map[string]any{
			"endpoint_url":   whURL,
			"allow_loopback": true,
			"bearer_token":   "wh-ultra-secret-value",
			"hmac_secret":    "hmac-ultra-secret-value",
		},
	}, cookie, csrf, "")
	if dpCreate.Code != http.StatusCreated {
		t.Fatalf("dns provider create failed (%d): %s", dpCreate.Code, dpCreate.Body.String())
	}
	var dpView acme.DNSProviderView
	if err := json.Unmarshal(dpCreate.Body.Bytes(), &dpView); err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"wh-ultra-secret-value", "hmac-ultra-secret-value", "query-secret-never-echo"} {
		if strings.Contains(dpCreate.Body.String(), needle) {
			t.Fatalf("DNS provider create leaked credential %q", needle)
		}
	}

	dpList := doV32Req(h, http.MethodGet, "/api/v1/dns-providers", nil, cookie, "", "")
	if dpList.Code != http.StatusOK {
		t.Fatalf("dns provider list failed (%d): %s", dpList.Code, dpList.Body.String())
	}
	for _, needle := range []string{"wh-ultra-secret-value", "hmac-ultra-secret-value", "query-secret-never-echo"} {
		if strings.Contains(dpList.Body.String(), needle) {
			t.Fatalf("DNS provider list leaked credential %q", needle)
		}
	}

	dpTest := doV32Req(h, http.MethodPost, "/api/v1/dns-providers/"+dpView.ID+"/test", nil, cookie, csrf, "")
	if dpTest.Code != http.StatusOK || !strings.Contains(dpTest.Body.String(), `"ok":true`) {
		t.Fatalf("dns provider test failed (%d): %s", dpTest.Code, dpTest.Body.String())
	}

	dpUpdate := doV32Req(h, http.MethodPut, "/api/v1/dns-providers/"+dpView.ID, map[string]any{
		"name": "local-hook-renamed",
		"type": acme.ProviderTypeWebhook,
		"webhook": map[string]any{
			"allow_loopback": true,
		},
	}, cookie, csrf, "")
	if dpUpdate.Code != http.StatusOK || !strings.Contains(dpUpdate.Body.String(), "local-hook-renamed") {
		t.Fatalf("dns provider update failed (%d): %s", dpUpdate.Code, dpUpdate.Body.String())
	}

	// Simulate cert_meta.json referencing dpView.ID -> DELETE returns 409; ?force=true returns 200.
	certPath, keyPath := srv.ACME.CertPathsForID("_wildcard.example.test")
	_ = os.MkdirAll(filepath.Dir(certPath), 0o700)
	certPEM, _ := makeSelfSignedPEM(t, "*.example.test")
	_ = os.WriteFile(certPath, certPEM, 0o644)
	_ = srv.Store.WriteJSON("acme/cert_meta.json", map[string]any{
		"certs": []acme.CertMeta{{
			CertID:          "_wildcard.example.test",
			Domains:         []string{"*.example.test", "example.test"},
			Challenge:       acme.ChallengeDNS01,
			DNSProviderID:   dpView.ID,
			CertPath:        certPath,
			KeyPath:         keyPath,
			ReferencedSites: []string{"web"},
		}},
	})

	// Enriched GET /api/v1/certs includes managed cert_meta.json record.
	certsRec := doV32Req(h, http.MethodGet, "/api/v1/certs", nil, cookie, "", "")
	if certsRec.Code != http.StatusOK || !strings.Contains(certsRec.Body.String(), `"cert_id":"_wildcard.example.test"`) || !strings.Contains(certsRec.Body.String(), `"dns_provider_id":"`+dpView.ID+`"`) {
		t.Fatalf("expected enriched cert_meta record in /api/v1/certs (%d): %s", certsRec.Code, certsRec.Body.String())
	}

	// Delete blocked while referenced.
	dpDelBlocked := doV32Req(h, http.MethodDelete, "/api/v1/dns-providers/"+dpView.ID, nil, cookie, csrf, "")
	if dpDelBlocked.Code != http.StatusConflict {
		t.Fatalf("expected 409 when deleting referenced DNS provider, got %d: %s", dpDelBlocked.Code, dpDelBlocked.Body.String())
	}
	// Delete succeeds with ?force=true.
	dpDelForce := doV32Req(h, http.MethodDelete, "/api/v1/dns-providers/"+dpView.ID+"?force=true", nil, cookie, csrf, "")
	if dpDelForce.Code != http.StatusOK {
		t.Fatalf("expected 200 with force=true delete, got %d: %s", dpDelForce.Code, dpDelForce.Body.String())
	}

	// Audit logs must never leak token plaintext or DNS provider credentials.
	auditRec := doV32Req(h, http.MethodGet, "/api/v1/audit-log?limit=100", nil, cookie, "", "")
	if auditRec.Code != http.StatusOK {
		t.Fatalf("audit-log failed (%d)", auditRec.Code)
	}
	for _, needle := range []string{tcResp.Plaintext, "wh-ultra-secret-value", "hmac-ultra-secret-value", "query-secret-never-echo"} {
		if strings.Contains(auditRec.Body.String(), needle) {
			t.Fatalf("audit log leaked sensitive value %q", needle)
		}
	}

	// 3. POST /api/v1/diag/tls against local TLS test server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")
	tlsRec := doV32Req(h, http.MethodPost, "/api/v1/diag/tls", map[string]any{
		"domain":      "local.example.test",
		"local_addr":  tlsAddr,
		"cert_path":   certPath,
		"skip_public": true,
		"probe_pqc":   true,
	}, cookie, csrf, "")
	if tlsRec.Code != http.StatusOK {
		t.Fatalf("diag/tls failed (%d): %s", tlsRec.Code, tlsRec.Body.String())
	}
	if !strings.Contains(tlsRec.Body.String(), `"handshake_ok":true`) {
		t.Fatalf("expected handshake_ok=true from diag/tls: %s", tlsRec.Body.String())
	}

	// 4. GET /api/v1/discover/containers when disabled vs enabled with mock unix socket.
	contOff := doV32Req(h, http.MethodGet, "/api/v1/discover/containers", nil, cookie, "", "")
	if contOff.Code != http.StatusOK || !strings.Contains(contOff.Body.String(), `"enabled":false`) {
		t.Fatalf("expected disabled container discovery (%d): %s", contOff.Code, contOff.Body.String())
	}

	sockDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	mockSock := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", mockSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	mockDocker := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/containers/json" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"Id":"abcdef1234567890","Names":["/api-svc"],"Image":"nginx:alpine","State":"running","Labels":{"com.docker.compose.project":"demo"},"Ports":[{"IP":"127.0.0.1","PrivatePort":8080,"PublicPort":8080,"Type":"tcp"}]}]`))
		}),
	}
	go func() { _ = mockDocker.Serve(ln) }()
	defer func() { _ = mockDocker.Close() }()

	cfg.ContainerDiscovery = true
	cfg.DockerSock = mockSock
	cfg.PodmanSock = filepath.Join(sockDir, "missing-podman.sock")
	srv.Cfg = cfg

	contOn := doV32Req(h, http.MethodGet, "/api/v1/discover/containers", nil, cookie, "", "")
	if contOn.Code != http.StatusOK {
		t.Fatalf("enabled container discovery failed (%d): %s", contOn.Code, contOn.Body.String())
	}
	var cRes discover.ContainerDiscoveryResult
	if err := json.Unmarshal(contOn.Body.Bytes(), &cRes); err != nil {
		t.Fatal(err)
	}
	if !cRes.Enabled || len(cRes.Containers) != 1 || cRes.Containers[0].Name != "api-svc" {
		t.Fatalf("unexpected container discovery result: %+v", cRes)
	}

	// Ensure /api/v1/discover/ports works cleanly with container discovery enabled.
	portsRec := doV32Req(h, http.MethodGet, "/api/v1/discover/ports", nil, cookie, "", "")
	if portsRec.Code != http.StatusOK {
		t.Fatalf("discover/ports failed (%d): %s", portsRec.Code, portsRec.Body.String())
	}

	// Ensure POST /api/v1/sites/{name}/ssl rejects dns-01 without dns_provider_id.
	siteRec := doV32Req(h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":     "ssl-test",
		"domain":   "ssl.example.test",
		"template": "static",
	}, cookie, csrf, "")
	if siteRec.Code != http.StatusCreated {
		t.Fatalf("create ssl-test site failed (%d): %s", siteRec.Code, siteRec.Body.String())
	}
	sslRec := doV32Req(h, http.MethodPost, "/api/v1/sites/ssl-test/ssl", map[string]any{
		"challenge": "dns-01",
	}, cookie, csrf, "")
	if sslRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for dns-01 without dns_provider_id, got %d: %s", sslRec.Code, sslRec.Body.String())
	}

	// Ensure store.ReadAudit works cleanly with expected schema.
	if _, err := srv.Store.ReadAudit(5); err != nil && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ReadAudit failed: %v", err)
	}
}

func makeSelfSignedPEM(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestStreamScopeAndRedaction(t *testing.T) {
	srv, cfg, _, _ := newV32TestServer(t)
	h := srv.Handler()

	secretLine := "2026-12-20 01:02:00 [ERROR] upstream failed Authorization: Bearer sse-secret-xyz\n"
	if err := os.WriteFile(cfg.OLSErrorLogPath(), []byte(secretLine), 0o644); err != nil {
		t.Fatal(err)
	}

	_, readTok, err := srv.Auth.CreateAPIToken("sse-read", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, diagTok, err := srv.Auth.CreateAPIToken("sse-diag", []string{auth.ScopeRead, auth.ScopeDiagRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// read-only token receives metrics events and zero log events.
	rCtx, rCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer rCancel()
	rReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/stream", http.NoBody).WithContext(rCtx)
	rReq.Header.Set("Authorization", "Bearer "+readTok)
	rRec := httptest.NewRecorder()
	h.ServeHTTP(rRec, rReq)
	rBody := rRec.Body.String()
	if rRec.Code != http.StatusOK {
		t.Fatalf("read SSE failed (%d): %s", rRec.Code, rBody)
	}
	if !strings.Contains(rBody, "event: metrics") {
		t.Fatalf("expected metrics event for read token, got %q", rBody)
	}
	if strings.Contains(rBody, "event: log") || strings.Contains(rBody, "sse-secret-xyz") {
		t.Fatalf("read token leaked log lines over SSE: %q", rBody)
	}

	// diag:read token receives redacted log lines.
	dCtx, dCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer dCancel()
	dReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/stream", http.NoBody).WithContext(dCtx)
	dReq.Header.Set("Authorization", "Bearer "+diagTok)
	dRec := httptest.NewRecorder()
	h.ServeHTTP(dRec, dReq)
	dBody := dRec.Body.String()
	if dRec.Code != http.StatusOK {
		t.Fatalf("diag:read SSE failed (%d): %s", dRec.Code, dBody)
	}
	if !strings.Contains(dBody, "event: metrics") || !strings.Contains(dBody, "event: log") {
		t.Fatalf("expected metrics and log events for diag:read token, got %q", dBody)
	}
	if strings.Contains(dBody, "sse-secret-xyz") || !strings.Contains(dBody, "Authorization: [REDACTED]") {
		t.Fatalf("diag:read SSE log line not redacted: %q", dBody)
	}
}

func TestDiagTLSCertPathConfinement(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	evilCert := filepath.Join(t.TempDir(), "evil.pem")
	certPEM, _ := makeSelfSignedPEM(t, "evil.example.test")
	if err := os.WriteFile(evilCert, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, badPath := range []string{
		"/etc/passwd",
		evilCert,
		filepath.Join(cfg.StateDir, "acme", "..", "..", "etc", "passwd"),
		"relative/fullchain.pem",
	} {
		rec := doV32Req(h, http.MethodPost, "/api/v1/diag/tls", map[string]any{
			"domain":      "example.test",
			"cert_path":   badPath,
			"skip_public": true,
		}, cookie, csrf, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("cert_path=%q: got %d, want 400 (body=%s)", badPath, rec.Code, rec.Body.String())
		}
	}

	events, err := srv.Store.ReadAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	foundDenied := false
	for _, ev := range events {
		if ev.Action == "diag_tls" && ev.Result == "denied" {
			foundDenied = true
			break
		}
	}
	if !foundDenied {
		t.Fatal("expected diag_tls denied audit event")
	}

	// A certificate under <StateDir>/certs/... must be allowed by confineCertPath.
	allowedCert := filepath.Join(cfg.StateDir, "certs", "site-a", "fullchain.pem")
	if err = os.MkdirAll(filepath.Dir(allowedCert), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(allowedCert, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	gotAllowed, err := srv.confineCertPath(allowedCert)
	if err != nil {
		t.Fatalf("expected cert_path under StateDir/certs to be allowed, got error: %v", err)
	}
	if filepath.Clean(gotAllowed) != filepath.Clean(allowedCert) {
		t.Fatalf("confineCertPath returned %q, want %q", gotAllowed, allowedCert)
	}
}

func TestDiscoverPortsCmdlineScopeGating(t *testing.T) {
	srv, _, _, _ := newV32TestServer(t)
	h := srv.Handler()

	// Ensure a listening socket owned by this test process exists so we inspect a real entry if /proc permits.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	_, readTok, err := srv.Auth.CreateAPIToken("ports-read", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rec := doV32Req(h, http.MethodGet, "/api/v1/discover/ports", nil, nil, "", "Bearer "+readTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("discover/ports read token failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Ports []discover.DiscoveredPort `json:"ports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	for _, p := range resp.Ports {
		if p.Cmdline != "" {
			t.Fatalf("read-only token received non-empty cmdline on port %d: %q", p.Port, p.Cmdline)
		}
	}
}

func TestSiteDetailPutSubFieldScopes(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	createRec := doV32Req(h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":     "scope-site",
		"domain":   "scope.example.test",
		"template": "static",
	}, cookie, csrf, "")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("seed site failed (%d): %s", createRec.Code, createRec.Body.String())
	}

	detRec := doV32Req(h, http.MethodGet, "/api/v1/sites/scope-site/detail", nil, cookie, "", "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("get detail failed (%d): %s", detRec.Code, detRec.Body.String())
	}
	var det struct {
		VHConfETag string              `json:"vhconf_etag"`
		Detail     olsconf.VHostDetail `json:"detail"`
	}
	if err := json.Unmarshal(detRec.Body.Bytes(), &det); err != nil {
		t.Fatal(err)
	}

	_, proxyTok, err := srv.Auth.CreateAPIToken("pw-only", []string{auth.ScopeProxyWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, proxyCertTok, err := srv.Auth.CreateAPIToken("pw-cert", []string{auth.ScopeProxyWrite, auth.ScopeCertWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// Unchanged privileged fields succeed for proxy:write.
	sameRec := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{
		"expected_vh_etag": det.VHConfETag,
		"detail":           det.Detail,
	}, nil, "", "Bearer "+proxyTok)
	if sameRec.Code != http.StatusOK {
		t.Fatalf("unchanged detail PUT should succeed for proxy:write (%d): %s", sameRec.Code, sameRec.Body.String())
	}

	// Changing SSL requires cert:write.
	sslMod := det.Detail
	sslMod.SSL.CertFile = "/etc/ssl/certs/test.pem"
	sslDeny := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": sslMod}, nil, "", "Bearer "+proxyTok)
	if sslDeny.Code != http.StatusForbidden || !strings.Contains(sslDeny.Body.String(), auth.ScopeCertWrite) {
		t.Fatalf("expected 403 cert:write on SSL change, got %d: %s", sslDeny.Code, sslDeny.Body.String())
	}

	// Changing AccessControl requires defense:write.
	aclMod := det.Detail
	aclMod.AccessControl.Deny = "10.0.0.1"
	aclDeny := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": aclMod}, nil, "", "Bearer "+proxyTok)
	if aclDeny.Code != http.StatusForbidden || !strings.Contains(aclDeny.Body.String(), auth.ScopeDefenseWrite) {
		t.Fatalf("expected 403 defense:write on AccessControl change, got %d: %s", aclDeny.Code, aclDeny.Body.String())
	}

	// Changing Logs, ExtProcessors, or ScriptHandlers requires admin.
	logsMod := det.Detail
	logsMod.Logs.ErrorLogLevel = "DEBUG"
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": logsMod}, nil, "", "Bearer "+proxyTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("expected 403 admin on Logs change, got %d: %s", rec.Code, rec.Body.String())
	}
	epMod := det.Detail
	epMod.ExtProcessors = []olsconf.ExtProcessor{{Name: "p1", Type: "proxy", Address: "http://127.0.0.1:9000"}}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": epMod}, nil, "", "Bearer "+proxyTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("expected 403 admin on ExtProcessors change, got %d: %s", rec.Code, rec.Body.String())
	}
	shMod := det.Detail
	shMod.ScriptHandlers = []olsconf.ScriptHandler{{Suffix: "php", Type: "lsapi", Handler: "lsphp"}}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": shMod}, nil, "", "Bearer "+proxyTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("expected 403 admin on ScriptHandlers change, got %d: %s", rec.Code, rec.Body.String())
	}

	// proxy:write + cert:write is allowed past the scope check on SSL modification (may 200 or 400 validation).
	sslOK := doV32Req(h, http.MethodPut, "/api/v1/sites/scope-site/detail", map[string]any{"detail": sslMod}, nil, "", "Bearer "+proxyCertTok)
	if sslOK.Code == http.StatusForbidden {
		t.Fatalf("expected proxy:write+cert:write to pass SSL scope check, got 403: %s", sslOK.Body.String())
	}

	events, err := srv.Store.ReadAudit(30)
	if err != nil {
		t.Fatal(err)
	}
	deniedCount := 0
	for _, ev := range events {
		if ev.Action == "auth.scope_denied" && strings.Contains(ev.Target, "/api/v1/sites/scope-site/detail") {
			deniedCount++
		}
	}
	if deniedCount < 5 {
		t.Fatalf("expected at least 5 auth.scope_denied audit events for site detail, got %d", deniedCount)
	}
}

func TestTokenTTLOverflowAndAuditHardening(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// TTL overflow guards reject huge values cleanly with 400.
	for _, body := range []map[string]any{
		{"name": "ov1", "scopes": []string{auth.ScopeRead}, "ttl_days": 366},
		{"name": "ov2", "scopes": []string{auth.ScopeRead}, "ttl_days": 1 << 50},
		{"name": "ov3", "scopes": []string{auth.ScopeRead}, "ttl_hours": 365*24 + 1},
		{"name": "ov4", "scopes": []string{auth.ScopeRead}, "ttl_hours": 1 << 50},
	} {
		rec := doV32Req(h, http.MethodPost, "/api/v1/tokens", body, cookie, csrf, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("TTL overflow case %v: got %d, want 400 (body=%s)", body, rec.Code, rec.Body.String())
		}
	}

	// Oversized / control-char login username must audit as "anonymous".
	badUser := "evil\n" + strings.Repeat("x", 5000)
	_ = doV32Req(h, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": badUser,
		"password": "wrongpassword123",
	}, nil, "", "")

	// Per-token rate limit audit must attribute token:<id>:<name>.
	v, rawTok, err := srv.Auth.CreateAPIToken("rl-bot", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 120; i++ {
		if _, aerr := srv.Auth.AuthenticateBearer(rawTok, "198.51.100.77"); aerr != nil {
			t.Fatalf("warm token auth %d failed: %v", i+1, aerr)
		}
	}
	rlRec := doV32Req(h, http.MethodGet, "/api/v1/sites", nil, nil, "", "Bearer "+rawTok)
	if rlRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on exhausted token, got %d", rlRec.Code)
	}

	events, err := srv.Store.ReadAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	foundAnonLogin := false
	foundRLActor := false
	wantActor := fmt.Sprintf("token:%s:%s", v.ID, v.Name)
	for _, ev := range events {
		if ev.Action == "login" && ev.Actor == "anonymous" && ev.Result == "failed" {
			foundAnonLogin = true
		}
		if ev.Action == "auth.bearer_rate_limited" && ev.Actor == wantActor {
			foundRLActor = true
		}
		if strings.ContainsAny(ev.Actor+ev.Target+ev.Detail, "\n\r\x00") {
			t.Fatalf("control character leaked into audit event: %+v", ev)
		}
	}
	if !foundAnonLogin {
		t.Fatal("expected invalid login username to be audited as 'anonymous'")
	}
	if !foundRLActor {
		t.Fatalf("expected rate-limited bearer audit actor %q", wantActor)
	}
}
