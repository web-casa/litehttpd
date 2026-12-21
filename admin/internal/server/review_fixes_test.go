package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

func TestSPATrailingSlashRedirectAndErrorStatusMapping(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	cfg.SecretPathPrefix = "/panel-x"

	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "logs"), 0o755)
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\n"), 0o644)

	srv, err := New(cfg, "3.1.0-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true
	seedTestAdmin(t, srv.Auth, "admin", "StrongPanelPass!123")
	h := srv.Handler()

	// 1. Prefixed SPA trailing-slash redirects (308) and non-trailing-slash 200.
	for _, tc := range []struct {
		reqPath  string
		wantCode int
		wantLoc  string
	}{
		{"/panel-x/setup/", http.StatusPermanentRedirect, "/panel-x/setup"},
		{"/panel-x/setup/?tab=1", http.StatusPermanentRedirect, "/panel-x/setup?tab=1"},
		{"/panel-x/sites/", http.StatusPermanentRedirect, "/panel-x/sites"},
		{"/panel-x/setup", http.StatusOK, ""},
		{"/panel-x/", http.StatusOK, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.reqPath, http.NoBody)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("GET %s: got %d, want %d (loc=%q)", tc.reqPath, rec.Code, tc.wantCode, rec.Header().Get("Location"))
		}
		if tc.wantLoc != "" && rec.Header().Get("Location") != tc.wantLoc {
			t.Fatalf("GET %s: Location=%q, want %q", tc.reqPath, rec.Header().Get("Location"), tc.wantLoc)
		}
	}

	// Root-prefix server (no secret prefix) canonicalizes /setup/ and rejects protocol-relative //evil.com/ and /\evil.com/.
	cfgNoPrefix := cfg
	cfgNoPrefix.StateDir = filepath.Join(dir, "state2")
	cfgNoPrefix.SecretPathPrefix = ""
	srvNoPrefix, err := New(cfgNoPrefix, "3.1.0-test")
	if err != nil {
		t.Fatal(err)
	}
	h2 := srvNoPrefix.Handler()
	for _, tc := range []struct {
		reqPath string
		wantLoc string
	}{
		{"/setup/", "/setup"},
		{"//evil.com/", "/evil.com"},
		{"/%5Cevil.com/", "/"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.reqPath, http.NoBody)
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != tc.wantLoc {
			t.Fatalf("GET %s: got %d loc=%q, want 308 %q", tc.reqPath, rec.Code, rec.Header().Get("Location"), tc.wantLoc)
		}
	}

	// 2. Login and verify typed error -> HTTP status mapping.
	doJSON := func(method, p string, payload any, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(method, cfg.SecretPathPrefix+p, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := doJSON(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": "StrongPanelPass!123"}, nil, "")
	if login.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	var lr struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(login.Body.Bytes(), &lr)

	// Validation error -> 400.
	if rec := doJSON(http.MethodPost, "/api/v1/proxies", map[string]any{
		"domain": "inj.example.test",
		"target": "http://127.0.0.1:3000\n#inj",
	}, cookie, lr.CSRF); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for injected proxy target, got %d: %s", rec.Code, rec.Body.String())
	}
	// Missing proxy -> 404.
	if rec := doJSON(http.MethodPut, "/api/v1/proxies/missing", map[string]any{"target": "http://127.0.0.1:3000"}, cookie, lr.CSRF); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing proxy, got %d: %s", rec.Code, rec.Body.String())
	}
	// Duplicate site -> 409.
	if rec := doJSON(http.MethodPost, "/api/v1/sites", map[string]any{"name": "dup", "domain": "dup.example.test", "template": "static"}, cookie, lr.CSRF); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for first site, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doJSON(http.MethodPost, "/api/v1/sites", map[string]any{"name": "dup", "domain": "dup.example.test", "template": "static"}, cookie, lr.CSRF); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate site, got %d: %s", rec.Code, rec.Body.String())
	}
	// Malformed 5D defense block -> 409.
	dupSite, err := srv.Sites.Get("dup")
	if err != nil {
		t.Fatal(err)
	}
	if err := site.WriteConfinedHtaccess(dupSite.DocRoot, ".htaccess", []byte(defense.BlockBegin+"\n# unclosed\n")); err != nil {
		t.Fatal(err)
	}
	if rec := doJSON(http.MethodPut, "/api/v1/defense?scope=dup", map[string]any{"preset": "monitor"}, cookie, lr.CSRF); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for malformed 5D markers, got %d: %s", rec.Code, rec.Body.String())
	}
	// Operational reload failure in site detail PUT -> 500 with result details preserved.
	detReq := httptest.NewRequest(http.MethodGet, cfg.SecretPathPrefix+"/api/v1/sites/dup/detail", http.NoBody)
	detReq.AddCookie(cookie)
	detRec := httptest.NewRecorder()
	h.ServeHTTP(detRec, detReq)
	var det struct {
		VHConfETag string         `json:"vhconf_etag"`
		Detail     map[string]any `json:"detail"`
	}
	_ = json.Unmarshal(detRec.Body.Bytes(), &det)
	binDir := filepath.Join(dir, "failbin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	srv.OLS.SkipTest = false
	srv.OLS.SkipReload = false
	srv.OLS.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlBin})
	srv.OLS.ProbeFn = func(context.Context) error { return nil }
	failRec := doJSON(http.MethodPut, "/api/v1/sites/dup/detail", map[string]any{
		"expected_vh_etag": det.VHConfETag,
		"detail":           det.Detail,
	}, cookie, lr.CSRF)
	if failRec.Code != http.StatusInternalServerError || !strings.Contains(failRec.Body.String(), `"result"`) {
		t.Fatalf("expected 500 with result body on reload failure, got %d: %s", failRec.Code, failRec.Body.String())
	}
}
