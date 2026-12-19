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
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
)

func TestAPIHandlersCoverage(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	cfg.SecretPathPrefix = "/panel-cov"

	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "logs"), 0o755)
	initialConf := "httpdWorkers 2\nmaxConnections 1000\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n"
	if werr := os.WriteFile(cfg.OLSConfigPath(), []byte(initialConf), 0o644); werr != nil {
		t.Fatal(werr)
	}
	errLog := cfg.OLSErrorLogPath()
	_ = os.WriteFile(errLog, []byte("line 1\nline 2\n"), 0o644)

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	fakeAudit := filepath.Join(binDir, "litehttpd-audit")
	fakeExplain := filepath.Join(binDir, "litehttpd-explain")
	fakePolicy := filepath.Join(binDir, "litehttpd-policy")
	_ = os.WriteFile(fakeAudit, []byte("#!/bin/sh\nprintf '{\"ok\":true,\"findings\":[]}'\n"), 0o755)
	_ = os.WriteFile(fakeExplain, []byte("#!/bin/sh\nprintf '{\"matched\":false}'\n"), 0o755)
	_ = os.WriteFile(fakePolicy, []byte("#!/bin/sh\nprintf '{\"status\":\"ok\"}'\n"), 0o755)

	srv, err := New(cfg, "3.0.0-cov")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true
	srv.CLI = cli.NewRunnerWithBins(cli.Binaries{
		OLSRoot:    cfg.OLSRoot,
		AuditBin:   fakeAudit,
		ExplainBin: fakeExplain,
		PolicyBin:  fakePolicy,
	})
	srv.OLS.CLI = srv.CLI

	if serr := srv.Auth.SetPassword("admin", "StrongCoveragePass!1"); serr != nil {
		t.Fatal(serr)
	}
	h := srv.Handler()

	doReq := func(method, path string, payload any, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		var req *http.Request
		if payload != nil {
			req = httptest.NewRequest(method, cfg.SecretPathPrefix+path, body)
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, cfg.SecretPathPrefix+path, http.NoBody)
		}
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

	// Health & Setup status.
	if rec := doReq(http.MethodGet, "/api/v1/health", nil, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("health failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/setup/status", nil, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("setup status failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Login.
	loginRec := doReq(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "StrongCoveragePass!1",
	}, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	sessCookie := loginRec.Result().Cookies()[0]
	var loginResp struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	csrf := loginResp.CSRF

	// /auth/me.
	if rec := doReq(http.MethodGet, "/api/v1/auth/me", nil, sessCookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("/auth/me failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Settings GET + PUT.
	if rec := doReq(http.MethodGet, "/api/v1/settings", nil, sessCookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("settings GET failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/settings", map[string]any{
		"secret_path_prefix": cfg.SecretPathPrefix,
		"acme_staging":       true,
	}, sessCookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("settings PUT failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Defense GET + PUT.
	defGet := doReq(http.MethodGet, "/api/v1/defense", nil, sessCookie, "")
	if defGet.Code != http.StatusOK {
		t.Fatalf("defense GET failed (%d): %s", defGet.Code, defGet.Body.String())
	}
	var defBody struct {
		ETag    string         `json:"etag"`
		Defense map[string]any `json:"defense"`
	}
	_ = json.Unmarshal(defGet.Body.Bytes(), &defBody)
	if defPut := doReq(http.MethodPut, "/api/v1/defense", map[string]any{
		"expected_etag": defBody.ETag,
		"defense":       map[string]string{"enabled": "1", "bot_challenge": "on"},
	}, sessCookie, csrf); defPut.Code != http.StatusOK {
		t.Fatalf("defense PUT failed (%d): %s", defPut.Code, defPut.Body.String())
	}

	// OLS GET + Audit + Snapshots + Rollback.
	olsGet := doReq(http.MethodGet, "/api/v1/ols/config", nil, sessCookie, "")
	if olsGet.Code != http.StatusOK {
		t.Fatalf("ols GET failed (%d): %s", olsGet.Code, olsGet.Body.String())
	}
	if auditRec := doReq(http.MethodPost, "/api/v1/ols/audit", map[string]string{
		"raw": initialConf,
	}, sessCookie, csrf); auditRec.Code != http.StatusOK {
		t.Fatalf("ols audit failed (%d): %s", auditRec.Code, auditRec.Body.String())
	}
	snapsRec := doReq(http.MethodGet, "/api/v1/ols/snapshots", nil, sessCookie, "")
	if snapsRec.Code != http.StatusOK {
		t.Fatalf("ols snapshots failed (%d): %s", snapsRec.Code, snapsRec.Body.String())
	}
	var snapsResp struct {
		Snapshots []struct {
			ID string `json:"id"`
		} `json:"snapshots"`
	}
	_ = json.Unmarshal(snapsRec.Body.Bytes(), &snapsResp)
	if len(snapsResp.Snapshots) > 0 {
		rbRec := doReq(http.MethodPost, "/api/v1/ols/snapshots/"+snapsResp.Snapshots[0].ID+"/rollback", map[string]string{}, sessCookie, csrf)
		if rbRec.Code != http.StatusOK {
			t.Fatalf("ols rollback failed (%d): %s", rbRec.Code, rbRec.Body.String())
		}
	}
	var olsGetResp struct {
		ETag string `json:"etag"`
	}
	_ = json.Unmarshal(olsGet.Body.Bytes(), &olsGetResp)
	if putRec := doReq(http.MethodPut, "/api/v1/ols/config", map[string]any{
		"expected_etag": olsGetResp.ETag,
		"raw":           initialConf,
	}, sessCookie, csrf); putRec.Code != http.StatusOK && putRec.Code != http.StatusConflict {
		t.Fatalf("ols PUT unexpected (%d): %s", putRec.Code, putRec.Body.String())
	}

	// Sites create + list + explain + htaccess audit + delete.
	createRec := doReq(http.MethodPost, "/api/v1/sites", map[string]any{
		"name":     "covsite",
		"domain":   "covsite.example.test",
		"template": "static",
	}, sessCookie, csrf)
	if createRec.Code != http.StatusOK && createRec.Code != http.StatusCreated {
		t.Fatalf("sites create failed (%d): %s", createRec.Code, createRec.Body.String())
	}
	if listRec := doReq(http.MethodGet, "/api/v1/sites", nil, sessCookie, ""); listRec.Code != http.StatusOK {
		t.Fatalf("sites list failed (%d): %s", listRec.Code, listRec.Body.String())
	}
	if exRec := doReq(http.MethodPost, "/api/v1/htaccess/explain", map[string]any{
		"site": "covsite", "uri": "/", "method": "GET", "ip": "127.0.0.1", "host": "covsite.example.test",
	}, sessCookie, csrf); exRec.Code != http.StatusOK {
		t.Fatalf("htaccess explain failed (%d): %s", exRec.Code, exRec.Body.String())
	}
	if htAudit := doReq(http.MethodPost, "/api/v1/htaccess/audit", map[string]any{
		"site": "covsite", "content": "RewriteEngine On\n",
	}, sessCookie, csrf); htAudit.Code != http.StatusOK {
		t.Fatalf("htaccess audit failed (%d): %s", htAudit.Code, htAudit.Body.String())
	}
	if delRec := doReq(http.MethodDelete, "/api/v1/sites/covsite", nil, sessCookie, csrf); delRec.Code != http.StatusOK {
		t.Fatalf("sites delete failed (%d): %s", delRec.Code, delRec.Body.String())
	}
	// Invalid site create & missing site errors.
	_ = doReq(http.MethodPost, "/api/v1/sites", map[string]any{"name": "../bad", "domain": "x.example.test", "template": "static"}, sessCookie, csrf)
	_ = doReq(http.MethodDelete, "/api/v1/sites/nonexistent", nil, sessCookie, csrf)
	_ = doReq(http.MethodPost, "/api/v1/ols/snapshots/bad-id/rollback", map[string]string{}, sessCookie, csrf)
	_ = doReq(http.MethodPut, "/api/v1/ols/config", map[string]any{
		"expected_etag": olsGetResp.ETag,
		"tuning":        map[string]string{"httpd_workers": "2"},
	}, sessCookie, csrf)
	_ = doReq(http.MethodGet, "/api/v1/htaccess/file?site=missing&path=.htaccess", nil, sessCookie, "")
	_ = doReq(http.MethodPut, "/api/v1/htaccess/file", map[string]any{"site": "missing", "path": ".htaccess", "content": ""}, sessCookie, csrf)
	_ = doReq(http.MethodPut, "/api/v1/settings", map[string]any{"secret_path_prefix": "/api"}, sessCookie, csrf)
	_ = doReq(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": "wrong"}, nil, "")
	_ = doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current_password": "StrongCoveragePass!1",
		"new_password":     "RotatedCoveragePass!2",
	}, sessCookie, csrf)
	// Re-login with rotated password so logout succeeds cleanly.
	login2 := doReq(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "RotatedCoveragePass!2",
	}, nil, "")
	if login2.Code == http.StatusOK {
		sessCookie = login2.Result().Cookies()[0]
		var lr2 struct {
			CSRF string `json:"csrf_token"`
		}
		_ = json.Unmarshal(login2.Body.Bytes(), &lr2)
		csrf = lr2.CSRF
	}

	// Firewalld endpoints (daemon absent -> error status gracefully, never panic).
	fwRec := doReq(http.MethodGet, "/api/v1/firewalld/status", nil, sessCookie, "")
	if fwRec.Code == http.StatusOK {
		t.Fatalf("expected error when firewalld socket absent, got 200")
	}
	_ = doReq(http.MethodGet, "/api/v1/firewalld/bans", nil, sessCookie, "")
	_ = doReq(http.MethodPost, "/api/v1/firewalld/ban", map[string]any{"ip": "203.0.113.9", "ttl": 60, "source": "manual"}, sessCookie, csrf)
	_ = doReq(http.MethodPost, "/api/v1/firewalld/unban", map[string]any{"ip": "203.0.113.9"}, sessCookie, csrf)
	_ = doReq(http.MethodGet, "/api/v1/htaccess/list?site=covsite", nil, sessCookie, "")
	_ = doReq(http.MethodPost, "/api/v1/sites/covsite/ssl", map[string]any{}, sessCookie, csrf)
	_ = doReq(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current_password": "wrong",
		"new_password":     "AnotherStrongPass!2",
	}, sessCookie, csrf)

	// SPA serving.
	spaRec := doReq(http.MethodGet, "/", nil, nil, "")
	if spaRec.Code != http.StatusOK {
		t.Fatalf("SPA GET / failed (%d): %s", spaRec.Code, spaRec.Body.String())
	}

	// SSE stream cancels cleanly with context.
	sCtx, sCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer sCancel()
	sReq := httptest.NewRequest(http.MethodGet, cfg.SecretPathPrefix+"/api/v1/dashboard/stream", http.NoBody).WithContext(sCtx)
	sReq.AddCookie(sessCookie)
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, sReq)
	if !strings.Contains(sRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE content-type, got %q", sRec.Header().Get("Content-Type"))
	}

	// ListenAndServe starts HTTPS + UDS and shuts down cleanly on context cancel.
	srv.Cfg.ListenAddr = "127.0.0.1:0"
	srv.Cfg.ListenUDS = filepath.Join(dir, "run", "admin.sock")
	lCtx, lCancel := context.WithCancel(context.Background())
	lErrCh := make(chan error, 1)
	go func() { lErrCh <- srv.ListenAndServe(lCtx) }()
	time.Sleep(120 * time.Millisecond)
	lCancel()
	if lerr := <-lErrCh; lerr != nil {
		t.Fatalf("ListenAndServe shutdown error: %v", lerr)
	}

	// tailNewLines & conflictOrBad helpers.
	lines, off := tailNewLines(errLog, 0)
	if len(lines) != 2 || off <= 0 {
		t.Fatalf("unexpected tailNewLines: %v off=%d", lines, off)
	}
	lines2, off2 := tailNewLines(errLog, off+100) // triggers rotation reset
	if len(lines2) != 2 || off2 != off {
		t.Fatalf("expected rotation reset, got %v off=%d", lines2, off2)
	}
	if got := conflictOrBad(os.ErrNotExist); got == 0 {
		t.Fatal("expected non-zero status code from conflictOrBad")
	}

	// Logout.
	logoutRec := doReq(http.MethodPost, "/api/v1/auth/logout", nil, sessCookie, csrf)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout failed (%d): %s", logoutRec.Code, logoutRec.Body.String())
	}
	if !strings.Contains(logoutRec.Header().Get("Set-Cookie"), "Max-Age=0") &&
		!strings.Contains(logoutRec.Header().Get("Set-Cookie"), "Max-Age=-1") {
		t.Fatalf("expected logout cookie clear header, got %q", logoutRec.Header().Get("Set-Cookie"))
	}
}
