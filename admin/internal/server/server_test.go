package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/shm"
)

func TestFullAPILifecycleSecurityHeadersCSRFAndPrefix(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	cfg.SecretPathPrefix = "/panel-abcd"

	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "logs"), 0o755)
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n"), 0o644)

	var page [shm.MetricsStructSize]byte
	binary.LittleEndian.PutUint32(page[0:4], shm.MetricsMagic)
	binary.LittleEndian.PutUint32(page[4:8], shm.MetricsVersion)
	binary.LittleEndian.PutUint32(page[8:12], shm.MetricsStructSize)
	binary.LittleEndian.PutUint32(page[24:28], shm.FeatCL9)
	binary.LittleEndian.PutUint64(page[shm.OffsetCL9PolicyEpoch:shm.OffsetCL9PolicyEpoch+8], 1)
	_ = os.WriteFile(cfg.MetricsSHMPath, page[:], 0o600)

	srv, err := New(cfg, "3.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true

	setup, err := srv.Auth.EnsureSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Non-matching prefix returns 404 + security headers.
	r404 := httptest.NewRequest("GET", "/api/v1/health", http.NoBody)
	w404 := httptest.NewRecorder()
	h.ServeHTTP(w404, r404)
	if w404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 without prefix, got %d", w404.Code)
	}
	if w404.Header().Get("X-Frame-Options") != "DENY" || w404.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing security headers")
	}

	// 2. Setup token in URL query MUST be rejected.
	rq := httptest.NewRequest("POST", "/panel-abcd/api/v1/setup?token="+setup.Token, bytes.NewReader([]byte(`{}`)))
	wq := httptest.NewRecorder()
	h.ServeHTTP(wq, rq)
	if wq.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting query setup token, got %d", wq.Code)
	}

	// 3. Valid POST /api/v1/setup returns session cookie + CSRF token.
	body, _ := json.Marshal(map[string]string{
		"token":    setup.Token,
		"username": "admin",
		"password": "SuperSecurePassword!1",
	})
	rs := httptest.NewRequest("POST", "/panel-abcd/api/v1/setup", bytes.NewReader(body))
	ws := httptest.NewRecorder()
	h.ServeHTTP(ws, rs)
	if ws.Code != http.StatusOK {
		t.Fatalf("setup failed (%d): %s", ws.Code, ws.Body.String())
	}
	cookies := ws.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected hardened cookie, got %+v", cookies)
	}
	var setupResp struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(ws.Body.Bytes(), &setupResp)

	// 4. State-changing request without CSRF fails closed (403).
	createBody := []byte(`{"name":"demo","domain":"demo.example.test","template":"static"}`)
	rcNoCSRF := httptest.NewRequest("POST", "/panel-abcd/api/v1/sites", bytes.NewReader(createBody))
	rcNoCSRF.AddCookie(cookies[0])
	wcNoCSRF := httptest.NewRecorder()
	h.ServeHTTP(wcNoCSRF, rcNoCSRF)
	if wcNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", wcNoCSRF.Code)
	}

	// 5. Create site with CSRF succeeds (201).
	rc := httptest.NewRequest("POST", "/panel-abcd/api/v1/sites", bytes.NewReader(createBody))
	rc.AddCookie(cookies[0])
	rc.Header.Set("X-CSRF-Token", setupResp.CSRF)
	wc := httptest.NewRecorder()
	h.ServeHTTP(wc, rc)
	if wc.Code != http.StatusCreated {
		t.Fatalf("create site failed (%d): %s", wc.Code, wc.Body.String())
	}

	// 6. Save .htaccess bumps CL9 policy_epoch.
	htBody := []byte(`{"site":"demo","path":".htaccess","content":"Options -Indexes\n"}`)
	rh := httptest.NewRequest("PUT", "/panel-abcd/api/v1/htaccess/file", bytes.NewReader(htBody))
	rh.AddCookie(cookies[0])
	rh.Header.Set("X-CSRF-Token", setupResp.CSRF)
	wh := httptest.NewRecorder()
	h.ServeHTTP(wh, rh)
	if wh.Code != http.StatusOK {
		t.Fatalf("htaccess save failed (%d): %s", wh.Code, wh.Body.String())
	}
	var htResp struct {
		EpochBumped bool   `json:"epoch_bumped"`
		PolicyEpoch uint64 `json:"policy_epoch"`
	}
	_ = json.Unmarshal(wh.Body.Bytes(), &htResp)
	if !htResp.EpochBumped || htResp.PolicyEpoch < 2 {
		t.Fatalf("expected policy_epoch bumped >=2, got %+v", htResp)
	}

	// 7. Metrics endpoint returns CL9 epoch and system stats.
	rm := httptest.NewRequest("GET", "/panel-abcd/api/v1/dashboard/metrics", http.NoBody)
	rm.AddCookie(cookies[0])
	wm := httptest.NewRecorder()
	h.ServeHTTP(wm, rm)
	if wm.Code != http.StatusOK {
		t.Fatalf("metrics failed: %d %s", wm.Code, wm.Body.String())
	}

	// 8. Audit log records actions.
	ra := httptest.NewRequest("GET", "/panel-abcd/api/v1/audit-log", http.NoBody)
	ra.AddCookie(cookies[0])
	wa := httptest.NewRecorder()
	h.ServeHTTP(wa, ra)
	if wa.Code != http.StatusOK || !bytes.Contains(wa.Body.Bytes(), []byte("htaccess_save")) {
		t.Fatalf("audit log missing expected events: %d %s", wa.Code, wa.Body.String())
	}

	// 9. Path confinement regressions: htaccess/audit, htaccess/file, ols/audit wp_root.
	fakeAudit := filepath.Join(dir, "litehttpd-audit")
	auditArgLog := filepath.Join(dir, "audit-args.txt")
	_ = os.WriteFile(fakeAudit, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+auditArgLog+"\necho '{\"version\":\"test\",\"summary\":{\"files_scanned\":1,\"supported\":1,\"partial\":0,\"unsupported\":0,\"strict_failed\":false},\"files\":[]}'\n"), 0o755)
	srv.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, AuditBin: fakeAudit})

	// 9a. Traversal in handleHtaccessAudit rejected with 400.
	badAuditReq := httptest.NewRequest("POST", "/panel-abcd/api/v1/htaccess/audit", bytes.NewReader([]byte(`{"site":"demo","path":"../../../../etc/passwd"}`)))
	badAuditReq.AddCookie(cookies[0])
	badAuditReq.Header.Set("X-CSRF-Token", setupResp.CSRF)
	badAuditW := httptest.NewRecorder()
	h.ServeHTTP(badAuditW, badAuditReq)
	if badAuditW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal in htaccess/audit, got %d: %s", badAuditW.Code, badAuditW.Body.String())
	}

	// 9b. Valid .htaccess audit (content=="") audits a 0600 temp file under StateDir, never docRoot directly.
	okAuditReq := httptest.NewRequest("POST", "/panel-abcd/api/v1/htaccess/audit", bytes.NewReader([]byte(`{"site":"demo","path":".htaccess"}`)))
	okAuditReq.AddCookie(cookies[0])
	okAuditReq.Header.Set("X-CSRF-Token", setupResp.CSRF)
	okAuditW := httptest.NewRecorder()
	h.ServeHTTP(okAuditW, okAuditReq)
	if okAuditW.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid htaccess/audit, got %d: %s", okAuditW.Code, okAuditW.Body.String())
	}
	loggedArgs, _ := os.ReadFile(auditArgLog)
	if !strings.Contains(string(loggedArgs), cfg.StateDir) || strings.Contains(string(loggedArgs), cfg.SitesRoot) {
		t.Fatalf("expected htaccess/audit to pass temp file inside StateDir, got args:\n%s", loggedArgs)
	}

	// 9c. wp-config.php in handleHtaccessGet rejected with 400.
	_ = os.WriteFile(filepath.Join(cfg.SitesRoot, "demo", "public", "wp-config.php"), []byte("<?php // secret"), 0o600)
	badGetReq := httptest.NewRequest("GET", "/panel-abcd/api/v1/htaccess/file?site=demo&path=wp-config.php", http.NoBody)
	badGetReq.AddCookie(cookies[0])
	badGetW := httptest.NewRecorder()
	h.ServeHTTP(badGetW, badGetReq)
	if badGetW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wp-config.php in htaccess/file, got %d: %s", badGetW.Code, badGetW.Body.String())
	}

	// 9d. /etc in handleOLSAudit and symlink escape rejected with 400.
	badOLSReq := httptest.NewRequest("POST", "/panel-abcd/api/v1/ols/audit", bytes.NewReader([]byte(`{"raw":"httpdWorkers 2\n","wp_root":"/etc"}`)))
	badOLSReq.AddCookie(cookies[0])
	badOLSReq.Header.Set("X-CSRF-Token", setupResp.CSRF)
	badOLSW := httptest.NewRecorder()
	h.ServeHTTP(badOLSW, badOLSReq)
	if badOLSW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for /etc wp_root in ols/audit, got %d: %s", badOLSW.Code, badOLSW.Body.String())
	}
	symEscape := filepath.Join(cfg.SitesRoot, "escape-wp")
	_ = os.Symlink("/etc", symEscape)
	symBody, _ := json.Marshal(map[string]string{"raw": "httpdWorkers 2\n", "wp_root": symEscape})
	symReq := httptest.NewRequest("POST", "/panel-abcd/api/v1/ols/audit", bytes.NewReader(symBody))
	symReq.AddCookie(cookies[0])
	symReq.Header.Set("X-CSRF-Token", setupResp.CSRF)
	symW := httptest.NewRecorder()
	h.ServeHTTP(symW, symReq)
	if symW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for symlink-escaping wp_root in ols/audit, got %d: %s", symW.Code, symW.Body.String())
	}

	// 10. .htaccess PUT enforces expected_etag (409 on stale ETag).
	staleBody := []byte(`{"site":"demo","path":".htaccess","content":"Options +Indexes\n","expected_etag":"deadbeef"}`)
	rStale := httptest.NewRequest("PUT", "/panel-abcd/api/v1/htaccess/file", bytes.NewReader(staleBody))
	rStale.AddCookie(cookies[0])
	rStale.Header.Set("X-CSRF-Token", setupResp.CSRF)
	wStale := httptest.NewRecorder()
	h.ServeHTTP(wStale, rStale)
	if wStale.Code != http.StatusConflict {
		t.Fatalf("expected 409 on stale htaccess ETag, got %d: %s", wStale.Code, wStale.Body.String())
	}

	// 11. HSTS header set on TLS requests; health includes audit_write_errors.
	rTLS := httptest.NewRequest("GET", "/panel-abcd/api/v1/health", http.NoBody)
	rTLS.TLS = &tls.ConnectionState{}
	wTLS := httptest.NewRecorder()
	h.ServeHTTP(wTLS, rTLS)
	if wTLS.Code != http.StatusOK {
		t.Fatalf("health failed: %d", wTLS.Code)
	}
	if wTLS.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected Strict-Transport-Security header on TLS request")
	}
	if !bytes.Contains(wTLS.Body.Bytes(), []byte(`"audit_write_errors"`)) {
		t.Fatalf("expected audit_write_errors in health response, got: %s", wTLS.Body.String())
	}

	// 12. Settings preserve explicit cfg.ACMEStaging=true when legacy settings.json omits acme_staging.
	legacyDir := t.TempDir()
	cfgStg := config.Default()
	cfgStg.StateDir = filepath.Join(legacyDir, "state")
	cfgStg.SitesRoot = filepath.Join(legacyDir, "www")
	cfgStg.OLSRoot = filepath.Join(legacyDir, "lsws")
	cfgStg.ACMEStaging = true
	_ = os.MkdirAll(cfgStg.StateDir, 0o700)
	_ = os.WriteFile(filepath.Join(cfgStg.StateDir, "settings.json"), []byte(`{"panel_domain":""}`), 0o600)
	srvStg, err := New(cfgStg, "3.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	if !srvStg.settings.ACMEStaging {
		t.Fatal("legacy settings.json missing acme_staging clobbered explicit cfg.ACMEStaging=true")
	}
}

func TestUDSPeerCredEnforcement(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "admin.sock")
	rawLn, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	// Allow only an impossible UID -> client connection must be closed immediately.
	deniedLn, err := wrapPeerCredListener(rawLn, []uint32{999998})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "ok")
			}),
		}
		_ = srv.Serve(deniedLn)
	}()

	client := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
	}
	if resp, gerr := client.Get("http://unix/health"); gerr == nil {
		_ = resp.Body.Close()
		t.Fatal("expected unauthorized UID to be dropped by SO_PEERCRED listener")
	}
	_ = rawLn.Close()
	<-done

	// Now allow current UID -> HTTP 200.
	sock2 := filepath.Join(t.TempDir(), "admin2.sock")
	rawLn2, err := net.Listen("unix", sock2)
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn2.Close()
	allowedLn, err := wrapPeerCredListener(rawLn2, []uint32{uint32(os.Getuid())})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := &http.Server{
		ConnContext: withPeerUIDConnContext,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := rateLimitKey(r); !strings.HasPrefix(got, "unix:") || got == "unix" {
				t.Errorf("expected per-UID unix:<uid> rate limit key, got %q", got)
			}
			_, _ = io.WriteString(w, "ok")
		}),
	}
	go func() { _ = srv2.Serve(allowedLn) }()
	defer srv2.Close()

	client2 := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sock2)
			},
		},
	}
	resp, err := client2.Get("http://unix/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected authorized UID 200, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}

func TestEnsureSafeUDSDir(t *testing.T) {
	base := t.TempDir()

	// 1. Non-existent nested directory is created with 0750.
	newDir := filepath.Join(base, "nested", "uds")
	if err := ensureSafeUDSDir(newDir); err != nil {
		t.Fatalf("expected creation of %s to succeed: %v", newDir, err)
	}
	info, err := os.Lstat(newDir)
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("expected mode 0750 on %s, got info=%v err=%v", newDir, info, err)
	}

	// 2. Existing non-world-writable directory is accepted without mutating permissions.
	safeDir := filepath.Join(base, "safe")
	if merr := os.Mkdir(safeDir, 0o755); merr != nil {
		t.Fatal(merr)
	}
	if cerr := os.Chmod(safeDir, 0o755); cerr != nil {
		t.Fatal(cerr)
	}
	if serr := ensureSafeUDSDir(safeDir); serr != nil {
		t.Fatalf("expected existing safe dir to be accepted: %v", serr)
	}
	safeInfo, err := os.Lstat(safeDir)
	if err != nil || safeInfo.Mode().Perm() != 0o755 {
		t.Fatalf("expected existing dir mode 0755 preserved, got info=%v err=%v", safeInfo, err)
	}

	// 3. Existing world-writable directory is rejected without mutating permissions.
	sharedDir := filepath.Join(base, "shared")
	if merr := os.Mkdir(sharedDir, 0o777); merr != nil {
		t.Fatal(merr)
	}
	if cerr := os.Chmod(sharedDir, 0o777); cerr != nil {
		t.Fatal(cerr)
	}
	if serr := ensureSafeUDSDir(sharedDir); serr == nil {
		t.Fatal("expected world-writable directory to be rejected")
	}
	sharedInfo, err := os.Lstat(sharedDir)
	if err != nil || sharedInfo.Mode().Perm() != 0o777 {
		t.Fatalf("world-writable dir mode must not be mutated, got info=%v err=%v", sharedInfo, err)
	}

	// 4. Symlink to directory is rejected.
	sym := filepath.Join(base, "symdir")
	if err := os.Symlink(safeDir, sym); err != nil {
		t.Fatal(err)
	}
	if err := ensureSafeUDSDir(sym); err == nil {
		t.Fatal("expected symlink dir to be rejected")
	}

	// 5. Regular file is rejected.
	reg := filepath.Join(base, "notadir")
	if err := os.WriteFile(reg, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSafeUDSDir(reg); err == nil {
		t.Fatal("expected regular file to be rejected")
	}

	// 6. Symlink in ancestor component is rejected.
	if err := ensureSafeUDSDir(filepath.Join(sym, "child")); err == nil {
		t.Fatal("expected symlink ancestor dir to be rejected")
	}

	// 7. World-writable parent requires existing dir to have strict mode 0700.
	wwParent := filepath.Join(base, "wwparent")
	if err := os.Mkdir(wwParent, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wwParent, 0o777); err != nil {
		t.Fatal(err)
	}
	childLoose := filepath.Join(wwParent, "loose")
	if err := os.Mkdir(childLoose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childLoose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureSafeUDSDir(childLoose); err == nil {
		t.Fatal("expected 0755 dir under world-writable parent to be rejected")
	}
	childStrict := filepath.Join(wwParent, "strict")
	if err := os.Mkdir(childStrict, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(childStrict, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureSafeUDSDir(childStrict); err != nil {
		t.Fatalf("expected 0700 dir under world-writable parent to be accepted: %v", err)
	}

	// 8. Non-root group-writable dir is rejected.
	if os.Geteuid() != 0 {
		gwDir := filepath.Join(base, "gw")
		if err := os.Mkdir(gwDir, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(gwDir, 0o770); err != nil {
			t.Fatal(err)
		}
		if err := ensureSafeUDSDir(gwDir); err == nil {
			t.Fatal("expected non-root group-writable dir to be rejected")
		}
	}
}
