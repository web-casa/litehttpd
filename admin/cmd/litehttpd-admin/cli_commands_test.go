package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/server"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestAgentCLISubcommands(t *testing.T) {
	prevProbe := testTxProbeFn
	testTxProbeFn = func() error { return nil }
	t.Cleanup(func() { testTxProbeFn = prevProbe })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "admin.json")
	stateDir := filepath.Join(dir, "state")
	olsRoot := filepath.Join(dir, "lsws")
	sitesRoot := filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(olsRoot, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte("httpdWorkers 2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "openlitespeed"), []byte("#!/bin/sh\nprintf '[INFO] ok\\n'\nexit 0\n"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "lswsctrl"), []byte("#!/bin/sh\nexit 0\n"), 0o755)

	rawCfg := fmt.Sprintf(`{
  "listen_addr": "127.0.0.1:8443",
  "state_dir": %q,
  "ols_root": %q,
  "sites_root": %q,
  "metrics_shm_path": %q,
  "firewalld_sock": %q
}`, stateDir, olsRoot, sitesRoot, filepath.Join(dir, "metrics.shm"), filepath.Join(dir, "fw.sock"))
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// reorderFlags allows flags before and after positional args.
	re := reorderFlags([]string{"example.com", "127.0.0.1:3000", "--profile", "ai-chat", "--dry-run", "--json"}, map[string]bool{"dry-run": true, "json": true})
	if re[len(re)-2] != "example.com" || re[len(re)-1] != "127.0.0.1:3000" {
		t.Fatalf("unexpected reorderFlags output: %v", re)
	}

	// proxy add --dry-run --json (flags after positionals!).
	var buf bytes.Buffer
	if err := cmdProxy([]string{"add", "chat.example.test", "127.0.0.1:3000", "--config", cfgPath, "--profile", "ai-chat", "--streaming", "--dry-run", "--json"}, &buf); err != nil {
		t.Fatalf("proxy add dry-run failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"dry_run": true`) {
		t.Fatalf("expected dry_run JSON, got:\n%s", buf.String())
	}

	// proxy add real write + text output.
	buf.Reset()
	if err := cmdProxy([]string{"add", "app.example.test", "127.0.0.1:3000", "--config", cfgPath, "--profile", "ai-inference"}, &buf); err != nil {
		t.Fatalf("proxy add failed: %v", err)
	}
	if !strings.Contains(buf.String(), "Created proxy app-example-test") || !strings.Contains(buf.String(), "warning:") {
		t.Fatalf("unexpected proxy add text output:\n%s", buf.String())
	}

	// proxy list --json and text.
	buf.Reset()
	if err := cmdProxy([]string{"list", "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("proxy list --json failed: %v", err)
	}
	if !strings.Contains(buf.String(), "app.example.test") {
		t.Fatalf("proxy list JSON missing domain:\n%s", buf.String())
	}
	buf.Reset()
	if err := cmdProxy([]string{"list", "--config", cfgPath}, &buf); err != nil {
		t.Fatalf("proxy list text failed: %v", err)
	}

	// sites list --json and text.
	buf.Reset()
	if err := cmdSites([]string{"list", "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("sites list --json failed: %v", err)
	}
	if !strings.Contains(buf.String(), "app.example.test") {
		t.Fatalf("sites list JSON missing domain:\n%s", buf.String())
	}

	// php list --json and text.
	phpBin := filepath.Join(olsRoot, "lsphp83", "bin", "lsphp")
	if err := os.MkdirAll(filepath.Dir(phpBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(phpBin, []byte("#!/bin/sh\necho 'PHP 8.3.14 (litespeed)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := cmdPHP([]string{"list", "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("php list --json failed: %v", err)
	}
	if !strings.Contains(buf.String(), "8.3.14") {
		t.Fatalf("php list JSON missing version:\n%s", buf.String())
	}
	buf.Reset()
	if err := cmdPHP([]string{"list", "--config", cfgPath}, &buf); err != nil {
		t.Fatalf("php list text failed: %v", err)
	}
	if !strings.Contains(buf.String(), "lsphp83") || !strings.Contains(buf.String(), "installed") {
		t.Fatalf("php list text unexpected:\n%s", buf.String())
	}

	// config export --out.
	bundlePath := filepath.Join(dir, "bundle.json")
	buf.Reset()
	if err := cmdConfig([]string{"export", "--config", cfgPath, "--out", bundlePath}, &buf); err != nil {
		t.Fatalf("config export failed: %v", err)
	}
	bRaw, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bRaw), "app.example.test") || strings.Contains(string(bRaw), "ols_configs") {
		t.Fatalf("unexpected exported bundle:\n%s", string(bRaw))
	}

	// config import --dry-run without --overwrite returns exit code 1 (unauthorized conflict).
	buf.Reset()
	err = cmdConfig([]string{"import", "--file", bundlePath, "--config", cfgPath, "--dry-run", "--json"}, &buf)
	var exitErr exitCodeError
	if !errors.As(err, &exitErr) || exitErr.code != 1 {
		t.Fatalf("expected exitCodeError(1) without --overwrite, got %v", err)
	}

	// config import --dry-run with --overwrite succeeds.
	buf.Reset()
	if ierr := cmdConfig([]string{"import", "--file", bundlePath, "--config", cfgPath, "--dry-run", "--overwrite", "app-example-test", "--json"}, &buf); ierr != nil {
		t.Fatalf("config import dry-run with --overwrite failed: %v", ierr)
	}
	if !strings.Contains(buf.String(), `"can_apply": true`) {
		t.Fatalf("expected can_apply true:\n%s", buf.String())
	}

	// Reject raw ols_configs in bundle file.
	badBundlePath := filepath.Join(dir, "bad-bundle.json")
	if werr := os.WriteFile(badBundlePath, []byte(`{"schema_version":1,"ols_configs":{"httpd_config.conf":"evil"}}`), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if berr := cmdConfig([]string{"import", "--file", badBundlePath, "--config", cfgPath, "--dry-run"}, &buf); berr == nil {
		t.Fatal("expected error rejecting raw ols_configs")
	}

	// Real apply with --overwrite succeeds.
	buf.Reset()
	if aerr := cmdConfig([]string{"import", "--file", bundlePath, "--config", cfgPath, "--credential-policy", "keep_existing", "--overwrite", "app-example-test", "--json"}, &buf); aerr != nil {
		t.Fatalf("config import apply failed: %v", aerr)
	}
	if !strings.Contains(buf.String(), `"applied": true`) {
		t.Fatalf("expected applied: true:\n%s", buf.String())
	}
	buf.Reset()
	if serr := cmdSites([]string{"list", "--config", cfgPath}, &buf); serr != nil {
		t.Fatalf("sites list text failed: %v", serr)
	}

	// proxy test HTTP probe & SSE against local test server.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: ok\n\n")
	}))
	defer ts.Close()

	buf.Reset()
	if perr := cmdProxy([]string{"test", ts.URL, "--config", cfgPath, "--json"}, &buf); perr != nil {
		t.Fatalf("proxy test probe failed: %v", perr)
	}
	buf.Reset()
	if serr := cmdProxy([]string{"test", ts.URL, "--config", cfgPath, "--sse", "--json"}, &buf); serr != nil {
		t.Fatalf("proxy test --sse failed: %v", serr)
	}

	// proxy test --ws against raw RFC 6455 mock server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		req, rerr := http.ReadRequest(bufio.NewReader(conn))
		if rerr != nil {
			return
		}
		sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
	}()
	buf.Reset()
	if err := cmdProxy([]string{"test", "ws://" + ln.Addr().String() + "/", "--config", cfgPath, "--ws", "--json"}, &buf); err != nil {
		t.Fatalf("proxy test --ws failed: %v", err)
	}

	// doctor healthy (exit nil).
	buf.Reset()
	if err := cmdDoctor([]string{"--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("doctor healthy failed: %v\n%s", err, buf.String())
	}
	var rep DoctorReport
	if uerr := json.Unmarshal(buf.Bytes(), &rep); uerr != nil || !rep.Healthy {
		t.Fatalf("unexpected doctor report: %+v err=%v", rep, uerr)
	}
	buf.Reset()
	if err := cmdDoctor([]string{"--config", cfgPath}, &buf); err != nil {
		t.Fatalf("doctor text failed: %v", err)
	}

	// doctor blocking error when openlitespeed -t fails returns exitCodeError{code: 1}.
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "openlitespeed"), []byte("#!/bin/sh\nprintf '[ERROR] syntax bad\\n'\nexit 1\n"), 0o755)
	buf.Reset()
	derr := cmdDoctor([]string{"--config", cfgPath, "--json"}, &buf)
	var ec exitCodeError
	if !errors.As(derr, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) from failing doctor, got %v", derr)
	}
}

func TestReadOnlyCLIAndHealthChecks(t *testing.T) {
	dir := t.TempDir()
	roState := filepath.Join(dir, "ro-state")
	olsRoot := filepath.Join(dir, "lsws")
	sitesRoot := filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(olsRoot, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte("httpdWorkers 2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "openlitespeed"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	cfgPath := filepath.Join(dir, "admin.json")
	rawCfg := fmt.Sprintf(`{
  "listen_addr": "127.0.0.1:8443",
  "state_dir": %q,
  "ols_root": %q,
  "sites_root": %q,
  "metrics_shm_path": %q,
  "firewalld_sock": %q
}`, roState, olsRoot, sitesRoot, filepath.Join(dir, "metrics.shm"), filepath.Join(dir, "fw.sock"))
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Read-only CLI commands must NOT create state_dir.
	var buf bytes.Buffer
	if err := cmdProxy([]string{"list", "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("proxy list failed: %v", err)
	}
	buf.Reset()
	if err := cmdSites([]string{"list", "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("sites list failed: %v", err)
	}
	buf.Reset()
	if err := cmdDoctor([]string{"--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("doctor on clean read-only state failed: %v\n%s", err, buf.String())
	}
	if _, serr := os.Stat(roState); !os.IsNotExist(serr) {
		t.Fatalf("read-only CLI commands must not create state_dir %s (stat err=%v)", roState, serr)
	}

	// doctor must report unhealthy when active site certificate is corrupt/unreadable.
	_ = os.MkdirAll(roState, 0o700)
	badCert := filepath.Join(dir, "corrupt.pem")
	_ = os.WriteFile(badCert, []byte("not a pem cert"), 0o644)
	sitesJSON := fmt.Sprintf(`{"sites":[{"name":"badssl","domain":"bad.example.test","template":"static","doc_root":%q,"vh_root":%q,"vh_conf_path":%q,"ssl_enabled":true,"cert_path":%q,"created_at":"2026-01-01T00:00:00Z"}]}`,
		filepath.Join(sitesRoot, "badssl", "public"), filepath.Join(sitesRoot, "badssl"), filepath.Join(olsRoot, "conf", "vhosts", "badssl", "vhconf.conf"), badCert)
	if err := os.WriteFile(filepath.Join(roState, "sites.json"), []byte(sitesJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	derr := cmdDoctor([]string{"--config", cfgPath, "--json"}, &buf)
	var ec exitCodeError
	if !errors.As(derr, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) for corrupt cert, got %v\n%s", derr, buf.String())
	}
	var rep DoctorReport
	if err := json.Unmarshal(buf.Bytes(), &rep); err != nil || rep.Healthy || len(rep.BlockingErrs) == 0 {
		t.Fatalf("expected unhealthy doctor report with blocking errors, got %+v err=%v", rep, err)
	}

	// doctor must report unhealthy when sites.json is corrupt (ListCertificates error).
	if err := os.WriteFile(filepath.Join(roState, "sites.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	derr = cmdDoctor([]string{"--config", cfgPath, "--json"}, &buf)
	if !errors.As(derr, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) for corrupt sites.json, got %v\n%s", derr, buf.String())
	}

	// proxy test --sse exits 1 on 404 HTML response; plain probe exits 1 on 502.
	notFoundSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, "<h1>404</h1>")
	}))
	defer notFoundSrv.Close()
	buf.Reset()
	if err := cmdProxy([]string{"test", notFoundSrv.URL, "--config", cfgPath, "--sse", "--json"}, &buf); !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) for 404 HTML on --sse, got %v\n%s", err, buf.String())
	}

	badGatewaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badGatewaySrv.Close()
	buf.Reset()
	if err := cmdProxy([]string{"test", badGatewaySrv.URL, "--config", cfgPath, "--json"}, &buf); !errors.As(err, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) for 502 on plain probe, got %v\n%s", err, buf.String())
	}
}

func TestProxyAddProbeFailureRollsBack(t *testing.T) {
	prevProbe := testTxProbeFn
	testTxProbeFn = func() error { return errors.New("probe failed") }
	t.Cleanup(func() { testTxProbeFn = prevProbe })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "admin.json")
	stateDir := filepath.Join(dir, "state")
	olsRoot := filepath.Join(dir, "lsws")
	sitesRoot := filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(olsRoot, "bin"), 0o755)
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	origConf := []byte("httpdWorkers 2\n")
	confPath := filepath.Join(olsRoot, "conf", "httpd_config.conf")
	if err := os.WriteFile(confPath, origConf, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "openlitespeed"), []byte("#!/bin/sh\nprintf '[INFO] ok\\n'\nexit 0\n"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "bin", "lswsctrl"), []byte("#!/bin/sh\nexit 0\n"), 0o755)

	rawCfg := fmt.Sprintf(`{
  "listen_addr": "127.0.0.1:8443",
  "state_dir": %q,
  "ols_root": %q,
  "sites_root": %q,
  "metrics_shm_path": %q,
  "firewalld_sock": %q
}`, stateDir, olsRoot, sitesRoot, filepath.Join(dir, "metrics.shm"), filepath.Join(dir, "fw.sock"))
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := cmdProxy([]string{"add", "rollback.example.test", "127.0.0.1:3000", "--config", cfgPath}, &buf)
	if err == nil || !strings.Contains(err.Error(), "probe failed") {
		t.Fatalf("expected proxy add probe failure error, got %v (out=%s)", err, buf.String())
	}

	afterConf, rerr := os.ReadFile(confPath)
	if rerr != nil {
		t.Fatalf("read httpd_config.conf after rollback: %v", rerr)
	}
	if !bytes.Equal(afterConf, origConf) {
		t.Fatalf("expected httpd_config.conf rolled back to %q, got %q", origConf, afterConf)
	}
	if sitesData, serr := os.ReadFile(filepath.Join(stateDir, "sites.json")); serr == nil && strings.Contains(string(sitesData), "rollback.example.test") {
		t.Fatalf("expected rollback.example.test absent from sites.json, got %s", sitesData)
	}
	vhostDir := filepath.Join(olsRoot, "conf", "vhosts", "rollback-example-test")
	if _, serr := os.Stat(vhostDir); !os.IsNotExist(serr) {
		t.Fatalf("expected vhost dir rolled back/absent, stat err=%v", serr)
	}
}

func TestV32CLICommandsAndMCPStdio(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "admin.json")
	stateDir := filepath.Join(dir, "state")
	olsRoot := filepath.Join(dir, "lsws")
	sitesRoot := filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(olsRoot, "logs"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte("httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\n"), 0o644)
	_ = os.WriteFile(filepath.Join(olsRoot, "logs", "error.log"), []byte("[INFO] ok\n"), 0o644)

	rawCfg := fmt.Sprintf(`{
  "listen_addr": "127.0.0.1:8443",
  "state_dir": %q,
  "ols_root": %q,
  "sites_root": %q,
  "metrics_shm_path": %q,
  "firewalld_sock": %q
}`, stateDir, olsRoot, sitesRoot, filepath.Join(dir, "metrics.shm"), filepath.Join(dir, "fw.sock"))
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. openapi stdout + --out file parity check.
	var buf bytes.Buffer
	if err := cmdOpenAPI(nil, &buf); err != nil {
		t.Fatalf("cmdOpenAPI stdout failed: %v", err)
	}
	if err := openapi.ValidateParity(buf.Bytes(), server.DefaultRouteDescriptors()); err != nil {
		t.Fatalf("CLI openapi parity failed: %v", err)
	}
	outSpec := filepath.Join(dir, "openapi.json")
	buf.Reset()
	if err := cmdOpenAPI([]string{"--out", outSpec}, &buf); err != nil {
		t.Fatalf("cmdOpenAPI --out failed: %v", err)
	}
	fileBytes, err := os.ReadFile(outSpec)
	if err != nil {
		t.Fatal(err)
	}
	if perr := openapi.ValidateParity(fileBytes, server.DefaultRouteDescriptors()); perr != nil {
		t.Fatalf("file openapi parity failed: %v", perr)
	}

	// 2. token create / list / revoke.
	buf.Reset()
	if cerr := cmdToken([]string{"create", "--name", "cli-reader", "--scopes", "read,diag:read", "--ttl", "30d", "--config", cfgPath, "--json"}, &buf); cerr != nil {
		t.Fatalf("token create failed: %v", cerr)
	}
	var tcResp struct {
		Token     auth.APITokenView `json:"token"`
		Plaintext string            `json:"plaintext"`
	}
	if uerr := json.Unmarshal(buf.Bytes(), &tcResp); uerr != nil {
		t.Fatal(uerr)
	}
	if !strings.HasPrefix(tcResp.Plaintext, "lht_") || len(tcResp.Token.Scopes) != 2 {
		t.Fatalf("unexpected token create output: %+v", tcResp)
	}
	buf.Reset()
	if lerr := cmdToken([]string{"list", "--config", cfgPath, "--json"}, &buf); lerr != nil {
		t.Fatalf("token list failed: %v", lerr)
	}
	if strings.Contains(buf.String(), tcResp.Plaintext) || !strings.Contains(buf.String(), tcResp.Token.ID) {
		t.Fatalf("unexpected token list output:\n%s", buf.String())
	}
	buf.Reset()
	if rerr := cmdToken([]string{"revoke", tcResp.Token.ID, "--config", cfgPath}, &buf); rerr != nil {
		t.Fatalf("token revoke failed: %v", rerr)
	}
	buf.Reset()
	if lerr := cmdToken([]string{"list", "--config", cfgPath, "--json"}, &buf); lerr != nil {
		t.Fatalf("token list after revoke failed: %v", lerr)
	}
	if !strings.Contains(buf.String(), `"revoked": true`) {
		t.Fatalf("expected revoked=true in token list:\n%s", buf.String())
	}

	// 3. cert audit against local TLS server & cert issue validation guards.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsAddr := strings.TrimPrefix(tlsSrv.URL, "https://")
	buf.Reset()
	aerr := cmdCert([]string{"audit", "local.example.test", "--local-addr", tlsAddr, "--skip-public", "--json"}, &buf)
	var ec exitCodeError
	if !errors.As(aerr, &ec) || ec.code != 1 {
		t.Fatalf("expected exitCodeError(1) on self-signed cert audit, got %v", aerr)
	}
	if !strings.Contains(buf.String(), `"handshake_ok": true`) {
		t.Fatalf("expected handshake_ok in cert audit JSON:\n%s", buf.String())
	}
	buf.Reset()
	if ierr := cmdCert([]string{"issue", "*.example.test", "--challenge", "http-01", "--config", cfgPath}, &buf); ierr == nil {
		t.Fatal("expected error for wildcard with http-01")
	}
	buf.Reset()
	if ierr := cmdCert([]string{"issue", "*.example.test", "--challenge", "dns-01", "--config", cfgPath}, &buf); ierr == nil {
		t.Fatal("expected error for dns-01 without --dns-provider")
	}

	// 4. mcp --direct read-only mode: initialize, tools/list (no write tools), tools/call read OK, write denied, audit recorded.
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_list_sites","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"x","domain":"x.example.test","upstream":"http://127.0.0.1:3000"}}}`,
		"",
	}, "\n")
	var mcpOut, mcpErr bytes.Buffer
	if merr := cmdMCP([]string{"--config", cfgPath, "--direct"}, strings.NewReader(input), &mcpOut, &mcpErr); merr != nil {
		t.Fatalf("cmdMCP read-only failed: %v stderr=%s", merr, mcpErr.String())
	}
	lines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses, got %d:\n%s", len(lines), mcpOut.String())
	}
	byID := make(map[int]string, len(lines))
	for _, ln := range lines {
		var env struct {
			ID int `json:"id"`
		}
		if uerr := json.Unmarshal([]byte(ln), &env); uerr != nil {
			t.Fatalf("invalid JSON-RPC response line %q: %v", ln, uerr)
		}
		byID[env.ID] = ln
	}
	if strings.Contains(byID[2], "litehttpd_create_proxy") || strings.Contains(byID[2], "litehttpd_issue_cert") {
		t.Fatalf("read-only tools/list leaked write tool: %s", byID[2])
	}
	if !strings.Contains(byID[3], `\"sites\"`) {
		t.Fatalf("expected sites result from litehttpd_list_sites: %s", byID[3])
	}
	if !strings.Contains(byID[4], "read-only mode") {
		t.Fatalf("expected read-only denial for litehttpd_create_proxy: %s", byID[4])
	}
	st, err := store.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	events, err := st.ReadAudit(20)
	if err != nil {
		t.Fatal(err)
	}
	wantActor := fmt.Sprintf("mcp-local-uid:%d", os.Getuid())
	foundUID := false
	for _, ev := range events {
		if ev.Actor == wantActor && ev.Action == "mcp.litehttpd_list_sites" {
			foundUID = true
		}
	}
	if !foundUID {
		t.Fatalf("expected direct MCP audit event with actor %q, got %+v", wantActor, events)
	}

	// 5. mcp --direct --allow-write: IssueCert dry_run returns preflight_only without CA/DNS calls.
	writeInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":["app.example.test"],"challenge":"http-01","dry_run":true}}}`,
		"",
	}, "\n")
	mcpOut.Reset()
	mcpErr.Reset()
	if merr := cmdMCP([]string{"--config", cfgPath, "--direct", "--allow-write"}, strings.NewReader(writeInput), &mcpOut, &mcpErr); merr != nil {
		t.Fatalf("cmdMCP allow-write failed: %v", merr)
	}
	if !strings.Contains(mcpOut.String(), "preflight_only") {
		t.Fatalf("expected preflight_only from dry_run issue_cert, got:\n%s", mcpOut.String())
	}

	// 6. mcp --url rejects missing token.
	if uerr := cmdMCP([]string{"--url", "https://127.0.0.1:7080"}, strings.NewReader(""), &mcpOut, &mcpErr); uerr == nil {
		t.Fatal("expected error when --url is used without token")
	}

	// 7. mcp --uds works against a live unix socket HTTP server with Bearer token.
	sockPath := filepath.Join(t.TempDir(), "admin.sock")
	cfg := config.Default()
	cfg.ListenAddr = ""
	cfg.ListenUDS = sockPath
	cfg.StateDir = stateDir
	cfg.OLSRoot = olsRoot
	cfg.SitesRoot = sitesRoot
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	srv, err := server.New(cfg, "3.2.0-test")
	if err != nil {
		t.Fatal(err)
	}
	_, bearerVal, err := srv.Auth.CreateAPIToken("mcp-uds", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "mcp.token")
	if werr := os.WriteFile(tokFile, []byte(bearerVal+"\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	httpSrv := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	udsInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"litehttpd_list_sites","arguments":{}}}`,
		"",
	}, "\n")
	mcpOut.Reset()
	mcpErr.Reset()
	if merr := cmdMCP([]string{"--uds", sockPath, "--token-file", tokFile}, strings.NewReader(udsInput), &mcpOut, &mcpErr); merr != nil {
		t.Fatalf("cmdMCP --uds failed: %v", merr)
	}
	if !strings.Contains(mcpOut.String(), `\"sites\"`) {
		t.Fatalf("expected sites JSON from UDS MCP call, got:\n%s", mcpOut.String())
	}
}

func TestMCPBoolFlagsFailClosedAndAPIAuditAndPreflight(t *testing.T) {
	var out, errBuf bytes.Buffer

	// 1. Space-separated bool flags MUST fail closed and never enable write mode.
	for _, args := range [][]string{
		{"--allow-write", "false", "--direct"},
		{"--allow-write", "FALSE", "--direct"},
		{"--read-only", "false", "--direct"},
		{"--direct", "true"},
		{"--direct", "extra-positional"},
	} {
		out.Reset()
		errBuf.Reset()
		if err := cmdMCP(args, strings.NewReader(""), &out, &errBuf); err == nil {
			t.Errorf("cmdMCP(%v) succeeded, want fail-closed error", args)
		}
	}

	// 2. apiMCPBackend dry_run preflight rejects invalid challenge, missing provider ID, and unknown provider ID.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dns-providers":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"providers":[{"id":"dp_0123456789abcdef","name":"cf","type":"cloudflare"}]}`))
		case "/api/v1/certs":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"certificates":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	var auditBuf bytes.Buffer
	backend := &apiMCPBackend{
		baseURL:  apiSrv.URL,
		bearer:   "lht_deadbeef_supersecretshouldneverappear",
		client:   apiSrv.Client(),
		auditOut: &auditBuf,
	}
	ctx := context.Background()

	if _, err := backend.IssueCert(ctx, map[string]any{
		"domains":   []any{"example.com"},
		"challenge": "tls-alpn-01",
		"dry_run":   true,
	}); err == nil || !strings.Contains(err.Error(), "unsupported challenge") {
		t.Fatalf("expected unsupported challenge error, got %v", err)
	}
	if _, err := backend.IssueCert(ctx, map[string]any{
		"domains":   []any{"*.example.com"},
		"challenge": "dns-01",
		"dry_run":   true,
	}); err == nil || !strings.Contains(err.Error(), "dns_provider_id is required") {
		t.Fatalf("expected missing dns_provider_id error, got %v", err)
	}
	if _, err := backend.IssueCert(ctx, map[string]any{
		"domains":         []any{"*.example.com"},
		"challenge":       "dns-01",
		"dns_provider_id": "dp_missing00000000",
		"dry_run":         true,
	}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected unknown dns_provider_id error, got %v", err)
	}
	okRes, err := backend.IssueCert(ctx, map[string]any{
		"domains":         []any{"*.example.com", "example.com"},
		"challenge":       "dns-01",
		"dns_provider_id": "dp_0123456789abcdef",
		"dry_run":         true,
	})
	if err != nil {
		t.Fatalf("expected valid dns-01 preflight to succeed, got %v", err)
	}
	resMap := okRes.(map[string]any)
	if resMap["mode"] != "preflight_only" || resMap["providers_checked"] != true {
		t.Fatalf("unexpected preflight result: %#v", resMap)
	}

	// 3. Denied write calls in UDS API mode emit structured JSON audit events on stderr without secrets.
	sockPath := filepath.Join(t.TempDir(), "admin.sock")
	dir := t.TempDir()
	olsRoot := filepath.Join(dir, "lsws")
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte("httpdWorkers 2\n"), 0o644)
	cfg := config.Default()
	cfg.ListenAddr = ""
	cfg.ListenUDS = sockPath
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = olsRoot
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	srv, err := server.New(cfg, "3.2.0-test")
	if err != nil {
		t.Fatal(err)
	}
	_, bearerVal, err := srv.Auth.CreateAPIToken("mcp-audit", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokFile := filepath.Join(dir, "tok")
	if werr := os.WriteFile(tokFile, []byte(bearerVal), 0o600); werr != nil {
		t.Fatal(werr)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	httpSrv := &http.Server{Handler: srv.Handler()}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()

	deniedInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"p","domain":"p.example.test","upstream":"http://127.0.0.1:8080"}}}`,
		"",
	}, "\n")
	out.Reset()
	errBuf.Reset()
	if merr := cmdMCP([]string{"--uds", sockPath, "--token-file", tokFile}, strings.NewReader(deniedInput), &out, &errBuf); merr != nil {
		t.Fatalf("cmdMCP --uds failed: %v", merr)
	}
	if strings.Contains(errBuf.String(), bearerVal) {
		t.Fatal("bearer token leaked in MCP stderr audit log")
	}
	var auditEv map[string]any
	if uerr := json.Unmarshal(bytes.TrimSpace(errBuf.Bytes()), &auditEv); uerr != nil {
		t.Fatalf("expected structured JSON audit event on stderr, got %q (err=%v)", errBuf.String(), uerr)
	}
	if auditEv["actor"] != "mcp-api" || auditEv["tool"] != "litehttpd_create_proxy" || auditEv["allowed"] != false || auditEv["result"] != "denied" {
		t.Fatalf("unexpected stderr audit event: %#v", auditEv)
	}
}

func TestMCPV33FlagsStripPrefixTailLogsAndPreflight403(t *testing.T) {
	var out, errBuf bytes.Buffer

	// 1. --read-only=false without --allow-write and --read-only=true + --allow-write MUST fail.
	for _, args := range [][]string{
		{"--read-only=false", "--direct"},
		{"--read-only=true", "--allow-write", "--direct"},
	} {
		out.Reset()
		errBuf.Reset()
		if err := cmdMCP(args, strings.NewReader(""), &out, &errBuf); err == nil {
			t.Errorf("cmdMCP(%v) succeeded, want error", args)
		}
	}

	// 2. apiMCPBackend.CreateProxy maps top-level strip_prefix into routes[] (never unknown top-level field).
	dir := t.TempDir()
	olsRoot := filepath.Join(dir, "lsws")
	_ = os.MkdirAll(filepath.Join(olsRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(olsRoot, "logs"), 0o755)
	_ = os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte("httpdWorkers 2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(olsRoot, "logs", "stderr.log"), []byte("stderr line\n"), 0o644)
	cfg := config.Default()
	cfg.ListenAddr = ""
	cfg.ListenUDS = ""
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = olsRoot
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")
	srv, err := server.New(cfg, "3.3.0-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true
	_, adminTok, err := srv.Auth.CreateAPIToken("mcp-admin", []string{auth.ScopeAdmin}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()

	apiBackend := &apiMCPBackend{
		baseURL: httpSrv.URL,
		bearer:  adminTok,
		client:  httpSrv.Client(),
	}
	ctx := context.Background()
	if _, perr := apiBackend.CreateProxy(ctx, map[string]any{
		"name":         "sp-px",
		"domain":       "sp.example.test",
		"upstream":     "http://127.0.0.1:8080",
		"strip_prefix": "/api",
	}); perr != nil {
		t.Fatalf("apiMCPBackend.CreateProxy with strip_prefix failed: %v", perr)
	}

	// 3. TailLogs rejects admin/audit and supports stderr.
	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	directBackend := &directMCPBackend{cfg: cfg, st: st}
	for _, bad := range []string{"admin", "audit", "bogus"} {
		if _, terr := apiBackend.TailLogs(ctx, map[string]any{"kind": bad}); terr == nil {
			t.Errorf("apiBackend.TailLogs(%q) succeeded, want error", bad)
		}
		if _, terr := directBackend.TailLogs(ctx, map[string]any{"kind": bad}); terr == nil {
			t.Errorf("directBackend.TailLogs(%q) succeeded, want error", bad)
		}
	}
	if res, terr := apiBackend.TailLogs(ctx, map[string]any{"kind": "stderr", "lines": 10}); terr != nil || !strings.Contains(fmt.Sprint(res), "stderr line") {
		t.Fatalf("apiBackend.TailLogs(stderr) failed: res=%v err=%v", res, terr)
	}
	if res, terr := directBackend.TailLogs(ctx, map[string]any{"kind": "stderr", "lines": 10}); terr != nil || !strings.Contains(fmt.Sprint(res), "stderr line") {
		t.Fatalf("directBackend.TailLogs(stderr) failed: res=%v err=%v", res, terr)
	}

	// 4. dry_run=true preflight degrades gracefully when GET /api/v1/dns-providers returns 403.
	forbiddenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/dns-providers" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"certificates":[]}`))
	}))
	defer forbiddenSrv.Close()
	fb := &apiMCPBackend{baseURL: forbiddenSrv.URL, bearer: "tok", client: forbiddenSrv.Client()}
	res, ferr := fb.IssueCert(ctx, map[string]any{
		"domains":         []any{"*.example.test"},
		"challenge":       "dns-01",
		"dns_provider_id": "dp_0123456789abcdef",
		"dry_run":         true,
	})
	if ferr != nil {
		t.Fatalf("expected 403 graceful degradation in dry_run preflight, got err=%v", ferr)
	}
	resMap := res.(map[string]any)
	if resMap["providers_checked"] != false || resMap["provider_preflight_skipped"] != "insufficient_scope" {
		t.Fatalf("unexpected degraded preflight payload: %#v", resMap)
	}
}
