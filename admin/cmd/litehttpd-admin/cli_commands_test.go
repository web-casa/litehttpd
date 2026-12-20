package main

import (
	"bufio"
	"bytes"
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
)

func TestAgentCLISubcommands(t *testing.T) {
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
	buf.Reset()
	if err := cmdSites([]string{"list", "--config", cfgPath}, &buf); err != nil {
		t.Fatalf("sites list text failed: %v", err)
	}

	// proxy test HTTP probe & SSE against local test server.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: ok\n\n")
	}))
	defer ts.Close()

	buf.Reset()
	if err := cmdProxy([]string{"test", ts.URL, "--config", cfgPath, "--json"}, &buf); err != nil {
		t.Fatalf("proxy test probe failed: %v", err)
	}
	buf.Reset()
	if err := cmdProxy([]string{"test", ts.URL, "--config", cfgPath, "--sse", "--json"}, &buf); err != nil {
		t.Fatalf("proxy test --sse failed: %v", err)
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
