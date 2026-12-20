package server

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
)

func makeTestCertPEM(t *testing.T, dnsName string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func startMockFirewalld(t *testing.T, sockPath string) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				line, rerr := r.ReadString('\n')
				if rerr != nil {
					return
				}
				if strings.HasPrefix(line, "f,") {
					_, _ = fmt.Fprintf(c, "ok f flushed\n")
					return
				}
				_, _ = fmt.Fprintf(c, "err unsupported\n")
			}(conn)
		}
	}()
}

func startMockWSServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				req, rerr := http.ReadRequest(bufio.NewReader(c))
				if rerr != nil {
					return
				}
				key := req.Header.Get("Sec-WebSocket-Key")
				sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
				accept := base64.StdEncoding.EncodeToString(sum[:])
				_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
			}(conn)
		}
	}()
	return "ws://" + ln.Addr().String() + "/ws"
}

func TestV31FullAPISurface(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	cfg.FirewalldSock = filepath.Join(dir, "fw.sock")

	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "logs"), 0o755)
	initialConf := "httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n"
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte(initialConf), 0o644)
	_ = os.WriteFile(cfg.OLSErrorLogPath(), []byte("2026-12-20 [ERROR] connection refused upstream\n2026-12-20 [INFO] ready\n"), 0o644)

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	explainBin := filepath.Join(binDir, "litehttpd-explain")
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nprintf '[INFO] config ok\\n'\nexit 0\n"), 0o755)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nprintf 'reloaded\\n'\nexit 0\n"), 0o755)
	_ = os.WriteFile(explainBin, []byte("#!/bin/sh\nprintf '{\"matched\":true}'\n"), 0o755)

	startMockFirewalld(t, cfg.FirewalldSock)

	srv, err := New(cfg, "3.1.0-test")
	if err != nil {
		t.Fatal(err)
	}
	srv.OLS.SkipTest = true
	srv.OLS.SkipReload = true
	srv.CLI = cli.NewRunnerWithBins(cli.Binaries{
		OLSRoot:     cfg.OLSRoot,
		OLSBin:      olsBin,
		LSWSCtrlBin: ctrlBin,
		ExplainBin:  explainBin,
	})
	srv.OLS.CLI = srv.CLI
	if serr := srv.Auth.SetPassword("admin", "StrongV31Pass!123"); serr != nil {
		t.Fatal(serr)
	}
	h := srv.Handler()

	doReq := func(method, path string, payload any, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		var req *http.Request
		if payload != nil {
			b, _ := json.Marshal(payload)
			req = httptest.NewRequest(method, path, bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, path, http.NoBody)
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

	login := doReq(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": "StrongV31Pass!123"}, nil, "")
	if login.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	var lr struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(login.Body.Bytes(), &lr)
	csrf := lr.CSRF

	// 1. Capabilities, field metadata, port discovery.
	if rec := doReq(http.MethodGet, "/api/v1/capabilities", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("capabilities failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/meta/fields", nil, cookie, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "fields") {
		t.Fatalf("meta/fields failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/meta/fields?section=tuning", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("meta/fields?section=tuning failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/discover/ports", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("discover/ports failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Proxies CRUD + site detail + custom SSL + certs.
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: hello\n\n")
	}))
	defer backendSrv.Close()

	pCreate := doReq(http.MethodPost, "/api/v1/proxies", map[string]any{
		"domain":  "llm.example.test",
		"target":  backendSrv.URL,
		"profile": "ai-inference",
	}, cookie, csrf)
	if pCreate.Code != http.StatusCreated || !strings.Contains(pCreate.Body.String(), "warnings") {
		t.Fatalf("proxies create failed: %d %s", pCreate.Code, pCreate.Body.String())
	}
	var pcResp struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(pCreate.Body.Bytes(), &pcResp)

	if rec := doReq(http.MethodGet, "/api/v1/proxies", nil, cookie, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), pcResp.Name) {
		t.Fatalf("proxies list failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/proxies/"+pcResp.Name, map[string]any{
		"target":  backendSrv.URL,
		"profile": "ai-chat",
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("proxies update failed: %d %s", rec.Code, rec.Body.String())
	}

	detGet := doReq(http.MethodGet, "/api/v1/sites/"+pcResp.Name+"/detail", nil, cookie, "")
	if detGet.Code != http.StatusOK {
		t.Fatalf("site detail GET failed: %d %s", detGet.Code, detGet.Body.String())
	}
	var detBody struct {
		VHConfETag string         `json:"vhconf_etag"`
		HTTPDETag  string         `json:"httpd_etag"`
		Detail     map[string]any `json:"detail"`
	}
	_ = json.Unmarshal(detGet.Body.Bytes(), &detBody)
	if rec := doReq(http.MethodPut, "/api/v1/sites/"+pcResp.Name+"/detail", map[string]any{
		"expected_vh_etag":    detBody.VHConfETag,
		"expected_httpd_etag": detBody.HTTPDETag,
		"detail":              detBody.Detail,
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("site detail PUT failed: %d %s", rec.Code, rec.Body.String())
	}

	certPEM, keyPEM := makeTestCertPEM(t, "llm.example.test")
	if rec := doReq(http.MethodPost, "/api/v1/sites/"+pcResp.Name+"/ssl/custom", map[string]string{
		"cert_pem": certPEM,
		"key_pem":  keyPEM,
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("custom ssl failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/certs", nil, cookie, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "llm.example.test") {
		t.Fatalf("certs list failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. OLS server / listeners / extprocessors / scripthandlers / test / reload.
	if rec := doReq(http.MethodGet, "/api/v1/ols/server", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("ols/server GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/ols/server", map[string]any{
		"general":     map[string]string{"server_name": "litehttpd-test"},
		"compression": map[string]string{"enable_zstd_compress": "1"},
		"tuning":      map[string]string{"max_connections": "2048"},
		"security":    map[string]any{"access_control": map[string]string{"allow": "ALL"}},
		"logs":        map[string]any{"error_log": map[string]string{"log_level": "INFO"}},
		"modules":     []map[string]any{{"name": "cache", "ls_enabled": "1"}},
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("ols/server PUT failed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doReq(http.MethodGet, "/api/v1/ols/listeners", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("listeners GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/ols/listeners", map[string]any{
		"listener": map[string]any{"name": "AltHTTP", "address": "*:8081", "secure": "0"},
	}, cookie, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("listener POST failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/ols/listeners/AltHTTP", map[string]any{
		"listener": map[string]any{"address": "*:8082", "secure": "0"},
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("listener PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/ols/listeners/AltHTTP", nil, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("listener DELETE failed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doReq(http.MethodGet, "/api/v1/ols/extprocessors", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("extprocessors GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/ols/extprocessors", map[string]any{
		"ext_processor": map[string]any{"name": "app1", "type": "proxy", "address": "http://127.0.0.1:4000", "max_conns": "20"},
	}, cookie, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("extprocessor POST failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/ols/extprocessors/app1", map[string]any{
		"ext_processor": map[string]any{"type": "proxy", "address": "http://127.0.0.1:4001"},
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("extprocessor PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/ols/extprocessors/app1", nil, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("extprocessor DELETE failed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doReq(http.MethodGet, "/api/v1/ols/scripthandlers", nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("scripthandlers GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/ols/scripthandlers", map[string]any{
		"script_handler": map[string]string{"suffix": "php", "type": "lsapi", "handler": "lsphp"},
	}, cookie, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("scripthandler POST failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/ols/scripthandlers/php", map[string]any{
		"script_handler": map[string]string{"type": "lsapi", "handler": "lsphp83"},
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("scripthandler PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/ols/scripthandlers/php", nil, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("scripthandler DELETE failed: %d %s", rec.Code, rec.Body.String())
	}

	if rec := doReq(http.MethodPost, "/api/v1/ols/test", nil, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("ols/test failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/ols/reload", nil, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("ols/reload failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Dual-layer defense, preview, snippets, firewalld flush.
	if rec := doReq(http.MethodGet, "/api/v1/defense?scope="+pcResp.Name, nil, cookie, ""); rec.Code != http.StatusOK {
		t.Fatalf("site defense GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPut, "/api/v1/defense?scope="+pcResp.Name, map[string]any{
		"preset": "ai-strict",
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("site defense PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/defense/preview", map[string]any{
		"scope":   "global",
		"defense": map[string]string{"enabled": "1", "bot_challenge": "on"},
	}, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BotChallenge") {
		t.Fatalf("global defense preview failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/defense/preview", map[string]any{
		"scope":  pcResp.Name,
		"preset": "high-defense",
	}, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BEGIN LiteHTTPD 5D Defense") {
		t.Fatalf("site defense preview failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/htaccess/snippets?category=defense-5d", nil, cookie, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "snippets") {
		t.Fatalf("snippets GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/firewalld/flush", map[string]string{"scope": "all"}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("firewalld flush failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Diagnostics, inspect, logs.
	if rec := doReq(http.MethodPost, "/api/v1/diag/probe", map[string]string{"target": backendSrv.URL}, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reachable":true`) {
		t.Fatalf("diag probe failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/diag/sse", map[string]any{"url": backendSrv.URL, "timeout_sec": 2}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("diag sse failed: %d %s", rec.Code, rec.Body.String())
	}
	wsURL := startMockWSServer(t)
	if rec := doReq(http.MethodPost, "/api/v1/diag/ws", map[string]string{"url": wsURL}, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"accepted":true`) {
		t.Fatalf("diag ws failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/diag/route-preview", map[string]any{
		"request_path": "/api/v1/chat?s=1", "prefix": "/api/", "strip_prefix": true, "upstream": backendSrv.URL,
	}, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("diag route-preview failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/diag/inspect", map[string]any{
		"url": "https://llm.example.test/chat", "live_probe": true, "run_explain": true,
	}, cookie, csrf); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "matched_vhost") {
		t.Fatalf("diag inspect failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/logs?file=error&level=ERROR&lines=10", nil, cookie, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "connection refused") {
		t.Fatalf("logs GET failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/logs?file=access", nil, cookie, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing access.log, got %d", rec.Code)
	}

	// Delete proxy cleanly.
	if rec := doReq(http.MethodDelete, "/api/v1/proxies/"+pcResp.Name, nil, cookie, csrf); rec.Code != http.StatusOK {
		t.Fatalf("proxies delete failed: %d %s", rec.Code, rec.Body.String())
	}
}
