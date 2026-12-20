package diag

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestProbeUpstream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := ProbeUpstream(context.Background(), srv.URL)
	if !res.Reachable || !res.Healthy || res.StatusCode != http.StatusOK || res.Network != "tcp" {
		t.Fatalf("expected reachable+healthy 200, got %+v", res)
	}

	hostPort := strings.TrimPrefix(srv.URL, "http://")
	resBare := ProbeUpstream(context.Background(), hostPort)
	if !resBare.Reachable || !resBare.Healthy || resBare.StatusCode != http.StatusOK {
		t.Fatalf("expected bare host:port probe ok, got %+v", resBare)
	}

	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv500.Close()
	res500 := ProbeUpstream(context.Background(), srv500.URL)
	if !res500.Reachable || res500.Healthy || res500.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected reachable but unhealthy 502 probe result, got %+v", res500)
	}

	empty := ProbeUpstream(context.Background(), "   ")
	if empty.Reachable || empty.Error == "" {
		t.Fatalf("expected empty target error, got %+v", empty)
	}

	invalid := ProbeUpstream(context.Background(), "http://[::1")
	if invalid.Reachable || invalid.Error == "" {
		t.Fatalf("expected invalid URL error, got %+v", invalid)
	}

	// Closed port -> connection refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()
	refused := ProbeUpstream(context.Background(), "http://"+closedAddr)
	if refused.Reachable || !strings.Contains(refused.DiagnosisEN, "refused") {
		t.Fatalf("expected connection refused diagnosis, got %+v", refused)
	}

	// Non-HTTP UDS listener test (allowlist enforced).
	sockDir, err := os.MkdirTemp("", "lhtdiag")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "up.sock")
	udsLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer udsLn.Close()

	// Rejected by default allowlist (/tmp not allowed).
	if denied := ProbeUpstream(context.Background(), "uds://"+sockPath); denied.Reachable || denied.Healthy || !strings.Contains(denied.Error, "outside allowed roots") {
		t.Fatalf("expected default UDS allowlist rejection, got %+v", denied)
	}

	SetAllowedUDSRoots([]string{sockDir})
	defer SetAllowedUDSRoots(nil)

	udsRes := ProbeUpstream(context.Background(), "uds://"+sockPath)
	if !udsRes.Reachable || !udsRes.Healthy || udsRes.Network != "unix" {
		t.Fatalf("expected reachable+healthy uds socket, got %+v", udsRes)
	}
	if trav := ProbeUpstream(context.Background(), "uds://"+sockDir+"/../etc/passwd"); trav.Reachable || trav.Error == "" {
		t.Fatalf("expected '..' traversal rejection, got %+v", trav)
	}
	regFile := filepath.Join(sockDir, "not-a-sock")
	_ = os.WriteFile(regFile, []byte("x"), 0o600)
	if nonSock := ProbeUpstream(context.Background(), "uds://"+regFile); nonSock.Reachable || !strings.Contains(nonSock.Error, "not a unix domain socket") {
		t.Fatalf("expected non-socket rejection, got %+v", nonSock)
	}

	missingUDS := ProbeUpstream(context.Background(), "uds://"+filepath.Join(sockDir, "missing.sock"))
	if missingUDS.Reachable || !strings.Contains(strings.ToLower(missingUDS.DiagnosisEN), "does not exist") {
		t.Fatalf("expected missing uds diagnosis, got %+v", missingUDS)
	}

	// Untrusted self-signed TLS server -> TLS error diagnosis and Healthy=false.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsRes := ProbeUpstream(context.Background(), tlsSrv.URL)
	if tlsRes.Healthy || tlsRes.Error == "" || !strings.Contains(strings.ToLower(tlsRes.DiagnosisEN), "tls") {
		t.Fatalf("expected TLS verification diagnosis, got %+v", tlsRes)
	}

	// Destination IP SSRF guard checks.
	for _, blocked := range []string{"169.254.169.254", "169.254.0.1", "fe80::1", "::ffff:169.254.169.254", "fd00:ec2::254", "0.0.0.0", "::", "224.0.0.1", "ff02::1"} {
		if err := checkAllowedIP(netip.MustParseAddr(blocked)); err == nil {
			t.Fatalf("expected %s to be blocked", blocked)
		}
	}
	for _, allowed := range []string{"127.0.0.1", "::1", "10.0.0.5", "192.168.1.10", "93.184.216.34"} {
		if err := checkAllowedIP(netip.MustParseAddr(allowed)); err != nil {
			t.Fatalf("expected %s to be allowed, got %v", allowed, err)
		}
	}
	metaRes := ProbeUpstream(context.Background(), "http://169.254.169.254/latest/meta-data/")
	if metaRes.Reachable || metaRes.Healthy || metaRes.Error == "" {
		t.Fatalf("expected cloud metadata blocked, got %+v", metaRes)
	}
}

func TestProbeUpstreamHead501Fallback(t *testing.T) {
	// 1. HEAD 501 -> single GET 200 with streaming body that blocks until canceled.
	var headCalls, getCalls atomic.Int32
	streamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodHead:
			headCalls.Add(1)
			w.WriteHeader(http.StatusNotImplemented)
		case http.MethodGet:
			getCalls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			<-r.Context().Done()
		}
	}))
	defer streamSrv.Close()

	start := time.Now()
	res := ProbeUpstream(context.Background(), streamSrv.URL)
	elapsed := time.Since(start)
	if !res.Reachable || !res.Healthy || res.StatusCode != http.StatusOK {
		t.Fatalf("expected 501->GET 200 healthy, got %+v", res)
	}
	if headCalls.Load() != 1 || getCalls.Load() != 1 {
		t.Fatalf("expected 1 HEAD and 1 GET, got head=%d get=%d", headCalls.Load(), getCalls.Load())
	}
	if elapsed > time.Second {
		t.Fatalf("GET fallback hung draining streaming body (%v)", elapsed)
	}

	// 2. HEAD 500 must NOT fall back to GET.
	var getOn500 atomic.Int32
	err500Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			getOn500.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer err500Srv.Close()
	r500 := ProbeUpstream(context.Background(), err500Srv.URL)
	if !r500.Reachable || r500.Healthy || r500.StatusCode != http.StatusInternalServerError || getOn500.Load() != 0 {
		t.Fatalf("expected HEAD 500 without GET fallback, got res=%+v getCalls=%d", r500, getOn500.Load())
	}

	// 3. HEAD 501 -> GET 503 reports Reachable=true, Healthy=false, StatusCode=503.
	err503Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer err503Srv.Close()
	r503 := ProbeUpstream(context.Background(), err503Srv.URL)
	if !r503.Reachable || r503.Healthy || r503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 501->GET 503 unhealthy, got %+v", r503)
	}

	// 4. HEAD 501 -> GET 302 does NOT follow redirect.
	var redirTargetHit atomic.Bool
	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		http.Redirect(w, r, redirTarget.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	rRedir := ProbeUpstream(context.Background(), redirSrv.URL)
	if !rRedir.Reachable || !rRedir.Healthy || rRedir.StatusCode != http.StatusFound || redirTargetHit.Load() {
		t.Fatalf("expected 302 without following redirect, got res=%+v hit=%v", rRedir, redirTargetHit.Load())
	}

	// 5. Context deadline/cancel during GET fallback fails cleanly within deadline.
	hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		<-r.Context().Done()
	}))
	defer hangSrv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	rHang := ProbeUpstream(ctx, hangSrv.URL)
	if !rHang.Reachable || rHang.Healthy || rHang.Error == "" {
		t.Fatalf("expected timeout error on hanging GET fallback, got %+v", rHang)
	}
}

func TestSSEStreamingAndBuffering(t *testing.T) {
	if !detectSSEBuffering([]int64{950, 955, 960}) {
		t.Fatal("expected buffering detection for stalled burst")
	}
	if detectSSEBuffering([]int64{50, 150, 250}) {
		t.Fatal("did not expect buffering for smooth stream")
	}
	if detectSSEBuffering([]int64{1000, 1005}) {
		t.Fatal("need at least 3 events to flag buffering")
	}

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(40 * time.Millisecond)
		}
	}))
	defer sseSrv.Close()

	res := TestSSEStreaming(context.Background(), sseSrv.URL, 2*time.Second)
	if !res.Healthy || res.Error != "" || res.Buffered || len(res.EventTimesMs) != 3 || !strings.Contains(res.ContentType, "text/event-stream") {
		t.Fatalf("unexpected healthy SSE result: %+v", res)
	}

	// CRLF-delimited events arriving cleanly.
	crlfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 2; i++ {
			fmt.Fprintf(w, "event: msg\r\ndata: hi-%d\r\n\r\n", i)
			if flusher != nil {
				flusher.Flush()
			}
			time.Sleep(25 * time.Millisecond)
		}
	}))
	defer crlfSrv.Close()
	crlfRes := TestSSEStreaming(context.Background(), crlfSrv.URL, 2*time.Second)
	if !crlfRes.Healthy || len(crlfRes.EventTimesMs) != 2 {
		t.Fatalf("unexpected CRLF SSE result: %+v", crlfRes)
	}

	// Multiple SSE events in a single chunk (<5ms spread) -> Buffered=true, Healthy=false.
	burstSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: 1\n\ndata: 2\n\ndata: 3\n\n")
	}))
	defer burstSrv.Close()
	burstRes := TestSSEStreaming(context.Background(), burstSrv.URL, 2*time.Second)
	if burstRes.Healthy || !burstRes.Buffered {
		t.Fatalf("expected single-chunk burst flagged as buffered, got %+v", burstRes)
	}

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "not sse")
	}))
	defer plainSrv.Close()
	plainRes := TestSSEStreaming(context.Background(), plainSrv.URL, 0)
	if plainRes.Healthy || !strings.Contains(plainRes.DiagnosisEN, "instead of text/event-stream") {
		t.Fatalf("expected content-type warning, got %+v", plainRes)
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	errRes := TestSSEStreaming(context.Background(), errSrv.URL, 2*time.Second)
	if errRes.Healthy || errRes.Error == "" {
		t.Fatalf("expected non-2xx SSE failure, got %+v", errRes)
	}

	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, ": keepalive\n\n")
	}))
	defer emptySrv.Close()
	emptyRes := TestSSEStreaming(context.Background(), emptySrv.URL, 20*time.Second)
	if emptyRes.Healthy || !strings.Contains(emptyRes.DiagnosisEN, "No valid SSE events") {
		t.Fatalf("expected empty SSE diagnosis, got %+v", emptyRes)
	}
	if badScheme := TestSSEStreaming(context.Background(), "ftp://127.0.0.1/stream", time.Second); badScheme.Healthy || badScheme.Error == "" {
		t.Fatalf("expected unsupported SSE scheme error, got %+v", badScheme)
	}
}

func startFakeWSServer(t *testing.T, mode string) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		req, rerr := http.ReadRequest(bufio.NewReader(conn))
		if rerr != nil {
			return
		}
		key := req.Header.Get("Sec-WebSocket-Key")
		switch mode {
		case "ok":
			accept := computeWSAccept(key)
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		case "missing-upgrade":
			accept := computeWSAccept(key)
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		case "missing-connection":
			accept := computeWSAccept(key)
			fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", accept)
		case "bad-accept":
			fmt.Fprint(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
		default:
			fmt.Fprint(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestWebSocketHandshake(t *testing.T) {
	addr, done := startFakeWSServer(t, "ok")
	defer done()
	res := TestWebSocket(context.Background(), "ws://"+addr+"/ws")
	if !res.Accepted || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected accepted 101 handshake, got %+v", res)
	}

	badAddr, badDone := startFakeWSServer(t, "bad-accept")
	defer badDone()
	badRes := TestWebSocket(context.Background(), "ws://"+badAddr+"/ws")
	if badRes.Accepted || !strings.Contains(badRes.DiagnosisEN, "did not match") {
		t.Fatalf("expected bad accept diagnosis, got %+v", badRes)
	}

	noUpgAddr, noUpgDone := startFakeWSServer(t, "missing-upgrade")
	defer noUpgDone()
	if r := TestWebSocket(context.Background(), "ws://"+noUpgAddr+"/ws"); r.Accepted || !strings.Contains(r.DiagnosisEN, "Upgrade header") {
		t.Fatalf("expected missing Upgrade rejection, got %+v", r)
	}

	noConnAddr, noConnDone := startFakeWSServer(t, "missing-connection")
	defer noConnDone()
	if r := TestWebSocket(context.Background(), "ws://"+noConnAddr+"/ws"); r.Accepted || !strings.Contains(r.DiagnosisEN, "Connection header") {
		t.Fatalf("expected missing Connection rejection, got %+v", r)
	}

	rejAddr, rejDone := startFakeWSServer(t, "reject")
	defer rejDone()
	rejRes := TestWebSocket(context.Background(), "ws://"+rejAddr+"/ws")
	if rejRes.Accepted || rejRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 rejection, got %+v", rejRes)
	}

	if r := TestWebSocket(context.Background(), "ftp://example.com"); r.Error == "" {
		t.Fatalf("expected unsupported scheme error, got %+v", r)
	}
	if r := TestWebSocket(context.Background(), "ws://[::1"); r.Error == "" {
		t.Fatalf("expected invalid url error, got %+v", r)
	}

	// Verify wss:// hits TLS path and reports TLS handshake error cleanly on self-signed server.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	wssURL := "wss://" + strings.TrimPrefix(tlsSrv.URL, "https://") + "/ws"
	wssRes := TestWebSocket(context.Background(), wssURL)
	if wssRes.Accepted || wssRes.Error == "" || !strings.Contains(strings.ToLower(wssRes.DiagnosisEN), "tls") {
		t.Fatalf("expected TLS failure for untrusted wss://, got %+v", wssRes)
	}
}

func TestPreviewRouteTransform(t *testing.T) {
	p := PreviewRouteTransform("/api/v1/users?active=1", "/api", true, "http://127.0.0.1:3000/")
	if !p.Matched || p.MappedPath != "/v1/users?active=1" || p.UpstreamURL != "http://127.0.0.1:3000/v1/users?active=1" {
		t.Fatalf("unexpected stripped route preview: %+v", p)
	}

	pAmbig := PreviewRouteTransform("/apiv2/items", "/api", true, "http://127.0.0.1:3000")
	if !pAmbig.Matched || len(pAmbig.Warnings) == 0 {
		t.Fatalf("expected ambiguous prefix warning for /api vs /apiv2, got %+v", pAmbig)
	}

	pSlash := PreviewRouteTransform("/api", "/api/", true, "http://127.0.0.1:3000")
	if pSlash.Matched || len(pSlash.Warnings) == 0 {
		t.Fatalf("expected trailing slash warning, got %+v", pSlash)
	}

	pKeep := PreviewRouteTransform("api/health", "api", false, "")
	if !pKeep.Matched || pKeep.MappedPath != "/api/health" || pKeep.UpstreamURL != "/api/health" {
		t.Fatalf("unexpected non-stripped preview: %+v", pKeep)
	}

	pRoot := PreviewRouteTransform("", "", true, "http://127.0.0.1:8080")
	if !pRoot.Matched || pRoot.MappedPath != "/" || pRoot.UpstreamURL != "http://127.0.0.1:8080/" {
		t.Fatalf("unexpected root preview: %+v", pRoot)
	}
}

func TestReadLogs(t *testing.T) {
	tmp := t.TempDir()
	logsDir := filepath.Join(tmp, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sample := strings.Join([]string{
		"2026-12-20 01:00:00 [INFO] Server started cleanly",
		"2026-12-20 01:01:00 [WARNING] Upstream timeout waiting for backend",
		"2026-12-20 01:02:00 [ERROR] Connection refused to 127.0.0.1:3000 Authorization: Bearer supersecret123",
		"2026-12-20 01:03:00 [ERROR] HTTP 503 Cookie: a=1; session=secretcookie; theme=dark",
		"2026-12-20 01:04:00 [NOTICE] HTTP 403 denied X-API-Key: sk-live-99999 user=alice",
		"2026-12-20 01:05:00 [ERROR] SSL certificate expired",
		`2026-12-20 01:06:00 [INFO] {"authorization": "Bearer jsonsuper", "cookie": "sid=jsoncookie", "api_key": "sk-json"}`,
		"2026-12-20 01:07:00 [INFO] GET /cb?api_key=k1&token=t1&access_token=at1&password=p1&secret=s1 Proxy-Authorization: Basic abcdef X-Auth-Token: zzz",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(logsDir, "error.log"), []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	page, err := ReadLogs(tmp, LogQuery{File: "error.log", Level: "ERROR", Limit: 10})
	if err != nil {
		t.Fatalf("ReadLogs error: %v", err)
	}
	if len(page.Entries) != 3 {
		t.Fatalf("expected 3 ERROR entries, got %d: %+v", len(page.Entries), page.Entries)
	}
	if strings.Contains(page.Entries[0].Text, "supersecret123") || !strings.Contains(page.Entries[0].Text, "Authorization: [REDACTED]") {
		t.Fatalf("authorization secret not redacted: %q", page.Entries[0].Text)
	}
	if !strings.Contains(page.Entries[0].HintEN, "refused") {
		t.Fatalf("expected connection refused hint, got %+v", page.Entries[0])
	}
	if strings.Contains(page.Entries[1].Text, "secretcookie") || !strings.Contains(page.Entries[1].HintEN, "503") {
		t.Fatalf("expected cookie redaction and 503 hint: %+v", page.Entries[1])
	}
	if !strings.Contains(page.Entries[2].HintEN, "SSL/TLS") {
		t.Fatalf("expected SSL hint: %+v", page.Entries[2])
	}

	// Query filter must run AFTER redaction so ?q= cannot act as a credential oracle.
	if oraclePage, oerr := ReadLogs(tmp, LogQuery{File: "error.log", Query: "supersecret123"}); oerr != nil || len(oraclePage.Entries) != 0 {
		t.Fatalf("expected 0 matches searching redacted secret, got %+v err=%v", oraclePage.Entries, oerr)
	}
	if oracleCookie, oerr := ReadLogs(tmp, LogQuery{File: "error.log", Query: "secretcookie"}); oerr != nil || len(oracleCookie.Entries) != 0 {
		t.Fatalf("expected 0 matches searching redacted cookie, got %+v err=%v", oracleCookie.Entries, oerr)
	}
	qPage, err := ReadLogs(tmp, LogQuery{File: "error.log", Query: "x-api-key"})
	if err != nil || len(qPage.Entries) != 1 {
		t.Fatalf("expected 1 match for x-api-key, got %d err=%v", len(qPage.Entries), err)
	}
	if strings.Contains(qPage.Entries[0].Text, "sk-live-99999") || !strings.Contains(qPage.Entries[0].Text, "X-API-Key: [REDACTED]") {
		t.Fatalf("unexpected x-api-key redaction: %q", qPage.Entries[0].Text)
	}
	// JSON & query/KV secret redaction.
	infoPage, err := ReadLogs(tmp, LogQuery{File: "error.log", Level: "INFO"})
	if err != nil || len(infoPage.Entries) != 3 {
		t.Fatalf("expected 3 INFO entries, got %d err=%v", len(infoPage.Entries), err)
	}
	for _, secret := range []string{"jsonsuper", "jsoncookie", "sk-json", "k1", "t1", "at1", "p1", "s1", "abcdef", "zzz"} {
		for _, e := range infoPage.Entries {
			if strings.Contains(e.Text, secret) {
				t.Fatalf("secret %q leaked in redacted log line: %q", secret, e.Text)
			}
		}
	}
	// Reject FIFO without blocking (O_NONBLOCK + IsRegular check).
	fifoPath := filepath.Join(logsDir, "stderr.log")
	if merr := syscall.Mkfifo(fifoPath, 0o600); merr != nil {
		t.Fatal(merr)
	}
	if _, ferr := ReadLogs(tmp, LogQuery{File: "stderr.log"}); ferr == nil || !strings.Contains(ferr.Error(), "not a regular file") {
		t.Fatalf("expected FIFO rejected as non-regular, got %v", ferr)
	}

	wPage, err := ReadLogs(tmp, LogQuery{Level: "WARN", Limit: 2})
	if err != nil || len(wPage.Entries) != 1 || wPage.Entries[0].Level != "WARN" || !strings.Contains(wPage.Entries[0].HintEN, "Timeout") {
		t.Fatalf("unexpected WARN page: %+v err=%v", wPage, err)
	}

	// Reject disallowed log names (path traversal guard).
	if _, lerr := ReadLogs(tmp, LogQuery{File: "../conf/httpd_config.conf"}); lerr == nil {
		t.Fatal("expected error for disallowed log file")
	}

	// Tail truncation test (>512KB).
	big := strings.Repeat("2026-12-20 00:00:00 [INFO] filler log line padding data\n", 11000)
	if werr := os.WriteFile(filepath.Join(logsDir, "access.log"), []byte(big), 0o644); werr != nil {
		t.Fatal(werr)
	}
	bigPage, err := ReadLogs(tmp, LogQuery{File: "access.log", Limit: 5})
	if err != nil || !bigPage.Truncated || len(bigPage.Entries) != 5 {
		t.Fatalf("expected truncated tail of 5 entries, got truncated=%v len=%d err=%v", bigPage.Truncated, len(bigPage.Entries), err)
	}

	// Exported RedactLogLine matches internal redaction.
	rawLine := "Authorization: Bearer sse-tok-999"
	if got := RedactLogLine(rawLine); strings.Contains(got, "sse-tok-999") || got != "Authorization: [REDACTED]" {
		t.Fatalf("unexpected RedactLogLine output: %q", got)
	}
}

func TestProbeUpstreamEmptyPathPreservesQuery(t *testing.T) {
	type seenReq struct {
		method string
		path   string
		query  string
	}
	var seen []seenReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, seenReq{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery})
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := ProbeUpstream(context.Background(), srv.URL+"?token=abc")
	if !res.Reachable || !res.Healthy || res.StatusCode != http.StatusOK {
		t.Fatalf("expected reachable+healthy 200, got %+v", res)
	}
	if len(seen) != 2 {
		t.Fatalf("expected HEAD and GET fallback requests, got %+v", seen)
	}
	for _, sr := range seen {
		if sr.path != "/" || sr.query != "token=abc" {
			t.Fatalf("method %s received path=%q query=%q, want path='/' query='token=abc'", sr.method, sr.path, sr.query)
		}
	}
}
