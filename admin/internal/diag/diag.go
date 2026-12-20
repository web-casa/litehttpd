// Package diag provides upstream health probing, SSE streaming buffer checks,
// RFC 6455 WebSocket upgrade diagnostics, route rewrite previews, and safe OLS
// log tailing with deterministic Chinese/English hints.
package diag

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455 strictly mandates SHA-1 for Sec-WebSocket-Accept
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultProbeTimeout = 3 * time.Second
	maxProbeBodyBytes   = 4 * 1024
	maxSSEBufferBytes   = 64 * 1024
	defaultSSEDuration  = 5 * time.Second
	maxSSEDuration      = 10 * time.Second
	maxSSEChunks        = 5
	maxConcurrentProbes = 16
	wsGUID              = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	// DefaultAllowedUDSRoots defines the safe default directory prefixes for uds:// probes.
	DefaultAllowedUDSRoots = []string{"/usr/local/lsws", "/run", "/var/run"}

	udsRootsMu      sync.RWMutex
	allowedUDSRoots = append([]string(nil), DefaultAllowedUDSRoots...)

	probeSem = make(chan struct{}, maxConcurrentProbes)

	awsIPv6IMDS = netip.MustParseAddr("fd00:ec2::254")
)

// SetAllowedUDSRoots replaces the allowlist of directory roots permitted for uds:// probes.
// Passing nil or an empty slice restores DefaultAllowedUDSRoots.
func SetAllowedUDSRoots(roots []string) {
	udsRootsMu.Lock()
	defer udsRootsMu.Unlock()
	if len(roots) == 0 {
		allowedUDSRoots = append([]string(nil), DefaultAllowedUDSRoots...)
		return
	}
	cleaned := make([]string, 0, len(roots))
	for _, r := range roots {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" && filepath.IsAbs(trimmed) {
			cleaned = append(cleaned, filepath.Clean(trimmed))
		}
	}
	if len(cleaned) == 0 {
		allowedUDSRoots = append([]string(nil), DefaultAllowedUDSRoots...)
		return
	}
	allowedUDSRoots = cleaned
}

// GetAllowedUDSRoots returns a copy of the active uds:// allowlist roots.
func GetAllowedUDSRoots() []string {
	udsRootsMu.RLock()
	defer udsRootsMu.RUnlock()
	return append([]string(nil), allowedUDSRoots...)
}

func acquireProbeSlot(ctx context.Context) (release func(), err error) {
	select {
	case probeSem <- struct{}{}:
		return func() { <-probeSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func checkAllowedIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return errors.New("destination IP is invalid")
	}
	ip = ip.Unmap()
	switch {
	case ip.IsUnspecified():
		return fmt.Errorf("destination IP %s is blocked (unspecified)", ip)
	case ip.IsMulticast(), ip.IsLinkLocalMulticast():
		return fmt.Errorf("destination IP %s is blocked (multicast)", ip)
	case ip.IsLinkLocalUnicast():
		return fmt.Errorf("destination IP %s is blocked (link-local / metadata range)", ip)
	case ip == awsIPv6IMDS:
		return fmt.Errorf("destination IP %s is blocked (cloud metadata endpoint)", ip)
	default:
		return nil
	}
}

func safeDialContext(dialer *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "unix" {
			clean, err := validateUDSTarget(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "unix", clean)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		hostTrim := strings.Trim(host, "[]")
		if ip, perr := netip.ParseAddr(hostTrim); perr == nil {
			if cerr := checkAllowedIP(ip); cerr != nil {
				return nil, cerr
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", hostTrim)
		if rerr != nil {
			return nil, rerr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", hostTrim)
		}
		// Reject the destination if ANY resolved IP violates destination policy.
		for _, ip := range ips {
			if cerr := checkAllowedIP(ip); cerr != nil {
				return nil, fmt.Errorf("host %q resolved to blocked address: %w", hostTrim, cerr)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

func validateUDSTarget(rawPath string) (string, error) {
	if rawPath == "" {
		return "", errors.New("empty unix socket path")
	}
	if !filepath.IsAbs(rawPath) {
		return "", fmt.Errorf("unix socket path must be absolute: %q", rawPath)
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("unix socket path must not contain '..': %q", rawPath)
		}
	}
	clean := filepath.Clean(rawPath)
	roots := GetAllowedUDSRoots()
	if !pathUnderAnyRoot(clean, roots) {
		return "", fmt.Errorf("unix socket path %q is outside allowed roots", clean)
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("target %q is not a unix domain socket", clean)
	}
	// Resolve parent directory symlinks and re-verify containment against resolved roots.
	resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(clean))
	if derr != nil {
		return "", derr
	}
	resolvedPath := filepath.Join(resolvedDir, filepath.Base(clean))
	resolvedRoots := make([]string, 0, len(roots)*2)
	for _, r := range roots {
		resolvedRoots = append(resolvedRoots, r)
		if rr, rerr := filepath.EvalSymlinks(r); rerr == nil {
			resolvedRoots = append(resolvedRoots, rr)
		}
	}
	if !pathUnderAnyRoot(resolvedPath, resolvedRoots) {
		return "", fmt.Errorf("unix socket path %q escapes allowed roots via symlink", clean)
	}
	return clean, nil
}

func pathUnderAnyRoot(target string, roots []string) bool {
	for _, r := range roots {
		cr := filepath.Clean(r)
		rel, err := filepath.Rel(cr, target)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

// ProbeResult reports upstream dial and optional HTTP HEAD reachability.
type ProbeResult struct {
	Target      string `json:"target"`
	Network     string `json:"network"`
	Reachable   bool   `json:"reachable"`
	Healthy     bool   `json:"healthy"`
	DialMs      int64  `json:"dial_ms"`
	StatusCode  int    `json:"status_code,omitempty"`
	Error       string `json:"error,omitempty"`
	DiagnosisZH string `json:"diagnosis_zh"`
	DiagnosisEN string `json:"diagnosis_en"`
}

// SSETestResult reports Server-Sent Events streaming latency and buffer behavior.
type SSETestResult struct {
	Target       string  `json:"target"`
	StatusCode   int     `json:"status_code,omitempty"`
	ContentType  string  `json:"content_type,omitempty"`
	EventTimesMs []int64 `json:"event_times_ms"`
	Buffered     bool    `json:"buffered"`
	Healthy      bool    `json:"healthy"`
	Error        string  `json:"error,omitempty"`
	DiagnosisZH  string  `json:"diagnosis_zh"`
	DiagnosisEN  string  `json:"diagnosis_en"`
}

// WSTestResult reports step-by-step RFC 6455 WebSocket handshake verification.
type WSTestResult struct {
	Target      string `json:"target"`
	DialMs      int64  `json:"dial_ms"`
	TLSMs       int64  `json:"tls_ms"`
	UpgradeMs   int64  `json:"upgrade_ms"`
	StatusCode  int    `json:"status_code,omitempty"`
	Accepted    bool   `json:"accepted"`
	Error       string `json:"error,omitempty"`
	DiagnosisZH string `json:"diagnosis_zh"`
	DiagnosisEN string `json:"diagnosis_en"`
}

// RoutePreview describes how a request path transforms when proxied upstream.
type RoutePreview struct {
	RequestPath string   `json:"request_path"`
	Prefix      string   `json:"prefix"`
	Matched     bool     `json:"matched"`
	StripPrefix bool     `json:"strip_prefix"`
	MappedPath  string   `json:"mapped_path"`
	UpstreamURL string   `json:"upstream_url"`
	Warnings    []string `json:"warnings,omitempty"`
}

// ProbeUpstream checks TCP or UDS dial reachability and optionally sends HTTP HEAD /.
func ProbeUpstream(ctx context.Context, target string) ProbeResult {
	target = strings.TrimSpace(target)
	res := ProbeResult{Target: target}
	if target == "" {
		res.Error = "empty target"
		res.DiagnosisZH = "目标地址为空，请填写 http://host:port、host:port 或 uds:///path.sock。"
		res.DiagnosisEN = "Target is empty. Specify http://host:port, host:port, or uds:///path.sock."
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()
	release, serr := acquireProbeSlot(probeCtx)
	if serr != nil {
		res.Error = serr.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(serr)
		return res
	}
	defer release()

	if strings.HasPrefix(target, "uds://") {
		res.Network = "unix"
		sockPath := strings.TrimPrefix(target, "uds://")
		return probeDialAndHead(probeCtx, res, "unix", sockPath, "http://localhost/", false)
	}

	rawURL := target
	doHTTP := true
	if !strings.Contains(target, "://") {
		rawURL = "http://" + target
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		res.Error = "invalid target"
		res.DiagnosisZH = "目标地址格式无效，请检查协议、主机与端口。"
		res.DiagnosisEN = "Invalid target format. Check scheme, host, and port."
		return res
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		doHTTP = false
	}
	addr := ensurePort(u.Host, scheme)
	res.Network = "tcp"
	headURL := rawURL
	if u.Path == "" {
		headURL = strings.TrimRight(rawURL, "/") + "/"
	}
	return probeDialAndHead(probeCtx, res, "tcp", addr, headURL, doHTTP)
}

func probeDialAndHead(ctx context.Context, res ProbeResult, network, addr, headURL string, doHTTP bool) ProbeResult {
	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	safeDial := safeDialContext(dialer)
	start := time.Now()
	conn, err := safeDial(ctx, network, addr)
	res.DialMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(err)
		return res
	}
	_ = conn.Close() //nolint:errcheck // probe dial completed
	res.Reachable = true

	if !doHTTP {
		res.Healthy = true
		res.DiagnosisZH = "端口 TCP 连接成功，上游服务正在监听。"
		res.DiagnosisEN = "TCP connection succeeded; upstream port is listening."
		return res
	}

	tr := &http.Transport{
		Proxy:             nil,
		DialContext:       safeDial,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   defaultProbeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, headURL, http.NoBody)
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH = "TCP 端口可达，但构造 HTTP HEAD 请求失败。"
		res.DiagnosisEN = "TCP port is reachable, but constructing the HTTP HEAD request failed."
		return res
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		if isTLSError(err) {
			res.DiagnosisZH, res.DiagnosisEN = explainConnError(err)
			return res
		}
		res.DiagnosisZH = "端口已监听，但 HTTP HEAD 探测未收到有效响应（可能是非 HTTP 服务或上游超时）。"
		res.DiagnosisEN = "Port is listening, but HTTP HEAD probe failed (may be non-HTTP or slow upstream)."
		return res
	}
	defer func() { _ = resp.Body.Close() }()                                 //nolint:errcheck // best-effort response close
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBodyBytes)) //nolint:errcheck // best-effort body drain
	res.StatusCode = resp.StatusCode
	if resp.StatusCode > 0 && resp.StatusCode < 500 {
		res.Healthy = true
		res.DiagnosisZH = fmt.Sprintf("上游可达（HTTP %d，拨号耗时 %dms）。", resp.StatusCode, res.DialMs)
		res.DiagnosisEN = fmt.Sprintf("Upstream reachable (HTTP %d, dial %dms).", resp.StatusCode, res.DialMs)
	} else {
		res.Healthy = false
		res.DiagnosisZH = fmt.Sprintf("上游已响应但返回异常状态码 HTTP %d，请检查后端日志。", resp.StatusCode)
		res.DiagnosisEN = fmt.Sprintf("Upstream responded with HTTP %d; check backend logs.", resp.StatusCode)
	}
	return res
}

// TestSSEStreaming connects to an SSE endpoint, parses SSE event boundaries,
// records up to 5 event arrival timestamps, and detects proxy/backend buffering.
func TestSSEStreaming(ctx context.Context, targetURL string, maxDuration time.Duration) SSETestResult {
	res := SSETestResult{
		Target:       targetURL,
		EventTimesMs: []int64{},
	}
	u, perr := url.Parse(strings.TrimSpace(targetURL))
	if perr != nil || u.Host == "" || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) {
		res.Error = "invalid SSE target URL"
		res.DiagnosisZH = "SSE 目标 URL 无效，仅支持 http:// 或 https://。"
		res.DiagnosisEN = "Invalid SSE target URL; only http:// and https:// are supported."
		return res
	}
	if maxDuration <= 0 {
		maxDuration = defaultSSEDuration
	}
	if maxDuration > maxSSEDuration {
		maxDuration = maxSSEDuration
	}
	reqCtx, cancel := context.WithTimeout(ctx, maxDuration)
	defer cancel()
	release, serr := acquireProbeSlot(reqCtx)
	if serr != nil {
		res.Error = serr.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(serr)
		return res
	}
	defer release()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, strings.TrimSpace(targetURL), http.NoBody)
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH = "SSE 目标 URL 无效。"
		res.DiagnosisEN = "Invalid SSE target URL."
		return res
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	tr := &http.Transport{
		Proxy:             nil,
		DialContext:       safeDialContext(dialer),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(err)
		return res
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response close
	res.StatusCode = resp.StatusCode
	res.ContentType = resp.Header.Get("Content-Type")

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		res.Error = fmt.Sprintf("unexpected HTTP status %d", res.StatusCode)
		res.DiagnosisZH = fmt.Sprintf("SSE 请求返回非 2xx 状态码 HTTP %d。", res.StatusCode)
		res.DiagnosisEN = fmt.Sprintf("SSE request returned non-2xx HTTP status %d.", res.StatusCode)
		return res
	}
	if !strings.Contains(strings.ToLower(res.ContentType), "text/event-stream") {
		res.DiagnosisZH = fmt.Sprintf("Content-Type 为 %q 而非 text/event-stream。", res.ContentType)
		res.DiagnosisEN = fmt.Sprintf("Content-Type is %q instead of text/event-stream.", res.ContentType)
		return res
	}

	buf := make([]byte, 4096)
	var pending []byte
	singleChunkBurst := false
	for len(res.EventTimesMs) < maxSSEChunks {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			nowMs := time.Since(start).Milliseconds()
			pending = append(pending, buf[:n]...)
			if len(pending) > maxSSEBufferBytes {
				res.Error = "SSE event buffer exceeded limit"
				break
			}
			var evCount int
			evCount, pending = consumeSSEEvents(pending)
			if evCount > 0 {
				if evCount >= 2 {
					singleChunkBurst = true
				}
				for i := 0; i < evCount && len(res.EventTimesMs) < maxSSEChunks; i++ {
					res.EventTimesMs = append(res.EventTimesMs, nowMs)
				}
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) && !errors.Is(rerr, context.DeadlineExceeded) && !errors.Is(rerr, context.Canceled) {
				res.Error = rerr.Error()
			}
			break
		}
	}

	res.Buffered = detectSSEBuffering(res.EventTimesMs)
	if !res.Buffered && singleChunkBurst && len(res.EventTimesMs) >= 2 && res.EventTimesMs[len(res.EventTimesMs)-1]-res.EventTimesMs[0] < 5 {
		res.Buffered = true
	}
	res.Healthy = res.Error == "" && !res.Buffered && len(res.EventTimesMs) > 0
	res.DiagnosisZH, res.DiagnosisEN = explainSSEResult(res, singleChunkBurst)
	return res
}

func consumeSSEEvents(buf []byte) (count int, rem []byte) {
	pos := 0
	for {
		endIdx, delimLen := findSSEEventBoundary(buf[pos:])
		if endIdx < 0 {
			break
		}
		frame := string(buf[pos : pos+endIdx])
		pos += endIdx + delimLen
		if isValidSSEEventFrame(frame) {
			count++
		}
	}
	if pos == 0 {
		return count, buf
	}
	left := make([]byte, len(buf)-pos)
	copy(left, buf[pos:])
	return count, left
}

func findSSEEventBoundary(b []byte) (idx, delimLen int) {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\n' && b[i+1] == '\n' {
			return i, 2
		}
		if i+3 < len(b) && b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			return i, 4
		}
	}
	return -1, 0
}

func isValidSSEEventFrame(frame string) bool {
	for _, raw := range strings.Split(frame, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if strings.HasPrefix(line, "data:") || strings.HasPrefix(line, "event:") ||
			strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "retry:") {
			return true
		}
	}
	return false
}

func detectSSEBuffering(times []int64) bool {
	if len(times) < 3 {
		return false
	}
	if times[0] <= 800 {
		return false
	}
	for i := 0; i+2 < len(times); i++ {
		if times[i+2]-times[i] < 30 {
			return true
		}
	}
	return false
}

func explainSSEResult(res SSETestResult, singleChunkBurst bool) (zh, en string) {
	if res.Buffered && singleChunkBurst {
		return "多个 SSE 事件在同一数据块内到达（间隔 <5ms），疑似响应缓冲或缺少足够的流式时序证据。",
			"Multiple SSE events arrived in a single chunk (<5ms spread): possible buffering or insufficient streaming timing evidence."
	}
	if res.Buffered {
		return "检测到响应缓冲：首包等待过长后连续多个事件瞬时到达。请确认 extprocessor 的 respBuffer 已设为 0 且上游关闭缓冲。",
			"Response buffering detected: long initial stall followed by a tight event burst. Set extprocessor respBuffer to 0 and disable upstream buffering."
	}
	if len(res.EventTimesMs) == 0 {
		if res.Error != "" {
			return "读取 SSE 事件失败：" + res.Error,
				"Failed to read SSE events: " + res.Error
		}
		return "未收到任何有效 SSE 事件，请检查上游状态码与超时设置。",
			"No valid SSE events received; check upstream status code and timeout."
	}
	return fmt.Sprintf("SSE 流式透传正常：共接收 %d 个事件，未发现明显缓冲。", len(res.EventTimesMs)),
		fmt.Sprintf("SSE streaming looks healthy: received %d event(s) without buffering burst.", len(res.EventTimesMs))
}

// TestWebSocket executes a genuine RFC 6455 HTTP/1.1 Upgrade handshake over pure
// net.Dialer / tls.Dialer and verifies HTTP 101 plus Sec-WebSocket-Accept.
func TestWebSocket(ctx context.Context, targetURL string) WSTestResult {
	res := WSTestResult{Target: targetURL}
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Host == "" {
		res.Error = "invalid websocket URL"
		res.DiagnosisZH = "WebSocket URL 格式无效，请使用 ws:// 或 wss://。"
		res.DiagnosisEN = "Invalid WebSocket URL; use ws:// or wss://."
		return res
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" && scheme != "http" && scheme != "https" {
		res.Error = "unsupported scheme"
		res.DiagnosisZH = fmt.Sprintf("不支持的协议 %q，请使用 ws:// 或 wss://。", u.Scheme)
		res.DiagnosisEN = fmt.Sprintf("Unsupported scheme %q; use ws:// or wss://.", u.Scheme)
		return res
	}
	isTLS := scheme == "wss" || scheme == "https"
	addr := ensurePort(u.Host, scheme)
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}

	wsCtx, cancel := context.WithTimeout(ctx, defaultProbeTimeout)
	defer cancel()
	release, serr := acquireProbeSlot(wsCtx)
	if serr != nil {
		res.Error = serr.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(serr)
		return res
	}
	defer release()

	dialer := &net.Dialer{Timeout: defaultProbeTimeout}
	safeDial := safeDialContext(dialer)
	t0 := time.Now()
	conn, err := safeDial(wsCtx, "tcp", addr)
	res.DialMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH, res.DiagnosisEN = explainConnError(err)
		return res
	}
	defer func() { _ = conn.Close() }() //nolint:errcheck // best-effort socket close

	if isTLS {
		t1 := time.Now()
		serverName, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			serverName = u.Hostname()
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		})
		if herr := tlsConn.HandshakeContext(wsCtx); herr != nil {
			res.TLSMs = time.Since(t1).Milliseconds()
			res.Error = herr.Error()
			res.DiagnosisZH, res.DiagnosisEN = explainConnError(herr)
			return res
		}
		res.TLSMs = time.Since(t1).Milliseconds()
		conn = tlsConn
	}

	if dl, ok := wsCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl) //nolint:errcheck // best-effort handshake deadline
	}

	keyBytes := make([]byte, 16)
	if _, rerr := rand.Read(keyBytes); rerr != nil {
		res.Error = rerr.Error()
		res.DiagnosisZH = "生成 Sec-WebSocket-Key 随机字节失败。"
		res.DiagnosisEN = "Failed to generate Sec-WebSocket-Key random bytes."
		return res
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	t2 := time.Now()
	reqText := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqURI, u.Host, wsKey,
	)
	if _, werr := io.WriteString(conn, reqText); werr != nil {
		res.UpgradeMs = time.Since(t2).Milliseconds()
		res.Error = werr.Error()
		res.DiagnosisZH = "发送 WebSocket 升级请求失败。"
		res.DiagnosisEN = "Failed to send WebSocket upgrade request."
		return res
	}

	br := bufio.NewReader(io.LimitReader(conn, maxProbeBodyBytes))
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	res.UpgradeMs = time.Since(t2).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.DiagnosisZH = "读取 WebSocket 握手响应失败。"
		res.DiagnosisEN = "Failed to read WebSocket handshake response."
		return res
	}
	_ = resp.Body.Close() //nolint:errcheck // best-effort response close
	res.StatusCode = resp.StatusCode

	expected := computeWSAccept(wsKey)
	gotAccept := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept"))
	switch {
	case resp.StatusCode != http.StatusSwitchingProtocols:
		res.DiagnosisZH = fmt.Sprintf("握手被拒绝：预期 HTTP 101，实际返回 HTTP %d。", resp.StatusCode)
		res.DiagnosisEN = fmt.Sprintf("Upgrade rejected: expected HTTP 101, got HTTP %d.", resp.StatusCode)
	case !headerHasToken(resp.Header, "Upgrade", "websocket"):
		res.DiagnosisZH = "返回了 HTTP 101，但缺少 Upgrade: websocket 响应头。"
		res.DiagnosisEN = "Received HTTP 101, but Upgrade header does not contain 'websocket'."
	case !headerHasToken(resp.Header, "Connection", "upgrade"):
		res.DiagnosisZH = "返回了 HTTP 101，但缺少 Connection: Upgrade 响应头。"
		res.DiagnosisEN = "Received HTTP 101, but Connection header does not contain 'upgrade'."
	case gotAccept != expected:
		res.DiagnosisZH = "返回了 HTTP 101，但 Sec-WebSocket-Accept 校验值不匹配。"
		res.DiagnosisEN = "Received HTTP 101, but Sec-WebSocket-Accept digest did not match."
	default:
		res.Accepted = true
		res.DiagnosisZH = fmt.Sprintf("WebSocket 握手成功（101 Switching Protocols，升级耗时 %dms）。", res.UpgradeMs)
		res.DiagnosisEN = fmt.Sprintf("WebSocket upgrade succeeded (101 Switching Protocols, %dms).", res.UpgradeMs)
	}
	return res
}

func headerHasToken(h http.Header, key, want string) bool {
	for _, val := range h.Values(key) {
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), want) {
				return true
			}
		}
	}
	return false
}

func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // RFC 6455 strictly mandates SHA-1
	return base64.StdEncoding.EncodeToString(sum[:])
}

// PreviewRouteTransform simulates prefix matching, optional prefix stripping,
// query preservation, and edge-case warnings for reverse-proxy routes.
func PreviewRouteTransform(reqPath, prefix string, stripPrefix bool, upstream string) RoutePreview {
	if reqPath == "" {
		reqPath = "/"
	}
	if prefix == "" {
		prefix = "/"
	}
	rawPath, rawQuery, hasQuery := strings.Cut(reqPath, "?")
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}

	preview := RoutePreview{
		RequestPath: reqPath,
		Prefix:      prefix,
		StripPrefix: stripPrefix,
	}

	normPrefix := strings.TrimRight(prefix, "/")
	if normPrefix == "" {
		normPrefix = "/"
	}

	matched := strings.HasPrefix(rawPath, prefix)
	if !matched && strings.HasPrefix(rawPath, normPrefix) && len(rawPath) > len(normPrefix) {
		preview.Warnings = append(preview.Warnings,
			fmt.Sprintf("path %q shares prefix %q without a '/' boundary (check /api vs /apiv2 rule)", rawPath, normPrefix))
	}
	if matched && normPrefix != "/" && strings.HasPrefix(rawPath, normPrefix) && !strings.HasSuffix(prefix, "/") {
		rest := rawPath[len(normPrefix):]
		if rest != "" && !strings.HasPrefix(rest, "/") {
			preview.Warnings = append(preview.Warnings,
				fmt.Sprintf("ambiguous prefix match: %q matches %q because prefix lacks trailing '/'", rawPath, prefix))
		}
	}
	if strings.HasSuffix(prefix, "/") && prefix != "/" && rawPath == normPrefix {
		preview.Warnings = append(preview.Warnings,
			fmt.Sprintf("trailing slash mismatch: %q does not match prefix %q without trailing '/'", rawPath, prefix))
	}

	preview.Matched = matched
	mapped := rawPath
	if matched && stripPrefix && normPrefix != "/" {
		mapped = strings.TrimPrefix(rawPath, normPrefix)
		if mapped == "" {
			mapped = "/"
		} else if !strings.HasPrefix(mapped, "/") {
			mapped = "/" + mapped
		}
	}
	if hasQuery && rawQuery != "" {
		mapped += "?" + rawQuery
	}
	preview.MappedPath = mapped

	base := strings.TrimRight(strings.TrimSpace(upstream), "/")
	if base == "" {
		preview.UpstreamURL = mapped
	} else {
		preview.UpstreamURL = base + mapped
	}
	return preview
}

func ensurePort(hostPort, scheme string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	host := strings.Trim(hostPort, "[]")
	switch scheme {
	case "https", "wss":
		return net.JoinHostPort(host, "443")
	default:
		return net.JoinHostPort(host, "80")
	}
}

func isTLSError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate")
}

func explainConnError(err error) (zh, en string) {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return "连接被拒绝：目标端口当前没有进程在监听，或仅绑定在 127.0.0.1/其他网卡上。",
			"Connection refused: no process is listening on the target port/address."
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline exceeded"):
		return "连接超时：可能被防火墙拦截、上游进程卡死或网络不可达。",
			"Connection timed out: check firewall rules, hung upstream process, or network reachability."
	case strings.Contains(msg, "no such file or directory"):
		return "Unix Socket 文件不存在，请确认上游服务已启动且路径正确。",
			"Unix socket file does not exist; verify the upstream service is running and path is correct."
	case strings.Contains(msg, "permission denied"):
		return "没有权限访问目标 Socket，请检查文件属主与读写权限。",
			"Permission denied accessing socket; check ownership and permissions."
	case isTLSError(err):
		return "TLS 证书校验失败：上游可能使用了自签名证书、过期证书或域名不匹配。",
			"TLS handshake/certificate verification failed (self-signed, expired, or hostname mismatch)."
	default:
		return fmt.Sprintf("连接失败：%s", err.Error()),
			fmt.Sprintf("Connection failed: %s", err.Error())
	}
}
