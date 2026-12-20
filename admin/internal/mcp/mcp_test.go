package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type auditRecord struct {
	tool     string
	readOnly bool
	allowed  bool
	result   string
	detail   string
}

type fakeBackend struct {
	mu       sync.Mutex
	audits   []auditRecord
	calls    map[string]int
	lastArgs map[string]map[string]any

	doctorFn    func(ctx context.Context) (any, error)
	listSitesFn func(ctx context.Context) (any, error)
	auditTLSFn  func(ctx context.Context, args map[string]any) (any, error)
	openAPIFn   func(ctx context.Context) ([]byte, error)
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		calls:    make(map[string]int),
		lastArgs: make(map[string]map[string]any),
	}
}

func (f *fakeBackend) record(name string, args map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[name]++
	if args != nil {
		cp := make(map[string]any, len(args))
		for k, v := range args {
			cp[k] = v
		}
		f.lastArgs[name] = cp
	}
}

func (f *fakeBackend) getAudits() []auditRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]auditRecord, len(f.audits))
	copy(out, f.audits)
	return out
}

func (f *fakeBackend) Doctor(ctx context.Context) (any, error) {
	f.record("doctor", nil)
	if f.doctorFn != nil {
		return f.doctorFn(ctx)
	}
	return map[string]any{"status": "ok"}, nil
}

func (f *fakeBackend) ListSites(ctx context.Context) (any, error) {
	f.record("list_sites", nil)
	if f.listSitesFn != nil {
		return f.listSitesFn(ctx)
	}
	return []map[string]any{{"name": "demo"}}, nil
}

func (f *fakeBackend) ListProxies(_ context.Context) (any, error) {
	f.record("list_proxies", nil)
	return []map[string]any{{"name": "api"}}, nil
}

func (f *fakeBackend) DiscoverPorts(_ context.Context) (any, error) {
	f.record("discover_ports", nil)
	return []map[string]any{{"port": 8080}}, nil
}

func (f *fakeBackend) DiscoverContainers(_ context.Context) (any, error) {
	f.record("discover_containers", nil)
	return map[string]any{"enabled": false}, nil
}

func (f *fakeBackend) AuditTLS(ctx context.Context, args map[string]any) (any, error) {
	f.record("audit_tls", args)
	if f.auditTLSFn != nil {
		return f.auditTLSFn(ctx, args)
	}
	return map[string]any{"domain": args["domain"], "pqc_status": "supported"}, nil
}

func (f *fakeBackend) ProbeUpstream(_ context.Context, args map[string]any) (any, error) {
	f.record("probe_upstream", args)
	return map[string]any{"url": args["url"], "reachable": true}, nil
}

func (f *fakeBackend) TestSSE(_ context.Context, args map[string]any) (any, error) {
	f.record("test_sse", args)
	return map[string]any{"url": args["url"], "streaming_ok": true}, nil
}

func (f *fakeBackend) TestWS(_ context.Context, args map[string]any) (any, error) {
	f.record("test_ws", args)
	return map[string]any{"url": args["url"], "upgrade_ok": true}, nil
}

func (f *fakeBackend) AuditHtaccess(_ context.Context, args map[string]any) (any, error) {
	f.record("audit_htaccess", args)
	return map[string]any{"site": args["site"], "issues": 0}, nil
}

func (f *fakeBackend) TailLogs(_ context.Context, args map[string]any) (any, error) {
	f.record("tail_logs", args)
	return map[string]any{"lines": []string{"ok"}}, nil
}

func (f *fakeBackend) CreateProxy(_ context.Context, args map[string]any) (any, error) {
	f.record("create_proxy", args)
	return map[string]any{"dry_run": args["dry_run"], "name": args["name"]}, nil
}

func (f *fakeBackend) IssueCert(_ context.Context, args map[string]any) (any, error) {
	f.record("issue_cert", args)
	return map[string]any{"dry_run": args["dry_run"], "mode": "preflight_only"}, nil
}

func (f *fakeBackend) UpdateDefense(_ context.Context, args map[string]any) (any, error) {
	f.record("update_defense", args)
	return map[string]any{"dry_run": args["dry_run"], "site": args["site"]}, nil
}

func (f *fakeBackend) OpenAPISpec(ctx context.Context) ([]byte, error) {
	f.record("openapi_spec", nil)
	if f.openAPIFn != nil {
		return f.openAPIFn(ctx)
	}
	return []byte(`{"openapi":"3.1.0"}`), nil
}

func (f *fakeBackend) RTReport(_ context.Context) (any, error) {
	f.record("rtreport", nil)
	return map[string]any{"workers": 2, "req_per_sec": 12.5}, nil
}

func (f *fakeBackend) HealthStatus(_ context.Context) (any, error) {
	f.record("health_status", nil)
	return map[string]any{"sites": []any{}}, nil
}

func (f *fakeBackend) ListSnapshots(_ context.Context) (any, error) {
	f.record("list_snapshots", nil)
	return map[string]any{"snapshots": []any{}}, nil
}

func (f *fakeBackend) DiffSnapshot(_ context.Context, args map[string]any) (any, error) {
	f.record("diff_snapshot", args)
	return map[string]any{"id": args["id"], "changed": true}, nil
}

func (f *fakeBackend) ListAlerts(_ context.Context) (any, error) {
	f.record("list_alerts", nil)
	return map[string]any{"history": []any{}}, nil
}

func (f *fakeBackend) AuditToolCall(tool string, readOnly, allowed bool, result, detail string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, auditRecord{
		tool:     tool,
		readOnly: readOnly,
		allowed:  allowed,
		result:   result,
		detail:   detail,
	})
}

func runSession(t *testing.T, srv *Server, lines ...string) []string {
	t.Helper()
	input := strings.Join(lines, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
	raw := strings.TrimSpace(out.String())
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

func decodeObj(t *testing.T, line string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("decode JSON %q: %v", line, err)
	}
	return m
}

func initLine(id int, version string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"initialize","params":{"protocolVersion":%q}}`, id, version)
}

func TestLifecycleGatingAndVersionNegotiation(t *testing.T) {
	srv := NewServer(newFakeBackend(), Options{Version: "3.2.0"})

	lines := runSession(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		initLine(3, "2024-11-05"),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":4,"method":"unknown/method"}`,
	)
	if len(lines) != 4 {
		t.Fatalf("expected 4 responses (notification must emit none), got %d: %v", len(lines), lines)
	}

	r1 := decodeObj(t, lines[0])
	if int(r1["error"].(map[string]any)["code"].(float64)) != -32002 {
		t.Errorf("tools/list before init code = %v, want -32002", r1["error"])
	}

	r2 := decodeObj(t, lines[1])
	if r2["result"] == nil || r2["error"] != nil {
		t.Errorf("ping before init failed: %#v", r2)
	}

	r3 := decodeObj(t, lines[2])
	res3 := r3["result"].(map[string]any)
	if res3["protocolVersion"] != "2024-11-05" {
		t.Errorf("negotiated version = %v, want 2024-11-05", res3["protocolVersion"])
	}
	if srv.ProtocolVersion() != "2024-11-05" {
		t.Errorf("ProtocolVersion() = %q, want 2024-11-05", srv.ProtocolVersion())
	}
	info := res3["serverInfo"].(map[string]any)
	if info["name"] != "litehttpd-admin" || info["version"] != "3.2.0" {
		t.Errorf("unexpected serverInfo: %#v", info)
	}

	r4 := decodeObj(t, lines[3])
	if int(r4["error"].(map[string]any)["code"].(float64)) != -32601 {
		t.Errorf("unknown method code = %v, want -32601", r4["error"])
	}
}

func TestVersionNegotiationFallbackAndLatest(t *testing.T) {
	srvFallback := NewServer(newFakeBackend(), Options{})
	linesFallback := runSession(t, srvFallback, initLine(1, "1999-01-01"))
	if len(linesFallback) != 1 {
		t.Fatalf("expected 1 response, got %d", len(linesFallback))
	}
	if v := decodeObj(t, linesFallback[0])["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Fatalf("unknown version fallback = %v, want 2025-03-26", v)
	}

	srvLatest := NewServer(newFakeBackend(), Options{})
	linesLatest := runSession(t, srvLatest,
		initLine(1, "2025-03-26"),
		initLine(2, "2024-11-05"),
	)
	if len(linesLatest) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(linesLatest))
	}
	if v := decodeObj(t, linesLatest[0])["result"].(map[string]any)["protocolVersion"]; v != "2025-03-26" {
		t.Fatalf("latest version = %v, want 2025-03-26", v)
	}
	errObj, ok := decodeObj(t, linesLatest[1])["error"].(map[string]any)
	if !ok || int(errObj["code"].(float64)) != -32600 || !strings.Contains(errObj["message"].(string), "already initialized") {
		t.Fatalf("duplicate initialize = %#v, want -32600 already initialized", decodeObj(t, linesLatest[1]))
	}
}

func TestParseErrorsOversizeLineAndBatch(t *testing.T) {
	srv := NewServer(newFakeBackend(), Options{Version: "3.2.0"})

	oversize := `{"jsonrpc":"2.0","id":9,"method":"ping","pad":"` + strings.Repeat("a", MaxLineBytes+16) + `"}`
	bigBatchItems := make([]string, MaxBatchSize+1)
	for i := range bigBatchItems {
		bigBatchItems[i] = fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping"}`, i)
	}
	bigBatch := "[" + strings.Join(bigBatchItems, ",") + "]"

	lines := runSession(t, srv,
		`{not valid json`,
		`123`,
		oversize,
		initLine(1, "2025-03-26"),
		`[]`,
		bigBatch,
		`[{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
		`[{"jsonrpc":"2.0","id":"a","method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":"b","method":"tools/call","params":{"name":"litehttpd_doctor"}}]`,
	)

	// Notification-only batch emits zero output, so expect 7 lines.
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses, got %d: %v", len(lines), lines)
	}

	if code := int(decodeObj(t, lines[0])["error"].(map[string]any)["code"].(float64)); code != -32700 {
		t.Errorf("malformed JSON code = %d, want -32700", code)
	}
	if code := int(decodeObj(t, lines[1])["error"].(map[string]any)["code"].(float64)); code != -32600 {
		t.Errorf("non-object JSON code = %d, want -32600", code)
	}
	if code := int(decodeObj(t, lines[2])["error"].(map[string]any)["code"].(float64)); code != -32700 {
		t.Errorf("oversize line code = %d, want -32700", code)
	}
	if code := int(decodeObj(t, lines[4])["error"].(map[string]any)["code"].(float64)); code != -32600 {
		t.Errorf("empty batch code = %d, want -32600", code)
	}
	if code := int(decodeObj(t, lines[5])["error"].(map[string]any)["code"].(float64)); code != -32600 {
		t.Errorf("oversize batch code = %d, want -32600", code)
	}

	var batchResp []map[string]any
	if err := json.Unmarshal([]byte(lines[6]), &batchResp); err != nil {
		t.Fatalf("decode batch response: %v", err)
	}
	if len(batchResp) != 2 {
		t.Fatalf("expected 2 entries in mixed batch response (notification omitted), got %d: %#v", len(batchResp), batchResp)
	}
	if batchResp[0]["id"] != "a" || batchResp[1]["id"] != "b" {
		t.Errorf("unexpected batch response IDs: %#v", batchResp)
	}
}

func TestReadOnlyDefaultAndWriteBlockAudited(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Options{Version: "3.2.0"})

	lines := runSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"p","domain":"p.example.com","upstream":"http://127.0.0.1:8080"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":["example.com"]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"litehttpd_update_defense","arguments":{"site":"demo"}}}`,
	)
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d", len(lines))
	}

	toolsList := decodeObj(t, lines[1])["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 16 {
		t.Fatalf("read-only tools/list count = %d, want 16", len(toolsList))
	}
	for _, raw := range toolsList {
		tool := raw.(map[string]any)
		ann := tool["annotations"].(map[string]any)
		if ann["readOnlyHint"] != true {
			t.Errorf("tool %v should have readOnlyHint=true", tool["name"])
		}
	}

	for _, idx := range []int{2, 3, 4} {
		resp := decodeObj(t, lines[idx])
		errObj, ok := resp["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != -32602 {
			t.Errorf("write tool response[%d] = %#v, want -32602", idx, resp)
		}
	}

	audits := fb.getAudits()
	if len(audits) != 3 {
		t.Fatalf("expected 3 denied audit entries, got %d: %#v", len(audits), audits)
	}
	for _, a := range audits {
		if a.allowed || a.readOnly || a.result != "denied" {
			t.Errorf("unexpected audit entry for blocked write tool: %#v", a)
		}
	}
}

func runSequentialSession(t *testing.T, srv *Server, reqLines ...string) []string {
	t.Helper()
	pr, pw := io.Pipe()
	outr, outw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), pr, outw)
		_ = outw.Close()
		done <- err
	}()
	sc := newLineReader(outr)
	var got []string
	for _, line := range reqLines {
		if _, err := io.WriteString(pw, line+"\n"); err != nil {
			t.Fatalf("pipe write failed: %v", err)
		}
		resp, err := sc.next()
		if err != nil {
			t.Fatalf("read response for %s failed: %v", line, err)
		}
		got = append(got, resp)
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
	return got
}

type lineReader struct {
	ch  chan string
	err error
	mu  sync.Mutex
}

func newLineReader(r io.Reader) *lineReader {
	lr := &lineReader{ch: make(chan string, 32)}
	go func() {
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 4096)
		for {
			n, err := r.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
				for {
					idx := bytes.IndexByte(buf, '\n')
					if idx < 0 {
						break
					}
					line := string(bytes.TrimRight(buf[:idx], "\r"))
					lr.ch <- line
					buf = buf[idx+1:]
				}
			}
			if err != nil {
				lr.mu.Lock()
				lr.err = err
				lr.mu.Unlock()
				close(lr.ch)
				return
			}
		}
	}()
	return lr
}

func (l *lineReader) next() (string, error) {
	line, ok := <-l.ch
	if ok {
		return line, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return "", l.err
	}
	return "", io.EOF
}

func TestWriteModeAllToolsAndDryRun(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Options{Version: "3.2.0", AllowWrite: true})

	lines := runSequentialSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_list_sites"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_list_proxies"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"litehttpd_discover_ports"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"litehttpd_discover_containers"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"example.com"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"litehttpd_probe_upstream","arguments":{"url":"http://127.0.0.1:8080"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"litehttpd_test_sse","arguments":{"url":"http://127.0.0.1:8080/events"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"litehttpd_test_ws","arguments":{"url":"ws://127.0.0.1:8080/ws"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"litehttpd_audit_htaccess","arguments":{"site":"demo"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"litehttpd_tail_logs","arguments":{"kind":"error","lines":20}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"ai","domain":"ai.example.com","upstream":"http://127.0.0.1:3000","profile":"ai-chat","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":["*.example.com","example.com"],"challenge":"dns-01","dns_provider_id":"dp_1","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"litehttpd_update_defense","arguments":{"site":"demo","preset":"ai-strict","dry_run":true}}}`,
	)
	if len(lines) != 15 {
		t.Fatalf("expected 15 responses, got %d", len(lines))
	}

	toolsList := decodeObj(t, lines[1])["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 19 {
		t.Fatalf("write-mode tools/list count = %d, want 19", len(toolsList))
	}

	byID := make(map[int]map[string]any, len(lines))
	for _, line := range lines {
		obj := decodeObj(t, line)
		byID[int(obj["id"].(float64))] = obj
	}
	for id := 3; id <= 15; id++ {
		res, ok := byID[id]["result"].(map[string]any)
		if !ok || res["isError"] != false {
			t.Errorf("call id=%d failed: %#v", id, byID[id])
		}
	}
	certText := byID[14]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(certText, "preflight_only") || !strings.Contains(certText, `"dry_run":true`) {
		t.Errorf("unexpected issue_cert dry_run text: %s", certText)
	}
}

func TestInvalidParamsAndErrorsAndTruncationAndTimeout(t *testing.T) {
	fb := newFakeBackend()
	fb.doctorFn = func(_ context.Context) (any, error) {
		return map[string]any{"blob": strings.Repeat("x", MaxOutputBytes+1024)}, nil
	}
	fb.listSitesFn = func(_ context.Context) (any, error) {
		return nil, errors.New("boom\nline2")
	}
	fb.auditTLSFn = func(ctx context.Context, _ map[string]any) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	srv := NewServer(fb, Options{Version: "3.2.0", AllowWrite: true, ToolTimeout: 40 * time.Millisecond})

	lines := runSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"no_such_tool"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":[]}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"a","domain":"a.test","upstream":"http://127.0.0.1:1","dry_run":"yes"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"litehttpd_doctor"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"litehttpd_list_sites"}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"slow.example.com"}}}`,
	)

	byID := make(map[int]map[string]any, len(lines))
	for _, line := range lines {
		obj := decodeObj(t, line)
		byID[int(obj["id"].(float64))] = obj
	}

	for _, id := range []int{2, 3, 4, 5} {
		errObj, ok := byID[id]["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != -32602 {
			t.Errorf("id=%d want -32602, got %#v", id, byID[id])
		}
	}

	docText := byID[6]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if len(docText) > MaxOutputBytes || !strings.Contains(docText, "truncated") {
		t.Errorf("expected truncated doctor output <= %d bytes, got len=%d", MaxOutputBytes, len(docText))
	}

	sitesRes := byID[7]["result"].(map[string]any)
	if sitesRes["isError"] != true {
		t.Errorf("expected isError=true for backend error, got %#v", sitesRes)
	}
	errText := sitesRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(errText, "\n") {
		t.Errorf("error text should have control chars sanitized: %q", errText)
	}

	timeoutRes := byID[8]["result"].(map[string]any)
	timeoutText := timeoutRes["content"].([]any)[0].(map[string]any)["text"].(string)
	if timeoutRes["isError"] != true || !strings.Contains(timeoutText, "timed out") {
		t.Errorf("expected timeout tool error, got %#v", timeoutRes)
	}
}

func TestResourcesListAndRead(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Options{Version: "3.2.0"})

	lines := runSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"litehttpd://openapi.json"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"litehttpd://doctor"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"litehttpd://sites"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"litehttpd://missing"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{}}`,
	)
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses, got %d", len(lines))
	}

	list := decodeObj(t, lines[1])["result"].(map[string]any)["resources"].([]any)
	if len(list) != 3 {
		t.Fatalf("resources/list len = %d, want 3", len(list))
	}
	for _, idx := range []int{2, 3, 4} {
		contents := decodeObj(t, lines[idx])["result"].(map[string]any)["contents"].([]any)
		if len(contents) != 1 || contents[0].(map[string]any)["mimeType"] != "application/json" {
			t.Errorf("unexpected resource read[%d]: %#v", idx, contents)
		}
	}
	if code := int(decodeObj(t, lines[5])["error"].(map[string]any)["code"].(float64)); code != -32002 {
		t.Errorf("missing resource code = %d, want -32002", code)
	}
	if code := int(decodeObj(t, lines[6])["error"].(map[string]any)["code"].(float64)); code != -32602 {
		t.Errorf("empty resource uri code = %d, want -32602", code)
	}
}

func TestConcurrentFramingAndCancellationUnderRace(t *testing.T) {
	started := make(chan struct{})
	fb := newFakeBackend()
	fb.auditTLSFn = func(ctx context.Context, args map[string]any) (any, error) {
		if args["domain"] == "block.example.com" {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return map[string]any{"domain": args["domain"]}, nil
	}

	srv := NewServer(fb, Options{Version: "3.2.0", ToolTimeout: 5 * time.Second})
	pr, pw := io.Pipe()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(context.Background(), pr, &out)
	}()

	writeLine := func(s string) {
		if _, err := io.WriteString(pw, s+"\n"); err != nil {
			t.Errorf("pipe write failed: %v", err)
		}
	}

	writeLine(initLine(1, "2025-03-26"))
	writeLine(`{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"block.example.com"}}}`)
	<-started
	for i := 0; i < 7; i++ {
		writeLine(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"fast-%d.example.com"}}}`, 200+i, i))
	}
	writeLine(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":100}}`)
	_ = pw.Close()

	if err := <-done; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}

	rawLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(rawLines) != 9 {
		t.Fatalf("expected 9 complete lines (init + block + 7 fast), got %d", len(rawLines))
	}
	seen := make(map[int]map[string]any, len(rawLines))
	for _, line := range rawLines {
		obj := decodeObj(t, line)
		id := int(obj["id"].(float64))
		seen[id] = obj
	}
	canceledRes := seen[100]["result"].(map[string]any)
	if canceledRes["isError"] != true {
		t.Fatalf("expected canceled call id=100 to return isError=true, got %#v", canceledRes)
	}
	for i := 0; i < 7; i++ {
		res := seen[200+i]["result"].(map[string]any)
		if res["isError"] != false {
			t.Errorf("fast call id=%d failed: %#v", 200+i, res)
		}
	}
}

func TestMaxConcurrentBackpressureAndImmediateCancel(t *testing.T) {
	allStarted := make(chan string, maxConcurrentToolCalls)
	fb := newFakeBackend()
	fb.auditTLSFn = func(ctx context.Context, args map[string]any) (any, error) {
		allStarted <- args["domain"].(string)
		<-ctx.Done()
		return nil, ctx.Err()
	}

	srv := NewServer(fb, Options{Version: "3.2.0", ToolTimeout: 10 * time.Second})
	pr, pw := io.Pipe()
	outr, outw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), pr, outw)
		_ = outw.Close()
		done <- err
	}()
	lr := newLineReader(outr)

	send := func(s string) {
		if _, err := io.WriteString(pw, s+"\n"); err != nil {
			t.Fatalf("pipe write failed: %v", err)
		}
	}
	readResp := func() map[string]any {
		t.Helper()
		ch := make(chan string, 1)
		go func() {
			if ln, err := lr.next(); err == nil {
				ch <- ln
			}
		}()
		select {
		case ln := <-ch:
			return decodeObj(t, ln)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for immediate MCP response")
			return nil
		}
	}

	send(initLine(1, "2025-03-26"))
	_ = readResp()

	for i := 1; i <= maxConcurrentToolCalls; i++ {
		send(fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"slow-%d.example.com"}}}`, i, i))
	}
	for i := 0; i < maxConcurrentToolCalls; i++ {
		<-allStarted
	}

	// 9th concurrent call must fail immediately with -32000 without blocking the read loop.
	send(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"overflow.example.com"}}}`)
	busy := readResp()
	errObj, ok := busy["error"].(map[string]any)
	if !ok || int(errObj["code"].(float64)) != -32000 || !strings.Contains(errObj["message"].(string), "too many concurrent tool calls") {
		t.Fatalf("9th concurrent call = %#v, want -32000 too many concurrent tool calls", busy)
	}

	// Cancel call #1 immediately even though all 8 slots are occupied.
	send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	canceled := readResp()
	if int(canceled["id"].(float64)) != 1 || canceled["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected immediate cancellation of id=1, got %#v", canceled)
	}

	// Cancel remaining slow calls cleanly so Serve exits immediately.
	for i := 2; i <= maxConcurrentToolCalls; i++ {
		send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, i))
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}

func TestCancelableBatchDoesNotStarveNotifications(t *testing.T) {
	started := make(chan struct{})
	fb := newFakeBackend()
	fb.auditTLSFn = func(ctx context.Context, _ map[string]any) (any, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}

	srv := NewServer(fb, Options{Version: "3.2.0", ToolTimeout: 10 * time.Second})
	pr, pw := io.Pipe()
	outr, outw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := srv.Serve(context.Background(), pr, outw)
		_ = outw.Close()
		done <- err
	}()
	lr := newLineReader(outr)
	send := func(s string) {
		if _, err := io.WriteString(pw, s+"\n"); err != nil {
			t.Fatalf("pipe write failed: %v", err)
		}
	}

	send(initLine(1, "2025-03-26"))
	if _, err := lr.next(); err != nil {
		t.Fatalf("read init resp: %v", err)
	}
	send(`[{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"batch.example.com"}}}]`)
	<-started
	send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":50}}`)

	ch := make(chan string, 1)
	go func() {
		if ln, err := lr.next(); err == nil {
			ch <- ln
		}
	}()
	select {
	case ln := <-ch:
		var arr []map[string]any
		if err := json.Unmarshal([]byte(ln), &arr); err != nil || len(arr) != 1 {
			t.Fatalf("unexpected batch cancel response: %s (err=%v)", ln, err)
		}
		if arr[0]["result"].(map[string]any)["isError"] != true {
			t.Fatalf("expected canceled batch entry isError=true, got %#v", arr[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("batch cancellation did not complete promptly")
	}
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve() error = %v", err)
	}
}

func TestGenerationalInflightMapPreservesNewerCancel(t *testing.T) {
	srv := NewServer(newFakeBackend(), Options{})
	_, c1 := context.WithCancel(context.Background())
	_, c2 := context.WithCancel(context.Background())
	defer c1()
	defer c2()

	seq1, ok := srv.registerInflight("1", c1)
	if !ok {
		t.Fatal("expected first registerInflight to succeed")
	}
	if _, dupOK := srv.registerInflight("1", c2); dupOK {
		t.Fatal("expected duplicate active id to be rejected")
	}
	srv.mu.Lock()
	srv.inflightSeq++
	seq2 := srv.inflightSeq
	srv.inflight["1"] = inflightEntry{seq: seq2, cancel: c2}
	srv.mu.Unlock()

	// Stale seq1 cleanup must NOT delete newer seq2 entry.
	srv.unregisterInflight("1", seq1)
	srv.mu.Lock()
	cur, stillPresent := srv.inflight["1"]
	srv.mu.Unlock()
	if !stillPresent || cur.seq != seq2 {
		t.Fatalf("expected seq2=%d to remain registered, got present=%v entry=%+v", seq2, stillPresent, cur)
	}
	srv.unregisterInflight("1", seq2)
	srv.mu.Lock()
	_, afterCleanup := srv.inflight["1"]
	srv.mu.Unlock()
	if afterCleanup {
		t.Fatal("expected seq2 unregister to remove entry")
	}
}

func TestV33ExtendedArgsAndReadOnlyTools(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Options{Version: "3.3.0", AllowWrite: true})

	lines := runSequentialSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":["example.com"],"staging":true,"email":"ops@example.com","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"p","domain":"p.example.com","upstream":"http://127.0.0.1:8080","strip_prefix":"/api","routes":[{"path":"/api/","action":"proxy","strip_prefix":true}],"dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"example.com","check_ocsp":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"litehttpd_rtreport"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"litehttpd_health_status"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"litehttpd_list_snapshots"}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"litehttpd_diff_snapshot","arguments":{"id":"20261220T000000Z-deadbeef"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"litehttpd_list_alerts"}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"p","domain":"p.example.com","upstream":"http://127.0.0.1:8080","strip_prefix":"../bad"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"litehttpd_create_proxy","arguments":{"name":"p","domain":"p.example.com","upstream":"http://127.0.0.1:8080","routes":[{"path":"/api/","strip_prefix":"yes"}]}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"litehttpd_diff_snapshot","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"litehttpd_audit_tls","arguments":{"domain":"example.com","check_ocsp":"yes"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"litehttpd_issue_cert","arguments":{"domains":["example.com"],"staging":"yes"}}}`,
	)
	if len(lines) != 14 {
		t.Fatalf("expected 14 responses, got %d", len(lines))
	}
	byID := make(map[int]map[string]any, len(lines))
	for _, ln := range lines {
		obj := decodeObj(t, ln)
		byID[int(obj["id"].(float64))] = obj
	}
	for id := 2; id <= 9; id++ {
		res, ok := byID[id]["result"].(map[string]any)
		if !ok || res["isError"] != false {
			t.Errorf("id=%d expected success, got %#v", id, byID[id])
		}
	}
	for id := 10; id <= 14; id++ {
		errObj, ok := byID[id]["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != -32602 {
			t.Errorf("id=%d expected -32602, got %#v", id, byID[id])
		}
	}
	if fb.lastArgs["issue_cert"]["staging"] != true || fb.lastArgs["issue_cert"]["email"] != "ops@example.com" {
		t.Errorf("issue_cert args not forwarded: %#v", fb.lastArgs["issue_cert"])
	}
	if fb.lastArgs["create_proxy"]["strip_prefix"] != "/api" || fb.lastArgs["create_proxy"]["routes"] == nil {
		t.Errorf("create_proxy args not forwarded: %#v", fb.lastArgs["create_proxy"])
	}
	if fb.lastArgs["audit_tls"]["check_ocsp"] != true {
		t.Errorf("audit_tls check_ocsp not forwarded: %#v", fb.lastArgs["audit_tls"])
	}
	if fb.calls["rtreport"] != 1 || fb.calls["health_status"] != 1 || fb.calls["list_snapshots"] != 1 || fb.calls["diff_snapshot"] != 1 || fb.calls["list_alerts"] != 1 {
		t.Errorf("expected all 5 new read-only tools invoked once: %#v", fb.calls)
	}
}

func TestTruncateOutputUTF8Boundary(t *testing.T) {
	in := strings.Repeat("中", 20) // 60 bytes
	out, truncated := truncateOutput(in, 50)
	if !truncated {
		t.Fatal("expected truncation")
	}
	if len(out) > 50 {
		t.Fatalf("truncated len = %d, exceeds 50", len(out))
	}
}

func TestTailLogsAndTimeoutValidation(t *testing.T) {
	fb := newFakeBackend()
	srv := NewServer(fb, Options{Version: "3.3.0"})
	lines := runSequentialSession(t, srv,
		initLine(1, "2025-03-26"),
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"litehttpd_tail_logs","arguments":{"kind":"stderr","lines":10}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"litehttpd_tail_logs","arguments":{"kind":"admin"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"litehttpd_tail_logs","arguments":{"kind":"audit"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"litehttpd_probe_upstream","arguments":{"url":"http://127.0.0.1:8080","timeout_ms":50}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"litehttpd_test_ws","arguments":{"url":"ws://127.0.0.1:8080/ws","timeout_ms":99999}}}`,
	)
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses, got %d", len(lines))
	}
	byID := make(map[int]map[string]any, len(lines))
	for _, ln := range lines {
		obj := decodeObj(t, ln)
		byID[int(obj["id"].(float64))] = obj
	}
	if res, ok := byID[2]["result"].(map[string]any); !ok || res["isError"] != false {
		t.Fatalf("expected kind=stderr to succeed, got %#v", byID[2])
	}
	for id := 3; id <= 6; id++ {
		errObj, ok := byID[id]["error"].(map[string]any)
		if !ok || int(errObj["code"].(float64)) != -32602 {
			t.Errorf("id=%d expected -32602, got %#v", id, byID[id])
		}
	}
}
