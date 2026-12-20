package discover

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseProcNetTCP(t *testing.T) {
	v4Fixture := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000 100 0 0 10 0
   1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1002 1 0000 100 0 0 10 0
   2: 0100007F:0BB8 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 1003 1 0000 100 0 0 10 0
   3: 0100007F:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004 1 0000 100 0 0 10 0
   4: BAD:ENTRY
   5: 0100007F:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1005 1 0000 100 0 0 10 0
`
	socks, err := ParseProcNetTCP(strings.NewReader(v4Fixture), false)
	if err != nil {
		t.Fatalf("ParseProcNetTCP v4 error: %v", err)
	}
	if len(socks) != 3 {
		t.Fatalf("expected 3 listening v4 sockets, got %d: %+v", len(socks), socks)
	}
	if socks[0].Addr != "0.0.0.0" || socks[0].Port != 22 || socks[0].Inode != 1001 {
		t.Fatalf("unexpected socket[0]: %+v", socks[0])
	}
	if socks[1].Addr != "127.0.0.1" || socks[1].Port != 3000 || socks[1].Inode != 1002 {
		t.Fatalf("unexpected socket[1]: %+v", socks[1])
	}
	if socks[2].Addr != "127.0.0.1" || socks[2].Port != 11434 || socks[2].Inode != 1004 {
		t.Fatalf("unexpected socket[2]: %+v", socks[2])
	}

	v6Fixture := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 2001 1 0 100 0 0 10 0
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 2002 1 0 100 0 0 10 0
`
	v6Socks, err := ParseProcNetTCP(strings.NewReader(v6Fixture), true)
	if err != nil {
		t.Fatalf("ParseProcNetTCP v6 error: %v", err)
	}
	if len(v6Socks) != 2 {
		t.Fatalf("expected 2 listening v6 sockets, got %d", len(v6Socks))
	}
	if v6Socks[0].Addr != "::" || v6Socks[0].Port != 80 || !v6Socks[0].IPv6 {
		t.Fatalf("unexpected v6 socket[0]: %+v", v6Socks[0])
	}
	if v6Socks[1].Addr != "::1" || v6Socks[1].Port != 8080 {
		t.Fatalf("unexpected v6 socket[1]: %+v", v6Socks[1])
	}
}

func TestClassifyAndAggregate(t *testing.T) {
	sockets := []ProcSocket{
		{Addr: "127.0.0.1", Port: 3000, Inode: 10},
		{Addr: "::1", Port: 3000, IPv6: true, Inode: 11},
		{Addr: "127.0.0.1", Port: 11434, Inode: 12},
		{Addr: "127.0.0.1", Port: 5432, Inode: 13},
		{Addr: "0.0.0.0", Port: 22, Inode: 14},
		{Addr: "127.0.0.1", Port: 8000, Inode: 15},
		{Addr: "127.0.0.1", Port: 8080, Inode: 16},
		{Addr: "127.0.0.1", Port: 9999, Inode: 17},
		{Addr: "127.0.0.1", Port: 18080, Inode: 18},
		{Addr: "127.0.0.1", Port: 19000, Inode: 19},
		{Addr: "127.0.0.1", Port: 1234, Inode: 20},
		{Addr: "127.0.0.1", Port: 4000, Inode: 21},
		{Addr: "127.0.0.1", Port: 6379, Inode: 22},
		{Addr: "127.0.0.1", Port: 27017, Inode: 23},
		{Addr: "127.0.0.1", Port: 3306, Inode: 24},
		{Addr: "127.0.0.1", Port: 9200, Inode: 25},
		{Addr: "127.0.0.1", Port: 7080, Inode: 26},
		{Addr: "127.0.0.1", Port: 9080, Inode: 27},
		{Addr: "127.0.0.1", Port: 53, Inode: 28},
		{Addr: "127.0.0.1", Port: 25, Inode: 29},
	}
	inodes := map[uint64]procInfo{
		10: {pid: 100, comm: "node", cmdline: "node server.js"},
		11: {pid: 100, comm: "node", cmdline: "node server.js"},
		12: {pid: 101, comm: "ollama", cmdline: "ollama serve"},
		13: {pid: 102, comm: "postgres", cmdline: "postgres -D /data"},
		14: {pid: 103, comm: "sshd", cmdline: "sshd: /usr/sbin/sshd"},
		15: {pid: 104, comm: "python3", cmdline: "python3 -m vllm.entrypoints.openai.api_server"},
		16: {pid: 105, comm: "python3", cmdline: "open-webui serve"},
		17: {pid: 106, comm: "redis-server", cmdline: "redis-server"},
		18: {pid: 107, comm: "java", cmdline: "java -jar app.jar"},
		19: {pid: 108, comm: "bun", cmdline: "bun run start"},
		20: {pid: 109, comm: "lmstudio", cmdline: "lm studio server"},
		21: {pid: 110, comm: "", cmdline: ""},
	}
	published := map[int]string{3000: "app.example.com"}

	ports := aggregateAndClassify(sockets, inodes, published)
	byPort := make(map[int]DiscoveredPort, len(ports))
	for _, p := range ports {
		byPort[p.Port] = p
	}

	if len(byPort[3000].Addrs) != 2 || byPort[3000].PublishedSite != "app.example.com" || byPort[3000].Category != "app" || !byPort[3000].PublishRecommended {
		t.Fatalf("unexpected port 3000: %+v", byPort[3000])
	}
	if byPort[11434].Category != "ai" || !byPort[11434].NeedsAuthWarning || !byPort[11434].PublishRecommended {
		t.Fatalf("unexpected port 11434: %+v", byPort[11434])
	}
	if byPort[8000].Category != "ai" || byPort[8080].Category != "ai" || byPort[1234].Category != "ai" {
		t.Fatalf("expected AI classification for 8000/8080/1234: %+v %+v %+v", byPort[8000], byPort[8080], byPort[1234])
	}
	for _, dbPort := range []int{3306, 5432, 6379, 9200, 9999, 27017} {
		if byPort[dbPort].Category != "database" || byPort[dbPort].PublishRecommended {
			t.Fatalf("expected database non-recommended for %d: %+v", dbPort, byPort[dbPort])
		}
	}
	for _, sysPort := range []int{22, 25, 53, 7080, 9080} {
		if byPort[sysPort].Category != "system" || byPort[sysPort].PublishRecommended {
			t.Fatalf("expected system for %d: %+v", sysPort, byPort[sysPort])
		}
	}
	if byPort[18080].Label != "Java App" || byPort[19000].Label != "Bun" || byPort[4000].Label != "HTTP Service :4000" {
		t.Fatalf("unexpected app labels: 18080=%q 19000=%q 4000=%q", byPort[18080].Label, byPort[19000].Label, byPort[4000].Label)
	}
}

func TestDiscoverPortsLiveAndMockProc(t *testing.T) {
	// Live smoke test against host /proc (must never fail even when unprivileged).
	if _, err := DiscoverPorts(context.Background(), map[int]string{}); err != nil {
		t.Fatalf("DiscoverPorts live error: %v", err)
	}

	// Mock proc filesystem test including fd -> socket inode resolution.
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "42", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcp := "  sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n" +
		"   0: 0100007F:0BB8 00000000:0000 0A 00:00 00:00 00 1000 0 7777 1 0 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(tmp, "net", "tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "42", "comm"), []byte("myapp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "42", "cmdline"), []byte("myapp\x00--port\x003000"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[7777]", filepath.Join(tmp, "42", "fd", "3")); err != nil {
		t.Fatal(err)
	}

	ports, err := discoverPortsFromProc(context.Background(), tmp, map[int]string{3000: "site.local"})
	if err != nil {
		t.Fatalf("discoverPortsFromProc error: %v", err)
	}
	if len(ports) != 1 || ports[0].PID != 42 || ports[0].Process != "myapp" || ports[0].Cmdline != "myapp --port 3000" || ports[0].PublishedSite != "site.local" {
		t.Fatalf("unexpected mock discovery result: %+v", ports)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := discoverPortsFromProc(ctx, tmp, nil); err == nil {
		t.Fatal("expected canceled context error")
	}

	// Both net/tcp and net/tcp6 missing must return an explicit error.
	emptyProc := t.TempDir()
	if _, err := discoverPortsFromProc(context.Background(), emptyProc, nil); err == nil {
		t.Fatal("expected error when both net/tcp and net/tcp6 fail")
	}
}

func TestRedactCmdline(t *testing.T) {
	got := redactCmdline("app --password supersecret --token=tok123 --secret mysec --api-key k99 --auth bear --db-pwd pwd123 -password shortpw -p=flagpw --port 3000 -p 8080")
	for _, secret := range []string{"supersecret", "tok123", "mysec", "k99", "bear", "pwd123", "shortpw", "flagpw"} {
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in redacted cmdline: %q", secret, got)
		}
	}
	if !strings.Contains(got, "--port 3000") || !strings.Contains(got, "-p 8080") {
		t.Fatalf("expected non-secret flags preserved: %q", got)
	}
	gotEnv := redactCmdline("app DB_PASSWORD=pw OPENAI_API_KEY=sk-live MY_CRED_DATA=cred1 AWS_ACCESS_KEY_ID=AKIA123")
	for _, secret := range []string{"=pw", "sk-live", "cred1", "AKIA123"} {
		if strings.Contains(gotEnv, secret) {
			t.Fatalf("env secret %q leaked in redacted cmdline: %q", secret, gotEnv)
		}
	}
	gotURL := redactCmdline("app postgres://user:pgpass@127.0.0.1:5432/db redis://:redispass@127.0.0.1:6379/0 --dsn=mysql://root:mypw@db/app")
	for _, secret := range []string{"pgpass", "redispass", "mypw"} {
		if strings.Contains(gotURL, secret) {
			t.Fatalf("url secret %q leaked in redacted cmdline: %q", secret, gotURL)
		}
	}
	if !strings.Contains(gotURL, "postgres://***@127.0.0.1:5432/db") ||
		!strings.Contains(gotURL, "redis://***@127.0.0.1:6379/0") ||
		!strings.Contains(gotURL, "--dsn=mysql://***@db/app") {
		t.Fatalf("expected redacted URL credentials in cmdline: %q", gotURL)
	}
	longCmd := "node " + strings.Repeat("a", 400)
	trunc := redactCmdline(longCmd)
	if len(trunc) != maxCmdlineLen || !strings.HasSuffix(trunc, "...") {
		t.Fatalf("expected cmdline truncated to %d chars with '...', got len=%d", maxCmdlineLen, len(trunc))
	}
}

func TestProcStartTimeReuseGuard(t *testing.T) {
	if !procStartTimeMatches(0, false, 0, false) {
		t.Fatal("expected absent stat on both sides to be allowed")
	}
	if !procStartTimeMatches(100, true, 100, true) {
		t.Fatal("expected matching start times to pass")
	}
	if procStartTimeMatches(100, true, 200, true) {
		t.Fatal("expected mismatched start times to fail")
	}
	if procStartTimeMatches(100, true, 0, false) {
		t.Fatal("expected disappearing stat to fail")
	}
	if procStartTimeMatches(0, false, 200, true) {
		t.Fatal("expected appearing stat to fail")
	}

	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "77", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	tcp := "  sl local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n" +
		"   0: 0100007F:0FA0 00000000:0000 0A 00:00 00:00 00 1000 0 8888 1 0 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(tmp, "net", "tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	stat := "77 (svc) S 1 77 77 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55555 0 0\n"
	if err := os.WriteFile(filepath.Join(tmp, "77", "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "77", "comm"), []byte("svc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "77", "cmdline"), []byte("svc\x00--port\x004000"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "77", "cgroup"), []byte("0::/system.slice/svc.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[8888]", filepath.Join(tmp, "77", "fd", "3")); err != nil {
		t.Fatal(err)
	}

	ports, err := discoverPortsFromProc(context.Background(), tmp, nil)
	if err != nil {
		t.Fatalf("discoverPortsFromProc with stat error: %v", err)
	}
	if len(ports) != 1 || ports[0].PID != 77 || ports[0].SystemdUnit != "svc.service" {
		t.Fatalf("unexpected mock discovery with matching stat: %+v", ports)
	}
}

func TestDetectCapabilitiesTiers(t *testing.T) {
	tmp := t.TempDir()
	mod := filepath.Join(tmp, "litehttpd_htaccess.so")
	audit := filepath.Join(tmp, "litehttpd-audit")
	explain := filepath.Join(tmp, "litehttpd-explain")
	fw := filepath.Join(tmp, "fw.sock")
	shm := filepath.Join(tmp, "lhtm_metrics")
	ver := filepath.Join(tmp, "VERSION")
	for _, p := range []string{mod, audit, explain, fw, shm} {
		if err := os.WriteFile(p, []byte("ok"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(ver, []byte("1.9.6-litehttpd\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	full := DetectCapabilities(CapabilityProbeOpts{
		OLSRoot:       tmp,
		ModulePaths:   []string{mod},
		AuditPaths:    []string{audit},
		ExplainPaths:  []string{explain},
		FirewalldSock: fw,
		SHMPath:       shm,
	})
	if full.Engine != "litehttpd-full" || !full.ModuleLoaded || !full.HasZstdStatic || !full.HasPQC || !full.HasFirewalld || !full.HasAuditCLI || !full.HasExplainCLI || !full.HasSHMCL9 {
		t.Fatalf("unexpected full capabilities: %+v", full)
	}
	if full.Proxy.GRPC != "unverified" || !full.Proxy.SSEZeroBuffer || full.Proxy.WSSBackend {
		t.Fatalf("unexpected proxy matrix: %+v", full.Proxy)
	}

	falseVal := false
	thin := DetectCapabilities(CapabilityProbeOpts{
		OLSRoot:       tmp,
		ModulePaths:   []string{mod},
		AuditPaths:    []string{filepath.Join(tmp, "missing-audit")},
		ExplainPaths:  []string{filepath.Join(tmp, "missing-explain")},
		FirewalldSock: filepath.Join(tmp, "missing-fw"),
		SHMPath:       filepath.Join(tmp, "missing-shm"),
		VersionText:   "1.9.6",
		HasZstdHint:   &falseVal,
		HasPQCHint:    &falseVal,
	})
	if thin.Engine != "litehttpd-thin" || thin.HasFirewalld || thin.HasSHMCL9 {
		t.Fatalf("unexpected thin capabilities: %+v", thin)
	}

	stock := DetectCapabilities(CapabilityProbeOpts{
		OLSRoot:       tmp,
		ModulePaths:   []string{filepath.Join(tmp, "missing.so")},
		AuditPaths:    []string{filepath.Join(tmp, "missing-audit")},
		ExplainPaths:  []string{filepath.Join(tmp, "missing-explain")},
		FirewalldSock: filepath.Join(tmp, "missing-fw"),
		SHMPath:       filepath.Join(tmp, "missing-shm"),
		VersionText:   "1.9.6",
	})
	if stock.Engine != "stock-ols" || stock.ModuleLoaded || stock.HasZstdStatic || stock.HasPQC {
		t.Fatalf("unexpected stock capabilities: %+v", stock)
	}
}
