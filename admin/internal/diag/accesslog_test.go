package diag

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveAccessLogPath(t *testing.T) {
	olsRoot := t.TempDir()
	siteRoot := t.TempDir()
	for _, d := range []string{
		filepath.Join(olsRoot, "conf", "vhosts", "app"),
		filepath.Join(olsRoot, "conf", "vhosts", "piped"),
		filepath.Join(olsRoot, "conf", "vhosts", "escape"),
		filepath.Join(olsRoot, "conf", "vhosts", "sym"),
		filepath.Join(olsRoot, "logs"),
		filepath.Join(siteRoot, "logs"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	httpdConf := fmt.Sprintf(`
accesslog $SERVER_ROOT/logs/access.log {
  useServer 0
}
virtualhost app {
  vhRoot %s
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
virtualhost piped {
  vhRoot %s
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
virtualhost escape {
  vhRoot %s
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
virtualhost sym {
  vhRoot %s
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
`, siteRoot, siteRoot, siteRoot, siteRoot)
	if err := os.WriteFile(filepath.Join(olsRoot, "conf", "httpd_config.conf"), []byte(httpdConf), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(olsRoot, "conf", "vhosts", "app", "vhconf.conf"),
		[]byte("accesslog $VH_ROOT/logs/app.log {\n  logFormat combined\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(olsRoot, "conf", "vhosts", "piped", "vhconf.conf"),
		[]byte("accesslog |/usr/bin/logger {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(olsRoot, "conf", "vhosts", "escape", "vhconf.conf"),
		[]byte("accesslog /etc/passwd {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(t.TempDir(), "outside.log")
	_ = os.WriteFile(symTarget, []byte("x"), 0o600)
	_ = os.Symlink(symTarget, filepath.Join(siteRoot, "logs", "sym.log"))
	if err := os.WriteFile(filepath.Join(olsRoot, "conf", "vhosts", "sym", "vhconf.conf"),
		[]byte("accesslog $VH_ROOT/logs/sym.log {\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Global access log.
	base, rel, err := ResolveAccessLogPath(olsRoot, "")
	if err != nil || base != filepath.Join(olsRoot, "logs") || rel != "access.log" {
		t.Fatalf("unexpected global resolution: base=%q rel=%q err=%v", base, rel, err)
	}
	// Managed site custom access log.
	base, rel, err = ResolveAccessLogPath(olsRoot, "app")
	if err != nil || base != filepath.Join(siteRoot, "logs") || rel != "app.log" {
		t.Fatalf("unexpected app resolution: base=%q rel=%q err=%v", base, rel, err)
	}
	// Piped log rejected.
	if _, _, err := ResolveAccessLogPath(olsRoot, "piped"); !errors.Is(err, ErrPipedLogRejected) {
		t.Fatalf("expected ErrPipedLogRejected, got %v", err)
	}
	// Escape rejected.
	if _, _, err := ResolveAccessLogPath(olsRoot, "escape"); !errors.Is(err, ErrAccessLogOutsideRoot) {
		t.Fatalf("expected ErrAccessLogOutsideRoot, got %v", err)
	}
	// Symlink target rejected.
	if _, _, err := ResolveAccessLogPath(olsRoot, "sym"); !errors.Is(err, ErrAccessLogOutsideRoot) {
		t.Fatalf("expected symlink rejected with ErrAccessLogOutsideRoot, got %v", err)
	}
}

func TestParseAccessLogLineAndRedaction(t *testing.T) {
	line := `203.0.113.7 - - [20/Dec/2026:12:34:56 +0000] "GET /login?token=supersecret123&next=/home HTTP/1.1" 302 512 "https://ref.example/cb?api_key=refkey" "curl/8.0 Authorization: Bearer uatoken"`
	ev := ParseAccessLogLine(line, true)
	if ev.ClientIP != "203.0.113.7" || ev.Method != "GET" || ev.Path != "/login" || ev.Status != 302 || ev.Bytes != 512 {
		t.Fatalf("unexpected parsed event: %+v", ev)
	}
	for _, secret := range []string{"supersecret123", "refkey", "uatoken"} {
		if strings.Contains(ev.Raw, secret) || strings.Contains(ev.Path, secret) || strings.Contains(ev.UserAgent, secret) {
			t.Fatalf("secret %q leaked: %+v", secret, ev)
		}
	}
	// Common format (no referer/UA).
	common := `198.51.100.2 - alice [20/Dec/2026:12:35:00 +0000] "POST /api/items HTTP/1.1" 201 -`
	ev2 := ParseAccessLogLine(common, true)
	if ev2.ClientIP != "198.51.100.2" || ev2.Method != "POST" || ev2.Path != "/api/items" || ev2.Status != 201 || ev2.Bytes != 0 {
		t.Fatalf("unexpected common log event: %+v", ev2)
	}
}

func TestAccessLogStreamerLimitsRotationAndTopIPs(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	streamer := NewAccessLogStreamer(5 * time.Minute)

	// Per-principal limit (max 2) and global limit (max 8).
	var cancels []context.CancelFunc
	defer func() {
		for _, c := range cancels {
			c()
		}
	}()
	for p := 0; p < 4; p++ {
		for j := 0; j < MaxAccessLogStreamsPerPrincipal; j++ {
			ctx, cancel := context.WithCancel(context.Background())
			cancels = append(cancels, cancel)
			if _, _, err := streamer.Subscribe(ctx, StreamOptions{
				BaseRoot:     dir,
				RelPath:      "access.log",
				PrincipalKey: fmt.Sprintf("user-%d", p),
				PollInterval: 20 * time.Millisecond,
			}); err != nil {
				t.Fatalf("subscribe p=%d j=%d failed: %v", p, j, err)
			}
		}
		if p == 0 {
			if _, _, err := streamer.Subscribe(context.Background(), StreamOptions{
				BaseRoot:     dir,
				RelPath:      "access.log",
				PrincipalKey: "user-0",
			}); !errors.Is(err, ErrTooManyStreams) {
				t.Fatalf("expected per-principal ErrTooManyStreams, got %v", err)
			}
		}
	}
	if _, _, err := streamer.Subscribe(context.Background(), StreamOptions{
		BaseRoot:     dir,
		RelPath:      "access.log",
		PrincipalKey: "user-new",
	}); !errors.Is(err, ErrTooManyStreams) {
		t.Fatalf("expected global ErrTooManyStreams, got %v", err)
	}
	for _, c := range cancels {
		c()
	}
	cancels = nil
	deadline := time.Now().Add(2 * time.Second)
	for streamer.Stats().ActiveStreams != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if streamer.Stats().ActiveStreams != 0 {
		t.Fatalf("expected 0 active streams, got %d", streamer.Stats().ActiveStreams)
	}

	// Test live tail + query stripping + logrotate (inode rename) + copytruncate.
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	evCh, errCh, err := streamer.Subscribe(ctx, StreamOptions{
		BaseRoot:     dir,
		RelPath:      "access.log",
		PrincipalKey: "tailer",
		PollInterval: 20 * time.Millisecond,
		Ready:        ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-ready

	appendLine := func(line string) {
		f, oerr := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if oerr != nil {
			t.Fatal(oerr)
		}
		_, _ = f.WriteString(line + "\n")
		_ = f.Close()
	}

	appendLine(`1.2.3.4 - - [20/Dec/2026:12:00:00 +0000] "GET /a?secret=x HTTP/1.1" 200 10 "-" "UA"`)
	ev1 := <-evCh
	if ev1.Path != "/a" || strings.Contains(ev1.Raw, "secret=x") || ev1.Status != 200 {
		t.Fatalf("unexpected tailed event: %+v", ev1)
	}

	// Rotate via rename + recreate new inode.
	_ = os.Rename(logPath, logPath+".1")
	if werr := os.WriteFile(logPath, []byte(`5.6.7.8 - - [20/Dec/2026:12:00:01 +0000] "GET /rot HTTP/1.1" 404 0 "-" "UA"`+"\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	ev2 := <-evCh
	if ev2.Path != "/rot" || ev2.Status != 404 {
		t.Fatalf("logrotate tail failed: %+v", ev2)
	}

	// Copytruncate rotation.
	if werr := os.WriteFile(logPath, []byte(`9.9.9.9 - - [20/Dec/2026:12:00:02 +0000] "GET /tr HTTP/1.1" 500 5 "-" "UA"`+"\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	ev3 := <-evCh
	if ev3.Path != "/tr" || ev3.Status != 500 {
		t.Fatalf("copytruncate tail failed: %+v", ev3)
	}
	cancel()
	select {
	case e := <-errCh:
		if e != nil {
			t.Fatalf("unexpected stream err: %v", e)
		}
	case <-time.After(time.Second):
	}

	// Slow client disconnect.
	slowReady := make(chan struct{})
	slowCtx, slowCancel := context.WithCancel(context.Background())
	defer slowCancel()
	startEnd := true
	_, slowErrCh, err := streamer.Subscribe(slowCtx, StreamOptions{
		BaseRoot:     dir,
		RelPath:      "access.log",
		PrincipalKey: "slow",
		BufferSize:   1,
		RatePerSec:   50,
		PollInterval: 20 * time.Millisecond,
		StartFromEnd: &startEnd,
		Ready:        slowReady,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-slowReady
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		_, _ = fmt.Fprintf(f, `1.1.1.1 - - [20/Dec/2026:12:01:00 +0000] "GET /s%d HTTP/1.1" 200 1 "-" "UA"`+"\n", i)
	}
	_ = f.Close()
	select {
	case serr := <-slowErrCh:
		if !errors.Is(serr, ErrSlowClient) {
			t.Fatalf("expected ErrSlowClient, got %v", serr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow client was not disconnected")
	}

	// Bounded TopIPs: insert 300 distinct IPs -> capped at 256 + "_other".
	ipStreamer := NewAccessLogStreamer(5 * time.Minute)
	for i := 0; i < 300; i++ {
		ipStreamer.RecordEvent(AccessLogEvent{ClientIP: fmt.Sprintf("10.0.%d.%d", i/256, i%256), Status: 200})
	}
	stats := ipStreamer.Stats()
	if stats.StatusBuckets.S2xx != 300 {
		t.Fatalf("expected 300 2xx, got %+v", stats.StatusBuckets)
	}
	if len(stats.TopIPs) != MaxTopIPKeys+1 {
		t.Fatalf("expected %d IP buckets (256 + _other), got %d", MaxTopIPKeys+1, len(stats.TopIPs))
	}
	var otherCount uint64
	for _, entry := range stats.TopIPs {
		if entry.IP == otherIPKey {
			otherCount = entry.Count
		}
	}
	if otherCount != 300-MaxTopIPKeys {
		t.Fatalf("expected _other=%d, got %d", 300-MaxTopIPKeys, otherCount)
	}
}

func TestAccessLogRedactBeforeTruncateAndUnclosedQuoteQuery(t *testing.T) {
	pad := strings.Repeat("a", MaxAccessLogLineBytes-20)
	longLine := `1.2.3.4 - - [20/Dec/2026:12:00:00 +0000] "GET /ok HTTP/1.1" 200 10 "-" "` + pad + ` {"token": "SUPERSECRETVALUE99999"}`
	ev := ParseAccessLogLine(longLine, true)
	if len(ev.Raw) > MaxAccessLogLineBytes {
		t.Fatalf("raw exceeded %d bytes: %d", MaxAccessLogLineBytes, len(ev.Raw))
	}
	if strings.Contains(ev.Raw, "SUPERSECRET") {
		t.Fatalf("secret spanning truncation boundary leaked: %q", ev.Raw[len(ev.Raw)-80:])
	}

	unclosed := `1.2.3.4 - - [20/Dec/2026:12:00:00 +0000] "GET /reset?token=leakedresetsecret123`
	ev2 := ParseAccessLogLine(unclosed, true)
	if strings.Contains(ev2.Raw, "leakedresetsecret123") || strings.Contains(ev2.Raw, "?token=") {
		t.Fatalf("unclosed-quote query string leaked: %q", ev2.Raw)
	}
}

func TestAccessLogRotateDrainIsolationAndExplicitCleanup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(logPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	streamer := NewAccessLogStreamer(5 * time.Minute)
	startEnd := true
	r1 := make(chan struct{})
	r2 := make(chan struct{})
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ev1Ch, _, stats1, cleanup1, err := streamer.SubscribeWithStats(ctx1, StreamOptions{
		BaseRoot: dir, RelPath: "access.log", PrincipalKey: "u1", PollInterval: 20 * time.Millisecond, StartFromEnd: &startEnd, Ready: r1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev2Ch, _, stats2, cleanup2, err := streamer.SubscribeWithStats(ctx1, StreamOptions{
		BaseRoot: dir, RelPath: "access.log", PrincipalKey: "u2", PollInterval: 20 * time.Millisecond, StartFromEnd: &startEnd, Ready: r2,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-r1
	<-r2

	oldF, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = oldF.WriteString(`10.1.1.1 - - [20/Dec/2026:12:00:00 +0000] "GET /before HTTP/1.1" 200 1 "-" "UA"` + "\n")
	// Rename old file, write one final line to old FD while path is absent, then recreate.
	if rerr := os.Rename(logPath, logPath+".1"); rerr != nil {
		t.Fatal(rerr)
	}
	_, _ = oldF.WriteString(`10.1.1.1 - - [20/Dec/2026:12:00:01 +0000] "GET /last-old-fd HTTP/1.1" 201 1 "-" "UA"` + "\n")
	_ = oldF.Close()
	if werr := os.WriteFile(logPath, []byte(`10.2.2.2 - - [20/Dec/2026:12:00:02 +0000] "GET /after HTTP/1.1" 404 1 "-" "UA"`+"\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}

	got1 := make([]string, 0, 3)
	got2 := make([]string, 0, 3)
	deadline := time.After(2 * time.Second)
	for len(got1) < 3 || len(got2) < 3 {
		select {
		case e := <-ev1Ch:
			got1 = append(got1, e.Path)
		case e := <-ev2Ch:
			got2 = append(got2, e.Path)
		case <-deadline:
			t.Fatalf("timed out waiting for rotated drain events: got1=%v got2=%v", got1, got2)
		}
	}
	if strings.Join(got1, ",") != "/before,/last-old-fd,/after" {
		t.Fatalf("old FD not drained cleanly on rotation: %v", got1)
	}
	// Independent per-stream stats MUST NOT double-count (each sees 2x 2xx and 1x 4xx).
	if s := stats1(); s.StatusBuckets.S2xx != 2 || s.StatusBuckets.S4xx != 1 {
		t.Fatalf("stats1 double-counted or wrong: %+v", s)
	}
	if s := stats2(); s.StatusBuckets.S2xx != 2 || s.StatusBuckets.S4xx != 1 {
		t.Fatalf("stats2 double-counted or wrong: %+v", s)
	}

	cleanup1()
	cleanup1() // idempotent
	cleanup2()
	if got := streamer.Stats().ActiveStreams; got != 0 {
		t.Fatalf("expected 0 active streams after explicit cleanup, got %d", got)
	}

	// Slow client goroutine exiting early must keep concurrency slot reserved until cleanup().
	slowReady := make(chan struct{})
	_, slowErrCh, _, slowCleanup, err := streamer.SubscribeWithStats(context.Background(), StreamOptions{
		BaseRoot: dir, RelPath: "access.log", PrincipalKey: "slow-managed", BufferSize: 1, PollInterval: 20 * time.Millisecond, StartFromEnd: &startEnd, Ready: slowReady,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-slowReady
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		_, _ = fmt.Fprintf(f, `1.1.1.1 - - [20/Dec/2026:12:01:00 +0000] "GET /ov%d HTTP/1.1" 200 1 "-" "UA"`+"\n", i)
	}
	_ = f.Close()
	if serr := <-slowErrCh; !errors.Is(serr, ErrSlowClient) {
		t.Fatalf("expected ErrSlowClient, got %v", serr)
	}
	if got := streamer.Stats().ActiveStreams; got != 1 {
		t.Fatalf("slot must remain held until explicit cleanup(), got active=%d", got)
	}
	slowCleanup()
	if got := streamer.Stats().ActiveStreams; got != 0 {
		t.Fatalf("expected slot released after slowCleanup(), got active=%d", got)
	}
}
