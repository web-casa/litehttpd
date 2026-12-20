package shm

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadRTReportMultiWorkerAndSafety(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	worker1 := strings.Join([]string{
		"VERSION: LiteSpeed Web Server/Open/1.9.6",
		"UPTIME: 01:02:03",
		"BPS_IN: 100, BPS_OUT: 200, SSL_BPS_IN: 30, SSL_BPS_OUT: 40",
		"MAXCONN: 1000, MAXSSL_CONN: 500, PLAINCONN: 2, AVAILCONN: 998, IDLECONN: 1, SSLCONN: 3, AVAILSSL: 497",
		"REQ_RATE []: REQ_PROCESSING: 2, REQ_PER_SEC: 10.5, TOT_REQS: 100, PUB_CACHE_HITS_PER_SEC: 2.5, TOTAL_PUB_CACHE_HITS: 20, PRIVATE_CACHE_HITS_PER_SEC: 1.0, TOTAL_PRIVATE_CACHE_HITS: 5, STATIC_HITS_PER_SEC: 3.0, TOTAL_STATIC_HITS: 30",
		"REQ_RATE [alpha.example]: REQ_PROCESSING: 1, REQ_PER_SEC: 6.5, TOT_REQS: 60, PUB_CACHE_HITS_PER_SEC: 1.5, TOTAL_PUB_CACHE_HITS: 12, PRIVATE_CACHE_HITS_PER_SEC: 0.5, TOTAL_PRIVATE_CACHE_HITS: 2, STATIC_HITS_PER_SEC: 2.0, TOTAL_STATIC_HITS: 18",
		"REQ_RATE [beta.example]: REQ_PROCESSING: 1, REQ_PER_SEC: 4.0, TOT_REQS: 40, PUB_CACHE_HITS_PER_SEC: 1.0, TOTAL_PUB_CACHE_HITS: 8, PRIVATE_CACHE_HITS_PER_SEC: 0.5, TOTAL_PRIVATE_CACHE_HITS: 3, STATIC_HITS_PER_SEC: 1.0, TOTAL_STATIC_HITS: 12",
		"EXTAPP [LSAPI] [alpha.example] [lsphp82]: CMAXCONN: 35, EMAXCONN: 35, POOL_SIZE: 1, INUSE_CONN: 2, IDLE_CONN: 1, WAITQUE_DEPTH: 4, REQ_PER_SEC: 5.5, TOT_REQS: 50",
		"EXTAPP [Proxy] [beta.example] [app1]: CMAXCONN: 50, EMAXCONN: 50, POOL_SIZE: 2, INUSE_CONN: 3, IDLE_CONN: 2, WAITQ: 7, REQ_PER_SEC: 2.5, TOT_REQS: 25",
		"EOF",
	}, "\n") + "\n"

	worker2 := strings.Join([]string{
		"VERSION: LiteSpeed Web Server/Open/1.9.6",
		"UPTIME: 1 day, 02:03:04",
		"BPS_IN: 50, BPS_OUT: 60, SSL_BPS_IN: 10, SSL_BPS_OUT: 20",
		"MAXCONN: 1000, MAXSSL_CONN: 500, PLAINCONN: 4, AVAILCONN: 996, IDLECONN: 2, SSLCONN: 5, AVAILSSL: 495",
		"REQ_RATE []: REQ_PROCESSING: 1, REQ_PER_SEC: 4.25, TOT_REQS: 50, PUB_CACHE_HITS_PER_SEC: 0.5, TOTAL_PUB_CACHE_HITS: 7, PRIVATE_CACHE_HITS_PER_SEC: 0.25, TOTAL_PRIVATE_CACHE_HITS: 1, STATIC_HITS_PER_SEC: 1.25, TOTAL_STATIC_HITS: 9",
		"REQ_RATE [alpha.example]: REQ_PROCESSING: 1, REQ_PER_SEC: 4.25, TOT_REQS: 50, PUB_CACHE_HITS_PER_SEC: 0.5, TOTAL_PUB_CACHE_HITS: 7, PRIVATE_CACHE_HITS_PER_SEC: 0.25, TOTAL_PRIVATE_CACHE_HITS: 1, STATIC_HITS_PER_SEC: 1.25, TOTAL_STATIC_HITS: 9",
		"EXTAPP [LSAPI] [alpha.example] [lsphp82]: CMAXCONN: 35, EMAXCONN: 35, POOL_SIZE: 1, INUSE_CONN: 1, IDLE_CONN: 0, WAITQ: 3, REQ_PER_SEC: 3.0, TOT_REQS: 30",
		"EOF",
	}, "\n") + "\n"

	// Half-written file missing EOF must be discarded.
	incomplete := "VERSION: LiteSpeed\nBPS_IN: 99999\nREQ_RATE []: REQ_PER_SEC: 999.0, TOT_REQS: 99999\n"

	// Stale worker report (>30s old) must be ignored and counted in StaleFiles.
	stale := strings.Replace(worker2, "BPS_IN: 50", "BPS_IN: 77777", 1)

	writeFile := func(name, content string, mtime time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}

	writeFile(".rtreport", worker1, now)
	writeFile(".rtreport.2", worker2, now)
	writeFile(".rtreport.3", incomplete, now)
	writeFile(".rtreport.4", stale, now.Add(-45*time.Second))
	// Non-matching file must be ignored completely.
	writeFile(".rtreport.bak", stale, now)
	// Symlink to a valid file must be rejected.
	realTarget := filepath.Join(t.TempDir(), "real.rtreport")
	if err := os.WriteFile(realTarget, []byte(worker1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, filepath.Join(dir, ".rtreport.5")); err != nil {
		t.Fatal(err)
	}
	// FIFO must be rejected without blocking.
	if err := syscall.Mkfifo(filepath.Join(dir, ".rtreport.6"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Oversized file (> 1 MiB) must be rejected.
	oversized := strings.Repeat("A", int(MaxRTReportBytes)+10) + "\nEOF\n"
	writeFile(".rtreport.7", oversized, now)

	snap, err := readRTReportWithHooks(dir, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatalf("ReadRTReport failed: %v", err)
	}
	if !snap.Sampled {
		t.Fatal("expected Sampled=true")
	}
	if snap.WorkerFiles != 2 || snap.StaleFiles != 1 || snap.IncompleteFiles != 1 {
		t.Fatalf("unexpected file counts: worker=%d stale=%d incomplete=%d", snap.WorkerFiles, snap.StaleFiles, snap.IncompleteFiles)
	}
	if snap.Version != "LiteSpeed Web Server/Open/1.9.6" || snap.Uptime != "1 day, 02:03:04" {
		t.Fatalf("unexpected version/uptime: %q / %q", snap.Version, snap.Uptime)
	}
	if snap.BPSIn != 150 || snap.BPSOut != 260 || snap.SSLBPSIn != 40 || snap.SSLBPSOut != 60 {
		t.Fatalf("unexpected BPS sums: %+v", snap)
	}
	if snap.MaxConn != 2000 || snap.MaxSSLConn != 1000 || snap.PlainConn != 6 || snap.AvailConn != 1994 || snap.IdleConn != 3 || snap.SSLConn != 8 || snap.AvailSSL != 992 {
		t.Fatalf("unexpected conn sums: %+v", snap)
	}
	// GlobalReqRate MUST sum ONLY REQ_RATE [] lines (10.5+4.25=14.75, 100+50=150) and NEVER add vhost lines!
	if math.Abs(snap.GlobalReqRate.ReqPerSec-14.75) > 1e-9 || snap.GlobalReqRate.TotReqs != 150 ||
		snap.GlobalReqRate.ReqProcessing != 3 || math.Abs(snap.GlobalReqRate.PubCacheHitsPerSec-3.0) > 1e-9 ||
		snap.GlobalReqRate.TotalPubCacheHits != 27 || math.Abs(snap.GlobalReqRate.PrivateCacheHitsPerSec-1.25) > 1e-9 ||
		math.Abs(snap.GlobalReqRate.StaticHitsPerSec-4.25) > 1e-9 {
		t.Fatalf("unexpected GlobalReqRate (possible double-count?): %+v", snap.GlobalReqRate)
	}
	if len(snap.VHostRates) != 2 {
		t.Fatalf("expected 2 vhost rates, got %d: %+v", len(snap.VHostRates), snap.VHostRates)
	}
	if snap.VHostRates[0].VHost != "alpha.example" || math.Abs(snap.VHostRates[0].ReqPerSec-10.75) > 1e-9 || snap.VHostRates[0].TotReqs != 110 {
		t.Fatalf("unexpected alpha vhost rate: %+v", snap.VHostRates[0])
	}
	if snap.VHostRates[1].VHost != "beta.example" || math.Abs(snap.VHostRates[1].ReqPerSec-4.0) > 1e-9 {
		t.Fatalf("unexpected beta vhost rate: %+v", snap.VHostRates[1])
	}
	if len(snap.ExtApps) != 2 {
		t.Fatalf("expected 2 extapps, got %d: %+v", len(snap.ExtApps), snap.ExtApps)
	}
	// WAITQUE_DEPTH (4) + WAITQ (3) = 7 for lsphp82.
	lsphp := snap.ExtApps[0]
	if lsphp.Name != "lsphp82" || lsphp.WaitQDepth != 7 || lsphp.CMaxConn != 70 || lsphp.EMaxConn != 70 || lsphp.PoolSize != 2 || lsphp.InUseConn != 3 || lsphp.IdleConn != 1 || math.Abs(lsphp.ReqPerSec-8.5) > 1e-9 || lsphp.TotReqs != 80 {
		t.Fatalf("unexpected aggregated lsphp82 extapp: %+v", lsphp)
	}
	// WAITQ (7) for proxy app1.
	proxy := snap.ExtApps[1]
	if proxy.Name != "app1" || proxy.WaitQDepth != 7 {
		t.Fatalf("unexpected app1 extapp: %+v", proxy)
	}
}

func TestReadRTReportConsistencyRetry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	content := "VERSION: OLS\nBPS_IN: 10\nREQ_RATE []: REQ_PER_SEC: 1.0, TOT_REQS: 10\nEOF\n"
	p := filepath.Join(dir, ".rtreport")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, now, now)

	// Retry succeeds when modification happens only on first read attempt.
	calls := 0
	snap, err := readRTReportWithHooks(dir, func() time.Time { return now }, func(name string, attempt int) {
		calls++
		if attempt == 0 {
			updated := now.Add(1 * time.Second)
			_ = os.Chtimes(filepath.Join(dir, name), updated, updated)
		}
	})
	if err != nil || snap.WorkerFiles != 1 || snap.StaleFiles != 0 || calls != 2 {
		t.Fatalf("expected retry to succeed on attempt 2: snap=%+v err=%v calls=%d", snap, err, calls)
	}

	// Both attempts detect change -> marked stale and skipped.
	snap2, err := readRTReportWithHooks(dir, func() time.Time { return now }, func(name string, attempt int) {
		updated := now.Add(time.Duration(attempt+2) * time.Second)
		_ = os.Chtimes(filepath.Join(dir, name), updated, updated)
	})
	if err != nil || snap2.WorkerFiles != 0 || snap2.StaleFiles != 1 {
		t.Fatalf("expected persistent mutation to mark stale: snap=%+v err=%v", snap2, err)
	}
}

func TestReadRTReportCapsAndUnsafeDir(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	valid := "VERSION: OLS\nBPS_IN: 1\nEOF\n"
	for i := 0; i < MaxRTReportFiles+5; i++ {
		p := filepath.Join(dir, fmt.Sprintf(".rtreport.%d", i))
		if err := os.WriteFile(p, []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, now, now)
	}
	snap, err := readRTReportWithHooks(dir, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if snap.WorkerFiles != MaxRTReportFiles || !snap.TruncatedFiles {
		t.Fatalf("expected cap at %d with TruncatedFiles=true, got %d truncated=%v", MaxRTReportFiles, snap.WorkerFiles, snap.TruncatedFiles)
	}

	// World-writable directory must be rejected.
	wwDir := t.TempDir()
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRTReport(wwDir); !errors.Is(err, ErrRTReportUnavailable) {
		t.Fatalf("expected world-writable dir error, got %v", err)
	}

	// Symlink directory must be rejected.
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRTReport(linkDir); !errors.Is(err, ErrRTReportUnavailable) {
		t.Fatalf("expected symlink dir error, got %v", err)
	}

	// Giant floats (> 1e12) must be rejected to avoid +Inf JSON serialization failures.
	if _, err := parseRTFloat("1e13"); err == nil {
		t.Fatal("expected parseRTFloat to reject 1e13")
	}
	if _, err := parseRTFloat("1e307"); err == nil {
		t.Fatal("expected parseRTFloat to reject 1e307")
	}
	if v, err := parseRTFloat("1e12"); err != nil || v != 1e12 {
		t.Fatalf("expected parseRTFloat(1e12) accepted, got v=%v err=%v", v, err)
	}
}

func TestReadRTReportSHMFallbackWhenDefaultContainsSymlinks(t *testing.T) {
	// Emulate real OLS 1.9.6 layout where /tmp/lshttpd/.rtreport* are symlinks
	// pointing into /dev/shm/ols/status/.rtreport* regular files.
	shmDir := t.TempDir()
	now := time.Now().UTC()
	writeRT := func(name, tot string) {
		body := "VERSION: LiteSpeed Web Server/Open/1.9.6\nUPTIME: 00:01:00\n" +
			"REQ_RATE []: REQ_PROCESSING: 0, REQ_PER_SEC: 1.5, TOT_REQS: " + tot + "\nEOF\n"
		if err := os.WriteFile(filepath.Join(shmDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeRT(".rtreport", "10")
	writeRT(".rtreport.2", "15")

	// Empty dir simulates DefaultRTReportDir with no regular files -> falls back to shmDir.
	snap, err := readRTReportWithFallback("", []string{shmDir}, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatalf("expected fallback to succeed, got %v", err)
	}
	if snap.WorkerFiles != 2 || snap.GlobalReqRate.TotReqs != 25 || snap.Version != "LiteSpeed Web Server/Open/1.9.6" {
		t.Fatalf("unexpected fallback snapshot: %+v", snap)
	}
}
