package telemetry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestCollectorRingDownsamplingWrapAroundAndPersistence(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := NewCollector(Config{Store: st})

	baseTS := int64(1700000400) // aligned to 300s and 1800s boundary offset
	// Record 1: baseline
	p1 := c.RecordSample(baseTS, Sample{
		HasSHM: true,
		SHM: shm.Metrics{
			Available:             true,
			Generation:            1,
			StartedAt:             100,
			BCDeniedTotal:         50,
			RateLimitBlockedTotal: 20,
		},
		HasRT: true,
		RT: shm.RTReportSnapshot{
			Sampled:   true,
			BPSIn:     1000,
			SSLBPSIn:  500,
			BPSOut:    2000,
			SSLBPSOut: 250,
			PlainConn: 4,
			SSLConn:   6,
			GlobalReqRate: shm.RTReqRate{
				ReqPerSec:          20,
				TotReqs:            500,
				PubCacheHitsPerSec: 10,
				StaticHitsPerSec:   5,
			},
			ExtApps: []shm.RTExtApp{{WaitQDepth: 3}, {WaitQDepth: 9}},
		},
		System: shm.SystemStats{CPUPercent: 12.5, MemUsedPercent: 45.25},
	})
	if p1.DefenseBlockedDelta != 0 || p1.RPS != 20 || p1.CacheHitRate != 0.75 || p1.MaxWaitQ != 9 || p1.ActiveConn != 10 || p1.BPSIn != 1500 || p1.BPSOut != 2250 {
		t.Fatalf("unexpected first point: %+v", p1)
	}

	// Record 2: monotonic increase within same 5m bucket.
	p2 := c.RecordSample(baseTS+10, Sample{
		HasSHM: true,
		SHM: shm.Metrics{
			Available:              true,
			Generation:             1,
			StartedAt:              100,
			BCDeniedTotal:          65,
			RateLimitBlockedTotal:  25,
			BruteForceBlockedTotal: 10,
		},
		HasRT: true,
		RT: shm.RTReportSnapshot{
			GlobalReqRate: shm.RTReqRate{ReqPerSec: 30, TotReqs: 800, PubCacheHitsPerSec: 15},
		},
	})
	if p2.DefenseBlockedDelta != 30 || p2.RPS != 30 || p2.CacheHitRate != 0.5 {
		t.Fatalf("unexpected delta point: %+v", p2)
	}

	// Record 3: SHM & TOT_REQS restart wrap-around -> zero fake spikes!
	p3 := c.RecordSample(baseTS+310, Sample{
		HasSHM: true,
		SHM: shm.Metrics{
			Available:     true,
			Generation:    2,
			StartedAt:     200,
			BCDeniedTotal: 5,
		},
		HasRT: true,
		RT: shm.RTReportSnapshot{
			GlobalReqRate: shm.RTReqRate{ReqPerSec: 99, TotReqs: 10},
		},
	})
	if p3.DefenseBlockedDelta != 0 || p3.RPS != 0 {
		t.Fatalf("wrap-around produced fake spike: %+v", p3)
	}

	// Same generation SHM counter decrease must also clamp to 0.
	p4 := c.RecordSample(baseTS+1900, Sample{
		HasSHM: true,
		SHM:    shm.Metrics{Available: true, Generation: 2, StartedAt: 200, BCDeniedTotal: 2},
		HasRT:  true,
		RT:     shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 10, TotReqs: 20}},
	})
	if p4.DefenseBlockedDelta != 0 {
		t.Fatalf("expected 0 on counter regression, got %+v", p4)
	}

	if len(c.Series(Tier1h)) != 4 {
		t.Fatalf("expected 4 points in 1h, got %d", len(c.Series(Tier1h)))
	}
	if len(c.Series(Tier24h)) < 2 {
		t.Fatalf("expected >=2 buckets in 24h, got %d", len(c.Series(Tier24h)))
	}
	if len(c.Series(Tier7d)) < 1 {
		t.Fatalf("expected >=1 bucket in 7d, got %d", len(c.Series(Tier7d)))
	}

	// Fill all three rings to full capacity and verify telemetry_ts.json stays < 128 KiB and mode 0600.
	ts := baseTS + 10000
	for i := 0; i < 400; i++ {
		ts += 300
		c.RecordSample(ts, Sample{
			HasSHM: true,
			SHM:    shm.Metrics{Available: true, Generation: 2, StartedAt: 200, BCDeniedTotal: uint64(i * 10)},
			HasRT:  true,
			RT: shm.RTReportSnapshot{
				BPSIn: 12345678, BPSOut: 87654321, PlainConn: 42, SSLConn: 18,
				GlobalReqRate: shm.RTReqRate{ReqPerSec: 123.45, TotReqs: uint64(1000 + i*100), PubCacheHitsPerSec: 60.5},
				ExtApps:       []shm.RTExtApp{{WaitQDepth: uint64(i % 20)}},
			},
			System: shm.SystemStats{CPUPercent: 55.55, MemUsedPercent: 72.34},
		})
	}
	if serr := c.Save(); serr != nil {
		t.Fatalf("Save failed: %v", serr)
	}
	path := st.Path(stateFileName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perm, got %04o", info.Mode().Perm())
	}
	if info.Size() >= MaxPersistedBytes {
		t.Fatalf("telemetry_ts.json size %d >= %d", info.Size(), MaxPersistedBytes)
	}

	// Reload into a fresh Collector.
	reloaded := NewCollector(Config{Store: st})
	if len(reloaded.Series(Tier1h)) != Cap1h {
		t.Fatalf("expected %d reloaded 1h points, got %d", Cap1h, len(reloaded.Series(Tier1h)))
	}
	if len(reloaded.Series(Tier24h)) != Cap24h {
		t.Fatalf("expected %d reloaded 24h points, got %d", Cap24h, len(reloaded.Series(Tier24h)))
	}

	// Corrupt file degrades gracefully to empty tables.
	if err := os.WriteFile(filepath.Join(st.Dir(), stateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	degraded := NewCollector(Config{Store: st})
	if len(degraded.Series(Tier1h)) != 0 || len(degraded.Series(Tier24h)) != 0 || len(degraded.Series(Tier7d)) != 0 {
		t.Fatal("expected corrupt state to degrade to empty rings")
	}
}

func TestCollectorStartShutdownAndCallback(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	c := NewCollector(Config{
		Store:          st,
		SampleInterval: 20 * time.Millisecond,
		SaveInterval:   time.Hour,
		ReadRT: func(_ string) (shm.RTReportSnapshot, error) {
			return shm.RTReportSnapshot{Sampled: true, GlobalReqRate: shm.RTReqRate{ReqPerSec: 1.5, TotReqs: 10}}, nil
		},
		ReadSHM: func(_ string) (shm.Metrics, error) {
			return shm.Metrics{}, shm.ErrShmUnavailable
		},
		OnSample: func(_ Sample) { calls++ },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := c.Start(ctx)
	time.Sleep(65 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Collector.Start did not exit after cancel")
	}
	if calls == 0 {
		t.Fatal("expected OnSample to be invoked")
	}
	if _, err := os.Stat(st.Path(stateFileName)); err != nil {
		t.Fatalf("expected telemetry_ts.json saved on shutdown: %v", err)
	}
}

func TestRenderPrometheusEscapingAndLimits(t *testing.T) {
	// Label escaping and UTF-8-safe 128-byte truncation with stable hash suffix.
	raw := "a\\b\"c\nd" + strings.Repeat("中", 60)
	esc, trunc := EscapePromLabel(raw)
	if !trunc {
		t.Fatalf("expected truncation for oversized label")
	}
	if len(esc) > MaxPromLabelBytes {
		t.Fatalf("escaped label exceeded %d bytes: %d", MaxPromLabelBytes, len(esc))
	}
	if !strings.Contains(esc, `\\`) || !strings.Contains(esc, `\"`) || !strings.Contains(esc, `\n`) || !strings.Contains(esc, "~") {
		t.Fatalf("label escaping missing sequences or hash suffix: %q", esc)
	}
	escA, truncA := EscapePromLabel(strings.Repeat("x", 130) + "-a")
	escB, truncB := EscapePromLabel(strings.Repeat("x", 130) + "-b")
	if !truncA || !truncB || escA == escB {
		t.Fatalf("expected distinct truncated hash suffixes: A=%q B=%q", escA, escB)
	}

	// Exceed every cardinality cap.
	vhosts := make([]shm.RTReqRate, MaxPromVHosts+20)
	for i := range vhosts {
		vhosts[i] = shm.RTReqRate{VHost: fmt.Sprintf("vh-%d.example.com", i), ReqPerSec: float64(i)}
	}
	extApps := make([]shm.RTExtApp, MaxPromExtApps+20)
	for i := range extApps {
		extApps[i] = shm.RTExtApp{Type: "LSAPI", VHost: "vh", Name: fmt.Sprintf("php-%d", i), WaitQDepth: 2}
	}
	certs := make([]PromCert, MaxPromCerts+20)
	for i := range certs {
		certs[i] = PromCert{Domain: fmt.Sprintf("cert-%d.example.com", i), DaysRemaining: 30}
	}
	upstreams := make([]PromUpstream, MaxPromBackends+20)
	for i := range upstreams {
		upstreams[i] = PromUpstream{Site: "s", Backend: fmt.Sprintf("b-%d", i), Healthy: i%2 == 0, LatencyMs: 12.3}
	}

	out := string(RenderPrometheus(PromInput{
		SHM: &shm.Metrics{
			Available:         true,
			RequestsTotal:     42,
			HasCL6:            true,
			HasCL7:            true,
			HasCL8:            true,
			HasCL9:            true,
			PolicyEpoch:       9,
			HasCL10:           true,
			EdgeAuthPass:      88,
			EdgeAuthDeny:      14,
			EdgeAuthRateLimit: 3,
		},
		System: &shm.SystemStats{OLSRunning: true, OLSWorkers: 2},
		RTReport: &shm.RTReportSnapshot{
			WorkerFiles:   2,
			GlobalReqRate: shm.RTReqRate{ReqPerSec: 12.5, TotReqs: 900},
			VHostRates:    vhosts,
			ExtApps:       extApps,
		},
		Certs:     certs,
		Upstreams: upstreams,
		Alerts:    PromAlerts{SentTotal: 5, DroppedTotal: 1},
	}))

	if len(out) > MaxPromOutputBytes {
		t.Fatalf("output size %d exceeded 1 MiB", len(out))
	}
	for _, want := range []string{
		"litehttpd_shm_requests_total 42",
		"litehttpd_shm_policy_epoch 9",
		"litehttpd_edge_auth_pass_total 88",
		"litehttpd_edge_auth_deny_total 14",
		"litehttpd_edge_auth_ratelimit_total 3",
		"litehttpd_ols_running 1",
		"litehttpd_ols_workers 2",
		"litehttpd_ols_req_per_sec 12.5",
		"litehttpd_alerts_sent_total 5",
		"litehttpd_alerts_dropped_total 1",
		"litehttpd_metrics_truncated 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing metric line %q", want)
		}
	}

	// Pre-CL10 snapshot must NOT emit Edge Auth metrics.
	preCL10Out := string(RenderPrometheus(PromInput{
		SHM: &shm.Metrics{
			Available:    true,
			HasCL10:      false,
			EdgeAuthPass: 99,
		},
	}))
	for _, unwanted := range []string{
		"litehttpd_edge_auth_pass_total",
		"litehttpd_edge_auth_deny_total",
		"litehttpd_edge_auth_ratelimit_total",
	} {
		if strings.Contains(preCL10Out, unwanted) {
			t.Fatalf("pre-CL10 Prometheus output must not emit %q", unwanted)
		}
	}
	if got := strings.Count(out, "litehttpd_vhost_req_per_sec{"); got != MaxPromVHosts {
		t.Fatalf("expected %d vhost metrics, got %d", MaxPromVHosts, got)
	}
	if got := strings.Count(out, "litehttpd_extapp_waitq_depth{"); got != MaxPromExtApps {
		t.Fatalf("expected %d extapp metrics, got %d", MaxPromExtApps, got)
	}
	if got := strings.Count(out, "litehttpd_cert_days_remaining{"); got != MaxPromCerts {
		t.Fatalf("expected %d cert metrics, got %d", MaxPromCerts, got)
	}
	if got := strings.Count(out, "litehttpd_upstream_healthy{"); got != MaxPromBackends {
		t.Fatalf("expected %d upstream metrics, got %d", MaxPromBackends, got)
	}
	if strings.Contains(out, `uri=`) || strings.Contains(out, `client_ip=`) {
		t.Fatal("high-cardinality URI/client_ip label leaked into Prometheus output")
	}

	// Verify byte budget cap stays <= 1 MiB even under maximal labels.
	hugeName := strings.Repeat("x", 120)
	bigVHosts := make([]shm.RTReqRate, MaxPromVHosts)
	for i := range bigVHosts {
		bigVHosts[i] = shm.RTReqRate{VHost: fmt.Sprintf("%s-%d", hugeName, i)}
	}
	bigOut := RenderPrometheus(PromInput{RTReport: &shm.RTReportSnapshot{VHostRates: bigVHosts}})
	if len(bigOut) > MaxPromOutputBytes {
		t.Fatalf("max-label output exceeded 1 MiB: %d", len(bigOut))
	}

	// Duplicate label sets must be deduplicated and mark output truncated.
	dupOut := string(RenderPrometheus(PromInput{
		RTReport: &shm.RTReportSnapshot{
			VHostRates: []shm.RTReqRate{{VHost: "dup.example", ReqPerSec: 1}, {VHost: "dup.example", ReqPerSec: 2}},
		},
	}))
	if strings.Count(dupOut, "litehttpd_vhost_req_per_sec{") != 1 || !strings.Contains(dupOut, "litehttpd_metrics_truncated 1") {
		t.Fatalf("expected duplicate vhost deduplicated and truncated marker set:\n%s", dupOut)
	}
}

func TestCollectorPersistenceNoDuplicateBucketsSHMResetAndFiniteFloats(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := NewCollector(Config{Store: st})

	baseTS := int64(1700000400) // aligned to 300s & 1800s boundary
	// Record first half of 5m window with huge float that would overflow *10000 without clamp.
	pt1 := c.RecordSample(baseTS, Sample{
		HasSHM: true,
		SHM:    shm.Metrics{Available: true, Generation: 1, StartedAt: 10, BCDeniedTotal: 100},
		HasRT:  true,
		RT:     shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 1e308, TotReqs: 10}},
	})
	if pt1.RPS != maxTelemetryFloat {
		t.Fatalf("expected clamped finite RPS %v, got %v", maxTelemetryFloat, pt1.RPS)
	}
	if err := c.Save(); err != nil {
		t.Fatalf("Save with clamped float failed: %v", err)
	}

	// Reload mid-window and record second sample in SAME 5m window, then roll over.
	reloaded := NewCollector(Config{Store: st})
	reloaded.RecordSample(baseTS+20, Sample{
		HasSHM: true,
		SHM:    shm.Metrics{Available: true, Generation: 1, StartedAt: 10, BCDeniedTotal: 120},
		HasRT:  true,
		RT:     shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 10, TotReqs: 20}},
	})
	reloaded.RecordSample(baseTS+300, Sample{
		HasSHM: false, // collection failure must reset baseline!
		HasRT:  true,
		RT:     shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 5, TotReqs: 30}},
	})
	reloaded.RecordSample(baseTS+310, Sample{
		HasSHM: true, // recovery must re-baseline without fake defense spike!
		SHM:    shm.Metrics{Available: true, Generation: 1, StartedAt: 10, BCDeniedTotal: 900},
		HasRT:  true,
		RT:     shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 5, TotReqs: 40}},
	})
	if got := reloaded.Series(Tier1h)[len(reloaded.Series(Tier1h))-1].DefenseBlockedDelta; got != 0 {
		t.Fatalf("expected re-baseline delta 0 after SHM outage, got %d", got)
	}
	s24 := reloaded.Series(Tier24h)
	if len(s24) != 2 || s24[0].TS == s24[1].TS {
		t.Fatalf("expected 2 unique 5m buckets after restart merge, got %+v", s24)
	}
	if len(reloaded.Series(Tier7d)) != 1 {
		t.Fatalf("expected 1 merged 7d bucket preserved across restart, got %+v", reloaded.Series(Tier7d))
	}
}

func TestEscapePromLabelStripsAllControlBytes(t *testing.T) {
	raw := "a\x00b\tc\rd\x1be\x7ff\ng\\h\"i"
	esc, trunc := EscapePromLabel(raw)
	if trunc {
		t.Fatalf("unexpected truncation for short label: %q", esc)
	}
	want := `a b c d e f\ng\\h\"i`
	if esc != want {
		t.Fatalf("unexpected escaped label:\ngot:  %q\nwant: %q", esc, want)
	}
	for i := 0; i < len(esc); i++ {
		if esc[i] < 0x20 || esc[i] == 0x7f {
			t.Fatalf("raw control byte 0x%02x remained in escaped label %q", esc[i], esc)
		}
	}

	// Verify rendered Prometheus exposition output contains no raw control bytes inside labels.
	rendered := string(RenderPrometheus(PromInput{
		RTReport: &shm.RTReportSnapshot{
			VHostRates: []shm.RTReqRate{{VHost: "vh\x00\t\x1b\x7f.test", ReqPerSec: 1}},
		},
	}))
	for _, bad := range []string{"\x00", "\t", "\r", "\x1b", "\x7f"} {
		if strings.Contains(rendered, bad) {
			t.Fatalf("raw control character %q leaked into Prometheus output: %q", bad, rendered)
		}
	}
}
