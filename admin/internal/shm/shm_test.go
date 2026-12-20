package shm

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func writeFakeSHM(t *testing.T, path string, flags uint32) {
	t.Helper()
	var buf [MetricsStructSize]byte
	binary.LittleEndian.PutUint32(buf[0:4], MetricsMagic)
	binary.LittleEndian.PutUint32(buf[4:8], MetricsVersion)
	binary.LittleEndian.PutUint32(buf[8:12], MetricsStructSize)
	binary.LittleEndian.PutUint32(buf[12:16], 7)
	binary.LittleEndian.PutUint64(buf[16:24], 1700000000)
	binary.LittleEndian.PutUint32(buf[24:28], flags)

	// CL1
	binary.LittleEndian.PutUint64(buf[64:72], 1234)
	// CL6
	binary.LittleEndian.PutUint64(buf[384:392], 55)
	// CL7
	binary.LittleEndian.PutUint64(buf[480:488], 99)
	// CL8
	binary.LittleEndian.PutUint64(buf[512:520], 42)
	// CL9
	if flags&FeatCL9 != 0 {
		binary.LittleEndian.PutUint64(buf[OffsetCL9PolicyEpoch:OffsetCL9PolicyEpoch+8], 10)
		binary.LittleEndian.PutUint64(buf[OffsetCL9DirPlanHits:OffsetCL9DirPlanHits+8], 777)
		binary.LittleEndian.PutUint64(buf[OffsetCL9StatCacheHits:OffsetCL9StatCacheHits+8], 333)
		binary.LittleEndian.PutUint64(buf[OffsetCL9StatCacheNeg:OffsetCL9StatCacheNeg+8], 11)
	}
	// CL10 (always populate non-zero bytes to prove pre-CL10 pages ignore them)
	binary.LittleEndian.PutUint64(buf[OffsetCL10EdgeAuthPass:OffsetCL10EdgeAuthPass+8], 123)
	binary.LittleEndian.PutUint64(buf[OffsetCL10EdgeAuthDeny:OffsetCL10EdgeAuthDeny+8], 45)
	binary.LittleEndian.PutUint64(buf[OffsetCL10EdgeAuthRateLimit:OffsetCL10EdgeAuthRateLimit+8], 6)
	if err := os.WriteFile(path, buf[:], 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadMetricsCL10CompatAndRegression(t *testing.T) {
	if FeatCL10 != (1 << 4) {
		t.Fatalf("expected FeatCL10 == 1<<4 to match include/htaccess_metrics.h, got %d", FeatCL10)
	}
	dir := t.TempDir()

	// Old page without FeatCL10 must report HasCL10=false and zeros.
	oldPath := filepath.Join(dir, "pre_cl10.shm")
	writeFakeSHM(t, oldPath, FeatCL6|FeatCL7|FeatCL8|FeatCL9)
	oldM, err := ReadMetrics(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	if oldM.HasCL10 || oldM.EdgeAuthPass != 0 || oldM.EdgeAuthDeny != 0 || oldM.EdgeAuthRateLimit != 0 {
		t.Fatalf("expected pre-CL10 page to ignore CL10 tail bytes, got %+v", oldM)
	}

	// New page with FeatCL10 must report exact CL10 counter values.
	newPath := filepath.Join(dir, "cl10.shm")
	writeFakeSHM(t, newPath, FeatCL6|FeatCL7|FeatCL8|FeatCL9|FeatCL10)
	newM, err := ReadMetrics(newPath)
	if err != nil {
		t.Fatal(err)
	}
	if !newM.HasCL10 || newM.EdgeAuthPass != 123 || newM.EdgeAuthDeny != 45 || newM.EdgeAuthRateLimit != 6 {
		t.Fatalf("unexpected CL10 metrics: %+v", newM)
	}

	// consistentSnapshot must detect CL10 counter regression.
	a, b := newM, newM
	a.EdgeAuthDeny = 50
	b.EdgeAuthDeny = 49
	if consistentSnapshot(a, b) {
		t.Fatal("expected consistentSnapshot to detect CL10 counter regression")
	}
}

func TestReadMetricsCL0ToCL9AndBumpEpoch(t *testing.T) {
	dir := t.TempDir()
	shmPath := filepath.Join(dir, "metrics.shm")
	writeFakeSHM(t, shmPath, FeatCL6|FeatCL7|FeatCL8|FeatCL9)

	m, err := ReadMetrics(shmPath)
	if err != nil {
		t.Fatal(err)
	}
	if m.Generation != 7 || m.RequestsTotal != 1234 || m.AuthCacheHitsTotal != 55 ||
		m.AIPolicyAllowedTotal != 99 || m.VerifiedBotRFC9421Total != 42 ||
		!m.HasCL9 || m.PolicyEpoch != 10 || m.DirPlanHitsTotal != 777 ||
		m.StatCacheHitsTotal != 333 || m.StatCacheNegHitsTotal != 11 {
		t.Fatalf("unexpected metrics snapshot: %+v", m)
	}

	// Concurrent atomic increments.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if _, berr := BumpPolicyEpoch(shmPath); berr != nil {
					t.Errorf("BumpPolicyEpoch failed: %v", berr)
				}
			}
		}()
	}
	wg.Wait()

	m2, err := ReadMetrics(shmPath)
	if err != nil {
		t.Fatal(err)
	}
	if m2.PolicyEpoch != 210 {
		t.Fatalf("expected epoch 210, got %d", m2.PolicyEpoch)
	}

	// Pre-CL9 page must refuse BumpPolicyEpoch.
	oldPath := filepath.Join(dir, "old.shm")
	writeFakeSHM(t, oldPath, FeatCL6|FeatCL7|FeatCL8)
	if _, err := BumpPolicyEpoch(oldPath); !errors.Is(err, ErrCL9Unsupported) {
		t.Fatalf("expected ErrCL9Unsupported, got %v", err)
	}

	// Symlink must be refused.
	link := filepath.Join(dir, "link.shm")
	if err := os.Symlink(shmPath, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMetrics(link); err == nil {
		t.Fatal("expected symlink refusal on ReadMetrics")
	}
	if _, err := BumpPolicyEpoch(link); err == nil {
		t.Fatal("expected symlink refusal on BumpPolicyEpoch")
	}

	// ProcCollector smoke test.
	pc := NewProcCollector()
	stats := pc.Collect()
	if stats.MemTotalBytes == 0 {
		t.Fatal("expected non-zero MemTotalBytes from /proc/meminfo")
	}

	// consistentSnapshot must reject regression on counters beyond the original 14.
	a := m
	b := m
	b.VerifiedBotReplayBlockedTotal = 1
	a.VerifiedBotReplayBlockedTotal = 2
	if consistentSnapshot(a, b) {
		t.Fatal("expected consistentSnapshot to detect CL8 counter regression")
	}
	a2 := m
	b2 := m
	b2.AIPolicyChallengedTotal = tornReadMaxDelta + 5
	if consistentSnapshot(a2, b2) {
		t.Fatal("expected consistentSnapshot to detect CL7 counter jump")
	}
	a3 := m
	b3 := m
	b3.PowIssuedTotal = 1
	a3.PowIssuedTotal = 2
	if consistentSnapshot(a3, b3) {
		t.Fatal("expected consistentSnapshot to detect CL3 counter regression")
	}
}
