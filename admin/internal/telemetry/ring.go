// Package telemetry maintains three-tier downsampled observability ring buffers
// persisted compactly to disk and renders bounded Prometheus 0.0.4 metrics.
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// Tier1h holds 360 samples at 10-second resolution (1 hour).
	Tier1h = "1h"
	// Tier24h holds 288 buckets at 5-minute resolution (24 hours).
	Tier24h = "24h"
	// Tier7d holds 336 buckets at 30-minute resolution (7 days).
	Tier7d = "7d"

	Cap1h  = 360
	Cap24h = 288
	Cap7d  = 336

	bucket5mSecs  int64 = 300
	bucket30mSecs int64 = 1800

	DefaultSampleInterval = 10 * time.Second
	DefaultSaveInterval   = 5 * time.Minute
	// MaxPersistedBytes enforces the < 128 KiB disk budget for telemetry_ts.json.
	MaxPersistedBytes = 128 * 1024
	stateFileName     = "telemetry_ts.json"
	persistedVersion  = 1
	maxTelemetryFloat = 1e12
	maxTelemetrySum   = 1e18
)

// Point represents a single telemetry time-series data point.
type Point struct {
	TS                  int64   `json:"ts"`
	RPS                 float64 `json:"rps"`
	CacheHitRate        float64 `json:"cache_hit_rate"`
	DefenseBlockedDelta uint64  `json:"defense_blocked_delta"`
	BPSIn               uint64  `json:"bps_in"`
	BPSOut              uint64  `json:"bps_out"`
	ActiveConn          uint64  `json:"active_conn"`
	CPUPercent          float64 `json:"cpu_percent"`
	MemPercent          float64 `json:"mem_percent"`
	MaxWaitQ            uint64  `json:"max_waitq"`
}

// Sample captures the full latest observation produced by a single collection pass.
type Sample struct {
	Point  Point
	SHM    shm.Metrics
	HasSHM bool
	RT     shm.RTReportSnapshot
	HasRT  bool
	System shm.SystemStats
}

// Config configures a telemetry Collector.
type Config struct {
	Store          *store.Store
	MetricsSHMPath string
	RTReportDir    string
	SampleInterval time.Duration
	SaveInterval   time.Duration
	Now            func() time.Time
	Proc           *shm.ProcCollector
	ReadRT         func(dir string) (shm.RTReportSnapshot, error)
	ReadSHM        func(path string) (shm.Metrics, error)
	OnSample       func(Sample)
}

type bucketAcc struct {
	bucketTS    int64
	count       uint64
	rpsSum      float64
	cacheHitSum float64
	blockedSum  uint64
	bpsInSum    uint64
	bpsOutSum   uint64
	activeSum   uint64
	cpuSum      float64
	memSum      float64
	maxWaitQ    uint64
}

func (a *bucketAcc) add(p Point) {
	a.count++
	a.rpsSum += p.RPS
	a.cacheHitSum += p.CacheHitRate
	a.blockedSum += p.DefenseBlockedDelta
	a.bpsInSum += p.BPSIn
	a.bpsOutSum += p.BPSOut
	a.activeSum += p.ActiveConn
	a.cpuSum += p.CPUPercent
	a.memSum += p.MemPercent
	if p.MaxWaitQ > a.maxWaitQ {
		a.maxWaitQ = p.MaxWaitQ
	}
}

func (a *bucketAcc) toPoint() Point {
	if a.count == 0 {
		return Point{TS: a.bucketTS}
	}
	f := float64(a.count)
	return Point{
		TS:                  a.bucketTS,
		RPS:                 round2(a.rpsSum / f),
		CacheHitRate:        round4(a.cacheHitSum / f),
		DefenseBlockedDelta: a.blockedSum,
		BPSIn:               a.bpsInSum / a.count,
		BPSOut:              a.bpsOutSum / a.count,
		ActiveConn:          a.activeSum / a.count,
		CPUPercent:          round2(a.cpuSum / f),
		MemPercent:          round2(a.memSum / f),
		MaxWaitQ:            a.maxWaitQ,
	}
}

// ringBuf is a fixed-capacity circular buffer of Point values.
type ringBuf struct {
	items []Point
	head  int
	len   int
	cap   int
}

func newRingBuf(capacity int) ringBuf {
	return ringBuf{
		items: make([]Point, capacity),
		cap:   capacity,
	}
}

func (r *ringBuf) push(p Point) {
	if r.cap <= 0 {
		return
	}
	if r.len < r.cap {
		idx := (r.head + r.len) % r.cap
		r.items[idx] = p
		r.len++
		return
	}
	r.items[r.head] = p
	r.head = (r.head + 1) % r.cap
}

func (r *ringBuf) pushOrReplaceTS(p Point) {
	if r.len > 0 {
		lastIdx := (r.head + r.len - 1) % r.cap
		if r.items[lastIdx].TS == p.TS {
			r.items[lastIdx] = p
			return
		}
	}
	r.push(p)
}

func (r *ringBuf) snapshot() []Point {
	if r.len == 0 {
		return []Point{}
	}
	out := make([]Point, r.len)
	for i := 0; i < r.len; i++ {
		out[i] = r.items[(r.head+i)%r.cap]
	}
	return out
}

func (r *ringBuf) load(pts []Point) {
	r.head = 0
	r.len = 0
	for _, p := range pts {
		r.push(p)
	}
}

// compactPoint encodes a Point as a 10-element JSON array to keep telemetry_ts.json
// strictly under 128 KiB even at full 360+288+336 capacity.
type compactPoint [10]float64

func toCompact(p Point) compactPoint {
	return compactPoint{
		float64(p.TS),
		round2(p.RPS),
		round4(p.CacheHitRate),
		float64(p.DefenseBlockedDelta),
		float64(p.BPSIn),
		float64(p.BPSOut),
		float64(p.ActiveConn),
		round2(p.CPUPercent),
		round2(p.MemPercent),
		float64(p.MaxWaitQ),
	}
}

func fromCompact(c compactPoint) Point {
	return Point{
		TS:                  int64(c[0]),
		RPS:                 sanitizeFloat(c[1]),
		CacheHitRate:        sanitizeFloat(c[2]),
		DefenseBlockedDelta: clampUint64(c[3]),
		BPSIn:               clampUint64(c[4]),
		BPSOut:              clampUint64(c[5]),
		ActiveConn:          clampUint64(c[6]),
		CPUPercent:          sanitizeFloat(c[7]),
		MemPercent:          sanitizeFloat(c[8]),
		MaxWaitQ:            clampUint64(c[9]),
	}
}

type persistedAcc struct {
	TS          int64   `json:"ts"`
	Count       uint64  `json:"c"`
	RPSSum      float64 `json:"rps"`
	CacheHitSum float64 `json:"ch"`
	BlockedSum  uint64  `json:"blk"`
	BPSInSum    uint64  `json:"bi"`
	BPSOutSum   uint64  `json:"bo"`
	ActiveSum   uint64  `json:"ac"`
	CPUSum      float64 `json:"cpu"`
	MemSum      float64 `json:"mem"`
	MaxWaitQ    uint64  `json:"wq"`
}

func toPersistedAcc(a bucketAcc) *persistedAcc {
	return &persistedAcc{
		TS:          a.bucketTS,
		Count:       a.count,
		RPSSum:      sanitizeFloatSum(a.rpsSum),
		CacheHitSum: sanitizeFloatSum(a.cacheHitSum),
		BlockedSum:  a.blockedSum,
		BPSInSum:    a.bpsInSum,
		BPSOutSum:   a.bpsOutSum,
		ActiveSum:   a.activeSum,
		CPUSum:      sanitizeFloatSum(a.cpuSum),
		MemSum:      sanitizeFloatSum(a.memSum),
		MaxWaitQ:    a.maxWaitQ,
	}
}

func fromPersistedAcc(p *persistedAcc) bucketAcc {
	if p == nil || p.Count == 0 {
		return bucketAcc{}
	}
	return bucketAcc{
		bucketTS:    p.TS,
		count:       p.Count,
		rpsSum:      sanitizeFloatSum(p.RPSSum),
		cacheHitSum: sanitizeFloatSum(p.CacheHitSum),
		blockedSum:  p.BlockedSum,
		bpsInSum:    p.BPSInSum,
		bpsOutSum:   p.BPSOutSum,
		activeSum:   p.ActiveSum,
		cpuSum:      sanitizeFloatSum(p.CPUSum),
		memSum:      sanitizeFloatSum(p.MemSum),
		maxWaitQ:    p.MaxWaitQ,
	}
}

type persistedState struct {
	V      int            `json:"v"`
	H1     []compactPoint `json:"h1"`
	H24    []compactPoint `json:"h24"`
	D7     []compactPoint `json:"d7"`
	Acc5m  *persistedAcc  `json:"acc5m,omitempty"`
	Acc30m *persistedAcc  `json:"acc30m,omitempty"`
}

// Collector samples shm, RTReport, and /proc stats into three-tier ring buffers.
type Collector struct {
	cfg Config

	mu           sync.RWMutex
	ring1h       ringBuf
	ring24h      ringBuf
	ring7d       ringBuf
	acc5m        bucketAcc
	acc30m       bucketAcc
	prevHasSHM   bool
	prevSHMGen   uint32
	prevSHMStart uint64
	prevBlocked  uint64
	prevHasRT    bool
	prevTotReqs  uint64
	latest       Sample
}

// NewCollector creates a Collector and loads any valid telemetry_ts.json state.
// Missing or corrupt persisted files degrade gracefully to empty rings.
func NewCollector(cfg Config) *Collector {
	if cfg.SampleInterval <= 0 {
		cfg.SampleInterval = DefaultSampleInterval
	}
	if cfg.SaveInterval <= 0 {
		cfg.SaveInterval = DefaultSaveInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Proc == nil {
		cfg.Proc = shm.NewProcCollector()
	}
	if cfg.ReadRT == nil {
		cfg.ReadRT = shm.ReadRTReport
	}
	if cfg.ReadSHM == nil {
		cfg.ReadSHM = shm.ReadMetrics
	}
	c := &Collector{
		cfg:     cfg,
		ring1h:  newRingBuf(Cap1h),
		ring24h: newRingBuf(Cap24h),
		ring7d:  newRingBuf(Cap7d),
	}
	c.loadBestEffort()
	return c
}

// ComputeCounterDelta returns (cur - prev, false) when monotonic, or (0, true) on restart/wrap-around.
func ComputeCounterDelta(prev, cur uint64) (delta uint64, wrapped bool) {
	if cur < prev {
		return 0, true
	}
	return cur - prev, false
}

// DefenseBlockedTotal sums non-overlapping security block counters from shm.Metrics.
func DefenseBlockedTotal(m shm.Metrics) uint64 {
	return m.BCDeniedTotal +
		m.RateLimitBlockedTotal +
		m.BruteForceBlockedTotal +
		m.AIPolicyDeniedTotal +
		m.VerifiedBotSpoofedTotal +
		m.VerifiedBotReplayBlockedTotal
}

// Start runs the 10-second collection loop and 5-minute persistence loop until ctx
// is canceled, performing one final atomic save before closing the returned channel.
func (c *Collector) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if ctx.Err() != nil {
			//archcheck:ignore-err best-effort shutdown ring buffer persistence
			_ = c.Save() //nolint:errcheck // best-effort shutdown persistence
			return
		}
		sampleTicker := time.NewTicker(c.cfg.SampleInterval)
		saveTicker := time.NewTicker(c.cfg.SaveInterval)
		defer sampleTicker.Stop()
		defer saveTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				//archcheck:ignore-err best-effort shutdown ring buffer persistence
				_ = c.Save() //nolint:errcheck // best-effort shutdown persistence
				return
			case <-sampleTicker.C:
				s := c.CollectOnce()
				if c.cfg.OnSample != nil {
					c.cfg.OnSample(s)
				}
			case <-saveTicker.C:
				//archcheck:ignore-err best-effort periodic ring buffer persistence
				_ = c.Save() //nolint:errcheck // periodic best-effort persistence
			}
		}
	}()
	return done
}

// CollectOnce gathers a single snapshot from shm, RTReport, and /proc and records it.
func (c *Collector) CollectOnce() Sample {
	now := c.cfg.Now().UTC()
	var s Sample
	s.System = c.cfg.Proc.Collect()

	if c.cfg.MetricsSHMPath != "" {
		if m, err := c.cfg.ReadSHM(c.cfg.MetricsSHMPath); err == nil && m.Available {
			s.SHM = m
			s.HasSHM = true
		}
	}
	if rt, err := c.cfg.ReadRT(c.cfg.RTReportDir); err == nil {
		s.RT = rt
		s.HasRT = true
	}

	c.mu.Lock()
	pt := c.recordLocked(now.Unix(), s)
	s.Point = pt
	c.latest = s
	c.mu.Unlock()
	return s
}

// RecordSample injects a pre-built Sample directly (useful for deterministic testing).
func (c *Collector) RecordSample(ts int64, s Sample) Point {
	c.mu.Lock()
	defer c.mu.Unlock()
	pt := c.recordLocked(ts, s)
	s.Point = pt
	c.latest = s
	return pt
}

func (c *Collector) recordLocked(ts int64, s Sample) Point {
	pt := Point{
		TS:         ts,
		CPUPercent: round2(sanitizeFloat(s.System.CPUPercent)),
		MemPercent: round2(sanitizeFloat(s.System.MemUsedPercent)),
	}

	if s.HasSHM {
		curBlocked := DefenseBlockedTotal(s.SHM)
		if c.prevHasSHM && s.SHM.Generation == c.prevSHMGen && s.SHM.StartedAt == c.prevSHMStart {
			if d, wrapped := ComputeCounterDelta(c.prevBlocked, curBlocked); !wrapped {
				pt.DefenseBlockedDelta = d
			}
		}
		c.prevHasSHM = true
		c.prevSHMGen = s.SHM.Generation
		c.prevSHMStart = s.SHM.StartedAt
		c.prevBlocked = curBlocked
	} else {
		// Clear SHM baseline on collection loss so recovery re-baselines without a fake spike.
		c.prevHasSHM = false
		c.prevSHMGen = 0
		c.prevSHMStart = 0
		c.prevBlocked = 0
	}

	if s.HasRT {
		curTotReqs := s.RT.GlobalReqRate.TotReqs
		rps := sanitizeFloat(s.RT.GlobalReqRate.ReqPerSec)
		if c.prevHasRT {
			if _, wrapped := ComputeCounterDelta(c.prevTotReqs, curTotReqs); wrapped {
				// Worker restarted or counters wrapped: avoid emitting any fake spike.
				rps = 0
			}
		}
		c.prevHasRT = true
		c.prevTotReqs = curTotReqs

		pt.RPS = round2(rps)
		hits := sanitizeFloat(s.RT.GlobalReqRate.PubCacheHitsPerSec) +
			sanitizeFloat(s.RT.GlobalReqRate.PrivateCacheHitsPerSec) +
			sanitizeFloat(s.RT.GlobalReqRate.StaticHitsPerSec)
		if rps > 0 {
			rate := hits / rps
			if rate > 1 {
				rate = 1
			}
			pt.CacheHitRate = round4(rate)
		}
		pt.BPSIn = s.RT.BPSIn + s.RT.SSLBPSIn
		pt.BPSOut = s.RT.BPSOut + s.RT.SSLBPSOut
		pt.ActiveConn = s.RT.PlainConn + s.RT.SSLConn
		for _, app := range s.RT.ExtApps {
			if app.WaitQDepth > pt.MaxWaitQ {
				pt.MaxWaitQ = app.WaitQDepth
			}
		}
	}

	c.ring1h.push(pt)
	c.pushDownsampledLocked(pt)
	return pt
}

func (c *Collector) pushDownsampledLocked(pt Point) {
	b5 := pt.TS - modPositive(pt.TS, bucket5mSecs)
	if c.acc5m.count > 0 && b5 != c.acc5m.bucketTS {
		flushed5 := c.acc5m.toPoint()
		c.ring24h.pushOrReplaceTS(flushed5)
		c.acc5m = bucketAcc{}
		c.push30mLocked(flushed5)
	}
	if c.acc5m.count == 0 {
		c.acc5m.bucketTS = b5
	}
	c.acc5m.add(pt)
}

func (c *Collector) push30mLocked(pt5 Point) {
	b30 := pt5.TS - modPositive(pt5.TS, bucket30mSecs)
	if c.acc30m.count > 0 && b30 != c.acc30m.bucketTS {
		c.ring7d.pushOrReplaceTS(c.acc30m.toPoint())
		c.acc30m = bucketAcc{}
	}
	if c.acc30m.count == 0 {
		c.acc30m.bucketTS = b30
	}
	c.acc30m.add(pt5)
}

// Series returns a copy of the requested tier ("1h", "24h", or "7d").
func (c *Collector) Series(tier string) []Point {
	c.mu.RLock()
	defer c.mu.RUnlock()
	switch tier {
	case Tier24h:
		pts := c.ring24h.snapshot()
		if c.acc5m.count > 0 {
			pts = append(pts, c.acc5m.toPoint())
			if len(pts) > Cap24h {
				pts = pts[len(pts)-Cap24h:]
			}
		}
		return pts
	case Tier7d:
		pts := c.ring7d.snapshot()
		acc := c.acc30m
		if c.acc5m.count > 0 {
			p5 := c.acc5m.toPoint()
			b30 := p5.TS - modPositive(p5.TS, bucket30mSecs)
			if acc.count > 0 && b30 != acc.bucketTS {
				pts = append(pts, acc.toPoint())
				acc = bucketAcc{bucketTS: b30}
			} else if acc.count == 0 {
				acc.bucketTS = b30
			}
			acc.add(p5)
		}
		if acc.count > 0 {
			pts = append(pts, acc.toPoint())
		}
		if len(pts) > Cap7d {
			pts = pts[len(pts)-Cap7d:]
		}
		return pts
	default:
		return c.ring1h.snapshot()
	}
}

// Latest returns the most recently collected Sample.
func (c *Collector) Latest() Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.latest
}

// Save atomically persists the three-tier ring buffers to state_dir/telemetry_ts.json
// with mode 0600 and a strict < 128 KiB serialized size limit.
func (c *Collector) Save() error {
	if c.cfg.Store == nil {
		return nil
	}
	c.mu.RLock()
	h1 := toCompactSlice(c.ring1h.snapshot())
	// Persist only completed buckets in H24/D7 plus in-flight accumulators so restarts
	// resume cleanly without duplicating 5m/30m buckets or losing current 7d progress.
	h24 := toCompactSlice(c.ring24h.snapshot())
	d7 := toCompactSlice(c.ring7d.snapshot())
	var acc5m, acc30m *persistedAcc
	if c.acc5m.count > 0 {
		acc5m = toPersistedAcc(c.acc5m)
	}
	if c.acc30m.count > 0 {
		acc30m = toPersistedAcc(c.acc30m)
	}
	c.mu.RUnlock()

	data, err := marshalBoundedState(persistedState{
		V:      persistedVersion,
		H1:     h1,
		H24:    h24,
		D7:     d7,
		Acc5m:  acc5m,
		Acc30m: acc30m,
	})
	if err != nil {
		return err
	}
	return store.AtomicWrite(c.cfg.Store.Path(stateFileName), data, 0o600)
}

func marshalBoundedState(st persistedState) ([]byte, error) {
	for {
		data, err := json.Marshal(st)
		if err != nil {
			return nil, err
		}
		if len(data) < MaxPersistedBytes {
			return data, nil
		}
		switch {
		case len(st.H1) > 0:
			st.H1 = st.H1[1:]
		case len(st.H24) > 0:
			st.H24 = st.H24[1:]
		case len(st.D7) > 0:
			st.D7 = st.D7[1:]
		default:
			return data, nil
		}
	}
}

func (c *Collector) loadBestEffort() {
	if c.cfg.Store == nil {
		return
	}
	data, _, err := store.ReadRegularBounded(c.cfg.Store.Path(stateFileName), MaxPersistedBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		return
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil || st.V != persistedVersion {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acc5m = fromPersistedAcc(st.Acc5m)
	c.acc30m = fromPersistedAcc(st.Acc30m)
	h24 := dedupPointsByTS(fromCompactSlice(st.H24, Cap24h), c.acc5m.count > 0, c.acc5m.bucketTS)
	d7 := dedupPointsByTS(fromCompactSlice(st.D7, Cap7d), c.acc30m.count > 0, c.acc30m.bucketTS)
	c.ring1h.load(fromCompactSlice(st.H1, Cap1h))
	c.ring24h.load(h24)
	c.ring7d.load(d7)
}

func dedupPointsByTS(pts []Point, dropTS bool, activeTS int64) []Point {
	if len(pts) == 0 {
		return pts
	}
	lastIdx := make(map[int64]int, len(pts))
	for i, p := range pts {
		lastIdx[p.TS] = i
	}
	out := make([]Point, 0, len(lastIdx))
	for i, p := range pts {
		if lastIdx[p.TS] != i {
			continue
		}
		if dropTS && p.TS == activeTS {
			continue
		}
		out = append(out, p)
	}
	return out
}

func toCompactSlice(pts []Point) []compactPoint {
	out := make([]compactPoint, len(pts))
	for i, p := range pts {
		out[i] = toCompact(p)
	}
	return out
}

func fromCompactSlice(src []compactPoint, capLimit int) []Point {
	if len(src) > capLimit {
		src = src[len(src)-capLimit:]
	}
	out := make([]Point, len(src))
	for i, c := range src {
		out[i] = fromCompact(c)
	}
	return out
}

func modPositive(x, m int64) int64 {
	r := x % m
	if r < 0 {
		r += m
	}
	return r
}

func round2(v float64) float64 {
	r := math.Round(sanitizeFloat(v)*100) / 100
	if math.IsNaN(r) || math.IsInf(r, 0) {
		return maxTelemetryFloat
	}
	return r
}

func round4(v float64) float64 {
	r := math.Round(sanitizeFloat(v)*10000) / 10000
	if math.IsNaN(r) || math.IsInf(r, 0) {
		return maxTelemetryFloat
	}
	return r
}

func sanitizeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > maxTelemetryFloat {
		return maxTelemetryFloat
	}
	return v
}

func sanitizeFloatSum(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > maxTelemetrySum {
		return maxTelemetrySum
	}
	return v
}

func clampUint64(v float64) uint64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(v)
}
