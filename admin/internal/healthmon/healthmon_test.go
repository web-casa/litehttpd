package healthmon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

type fakeSiteProvider struct {
	mu          sync.Mutex
	sites       []site.Site
	etag        string
	applyCalls  int
	lastEjected map[string]bool
	applyErr    error
}

func (f *fakeSiteProvider) ListSites() ([]site.Site, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([]site.Site, len(f.sites))
	copy(cp, f.sites)
	return cp, nil
}

func (f *fakeSiteProvider) GetVHConfETag(_ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.etag, nil
}

func (f *fakeSiteProvider) ApplyEjectedBackends(_ context.Context, _ string, expectedGen uint64, expectedETag string, ejectedIDs map[string]bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	if f.applyErr != nil {
		return f.applyErr
	}
	if len(f.sites) > 0 && f.sites[0].Generation != expectedGen {
		return site.ErrConflict
	}
	if expectedETag != "" && f.etag != expectedETag {
		return site.ErrConflict
	}
	cp := make(map[string]bool, len(ejectedIDs))
	for k, v := range ejectedIDs {
		cp[k] = v
	}
	f.lastEjected = cp
	f.etag += "-r"
	return nil
}

func newTwoBackendSite() site.Site {
	return site.Site{
		Name:       "api",
		Domain:     "api.example.test",
		Template:   site.TemplateProxy,
		Enabled:    true,
		Generation: 1,
		Upstreams: []site.Upstream{{
			Name: "proxy_api",
			Backends: []site.Backend{
				{ID: "be_00000001", Scheme: "http", Address: "127.0.0.1", Port: 9001, Weight: 1, Enabled: true},
				{ID: "be_00000002", Scheme: "http", Address: "127.0.0.1", Port: 9002, Weight: 1, Enabled: true},
			},
		}},
	}
}

func TestHTTPHeadFallbackToGetAndUDSProbe(t *testing.T) {
	var sawHead, sawGet atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			sawHead.Store(true)
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		if r.Method == http.MethodGet {
			sawGet.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("large body ignored"))
		}
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	st, _ := store.New(t.TempDir())
	mgr := &Manager{Store: st}

	res := mgr.probeBackend(context.Background(), site.Backend{
		ID:      "be_http1",
		Scheme:  "http",
		Address: "127.0.0.1",
		Port:    port,
		Enabled: true,
	}, DefaultSiteConfig())
	if !res.Healthy || res.StatusCode != 200 || !sawHead.Load() || !sawGet.Load() {
		t.Fatalf("expected HEAD 501 -> GET 200 fallback, got %+v head=%v get=%v", res, sawHead.Load(), sawGet.Load())
	}

	// Test UDS probe with HEAD 501 -> GET 204.
	sockDir := t.TempDir()
	mgr.AllowedUDSRoots = []string{sockDir}
	sockPath := filepath.Join(sockDir, "app.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			req := string(buf[:n])
			if len(req) >= 4 && req[:4] == "HEAD" {
				_, _ = c.Write([]byte("HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n"))
			} else {
				_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
			}
			_ = c.Close()
		}
	}()
	udsRes := mgr.probeBackend(context.Background(), site.Backend{
		ID:      "be_uds1",
		Scheme:  "uds",
		Address: sockPath,
		Enabled: true,
	}, DefaultSiteConfig())
	if !udsRes.Healthy || udsRes.StatusCode != 204 {
		t.Fatalf("expected healthy UDS probe 204, got %+v", udsRes)
	}
}

func TestAutoEjectGuardrailsCooldownConflictAndBuckets(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	provider := &fakeSiteProvider{
		sites: []site.Site{newTwoBackendSite()},
		etag:  "etag-v1",
	}
	var mu sync.Mutex
	var alerts []AlertEvent
	health := map[string]bool{"be_00000001": true, "be_00000002": false}

	mgr := &Manager{
		Store: providerStore(st),
		Sites: provider,
		Clock: func() time.Time { return now },
		OnAlert: func(ev AlertEvent) {
			mu.Lock()
			alerts = append(alerts, ev)
			mu.Unlock()
		},
		ProbeFunc: func(_ context.Context, be site.Backend, _ SiteConfig) ProbeResult {
			ok := health[be.ID]
			if ok {
				return ProbeResult{Healthy: true, StatusCode: 200, RTMs: 12}
			}
			return ProbeResult{Healthy: false, StatusCode: 502, RTMs: 50, Error: "bad gateway"}
		},
	}
	ctx := context.Background()

	// 1. Default auto_eject=false is strictly read-only even after 3 failures.
	for i := 0; i < 3; i++ {
		if _, perr := mgr.ProbeSite(ctx, "api"); perr != nil {
			t.Fatal(perr)
		}
	}
	if provider.applyCalls != 0 {
		t.Fatalf("expected 0 apply calls when auto_eject=false, got %d", provider.applyCalls)
	}

	// Verify 24h time-bucket calculation (288 x 5m).
	hist, err := mgr.History("api")
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 backend histories, got %d err=%v", len(hist), err)
	}
	for _, h := range hist {
		if len(h.Buckets) != BucketCount || h.Samples24h != 3 || h.MissingBuckets != BucketCount-1 {
			t.Fatalf("unexpected bucket stats for %s: len=%d samples=%d missing=%d", h.BackendID, len(h.Buckets), h.Samples24h, h.MissingBuckets)
		}
		if h.BackendID == "be_00000001" && (h.Availability24h == nil || *h.Availability24h != 100.0) {
			t.Fatalf("expected 100%% availability for healthy backend, got %v", h.Availability24h)
		}
		if h.BackendID == "be_00000002" && (h.Availability24h == nil || *h.Availability24h != 0.0) {
			t.Fatalf("expected 0%% availability for failing backend, got %v", h.Availability24h)
		}
	}

	// 2. Enable opt-in auto_eject -> next probe ejects be_00000002 (fail_threshold already met).
	cfg := DefaultSiteConfig()
	cfg.AutoEject = true
	if _, serr := mgr.SetConfig(ctx, "api", cfg); serr != nil {
		t.Fatal(serr)
	}
	if _, perr := mgr.ProbeSite(ctx, "api"); perr != nil {
		t.Fatal(perr)
	}
	if provider.applyCalls != 1 || !provider.lastEjected["be_00000002"] {
		t.Fatalf("expected be_00000002 ejected, calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}

	// 3. Verify cooldown defers immediate restore reload inside the 120s window.
	health["be_00000002"] = true
	now = now.Add(10 * time.Second)
	for i := 0; i < 2; i++ {
		_, _ = mgr.ProbeSite(ctx, "api")
	}
	if provider.applyCalls != 1 {
		t.Fatalf("expected cooldown to defer restore reload, got applyCalls=%d", provider.applyCalls)
	}

	// 4. Advance past cooldown while making be_00000001 fail too -> restore still happens,
	//    and once be_00000002 is healthy again it recovers cleanly!
	health["be_00000001"] = false
	now = now.Add(125 * time.Second)
	if _, perr := mgr.ProbeSite(ctx, "api"); perr != nil {
		t.Fatal(perr)
	}
	if provider.applyCalls != 2 || len(provider.lastEjected) != 0 {
		t.Fatalf("expected restore after cooldown, calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}

	// 5. Make both backends fail -> MUST NEVER eject last surviving backend!
	health["be_00000002"] = false
	now = now.Add(150 * time.Second)
	for i := 0; i < 3; i++ {
		if _, perr := mgr.ProbeSite(ctx, "api"); perr != nil {
			t.Fatal(perr)
		}
	}
	if provider.applyCalls != 3 || len(provider.lastEjected) != 1 {
		t.Fatalf("expected exactly one backend ejected and one survivor kept, got calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}
	// Trigger additional failure probes past cooldown -> must still refuse to eject the last survivor!
	now = now.Add(150 * time.Second)
	if _, perr := mgr.ProbeSite(ctx, "api"); perr != nil {
		t.Fatal(perr)
	}
	if provider.applyCalls != 3 || len(provider.lastEjected) != 1 {
		t.Fatalf("must never eject last surviving backend, got calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}
	foundAllDown := false
	mu.Lock()
	for _, ev := range alerts {
		if ev.Kind == "all_backends_unhealthy" {
			foundAllDown = true
		}
	}
	mu.Unlock()
	if !foundAllDown {
		t.Fatalf("expected all_backends_unhealthy alert, got %+v", alerts)
	}

	// 6. Disable auto_eject -> auto-reconciles ejected backend back!
	cfg.AutoEject = false
	if _, serr := mgr.SetConfig(ctx, "api", cfg); serr != nil {
		t.Fatal(serr)
	}
	if provider.applyCalls != 4 || len(provider.lastEjected) != 0 {
		t.Fatalf("expected disabling auto_eject to restore backends, calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}

	// 7. Conflict error discards stale decision without modifying runtime state.
	cfg.AutoEject = true
	_, _ = mgr.SetConfig(ctx, "api", cfg)
	provider.applyErr = errors.Join(site.ErrConflict)
	now = now.Add(150 * time.Second)
	_, _ = mgr.ProbeSite(ctx, "api")
	mgr.mu.Lock()
	ejLen := len(mgr.runtime["api"].EjectedBackends)
	mgr.mu.Unlock()
	if ejLen != 0 {
		t.Fatalf("expected conflict to discard ejection state, got %d", ejLen)
	}
}

func TestStartGracefulShutdownAndStartupReconcile(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Persist a simulated crash-time ejection record.
	if werr := st.WriteJSON(StateFile, stateStore{
		Sites: map[string]SiteRuntimeState{
			"api": {
				EjectedBackends: []EjectedBackend{{
					BackendID:      "be_00000002",
					SiteGeneration: 1,
					VHConfETag:     "etag-v1",
				}},
			},
		},
	}); werr != nil {
		t.Fatal(werr)
	}

	provider := &fakeSiteProvider{
		sites: []site.Site{newTwoBackendSite()},
		etag:  "etag-v1",
	}
	mgr := &Manager{
		Store:        st,
		Sites:        provider,
		TickInterval: 20 * time.Millisecond,
		ProbeFunc: func(_ context.Context, _ site.Backend, _ SiteConfig) ProbeResult {
			return ProbeResult{Healthy: true, StatusCode: 200, RTMs: 1}
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := mgr.Start(ctx)
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not shut down promptly after context cancel")
	}
	if provider.applyCalls != 1 || len(provider.lastEjected) != 0 {
		t.Fatalf("expected startup reconciliation restore, calls=%d ejected=%v", provider.applyCalls, provider.lastEjected)
	}
}

func providerStore(s *store.Store) *store.Store { return s }

type hookSiteProvider struct {
	fakeSiteProvider
	onApply func(siteName string, expectedGen uint64, expectedETag string, ejectedIDs map[string]bool) error
}

func (h *hookSiteProvider) ApplyEjectedBackends(ctx context.Context, siteName string, expectedGen uint64, expectedETag string, ejectedIDs map[string]bool) error {
	if h.onApply != nil {
		if err := h.onApply(siteName, expectedGen, expectedETag, ejectedIDs); err != nil {
			h.mu.Lock()
			h.applyCalls++
			h.mu.Unlock()
			return err
		}
	}
	return h.fakeSiteProvider.ApplyEjectedBackends(ctx, siteName, expectedGen, expectedETag, ejectedIDs)
}

func TestHealthmonIntentFirstAutoEjectCancelGlobalCooldownAndConflict(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	var sawIntentPersisted atomic.Bool
	var mu sync.Mutex
	var alerts []AlertEvent
	var seenExpectedETag string

	provider := &hookSiteProvider{
		fakeSiteProvider: fakeSiteProvider{
			sites: []site.Site{newTwoBackendSite()},
			etag:  "etag-orig",
		},
	}
	provider.onApply = func(siteName string, _ uint64, expectedETag string, ejectedIDs map[string]bool) error {
		seenExpectedETag = expectedETag
		if len(ejectedIDs) > 0 {
			var persisted stateStore
			if rerr := st.ReadJSON(StateFile, &persisted); rerr == nil {
				if len(persisted.Sites[siteName].EjectedBackends) > 0 {
					sawIntentPersisted.Store(true)
				}
			}
		}
		return nil
	}

	var mgr *Manager
	flipOffDuringProbe := false
	mgr = &Manager{
		Store: st,
		Sites: provider,
		Clock: func() time.Time { return now },
		OnAlert: func(ev AlertEvent) {
			mu.Lock()
			alerts = append(alerts, ev)
			mu.Unlock()
		},
		ProbeFunc: func(_ context.Context, be site.Backend, _ SiteConfig) ProbeResult {
			if flipOffDuringProbe && be.ID == "be_00000001" {
				c := DefaultSiteConfig()
				c.AutoEject = false
				_, _ = mgr.SetConfig(context.Background(), "api", c)
			}
			if be.ID == "be_00000002" {
				return ProbeResult{Healthy: false, StatusCode: 502, Error: "down"}
			}
			return ProbeResult{Healthy: true, StatusCode: 200}
		},
	}

	ctx := context.Background()
	cfg := DefaultSiteConfig()
	cfg.AutoEject = true
	if _, err := mgr.SetConfig(ctx, "api", cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Turning AutoEject off mid-probe prevents ejection after probe finishes.
	flipOffDuringProbe = true
	for i := 0; i < 3; i++ {
		if _, err := mgr.ProbeSite(ctx, "api"); err != nil {
			t.Fatal(err)
		}
	}
	if provider.applyCalls != 0 {
		t.Fatalf("expected 0 apply calls when AutoEject disabled mid-probe, got %d", provider.applyCalls)
	}
	flipOffDuringProbe = false

	// 2. Intent is persisted to healthmon_state.json BEFORE ApplyEjectedBackends runs.
	if _, err := mgr.SetConfig(ctx, "api", cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ProbeSite(ctx, "api"); err != nil {
		t.Fatal(err)
	}
	if !sawIntentPersisted.Load() {
		t.Fatal("expected ejection intent persisted before ApplyEjectedBackends ran")
	}

	// 3. Apply failure returns error, emits reconcile_failed alert, and rolls back state file.
	provider.onApply = func(_ string, _ uint64, expectedETag string, _ map[string]bool) error {
		seenExpectedETag = expectedETag
		return errors.New("ols write failed")
	}
	// Reset to fresh state with no ejections so failure rollback is observable.
	if err := mgr.clearSiteEjectedState("api"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(200 * time.Second)
	if _, perr := mgr.ProbeSite(ctx, "api"); perr == nil {
		t.Fatal("expected ProbeSite to return apply failure error")
	}
	var afterFail stateStore
	if err := st.ReadJSON(StateFile, &afterFail); err != nil {
		t.Fatal(err)
	}
	if len(afterFail.Sites["api"].EjectedBackends) != 0 {
		t.Fatalf("expected state rolled back after ApplyEjectedBackends error, got %+v", afterFail.Sites["api"].EjectedBackends)
	}

	// 4. Restore reconciliation uses persisted VHConfETag and keeps state + alerts on ErrConflict.
	provider.onApply = nil
	provider.etag = "etag-manual-edit"
	if err := st.WriteJSON(StateFile, stateStore{
		Sites: map[string]SiteRuntimeState{
			"api": {
				EjectedBackends: []EjectedBackend{{
					BackendID:      "be_00000002",
					SiteGeneration: 1,
					VHConfETag:     "etag-saved",
				}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.loaded = false
	mgr.runtime = nil
	mgr.ensureInitLocked()
	mgr.mu.Unlock()
	provider.onApply = func(_ string, _ uint64, expectedETag string, _ map[string]bool) error {
		seenExpectedETag = expectedETag
		if expectedETag != "etag-manual-edit" {
			return site.ErrConflict
		}
		return nil
	}
	if rerr := mgr.reconcileRestoreSite(ctx, "api"); !errors.Is(rerr, site.ErrConflict) {
		t.Fatalf("expected ErrConflict from reconcileRestoreSite, got %v", rerr)
	}
	if seenExpectedETag != "etag-saved" {
		t.Fatalf("expected persisted ETag etag-saved passed to ApplyEjectedBackends, got %q", seenExpectedETag)
	}
	mgr.mu.Lock()
	kept := len(mgr.runtime["api"].EjectedBackends)
	mgr.mu.Unlock()
	if kept != 1 {
		t.Fatalf("expected ejected state retained on manual vhconf conflict, got %d", kept)
	}
	foundConflictAlert := false
	mu.Lock()
	for _, ev := range alerts {
		if ev.Kind == "restore_conflict" {
			foundConflictAlert = true
		}
	}
	mu.Unlock()
	if !foundConflictAlert {
		t.Fatalf("expected restore_conflict alert, got %+v", alerts)
	}

	// 5. Global 30s cooldown is atomically reserved across concurrent probes for two sites.
	s2 := newTwoBackendSite()
	s2.Name = "api2"
	s2.Domain = "api2.example.test"
	var concCalls atomic.Int32
	concProvider := &hookSiteProvider{
		fakeSiteProvider: fakeSiteProvider{
			sites: []site.Site{newTwoBackendSite(), s2},
			etag:  "etag-c",
		},
		onApply: func(_ string, _ uint64, _ string, _ map[string]bool) error {
			concCalls.Add(1)
			time.Sleep(40 * time.Millisecond)
			return nil
		},
	}
	concStore, _ := store.New(t.TempDir())
	concMgr := &Manager{
		Store:          concStore,
		Sites:          concProvider,
		Clock:          func() time.Time { return now },
		GlobalCooldown: 30 * time.Second,
		ProbeFunc: func(_ context.Context, be site.Backend, _ SiteConfig) ProbeResult {
			if be.ID == "be_00000002" {
				return ProbeResult{Healthy: false, StatusCode: 500, Error: "err"}
			}
			return ProbeResult{Healthy: true, StatusCode: 200}
		},
	}
	cfg1 := DefaultSiteConfig()
	cfg1.AutoEject = true
	cfg1.FailThreshold = 1
	_, _ = concMgr.SetConfig(ctx, "api", cfg1)
	_, _ = concMgr.SetConfig(ctx, "api2", cfg1)
	var wg sync.WaitGroup
	for _, nm := range []string{"api", "api2"} {
		wg.Add(1)
		go func(siteName string) {
			defer wg.Done()
			_, _ = concMgr.ProbeSite(ctx, siteName)
		}(nm)
	}
	wg.Wait()
	if got := concCalls.Load(); got != 1 {
		t.Fatalf("expected atomic global cooldown to allow only 1 concurrent apply, got %d", got)
	}

	// 6. Removed backend ID is cleaned from nextSet with hasChanges=true, and disabling AutoEject retries restore.
	removedSite := newTwoBackendSite()
	removedSite.Upstreams[0].Backends = removedSite.Upstreams[0].Backends[:1] // only be_00000001 remains
	rmStore, _ := store.New(t.TempDir())
	rmProvider := &fakeSiteProvider{sites: []site.Site{removedSite}, etag: "etag-rm"}
	rmMgr := &Manager{
		Store: rmStore,
		Sites: rmProvider,
		Clock: func() time.Time { return now },
	}
	rmMgr.mu.Lock()
	rmMgr.ensureInitLocked()
	rmMgr.runtime["api"] = SiteRuntimeState{
		EjectedBackends: []EjectedBackend{{BackendID: "be_removed", SiteGeneration: 1, VHConfETag: "etag-rm"}},
	}
	act, _ := rmMgr.evaluateAutoEjectLocked(removedSite, cfg1, map[string]*backendMem{}, now, 1, "etag-rm")
	rmMgr.mu.Unlock()
	if act == nil || !act.hasChanges || len(act.nextSet) != 0 {
		t.Fatalf("expected stale removed backend cleanup action, got %+v", act)
	}

	// AutoEject=false continuous retry after transient failure.
	retryStore, _ := store.New(t.TempDir())
	retryProvider := &hookSiteProvider{
		fakeSiteProvider: fakeSiteProvider{sites: []site.Site{newTwoBackendSite()}, etag: "etag-r"},
	}
	var failOnce atomic.Bool
	failOnce.Store(true)
	retryProvider.onApply = func(_ string, _ uint64, _ string, _ map[string]bool) error {
		if failOnce.Swap(false) {
			return errors.New("transient failure")
		}
		return nil
	}
	retryMgr := &Manager{
		Store:        retryStore,
		Sites:        retryProvider,
		TickInterval: 20 * time.Millisecond,
		Clock:        func() time.Time { return now },
	}
	retryMgr.mu.Lock()
	retryMgr.ensureInitLocked()
	retryMgr.runtime["api"] = SiteRuntimeState{
		EjectedBackends: []EjectedBackend{{BackendID: "be_00000002", SiteGeneration: 1, VHConfETag: "etag-r"}},
	}
	retryMgr.mu.Unlock()
	rctx, rcancel := context.WithCancel(context.Background())
	rdone := retryMgr.Start(rctx)
	time.Sleep(80 * time.Millisecond)
	rcancel()
	<-rdone
	retryMgr.mu.Lock()
	left := len(retryMgr.runtime["api"].EjectedBackends)
	retryMgr.mu.Unlock()
	if left != 0 {
		t.Fatalf("expected periodic retry loop to restore ejected backend when AutoEject=false, left=%d", left)
	}
}

func TestHealthMonPrunesStaleAndEmptyBackendHistory(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	s := newTwoBackendSite()
	provider := &fakeSiteProvider{
		sites: []site.Site{s},
		etag:  "etag-1",
	}
	mgr := &Manager{
		Store: st,
		Sites: provider,
		Clock: func() time.Time { return now },
		ProbeFunc: func(_ context.Context, _ site.Backend, _ SiteConfig) ProbeResult {
			return ProbeResult{Healthy: true, StatusCode: 200, RTMs: 1, CheckedAt: now.Format(time.RFC3339)}
		},
	}
	// Inject phantom empty-ID and stale deleted-site backend entries.
	mgr.mu.Lock()
	mgr.ensureInitLocked()
	mgr.backends[s.Name] = map[string]*backendMem{
		"":            {url: "http://127.0.0.1:19102", hasProbe: true},
		"be_oldstale": {url: "http://127.0.0.1:19999", hasProbe: true},
	}
	mgr.mu.Unlock()

	if _, perr := mgr.ProbeSite(context.Background(), s.Name); perr != nil {
		t.Fatalf("ProbeSite: %v", perr)
	}
	hist, err := mgr.History(s.Name)
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("expected exactly 2 active backends in history after pruning, got %d: %+v", len(hist), hist)
	}
	for _, h := range hist {
		if h.BackendID == "" || h.BackendID == "be_oldstale" {
			t.Fatalf("stale or empty backend leaked into history: %+v", h)
		}
	}
}

func TestProbeUDSPolicyRejectionDoesNotAutoEject(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	s := site.Site{
		Name:       "uds-pol",
		Template:   site.TemplateProxy,
		Enabled:    true,
		Generation: 1,
		Upstreams: []site.Upstream{{
			Name: "proxy_uds_pol",
			Backends: []site.Backend{
				{ID: "be_denied", Scheme: "uds", Address: "/usr/local/lsws/admin/cgid/cgid.sock", Enabled: true},
				{ID: "be_ok", Scheme: "http", Address: "127.0.0.1", Port: 19101, Enabled: true},
			},
		}},
	}
	provider := &fakeSiteProvider{
		sites: []site.Site{s},
		etag:  "etag-1",
	}
	var gotAlerts []AlertEvent
	mgr := &Manager{
		Store: st,
		Sites: provider,
		Clock: func() time.Time { return now },
		OnAlert: func(ev AlertEvent) {
			gotAlerts = append(gotAlerts, ev)
		},
	}
	cfg := DefaultSiteConfig()
	cfg.AutoEject = true
	cfg.FailThreshold = 1
	if _, serr := mgr.SetConfig(context.Background(), s.Name, cfg); serr != nil {
		t.Fatal(serr)
	}
	// Run ProbeBackend directly for be_denied to verify PolicyBlocked flag.
	res := mgr.probeBackend(context.Background(), s.Upstreams[0].Backends[0], cfg)
	if res.Healthy || !res.PolicyBlocked {
		t.Fatalf("expected PolicyBlocked=true for denied UDS path, got %+v", res)
	}
	// Run full ProbeSite cycles exceeding FailThreshold; be_denied MUST NOT be auto-ejected.
	mgr.ProbeFunc = func(_ context.Context, be site.Backend, c SiteConfig) ProbeResult {
		if be.ID == "be_denied" {
			return mgr.probeBackend(context.Background(), be, c)
		}
		return ProbeResult{Healthy: true, StatusCode: 200, RTMs: 1, CheckedAt: now.Format(time.RFC3339)}
	}
	for i := 0; i < 3; i++ {
		if _, perr := mgr.ProbeSite(context.Background(), s.Name); perr != nil {
			t.Fatalf("ProbeSite #%d failed: %v", i, perr)
		}
	}
	provider.mu.Lock()
	calls := provider.applyCalls
	provider.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 auto-eject calls on UDS policy rejection, got %d", calls)
	}
	sawPolicyAlert := false
	for _, ev := range gotAlerts {
		if ev.Kind == "upstream_policy_blocked" {
			sawPolicyAlert = true
		}
	}
	if !sawPolicyAlert {
		t.Fatalf("expected upstream_policy_blocked alert, got %+v", gotAlerts)
	}
}
