package site

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func TestLoadBalancerWeightGCDAndHeaderPresets(t *testing.T) {
	mgr, _, _ := newTestManager(t, "httpdWorkers 2\n")
	ctx := context.Background()

	// All disabled backends must be rejected.
	if _, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain: "none.example.test",
		Backends: []Backend{
			{Scheme: "http", Address: "127.0.0.1", Port: 3001, Enabled: false},
		},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when all backends disabled, got %v", err)
	}

	// Normalized weight sum > 32 must return ErrValidation (never silently truncated).
	if _, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain: "toomany.example.test",
		Backends: []Backend{
			{Scheme: "http", Address: "127.0.0.1", Port: 3001, Weight: 20, Enabled: true},
			{Scheme: "http", Address: "127.0.0.1", Port: 3002, Weight: 13, Enabled: true},
		},
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when GCD-normalized weights > 32, got %v", err)
	}

	// Weights 20:10 normalize via GCD=10 to 2:1 (3 slots total <= 32).
	st, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:         "gcdsite",
		Domain:       "gcd.example.test",
		HeaderPreset: HeaderPresetStrictSecurity,
		Backends: []Backend{
			{Scheme: "http", Address: "127.0.0.1", Port: 3001, Weight: 20, Enabled: true},
			{Scheme: "http", Address: "127.0.0.1", Port: 3002, Weight: 10, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, be := range st.Upstreams[0].Backends {
		if !strings.HasPrefix(be.ID, "be_") {
			t.Fatalf("expected auto-assigned stable backend id, got %+v", be)
		}
	}
	vhBytes, err := os.ReadFile(st.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	vh := string(vhBytes)
	if !strings.Contains(vh, "proxy::proxy_gcdsite_b1,proxy::proxy_gcdsite_b1,proxy::proxy_gcdsite_b2") {
		t.Fatalf("expected GCD-normalized 2:1 worker list, got:\n%s", vh)
	}
	if !strings.Contains(vh, "Strict-Transport-Security") || !strings.Contains(vh, "X-Content-Type-Options") {
		t.Fatalf("expected strict_security headers in vhconf, got:\n%s", vh)
	}
	if _, verr := olsconf.VerifyRoundTrip(vh); verr != nil {
		t.Fatalf("vhconf failed round-trip: %v", verr)
	}
}

func TestAccessListBindSyncUnbindAndApplyEjectedBackends(t *testing.T) {
	mgr, cfg, st := newTestManager(t, "httpdWorkers 2\ngroup nobody\n")
	ctx := context.Background()

	alMgr := &accesslist.Manager{Store: st}
	en := true
	al, _, err := alMgr.Create(ctx, accesslist.CreateRequest{
		Name:           "Gate",
		IPMode:         accesslist.IPModeAllow,
		IPCIDRs:        []string{"203.0.113.10/32"},
		Presets:        []string{accesslist.PresetLoopback},
		BasicUsers:     []accesslist.BasicUserInput{{Username: "ops", Password: "ops-secret-password", Enabled: &en}},
		PathPrefixes:   []string{"/admin"},
		AuthRealmTitle: "Ops Gate",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawAL, err := alMgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}

	proxySite, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "edge",
		Domain: "edge.example.test",
		Backends: []Backend{
			{ID: "be_primary1", Scheme: "http", Address: "127.0.0.1", Port: 5001, Weight: 1, Enabled: true},
			{ID: "be_backup02", Scheme: "http", Address: "127.0.0.1", Port: 5002, Weight: 1, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Bind access list to proxy site with /admin/ prefix (inherits proxy handler!).
	bound, err := mgr.BindAccessList(ctx, "edge", &rawAL)
	if err != nil {
		t.Fatal(err)
	}
	if bound.AccessListID != al.ID {
		t.Fatalf("expected AccessListID %s, got %s", al.ID, bound.AccessListID)
	}
	htpasswdPath := filepath.Join(cfg.OLSVHostsDir(), "edge", accesslist.HtpasswdFilename)
	htInfo, err := os.Stat(htpasswdPath)
	if err != nil {
		t.Fatalf("expected htpasswd outside docroot at %s: %v", htpasswdPath, err)
	}
	if htInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected htpasswd mode 0640, got %o", htInfo.Mode().Perm())
	}
	// Ensure htpasswd is NOT inside docRoot.
	if _, serr := os.Stat(filepath.Join(proxySite.DocRoot, accesslist.HtpasswdFilename)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("htpasswd must never be placed in docRoot")
	}

	vhBytes, _ := os.ReadFile(bound.VHConfPath)
	vh := string(vhBytes)
	for _, want := range []string{
		"realm " + accesslist.RealmPrefix + al.ID,
		"$SERVER_ROOT/conf/vhosts/edge/" + accesslist.HtpasswdFilename,
		"context /admin/",
		"type loadbalancer",
		"handler proxy_edge",
		"authName Ops Gate",
		"203.0.113.10/32",
		"deny ALL",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("bound vhconf missing %q:\n%s", want, vh)
		}
	}

	// SyncAccessListToSites updates bound site when AccessList changes.
	mgr.AccessListResolver = func(id string) (*accesslist.AccessList, error) {
		got, gerr := alMgr.GetRaw(id)
		if gerr != nil {
			return nil, gerr
		}
		return &got, nil
	}
	alMgr.OnChange = func(c context.Context, list *accesslist.AccessList) error {
		_, serr := mgr.SyncAccessListToSites(c, list)
		return serr
	}
	newTitle := "Renamed Ops"
	if _, uerr := alMgr.Update(ctx, al.ID, accesslist.UpdateRequest{AuthRealmTitle: &newTitle}); uerr != nil {
		t.Fatal(uerr)
	}
	afterSync, _ := mgr.Get("edge")
	vhSyncBytes, _ := os.ReadFile(afterSync.VHConfPath)
	if !strings.Contains(string(vhSyncBytes), "Renamed Ops") {
		t.Fatalf("expected synced realm title in vhconf:\n%s", string(vhSyncBytes))
	}

	// ApplyEjectedBackends conflict check on stale generation.
	etag, err := mgr.GetVHConfETag("edge")
	if err != nil {
		t.Fatal(err)
	}
	if cerr := mgr.ApplyEjectedBackends(ctx, "edge", afterSync.Generation-1, etag, map[string]bool{"be_backup02": true}); !errors.Is(cerr, ErrConflict) {
		t.Fatalf("expected ErrConflict for stale generation, got %v", cerr)
	}
	// Conflict check on stale ETag.
	if cerr := mgr.ApplyEjectedBackends(ctx, "edge", afterSync.Generation, "deadbeef", map[string]bool{"be_backup02": true}); !errors.Is(cerr, ErrConflict) {
		t.Fatalf("expected ErrConflict for stale ETag, got %v", cerr)
	}
	// Refusal to eject last surviving enabled backend.
	if verr := mgr.ApplyEjectedBackends(ctx, "edge", afterSync.Generation, etag, map[string]bool{"be_primary1": true, "be_backup02": true}); !errors.Is(verr, ErrValidation) {
		t.Fatalf("expected ErrValidation refusing to eject all backends, got %v", verr)
	}
	// Valid ejection removes be_backup02 from vhconf WITHOUT altering sites.json desired state or generation!
	if eerr := mgr.ApplyEjectedBackends(ctx, "edge", afterSync.Generation, etag, map[string]bool{"be_backup02": true}); eerr != nil {
		t.Fatal(eerr)
	}
	reloadedMeta, _ := mgr.Get("edge")
	if reloadedMeta.Generation != afterSync.Generation {
		t.Fatalf("ApplyEjectedBackends must not bump site generation")
	}
	for _, be := range reloadedMeta.Upstreams[0].Backends {
		if !be.Enabled {
			t.Fatalf("ApplyEjectedBackends must not mutate desired Backend.Enabled in sites.json: %+v", reloadedMeta.Upstreams[0].Backends)
		}
	}
	vhEjBytes, _ := os.ReadFile(reloadedMeta.VHConfPath)
	if strings.Contains(string(vhEjBytes), "127.0.0.1:5002") || !strings.Contains(string(vhEjBytes), "127.0.0.1:5001") {
		t.Fatalf("expected only surviving backend 5001 in vhconf:\n%s", string(vhEjBytes))
	}
	// Bound access list must survive ejection render.
	if !strings.Contains(string(vhEjBytes), "realm "+accesslist.RealmPrefix+al.ID) {
		t.Fatalf("expected access list realm preserved after ejection:\n%s", string(vhEjBytes))
	}

	// Unbind cleanly removes realm, sub-context, and htpasswd.
	unbound, err := mgr.BindAccessList(ctx, "edge", nil)
	if err != nil {
		t.Fatal(err)
	}
	if unbound.AccessListID != "" {
		t.Fatalf("expected empty AccessListID after unbind")
	}
	if _, err := os.Stat(htpasswdPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected htpasswd removed after unbind, got err=%v", err)
	}
	vhUnbind, _ := os.ReadFile(unbound.VHConfPath)
	if strings.Contains(string(vhUnbind), accesslist.RealmPrefix) || strings.Contains(string(vhUnbind), "context /admin/") {
		t.Fatalf("expected managed realm & /admin/ context removed after unbind:\n%s", string(vhUnbind))
	}
}

func TestAccessListFailClosedRebuildEmptyDenyAllAndMultiSiteRollback(t *testing.T) {
	mgr, cfg, st := newTestManager(t, "httpdWorkers 2\ngroup nobody\n")
	ctx := context.Background()

	alMgr := &accesslist.Manager{Store: st}
	en := true
	al, _, err := alMgr.Create(ctx, accesslist.CreateRequest{
		Name:       "SharedGate",
		IPMode:     accesslist.IPModeOff,
		BasicUsers: []accesslist.BasicUserInput{{Username: "ops", Password: "ops-secret-password", Enabled: &en}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawAL, err := alMgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}

	siteA, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "alpha",
		Domain: "alpha.example.test",
		Backends: []Backend{
			{ID: "be_a1", Scheme: "http", Address: "127.0.0.1", Port: 6001, Weight: 1, Enabled: true},
			{ID: "be_a2", Scheme: "http", Address: "127.0.0.1", Port: 6002, Weight: 1, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	siteB, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "beta",
		Domain: "beta.example.test",
		Backends: []Backend{
			{ID: "be_b1", Scheme: "http", Address: "127.0.0.1", Port: 7001, Weight: 1, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	boundA, err := mgr.BindAccessList(ctx, "alpha", &rawAL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mgr.BindAccessList(ctx, "beta", &rawAL); err != nil {
		t.Fatal(err)
	}
	origAVH, _ := os.ReadFile(siteA.VHConfPath)
	etagA, err := mgr.GetVHConfETag("alpha")
	if err != nil {
		t.Fatal(err)
	}

	// 1. ApplyEjectedBackends and UpdateProxy must fail closed when AccessListResolver is nil, errors, or returns nil.
	cases := []struct {
		name     string
		resolver func(string) (*accesslist.AccessList, error)
	}{
		{"nil-resolver", nil},
		{"resolver-error", func(string) (*accesslist.AccessList, error) { return nil, errors.New("db unavailable") }},
		{"resolver-nil-list", func(string) (*accesslist.AccessList, error) { return nil, nil }},
	}
	for _, tc := range cases {
		mgr.AccessListResolver = tc.resolver
		if eerr := mgr.ApplyEjectedBackends(ctx, "alpha", boundA.Generation, etagA, map[string]bool{"be_a2": true}); eerr == nil {
			t.Fatalf("%s: expected ApplyEjectedBackends to fail closed", tc.name)
		}
		newTarget := "http://127.0.0.1:6999"
		if _, _, uerr := mgr.UpdateProxy(ctx, "alpha", QuickProxyRequest{Target: newTarget}); uerr == nil {
			t.Fatalf("%s: expected UpdateProxy to fail closed", tc.name)
		}
		afterVH, _ := os.ReadFile(siteA.VHConfPath)
		if !bytes.Equal(afterVH, origAVH) {
			t.Fatalf("%s: vhconf.conf was mutated despite fail-closed error", tc.name)
		}
	}

	// 2. Defense in depth: binding an AccessList with neither auth nor IP rules writes deny ALL.
	emptyAL := accesslist.AccessList{
		ID:     al.ID,
		Name:   "Empty",
		IPMode: accesslist.IPModeOff,
	}
	if _, berr := mgr.BindAccessList(ctx, "alpha", &emptyAL); berr != nil {
		t.Fatal(berr)
	}
	emptyVH, _ := os.ReadFile(siteA.VHConfPath)
	if !strings.Contains(string(emptyVH), "deny ALL") {
		t.Fatalf("expected deny ALL fail-closed rule for empty bound access list, got:\n%s", string(emptyVH))
	}
	// Restore valid binding before multi-site rollback test.
	boundA, err = mgr.BindAccessList(ctx, "alpha", &rawAL)
	if err != nil {
		t.Fatal(err)
	}
	preSyncVH, _ := os.ReadFile(siteA.VHConfPath)
	preSyncHT, _ := os.ReadFile(filepath.Join(cfg.OLSVHostsDir(), "alpha", accesslist.HtpasswdFilename))
	preSyncGen := boundA.Generation

	// 3. Multi-site sync rolls back site alpha when site beta fails mid-batch.
	origBetaVH, _ := os.ReadFile(siteB.VHConfPath)
	if werr := os.WriteFile(siteB.VHConfPath, []byte("context / {\n  unclosed\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	updatedAL := rawAL
	updatedAL.AuthRealmTitle = "Should Roll Back"
	if _, serr := mgr.SyncAccessListToSites(ctx, &updatedAL); serr == nil {
		t.Fatal("expected SyncAccessListToSites to fail on broken beta vhconf")
	}
	afterRBVH, _ := os.ReadFile(siteA.VHConfPath)
	afterRBHT, _ := os.ReadFile(filepath.Join(cfg.OLSVHostsDir(), "alpha", accesslist.HtpasswdFilename))
	afterRBSite, _ := mgr.Get("alpha")
	if !bytes.Equal(afterRBVH, preSyncVH) {
		t.Fatalf("expected alpha vhconf rolled back after beta failure:\n%s", string(afterRBVH))
	}
	if !bytes.Equal(afterRBHT, preSyncHT) {
		t.Fatal("expected alpha htpasswd rolled back after beta failure")
	}
	if afterRBSite.Generation != preSyncGen {
		t.Fatalf("expected alpha generation rolled back to %d, got %d", preSyncGen, afterRBSite.Generation)
	}
	// Restore beta vhconf.
	_ = os.WriteFile(siteB.VHConfPath, origBetaVH, 0o644)

	// 4. HardenVHostAuthDir validates strict <olsRoot>/conf confinement and symlink rejection.
	outsideHT := filepath.Join(t.TempDir(), accesslist.HtpasswdFilename)
	if herr := HardenVHostAuthDir(cfg.OLSRoot, outsideHT, 0); !errors.Is(herr, ErrValidation) {
		t.Fatalf("expected ErrValidation for outside htpasswd dir, got %v", herr)
	}
	confDirectHT := filepath.Join(cfg.OLSRoot, "conf", accesslist.HtpasswdFilename)
	if herr := HardenVHostAuthDir(cfg.OLSRoot, confDirectHT, 0); !errors.Is(herr, ErrValidation) {
		t.Fatalf("expected ErrValidation for conf root htpasswd dir, got %v", herr)
	}
	extDir := t.TempDir()
	symLink := filepath.Join(cfg.OLSVHostsDir(), "symauth")
	if serr := os.Symlink(extDir, symLink); serr == nil {
		if herr := HardenVHostAuthDir(cfg.OLSRoot, filepath.Join(symLink, accesslist.HtpasswdFilename), 0); !errors.Is(herr, ErrValidation) {
			t.Fatalf("expected ErrValidation for symlinked auth dir, got %v", herr)
		}
	}
	goodDirHT := filepath.Join(cfg.OLSVHostsDir(), "customauth", accesslist.HtpasswdFilename)
	if herr := HardenVHostAuthDir(cfg.OLSRoot, goodDirHT, ResolveOLSWorkerGID(cfg.OLSRoot)); herr != nil {
		t.Fatalf("HardenVHostAuthDir failed for valid dir: %v", herr)
	}
	if info, serr := os.Stat(filepath.Dir(goodDirHT)); serr != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("expected mode 0750 on hardened dir, got info=%v err=%v", info, serr)
	}

	// 5. Fallback path (m.Tx == nil): htpasswd write failure restores vhconf.conf.
	origTx := mgr.Tx
	mgr.Tx = nil
	defer func() { mgr.Tx = origTx }()
	alphaHTPath := filepath.Join(cfg.OLSVHostsDir(), "alpha", accesslist.HtpasswdFilename)
	savedHT, _ := os.ReadFile(alphaHTPath)
	_ = os.Remove(alphaHTPath)
	if merr := os.Mkdir(alphaHTPath, 0o750); merr != nil {
		t.Fatal(merr)
	}
	defer func() {
		_ = os.Remove(alphaHTPath)
		_ = os.WriteFile(alphaHTPath, savedHT, 0o640)
	}()
	if _, berr := mgr.BindAccessList(ctx, "alpha", &updatedAL); berr == nil {
		t.Fatal("expected BindAccessList fallback path to fail when htpasswd path is a directory")
	}
	afterFallbackVH, _ := os.ReadFile(siteA.VHConfPath)
	if !bytes.Equal(afterFallbackVH, preSyncVH) {
		t.Fatalf("expected vhconf.conf restored after fallback htpasswd write failure:\n%s", string(afterFallbackVH))
	}
}
