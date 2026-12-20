package site

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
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

func TestAccessListEdgeAuthHtaccessSyncUnbindAndConfinement(t *testing.T) {
	mgr, cfg, st := newTestManager(t, "httpdWorkers 2\ngroup nobody\n")
	ctx := context.Background()

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	alMgr := &accesslist.Manager{Store: st}
	al, _, err := alMgr.Create(ctx, accesslist.CreateRequest{
		Name:             "EdgeOnly",
		IPMode:           accesslist.IPModeOff,
		EdgeAuthMode:     accesslist.EdgeAuthModeNative,
		EdgeAPIKeyHeader: "X-Edge-Key",
		EdgeJWT: &accesslist.EdgeJWTConfig{
			Enabled:     true,
			Mode:        accesslist.EdgeJWTModeEdDSA,
			EdDSAPubKey: pubB64,
			Issuer:      "https://idp.example.test",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, key1, err := alMgr.AddEdgeAPIKey(ctx, al.ID, "k1", "60/60s")
	if err != nil {
		t.Fatal(err)
	}
	rawAL, err := alMgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}

	proxySite, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "edgeauth",
		Domain: "edgeauth.example.test",
		Backends: []Backend{
			{ID: "be_1", Scheme: "http", Address: "127.0.0.1", Port: 9001, Weight: 1, Enabled: true},
			{ID: "be_2", Scheme: "http", Address: "127.0.0.1", Port: 9002, Weight: 1, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	htaccessPath := filepath.Join(proxySite.DocRoot, ".htaccess")
	userRules := "# User header\nRewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n"
	if werr := os.WriteFile(htaccessPath, []byte(userRules), 0o644); werr != nil {
		t.Fatal(werr)
	}

	// Bind Edge-Auth-only AccessList: must NOT inject deny ALL into vhconf.conf!
	bound, err := mgr.BindAccessList(ctx, "edgeauth", &rawAL)
	if err != nil {
		t.Fatalf("BindAccessList EdgeAuth failed: %v", err)
	}
	vhBytes, _ := os.ReadFile(bound.VHConfPath)
	if strings.Contains(string(vhBytes), "deny ALL") {
		t.Fatalf("Edge-Auth-only AccessList must not inject deny ALL into vhconf.conf:\n%s", string(vhBytes))
	}
	htBytes, err := os.ReadFile(htaccessPath)
	if err != nil {
		t.Fatal(err)
	}
	ht := string(htBytes)
	for _, want := range []string{
		accesslist.EdgeAuthBlockBegin,
		"EdgeApiKeyHeader X-Edge-Key",
		"label=k1 rate=60/60s",
		"EdgeJwtVerify eddsa:pub:" + pubB64 + " iss=https://idp.example.test",
		accesslist.EdgeAuthBlockEnd,
		userRules,
	} {
		if !strings.Contains(ht, want) {
			t.Fatalf("synced .htaccess missing %q:\n%s", want, ht)
		}
	}

	// Plaintext secret must never appear in .htaccess.
	if strings.Contains(ht, key1.Secret) {
		t.Fatal("plaintext Edge API key leaked into .htaccess")
	}

	// Sync update via OnChange propagates newly added key into .htaccess.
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
	if _, _, aerr := alMgr.AddEdgeAPIKey(ctx, al.ID, "k2", "100/10s"); aerr != nil {
		t.Fatal(aerr)
	}
	htUpdated, _ := os.ReadFile(htaccessPath)
	if !strings.Contains(string(htUpdated), "label=k2 rate=100/10s") || !strings.Contains(string(htUpdated), userRules) {
		t.Fatalf("expected k2 synced and user rules preserved:\n%s", string(htUpdated))
	}

	// ApplyEjectedBackends preserves no deny ALL for Edge-Auth-only site.
	etag, err := mgr.GetVHConfETag("edgeauth")
	if err != nil {
		t.Fatal(err)
	}
	afterSync, _ := mgr.Get("edgeauth")
	if eerr := mgr.ApplyEjectedBackends(ctx, "edgeauth", afterSync.Generation, etag, map[string]bool{"be_2": true}); eerr != nil {
		t.Fatalf("ApplyEjectedBackends failed: %v", eerr)
	}
	vhEj, _ := os.ReadFile(afterSync.VHConfPath)
	if strings.Contains(string(vhEj), "deny ALL") {
		t.Fatalf("ApplyEjectedBackends must not inject deny ALL for Edge-Auth-only list:\n%s", string(vhEj))
	}

	// hs256_file outside <olsRoot>/conf must be rejected.
	badHS := rawAL
	badHS.EdgeJWT = &accesslist.EdgeJWTConfig{
		Enabled:         true,
		Mode:            accesslist.EdgeJWTModeHS256File,
		HS256SecretFile: "/etc/conf/jwt.secret",
	}
	if _, berr := mgr.BindAccessList(ctx, "edgeauth", &badHS); !errors.Is(berr, ErrValidation) {
		t.Fatalf("expected ErrValidation for hs256_secret_file outside OLSRoot/conf, got %v", berr)
	}

	// Valid hs256_file under <olsRoot>/conf/vhosts/edgeauth/lht_jwt.secret succeeds.
	validHSPath := filepath.Join(cfg.OLSVHostsDir(), "edgeauth", "lht_jwt.secret")
	goodHS := rawAL
	goodHS.EdgeJWT = &accesslist.EdgeJWTConfig{
		Enabled:         true,
		Mode:            accesslist.EdgeJWTModeHS256File,
		HS256SecretFile: validHSPath,
	}
	if _, berr := mgr.BindAccessList(ctx, "edgeauth", &goodHS); berr != nil {
		t.Fatalf("expected valid hs256_secret_file to succeed, got %v", berr)
	}
	htHS, _ := os.ReadFile(htaccessPath)
	if !strings.Contains(string(htHS), "EdgeJwtVerify hs256:file:"+validHSPath) {
		t.Fatalf("expected hs256:file directive in .htaccess:\n%s", string(htHS))
	}

	// Unbind removes ONLY the managed Edge Auth block and leaves user rules intact.
	if _, uerr := mgr.BindAccessList(ctx, "edgeauth", nil); uerr != nil {
		t.Fatalf("unbind failed: %v", uerr)
	}
	htAfterUnbind, _ := os.ReadFile(htaccessPath)
	if strings.Contains(string(htAfterUnbind), accesslist.EdgeAuthBlockBegin) || strings.Contains(string(htAfterUnbind), accesslist.EdgeAuthBlockEnd) {
		t.Fatalf("expected Edge Auth markers removed on unbind:\n%s", string(htAfterUnbind))
	}
	if !strings.Contains(string(htAfterUnbind), userRules) {
		t.Fatalf("user rules were damaged on unbind:\ngot:  %q\nwant: %q", string(htAfterUnbind), userRules)
	}

	// Malformed existing markers fail closed.
	if werr := os.WriteFile(htaccessPath, []byte(accesslist.EdgeAuthBlockBegin+"\nEdgeApiKey Off\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if _, berr := mgr.BindAccessList(ctx, "edgeauth", &rawAL); !errors.Is(berr, ErrValidation) {
		t.Fatalf("expected ErrValidation on unclosed managed marker, got %v", berr)
	}
}

func TestEdgeAuthFailClosedDocRootAllowOverrideNonTxConflictAndRollback(t *testing.T) {
	mgr, cfg, st := newTestManager(t, "httpdWorkers 2\ngroup nobody\n")
	ctx := context.Background()

	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x55 + i)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	alMgr := &accesslist.Manager{Store: st}
	al, _, err := alMgr.Create(ctx, accesslist.CreateRequest{
		Name:         "EdgeStrict",
		IPMode:       accesslist.IPModeOff,
		EdgeAuthMode: accesslist.EdgeAuthModeNative,
		EdgeJWT: &accesslist.EdgeJWTConfig{
			Enabled:     true,
			Mode:        accesslist.EdgeJWTModeEdDSA,
			EdDSAPubKey: pubB64,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawAL, err := alMgr.GetRaw(al.ID)
	if err != nil {
		t.Fatal(err)
	}

	s, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "strictedge",
		Domain: "strictedge.example.test",
		Backends: []Backend{
			{ID: "be_s1", Scheme: "http", Address: "127.0.0.1", Port: 9101, Weight: 1, Enabled: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// (a1) Empty DocRoot must fail closed when binding EdgeAuth-only list.
	sites, err := mgr.listManaged()
	if err != nil {
		t.Fatal(err)
	}
	origDocRoot := s.DocRoot
	sites[0].DocRoot = ""
	if serr := mgr.saveManaged(sites); serr != nil {
		t.Fatal(serr)
	}
	if _, berr := mgr.BindAccessList(ctx, "strictedge", &rawAL); !errors.Is(berr, ErrValidation) {
		t.Fatalf("expected ErrValidation for empty DocRoot on EdgeAuth bind, got %v", berr)
	}

	// (a2) Missing DocRoot directory must fail closed.
	sites[0].DocRoot = filepath.Join(t.TempDir(), "does-not-exist")
	if serr := mgr.saveManaged(sites); serr != nil {
		t.Fatal(serr)
	}
	if _, berr := mgr.BindAccessList(ctx, "strictedge", &rawAL); !errors.Is(berr, ErrValidation) {
		t.Fatalf("expected ErrValidation for missing DocRoot on EdgeAuth bind, got %v", berr)
	}

	// (a3) Symlink DocRoot must fail closed.
	symDoc := filepath.Join(t.TempDir(), "symdoc")
	if serr := os.Symlink(origDocRoot, symDoc); serr == nil {
		sites[0].DocRoot = symDoc
		if serr := mgr.saveManaged(sites); serr != nil {
			t.Fatal(serr)
		}
		if _, berr := mgr.BindAccessList(ctx, "strictedge", &rawAL); !errors.Is(berr, ErrValidation) {
			t.Fatalf("expected ErrValidation for symlink DocRoot on EdgeAuth bind, got %v", berr)
		}
	}

	// Restore real DocRoot.
	sites[0].DocRoot = origDocRoot
	if serr := mgr.saveManaged(sites); serr != nil {
		t.Fatal(serr)
	}

	// (a4) vhconf with allowOverride 0 must fail closed for EdgeAuth.
	origVH, err := os.ReadFile(s.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	disabledVH := strings.Replace(string(origVH), "allowOverride             255", "allowOverride             0", 1)
	if werr := os.WriteFile(s.VHConfPath, []byte(disabledVH), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if _, berr := mgr.BindAccessList(ctx, "strictedge", &rawAL); !errors.Is(berr, ErrValidation) {
		t.Fatalf("expected ErrValidation when allowOverride is 0, got %v", berr)
	}
	if werr := os.WriteFile(s.VHConfPath, origVH, 0o644); werr != nil {
		t.Fatal(werr)
	}

	// (b) Non-Tx concurrent .htaccess modification is detected via ETag check before mutating vhconf.
	origTx := mgr.Tx
	mgr.Tx = nil
	defer func() { mgr.Tx = origTx }()

	htaccessPath := filepath.Join(origDocRoot, ".htaccess")
	initialHT := "# initial\n"
	if werr := os.WriteFile(htaccessPath, []byte(initialHT), 0o644); werr != nil {
		t.Fatal(werr)
	}
	plan, err := mgr.prepareAccessListSync(sites[0], &rawAL)
	if err != nil {
		t.Fatalf("prepareAccessListSync failed: %v", err)
	}
	concurrentHT := "# BEGIN LITEHTTPD-DEFENSE\nBotChallenge On\n# END LITEHTTPD-DEFENSE\n"
	if werr := os.WriteFile(htaccessPath, []byte(concurrentHT), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if cerr := mgr.commitAccessListNonTx(plan, false, nil); !errors.Is(cerr, ErrConflict) {
		t.Fatalf("expected ErrConflict on concurrent .htaccess modification, got %v", cerr)
	}
	afterHT, _ := os.ReadFile(htaccessPath)
	if string(afterHT) != concurrentHT {
		t.Fatalf("concurrent .htaccess content was clobbered: %q", string(afterHT))
	}
	afterVH, _ := os.ReadFile(s.VHConfPath)
	if !bytes.Equal(afterVH, origVH) {
		t.Fatalf("vhconf should remain untouched on .htaccess ETag conflict")
	}

	// Also verify concurrent creation when !hadHTAccess triggers ErrConflict.
	if rerr := os.Remove(htaccessPath); rerr != nil {
		t.Fatal(rerr)
	}
	planNew, err := mgr.prepareAccessListSync(sites[0], &rawAL)
	if err != nil {
		t.Fatalf("prepareAccessListSync for new .htaccess failed: %v", err)
	}
	if werr := os.WriteFile(htaccessPath, []byte(concurrentHT), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if err := mgr.commitAccessListNonTx(planNew, false, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on concurrent .htaccess creation, got %v", err)
	}

	// (c) Rollback fallback when m.Tx != nil and SnapshotID == "" restores vhconf, htpasswd, and .htaccess.
	mgr.Tx = origTx
	htpasswdPath := filepath.Join(cfg.OLSVHostsDir(), "strictedge", accesslist.HtpasswdFilename)
	prevHTPasswd := []byte("ops:$6$fakehash\n")
	if err := HardenVHostAuthDir(cfg.OLSRoot, htpasswdPath, planNew.workerGID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(htpasswdPath, prevHTPasswd, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.VHConfPath, []byte("# mutated vhconf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(htpasswdPath, []byte("corrupted\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(htaccessPath, []byte("# mutated htaccess\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rbErr := mgr.rollbackAccessListChanges(ctx, planNew, "", true, prevHTPasswd); rbErr != nil {
		t.Fatalf("rollbackAccessListChanges fallback failed: %v", rbErr)
	}
	restoredVH, _ := os.ReadFile(s.VHConfPath)
	restoredHTP, _ := os.ReadFile(htpasswdPath)
	if !bytes.Equal(restoredVH, origVH) {
		t.Fatalf("expected vhconf restored on empty SnapshotID fallback")
	}
	if !bytes.Equal(restoredHTP, prevHTPasswd) {
		t.Fatalf("expected htpasswd restored on empty SnapshotID fallback, got %q", string(restoredHTP))
	}
	if _, serr := os.Stat(htaccessPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected newly created .htaccess removed on empty SnapshotID fallback, err=%v", serr)
	}
}

func TestValidateEdgeJWTSecretFileDirectlyUnderOLSConf(t *testing.T) {
	tmp := t.TempDir()
	olsRoot := filepath.Join(tmp, "lsws")
	confDir := filepath.Join(olsRoot, "conf")
	docRoot := filepath.Join(tmp, "www", "site-a", "public")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(docRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	directKey := filepath.Join(confDir, "edge_hs256.key")
	if err := os.WriteFile(directKey, []byte("0123456789abcdef0123456789abcdef"), 0o640); err != nil {
		t.Fatal(err)
	}
	al := accesslist.AccessList{
		ID:           "al_1234567890ab",
		Name:         "direct-conf-key",
		EdgeAuthMode: accesslist.EdgeAuthModeNative,
		EdgeJWT: &accesslist.EdgeJWTConfig{
			Enabled:         true,
			Mode:            accesslist.EdgeJWTModeHS256File,
			HS256SecretFile: directKey,
		},
	}
	if err := ValidateEdgeJWTSecretFileForSite(olsRoot, docRoot, al); err != nil {
		t.Fatalf("expected file directly inside <olsRoot>/conf to pass, got: %v", err)
	}

	outside := filepath.Join(tmp, "outside.key")
	if err := os.WriteFile(outside, []byte("0123456789abcdef0123456789abcdef"), 0o640); err != nil {
		t.Fatal(err)
	}
	escapeLink := filepath.Join(confDir, "escape.key")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatal(err)
	}
	al.EdgeJWT.HS256SecretFile = escapeLink
	if err := ValidateEdgeJWTSecretFileForSite(olsRoot, docRoot, al); err == nil {
		t.Fatal("expected symlink escaping <olsRoot>/conf to be rejected")
	}
}
