package site

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func newTestManager(t *testing.T, initialHTTPD string) (*Manager, config.Config, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	cfg.MetricsSHMPath = filepath.Join(dir, "metrics.shm")
	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OLSConfigPath(), []byte(initialHTTPD), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	tx := &olsconf.Transaction{
		Store:      st,
		OLSRoot:    cfg.OLSRoot,
		SkipTest:   true,
		SkipReload: true,
	}
	return &Manager{Store: st, Cfg: cfg, Tx: tx}, cfg, st
}

func makeSelfSignedPEM(t *testing.T, dnsName string, notBefore, notAfter time.Time) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBytes), string(keyBytes)
}

func TestParseTargetProfilesAndSlug(t *testing.T) {
	be, err := ParseTarget("127.0.0.1:3000")
	if err != nil || be.Scheme != "http" || be.Address != "127.0.0.1" || be.Port != 3000 || !be.Enabled {
		t.Fatalf("unexpected ParseTarget result: %+v err=%v", be, err)
	}
	uds, err := ParseTarget("uds:///run/litehttpd-apps/app.sock")
	if err != nil || uds.Scheme != "uds" || FormatBackendURL(uds) != "uds:///run/litehttpd-apps/app.sock" {
		t.Fatalf("unexpected uds target: %+v err=%v", uds, err)
	}
	httpsBe, err := ParseTarget("https://backend.internal:8443")
	if err != nil || httpsBe.Scheme != "https" || httpsBe.Port != 8443 {
		t.Fatalf("unexpected https target: %+v err=%v", httpsBe, err)
	}
	if _, err := ParseTarget("ftp://bad:21"); err == nil {
		t.Fatal("expected unsupported scheme error")
	}
	if _, err := ParseTarget("127.0.0.1:99999"); err == nil {
		t.Fatal("expected invalid port error")
	}
	if slug := NormalizeDomainSlug("API.Example.COM"); slug != "api-example-com" {
		t.Fatalf("unexpected slug: %q", slug)
	}
	if _, err := ValidateProfile("nonexistent"); err == nil {
		t.Fatal("expected error for unknown profile")
	}

	var decoded Backend
	if err := json.Unmarshal([]byte(`{"address":"127.0.0.1","port":8080}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Enabled {
		t.Fatal("expected Backend.Enabled to default to true when omitted")
	}
	if err := json.Unmarshal([]byte(`{"address":"127.0.0.1","port":8080,"enabled":false}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Enabled {
		t.Fatal("expected Backend.Enabled=false when explicitly set")
	}

	// All 11 behavioral profiles apply defaults properly.
	for _, p := range []string{
		ProfileWebApp, ProfileAPI, ProfileNextJS, ProfileAIChat, ProfileAIInference,
		ProfileWebSocket, ProfileMCP, ProfileStatic, ProfileSPA, ProfileWordPress, ProfilePHP, ProfileCustom,
	} {
		s := Site{Profile: p, Upstreams: []Upstream{{Name: "u", Backends: []Backend{{Scheme: "https", Address: "127.0.0.1", Port: 443, Enabled: true}}}}}
		warns := ApplyProfileDefaults(&s)
		if p == ProfileAIInference && len(warns) == 0 {
			t.Fatal("expected auth warning for ai-inference profile")
		}
		if p == ProfileAIChat && (!s.StreamingMode || s.Upstreams[0].InitTimeout != 300) {
			t.Fatalf("unexpected ai-chat defaults: %+v", s)
		}
	}
}

func TestQuickProxyMultiBackendUpdateAndProfiles(t *testing.T) {
	mgr, _, _ := newTestManager(t, "httpdWorkers 2\n")
	ctx := context.Background()

	forceHTTPS := true
	wsTrue := true
	created, warnings, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain:        "ai.example.test",
		Target:        "127.0.0.1:11434",
		Profile:       ProfileAIInference,
		ForceHTTPS:    &forceHTTPS,
		DefensePreset: "api-protect",
	})
	if err != nil {
		t.Fatalf("CreateQuickProxy failed: %v", err)
	}
	if created.Name != "ai-example-test" || !created.StreamingMode || created.Upstreams[0].MaxConns != 32 {
		t.Fatalf("unexpected created proxy: %+v warnings=%v", created, warnings)
	}
	vhBytes, _ := os.ReadFile(created.VHConfPath)
	vh := string(vhBytes)
	for _, want := range []string{"initTimeout             600", "maxConns                32", "respBuffer              0"} {
		if !strings.Contains(vh, want) {
			t.Fatalf("vhconf missing %q:\n%s", want, vh)
		}
	}
	htBytes, _ := ReadConfinedFile(created.DocRoot, ".htaccess", MaxHtaccessBytes)
	if !strings.Contains(string(htBytes), defense.BlockBegin) || !strings.Contains(string(htBytes), "CacheDisable /") || !strings.Contains(string(htBytes), "RewriteCond %{HTTPS} !=on") {
		t.Fatalf("unexpected .htaccess:\n%s", string(htBytes))
	}

	// Slug collision produces -2 suffix.
	second, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain:  "ai.example.test",
		Target:  "127.0.0.1:3000",
		Profile: ProfileNextJS,
	})
	if err != nil {
		t.Fatalf("second CreateQuickProxy failed: %v", err)
	}
	if second.Name != "ai-example-test-2" {
		t.Fatalf("expected collision slug ai-example-test-2, got %q", second.Name)
	}

	// UpdateProxy switches to multi-backend loadbalancer and enables websocket.
	updated, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{
		Backends: []Backend{
			{Scheme: "http", Address: "127.0.0.1", Port: 3001, Weight: 2, Enabled: true},
			{Scheme: "http", Address: "127.0.0.1", Port: 3002, Weight: 1, Enabled: true},
		},
		WebSocket: &wsTrue,
		Routes: []Route{
			{ID: "api", MatchType: "prefix", Path: "/api/", Action: "proxy", Upstream: "proxy_" + created.Name, StripPrefix: true},
			{ID: "old", MatchType: "prefix", Path: "/old/", Action: "redirect", Target: "/new/", StatusCode: 302},
			{ID: "deny", MatchType: "prefix", Path: "/secret/", Action: "deny"},
			{ID: "assets", MatchType: "prefix", Path: "/assets/", Action: "static"},
		},
	})
	if err != nil {
		t.Fatalf("UpdateProxy failed: %v", err)
	}
	if len(updated.Upstreams[0].Backends) != 2 {
		t.Fatalf("expected 2 backends, got %+v", updated.Upstreams)
	}
	vhAfterBytes, _ := os.ReadFile(updated.VHConfPath)
	vhAfter := string(vhAfterBytes)
	for _, want := range []string{"type                    loadbalancer", "proxy::proxy_ai-example-test_b1,proxy::proxy_ai-example-test_b1,proxy::proxy_ai-example-test_b2", "websocket /", "# litehttpd:stripPrefix 1", "type                    redirect", "statusCode              302"} {
		if !strings.Contains(vhAfter, want) {
			t.Fatalf("updated vhconf missing %q:\n%s", want, vhAfter)
		}
	}

	// PHP profile creates starter index.php without wp-content/uploads.
	phpSite, err := mgr.Create(ctx, CreateRequest{
		Name:    "phpapp",
		Domain:  "php.example.test",
		Profile: ProfilePHP,
	})
	if err != nil {
		t.Fatalf("create php site failed: %v", err)
	}
	if _, serr := os.Stat(filepath.Join(phpSite.DocRoot, "wp-content", "uploads")); !os.IsNotExist(serr) {
		t.Fatal("php profile should not create wp-content/uploads")
	}
}

func TestZeroDriftListSitesDetailCustomSSLAndCerts(t *testing.T) {
	mgr, cfg, st := newTestManager(t, `httpdWorkers 2
listener HTTP {
  address *:80
  secure 0
  map native native.example.test
}
virtualhost native {
  vhRoot $SERVER_ROOT/native
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
`)
	ctx := context.Background()
	nativeVHDir := filepath.Join(cfg.OLSVHostsDir(), "native")
	nativeDocRoot := filepath.Join(cfg.OLSRoot, "native", "public")
	_ = os.MkdirAll(nativeVHDir, 0o755)
	_ = os.MkdirAll(nativeDocRoot, 0o755)
	_ = os.WriteFile(filepath.Join(nativeVHDir, "vhconf.conf"), []byte(`docRoot $VH_ROOT/public
extprocessor backend_native {
  type proxy
  address http://127.0.0.1:9000
}
context / {
  type proxy
  handler backend_native
}
`), 0o644)

	// Legacy sites.json without enabled field defaults Enabled=true.
	legacy := `{"sites":[{"name":"legacysite","domain":"legacy.example.test","template":"static","doc_root":"` + nativeDocRoot + `","vh_root":"` + filepath.Join(cfg.OLSRoot, "native") + `","vh_conf_path":"` + filepath.Join(nativeVHDir, "vhconf.conf") + `","created_at":"2026-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(st.Path(sitesFile), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	sites, err := mgr.ListSites()
	if err != nil {
		t.Fatalf("ListSites failed: %v", err)
	}
	if len(sites) != 2 {
		t.Fatalf("expected legacy + imported native site, got %d: %+v", len(sites), sites)
	}
	var foundNative, foundLegacy bool
	for _, s := range sites {
		if s.Name == "native" {
			foundNative = true
			if s.ManagedState != ManagedStateImported || s.Domain != "native.example.test" || s.UpstreamPort != 9000 {
				t.Fatalf("unexpected imported native site: %+v", s)
			}
		}
		if s.Name == "legacysite" {
			foundLegacy = true
			if !s.Enabled || len(s.Domains) != 1 {
				t.Fatalf("expected legacy site Enabled=true and Domains synced, got %+v", s)
			}
		}
	}
	if !foundNative || !foundLegacy {
		t.Fatalf("missing expected sites in ListSites: %+v", sites)
	}

	// Imported vhost must NOT be written into sites.json.
	managed, err := mgr.List()
	if err != nil || len(managed) != 1 {
		t.Fatalf("expected only 1 managed site in sites.json, got %+v err=%v", managed, err)
	}

	// GetSiteDetail + UpdateSiteDetail with ETag check & 5D defense block merge.
	det, err := mgr.GetSiteDetail(ctx, "native")
	if err != nil {
		t.Fatalf("GetSiteDetail failed: %v", err)
	}
	if _, _, uerr := mgr.UpdateSiteDetail(ctx, "native", SiteDetailUpdate{
		ExpectedVHETag: "wrong-etag",
		Detail:         det.Detail,
	}); !errors.Is(uerr, olsconf.ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict, got %v", uerr)
	}
	pol, _ := defense.Preset("monitor")
	det.Detail.General.EnableGzip = "1"
	updDet, _, err := mgr.UpdateSiteDetail(ctx, "native", SiteDetailUpdate{
		ExpectedVHETag:    det.VHConfETag,
		ExpectedHTTPDETag: det.HTTPDETag,
		Detail:            det.Detail,
		ListenerBindings:  []olsconf.ListenerBinding{{ListenerName: "HTTP", Domains: "native.example.test, www.native.example.test"}},
		DefensePolicy:     &pol,
	})
	if err != nil {
		t.Fatalf("UpdateSiteDetail failed: %v", err)
	}
	if !updDet.HasDefenseBlock || updDet.Detail.General.EnableGzip != "1" {
		t.Fatalf("unexpected updated detail: %+v", updDet)
	}

	// ImportCustomSSL validates pair match and writes confined 0644/0600 files.
	certPEM, keyPEM := makeSelfSignedPEM(t, "native.example.test", time.Now().Add(-time.Hour), time.Now().Add(45*24*time.Hour))
	_, badKey := makeSelfSignedPEM(t, "other.example.test", time.Now().Add(-time.Hour), time.Now().Add(45*24*time.Hour))
	if _, _, serr := mgr.ImportCustomSSL(ctx, "native", certPEM, badKey, ""); serr == nil {
		t.Fatal("expected cert/key mismatch error")
	}
	sslSite, ci, err := mgr.ImportCustomSSL(ctx, "native", certPEM, keyPEM, "")
	if err != nil {
		t.Fatalf("ImportCustomSSL failed: %v", err)
	}
	if !sslSite.SSLEnabled || !ci.Valid || ci.Source != "custom" || ci.DaysRemaining < 40 {
		t.Fatalf("unexpected ImportCustomSSL result: site=%+v cert=%+v", sslSite, ci)
	}
	certStat, _ := os.Stat(sslSite.CertPath)
	keyStat, _ := os.Stat(sslSite.KeyPath)
	if certStat.Mode().Perm() != 0o644 || keyStat.Mode().Perm() != 0o600 {
		t.Fatalf("unexpected cert/key perms: cert=%o key=%o", certStat.Mode().Perm(), keyStat.Mode().Perm())
	}

	// ListCertificates & ListPublishedPorts.
	certs, err := mgr.ListCertificates(ctx)
	if err != nil || len(certs) == 0 {
		t.Fatalf("expected >=1 certificate, got %+v err=%v", certs, err)
	}
	ports := mgr.ListPublishedPorts()
	if ports[9000] != "native" {
		t.Fatalf("expected port 9000 mapped to native, got %+v", ports)
	}
}
