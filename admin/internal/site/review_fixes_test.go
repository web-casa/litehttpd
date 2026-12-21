package site

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func boolPtr(v bool) *bool { return &v }

func TestConfigInjectionValidationAndSafeHeredoc(t *testing.T) {
	badTargets := []string{
		"127.0.0.1:3000\n#inj",
		"127.0.0.1:3000\r\nfoo",
		"127.0.0.1:3000\x00bar",
		"http://127.0.0.1:3000{bad}",
		"http://127.0.0.1:3000#frag",
		"http://127.0.0.1:3000 bad",
		"http://127.0.0.1:3000\tbad",
		"http://127.0.0.1:3000\x01bad",
		"http://127.0.0.1:3000\x7fbad",
		"http://user:pass@127.0.0.1:3000",
		"http://127.0.0.1:3000/subpath",
		"uds://relative/app.sock",
		"uds:///run/../etc/app.sock",
		"uds:///run/app.sock\nfoo",
	}
	for _, raw := range badTargets {
		if _, err := ParseTarget(raw); !errors.Is(err, ErrValidation) {
			t.Fatalf("ParseTarget(%q) expected ErrValidation, got %v", raw, err)
		}
	}
	if _, err := normalizeBackends([]Backend{{Scheme: "http", Address: "127.0.0.1\n#inj", Port: 3000, Enabled: true}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for injected backend address, got %v", err)
	}
	if _, err := normalizeBackends([]Backend{{Scheme: "uds", Address: "/run/php/ok.sock", Port: 80, Enabled: true}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for uds backend with non-zero port, got %v", err)
	}

	badRoutes := [][]Route{
		{{Path: "api/", Action: "proxy"}},
		{{Path: "/api/ bad", Action: "proxy"}},
		{{Path: "/api/{x}", Action: "proxy"}},
		{{Path: "/api/#c", Action: "proxy"}},
		{{Path: "/api/", Action: "spa"}},
		{{Path: "/api/", Action: "php"}},
		{{Path: "/api/", Action: "redirect", Target: "/new/", StatusCode: 200}},
		{{Path: "/api/", Action: "redirect", Target: "//evil.com/x", StatusCode: 302}},
		{{Path: "/api/", Action: "redirect", Target: "javascript:alert(1)", StatusCode: 301}},
		{{Path: "/api/", Action: "proxy", Upstream: "bad name!"}},
		{{Path: "/api/", Action: "proxy", Target: "http://127.0.0.1:3000\nfoo"}},
		{{Path: "/api/", Action: "static", Target: "../etc/passwd"}},
		{{Path: "/api/", Action: "proxy", ExtraHeaders: "X-A: 1\r\nX-B: 2"}},
		{{Path: "/api/", Action: "proxy", ExtraHeaders: "X-A: 1\x00"}},
		{{Path: "/api/", Action: "proxy", ExtraHeaders: "X-A: {bad}"}},
	}
	for i, rs := range badRoutes {
		if _, err := validateRoutes(rs); !errors.Is(err, ErrValidation) {
			t.Fatalf("badRoutes[%d] expected ErrValidation, got %v", i, err)
		}
	}
	for _, badWS := range []string{"ws", "/ws bad", "/ws\n", "/ws{x}", "/ws#c"} {
		if err := validateWebSocketPath(badWS); !errors.Is(err, ErrValidation) {
			t.Fatalf("validateWebSocketPath(%q) expected ErrValidation, got %v", badWS, err)
		}
	}

	// ExtraHeaders containing literal END_extraHeaders must choose a collision-free marker and round-trip.
	mgr, _, _ := newTestManager(t, "httpdWorkers 2\n")
	created, _, err := mgr.CreateQuickProxy(context.Background(), QuickProxyRequest{
		Domain: "hdr.example.test",
		Target: "http://127.0.0.1:3000",
		Routes: []Route{{
			Path:         "/",
			Action:       "proxy",
			ExtraHeaders: "set X-One 1\nEND_extraHeaders\nset X-Two 2",
		}},
	})
	if err != nil {
		t.Fatalf("CreateQuickProxy with colliding heredoc marker failed: %v", err)
	}
	vhBytes, _ := os.ReadFile(created.VHConfPath)
	vh := string(vhBytes)
	if !strings.Contains(vh, "<<<END_extraHeaders_2") || !strings.Contains(vh, "\n  END_extraHeaders_2\n") {
		t.Fatalf("expected collision-free END_extraHeaders_2 marker, got:\n%s", vh)
	}
	if _, verr := olsconf.VerifyRoundTrip(vh); verr != nil {
		t.Fatalf("vhconf failed round-trip: %v", verr)
	}
	htBytes, _ := os.ReadFile(filepath.Join(created.DocRoot, ".htaccess"))
	if strings.Contains(string(htBytes), "Options -Indexes") {
		t.Fatalf("reverse proxy .htaccess must NOT emit Options -Indexes (causes HTTP 403 on empty docRoot /), got:\n%s", string(htBytes))
	}

	// Imported vhost with unsafe name or escaping configFile must be skipped/rejected.
	escMgr, escCfg, _ := newTestManager(t, `httpdWorkers 2
virtualhost ../evil {
  vhRoot /tmp
  configFile /etc/cron.d/evil
}
virtualhost outside {
  vhRoot /tmp
  configFile /etc/cron.d/x
}
virtualhost good {
  vhRoot $SERVER_ROOT/good
  configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
`)
	goodVHDir := filepath.Join(escCfg.OLSVHostsDir(), "good")
	_ = os.MkdirAll(goodVHDir, 0o755)
	_ = os.WriteFile(filepath.Join(goodVHDir, "vhconf.conf"), []byte("docRoot $VH_ROOT/public\n"), 0o644)
	sites, err := escMgr.ListSites()
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 || sites[0].Name != "good" {
		t.Fatalf("expected only safe imported vhost 'good', got %+v", sites)
	}
	certPEM, keyPEM := makeSelfSignedPEM(t, "outside.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if _, _, serr := escMgr.ImportCustomSSL(context.Background(), "outside", certPEM, keyPEM, ""); !errors.Is(serr, ErrValidation) {
		t.Fatalf("expected ErrValidation importing SSL to outside configFile, got %v", serr)
	}
	if _, _, serr := escMgr.ImportCustomSSL(context.Background(), "../evil", certPEM, keyPEM, ""); !errors.Is(serr, ErrBadSiteName) {
		t.Fatalf("expected ErrBadSiteName for ../evil, got %v", serr)
	}

	// Symlink inside conf/ escaping to external file must be rejected.
	symDir := filepath.Join(escCfg.OLSVHostsDir(), "symvh")
	_ = os.MkdirAll(symDir, 0o755)
	extFile := filepath.Join(t.TempDir(), "outside.conf")
	_ = os.WriteFile(extFile, []byte("docRoot /tmp\n"), 0o644)
	_ = os.Symlink(extFile, filepath.Join(symDir, "vhconf.conf"))
	if _, cerr := confineVHConfPath(escCfg.OLSRoot, filepath.Join(symDir, "vhconf.conf")); !errors.Is(cerr, ErrValidation) {
		t.Fatalf("expected ErrValidation for symlink-escaping vhconf, got %v", cerr)
	}
}

func TestProxyFidelityNonDestructiveUpdateAndFlags(t *testing.T) {
	mgr, cfg, _ := newTestManager(t, "httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\nlistener Alt8080 {\n  address *:8080\n  secure 0\n}\n")
	ctx := context.Background()

	// 1. Explicit false overrides on ai-chat (streaming_mode) & nextjs (websocket) + AutoSSL warning.
	created, warnings, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain:        "flags.example.test",
		Target:        "http://127.0.0.1:3000",
		Profile:       ProfileAIChat,
		StreamingMode: boolPtr(false),
		WebSocket:     boolPtr(true),
		WebSocketPath: "/socket",
		ForceHTTPS:    boolPtr(true),
		DefensePreset: "api-protect",
		AutoSSL:       true,
	})
	if err != nil {
		t.Fatalf("CreateQuickProxy failed: %v", err)
	}
	if created.StreamingMode {
		t.Fatal("expected explicit streaming_mode: false to override ai-chat default")
	}
	if created.WebSocketPath != "/socket" {
		t.Fatalf("expected WebSocketPath /socket persisted, got %q", created.WebSocketPath)
	}
	foundAutoSSLWarn := false
	for _, w := range warnings {
		if strings.Contains(w, "/api/v1/sites/"+created.Name+"/ssl") {
			foundAutoSSLWarn = true
		}
	}
	if !foundAutoSSLWarn {
		t.Fatalf("expected explicit auto_ssl warning, got %v", warnings)
	}

	nextSite, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Domain:    "next.example.test",
		Target:    "http://127.0.0.1:3001",
		Profile:   ProfileNextJS,
		WebSocket: boolPtr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	nextVH, _ := os.ReadFile(nextSite.VHConfPath)
	if strings.Contains(string(nextVH), "websocket ") {
		t.Fatalf("expected explicit websocket: false to override nextjs default:\n%s", nextVH)
	}

	// 2. Add detail-editor settings (vhssl, accessControl, custom rewrite, custom extproc, custom context, custom ws).
	customVH := `docRoot                   ` + created.DocRoot + `
enableGzip                1
enableBr                  1

rewrite {
  enable                  1
  autoLoadHtaccess        0
  rules                   RewriteRule ^/legacy$ /new [R=302,L]
}

vhssl {
  keyFile                 /etc/ssl/custom.key
  certFile                /etc/ssl/custom.pem
}

accessControl {
  allow                   10.0.0.0/8
  deny                    ALL
}

expires {
  enableExpires           1
  expiresDefault          A3600
}

extprocessor custom_ep {
  type                    proxy
  address                 http://127.0.0.1:9999
}

context /.well-known/acme-challenge/ {
  type                    static
  location                ` + cfg.ACMEChallengeDir() + `
}

context /custom-detail/ {
  type                    static
  location                ` + created.DocRoot + `
  allowBrowse             1
}

websocket /custom-ws {
  address                 127.0.0.1:8888
}

extprocessor proxy_` + created.Name + ` {
  type                    proxy
  address                 http://127.0.0.1:3000
}

context / {
  type                    proxy
  handler                 proxy_` + created.Name + `
}

websocket /socket {
  address                 127.0.0.1:3000
}
`
	if werr := os.WriteFile(created.VHConfPath, []byte(customVH), 0o644); werr != nil {
		t.Fatal(werr)
	}

	// 3. UpdateProxy with sub-path target, strip_prefix, force_https=false, clear_defense_preset=true.
	updated, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{
		Target:             "http://127.0.0.1:3100",
		ForceHTTPS:         boolPtr(false),
		ClearDefensePreset: true,
		Routes: []Route{
			{Path: "/", Action: "proxy"},
			{Path: "/api/", Action: "proxy", Target: "http://127.0.0.1:4000", StripPrefix: true},
		},
	})
	if err != nil {
		t.Fatalf("UpdateProxy failed: %v", err)
	}
	if updated.WebSocketPath != "/socket" {
		t.Fatalf("expected WebSocketPath /socket preserved, got %q", updated.WebSocketPath)
	}
	if updated.DefensePreset != "" || updated.ForceHTTPS {
		t.Fatalf("expected DefensePreset cleared and ForceHTTPS=false, got %+v", updated)
	}
	vhBytes, _ := os.ReadFile(updated.VHConfPath)
	vh := string(vhBytes)
	for _, want := range []string{
		"certFile                /etc/ssl/custom.pem",
		"deny                    ALL",
		"expiresDefault          A3600",
		"extprocessor custom_ep",
		"context /custom-detail/",
		"websocket /custom-ws",
		"websocket /socket",
		"extprocessor ext_" + created.Name + "_r1",
		"http://127.0.0.1:4000",
		"handler                 ext_" + created.Name + "_r1",
		"RewriteRule ^/legacy$ /new [R=302,L]",
		stripPrefixBegin,
		"RewriteRule ^/api/?(.*)$ http://ext_" + created.Name + "_r1/$1 [P,L]",
		stripPrefixEnd,
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("non-destructive UpdateProxy missing %q:\n%s", want, vh)
		}
	}
	htBytes, _ := ReadConfinedFile(updated.DocRoot, ".htaccess", MaxHtaccessBytes)
	ht := string(htBytes)
	if strings.Contains(ht, defense.BlockBegin) || strings.Contains(ht, forceHTTPSBegin) || strings.Contains(ht, "RewriteCond %{HTTPS} !=on") {
		t.Fatalf("expected 5D defense and Force HTTPS blocks cleanly removed, got:\n%s", ht)
	}

	// 4. Disabling proxy removes all listener mappings; re-enabling restores them.
	if _, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{Enabled: boolPtr(false)}); err != nil {
		t.Fatalf("disable proxy failed: %v", err)
	}
	hBytes, _ := os.ReadFile(cfg.OLSConfigPath())
	hDoc, _ := olsconf.Parse(string(hBytes))
	if binds := extractListenerBindingsForVHost(hDoc, created.Name); len(binds) != 0 {
		t.Fatalf("expected 0 listener bindings when disabled, got %+v", binds)
	}
	if _, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{Enabled: boolPtr(true)}); err != nil {
		t.Fatalf("re-enable proxy failed: %v", err)
	}
	hBytes, _ = os.ReadFile(cfg.OLSConfigPath())
	hDoc, _ = olsconf.Parse(string(hBytes))
	if binds := extractListenerBindingsForVHost(hDoc, created.Name); len(binds) != 1 || binds[0].ListenerName != "HTTP" {
		t.Fatalf("expected HTTP binding restored on re-enable, got %+v", binds)
	}

	// 5. Removing StripPrefix preserves custom rewrite rule.
	if _, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{
		Routes: []Route{{Path: "/", Action: "proxy"}},
	}); err != nil {
		t.Fatal(err)
	}
	vhBytes, _ = os.ReadFile(updated.VHConfPath)
	vh = string(vhBytes)
	if strings.Contains(vh, stripPrefixBegin) || !strings.Contains(vh, "RewriteRule ^/legacy$ /new [R=302,L]") {
		t.Fatalf("expected StripPrefix removed while keeping legacy rewrite rule:\n%s", vh)
	}

	// 6. Both clear_defense_preset and defense_preset together rejected.
	if _, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{
		ClearDefensePreset: true,
		DefensePreset:      "monitor",
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for conflicting defense preset flags, got %v", err)
	}

	// 7. Unparseable vhconf causes UpdateProxy to fail rather than overwrite.
	if err := os.WriteFile(created.VHConfPath, []byte("context / {\n  unclosed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.UpdateProxy(ctx, created.Name, QuickProxyRequest{Target: "http://127.0.0.1:3200"}); err == nil {
		t.Fatal("expected UpdateProxy to fail on unparseable vhconf.conf")
	}

	// 8. bindSiteListeners rejects unknown listener and does not hijack unrelated listener by port.
	hDoc2, _ := olsconf.Parse("listener AltHTTP {\n  address *:80\n  secure 0\n}\n")
	if err := bindSiteListeners(hDoc2, Site{Name: "s1", Domains: []string{"a.test"}, Enabled: true, Listeners: []string{"UnknownLn"}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for unknown listener, got %v", err)
	}
	if err := bindSiteListeners(hDoc2, Site{Name: "s1", Domains: []string{"a.test"}, Enabled: true, Listeners: []string{"HTTP", "SSL"}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when canonical HTTP conflicts on *:80 with AltHTTP, got %v", err)
	}
	hDoc3, _ := olsconf.Parse("httpdWorkers 2\n")
	if err := bindSiteListeners(hDoc3, Site{Name: "s1", Domains: []string{"a.test"}, Enabled: true, Listeners: []string{"HTTP", "SSL"}}); err != nil {
		t.Fatalf("expected canonical HTTP+SSL creation to succeed, got %v", err)
	}
	if binds := extractListenerBindingsForVHost(hDoc3, "s1"); len(binds) != 2 {
		t.Fatalf("expected both HTTP and SSL bindings preserved, got %+v", binds)
	}
}

func TestVersionedCustomSSLAndHtaccessLocking(t *testing.T) {
	mgr, cfg, st := newTestManager(t, "httpdWorkers 2\nlistener HTTP {\n  address *:80\n  secure 0\n}\n")
	ctx := context.Background()

	s, err := mgr.Create(ctx, CreateRequest{
		Name:     "sslver",
		Domain:   "sslver.example.test",
		Template: TemplateStatic,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Versioned custom SSL staging creates distinct version directories.
	c1, k1 := makeSelfSignedPEM(t, "sslver.example.test", time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))
	s1, _, err := mgr.ImportCustomSSL(ctx, s.Name, c1, k1, "")
	if err != nil {
		t.Fatal(err)
	}
	dir1 := filepath.Dir(s1.CertPath)
	if info, serr := os.Stat(dir1); serr != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected versioned cert dir mode 0700, got info=%v err=%v", info, serr)
	}

	// 2a. When ApplyMulti fails AND rolls back cleanly (e.g., lswsctrl fails once, rollback reload succeeds),
	//     the new versioned dir is removed and the previously active cert dir stays untouched.
	binDir := filepath.Join(t.TempDir(), "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	onceMarker := filepath.Join(binDir, "failed-once")
	ctrlFailOnce := filepath.Join(binDir, "lswsctrl-once")
	_ = os.WriteFile(ctrlFailOnce, []byte("#!/bin/sh\nif [ ! -f '"+onceMarker+"' ]; then touch '"+onceMarker+"'; exit 1; fi\nexit 0\n"), 0o755)
	oldTx := mgr.Tx
	mgr.Tx = &olsconf.Transaction{
		Store:   st,
		OLSRoot: cfg.OLSRoot,
		CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlFailOnce}),
		ProbeFn: func(context.Context) error { return nil },
	}
	c2, k2 := makeSelfSignedPEM(t, "sslver.example.test", time.Now().Add(-time.Hour), time.Now().Add(60*24*time.Hour))
	if _, _, serr := mgr.ImportCustomSSL(ctx, s.Name, c2, k2, ""); serr == nil {
		t.Fatal("expected ImportCustomSSL failure on reload error")
	}
	entries, _ := os.ReadDir(filepath.Join(cfg.StateDir, "certs", s.Name))
	if len(entries) != 1 || filepath.Join(cfg.StateDir, "certs", s.Name, entries[0].Name()) != dir1 {
		t.Fatalf("expected only original versioned cert dir preserved after rolled-back import, got %+v", entries)
	}
	if _, serr := os.Stat(s1.CertPath); serr != nil {
		t.Fatalf("previous cert file must remain intact: %v", serr)
	}

	// 2b. When ApplyMulti fails AND rollback reload also fails (RolledBack=false),
	//     both dir1 and the newly staged dir remain intact so no live path dangles.
	ctrlAlwaysFail := filepath.Join(binDir, "lswsctrl-fail")
	_ = os.WriteFile(ctrlAlwaysFail, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	mgr.Tx = &olsconf.Transaction{
		Store:   st,
		OLSRoot: cfg.OLSRoot,
		CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlAlwaysFail}),
		ProbeFn: func(context.Context) error { return nil },
	}
	if _, _, serr := mgr.ImportCustomSSL(ctx, s.Name, c2, k2, ""); serr == nil {
		t.Fatal("expected ImportCustomSSL failure when reload and rollback fail")
	}
	entries2, _ := os.ReadDir(filepath.Join(cfg.StateDir, "certs", s.Name))
	if len(entries2) != 2 {
		t.Fatalf("expected both original and un-rolled-back cert dirs preserved, got %+v", entries2)
	}
	if _, serr := os.Stat(s1.CertPath); serr != nil {
		t.Fatalf("previous cert file must remain intact: %v", serr)
	}
	mgr.Tx = oldTx

	// 3. UpdateSiteDetail enforces ExpectedHtaccessETag and rejects malformed managed block.
	det, err := mgr.GetSiteDetail(ctx, s.Name)
	if err != nil {
		t.Fatal(err)
	}
	pol, _ := defense.Preset("monitor")
	if _, _, uerr := mgr.UpdateSiteDetail(ctx, s.Name, SiteDetailUpdate{
		Detail:               det.Detail,
		ExpectedHtaccessETag: "wrong-etag",
		DefensePolicy:        &pol,
	}); !errors.Is(uerr, olsconf.ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict for stale ExpectedHtaccessETag, got %v", uerr)
	}
	if werr := WriteConfinedHtaccess(s.DocRoot, ".htaccess", []byte(defense.BlockBegin+"\n# unclosed\n")); werr != nil {
		t.Fatal(werr)
	}
	if _, _, uerr := mgr.UpdateSiteDetail(ctx, s.Name, SiteDetailUpdate{
		Detail:        det.Detail,
		DefensePolicy: &pol,
	}); !errors.Is(uerr, defense.ErrMalformedManagedBlock) {
		t.Fatalf("expected ErrMalformedManagedBlock, got %v", uerr)
	}

	// 4. ListCertificates fails cleanly on corrupt httpd_config.conf.
	origHTTPD, _ := os.ReadFile(cfg.OLSConfigPath())
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("listener HTTP {\n  unclosed\n"), 0o644)
	if _, cerr := mgr.ListCertificates(ctx); cerr == nil {
		t.Fatal("expected ListCertificates error on corrupt httpd_config.conf")
	}
	_ = os.WriteFile(cfg.OLSConfigPath(), origHTTPD, 0o644)
}

func TestCrossReviewStaticHostAndCertConfinement(t *testing.T) {
	// 1. validateHost rejects obfuscated numeric/hex/octal IPv4 hostnames.
	for _, badHost := range []string{"2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518", "127.1"} {
		if err := validateHost(badHost); !errors.Is(err, ErrValidation) {
			t.Errorf("validateHost(%q) expected ErrValidation, got %v", badHost, err)
		}
	}

	// 2. validateStaticTarget rejects $VH_ROOT/logs, $VH_ROOT/conf, and relative target without docRoot.
	for _, bad := range []string{"$VH_ROOT/logs", "$VH_ROOT/logs/access.log", "$VH_ROOT/conf", "$VH_ROOT/conf/secret"} {
		if err := validateStaticTarget(bad, "/tmp/vh", "/tmp/vh/public"); !errors.Is(err, ErrValidation) {
			t.Errorf("validateStaticTarget(%q) expected ErrValidation, got %v", bad, err)
		}
	}
	if err := validateStaticTarget("assets", "", ""); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected relative static target without docRoot to fail, got %v", err)
	}

	// 3. prepareCreateSite computes expected vhRoot/docRoot so valid static route succeeds.
	mgr, cfg, _ := newTestManager(t, "httpdWorkers 2\n")
	ctx := context.Background()
	s, err := mgr.Create(ctx, CreateRequest{
		Name:     "static-ok",
		Domain:   "static-ok.example.test",
		Template: TemplateStatic,
		Routes: []Route{
			{Path: "/assets/", Action: "static", Target: "assets"},
			{Path: "/pub/", Action: "static", Target: "$VH_ROOT/public/sub"},
		},
	})
	if err != nil {
		t.Fatalf("Create with valid static routes failed: %v", err)
	}
	if _, cerr := mgr.Create(ctx, CreateRequest{
		Name:     "static-bad-logs",
		Domain:   "static-bad-logs.example.test",
		Template: TemplateStatic,
		Routes:   []Route{{Path: "/logs/", Action: "static", Target: "$VH_ROOT/logs"}},
	}); !errors.Is(cerr, ErrValidation) {
		t.Fatalf("expected $VH_ROOT/logs static route rejected, got %v", cerr)
	}

	// 4. ConfineCertPath resolves final file symlink and rejects escape.
	allowedDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.pem")
	if werr := os.WriteFile(outsideFile, []byte("secret"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	escapeLink := filepath.Join(allowedDir, "cert.pem")
	if serr := os.Symlink(outsideFile, escapeLink); serr != nil {
		t.Fatal(serr)
	}
	if _, cerr := ConfineCertPath(escapeLink, []string{allowedDir}); cerr == nil {
		t.Fatal("expected ConfineCertPath to reject final-file symlink escaping allowed root")
	}

	// 5. UpdateSiteDetail permits unchanged legacy out-of-root cert paths while rejecting changes to them.
	legacyDir := filepath.Join(t.TempDir(), "legacy-certs")
	if merr := os.MkdirAll(legacyDir, 0o700); merr != nil {
		t.Fatal(merr)
	}
	legacyCert := filepath.Join(legacyDir, "fullchain.pem")
	legacyKey := filepath.Join(legacyDir, "privkey.pem")
	vhRaw := "docRoot " + s.DocRoot + "\nvhssl {\n  certFile " + legacyCert + "\n  keyFile " + legacyKey + "\n}\n"
	if werr := os.WriteFile(s.VHConfPath, []byte(vhRaw), 0o644); werr != nil {
		t.Fatal(werr)
	}
	det, err := mgr.GetSiteDetail(ctx, s.Name)
	if err != nil {
		t.Fatal(err)
	}
	det.Detail.General.EnableGzip = "0"
	if _, _, uerr := mgr.UpdateSiteDetail(ctx, s.Name, SiteDetailUpdate{Detail: det.Detail}); uerr != nil {
		t.Fatalf("expected unchanged legacy cert path to pass UpdateSiteDetail, got %v (stateDir=%s)", uerr, cfg.StateDir)
	}
	det2, err := mgr.GetSiteDetail(ctx, s.Name)
	if err != nil {
		t.Fatal(err)
	}
	det2.Detail.SSL.CertFile = filepath.Join(outsideDir, "new-evil.pem")
	if _, _, uerr := mgr.UpdateSiteDetail(ctx, s.Name, SiteDetailUpdate{Detail: det2.Detail}); !errors.Is(uerr, ErrValidation) {
		t.Fatalf("expected changed out-of-root cert path to fail UpdateSiteDetail, got %v", uerr)
	}
}
