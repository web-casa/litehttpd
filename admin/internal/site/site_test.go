package site

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestCreateAllTemplatesAndConfineSymlinks(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\n"), 0o644)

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
	mgr := &Manager{Store: st, Cfg: cfg, Tx: tx}

	// 1. WordPress site.
	wp, err := mgr.Create(context.Background(), CreateRequest{
		Name:     "blog",
		Domain:   "blog.example.test",
		Template: TemplateWordPress,
	})
	if err != nil {
		t.Fatalf("create wp failed: %v", err)
	}
	vhBytes, _ := os.ReadFile(wp.VHConfPath)
	vh := string(vhBytes)
	for _, want := range []string{
		"allowOverride             255",
		"autoLoadHtaccess        0",
		"context /.well-known/acme-challenge/",
		"enableRewrite           0",
		"allowOverride           0",
		"path                    $SERVER_ROOT/fcgi-bin/lsphp",
		"autoStart               1",
		"maxConns                35",
		"persistConn             0",
		"env                     PHP_LSAPI_CHILDREN=35",
		"scripthandler {",
		"add                     lsapi:lsphp_blog php",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("wp vhconf missing %q:\n%s", want, vh)
		}
	}
	if _, serr := os.Stat(filepath.Join(wp.DocRoot, "wp-content", "uploads", ".htaccess")); serr != nil {
		t.Fatalf("missing wp uploads .htaccess: %v", serr)
	}
	wpIndexPath := filepath.Join(wp.DocRoot, "index.php")
	wpIndexInfo, serr := os.Stat(wpIndexPath)
	if serr != nil {
		t.Fatalf("missing wp starter index.php: %v", serr)
	}
	if wpIndexInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected wp index.php mode 0644, got %o", wpIndexInfo.Mode().Perm())
	}
	wpIndexBytes, rerr := os.ReadFile(wpIndexPath)
	if rerr != nil {
		t.Fatalf("read wp index.php: %v", rerr)
	}
	wpIndex := string(wpIndexBytes)
	if !strings.Contains(wpIndex, "blog.example.test") {
		t.Fatalf("wp index.php missing domain: %s", wpIndex)
	}
	if strings.Contains(strings.ToLower(wpIndex), "phpinfo") {
		t.Fatalf("wp index.php must not contain phpinfo(): %s", wpIndex)
	}

	// 2. Static & Proxy templates.
	if _, cerr := mgr.Create(context.Background(), CreateRequest{
		Name: "spa", Domain: "spa.example.test", Template: TemplateStatic,
	}); cerr != nil {
		t.Fatalf("create static failed: %v", cerr)
	}
	if _, cerr := mgr.Create(context.Background(), CreateRequest{
		Name: "api", Domain: "api.example.test", Template: TemplateProxy, UpstreamPort: 8080,
	}); cerr != nil {
		t.Fatalf("create proxy failed: %v", cerr)
	}

	// 3. Path traversal & symlink escape must be blocked by os.OpenRoot!
	secret := filepath.Join(dir, "secret.txt")
	_ = os.WriteFile(secret, []byte("TOPSECRET"), 0o600)
	_ = os.Symlink(secret, filepath.Join(wp.DocRoot, ".htaccess-link"))
	if _, rerr := ReadConfinedFile(wp.DocRoot, "../secret.txt", 1024); rerr == nil {
		t.Fatal("expected traversal rejection")
	}
	if _, rerr := ReadConfinedFile(wp.DocRoot, ".htaccess-link", 1024); rerr == nil {
		t.Fatal("expected symlink escape rejection")
	}
	wpConfig := filepath.Join(wp.DocRoot, "wp-config.php")
	if werr := os.WriteFile(wpConfig, []byte("<?php // secret\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if serr := os.Symlink("wp-config.php", filepath.Join(wp.DocRoot, ".htaccess-intra")); serr != nil {
		t.Fatal(serr)
	}
	if _, rerr := ReadConfinedFile(wp.DocRoot, ".htaccess-intra", 1024); rerr == nil || !strings.Contains(rerr.Error(), "not a regular file") {
		t.Fatalf("expected intra-docroot symlink rejection, got %v", rerr)
	}
	if werr := WriteConfinedHtaccess(wp.DocRoot, "index.php", []byte("x")); werr == nil {
		t.Fatal("expected non-.htaccess write rejection")
	}

	// 4. Delete removes vhost mapping from httpd_config.conf & metadata.
	if derr := mgr.Delete(context.Background(), "api"); derr != nil {
		t.Fatalf("delete failed: %v", derr)
	}
	hbytes, _ := os.ReadFile(cfg.OLSConfigPath())
	if strings.Contains(string(hbytes), "virtualhost api") {
		t.Fatal("vhost api was not removed from httpd_config.conf")
	}

	// 5. Create refuses to clobber untracked existing directory.
	existingDir := filepath.Join(cfg.SitesRoot, "preexisting")
	_ = os.MkdirAll(existingDir, 0o755)
	if _, cerr := mgr.Create(context.Background(), CreateRequest{
		Name: "preexisting", Domain: "pre.example.test", Template: TemplateStatic,
	}); cerr == nil {
		t.Fatal("expected Create to refuse clobbering existing untracked directory")
	}

	// 6. AttachSSL propagates 443 listener map failure instead of setting SSLEnabled=true,
	//    and rolls back vhconf.conf so it does not drift from httpd_config.conf.
	spaBefore, err := mgr.Get("spa")
	if err != nil {
		t.Fatal(err)
	}
	spaVHBefore, err := os.ReadFile(spaBefore.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	savedConf, _ := os.ReadFile(cfg.OLSConfigPath())
	_ = os.Remove(cfg.OLSConfigPath())
	if _, aerr := mgr.AttachSSL(context.Background(), "spa", "/tmp/c.pem", "/tmp/k.pem"); aerr == nil {
		t.Fatal("expected AttachSSL to fail when httpd_config.conf cannot be updated for 443")
	}
	spaAfter, err := mgr.Get("spa")
	if err != nil || spaAfter.SSLEnabled {
		t.Fatalf("expected SSLEnabled=false after 443 listener error, got %+v err=%v", spaAfter, err)
	}
	spaVHAfter, err := os.ReadFile(spaBefore.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(spaVHAfter, spaVHBefore) {
		t.Fatalf("expected vhconf.conf rolled back on AttachSSL failure:\ngot:\n%s\nwant:\n%s", spaVHAfter, spaVHBefore)
	}
	_ = os.WriteFile(cfg.OLSConfigPath(), savedConf, 0o644)
	spaSSL, err := mgr.AttachSSL(context.Background(), "spa", "/etc/ssl/spa.crt", "/etc/ssl/spa.key")
	if err != nil || !spaSSL.SSLEnabled {
		t.Fatalf("AttachSSL happy path failed: %+v err=%v", spaSSL, err)
	}
}

func TestCreateSiteUsesDedicatedHTTPListenerInsteadOfDefault8088(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	stock := "listener Default {\n  address *:8088\n  secure 0\n  map Example *\n}\n"
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte(stock), 0o644)

	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	tx := &olsconf.Transaction{Store: st, OLSRoot: cfg.OLSRoot, SkipTest: true, SkipReload: true}
	mgr := &Manager{Store: st, Cfg: cfg, Tx: tx}

	if _, cerr := mgr.Create(context.Background(), CreateRequest{
		Name: "mysite", Domain: "example.com", Template: TemplateStatic,
	}); cerr != nil {
		t.Fatalf("Create failed: %v", cerr)
	}
	raw, _ := os.ReadFile(cfg.OLSConfigPath())
	doc, err := olsconf.Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	listeners := doc.ListListeners()
	if len(listeners) != 2 {
		t.Fatalf("expected dedicated listener HTTP alongside Default:8088, got %+v\n%s", listeners, raw)
	}
	foundHTTP := false
	for _, li := range listeners {
		if li.Name == "Default" && len(li.Maps) != 1 {
			t.Fatalf("stock listener Default should stay untouched, got %+v", li)
		}
		if li.Name == "HTTP" && li.Address == "*:80" && len(li.Maps) == 1 && li.Maps[0] == "mysite example.com" {
			foundHTTP = true
		}
	}
	if !foundHTTP {
		t.Fatalf("expected listener HTTP on *:80 mapping mysite example.com, got %+v\n%s", listeners, raw)
	}
}

func TestWordPressVHConfDetectsLSPHPPath(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\n"), 0o644)

	fcgiBin := filepath.Join(cfg.OLSRoot, "fcgi-bin", "lsphp")
	if err := os.MkdirAll(filepath.Dir(fcgiBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fcgiBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{Store: st, Cfg: cfg, Tx: &olsconf.Transaction{Store: st, OLSRoot: cfg.OLSRoot, SkipTest: true, SkipReload: true}}

	wp, err := mgr.Create(context.Background(), CreateRequest{
		Name: "wpfcgi", Domain: "wpfcgi.example.test", Template: TemplateWordPress,
	})
	if err != nil {
		t.Fatalf("create wp failed: %v", err)
	}
	vhBytes, err := os.ReadFile(wp.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	vh := string(vhBytes)
	for _, want := range []string{
		"path                    " + fcgiBin,
		"autoStart               1",
		"maxConns                35",
		"instances               1",
		"persistConn             0",
		"env                     PHP_LSAPI_CHILDREN=35",
		"scripthandler {",
		"add                     lsapi:lsphp_wpfcgi php",
	} {
		if !strings.Contains(vh, want) {
			t.Fatalf("wp vhconf missing %q:\n%s", want, vh)
		}
	}

	// Higher versioned lsphp binary takes precedence over fcgi-bin/lsphp.
	lsphp83 := filepath.Join(cfg.OLSRoot, "lsphp83", "bin", "lsphp")
	if err := os.MkdirAll(filepath.Dir(lsphp83), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsphp83, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectLSPHPPath(cfg.OLSRoot); got != lsphp83 {
		t.Fatalf("expected %q, got %q", lsphp83, got)
	}
	if got := detectLSPHPPath(""); got != "$SERVER_ROOT/fcgi-bin/lsphp" {
		t.Fatalf("expected fallback for empty olsRoot, got %q", got)
	}
}

func TestCreateFailedRollbackPreservesLiveDirsAndWriteJSONCompensates(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	origConf := "httpdWorkers 2\n"
	if err := os.WriteFile(cfg.OLSConfigPath(), []byte(origConf), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}

	binDir := filepath.Join(dir, "bin")
	if merr := os.MkdirAll(binDir, 0o755); merr != nil {
		t.Fatal(merr)
	}
	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlFail := filepath.Join(binDir, "lswsctrl-fail")
	if werr := os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(ctrlFail, []byte("#!/bin/sh\nexit 1\n"), 0o755); werr != nil {
		t.Fatal(werr)
	}

	// (a) When Tx.Apply fails AND rollback reload fails (RolledBack=false),
	//     Create must NOT delete vhRoot or vhConfDir.
	txFail := &olsconf.Transaction{
		Store:   st,
		OLSRoot: cfg.OLSRoot,
		CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlFail}),
		ProbeFn: func(context.Context) error { return nil },
	}
	mgrFail := &Manager{Store: st, Cfg: cfg, Tx: txFail}
	if _, cerr := mgrFail.Create(context.Background(), CreateRequest{
		Name: "keepme", Domain: "keepme.example.test", Template: TemplateStatic,
	}); cerr == nil {
		t.Fatal("expected Create to fail when reload and rollback fail")
	}
	keepVHRoot := filepath.Join(cfg.SitesRoot, "keepme")
	keepVHConfDir := filepath.Join(cfg.OLSVHostsDir(), "keepme")
	if _, serr := os.Stat(keepVHRoot); serr != nil {
		t.Fatalf("expected vhRoot preserved after failed rollback, err=%v", serr)
	}
	if _, serr := os.Stat(keepVHConfDir); serr != nil {
		t.Fatalf("expected vhConfDir preserved after failed rollback, err=%v", serr)
	}

	// Reset httpd_config.conf for (b).
	if werr := os.WriteFile(cfg.OLSConfigPath(), []byte(origConf), 0o644); werr != nil {
		t.Fatal(werr)
	}

	// (b) When sites.json WriteJSON fails after Tx.Apply succeeds, Create must
	//     compensate by rolling back httpd_config.conf and cleaning up new dirs.
	sitesJSON := st.Path(sitesFile)
	marker := filepath.Join(dir, "poisoned")
	ctrlPoisonOnce := filepath.Join(binDir, "lswsctrl-poison")
	poisonScript := "#!/bin/sh\n" +
		"if [ ! -f '" + marker + "' ]; then\n" +
		"  touch '" + marker + "'\n" +
		"  mkdir -p '" + sitesJSON + "'\n" +
		"fi\n" +
		"exit 0\n"
	if werr := os.WriteFile(ctrlPoisonOnce, []byte(poisonScript), 0o755); werr != nil {
		t.Fatal(werr)
	}
	txComp := &olsconf.Transaction{
		Store:   st,
		OLSRoot: cfg.OLSRoot,
		CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlPoisonOnce}),
		ProbeFn: func(context.Context) error { return nil },
	}
	mgrComp := &Manager{Store: st, Cfg: cfg, Tx: txComp}
	if _, cerr := mgrComp.Create(context.Background(), CreateRequest{
		Name: "rollbackme", Domain: "rollbackme.example.test", Template: TemplateStatic,
	}); cerr == nil || !strings.Contains(cerr.Error(), "rolled back httpd_config.conf") {
		t.Fatalf("expected compensating rollback error on sites.json write failure, got %v", cerr)
	}
	afterConf, err := os.ReadFile(cfg.OLSConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(afterConf) != origConf {
		t.Fatalf("expected httpd_config.conf restored after compensating rollback:\ngot:\n%s\nwant:\n%s", afterConf, origConf)
	}
	if _, serr := os.Stat(filepath.Join(cfg.SitesRoot, "rollbackme")); !os.IsNotExist(serr) {
		t.Fatalf("expected vhRoot cleaned up after compensating rollback, err=%v", serr)
	}
	if _, serr := os.Stat(filepath.Join(cfg.OLSVHostsDir(), "rollbackme")); !os.IsNotExist(serr) {
		t.Fatalf("expected vhConfDir cleaned up after compensating rollback, err=%v", serr)
	}
}

func TestAttachSSLCompensatesOnRollbackAndWriteJSONFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}

	mgrInit := &Manager{Store: st, Cfg: cfg, Tx: &olsconf.Transaction{Store: st, OLSRoot: cfg.OLSRoot, SkipTest: true, SkipReload: true}}
	created, err := mgrInit.Create(context.Background(), CreateRequest{
		Name: "sslcomp", Domain: "sslcomp.example.test", Template: TemplateStatic,
	})
	if err != nil {
		t.Fatal(err)
	}
	origVH, _ := os.ReadFile(created.VHConfPath)
	origHTTPD, _ := os.ReadFile(cfg.OLSConfigPath())
	sitesJSON := st.Path(sitesFile)
	origSites, _ := os.ReadFile(sitesJSON)

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)

	// Poison sites.json on the 2nd reload (httpd_config.conf apply), so both
	// httpd_config.conf and vhconf.conf must be compensated cleanly.
	countFile := filepath.Join(dir, "reload-count")
	ctrlScript := "#!/bin/sh\n" +
		"n=0\n" +
		"[ -f '" + countFile + "' ] && n=$(cat '" + countFile + "')\n" +
		"n=$((n + 1))\n" +
		"printf '%s' \"$n\" > '" + countFile + "'\n" +
		"if [ \"$n\" -eq 2 ]; then\n" +
		"  rm -f '" + sitesJSON + "'\n" +
		"  mkdir -p '" + sitesJSON + "'\n" +
		"fi\n" +
		"exit 0\n"
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	_ = os.WriteFile(ctrlBin, []byte(ctrlScript), 0o755)

	mgr := &Manager{
		Store: st,
		Cfg:   cfg,
		Tx: &olsconf.Transaction{
			Store:   st,
			OLSRoot: cfg.OLSRoot,
			CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlBin}),
			ProbeFn: func(context.Context) error { return nil },
		},
	}
	if _, aerr := mgr.AttachSSL(context.Background(), "sslcomp", "/etc/ssl/c.pem", "/etc/ssl/k.pem"); aerr == nil {
		t.Fatal("expected AttachSSL to fail when sites.json cannot be persisted")
	}
	afterVH, _ := os.ReadFile(created.VHConfPath)
	afterHTTPD, _ := os.ReadFile(cfg.OLSConfigPath())
	if !bytes.Equal(afterVH, origVH) {
		t.Fatalf("expected vhconf.conf rolled back on sites.json failure:\ngot:\n%s\nwant:\n%s", afterVH, origVH)
	}
	if !bytes.Equal(afterHTTPD, origHTTPD) {
		t.Fatalf("expected httpd_config.conf rolled back on sites.json failure:\ngot:\n%s\nwant:\n%s", afterHTTPD, origHTTPD)
	}

	// Restore sites.json and confirm state was never marked SSL-enabled.
	_ = os.RemoveAll(sitesJSON)
	_ = os.WriteFile(sitesJSON, origSites, 0o600)
	got, err := mgr.Get("sslcomp")
	if err != nil || got.SSLEnabled {
		t.Fatalf("expected SSLEnabled=false, got %+v err=%v", got, err)
	}
}

func TestNormalizeAndCreateWildcardDomainSite(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	_ = os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755)
	_ = os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\n"), 0o644)

	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	mgr := &Manager{
		Store: st,
		Cfg:   cfg,
		Tx: &olsconf.Transaction{
			Store:      st,
			OLSRoot:    cfg.OLSRoot,
			SkipTest:   true,
			SkipReload: true,
		},
	}

	created, err := mgr.Create(context.Background(), CreateRequest{
		Name:     "wildcard-site",
		Domain:   "example.com",
		Domains:  []string{"example.com", "*.example.com"},
		Template: TemplateStatic,
	})
	if err != nil {
		t.Fatalf("expected wildcard site create to succeed, got %v", err)
	}
	if len(created.Domains) != 2 || created.Domains[1] != "*.example.com" {
		t.Fatalf("unexpected wildcard domains: %+v", created.Domains)
	}
	if _, err := normalizeDomains("*.*.example.com", nil); err == nil {
		t.Fatal("expected multi-label wildcard rejection")
	}
	if _, err := normalizeDomains("*.com", nil); err == nil {
		t.Fatal("expected bare-TLD wildcard rejection")
	}
}

func TestDeletePropagatesNonNotExistErrorAndCompensatesOnSaveFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.OLSRoot = filepath.Join(dir, "lsws")
	cfg.SitesRoot = filepath.Join(dir, "www")
	if err := os.MkdirAll(filepath.Join(cfg.OLSRoot, "conf", "vhosts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OLSConfigPath(), []byte("httpdWorkers 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	mgrInit := &Manager{Store: st, Cfg: cfg, Tx: &olsconf.Transaction{Store: st, OLSRoot: cfg.OLSRoot, SkipTest: true, SkipReload: true}}
	if _, cerr := mgrInit.Create(context.Background(), CreateRequest{
		Name: "delcomp", Domain: "delcomp.example.test", Template: TemplateStatic,
	}); cerr != nil {
		t.Fatal(cerr)
	}
	origHTTPD, err := os.ReadFile(cfg.OLSConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	sitesJSON := st.Path(sitesFile)
	origSites, err := os.ReadFile(sitesJSON)
	if err != nil {
		t.Fatal(err)
	}

	// 1. When sites.json write fails after Tx.Apply removes the vhost block,
	//    Delete must compensate via Tx.Rollback and restore httpd_config.conf.
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	marker := filepath.Join(dir, "poisoned-del")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	ctrlScript := "#!/bin/sh\n" +
		"if [ ! -f '" + marker + "' ]; then\n" +
		"  touch '" + marker + "'\n" +
		"  rm -f '" + sitesJSON + "'\n" +
		"  mkdir -p '" + sitesJSON + "'\n" +
		"fi\n" +
		"exit 0\n"
	_ = os.WriteFile(ctrlBin, []byte(ctrlScript), 0o755)

	mgr := &Manager{
		Store: st,
		Cfg:   cfg,
		Tx: &olsconf.Transaction{
			Store:   st,
			OLSRoot: cfg.OLSRoot,
			CLI:     cli.NewRunnerWithBins(cli.Binaries{OLSRoot: cfg.OLSRoot, OLSBin: olsBin, LSWSCtrlBin: ctrlBin}),
			ProbeFn: func(context.Context) error { return nil },
		},
	}
	if derr := mgr.Delete(context.Background(), "delcomp"); derr == nil || !strings.Contains(derr.Error(), "rolled back httpd_config.conf") {
		t.Fatalf("expected compensating rollback error on Delete save failure, got %v", derr)
	}
	afterHTTPD, _ := os.ReadFile(cfg.OLSConfigPath())
	if !bytes.Equal(afterHTTPD, origHTTPD) {
		t.Fatalf("expected httpd_config.conf restored after Delete rollback:\ngot:\n%s\nwant:\n%s", afterHTTPD, origHTTPD)
	}
	_ = os.RemoveAll(sitesJSON)
	_ = os.WriteFile(sitesJSON, origSites, 0o600)

	// 2. Non-ErrNotExist error reading httpd_config.conf (e.g. replaced with directory) must fail.
	_ = os.Remove(cfg.OLSConfigPath())
	_ = os.MkdirAll(cfg.OLSConfigPath(), 0o755)
	if derr := mgr.Delete(context.Background(), "delcomp"); derr == nil || !strings.Contains(derr.Error(), "read httpd_config.conf") {
		t.Fatalf("expected non-ErrNotExist read error propagated from Delete, got %v", derr)
	}
	if _, gerr := mgr.Get("delcomp"); gerr != nil {
		t.Fatalf("expected site retained in sites.json after httpd_config.conf read error, got %v", gerr)
	}

	// 3. When httpd_config.conf genuinely does not exist (os.ErrNotExist), Delete still succeeds.
	_ = os.RemoveAll(cfg.OLSConfigPath())
	if derr := mgr.Delete(context.Background(), "delcomp"); derr != nil {
		t.Fatalf("expected Delete to succeed when httpd_config.conf is absent, got %v", derr)
	}
}
