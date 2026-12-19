package olsconf

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const sampleOLSConf = `# Top comment preserved
httpdWorkers              2
unknownFutureDirective    "hello { world }"

tuning {
  maxConnections          10000
  maxSSLConnections       10000
  enableGzipCompress      1
}

extprocessor lsphp {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp.sock
  maxConns                10
  instances               1
  persistConn             1
  env                     PHP_LSAPI_CHILDREN=10
}

module litehttpd_htaccess {
  ls_enabled              1
  param HTAccessStatCacheTTL 1000
  param CustomUnknown     keepme
}

listener Default {
  address                 *:80
  secure                  0
  map                     example example.com
}
`

func TestRoundTripAndStructuredEdits(t *testing.T) {
	doc, err := VerifyRoundTrip(sampleOLSConf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse("listener Bad {\n  address *:80\n"); !errors.Is(err, ErrUnbalancedBraces) {
		t.Fatalf("expected ErrUnbalancedBraces, got %v", err)
	}

	// Structured edits preserve comments and unknown directives.
	if err := doc.SetServerTuning(ServerTuning{HTTPDWorkers: "4", EnableBrCompress: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := doc.UpdateExtProcessor(ExtProcessor{Name: "lsphp", PersistConn: "0", ChildrenEnv: "20"}); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetDefenseConfig(DefenseConfig{Enabled: "1", StatCacheTTLMS: "500", BotChallenge: "on-demand"}); err != nil {
		t.Fatal(err)
	}
	if err := doc.EnsureACMEContext("/var/www/.litehttpd-acme-webroot/.well-known/acme-challenge"); err != nil {
		t.Fatal(err)
	}

	out := Render(doc)
	for _, want := range []string{
		"# Top comment preserved",
		`unknownFutureDirective    "hello { world }"`,
		"param CustomUnknown     keepme",
		"httpdWorkers              4",
		"enableBrCompress 1",
		"persistConn             0",
		"PHP_LSAPI_CHILDREN=20",
		"param BotChallenge on-demand",
		"autoLoadHtaccess 0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in rendered config:\n%s", want, out)
		}
	}
	if _, err := VerifyRoundTrip(out); err != nil {
		t.Fatalf("edited config failed round-trip: %v", err)
	}
}

func TestTransactionAutoRollbackAndEpochBump(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(dir, "httpd_config.conf")
	if werr := os.WriteFile(confPath, []byte(sampleOLSConf), 0o644); werr != nil {
		t.Fatal(werr)
	}
	_, etag, _, err := ReadConfigWithETag(confPath)
	if err != nil {
		t.Fatal(err)
	}

	// Fake CL9 metrics.shm.
	shmPath := filepath.Join(dir, "metrics.shm")
	var page [shm.MetricsStructSize]byte
	binary.LittleEndian.PutUint32(page[0:4], shm.MetricsMagic)
	binary.LittleEndian.PutUint32(page[4:8], shm.MetricsVersion)
	binary.LittleEndian.PutUint32(page[8:12], shm.MetricsStructSize)
	binary.LittleEndian.PutUint32(page[24:28], shm.FeatCL9)
	binary.LittleEndian.PutUint64(page[shm.OffsetCL9PolicyEpoch:shm.OffsetCL9PolicyEpoch+8], 3)
	if werr := os.WriteFile(shmPath, page[:], 0o600); werr != nil {
		t.Fatal(werr)
	}

	// Fake CLI binaries.
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[WARN] benign'\nexit 1\n"), 0o755)

	tx := &Transaction{
		Store:      st,
		CLI:        cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin}),
		MetricsSHM: shmPath,
		ProbeFn:    func(context.Context) error { return nil },
	}

	// 1. ETag mismatch rejected.
	if _, aerr := tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# x\n",
		ExpectedETag: "wrong-etag",
	}); !errors.Is(aerr, ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict, got %v", aerr)
	}

	// 2. [ERROR] from openlitespeed -t rolls back cleanly.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[ERROR] bad syntax'\nexit 1\n"), 0o755)
	res, err := tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# bad\n",
		ExpectedETag: etag,
	})
	if err == nil || !res.RolledBack {
		t.Fatalf("expected rollback on [ERROR], got res=%+v err=%v", res, err)
	}
	if res.SnapshotID != "" {
		t.Fatalf("expected rolled-back snapshot ID cleared, got %q", res.SnapshotID)
	}
	if snaps, serr := st.ListSnapshots(); serr != nil || len(snaps) != 0 {
		t.Fatalf("expected rolled-back snapshot deleted, got %+v err=%v", snaps, serr)
	}
	afterFail, _ := os.ReadFile(confPath)
	if string(afterFail) != sampleOLSConf {
		t.Fatalf("config not restored after [ERROR] rollback")
	}

	// 3. Health probe failure rolls back cleanly.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[WARN] benign'\nexit 1\n"), 0o755)
	tx.ProbeFn = func(context.Context) error { return errors.New("boom") }
	res, err = tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# probe-fail\n",
		ExpectedETag: etag,
	})
	if err == nil || !res.RolledBack {
		t.Fatalf("expected rollback on probe failure, got res=%+v err=%v", res, err)
	}
	if res.SnapshotID != "" {
		t.Fatalf("expected probe-rollback snapshot ID cleared, got %q", res.SnapshotID)
	}
	if snaps, serr := st.ListSnapshots(); serr != nil || len(snaps) != 0 {
		t.Fatalf("expected probe-rollback snapshot deleted, got %+v err=%v", snaps, serr)
	}

	// 4. [WARN]-only exit 1 + healthy probe succeeds and bumps policy_epoch!
	tx.ProbeFn = func(context.Context) error { return nil }
	updated := sampleOLSConf + "# ok\n"
	res, err = tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    updated,
		ExpectedETag: etag,
	})
	if err != nil || res.RolledBack || !res.EpochBumped || res.PolicyEpoch != 4 {
		t.Fatalf("expected clean apply + epoch 4, got res=%+v err=%v", res, err)
	}

	// 5. Explicit snapshot rollback restores exact original bytes.
	rbRes, err := tx.Rollback(context.Background(), res.SnapshotID, res.NewETag)
	if err != nil || rbRes.RolledBack || rbRes.PrevETag != res.NewETag {
		t.Fatalf("rollback failed: %+v %v", rbRes, err)
	}
	restored, _ := os.ReadFile(confPath)
	if string(restored) != sampleOLSConf {
		t.Fatalf("snapshot rollback did not restore original bytes")
	}

	// 6. StrictAudit fails closed when audit binary errors.
	badAudit := filepath.Join(binDir, "litehttpd-audit")
	_ = os.WriteFile(badAudit, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755)
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: badAudit})
	saRes, err := tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# strict-fail\n",
		ExpectedETag: etag,
		StrictAudit:  true,
	})
	if !errors.Is(err, ErrAuditBlocked) || saRes.AuditErr == "" {
		t.Fatalf("expected StrictAudit fail-closed error, got res=%+v err=%v", saRes, err)
	}

	// 7. Rollback reports RolledBack=false + RollbackErr if post-rollback reload fails.
	failCtrl := filepath.Join(binDir, "lswsctrl-fail")
	_ = os.WriteFile(failCtrl, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: failCtrl})
	rbFailRes, err := tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# reload-fail\n",
		ExpectedETag: etag,
	})
	if err == nil || rbFailRes.RolledBack || rbFailRes.RollbackErr == "" {
		t.Fatalf("expected RolledBack=false with RollbackErr when reload after rollback fails, got res=%+v err=%v", rbFailRes, err)
	}
	if rbFailRes.SnapshotID == "" {
		t.Fatal("expected snapshot retained when rollback fails")
	}

	// 8. Rollback rejects mismatched expectedETag.
	if _, err := tx.Rollback(context.Background(), res.SnapshotID, "stale-etag"); !errors.Is(err, ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict on Rollback, got %v", err)
	}
}

func TestSingleLineBlockAndDirectiveInjectionRejection(t *testing.T) {
	src := "module litehttpd_htaccess { ls_enabled 1 }\n"
	doc, err := VerifyRoundTrip(src)
	if err != nil {
		t.Fatalf("single-line round-trip failed: %v", err)
	}
	if got := doc.GetDefenseConfig().Enabled; got != "1" {
		t.Fatalf("expected ls_enabled=1 from single-line module block, got %q", got)
	}
	if err := doc.SetDefenseConfig(DefenseConfig{Enabled: "0", BotChallenge: "on"}); err != nil {
		t.Fatal(err)
	}
	rendered := Render(doc)
	if strings.Count(rendered, "module litehttpd_htaccess") != 1 {
		t.Fatalf("expected single module block without duplication, got:\n%s", rendered)
	}
	if _, err := VerifyRoundTrip(rendered); err != nil {
		t.Fatalf("rendered mutated single-line block failed round-trip: %v", err)
	}
	for _, bad := range []string{"1\nmodule evil {", "1\rbad", "1\x00bad", "1 { x }", "1 # comment"} {
		if err := doc.SetDefenseConfig(DefenseConfig{StatCacheTTLMS: bad}); err == nil {
			t.Fatalf("expected rejection for directive value %q", bad)
		}
	}
}

func TestTakeover7080AndRevert(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confDir := filepath.Join(dir, "conf")
	adminDir := filepath.Join(dir, "admin", "conf")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(adminDir, 0o755)
	httpdConf := filepath.Join(confDir, "httpd_config.conf")
	enableFlag := filepath.Join(adminDir, "enable_webadmin")
	orig := "serverName test\ndisableWebAdmin 0\nlistener Default {\n  address *:8088\n}\n"
	if werr := os.WriteFile(httpdConf, []byte(orig), 0o640); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(enableFlag, []byte("1\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}

	if _, terr := Takeover7080(context.Background(), st, nil, dir, false, false); terr != nil {
		t.Fatal(terr)
	}
	mod, _ := os.ReadFile(httpdConf)
	if !strings.Contains(string(mod), "disableWebAdmin") || !strings.Contains(string(mod), "1") {
		t.Fatalf("expected disableWebAdmin 1, got:\n%s", mod)
	}
	if _, serr := os.Stat(enableFlag); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected enable_webadmin sentinel removed, err=%v", serr)
	}
	// Idempotent second call
	msg, err := Takeover7080(context.Background(), st, nil, dir, false, false)
	if err != nil || !strings.Contains(msg, "already sets disableWebAdmin 1") {
		t.Fatalf("expected idempotent no-op, got msg=%q err=%v", msg, err)
	}
	if _, rerr := Takeover7080(context.Background(), st, nil, dir, true, false); rerr != nil {
		t.Fatal(rerr)
	}
	rev, _ := os.ReadFile(httpdConf)
	if string(rev) != orig {
		t.Fatalf("revert did not restore original httpd_config.conf: got %q", rev)
	}
	flagAfter, ferr := os.ReadFile(enableFlag)
	if ferr != nil || string(flagAfter) != "1\n" {
		t.Fatalf("revert did not restore enable_webadmin sentinel: data=%q err=%v", flagAfter, ferr)
	}
	flagInfo, serr := os.Stat(enableFlag)
	if serr != nil || flagInfo.Mode().Perm() != 0o600 {
		t.Fatalf("revert did not restore enable_webadmin mode 0600: info=%v err=%v", flagInfo, serr)
	}
}

func TestTakeover7080ValidationReloadRollbackAndDuplicateDisable(t *testing.T) {
	// 1. Duplicate disableWebAdmin lines collapse to a single disableWebAdmin 1.
	dupSrc := "serverName test\ndisableWebAdmin 1\nother 1\ndisableWebAdmin 0\ndisableWebAdmin 1\n"
	dupOut, changed, err := DisableWebAdmin(dupSrc)
	if err != nil || !changed {
		t.Fatalf("expected changed=true for duplicate disableWebAdmin, got changed=%v err=%v", changed, err)
	}
	if strings.Count(dupOut, "disableWebAdmin") != 1 || !strings.Contains(dupOut, "disableWebAdmin 1") {
		t.Fatalf("expected single disableWebAdmin 1, got:\n%s", dupOut)
	}

	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confDir := filepath.Join(dir, "conf")
	adminDir := filepath.Join(dir, "admin", "conf")
	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(adminDir, 0o755)
	_ = os.MkdirAll(binDir, 0o755)
	httpdConf := filepath.Join(confDir, "httpd_config.conf")
	enableFlag := filepath.Join(adminDir, "enable_webadmin")
	orig := "serverName test\ndisableWebAdmin 1\ndisableWebAdmin 0\n"
	_ = os.WriteFile(httpdConf, []byte(orig), 0o640)
	_ = os.WriteFile(enableFlag, []byte("enable\n"), 0o644)

	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	ctrlLog := filepath.Join(dir, "ctrl.log")
	runner := cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin})

	// 2. TestOLSConfig returning OK=false rolls back httpd_config.conf and preserves enable_webadmin.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[ERROR] invalid directive'\nexit 1\n"), 0o755)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\necho reload >> "+ctrlLog+"\nexit 0\n"), 0o755)
	if _, terr := Takeover7080(context.Background(), st, runner, dir, false, false); terr == nil || !strings.Contains(terr.Error(), "invalid directive") {
		t.Fatalf("expected TestOLSConfig OK=false error, got %v", terr)
	}
	gotConf, _ := os.ReadFile(httpdConf)
	if string(gotConf) != orig {
		t.Fatalf("httpd_config.conf not rolled back after TestOLSConfig OK=false:\n%s", gotConf)
	}
	if _, serr := os.Stat(enableFlag); serr != nil {
		t.Fatalf("enable_webadmin must remain intact when TestOLSConfig fails: %v", serr)
	}

	// 3. ReloadOLS failure rolls back httpd_config.conf and preserves enable_webadmin.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\necho reload >> "+ctrlLog+"\nexit 1\n"), 0o755)
	if _, rerr := Takeover7080(context.Background(), st, runner, dir, false, false); rerr == nil || !strings.Contains(rerr.Error(), "reload OLS failed") {
		t.Fatalf("expected ReloadOLS error, got %v", rerr)
	}
	gotConf, _ = os.ReadFile(httpdConf)
	if string(gotConf) != orig {
		t.Fatalf("httpd_config.conf not rolled back after ReloadOLS failure:\n%s", gotConf)
	}
	if _, serr := os.Stat(enableFlag); serr != nil {
		t.Fatalf("enable_webadmin must remain intact when ReloadOLS fails: %v", serr)
	}

	// 4. checkPort failure rolls back BOTH httpd_config.conf AND enable_webadmin and reloads OLS.
	origProbe := probeAdminHealth7080Fn
	origListen := listenTCP7080Fn
	defer func() {
		probeAdminHealth7080Fn = origProbe
		listenTCP7080Fn = origListen
	}()
	probeAdminHealth7080Fn = func(context.Context) bool { return false }
	listenTCP7080Fn = func(context.Context) (net.Listener, error) { return nil, errors.New("address already in use") }
	_ = os.WriteFile(ctrlLog, nil, 0o600)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\necho reload >> "+ctrlLog+"\nexit 0\n"), 0o755)

	ctxShort, cancelShort := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancelShort()
	if _, perr := Takeover7080(ctxShort, st, runner, dir, false, true); perr == nil {
		t.Fatal("expected checkPort failure when :7080 stays bound")
	}
	gotConf, _ = os.ReadFile(httpdConf)
	if string(gotConf) != orig {
		t.Fatalf("httpd_config.conf not rolled back after checkPort failure:\n%s", gotConf)
	}
	gotFlag, ferr := os.ReadFile(enableFlag)
	if ferr != nil || string(gotFlag) != "enable\n" {
		t.Fatalf("enable_webadmin not restored after checkPort failure: data=%q err=%v", gotFlag, ferr)
	}
	reloads, _ := os.ReadFile(ctrlLog)
	if strings.Count(string(reloads), "reload") < 2 {
		t.Fatalf("expected rollback reload after checkPort failure, got log:\n%s", reloads)
	}

	// 5. Happy takeover removes enable_webadmin after test+reload, and refreshes pre-takeover backup.
	updatedOrig := orig + "# edited\n"
	_ = os.WriteFile(httpdConf, []byte(updatedOrig), 0o640)
	probeAdminHealth7080Fn = func(context.Context) bool { return true }
	msg, err := Takeover7080(context.Background(), st, runner, dir, false, true)
	if err != nil || !strings.Contains(msg, "litehttpd-admin is already running on :7080") {
		t.Fatalf("expected clean admin-running takeover result, got msg=%q err=%v", msg, err)
	}
	bak, _ := os.ReadFile(st.Path(httpdBackupName))
	if string(bak) != updatedOrig {
		t.Fatalf("expected refreshed pre-takeover backup, got:\n%s", bak)
	}

	// 6. No-op with checkPort=true distinguishes litehttpd-admin vs foreign :7080 listener.
	msg, err = Takeover7080(context.Background(), st, runner, dir, false, true)
	if err != nil || !strings.Contains(msg, "litehttpd-admin is already running on :7080") {
		t.Fatalf("expected clean no-op when litehttpd-admin serves :7080, got msg=%q err=%v", msg, err)
	}
	probeAdminHealth7080Fn = func(context.Context) bool { return false }
	if _, err := Takeover7080(context.Background(), st, runner, dir, false, true); err == nil || !strings.Contains(err.Error(), "still bound") {
		t.Fatalf("expected still-bound error on no-op when foreign process holds :7080, got %v", err)
	}

	// 7. Revert rolls back to pre-revert snapshot when TestOLSConfig returns OK=false.
	liveBeforeRevert, _ := os.ReadFile(httpdConf)
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[ERROR] revert bad'\nexit 1\n"), 0o755)
	if _, err := Takeover7080(context.Background(), st, runner, dir, true, false); err == nil || !strings.Contains(err.Error(), "revert bad") {
		t.Fatalf("expected revert TestOLSConfig failure, got %v", err)
	}
	afterBadRev, _ := os.ReadFile(httpdConf)
	if !bytes.Equal(afterBadRev, liveBeforeRevert) {
		t.Fatalf("httpd_config.conf not rolled back to pre-revert after failed test:\n%s", afterBadRev)
	}
	if _, serr := os.Stat(enableFlag); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("enable_webadmin should remain absent after failed revert test, err=%v", serr)
	}
	preRev, _ := os.ReadFile(st.Path(httpdPreRevertName))
	if !bytes.Equal(preRev, liveBeforeRevert) {
		t.Fatalf("pre-revert backup mismatch:\n%s", preRev)
	}

	// 8. Revert rolls back and reloads when ReloadOLS fails.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	if _, err := Takeover7080(context.Background(), st, runner, dir, true, false); err == nil || !strings.Contains(err.Error(), "reload OLS after revert failed") {
		t.Fatalf("expected revert ReloadOLS failure, got %v", err)
	}
	afterBadRev, _ = os.ReadFile(httpdConf)
	if !bytes.Equal(afterBadRev, liveBeforeRevert) {
		t.Fatalf("httpd_config.conf not rolled back after failed revert reload:\n%s", afterBadRev)
	}
}

func TestEnsureListenerMapPortMatchAndWildcardOrder(t *testing.T) {
	// Stock OLS config has listener Default on *:8088 with wildcard map Example *.
	stock := `listener Default {
  address                 *:8088
  secure                  0
  map                     Example *
}
`
	doc, err := Parse(stock)
	if err != nil {
		t.Fatal(err)
	}
	doc.EnsureListenerMap("HTTP", "*:80", "0", "mysite", "example.com")
	rendered := Render(doc)
	if !strings.Contains(rendered, "listener HTTP {") {
		t.Fatalf("expected dedicated listener HTTP for *:80, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "listener Default {\n  address                 *:8088\n  secure                  0\n  map                     Example *\n}") {
		t.Fatalf("expected stock listener Default on *:8088 untouched, got:\n%s", rendered)
	}

	// Even when caller passes "Default" as listenerName, port match prevents attaching *:80 to *:8088.
	doc2, err := Parse(stock)
	if err != nil {
		t.Fatal(err)
	}
	doc2.EnsureListenerMap("Default", "*:80", "0", "mysite", "example.com")
	if len(doc2.ListListeners()) != 2 {
		t.Fatalf("expected 2 listeners (8088 and 80), got %+v", doc2.ListListeners())
	}

	// Existing *:80 listener with wildcard map Example * inserts mysite BEFORE map Example *.
	existing80 := `listener HTTP {
  address                 *:80
  secure                  0
  map                     Example *
}
`
	doc3, err := Parse(existing80)
	if err != nil {
		t.Fatal(err)
	}
	doc3.EnsureListenerMap("HTTP", "*:80", "0", "mysite", "example.com")
	out3 := Render(doc3)
	siteIdx := strings.Index(out3, "map mysite example.com")
	wildIdx := strings.Index(out3, "map                     Example *")
	if siteIdx < 0 || wildIdx < 0 || siteIdx >= wildIdx {
		t.Fatalf("expected map mysite BEFORE map Example *, got:\n%s", out3)
	}
}

func TestDocumentHelpersAndProbeUtils(t *testing.T) {
	doc, err := Parse(sampleOLSConf)
	if err != nil {
		t.Fatal(err)
	}
	tuning := doc.GetServerTuning()
	if tuning.HTTPDWorkers == "" {
		t.Fatalf("expected parsed workers, got %+v", tuning)
	}
	if terr := doc.SetServerTuning(ServerTuning{HTTPDWorkers: "4", MaxConnections: "2000", MaxSSLConnections: "1000"}); terr != nil {
		t.Fatalf("SetServerTuning failed: %v", terr)
	}
	if got := doc.GetServerTuning().HTTPDWorkers; got != "4" {
		t.Fatalf("expected workers=4, got %q", got)
	}
	if perr := doc.UpdateExtProcessor(ExtProcessor{
		Name: "lsphp", Type: "lsapi", Address: "uds://tmp/lshttpd/lsphp.sock",
		MaxConns: "20", Instances: "1", ChildrenEnv: "20",
	}); perr != nil {
		t.Fatalf("UpdateExtProcessor failed: %v", perr)
	}
	eps := doc.ListExtProcessors()
	if len(eps) == 0 {
		t.Fatal("expected at least one extprocessor")
	}

	doc.AddVHostBlock("demo", "/srv/www/demo", "/srv/lsws/conf/vhosts/demo/vhconf.conf")
	vhs := doc.ListVHosts()
	if len(vhs) == 0 {
		t.Fatal("expected vhost after AddVHostBlock")
	}
	doc.EnsureListenerMap("Default", "*:80", "0", "demo", "demo.example.test")
	doc.EnsureListenerMap("SSL", "*:443", "1", "demo", "demo.example.test")
	if len(doc.ListListeners()) < 2 {
		t.Fatalf("expected >= 2 listeners, got %+v", doc.ListListeners())
	}
	if !doc.RemoveVHostBlock("demo") {
		t.Fatal("expected RemoveVHostBlock to remove demo")
	}

	vhDoc, err := Parse("docRoot /srv/www/demo\n")
	if err != nil {
		t.Fatal(err)
	}
	if serr := vhDoc.EnsureACMEContext("/srv/acme/.well-known/acme-challenge"); serr != nil {
		t.Fatalf("EnsureACMEContext failed: %v", serr)
	}
	if serr := vhDoc.UpdateVHostSSL("/etc/ssl/demo.crt", "/etc/ssl/demo.key"); serr != nil {
		t.Fatalf("UpdateVHostSSL failed: %v", serr)
	}
	if vhDoc.FindBlock("vhssl", "") == nil {
		t.Fatal("expected vhssl block after UpdateVHostSSL")
	}

	if got := listenerLoopbackAddr("*:8080"); got != "127.0.0.1:8080" {
		t.Fatalf("unexpected loopback addr: %q", got)
	}
	if got := listenerLoopbackAddr("[::]:8443"); got != "[::1]:8443" {
		t.Fatalf("unexpected ipv6 loopback addr: %q", got)
	}
	if got := listenerLoopbackAddr("127.0.0.1:9000"); got != "127.0.0.1:9000" {
		t.Fatalf("unexpected explicit addr: %q", got)
	}

	dir := t.TempDir()
	logPath := filepath.Join(dir, "error.log")
	if werr := os.WriteFile(logPath, []byte("[INFO] start\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	off := fileSize(logPath)
	if off <= 0 {
		t.Fatalf("expected positive fileSize, got %d", off)
	}
	if werr := os.WriteFile(logPath, []byte("[INFO] start\n[ERROR] boom\n"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if msg := findFreshError(logPath, off); !strings.Contains(msg, "boom") {
		t.Fatalf("expected fresh error line, got %q", msg)
	}
	if rerr := removeConfined(logPath); rerr != nil {
		t.Fatalf("removeConfined failed: %v", rerr)
	}
	if fileSize(logPath) != 0 {
		t.Fatal("expected 0 fileSize for missing file")
	}
}

func TestTransactionCleansUpPreRenameOrphanSnapshot(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confPath := filepath.Join(dir, "httpd_config.conf")
	if werr := os.WriteFile(confPath, []byte(sampleOLSConf), 0o644); werr != nil {
		t.Fatal(werr)
	}
	_, etag, _, err := ReadConfigWithETag(confPath)
	if err != nil {
		t.Fatal(err)
	}

	// Fake audit binary adds a hardlink to confPath during Step 2 so Step 4's
	// atomicWriteConfined fails BEFORE rename (renamed=false) even when running as root.
	binDir := filepath.Join(dir, "bin")
	if merr := os.MkdirAll(binDir, 0o755); merr != nil {
		t.Fatal(merr)
	}
	hlPath := confPath + ".hl"
	auditBin := filepath.Join(binDir, "litehttpd-audit")
	script := "#!/bin/sh\nln '" + confPath + "' '" + hlPath + "'\nexit 1\n"
	if werr := os.WriteFile(auditBin, []byte(script), 0o755); werr != nil {
		t.Fatal(werr)
	}

	tx := &Transaction{
		Store:      st,
		CLI:        cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, AuditBin: auditBin}),
		SkipTest:   true,
		SkipReload: true,
	}
	res, err := tx.Apply(context.Background(), ApplyRequest{
		TargetPath:   confPath,
		Candidate:    sampleOLSConf + "# fail-pre-rename\n",
		ExpectedETag: etag,
		StrictAudit:  false,
	})
	_ = os.Remove(hlPath)
	if err == nil {
		t.Fatal("expected Apply to fail before rename due to hardlink")
	}
	if res.RolledBack {
		t.Fatalf("expected RolledBack=false when rename never occurred, got %+v", res)
	}
	if res.SnapshotID != "" {
		t.Fatalf("expected unused pre-rename SnapshotID cleared, got %q", res.SnapshotID)
	}
	snaps, serr := st.ListSnapshots()
	if serr != nil || len(snaps) != 0 {
		t.Fatalf("expected orphan pre-rename snapshot deleted, got %+v err=%v", snaps, serr)
	}
	after, _ := os.ReadFile(confPath)
	if string(after) != sampleOLSConf {
		t.Fatalf("config should remain untouched after pre-rename failure")
	}
}
