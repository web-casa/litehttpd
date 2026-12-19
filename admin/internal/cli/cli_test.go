package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOLSTestOutput(t *testing.T) {
	// Known OLS behavior: exit 1 with ONLY [WARN] lines must pass!
	r := ParseOLSTestOutput("[WARN] Deprecated directive foo\n", 1)
	if !r.OK || len(r.Warnings) != 1 || len(r.Errors) != 0 {
		t.Fatalf("expected WARN-only exit 1 to be OK, got %+v", r)
	}

	// Any [ERROR] line must fail even if exit code is 0.
	r2 := ParseOLSTestOutput("[WARN] minor\n[ERROR] Invalid listener address\n", 0)
	if r2.OK || len(r2.Errors) != 1 {
		t.Fatalf("expected ERROR line to fail, got %+v", r2)
	}

	// Non-zero exit without [WARN] must fail closed.
	r3 := ParseOLSTestOutput("unexpected crash\n", 1)
	if r3.OK {
		t.Fatalf("expected non-warn exit 1 to fail, got %+v", r3)
	}

	// [CRIT] must fail even on exit 0.
	r4 := ParseOLSTestOutput("[CRIT] fatal config state\n", 0)
	if r4.OK || len(r4.Errors) != 1 {
		t.Fatalf("expected [CRIT] line to fail, got %+v", r4)
	}

	// [WARN] mixed with unrecognized fatal output on exit 1 must fail closed.
	r5 := ParseOLSTestOutput("[WARN] benign\nSegmentation fault\n", 1)
	if r5.OK || len(r5.Errors) == 0 {
		t.Fatalf("expected [WARN]+unrecognized exit 1 to fail closed, got %+v", r5)
	}
}

func TestExplainRejectsOptionInjection(t *testing.T) {
	dir := t.TempDir()
	fakeExplain := filepath.Join(dir, "litehttpd-explain")
	if err := os.WriteFile(fakeExplain, []byte("#!/bin/sh\necho '{}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := NewRunnerWithBins(Binaries{OLSRoot: dir, ExplainBin: fakeExplain})
	for _, tc := range []ExplainRequest{
		{Root: dir, URI: "--dump-env"},
		{Root: dir, Method: "-X"},
		{Root: dir, IP: "--format"},
		{Root: dir, Host: "-h"},
		{Root: dir, UA: "--config=/etc/passwd"},
	} {
		if _, err := r.Explain(context.Background(), tc); err == nil {
			t.Fatalf("expected option injection rejection for %+v", tc)
		}
	}
}

func TestRunnerExecutesWithoutShell(t *testing.T) {
	dir := t.TempDir()
	fakeOLS := filepath.Join(dir, "openlitespeed")
	script := "#!/bin/sh\necho '[WARN] benign warning'\nexit 1\n"
	if err := os.WriteFile(fakeOLS, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCtrl := filepath.Join(dir, "lswsctrl")
	if err := os.WriteFile(fakeCtrl, []byte("#!/bin/sh\necho \"reloaded:$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	r := NewRunnerWithBins(Binaries{
		OLSRoot:     dir,
		OLSBin:      fakeOLS,
		LSWSCtrlBin: fakeCtrl,
	})
	res, err := r.TestOLSConfig(context.Background())
	if err != nil || !res.OK {
		t.Fatalf("TestOLSConfig failed: %+v %v", res, err)
	}
	out, err := r.ReloadOLS(context.Background())
	if err != nil || out != "reloaded:reload" {
		t.Fatalf("ReloadOLS unexpected: %q %v", out, err)
	}
}

func TestRunnerAuditAndPolicyCommands(t *testing.T) {
	dir := t.TempDir()
	rDefault := NewRunner("")
	if rDefault.bins.OLSRoot != "/usr/local/lsws" {
		t.Fatalf("expected default OLSRoot, got %q", rDefault.bins.OLSRoot)
	}

	argsLog := filepath.Join(dir, "audit.args")
	fakeAudit := filepath.Join(dir, "litehttpd-audit")
	auditScript := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsLog + "'\nprintf '{\"version\":\"1\",\"summary\":{\"errors\":1},\"files\":[{\"path\":\".htaccess\",\"findings\":[{\"severity\":\"error\",\"code\":\"E1\",\"message\":\"bad\"}]}]}'\n"
	if err := os.WriteFile(fakeAudit, []byte(auditScript), 0o755); err != nil {
		t.Fatal(err)
	}
	fakePolicy := filepath.Join(dir, "litehttpd-policy")
	policyScript := "#!/bin/sh\nprintf '{\"status\":\"ok\",\"arg\":\"%s\"}' \"$1\"\n"
	if err := os.WriteFile(fakePolicy, []byte(policyScript), 0o755); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(dir, ".htaccess")
	if err := os.WriteFile(targetFile, []byte("RewriteEngine On\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wpDir := filepath.Join(dir, "wp")
	if err := os.MkdirAll(wpDir, 0o755); err != nil {
		t.Fatal(err)
	}

	r := NewRunnerWithBins(Binaries{
		OLSRoot:   dir,
		AuditBin:  fakeAudit,
		PolicyBin: fakePolicy,
	})

	rep, err := r.AuditHtaccess(context.Background(), targetFile)
	if err != nil {
		t.Fatalf("AuditHtaccess failed: %v", err)
	}
	if rep.ErrorCount() != 1 {
		t.Fatalf("expected 1 error finding, got %d", rep.ErrorCount())
	}

	olsRep, err := r.AuditOLSConfig(context.Background(), targetFile, wpDir)
	if err != nil || olsRep.ErrorCount() != 1 {
		t.Fatalf("AuditOLSConfig failed: %+v %v", olsRep, err)
	}
	gotArgsBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatalf("read audit args log: %v", err)
	}
	gotArgs := strings.Join(strings.Fields(string(gotArgsBytes)), " ")
	wantArgs := "--ols-config " + targetFile + " --server-root " + dir + " --wp-root " + wpDir + " --format json"
	if gotArgs != wantArgs {
		t.Fatalf("AuditOLSConfig args mismatch:\n got: %q\nwant: %q", gotArgs, wantArgs)
	}
	rRelRoot := NewRunnerWithBins(Binaries{OLSRoot: "relative/lsws", AuditBin: fakeAudit})
	if _, rerr := rRelRoot.AuditOLSConfig(context.Background(), targetFile, ""); rerr == nil {
		t.Fatal("expected relative server-root rejection")
	}
	if _, rerr := r.AuditHtaccess(context.Background(), "relative/.htaccess"); rerr == nil {
		t.Fatal("expected relative path rejection")
	}
	if _, rerr := r.AuditOLSConfig(context.Background(), targetFile, "relative/wp"); rerr == nil {
		t.Fatal("expected relative wpRoot rejection")
	}

	stInfo := r.PolicyStatus(context.Background(), filepath.Join(dir, "missing.shm"))
	if !stInfo.BinaryInstalled {
		t.Fatalf("expected PolicyStatus BinaryInstalled=true, got %+v", stInfo)
	}
	if _, perr := r.PolicyReload(context.Background(), filepath.Join(dir, "missing.shm")); perr == nil {
		t.Fatal("expected PolicyReload error on missing shm")
	}
	if _, rerr := resolveFirst("not-abs", nil); rerr == nil {
		t.Fatal("expected non-abs binary error")
	}
	if _, rerr := resolveFirst(filepath.Join(dir, "missing"), nil); rerr == nil {
		t.Fatal("expected missing binary error")
	}
}

func TestAuditOLSConfigTopLevelFindings(t *testing.T) {
	dir := t.TempDir()
	confPath := filepath.Join(dir, "httpd_config.conf")
	if err := os.WriteFile(confPath, []byte("httpdWorkers 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeAudit := filepath.Join(dir, "litehttpd-audit")
	payload := `{"tool":"litehttpd-audit","version":"3.0.0","mode":"ols-config","target":"` + confPath + `","summary":{"files_scanned":3,"errors":0,"warnings":1,"infos":1,"uncertain":1},"findings":[{"rule_id":"LHT-OLS-001","severity":"uncertain","file":"` + confPath + `","line":145,"message":"Uncertain LSAPI config","evidence":"maxConns 35","remediation":"Review maxConns vs PHP_LSAPI_CHILDREN"},{"rule_id":"LHT-OLS-002","severity":"warning","file":"` + confPath + `","line":201,"message":"Legacy WebAdmin enabled","evidence":"listener Default","remediation":"Restrict listener to 127.0.0.1:7080"}]}`
	auditScript := "#!/bin/sh\nprintf '%s' '" + payload + "'\n"
	if err := os.WriteFile(fakeAudit, []byte(auditScript), 0o755); err != nil {
		t.Fatal(err)
	}

	r := NewRunnerWithBins(Binaries{
		OLSRoot:  dir,
		AuditBin: fakeAudit,
	})
	rep, err := r.AuditOLSConfig(context.Background(), confPath, "")
	if err != nil {
		t.Fatalf("AuditOLSConfig failed: %v", err)
	}
	if rep.Mode != "ols-config" {
		t.Fatalf("expected mode ols-config, got %q", rep.Mode)
	}
	if rep.Target != confPath {
		t.Fatalf("expected target %q, got %q", confPath, rep.Target)
	}
	if rep.Summary.FilesScanned != 3 || rep.Summary.Warnings != 1 || rep.Summary.Infos != 1 || rep.Summary.Uncertain != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	if len(rep.Findings) != 2 {
		t.Fatalf("expected 2 top-level findings, got %d: %+v", len(rep.Findings), rep.Findings)
	}
	f0 := rep.Findings[0]
	if f0.RuleID != "LHT-OLS-001" || f0.File != confPath || f0.Line != 145 || f0.Evidence != "maxConns 35" || f0.Remediation != "Review maxConns vs PHP_LSAPI_CHILDREN" {
		t.Fatalf("finding[0] fields not preserved: %+v", f0)
	}
	f1 := rep.Findings[1]
	if f1.RuleID != "LHT-OLS-002" || f1.Severity != "warning" || f1.Evidence != "listener Default" || f1.Remediation != "Restrict listener to 127.0.0.1:7080" {
		t.Fatalf("finding[1] fields not preserved: %+v", f1)
	}
}
