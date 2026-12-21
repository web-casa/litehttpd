package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempGo(t *testing.T, root, rel, src string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(src), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func hasRule(findings []Finding, rulePrefix string, sev Severity) bool {
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, rulePrefix) && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestRunExitCodesAndSkipDirs(t *testing.T) {
	cleanDir := t.TempDir()
	writeTempGo(t, cleanDir, "internal/ok/ok.go", "package ok\nfunc f() int { return 1 }\n")
	// tools/ and web/ must be skipped even when containing violations.
	writeTempGo(t, cleanDir, "tools/gen/bad.go", "package gen\nimport \"unsafe\"\nvar _ unsafe.Pointer\n")
	writeTempGo(t, cleanDir, "web/bad.go", "package web\nimport \"unsafe\"\nvar _ unsafe.Pointer\n")

	var outBuf, errBuf bytes.Buffer
	if code := run(cleanDir, &outBuf, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 for clean dir (tools/web skipped), got %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "inspected 1 non-test Go files") {
		t.Fatalf("expected exactly 1 inspected file, got %q", outBuf.String())
	}

	errDir := t.TempDir()
	writeTempGo(t, errDir, "internal/bad/bad.go", "package bad\nimport \"unsafe\"\nvar _ unsafe.Pointer\n")
	outBuf.Reset()
	errBuf.Reset()
	if code := run(errDir, &outBuf, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for violation dir, got %d", code)
	}

	outBuf.Reset()
	errBuf.Reset()
	if code := run(filepath.Join(cleanDir, "does-not-exist"), &outBuf, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for missing dir, got %d", code)
	}
}

func TestRule00NoDotImport(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/dot.go", `package bad
import . "fmt"
func hi() { Println("x") }
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "RULE-00", SeverityError) {
		t.Fatalf("expected RULE-00 dot-import error, got %v", findings)
	}
}

func TestRule01NoUnsafe(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/bad.go", `package bad
import "unsafe"
func p(x *int) unsafe.Pointer { return unsafe.Pointer(x) }
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "RULE-01", SeverityError) {
		t.Fatalf("expected RULE-01 error, got %v", findings)
	}

	// Non-Pointer unsafe.* selector (unsafe.Sizeof) counts against allowlist cap.
	dir2 := t.TempDir()
	writeTempGo(t, dir2, "internal/shm/epoch_linux.go", `package shm
import "unsafe"
func p(a *uint64) uintptr {
	_ = unsafe.Pointer(a)
	return unsafe.Sizeof(*a)
}
`)
	findings2, _, err := CheckDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings2, "RULE-01", SeverityError) {
		t.Fatalf("expected RULE-01 cap error counting unsafe.Sizeof, got %v", findings2)
	}
}

func TestRule02NoShellExec(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/exec.go", `package bad
import (
	"os"
	e "os/exec"
	"syscall"
)
func run() {
	_ = e.Command("/bin/ls")
	_ = syscall.Exec("/bin/ls", nil, nil)
	_, _ = os.StartProcess("/bin/ls", nil, nil)
}
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "RULE-02") && f.Severity == SeverityError {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("expected 3 RULE-02 errors (exec.Command, syscall.Exec, os.StartProcess), got %d: %v", count, findings)
	}

	dir2 := t.TempDir()
	writeTempGo(t, dir2, "internal/cli/cli.go", `package cli
import "os/exec"
func run() { _ = exec.Command("/bin/sh", "-c", "id") }
`)
	findings2, _, err := CheckDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings2, "RULE-02", SeverityError) {
		t.Fatalf("expected RULE-02 error for /bin/sh and -c literals inside exec.Command, got %v", findings2)
	}

	// Unrelated "-c" literal outside process-launch args must NOT trigger RULE-02.
	dir3 := t.TempDir()
	writeTempGo(t, dir3, "internal/ok/flag.go", `package ok
func parseFlag(arg string) bool { return arg == "-c" || arg == "sh" }
`)
	findings3, _, err := CheckDir(dir3)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings3, "RULE-02", SeverityError) {
		t.Fatalf("non-exec literal should not trigger RULE-02, got %v", findings3)
	}
}

func TestRule03NoCleartextHTTP(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/server/bad.go", `package server
import h "net/http"
func serve() error { return h.ListenAndServe(":80", nil) }
func serveSrv(srv *h.Server) error { return srv.ListenAndServe() }
func serveTLS(srv interface{ ListenAndServe(int) error }) error { return srv.ListenAndServe(1) }
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "RULE-03") && f.Severity == SeverityError {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("expected exactly 2 RULE-03 errors (http.ListenAndServe and srv.ListenAndServe()), got %d: %v", count, findings)
	}
}

func TestRule04NoXFFTrust(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/auth/bad.go", `package auth
func ip() string {
	// Mentioning X-Forwarded-For in a comment is allowed.
	return "X-Forwarded-For"
}
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "RULE-04", SeverityError) {
		t.Fatalf("expected RULE-04 error, got %v", findings)
	}

	dir2 := t.TempDir()
	writeTempGo(t, dir2, "internal/auth/ok.go", `package auth
// Never trust X-Forwarded-For or X-Real-IP.
func ip() string { return "RemoteAddr" }
`)
	findings2, _, err := CheckDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings2, "RULE-04", SeverityError) {
		t.Fatalf("comment should not trigger RULE-04, got %v", findings2)
	}
}

func TestRule05ConfinedIO(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/site/bad.go", `package site
import "os"
func save(p string) {
	_, _ = os.OpenFile(p, os.O_WRONLY, 0o600)
	_, _ = os.CreateTemp("", "x")
	_ = os.Rename(p, p+".bak")
	_ = os.Symlink(p, p+".sym")
	_ = os.Link(p, p+".lnk")
	_ = os.Truncate(p, 0)
	_, _ = os.OpenFile(p, os.O_RDONLY, 0) // allowed read-only
}
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "RULE-05") && f.Severity == SeverityError {
			count++
		}
	}
	if count != 6 {
		t.Fatalf("expected exactly 6 RULE-05 errors in internal/site, got %d: %v", count, findings)
	}

	// Bare //archcheck:allow-temp-write without a reason MUST fail in internal/olsconf.
	dir2 := t.TempDir()
	writeTempGo(t, dir2, "internal/olsconf/noreason.go", `package olsconf
import "os"
func stage(p string) error {
	//archcheck:allow-temp-write
	return os.WriteFile(p, nil, 0o600)
}
`)
	findings2, _, err := CheckDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings2, "RULE-05", SeverityError) {
		t.Fatalf("allow-temp-write without reason must fail, got %v", findings2)
	}

	// With non-empty reason on immediately preceding line, it passes.
	dir3 := t.TempDir()
	writeTempGo(t, dir3, "internal/olsconf/ok.go", `package olsconf
import "os"
func stage(p string) error {
	//archcheck:allow-temp-write staging audit copy in private store dir
	return os.WriteFile(p, nil, 0o600)
}
`)
	findings3, _, err := CheckDir(dir3)
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(findings3, "RULE-05", SeverityError) {
		t.Fatalf("allow-temp-write with reason should pass in olsconf, got %v", findings3)
	}
}

func TestRule06NoPlaintextDebugLog(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/log.go", `package bad
import "log"
func dump(rawToken string) { log.Printf("tok=%s", rawToken) }
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(findings, "RULE-06", SeverityError) {
		t.Fatalf("expected RULE-06 error, got %v", findings)
	}
}

func TestRule07ErrNotDiscarded(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/err.go", `package bad
import (
	"io"
	"os"
)
func fix(p string, w io.Writer, b []byte) {
	_ = os.Chmod(p, 0o600)
	_, _ = w.Write(b)
	os.Chmod(p, 0o600)
	_, x := os.Chmod(p, 0o600), 1
	_ = x
	//archcheck:ignore-err intentional best-effort in test fixture
	_ = os.Chmod(p, 0o600)
}
func ok(w io.Writer, b []byte) error {
	if _, err := w.Write(b); err != nil {
		return err
	}
	return nil
}
`)
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "RULE-07") && f.Severity == SeverityError {
			count++
		}
	}
	if count != 4 {
		t.Fatalf("expected exactly 4 RULE-07 errors, got %d: %v", count, findings)
	}
}

func TestRule08ComplexityAndFuncLit(t *testing.T) {
	var b strings.Builder
	b.WriteString("package bad\nfunc outer(x int) int {\n")
	// Enclosing function has low complexity (1); nested FuncLit has high complexity (36).
	b.WriteString("\tfn := func(y int) int {\n")
	for i := 0; i < 35; i++ {
		fmt.Fprintf(&b, "\t\tif y == %d { return %d }\n", i, i)
	}
	b.WriteString("\t\treturn 0\n\t}\n\treturn fn(x)\n}\n")
	b.WriteString("func failFn(x int) int {\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&b, "\tif x == %d { return %d }\n", i, i)
	}
	b.WriteString("\treturn 0\n}\n")

	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/cx.go", b.String())
	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnCount := 0
	for _, f := range findings {
		if strings.HasPrefix(f.Rule, "RULE-08") && f.Severity == SeverityWarn {
			warnCount++
			if !strings.Contains(f.Message, "function literal") {
				t.Fatalf("expected warn on function literal only, got %s", f.Message)
			}
		}
	}
	if warnCount != 1 {
		t.Fatalf("expected exactly 1 RULE-08 warn (FuncLit, not outer), got %d: %v", warnCount, findings)
	}
	if !hasRule(findings, "RULE-08", SeverityError) {
		t.Fatalf("expected RULE-08 error on failFn, got %v", findings)
	}
}

func TestRule09NoRawUnixDialAndRule10AllowedRootsMutation(t *testing.T) {
	dir := t.TempDir()
	writeTempGo(t, dir, "internal/bad/uds.go", `package bad
import (
	"context"
	"net"
)
func dial(ctx context.Context, p string) {
	_, _ = net.Dial("unix", p)
	var d net.Dialer
	_, _ = d.DialContext(ctx, "unix", p)
}
`)
	writeTempGo(t, dir, "internal/bad/roots.go", `package bad
import "github.com/web-casa/litehttpd/admin/internal/olsconf"
func widen(tx *olsconf.Transaction, dir string) {
	tx.AllowedRoots = append(tx.AllowedRoots, dir)
	_ = tx.EnsureAllowedRoot(dir)
}
`)
	writeTempGo(t, dir, "internal/healthmon/healthmon.go", `package healthmon
import (
	"context"
	"net"
)
func dial(ctx context.Context, p string) {
	var d net.Dialer
	_, _ = d.DialContext(ctx, "unix", p)
}
`)
	writeTempGo(t, dir, "internal/server/server.go", `package server
import "github.com/web-casa/litehttpd/admin/internal/olsconf"
func initTx(tx *olsconf.Transaction, dir string) {
	tx.AllowedRoots = []string{dir}
}
`)
	writeTempGo(t, dir, "internal/site/idx_mutate.go", `package site
import "github.com/web-casa/litehttpd/admin/internal/olsconf"
func badIndex(tx *olsconf.Transaction, dir string) {
	tx.AllowedRoots[0] = dir
}
`)

	findings, _, err := CheckDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	r9, r10 := 0, 0
	for _, f := range findings {
		if f.Severity != SeverityError {
			continue
		}
		switch {
		case strings.HasPrefix(f.Rule, "RULE-09"):
			r9++
		case strings.HasPrefix(f.Rule, "RULE-10"):
			r10++
		}
	}
	if r9 != 2 {
		t.Fatalf("expected exactly 2 RULE-09 errors, got %d: %v", r9, findings)
	}
	if r10 != 3 {
		t.Fatalf("expected exactly 3 RULE-10 errors, got %d: %v", r10, findings)
	}
}
