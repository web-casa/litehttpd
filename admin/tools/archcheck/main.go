// Command archcheck enforces security and architecture invariants across the
// pure-stdlib litehttpd-admin Go backend using only Go's standard library AST
// packages (go/parser, go/ast, go/token).
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Severity classifies an archcheck finding.
type Severity string

const (
	SeverityError Severity = "ERROR"
	SeverityWarn  Severity = "WARN"
)

// Finding describes a single rule violation or advisory warning.
type Finding struct {
	Rule     string
	Severity Severity
	File     string
	Line     int
	Col      int
	Message  string
}

func (f Finding) String() string {
	return fmt.Sprintf("[%s] %s %s:%d:%d: %s", f.Severity, f.Rule, f.File, f.Line, f.Col, f.Message)
}

var (
	// RULE-01: Audited unsafe.* usage allowlist (relative slash-separated path -> max occurrences).
	unsafeAllowlist = map[string]int{
		// Single aligned uint64 atomic add on mmap'd LHTM v1 CL9 policy_epoch.
		"internal/shm/epoch_linux.go": 1,
		// Pure-stdlib Linux termios ioctl (TCGETS/TCSETS) for no-echo password prompt.
		// Go stdlib syscall does not expose tcgetattr/tcsetattr on Linux without x/term.
		"cmd/litehttpd-admin/term_linux.go": 3,
	}

	// RULE-02: Forbidden shell executable and "-c" literals inside process-launch call arguments.
	forbiddenShellLiterals = map[string]bool{
		"sh":        true,
		"bash":      true,
		"/bin/sh":   true,
		"/bin/bash": true,
		"-c":        true,
	}

	// RULE-04: Forbidden proxy header literals in auth/server packages (lowercase).
	forbiddenXFFSubstrings = []string{
		"x-forwarded-for",
		"x-real-ip",
	}

	// RULE-05: Raw os write/mutating APIs banned in confined-IO packages.
	bannedOSWriteAPIs = map[string]bool{
		"WriteFile":  true,
		"Create":     true,
		"CreateTemp": true,
		"Rename":     true,
		"Symlink":    true,
		"Link":       true,
		"Truncate":   true,
	}

	// RULE-05: os.OpenFile flags indicating write/create/truncate access.
	openFileWriteFlags = map[string]bool{
		"O_WRONLY": true,
		"O_RDWR":   true,
		"O_CREATE": true,
		"O_TRUNC":  true,
	}

	// RULE-06: Sensitive variable/field names forbidden in fmt/log print calls (lowercase).
	sensitivePrintNames = map[string]bool{
		"password":  true,
		"passwd":    true,
		"secret":    true,
		"rawtoken":  true,
		"sessionid": true,
	}

	// RULE-07: Security-critical function/method names whose error return must not be discarded.
	securityCriticalCalls = map[string]bool{
		"Apply":             true,
		"Rollback":          true,
		"Save":              true,
		"Write":             true,
		"SetPassword":       true,
		"ConsumeSetup":      true,
		"EnsureCertificate": true,
		"InstallAndReload":  true,
		"Chmod":             true,
		"Chown":             true,
	}

	// RULE-09: Approved files permitted to dial unix domain sockets directly.
	// Every entry must validate paths against explicit allowlists or fixed control sockets.
	unixDialAllowlist = map[string]bool{
		"internal/healthmon/healthmon.go": true,
		"internal/diag/diag.go":           true,
		"internal/firewalld/client.go":    true,
		"internal/discover/containers.go": true,
		"cmd/litehttpd-admin/mcp_cmd.go":  true,
	}

	// RULE-10: Approved files permitted to initialize or mutate Transaction.AllowedRoots / EnsureAllowedRoot.
	allowedRootsMutateAllowlist = map[string]bool{
		"internal/server/server.go":           true,
		"cmd/litehttpd-admin/cli_commands.go": true,
	}
)

const (
	complexityWarnThreshold = 30
	complexityFailThreshold = 60
)

func main() {
	flag.Parse()
	root := "."
	if flag.NArg() > 0 {
		root = flag.Arg(0)
	}
	os.Exit(run(root, os.Stdout, os.Stderr))
}

func run(root string, stdout, stderr io.Writer) int {
	findings, fileCount, err := CheckDir(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "archcheck: %v\n", err) //nolint:errcheck // best-effort CLI output
		return 2
	}

	var errCount, warnCount int
	for _, f := range findings {
		if f.Severity == SeverityError {
			errCount++
			_, _ = fmt.Fprintln(stderr, f.String()) //nolint:errcheck // best-effort CLI output
		} else {
			warnCount++
			_, _ = fmt.Fprintln(stdout, f.String()) //nolint:errcheck // best-effort CLI output
		}
	}

	_, _ = fmt.Fprintf(stdout, "archcheck: inspected %d non-test Go files (%d errors, %d warnings)\n", fileCount, errCount, warnCount) //nolint:errcheck // best-effort CLI output
	if errCount > 0 {
		return 1
	}
	return 0
}

// CheckDir parses and checks every non-test Go file under root, excluding tools/ and web/.
func CheckDir(root string) ([]Finding, int, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve root: %w", err)
	}

	var files []string
	err = filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			rel, rerr := filepath.Rel(absRoot, path)
			if rerr == nil {
				slash := filepath.ToSlash(rel)
				if slash == "tools" || slash == "web" || strings.HasPrefix(slash, "tools/") || strings.HasPrefix(slash, "web/") {
					return filepath.SkipDir
				}
			}
			if d.Name() == "node_modules" || d.Name() == "dist" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("walk %s: %w", absRoot, err)
	}
	sort.Strings(files)

	fset := token.NewFileSet()
	var findings []Finding
	for _, fullPath := range files {
		rel, rerr := filepath.Rel(absRoot, fullPath)
		if rerr != nil {
			return nil, 0, rerr
		}
		relSlash := filepath.ToSlash(rel)
		ff, ferr := checkFile(fset, fullPath, relSlash)
		if ferr != nil {
			return nil, 0, ferr
		}
		findings = append(findings, ff...)
	}
	return findings, len(files), nil
}

func checkFile(fset *token.FileSet, fullPath, relSlash string) ([]Finding, error) {
	src, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", relSlash, err)
	}
	file, err := parser.ParseFile(fset, relSlash, src, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", relSlash, err)
	}

	var findings []Finding
	addFinding := func(rule string, sev Severity, pos token.Pos, msg string) {
		p := fset.Position(pos)
		findings = append(findings, Finding{
			Rule:     rule,
			Severity: sev,
			File:     relSlash,
			Line:     p.Line,
			Col:      p.Column,
			Message:  msg,
		})
	}

	lines := strings.Split(string(src), "\n")
	hasDirectiveWithReason := func(line int, marker string) bool {
		for _, idx := range []int{line - 1, line - 2} {
			if idx < 0 || idx >= len(lines) {
				continue
			}
			pos := strings.Index(lines[idx], marker)
			if pos >= 0 && strings.TrimSpace(lines[idx][pos+len(marker):]) != "" {
				return true
			}
		}
		return false
	}

	checkErrDiscard := func(call *ast.CallExpr, pos token.Pos) {
		fnName := callName(call.Fun)
		if !securityCriticalCalls[fnName] {
			return
		}
		line := fset.Position(pos).Line
		if !hasDirectiveWithReason(line, "//archcheck:ignore-err ") {
			addFinding("RULE-07(err-not-silently-discarded-in-security-paths)", SeverityError, pos,
				fmt.Sprintf("discarding result/error from security-critical call %s()", fnName))
		}
	}

	checkComplexity := func(name string, pos token.Pos, body *ast.BlockStmt) {
		if body == nil {
			return
		}
		c := cyclomaticComplexity(body)
		if c > complexityFailThreshold {
			addFinding("RULE-08(complexity-advisory)", SeverityError, pos,
				fmt.Sprintf("%s has cyclomatic complexity %d (fail threshold > %d)", name, c, complexityFailThreshold))
		} else if c > complexityWarnThreshold {
			addFinding("RULE-08(complexity-advisory)", SeverityWarn, pos,
				fmt.Sprintf("%s has cyclomatic complexity %d (advisory threshold > %d)", name, c, complexityWarnThreshold))
		}
	}

	// Build import alias map: local identifier -> import path.
	aliases := map[string]string{}
	importsUnsafe := false
	var unsafeImportPos token.Pos
	for _, imp := range file.Imports {
		path, perr := strconv.Unquote(imp.Path.Value)
		if perr != nil {
			continue
		}
		if imp.Name != nil && imp.Name.Name == "." {
			addFinding("RULE-00(no-dot-import)", SeverityError, imp.Pos(),
				fmt.Sprintf("dot import %q is forbidden in non-test Go files", path))
			continue
		}
		local := defaultImportName(path)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local != "_" {
			aliases[local] = path
		}
		if path == "unsafe" {
			importsUnsafe = true
			unsafeImportPos = imp.Pos()
		}
	}

	// RULE-01: no-unsafe
	maxUnsafe, unsafeAllowed := unsafeAllowlist[relSlash]
	if importsUnsafe && !unsafeAllowed {
		addFinding("RULE-01(no-unsafe)", SeverityError, unsafeImportPos,
			`importing "unsafe" is forbidden outside audited allowlist`)
	}

	unsafeUseCount := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}

		switch x := n.(type) {
		case *ast.SelectorExpr:
			// RULE-01: count ALL unsafe.* selectors/uses inside allowlisted files.
			if ident, ok := x.X.(*ast.Ident); ok && aliases[ident.Name] == "unsafe" {
				unsafeUseCount++
				if unsafeAllowed && unsafeUseCount > maxUnsafe {
					addFinding("RULE-01(no-unsafe)", SeverityError, x.Pos(),
						fmt.Sprintf("unsafe.%s usage count %d exceeds allowlist cap %d", x.Sel.Name, unsafeUseCount, maxUnsafe))
				}
			}

		case *ast.CallExpr:
			pkgPath, fnName := resolvePkgCall(x.Fun, aliases)

			// RULE-02: no-shell-exec
			if isProcessLaunchCall(pkgPath, fnName) {
				if relSlash != "internal/cli/cli.go" {
					addFinding("RULE-02(no-shell-exec)", SeverityError, x.Pos(),
						fmt.Sprintf("%s.%s is only allowed in internal/cli/cli.go", pkgPath, fnName))
				}
				for _, arg := range x.Args {
					ast.Inspect(arg, func(an ast.Node) bool {
						lit, ok := an.(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							return true
						}
						val, uerr := strconv.Unquote(lit.Value)
						if uerr == nil && forbiddenShellLiterals[val] {
							addFinding("RULE-02(no-shell-exec)", SeverityError, lit.Pos(),
								fmt.Sprintf("shell command/flag literal %q is forbidden in %s.%s arguments", val, pkgPath, fnName))
						}
						return true
					})
				}
			}

			// RULE-03: no-cleartext-http
			if pkgPath == "net/http" && fnName == "ListenAndServe" {
				addFinding("RULE-03(no-cleartext-http)", SeverityError, x.Pos(),
					"http.ListenAndServe is forbidden; use TLS or UDS with SO_PEERCRED")
			} else if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "ListenAndServe" && len(x.Args) == 0 {
				addFinding("RULE-03(no-cleartext-http)", SeverityError, x.Pos(),
					"cleartext .ListenAndServe() is forbidden; use TLS or UDS with SO_PEERCRED")
			}

			// RULE-05: confined-io
			if pkgPath == "os" && (bannedOSWriteAPIs[fnName] || (fnName == "OpenFile" && openFileFlagsMayWrite(x.Args))) {
				inStrict := strings.HasPrefix(relSlash, "internal/auth/") ||
					strings.HasPrefix(relSlash, "internal/site/") ||
					strings.HasPrefix(relSlash, "internal/acme/")
				inOLSConf := strings.HasPrefix(relSlash, "internal/olsconf/")
				line := fset.Position(x.Pos()).Line
				if inStrict {
					addFinding("RULE-05(confined-io)", SeverityError, x.Pos(),
						fmt.Sprintf("raw os.%s is forbidden in %s; use store.AtomicWrite* or os.Root", fnName, relSlash))
				} else if inOLSConf && !hasDirectiveWithReason(line, "//archcheck:allow-temp-write ") {
					addFinding("RULE-05(confined-io)", SeverityError, x.Pos(),
						fmt.Sprintf("raw os.%s in internal/olsconf requires '//archcheck:allow-temp-write <reason>' on the same or immediately preceding line", fnName))
				}
			}

			// RULE-06: no-plaintext-debug-log
			if isDebugPrintCall(pkgPath, fnName) {
				for _, arg := range x.Args {
					if name, pos, ok := findSensitiveIdent(arg); ok {
						addFinding("RULE-06(no-plaintext-debug-log)", SeverityError, pos,
							fmt.Sprintf("%s.%s prints sensitive identifier %q", pkgPath, fnName, name))
					}
				}
			}

			// RULE-09: no-raw-unix-dial outside approved UDS-guarded files.
			if isRawUnixDialCall(pkgPath, x) && !unixDialAllowlist[relSlash] {
				addFinding("RULE-09(no-raw-unix-dial)", SeverityError, x.Pos(),
					fmt.Sprintf("raw unix socket dial in %s is forbidden; use netguard.ValidateUDSTarget in an approved helper", relSlash))
			}

			// RULE-10: forbid EnsureAllowedRoot outside internal/olsconf/ and init sites.
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "EnsureAllowedRoot" {
				if !strings.HasPrefix(relSlash, "internal/olsconf/") && !allowedRootsMutateAllowlist[relSlash] {
					addFinding("RULE-10(no-allowed-roots-mutation)", SeverityError, x.Pos(),
						fmt.Sprintf("EnsureAllowedRoot() in %s is forbidden; pass ExtraAllowedRoots on the single request instead", relSlash))
				}
			}

		case *ast.BasicLit:
			if x.Kind != token.STRING {
				break
			}
			val, uerr := strconv.Unquote(x.Value)
			if uerr != nil {
				break
			}
			// RULE-04: forbid X-Forwarded-For / X-Real-IP literals in internal/auth and internal/server.
			if strings.HasPrefix(relSlash, "internal/auth/") || strings.HasPrefix(relSlash, "internal/server/") {
				lower := strings.ToLower(val)
				for _, sub := range forbiddenXFFSubstrings {
					if strings.Contains(lower, sub) {
						addFinding("RULE-04(no-xff-trust)", SeverityError, x.Pos(),
							fmt.Sprintf("proxy header literal %q is forbidden in %s", val, relSlash))
					}
				}
			}

		case *ast.AssignStmt:
			// RULE-10: forbid direct assignment to .AllowedRoots or .AllowedRoots[i] outside internal/olsconf/ and init sites.
			if !strings.HasPrefix(relSlash, "internal/olsconf/") && !allowedRootsMutateAllowlist[relSlash] {
				for _, lhs := range x.Lhs {
					target := lhs
					if idx, ok := lhs.(*ast.IndexExpr); ok {
						target = idx.X
					}
					if sel, ok := target.(*ast.SelectorExpr); ok && sel.Sel.Name == "AllowedRoots" {
						addFinding("RULE-10(no-allowed-roots-mutation)", SeverityError, lhs.Pos(),
							fmt.Sprintf("direct mutation of AllowedRoots in %s is forbidden; pass ExtraAllowedRoots on the single request instead", relSlash))
					}
				}
			}
			// RULE-07: err-not-silently-discarded-in-security-paths
			if len(x.Rhs) == 1 && discardsLastLHS(x.Lhs) {
				if call, ok := x.Rhs[0].(*ast.CallExpr); ok {
					checkErrDiscard(call, x.Pos())
				}
			} else if len(x.Rhs) == len(x.Lhs) {
				for i, lhs := range x.Lhs {
					id, ok := lhs.(*ast.Ident)
					if !ok || id.Name != "_" {
						continue
					}
					if call, ok := x.Rhs[i].(*ast.CallExpr); ok {
						checkErrDiscard(call, x.Rhs[i].Pos())
					}
				}
			}

		case *ast.ExprStmt:
			// RULE-07: catch bare calls discarding all return values, e.g. os.Chmod(...).
			if call, ok := x.X.(*ast.CallExpr); ok {
				checkErrDiscard(call, x.Pos())
			}

		case *ast.FuncDecl:
			// RULE-08: complexity-advisory (excluding nested FuncLit bodies).
			checkComplexity("function "+x.Name.Name, x.Pos(), x.Body)

		case *ast.FuncLit:
			// RULE-08: measure each anonymous function literal independently.
			checkComplexity("function literal", x.Pos(), x.Body)
		}

		return true
	})

	return findings, nil
}

func isRawUnixDialCall(pkgPath string, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	var netArgIdx int
	switch sel.Sel.Name {
	case "Dial", "DialTimeout":
		netArgIdx = 0
	case "DialContext":
		if pkgPath == "net" {
			return false
		}
		netArgIdx = 1
	default:
		return false
	}
	if len(call.Args) <= netArgIdx {
		return false
	}
	lit, ok := call.Args[netArgIdx].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	val, err := strconv.Unquote(lit.Value)
	return err == nil && (val == "unix" || val == "unixgram" || val == "unixpacket")
}

func isProcessLaunchCall(pkgPath, fnName string) bool {
	switch pkgPath {
	case "os/exec":
		return fnName == "Command" || fnName == "CommandContext"
	case "syscall":
		return fnName == "Exec" || fnName == "ForkExec" || fnName == "StartProcess"
	case "os":
		return fnName == "StartProcess"
	default:
		return false
	}
}

func openFileFlagsMayWrite(args []ast.Expr) bool {
	if len(args) < 2 {
		return true
	}
	mayWrite := false
	ast.Inspect(args[1], func(n ast.Node) bool {
		if mayWrite || n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.Ident:
			if openFileWriteFlags[x.Name] {
				mayWrite = true
				return false
			}
		case *ast.SelectorExpr:
			if openFileWriteFlags[x.Sel.Name] {
				mayWrite = true
				return false
			}
		case *ast.BasicLit:
			if x.Kind == token.INT {
				if v, err := strconv.ParseInt(x.Value, 0, 64); err != nil || v != 0 {
					mayWrite = true
					return false
				}
			}
		}
		return true
	})
	return mayWrite
}

func defaultImportName(importPath string) string {
	idx := strings.LastIndex(importPath, "/")
	if idx < 0 {
		return importPath
	}
	return importPath[idx+1:]
}

func resolvePkgCall(expr ast.Expr, aliases map[string]string) (pkgPath, fnName string) {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", ""
	}
	if p, found := aliases[ident.Name]; found {
		return p, sel.Sel.Name
	}
	return "", ""
}

func callName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	default:
		return ""
	}
}

func discardsLastLHS(lhs []ast.Expr) bool {
	if len(lhs) == 0 {
		return false
	}
	id, ok := lhs[len(lhs)-1].(*ast.Ident)
	return ok && id.Name == "_"
}

func isDebugPrintCall(pkgPath, fnName string) bool {
	switch pkgPath {
	case "fmt":
		switch fnName {
		case "Print", "Printf", "Println", "Fprint", "Fprintf", "Fprintln":
			return true
		}
	case "log":
		switch fnName {
		case "Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln":
			return true
		}
	}
	return false
}

func findSensitiveIdent(expr ast.Expr) (string, token.Pos, bool) {
	var foundName string
	var foundPos token.Pos
	ast.Inspect(expr, func(n ast.Node) bool {
		if foundName != "" || n == nil {
			return false
		}
		switch x := n.(type) {
		case *ast.Ident:
			if sensitivePrintNames[strings.ToLower(x.Name)] {
				foundName = x.Name
				foundPos = x.Pos()
				return false
			}
		case *ast.SelectorExpr:
			if sensitivePrintNames[strings.ToLower(x.Sel.Name)] {
				foundName = x.Sel.Name
				foundPos = x.Sel.Pos()
				return false
			}
		}
		return true
	})
	return foundName, foundPos, foundName != ""
}

func cyclomaticComplexity(body *ast.BlockStmt) int {
	complexity := 1
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if _, isLit := n.(*ast.FuncLit); isLit {
			return false
		}
		switch x := n.(type) {
		case *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt:
			complexity++
		case *ast.CaseClause:
			if x.List != nil {
				complexity++
			}
		case *ast.CommClause:
			if x.Comm != nil {
				complexity++
			}
		case *ast.BinaryExpr:
			if x.Op == token.LAND || x.Op == token.LOR {
				complexity++
			}
		}
		return true
	})
	return complexity
}
