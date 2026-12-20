// Package cli wraps LiteHTTPD and OpenLiteSpeed binaries using a fixed
// compile-time absolute path allowlist, sanitized environment, strict timeouts,
// and bounded output capture (never invokes sh -c).
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/shm"
)

const (
	MaxOutputBytes    = 256 * 1024
	DefaultTimeout    = 20 * time.Second
	LSPHPProbeTimeout = 2 * time.Second
	LSPHPMaxOutput    = 4096
)

// Fixed compile-time candidate paths (no PATH lookup!).
var (
	auditCandidates   = []string{"/usr/local/bin/litehttpd-audit", "/usr/bin/litehttpd-audit", "/usr/local/lsws/bin/litehttpd-audit"}
	explainCandidates = []string{"/usr/local/bin/litehttpd-explain", "/usr/bin/litehttpd-explain", "/usr/local/lsws/bin/litehttpd-explain"}
	policyCandidates  = []string{"/usr/local/bin/litehttpd-policy", "/usr/bin/litehttpd-policy", "/usr/local/lsws/bin/litehttpd-policy"}

	allowedLSPHPRelPaths = map[string]bool{
		"lsphp74/bin/lsphp": true,
		"lsphp80/bin/lsphp": true,
		"lsphp81/bin/lsphp": true,
		"lsphp82/bin/lsphp": true,
		"lsphp83/bin/lsphp": true,
		"lsphp84/bin/lsphp": true,
		"lsphp85/bin/lsphp": true,
		"fcgi-bin/lsphp":    true,
	}
)

// Binaries allows deterministic path overrides in tests while defaulting to fixed allowlists.
type Binaries struct {
	OLSRoot     string
	AuditBin    string
	ExplainBin  string
	PolicyBin   string
	OLSBin      string
	LSWSCtrlBin string
}

// Runner invokes allowlisted external commands safely.
type Runner struct {
	bins    Binaries
	timeout time.Duration
}

// NewRunner creates a Runner targeting OLSRoot with fixed binary allowlists.
func NewRunner(olsRoot string) *Runner {
	if olsRoot == "" {
		olsRoot = "/usr/local/lsws"
	}
	return &Runner{
		bins: Binaries{
			OLSRoot:     olsRoot,
			OLSBin:      filepath.Join(olsRoot, "bin", "openlitespeed"),
			LSWSCtrlBin: filepath.Join(olsRoot, "bin", "lswsctrl"),
		},
		timeout: DefaultTimeout,
	}
}

// NewRunnerWithBins creates a Runner with explicit paths (for unit tests).
func NewRunnerWithBins(bins Binaries) *Runner {
	return &Runner{bins: bins, timeout: DefaultTimeout}
}

func resolveFirst(explicit string, candidates []string) (string, error) {
	if explicit != "" {
		if !filepath.IsAbs(explicit) {
			return "", fmt.Errorf("binary path must be absolute: %s", explicit)
		}
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit, nil
		}
		return "", fmt.Errorf("binary not found: %s", explicit)
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("binary not installed (checked %v)", candidates)
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.buf.Len() < l.max {
		rem := l.max - l.buf.Len()
		if len(p) > rem {
			p = p[:rem]
		}
		// bytes.Buffer.Write never returns an error.
		//archcheck:ignore-err bytes.Buffer.Write always returns nil error
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

func (r *Runner) exec(ctx context.Context, bin string, args ...string) (stdout, stderr string, exitCode int, err error) {
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return "", "", -1, errors.New("NUL byte rejected in command argument")
		}
	}
	tctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, bin, args...)
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
	}
	outBuf := &limitedBuffer{max: MaxOutputBytes}
	errBuf := &limitedBuffer{max: MaxOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	runErr := cmd.Run()
	stdout = outBuf.buf.String()
	stderr = errBuf.buf.String()
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			return stdout, stderr, ee.ExitCode(), nil
		}
		return stdout, stderr, -1, runErr
	}
	return stdout, stderr, 0, nil
}

// AuditFinding matches litehttpd-audit JSON finding records (both .htaccess and --ols-config).
type AuditFinding struct {
	File        string `json:"file,omitempty"`
	Line        int    `json:"line"`
	Status      string `json:"status"`
	Severity    string `json:"severity,omitempty"`
	RuleID      string `json:"rule_id"`
	Directive   string `json:"directive"`
	Raw         string `json:"raw"`
	Evidence    string `json:"evidence,omitempty"`
	Message     string `json:"message"`
	Suggestion  string `json:"suggestion"`
	Remediation string `json:"remediation,omitempty"`
}

// AuditFileReport matches litehttpd-audit JSON files[] entries.
type AuditFileReport struct {
	Path        string         `json:"path"`
	Supported   int            `json:"supported"`
	Partial     int            `json:"partial"`
	Unsupported int            `json:"unsupported"`
	Findings    []AuditFinding `json:"findings"`
}

// AuditSummary matches litehttpd-audit JSON summary.
type AuditSummary struct {
	FilesScanned int  `json:"files_scanned"`
	Supported    int  `json:"supported"`
	Partial      int  `json:"partial"`
	Unsupported  int  `json:"unsupported"`
	Errors       int  `json:"errors,omitempty"`
	Warnings     int  `json:"warnings,omitempty"`
	Infos        int  `json:"infos,omitempty"`
	Uncertain    int  `json:"uncertain,omitempty"`
	StrictFailed bool `json:"strict_failed"`
}

// AuditReport matches litehttpd-audit --format json output.
type AuditReport struct {
	Version  string            `json:"version"`
	Mode     string            `json:"mode,omitempty"`
	Target   string            `json:"target,omitempty"`
	Summary  AuditSummary      `json:"summary"`
	Findings []AuditFinding    `json:"findings,omitempty"`
	Files    []AuditFileReport `json:"files"`
}

// ErrorCount counts explicit error/unsupported findings across the report.
func (r AuditReport) ErrorCount() int {
	if r.Summary.Errors > 0 {
		return r.Summary.Errors
	}
	n := 0
	for _, finding := range r.Findings {
		if finding.Severity == "error" || finding.Status == "error" {
			n++
		}
	}
	for _, f := range r.Files {
		for _, finding := range f.Findings {
			if finding.Severity == "error" || finding.Status == "error" {
				n++
			}
		}
	}
	return n
}

// AuditHtaccess executes `litehttpd-audit --format json <path>`.
func (r *Runner) AuditHtaccess(ctx context.Context, path string) (AuditReport, error) {
	if !filepath.IsAbs(path) {
		return AuditReport{}, errors.New("audit path must be absolute")
	}
	bin, err := resolveFirst(r.bins.AuditBin, auditCandidates)
	if err != nil {
		return AuditReport{}, err
	}
	stdout, stderr, code, err := r.exec(ctx, bin, "--format", "json", path)
	if err != nil {
		return AuditReport{}, fmt.Errorf("run litehttpd-audit: %w", err)
	}
	if code != 0 && code != 2 {
		return AuditReport{}, fmt.Errorf("litehttpd-audit failed (exit %d): %s", code, strings.TrimSpace(stderr))
	}
	var rep AuditReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		return AuditReport{}, fmt.Errorf("parse litehttpd-audit json: %w (stderr=%s)", err, strings.TrimSpace(stderr))
	}
	return rep, nil
}

// AuditOLSConfig executes `litehttpd-audit --ols-config <confPath> [--server-root <olsRoot>] [--wp-root <wpRoot>] --format json`.
func (r *Runner) AuditOLSConfig(ctx context.Context, confPath, wpRoot string) (AuditReport, error) {
	if !filepath.IsAbs(confPath) {
		return AuditReport{}, errors.New("ols config path must be absolute")
	}
	bin, err := resolveFirst(r.bins.AuditBin, auditCandidates)
	if err != nil {
		return AuditReport{}, err
	}
	args := []string{"--ols-config", confPath}
	if r.bins.OLSRoot != "" {
		if !filepath.IsAbs(r.bins.OLSRoot) {
			return AuditReport{}, errors.New("server-root must be absolute")
		}
		args = append(args, "--server-root", r.bins.OLSRoot)
	}
	if wpRoot != "" {
		if !filepath.IsAbs(wpRoot) {
			return AuditReport{}, errors.New("wp-root must be absolute")
		}
		args = append(args, "--wp-root", wpRoot)
	}
	args = append(args, "--format", "json")
	stdout, stderr, code, err := r.exec(ctx, bin, args...)
	if err != nil {
		return AuditReport{}, fmt.Errorf("run litehttpd-audit --ols-config: %w", err)
	}
	if code != 0 && code != 2 {
		return AuditReport{}, fmt.Errorf("litehttpd-audit --ols-config failed (exit %d): %s", code, strings.TrimSpace(stderr))
	}
	var rep AuditReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		return AuditReport{}, fmt.Errorf("parse litehttpd-audit --ols-config json: %w", err)
	}
	return rep, nil
}

// ExplainRequest defines inputs for `litehttpd-explain --format json`.
type ExplainRequest struct {
	Root   string `json:"root"`
	VHRoot string `json:"vhroot,omitempty"`
	URI    string `json:"uri"`
	Method string `json:"method"`
	IP     string `json:"ip"`
	Host   string `json:"host"`
	UA     string `json:"ua,omitempty"`
	HTTPS  bool   `json:"https"`
}

// Explain executes `litehttpd-explain` and returns raw JSON output (matching the C CLI schema).
func (r *Runner) Explain(ctx context.Context, req ExplainRequest) (json.RawMessage, error) {
	if !filepath.IsAbs(req.Root) {
		return nil, errors.New("explain root must be absolute")
	}
	bin, err := resolveFirst(r.bins.ExplainBin, explainCandidates)
	if err != nil {
		return nil, err
	}
	if req.URI == "" {
		req.URI = "/"
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	if req.IP == "" {
		req.IP = "127.0.0.1"
	}
	if req.Host == "" {
		req.Host = "localhost"
	}
	for name, val := range map[string]string{
		"root":   req.Root,
		"vhroot": req.VHRoot,
		"uri":    req.URI,
		"method": req.Method,
		"ip":     req.IP,
		"host":   req.Host,
		"ua":     req.UA,
	} {
		if strings.HasPrefix(val, "-") {
			return nil, fmt.Errorf("explain %s must not start with '-'", name)
		}
	}
	args := []string{
		"--root", req.Root,
		"--uri", req.URI,
		"--method", req.Method,
		"--ip", req.IP,
		"--host", req.Host,
		"--format", "json",
	}
	if req.VHRoot != "" {
		if !filepath.IsAbs(req.VHRoot) {
			return nil, errors.New("explain vhroot must be absolute")
		}
		args = append(args, "--vhroot", req.VHRoot)
	}
	if req.UA != "" {
		args = append(args, "--ua", req.UA)
	}
	if req.HTTPS {
		args = append(args, "--https")
	}
	if os.Geteuid() == 0 {
		args = append(args, "--allow-root")
	}
	stdout, stderr, code, err := r.exec(ctx, bin, args...)
	if err != nil {
		return nil, fmt.Errorf("run litehttpd-explain: %w", err)
	}
	if code != 0 && code != 3 {
		return nil, fmt.Errorf("litehttpd-explain failed (exit %d): %s", code, strings.TrimSpace(stderr))
	}
	if !json.Valid([]byte(stdout)) {
		return nil, fmt.Errorf("invalid json from litehttpd-explain: %s", strings.TrimSpace(stderr))
	}
	return json.RawMessage(stdout), nil
}

// PolicyStatusInfo reports litehttpd-policy availability and SHM policy epoch.
type PolicyStatusInfo struct {
	BinaryInstalled bool   `json:"binary_installed"`
	Version         string `json:"version,omitempty"`
	PolicyEpoch     uint64 `json:"policy_epoch"`
	SHMAvailable    bool   `json:"shm_available"`
}

// PolicyStatus queries litehttpd-policy --version and current SHM policy_epoch.
func (r *Runner) PolicyStatus(ctx context.Context, shmPath string) PolicyStatusInfo {
	info := PolicyStatusInfo{}
	if bin, err := resolveFirst(r.bins.PolicyBin, policyCandidates); err == nil {
		info.BinaryInstalled = true
		if out, _, code, e := r.exec(ctx, bin, "--version"); e == nil && code == 0 {
			info.Version = strings.TrimSpace(out)
		}
	}
	if m, err := shm.ReadMetrics(shmPath); err == nil && m.HasCL9 {
		info.SHMAvailable = true
		info.PolicyEpoch = m.PolicyEpoch
	}
	return info
}

// PolicyReload atomically bumps CL9 policy_epoch in metrics.shm to trigger instant invalidation.
func (r *Runner) PolicyReload(_ context.Context, shmPath string) (uint64, error) {
	return shm.BumpPolicyEpoch(shmPath)
}

// ConfigTestResult parses `openlitespeed -t` output distinguishing [ERROR] from [WARN].
type ConfigTestResult struct {
	OK       bool     `json:"ok"`
	ExitCode int      `json:"exit_code"`
	Errors   []string `json:"errors"`
	Warnings []string `json:"warnings"`
	Raw      string   `json:"raw"`
}

// TestOLSConfig executes `openlitespeed -t`.
// Tolerates exit code 1 when output contains ONLY [WARN] lines and ZERO [ERROR] lines.
func (r *Runner) TestOLSConfig(ctx context.Context) (ConfigTestResult, error) {
	bin, err := resolveFirst(r.bins.OLSBin, []string{filepath.Join(r.bins.OLSRoot, "bin", "openlitespeed")})
	if err != nil {
		return ConfigTestResult{}, err
	}
	stdout, stderr, code, err := r.exec(ctx, bin, "-t")
	if err != nil {
		return ConfigTestResult{}, fmt.Errorf("run openlitespeed -t: %w", err)
	}
	combined := strings.TrimSpace(stdout + "\n" + stderr)
	res := ParseOLSTestOutput(combined, code)
	return res, nil
}

// ParseOLSTestOutput classifies openlitespeed -t lines into errors vs warnings.
// When exitCode is non-zero, exit 1 is tolerated ONLY if there are zero error
// markers, at least one recognized [WARN]/[WARNING] line, and zero unrecognized
// non-empty output lines; all other cases fail closed.
func ParseOLSTestOutput(combined string, exitCode int) ConfigTestResult {
	res := ConfigTestResult{
		ExitCode: exitCode,
		Errors:   []string{},
		Warnings: []string{},
		Raw:      combined,
	}
	var unrecognized []string
	for _, line := range strings.Split(combined, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		upper := strings.ToUpper(trim)
		switch {
		case strings.Contains(upper, "[ERROR]") ||
			strings.Contains(upper, "[FATAL]") ||
			strings.Contains(upper, "[CRIT]") ||
			strings.Contains(upper, "[CRITICAL]") ||
			strings.Contains(upper, "[ALERT]") ||
			strings.Contains(upper, "[EMERG]"):
			res.Errors = append(res.Errors, trim)
		case strings.Contains(upper, "[WARN]") || strings.Contains(upper, "[WARNING]"):
			res.Warnings = append(res.Warnings, trim)
		case strings.Contains(upper, "[INFO]") || strings.Contains(upper, "[NOTICE]"):
			// Informational lines do not fail config test.
		default:
			unrecognized = append(unrecognized, trim)
		}
	}
	switch {
	case len(res.Errors) > 0:
		res.OK = false
	case exitCode == 0:
		res.OK = true
	case exitCode == 1 && len(res.Warnings) > 0 && len(res.Errors) == 0 && len(unrecognized) == 0:
		// Known OLS behavior: `openlitespeed -t` exits 1 even when only [WARN] lines exist.
		res.OK = true
	default:
		res.OK = false
		if len(unrecognized) > 0 {
			res.Errors = append(res.Errors, unrecognized...)
		} else if len(res.Errors) == 0 {
			res.Errors = append(res.Errors, "openlitespeed -t exited "+strconv.Itoa(exitCode)+" without [WARN]-only output")
		}
	}
	return res
}

// ReloadOLS executes `lswsctrl reload`.
func (r *Runner) ReloadOLS(ctx context.Context) (string, error) {
	bin, err := resolveFirst(r.bins.LSWSCtrlBin, []string{filepath.Join(r.bins.OLSRoot, "bin", "lswsctrl")})
	if err != nil {
		return "", err
	}
	stdout, stderr, code, err := r.exec(ctx, bin, "reload")
	if err != nil {
		return "", fmt.Errorf("run lswsctrl reload: %w", err)
	}
	combined := strings.TrimSpace(stdout + "\n" + stderr)
	if code != 0 {
		return combined, fmt.Errorf("lswsctrl reload failed (exit %d): %s", code, combined)
	}
	return combined, nil
}

// ProbeLSPHPVersion safely invokes `<olsRoot>/<relPath> -v` strictly for
// compile-time allowlisted LSPHP relative paths after verifying no symlinks,
// safe ownership, regular file mode, and non-world-writable permissions via os.OpenRoot.
func (r *Runner) ProbeLSPHPVersion(ctx context.Context, relPath string) (string, error) {
	if !allowedLSPHPRelPaths[relPath] {
		return "", fmt.Errorf("lsphp relative path %q is not allowlisted", relPath)
	}
	olsRoot := strings.TrimSpace(r.bins.OLSRoot)
	if olsRoot == "" || !filepath.IsAbs(olsRoot) {
		return "", errors.New("OLS root must be an absolute path")
	}
	root, err := os.OpenRoot(olsRoot)
	if err != nil {
		return "", fmt.Errorf("open OLS root: %w", err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	// Reject symlinks along every path component as well as the final binary.
	parts := strings.Split(relPath, "/")
	cur := ""
	var leafInfo os.FileInfo
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, lerr := root.Lstat(cur)
		if lerr != nil {
			return "", lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("lsphp path component %q must not be a symlink", cur)
		}
		if info.Mode().Perm()&0o002 != 0 {
			return "", fmt.Errorf("lsphp path component %q must not be world-writable", cur)
		}
		if i == len(parts)-1 {
			leafInfo = info
		} else if !info.IsDir() {
			return "", fmt.Errorf("lsphp path component %q is not a directory", cur)
		}
	}
	if !leafInfo.Mode().IsRegular() {
		return "", fmt.Errorf("lsphp binary %q is not a regular file", relPath)
	}
	if leafInfo.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("lsphp binary %q is not executable", relPath)
	}
	if st, ok := leafInfo.Sys().(*syscall.Stat_t); ok {
		euid := os.Geteuid()
		if st.Uid != 0 && int(st.Uid) != euid {
			return "", fmt.Errorf("lsphp binary %q has untrusted owner uid %d", relPath, st.Uid)
		}
	}

	fullPath := filepath.Join(filepath.Clean(olsRoot), filepath.FromSlash(relPath))
	tctx, cancel := context.WithTimeout(ctx, LSPHPProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, fullPath, "-v") //nolint:gosec // G204: relPath is strictly checked against compile-time allowlist map under verified OLSRoot
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
		"LANG=C",
	}
	outBuf := &limitedBuffer{max: LSPHPMaxOutput}
	errBuf := &limitedBuffer{max: LSPHPMaxOutput}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	if runErr := cmd.Run(); runErr != nil {
		return "", fmt.Errorf("run %s -v: %w (%s)", relPath, runErr, strings.TrimSpace(errBuf.buf.String()))
	}
	return strings.TrimSpace(outBuf.buf.String()), nil
}
