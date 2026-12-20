package site

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// MaxUnixSocketPathLen enforces the POSIX sockaddr_un sun_path safe limit (< 104 bytes).
	MaxUnixSocketPathLen = 104
)

type phpCandidate struct {
	Key     string
	RelPath string
}

// Fixed compile-time allowlist of LSPHP binary locations relative to OLSRoot.
var phpCandidates = []phpCandidate{
	{Key: "lsphp85", RelPath: "lsphp85/bin/lsphp"},
	{Key: "lsphp84", RelPath: "lsphp84/bin/lsphp"},
	{Key: "lsphp83", RelPath: "lsphp83/bin/lsphp"},
	{Key: "lsphp82", RelPath: "lsphp82/bin/lsphp"},
	{Key: "lsphp81", RelPath: "lsphp81/bin/lsphp"},
	{Key: "lsphp80", RelPath: "lsphp80/bin/lsphp"},
	{Key: "lsphp74", RelPath: "lsphp74/bin/lsphp"},
	{Key: "default", RelPath: "fcgi-bin/lsphp"},
}

var phpVersionLineRE = regexp.MustCompile(`PHP\s+(\d+\.\d+\.\d+[^\s)]*)`)

// PHPVersionInfo describes a discovered LSPHP binary under OLSRoot.
type PHPVersionInfo struct {
	Key          string `json:"key"`
	RelPath      string `json:"rel_path"`
	Path         string `json:"path"`
	Installed    bool   `json:"installed"`
	Safe         bool   `json:"safe"`
	UnsafeReason string `json:"unsafe_reason,omitempty"`
	ExactVersion string `json:"exact_version,omitempty"`
	ProbeError   string `json:"probe_error,omitempty"`
}

// PHPPoolInfo describes an LSAPI external processor pool configured in httpd_config.conf.
type PHPPoolInfo struct {
	Name        string   `json:"name"`
	Address     string   `json:"address"`
	Path        string   `json:"path"`
	MaxConns    string   `json:"max_conns"`
	Instances   string   `json:"instances"`
	PersistConn string   `json:"persist_conn"`
	AutoStart   string   `json:"auto_start"`
	ChildrenEnv string   `json:"php_lsapi_children"`
	Warnings    []string `json:"warnings,omitempty"`
}

// PHPInventory aggregates installed LSPHP binaries and active global LSAPI pools.
type PHPInventory struct {
	OLSRoot  string           `json:"ols_root"`
	Versions []PHPVersionInfo `json:"versions"`
	Pools    []PHPPoolInfo    `json:"pools"`
}

// PHPPoolRequest defines inputs for creating or updating a global LSAPI pool in httpd_config.conf.
type PHPPoolRequest struct {
	Name        string `json:"name"`
	VersionKey  string `json:"version_key"`
	SocketPath  string `json:"socket_path,omitempty"`
	MaxConns    int    `json:"max_conns,omitempty"`
	Instances   int    `json:"instances,omitempty"`
	PersistConn bool   `json:"persist_conn,omitempty"`
	Children    int    `json:"php_lsapi_children,omitempty"`
	MemSoft     string `json:"mem_soft_limit,omitempty"`
	MemHard     string `json:"mem_hard_limit,omitempty"`
	ProcSoft    string `json:"proc_soft_limit,omitempty"`
	ProcHard    string `json:"proc_hard_limit,omitempty"`
}

func lookupPHPCandidate(key string) (phpCandidate, bool) {
	norm := strings.ToLower(strings.TrimSpace(key))
	for _, c := range phpCandidates {
		if c.Key == norm {
			return c, true
		}
	}
	return phpCandidate{}, false
}

// DetectPHPVersions scans compile-time allowlisted LSPHP paths strictly inside olsRoot
// via os.OpenRoot (rejecting symlinks, world-writable files, and untrusted owners), probes
// exact versions via cli.Runner.ProbeLSPHPVersion (2s timeout, 4 KiB cap), and summarizes
// global LSAPI pools defined in httpd_config.conf.
func DetectPHPVersions(ctx context.Context, olsRoot string) (PHPInventory, error) {
	olsRoot = strings.TrimSpace(olsRoot)
	if olsRoot == "" || !filepath.IsAbs(olsRoot) {
		return PHPInventory{}, validationf("OLS root must be an absolute path")
	}
	cleanRoot := filepath.Clean(olsRoot)
	inv := PHPInventory{
		OLSRoot:  cleanRoot,
		Versions: make([]PHPVersionInfo, 0, len(phpCandidates)),
		Pools:    []PHPPoolInfo{},
	}

	root, err := os.OpenRoot(cleanRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return inv, nil
		}
		return PHPInventory{}, fmt.Errorf("open OLS root: %w", err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	runner := cli.NewRunner(cleanRoot)
	for _, cand := range phpCandidates {
		info := inspectPHPCandidate(ctx, root, runner, cleanRoot, cand)
		inv.Versions = append(inv.Versions, info)
	}

	httpdConf := filepath.Join(cleanRoot, "conf", "httpd_config.conf")
	if data, _, _, rerr := olsconf.ReadConfigWithETag(httpdConf); rerr == nil {
		if doc, perr := olsconf.Parse(string(data)); perr == nil {
			workers := parseHTTPDWorkers(doc)
			for _, ep := range doc.ListExtProcessors() {
				if !strings.EqualFold(ep.Type, "lsapi") {
					continue
				}
				inv.Pools = append(inv.Pools, PHPPoolInfo{
					Name:        ep.Name,
					Address:     ep.Address,
					Path:        ep.Path,
					MaxConns:    ep.MaxConns,
					Instances:   ep.Instances,
					PersistConn: ep.PersistConn,
					AutoStart:   ep.AutoStart,
					ChildrenEnv: ep.ChildrenEnv,
					Warnings:    evaluatePHPPoolWarnings(workers, ep.PersistConn == "1", parseIntQuiet(ep.MaxConns), parseIntQuiet(ep.ChildrenEnv)),
				})
			}
		}
	}
	return inv, nil
}

func inspectPHPCandidate(ctx context.Context, root *os.Root, runner *cli.Runner, olsRoot string, cand phpCandidate) PHPVersionInfo {
	out := PHPVersionInfo{
		Key:     cand.Key,
		RelPath: cand.RelPath,
		Path:    filepath.Join(olsRoot, filepath.FromSlash(cand.RelPath)),
	}
	safe, installed, reason := checkCandidateSafety(root, cand.RelPath)
	out.Installed = installed
	out.Safe = safe
	out.UnsafeReason = reason
	if !installed || !safe {
		return out
	}
	raw, err := runner.ProbeLSPHPVersion(ctx, cand.RelPath)
	if err != nil {
		out.ProbeError = err.Error()
		return out
	}
	if m := phpVersionLineRE.FindStringSubmatch(raw); len(m) == 2 {
		out.ExactVersion = m[1]
	} else if line := firstLine(raw); line != "" {
		out.ExactVersion = line
	}
	return out
}

func checkCandidateSafety(root *os.Root, relPath string) (safe, installed bool, reason string) {
	parts := strings.Split(relPath, "/")
	cur := ""
	var leaf os.FileInfo
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, false, ""
			}
			return false, false, err.Error()
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false, true, "path component is a symlink: " + cur
		}
		if info.Mode().Perm()&0o002 != 0 {
			return false, true, "path component is world-writable: " + cur
		}
		if i == len(parts)-1 {
			leaf = info
		} else if !info.IsDir() {
			return false, true, "parent component is not a directory: " + cur
		}
	}
	if !leaf.Mode().IsRegular() {
		return false, true, "target is not a regular file"
	}
	if st, ok := leaf.Sys().(*syscall.Stat_t); ok {
		euid := os.Geteuid()
		if st.Uid != 0 && int(st.Uid) != euid {
			return false, true, fmt.Sprintf("untrusted file owner uid %d", st.Uid)
		}
	}
	if leaf.Mode().Perm()&0o111 == 0 {
		return false, true, "binary is not executable"
	}
	return true, true, ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

func parseHTTPDWorkers(doc *olsconf.Document) int {
	gen := doc.GetServerGeneral()
	n := parseIntQuiet(gen.HTTPDWorkers)
	if n <= 0 {
		return 2
	}
	return n
}

func evaluatePHPPoolWarnings(httpdWorkers int, persistConn bool, maxConns, children int) []string {
	var warnings []string
	if httpdWorkers > 1 && persistConn {
		warnings = append(warnings, fmt.Sprintf("LHT-OLS-001: persistConn=1 with httpdWorkers=%d risks LSAPI worker starvation in multi-worker OLS; prefer persistConn=0", httpdWorkers))
	}
	if maxConns > 0 && children > 0 && maxConns != children {
		warnings = append(warnings, fmt.Sprintf("LHT-OLS-001: maxConns (%d) differs from PHP_LSAPI_CHILDREN (%d); align both values for predictable pool sizing", maxConns, children))
	}
	return warnings
}

func validateAndNormalizePoolSocket(poolName, rawSock string) (olsAddr, unixPath string, err error) {
	if strings.TrimSpace(rawSock) == "" {
		unixPath = "/tmp/lshttpd/" + poolName + ".sock"
		olsAddr = "uds://tmp/lshttpd/" + poolName + ".sock"
	} else {
		trimmed := strings.TrimSpace(rawSock)
		if hasUnsafeConfigChars(trimmed) {
			return "", "", validationf("invalid socket path %q", rawSock)
		}
		switch {
		case strings.HasPrefix(strings.ToLower(trimmed), "uds://"):
			rest := trimmed[len("uds://"):]
			if !strings.HasPrefix(rest, "/") {
				unixPath = "/" + rest
			} else {
				unixPath = rest
			}
			olsAddr = trimmed
		case strings.HasPrefix(trimmed, "/"):
			unixPath = trimmed
			olsAddr = "uds:/" + trimmed
		default:
			return "", "", validationf("socket path %q must be absolute or start with uds://", rawSock)
		}
		if strings.Contains("/"+unixPath+"/", "/../") {
			return "", "", validationf("socket path %q must not contain parent traversal", rawSock)
		}
	}
	if len(unixPath) >= MaxUnixSocketPathLen {
		return "", "", validationf("unix socket path length %d exceeds sun_path limit (< %d bytes)", len(unixPath), MaxUnixSocketPathLen)
	}
	return olsAddr, unixPath, nil
}

// UpsertGlobalPHPPool creates or updates a global LSAPI extprocessor pool in httpd_config.conf
// enforcing autoStart=1, unique socket naming, sun_path < 104B, and returning LHT-OLS-001 advisories.
func (m *Manager) UpsertGlobalPHPPool(ctx context.Context, req PHPPoolRequest) (PHPPoolInfo, []string, error) {
	name := strings.TrimSpace(req.Name)
	if err := validateSafeOLSName(name); err != nil {
		return PHPPoolInfo{}, nil, err
	}
	cand, ok := lookupPHPCandidate(req.VersionKey)
	if !ok {
		return PHPPoolInfo{}, nil, validationf("unknown PHP version key %q", req.VersionKey)
	}
	root, err := os.OpenRoot(m.Cfg.OLSRoot)
	if err != nil {
		return PHPPoolInfo{}, nil, fmt.Errorf("open OLS root: %w", err)
	}
	safe, installed, reason := checkCandidateSafety(root, cand.RelPath)
	_ = root.Close() //nolint:errcheck // best-effort root close
	if !installed {
		return PHPPoolInfo{}, nil, validationf("PHP binary %s is not installed under %s", cand.RelPath, m.Cfg.OLSRoot)
	}
	if !safe {
		return PHPPoolInfo{}, nil, validationf("PHP binary %s failed safety check: %s", cand.RelPath, reason)
	}

	olsAddr, unixPath, serr := validateAndNormalizePoolSocket(name, req.SocketPath)
	if serr != nil {
		return PHPPoolInfo{}, nil, serr
	}

	maxConns := req.MaxConns
	if maxConns <= 0 {
		maxConns = 35
	}
	instances := req.Instances
	if instances <= 0 {
		instances = 1
	}
	children := req.Children
	if children <= 0 {
		children = maxConns
	}
	persistStr := "0"
	if req.PersistConn {
		persistStr = "1"
	}

	httpdPath := m.Cfg.OLSConfigPath()
	origBytes, origETag, _, rerr := olsconf.ReadConfigWithETag(httpdPath)
	if rerr != nil {
		return PHPPoolInfo{}, nil, fmt.Errorf("read httpd_config.conf: %w", rerr)
	}
	doc, perr := olsconf.Parse(string(origBytes))
	if perr != nil {
		return PHPPoolInfo{}, nil, fmt.Errorf("parse httpd_config.conf: %w", perr)
	}

	// Ensure socket path is unique across distinct LSAPI pools.
	for _, ep := range doc.ListExtProcessors() {
		if strings.EqualFold(ep.Name, name) {
			continue
		}
		if strings.EqualFold(ep.Type, "lsapi") && sameUDSSocket(ep.Address, unixPath) {
			return PHPPoolInfo{}, nil, fmt.Errorf("%w: socket path %s is already used by pool %q", ErrConflict, unixPath, ep.Name)
		}
	}

	ep := olsconf.ExtProcessor{
		Name:          name,
		Type:          "lsapi",
		Address:       olsAddr,
		Path:          "$SERVER_ROOT/" + cand.RelPath,
		AutoStart:     "1",
		MaxConns:      strconv.Itoa(maxConns),
		Instances:     strconv.Itoa(instances),
		PersistConn:   persistStr,
		ChildrenEnv:   strconv.Itoa(children),
		MemSoftLimit:  strings.TrimSpace(req.MemSoft),
		MemHardLimit:  strings.TrimSpace(req.MemHard),
		ProcSoftLimit: strings.TrimSpace(req.ProcSoft),
		ProcHardLimit: strings.TrimSpace(req.ProcHard),
	}
	if uerr := doc.UpsertExtProcessor(ep); uerr != nil {
		return PHPPoolInfo{}, nil, validationf("%s", uerr.Error())
	}
	rendered := olsconf.Render(doc)
	if _, verr := olsconf.VerifyRoundTrip(rendered); verr != nil {
		return PHPPoolInfo{}, nil, fmt.Errorf("updated httpd_config.conf failed round-trip: %w", verr)
	}

	if m.Tx != nil {
		if _, aerr := m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
			Changes: []olsconf.FileChange{{
				Path:           httpdPath,
				Content:        []byte(rendered),
				Perm:           0o644,
				ExpectedSHA256: origETag,
			}},
			Note:       "upsert PHP pool " + name,
			SkipReload: m.Tx.SkipReload,
		}); aerr != nil {
			return PHPPoolInfo{}, nil, aerr
		}
	} else if werr := store.AtomicWrite(httpdPath, []byte(rendered), 0o644); werr != nil {
		return PHPPoolInfo{}, nil, werr
	}

	warnings := evaluatePHPPoolWarnings(parseHTTPDWorkers(doc), req.PersistConn, maxConns, children)
	info := PHPPoolInfo{
		Name:        name,
		Address:     olsAddr,
		Path:        ep.Path,
		MaxConns:    ep.MaxConns,
		Instances:   ep.Instances,
		PersistConn: ep.PersistConn,
		AutoStart:   "1",
		ChildrenEnv: ep.ChildrenEnv,
		Warnings:    warnings,
	}
	return info, warnings, nil
}

func sameUDSSocket(addr, targetUnixPath string) bool {
	trimmed := strings.TrimSpace(addr)
	if !strings.HasPrefix(strings.ToLower(trimmed), "uds://") {
		return trimmed == targetUnixPath
	}
	rest := trimmed[len("uds://"):]
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	return filepath.Clean(rest) == filepath.Clean(targetUnixPath)
}

// SetSitePHPVersion performs a targeted upsert on siteName's vhconf.conf to switch its
// PHP runtime either to a versionKey (updating only lsphp_<site> and scripthandler php)
// or to a named global LSAPI pool (updating only scripthandler php).
// Existing proxy and loadbalancer extprocessors on the site are strictly preserved.
// Lock order: sites.lock -> olsconf.lock.
func (m *Manager) SetSitePHPVersion(ctx context.Context, siteName, versionKey, customPool string) (Site, []string, error) {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	versionKey = strings.ToLower(strings.TrimSpace(versionKey))
	customPool = strings.TrimSpace(customPool)
	if versionKey == "" && customPool == "" {
		return Site{}, nil, validationf("either version_key or custom_pool is required")
	}
	if versionKey != "" && customPool != "" {
		return Site{}, nil, validationf("specify either version_key or custom_pool, not both")
	}

	var out Site
	var warnings []string

	err := m.Store.LockFileWithContext(ctx, sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i := range sites {
			if sites[i].Name == siteName {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}
		s := sites[idx]
		vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
		if cerr != nil {
			return cerr
		}
		s.VHConfPath = vhConfPath

		vhBytes, origVHETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
		if rerr != nil {
			return fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
		}
		vhDoc, perr := olsconf.Parse(string(vhBytes))
		if perr != nil {
			return fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
		}

		workers := 2
		var httpdDoc *olsconf.Document
		if hBytes, _, _, herr := olsconf.ReadConfigWithETag(m.Cfg.OLSConfigPath()); herr == nil {
			if hd, hperr := olsconf.Parse(string(hBytes)); hperr == nil {
				httpdDoc = hd
				workers = parseHTTPDWorkers(hd)
			}
		}

		if customPool != "" {
			var cerr error
			s.PHPVersion, warnings, cerr = applyCustomPHPPool(vhDoc, httpdDoc, customPool, workers)
			if cerr != nil {
				return cerr
			}
		} else {
			var verr error
			s.PHPVersion, warnings, verr = m.applySitePHPVersionKey(vhDoc, s.Name, versionKey, workers)
			if verr != nil {
				return verr
			}
		}

		vhConf := olsconf.Render(vhDoc)
		if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
			return fmt.Errorf("updated vhconf failed round-trip: %w", verr)
		}

		var applyRes olsconf.MultiApplyResult
		if m.Tx != nil {
			var aerr error
			applyRes, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
				Changes: []olsconf.FileChange{{
					Path:           s.VHConfPath,
					Content:        []byte(vhConf),
					Perm:           0o644,
					ExpectedSHA256: origVHETag,
				}},
				Note:       "set php version " + s.PHPVersion + " for " + s.Name,
				SkipReload: m.Tx.SkipReload,
			})
			if aerr != nil {
				return aerr
			}
		} else if werr := store.AtomicWrite(s.VHConfPath, []byte(vhConf), 0o644); werr != nil {
			return werr
		}

		s.Generation++
		sites[idx] = s
		if werr := m.saveManaged(sites); werr != nil {
			if m.Tx != nil && applyRes.SnapshotID != "" {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if _, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
					return fmt.Errorf("persist %s: %w (rollback failed: %w)", sitesFile, werr, rbErr)
				}
			}
			return fmt.Errorf("persist %s: %w", sitesFile, werr)
		}
		enrichCertDaysLeft(&s)
		out = s
		return nil
	})
	if err != nil {
		return Site{}, nil, err
	}
	return out, warnings, nil
}

func applyCustomPHPPool(vhDoc, httpdDoc *olsconf.Document, customPool string, workers int) (phpVersion string, warns []string, err error) {
	if err := validateSafeOLSName(customPool); err != nil {
		return "", nil, err
	}
	poolEP, found := findGlobalLSAPIPool(httpdDoc, customPool)
	if !found {
		return "", nil, validationf("global LSAPI pool %q not found in httpd_config.conf", customPool)
	}
	if uerr := vhDoc.UpsertScriptHandler(olsconf.ScriptHandler{
		Suffix:  "php",
		Type:    "lsapi",
		Handler: poolEP.Name,
	}); uerr != nil {
		return "", nil, validationf("%s", uerr.Error())
	}
	warns = evaluatePHPPoolWarnings(workers, poolEP.PersistConn == "1", parseIntQuiet(poolEP.MaxConns), parseIntQuiet(poolEP.ChildrenEnv))
	return "pool:" + poolEP.Name, warns, nil
}

func (m *Manager) applySitePHPVersionKey(vhDoc *olsconf.Document, siteName, versionKey string, workers int) (phpVersion string, warns []string, err error) {
	cand, ok := lookupPHPCandidate(versionKey)
	if !ok {
		return "", nil, validationf("unknown PHP version key %q", versionKey)
	}
	root, oerr := os.OpenRoot(m.Cfg.OLSRoot)
	if oerr != nil {
		return "", nil, fmt.Errorf("open OLS root: %w", oerr)
	}
	safe, installed, reason := checkCandidateSafety(root, cand.RelPath)
	_ = root.Close() //nolint:errcheck // best-effort root close
	if !installed {
		return "", nil, validationf("PHP binary %s is not installed under %s", cand.RelPath, m.Cfg.OLSRoot)
	}
	if !safe {
		return "", nil, validationf("PHP binary %s failed safety check: %s", cand.RelPath, reason)
	}

	epName := "lsphp_" + siteName
	olsAddr, _, serr := validateAndNormalizePoolSocket(epName, "")
	if serr != nil {
		return "", nil, serr
	}
	ep := olsconf.ExtProcessor{
		Name:        epName,
		Type:        "lsapi",
		Address:     olsAddr,
		Path:        "$SERVER_ROOT/" + cand.RelPath,
		AutoStart:   "1",
		MaxConns:    "35",
		Instances:   "1",
		PersistConn: "0",
		ChildrenEnv: "35",
	}
	// Preserve existing lsphp_<site> tuning parameters when updating its binary path.
	for _, existing := range vhDoc.ListExtProcessors() {
		if !strings.EqualFold(existing.Name, epName) {
			continue
		}
		if existing.MaxConns != "" {
			ep.MaxConns = existing.MaxConns
		}
		if existing.Instances != "" {
			ep.Instances = existing.Instances
		}
		if existing.PersistConn != "" {
			ep.PersistConn = existing.PersistConn
		}
		if existing.ChildrenEnv != "" {
			ep.ChildrenEnv = existing.ChildrenEnv
		}
		if existing.Address != "" {
			ep.Address = existing.Address
		}
		break
	}
	if uerr := vhDoc.UpsertExtProcessor(ep); uerr != nil {
		return "", nil, validationf("%s", uerr.Error())
	}
	if uerr := vhDoc.UpsertScriptHandler(olsconf.ScriptHandler{
		Suffix:  "php",
		Type:    "lsapi",
		Handler: epName,
	}); uerr != nil {
		return "", nil, validationf("%s", uerr.Error())
	}
	warns = evaluatePHPPoolWarnings(workers, ep.PersistConn == "1", parseIntQuiet(ep.MaxConns), parseIntQuiet(ep.ChildrenEnv))
	return cand.Key, warns, nil
}

func findGlobalLSAPIPool(httpdDoc *olsconf.Document, name string) (olsconf.ExtProcessor, bool) {
	if httpdDoc == nil {
		return olsconf.ExtProcessor{}, false
	}
	for _, ep := range httpdDoc.ListExtProcessors() {
		if strings.EqualFold(ep.Type, "lsapi") && strings.EqualFold(ep.Name, name) {
			return ep, true
		}
	}
	return olsconf.ExtProcessor{}, false
}
