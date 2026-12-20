package discover

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ProxyCapabilities summarizes verified reverse-proxy protocol support.
type ProxyCapabilities struct {
	HTTP          bool   `json:"http"`
	HTTPSUpstream bool   `json:"https_upstream"`
	WebSocket     bool   `json:"websocket"`
	WSSBackend    bool   `json:"wss_backend"`
	LoadBalancer  bool   `json:"load_balancer"`
	SSEZeroBuffer bool   `json:"sse_zero_buffer"`
	GRPC          string `json:"grpc"`
}

// Capabilities reports the detected LiteHTTPD / OpenLiteSpeed runtime matrix.
type Capabilities struct {
	Engine        string            `json:"engine"` // "litehttpd-full" | "litehttpd-thin" | "stock-ols"
	OLSVersion    string            `json:"ols_version"`
	ModuleLoaded  bool              `json:"module_loaded"`
	HasZstdStatic bool              `json:"has_zstd_static"`
	HasPQC        bool              `json:"has_pqc"`
	HasSHMCL9     bool              `json:"has_shm_cl9"`
	HasFirewalld  bool              `json:"has_firewalld"`
	HasAuditCLI   bool              `json:"has_audit_cli"`
	HasExplainCLI bool              `json:"has_explain_cli"`
	Proxy         ProxyCapabilities `json:"proxy"`
	Notes         []string          `json:"notes,omitempty"`
}

// CapabilityProbeOpts configures file paths and optional version overrides for
// DetectCapabilities (useful for tests and non-standard installations).
type CapabilityProbeOpts struct {
	OLSRoot       string
	ModulePaths   []string
	FirewalldSock string
	AuditPaths    []string
	ExplainPaths  []string
	SHMPath       string
	VersionText   string
	HasZstdHint   *bool
	HasPQCHint    *bool
}

// DetectCapabilities inspects local binaries, modules, sockets, and SHM files
// to classify the engine as litehttpd-full, litehttpd-thin, or stock-ols.
func DetectCapabilities(opts CapabilityProbeOpts) Capabilities {
	olsRoot := opts.OLSRoot
	if olsRoot == "" {
		olsRoot = "/usr/local/lsws"
	}
	modulePaths := opts.ModulePaths
	if len(modulePaths) == 0 {
		modulePaths = []string{
			filepath.Join(olsRoot, "modules", "litehttpd_htaccess.so"),
		}
	}
	auditPaths := opts.AuditPaths
	if len(auditPaths) == 0 {
		auditPaths = []string{
			"/usr/local/bin/litehttpd-audit",
			"/usr/bin/litehttpd-audit",
			filepath.Join(olsRoot, "bin", "litehttpd-audit"),
		}
	}
	explainPaths := opts.ExplainPaths
	if len(explainPaths) == 0 {
		explainPaths = []string{
			"/usr/local/bin/litehttpd-explain",
			"/usr/bin/litehttpd-explain",
			filepath.Join(olsRoot, "bin", "litehttpd-explain"),
		}
	}
	fwSock := opts.FirewalldSock
	if fwSock == "" {
		fwSock = "/run/litehttpd-firewalld/firewall.sock"
	}
	shmPath := opts.SHMPath
	if shmPath == "" {
		shmPath = "/dev/shm/lhtm_metrics"
	}

	version := strings.TrimSpace(opts.VersionText)
	if version == "" {
		version = readVersionFile(olsRoot)
	}

	caps := Capabilities{
		OLSVersion:    version,
		ModuleLoaded:  anyFileExists(modulePaths),
		HasFirewalld:  pathExists(fwSock),
		HasAuditCLI:   anyFileExists(auditPaths),
		HasExplainCLI: anyFileExists(explainPaths),
		HasSHMCL9:     pathExists(shmPath),
		Proxy: ProxyCapabilities{
			HTTP:          true,
			HTTPSUpstream: true,
			WebSocket:     true,
			WSSBackend:    false,
			LoadBalancer:  true,
			SSEZeroBuffer: true,
			GRPC:          "unverified",
		},
	}

	lowerVer := strings.ToLower(version)
	if opts.HasZstdHint != nil {
		caps.HasZstdStatic = *opts.HasZstdHint
	} else {
		caps.HasZstdStatic = strings.Contains(lowerVer, "litehttpd") || (caps.ModuleLoaded && pathExists(filepath.Join(olsRoot, "conf", "httpd_config.conf")))
	}
	if opts.HasPQCHint != nil {
		caps.HasPQC = *opts.HasPQCHint
	} else {
		caps.HasPQC = strings.Contains(lowerVer, "litehttpd") || versionAtLeast(version, 1, 9, 6)
	}

	switch {
	case caps.ModuleLoaded && (caps.HasPQC || caps.HasZstdStatic) && (caps.HasAuditCLI || caps.HasFirewalld || strings.Contains(lowerVer, "litehttpd")):
		caps.Engine = "litehttpd-full"
	case caps.ModuleLoaded:
		caps.Engine = "litehttpd-thin"
		caps.Notes = append(caps.Notes, "LiteHTTPD module is present without full BoringSSL/PQC or CLI tooling; Zstd/PQC features may be unavailable.")
	default:
		caps.Engine = "stock-ols"
		caps.HasZstdStatic = false
		caps.HasPQC = false
		caps.Notes = append(caps.Notes, "litehttpd_htaccess.so not detected; running in stock OpenLiteSpeed compatibility mode.")
	}

	if !caps.HasFirewalld {
		caps.Notes = append(caps.Notes, "litehttpd-firewalld socket not found; firewall escalation is unavailable.")
	}
	if !caps.HasSHMCL9 {
		caps.Notes = append(caps.Notes, "LHTM SHM metrics segment not found; live telemetry falls back to /proc.")
	}
	caps.Notes = append(caps.Notes, "OLS reverse proxy WSS backend and gRPC passthrough are marked unverified/unsupported by default.")
	return caps
}

func readVersionFile(olsRoot string) string {
	candidates := []string{
		filepath.Join(olsRoot, "VERSION"),
		filepath.Join(olsRoot, "autoupdate", "release"),
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p) //nolint:gosec // controlled OLS version file under caller root
		if err != nil {
			continue
		}
		line, _, _ := strings.Cut(strings.TrimSpace(string(data)), "\n")
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return "unknown"
}

func anyFileExists(paths []string) bool {
	for _, p := range paths {
		if pathExists(p) {
			return true
		}
	}
	return false
}

func pathExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func versionAtLeast(ver string, minMaj, minMin, minPatch int) bool {
	// Extract leading digits.digits[.digits] from strings like "1.9.6" or "1.9.6-5.litehttpd".
	core := strings.TrimLeft(strings.TrimSpace(ver), "vV")
	if idx := strings.IndexAny(core, "-+ \t"); idx >= 0 {
		core = core[:idx]
	}
	parts := strings.Split(core, ".")
	if len(parts) < 2 {
		return false
	}
	maj, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	patch := 0
	if len(parts) >= 3 {
		p, perr := strconv.Atoi(parts[2])
		if perr != nil {
			return false
		}
		patch = p
	}
	if maj != minMaj {
		return maj > minMaj
	}
	if minor != minMin {
		return minor > minMin
	}
	return patch >= minPatch
}
