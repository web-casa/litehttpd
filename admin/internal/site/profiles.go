package site

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

var (
	safeOLSNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	backendIDRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
)

// Proxy response header preset identifiers.
const (
	HeaderPresetNone           = ""
	HeaderPresetStrictSecurity = "strict_security"
	HeaderPresetCORSAPI        = "cors_api"
	HeaderPresetHideServer     = "hide_server"
	MaxLoadBalancerSlots       = 32
)

var headerPresetLines = map[string][]string{
	HeaderPresetStrictSecurity: {
		`set Strict-Transport-Security "max-age=31536000; includeSubDomains"`,
		`set X-Content-Type-Options "nosniff"`,
		`set X-Frame-Options "SAMEORIGIN"`,
		`set Referrer-Policy "strict-origin-when-cross-origin"`,
		`set Permissions-Policy "camera=(), microphone=(), geolocation=()"`,
	},
	HeaderPresetCORSAPI: {
		`set Access-Control-Allow-Origin "*"`,
		`set Access-Control-Allow-Methods "GET, POST, PUT, PATCH, DELETE, OPTIONS"`,
		`set Access-Control-Allow-Headers "Authorization, Content-Type, X-Requested-With"`,
		`set Access-Control-Max-Age "86400"`,
	},
	HeaderPresetHideServer: {
		`unset Server`,
		`unset X-Powered-By`,
	},
}

// ValidateHeaderPreset checks whether preset is empty or a supported proxy header preset.
func ValidateHeaderPreset(preset string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(preset))
	if norm == "" {
		return "", nil
	}
	if _, ok := headerPresetLines[norm]; !ok {
		return "", validationf("unsupported header_preset %q (expected strict_security, cors_api, or hide_server)", preset)
	}
	return norm, nil
}

func mergePresetExtraHeaders(preset, routeExtra string) string {
	lines := headerPresetLines[strings.ToLower(strings.TrimSpace(preset))]
	trimmedExtra := strings.TrimSpace(routeExtra)
	if len(lines) == 0 {
		return trimmedExtra
	}
	if trimmedExtra == "" {
		return strings.Join(lines, "\n")
	}
	overrideKeys := make(map[string]bool)
	for _, rawLine := range strings.Split(trimmedExtra, "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) >= 2 && (strings.EqualFold(fields[0], "set") || strings.EqualFold(fields[0], "unset")) {
			overrideKeys[strings.ToLower(fields[1])] = true
		}
	}
	merged := make([]string, 0, len(lines)+4)
	for _, pLine := range lines {
		fields := strings.Fields(pLine)
		if len(fields) >= 2 && overrideKeys[strings.ToLower(fields[1])] {
			continue
		}
		merged = append(merged, pLine)
	}
	merged = append(merged, trimmedExtra)
	return strings.Join(merged, "\n")
}

// Application behavioral profile constants.
const (
	ProfileWebApp      = "webapp"
	ProfileAPI         = "api"
	ProfileNextJS      = "nextjs"
	ProfileAIChat      = "ai-chat"
	ProfileAIInference = "ai-inference"
	ProfileWebSocket   = "websocket"
	ProfileMCP         = "mcp"
	ProfileStatic      = "static"
	ProfileSPA         = "spa"
	ProfileWordPress   = "wordpress"
	ProfilePHP         = "php"
	ProfileCustom      = "custom"
)

var validProfiles = map[string]bool{
	ProfileWebApp:      true,
	ProfileAPI:         true,
	ProfileNextJS:      true,
	ProfileAIChat:      true,
	ProfileAIInference: true,
	ProfileWebSocket:   true,
	ProfileMCP:         true,
	ProfileStatic:      true,
	ProfileSPA:         true,
	ProfileWordPress:   true,
	ProfilePHP:         true,
	ProfileCustom:      true,
}

// ProfileSpec captures default behavioral tuning for an application profile.
type ProfileSpec struct {
	Name              string
	Template          string
	RespBuffer        string
	InitTimeout       int
	MaxConns          int
	AddDefaultCharset string
	StreamingMode     bool
	EnableWebSocket   bool
	DisableDynCache   bool
	SPAFallback       bool
	NeedsAuthWarning  bool
}

var profileSpecs = map[string]ProfileSpec{
	ProfileWebApp: {
		Name:        ProfileWebApp,
		Template:    TemplateProxy,
		RespBuffer:  "0",
		InitTimeout: 60,
		MaxConns:    100,
	},
	ProfileAPI: {
		Name:              ProfileAPI,
		Template:          TemplateProxy,
		RespBuffer:        "0",
		InitTimeout:       120,
		MaxConns:          100,
		AddDefaultCharset: "off",
	},
	ProfileNextJS: {
		Name:            ProfileNextJS,
		Template:        TemplateProxy,
		RespBuffer:      "0",
		InitTimeout:     120,
		MaxConns:        100,
		EnableWebSocket: true,
	},
	ProfileAIChat: {
		Name:              ProfileAIChat,
		Template:          TemplateProxy,
		RespBuffer:        "0",
		InitTimeout:       300,
		MaxConns:          100,
		AddDefaultCharset: "off",
		StreamingMode:     true,
		DisableDynCache:   true,
	},
	ProfileAIInference: {
		Name:              ProfileAIInference,
		Template:          TemplateProxy,
		RespBuffer:        "0",
		InitTimeout:       600,
		MaxConns:          32,
		AddDefaultCharset: "off",
		StreamingMode:     true,
		DisableDynCache:   true,
		NeedsAuthWarning:  true,
	},
	ProfileWebSocket: {
		Name:            ProfileWebSocket,
		Template:        TemplateProxy,
		RespBuffer:      "0",
		InitTimeout:     300,
		MaxConns:        100,
		EnableWebSocket: true,
	},
	ProfileMCP: {
		Name:              ProfileMCP,
		Template:          TemplateProxy,
		RespBuffer:        "0",
		InitTimeout:       300,
		MaxConns:          100,
		AddDefaultCharset: "off",
		StreamingMode:     true,
		DisableDynCache:   true,
	},
	ProfileStatic: {
		Name:     ProfileStatic,
		Template: TemplateStatic,
	},
	ProfileSPA: {
		Name:        ProfileSPA,
		Template:    TemplateStatic,
		SPAFallback: true,
	},
	ProfileWordPress: {
		Name:     ProfileWordPress,
		Template: TemplateWordPress,
	},
	ProfilePHP: {
		Name:     ProfilePHP,
		Template: TemplateWordPress,
	},
	ProfileCustom: {
		Name:     ProfileCustom,
		Template: TemplateStatic,
	},
}

// ValidateProfile checks whether profile is empty or one of the supported profile names.
func ValidateProfile(profile string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(profile))
	if norm == "" {
		return "", nil
	}
	if !validProfiles[norm] {
		return "", validationf("unsupported profile %q", profile)
	}
	return norm, nil
}

// LookupProfileSpec returns the behavioral defaults for the given profile name.
func LookupProfileSpec(profile string) (ProfileSpec, bool) {
	spec, ok := profileSpecs[strings.ToLower(strings.TrimSpace(profile))]
	return spec, ok
}

// ApplyProfileDefaults populates missing template, upstream tuning, streaming,
// and WebSocket defaults on s according to its Profile.
func ApplyProfileDefaults(s *Site) []string {
	return applyProfileDefaultsOpts(s, false)
}

func applyProfileDefaultsOpts(s *Site, streamingExplicit bool) []string {
	var warnings []string
	profile := strings.ToLower(strings.TrimSpace(s.Profile))
	if profile == "" {
		profile = defaultProfileForTemplate(s.Template)
		s.Profile = profile
	}
	spec, ok := profileSpecs[profile]
	if !ok {
		return warnings
	}
	if s.Template == "" {
		if profile == ProfileCustom && len(s.Upstreams) > 0 {
			s.Template = TemplateProxy
		} else {
			s.Template = spec.Template
		}
	}
	if !streamingExplicit && spec.StreamingMode {
		s.StreamingMode = true
	}
	for i := range s.Upstreams {
		up := &s.Upstreams[i]
		if up.RespBuffer == "" && spec.RespBuffer != "" {
			up.RespBuffer = spec.RespBuffer
		}
		if up.InitTimeout <= 0 && spec.InitTimeout > 0 {
			up.InitTimeout = spec.InitTimeout
		}
		if up.MaxConns <= 0 && spec.MaxConns > 0 {
			up.MaxConns = spec.MaxConns
		}
		for _, be := range up.Backends {
			if strings.EqualFold(be.Scheme, "https") && spec.EnableWebSocket {
				warnings = append(warnings, fmt.Sprintf("backend %s uses https; OLS WSS backend proxying is unverified by default", FormatBackendURL(be)))
			}
		}
	}
	if spec.NeedsAuthWarning && strings.TrimSpace(s.DefensePreset) == "" {
		warnings = append(warnings, "ai-inference profile exposes a high-cost backend; configure authentication, IP allowlist, or a defense preset before exposing publicly")
	}
	return warnings
}

func defaultProfileForTemplate(tpl string) string {
	switch strings.ToLower(strings.TrimSpace(tpl)) {
	case TemplateProxy:
		return ProfileWebApp
	case TemplateWordPress:
		return ProfileWordPress
	default:
		return ProfileStatic
	}
}

func hasUnsafeConfigChars(s string) bool {
	if strings.Contains(s, "<<<") {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.IsSpace(r) || r == '{' || r == '}' || r == '#' {
			return true
		}
	}
	return false
}

func validateHost(host string) error {
	if host == "" || hasUnsafeConfigChars(host) {
		return validationf("invalid host %q", host)
	}
	trimmed := host
	if strings.HasPrefix(trimmed, "[") || strings.HasSuffix(trimmed, "]") {
		if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
			return validationf("invalid bracketed host %q", host)
		}
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return nil
	}
	if netguard.IsObfuscatedNumericHost(trimmed) {
		return validationf("invalid obfuscated numeric host %q", host)
	}
	if strings.Contains(trimmed, ":") {
		return validationf("invalid host %q", host)
	}
	if len(trimmed) > 253 {
		return validationf("hostname %q too long", host)
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return validationf("invalid hostname label in %q", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return validationf("invalid hostname label in %q", host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return validationf("invalid character in hostname %q", host)
			}
		}
	}
	return nil
}

func validateUDSSocketPath(sockPath string) error {
	if sockPath == "" || hasUnsafeConfigChars(sockPath) {
		return validationf("invalid unix socket path %q", sockPath)
	}
	if _, err := netguard.ValidateUDSPathConfig(sockPath, nil); err != nil {
		return validationf("%w", err)
	}
	return nil
}

func validateSafeOLSName(name string) error {
	if !safeOLSNameRE.MatchString(name) {
		return validationf("invalid OLS identifier %q", name)
	}
	return nil
}

func validateWebSocketPath(raw string) error {
	if raw == "" {
		return nil
	}
	if !strings.HasPrefix(raw, "/") || hasUnsafeConfigChars(raw) {
		return validationf("invalid websocket_path %q: must start with / and contain no whitespace, control chars, or { } #", raw)
	}
	return nil
}

func validateExtraHeaders(raw string) error {
	if raw == "" {
		return nil
	}
	for _, r := range raw {
		if r == 0 || r == '\r' || r == 0x7f || (r < 0x20 && r != '\n' && r != '\t') {
			return validationf("extra_headers contains forbidden control character")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" && !strings.Contains(trimmed, "\n") && (strings.ContainsAny(trimmed, "{}#") || strings.Contains(trimmed, "<<<")) {
		return validationf("single-line extra_headers contains forbidden character")
	}
	return nil
}

func parseWSTarget(raw string) (Backend, error) {
	if raw == "" {
		return Backend{}, validationf("websocket target is required")
	}
	if hasUnsafeConfigChars(raw) {
		return Backend{}, validationf("invalid websocket target %q: forbidden character", raw)
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "uds://") {
		sockPath := raw[6:]
		if err := validateUDSSocketPath(sockPath); err != nil {
			return Backend{}, err
		}
		return Backend{Scheme: "uds", Address: sockPath, Weight: 1, Enabled: true}, nil
	}
	withScheme := raw
	if !strings.Contains(raw, "://") {
		withScheme = "ws://" + raw
	}
	u, err := url.Parse(withScheme)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil {
		return Backend{}, validationf("invalid websocket target %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" && scheme != "http" && scheme != "https" {
		return Backend{}, validationf("unsupported websocket scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return Backend{}, err
	}
	if netguard.IsCloudMetadataHost(host) {
		return Backend{}, validationf("websocket target host %q is blocked (cloud metadata endpoint)", host)
	}
	port := 0
	if ps := u.Port(); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return Backend{}, validationf("invalid websocket port %q", ps)
		}
		port = p
	} else if scheme == "wss" || scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	normScheme := "http"
	if scheme == "wss" || scheme == "https" {
		normScheme = "https"
	}
	return Backend{Scheme: normScheme, Address: host, Port: port, Weight: 1, Enabled: true}, nil
}

func validateRedirectTarget(raw string) error {
	if raw == "" {
		return nil
	}
	if hasUnsafeConfigChars(raw) {
		return validationf("invalid redirect target %q: forbidden character", raw)
	}
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return validationf("invalid redirect target %q: protocol-relative path not allowed", raw)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil {
		return validationf("invalid redirect target %q", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return validationf("redirect target scheme must be http or https, got %q", u.Scheme)
	}
	if err := validateHost(u.Hostname()); err != nil {
		return err
	}
	if ps := u.Port(); ps != "" {
		if p, perr := strconv.Atoi(ps); perr != nil || p < 1 || p > 65535 {
			return validationf("invalid redirect port %q", ps)
		}
	}
	return nil
}

func pathInsideOrEqual(target string, roots []string) bool {
	cleanTarget := filepath.Clean(target)
	for _, r := range roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		cleanRoot := filepath.Clean(r)
		rel, err := filepath.Rel(cleanRoot, cleanTarget)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

func checkStaticSymlinkContainment(candidate string, roots []string) error {
	resolvedRoots := make([]string, 0, len(roots)*2)
	for _, r := range roots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		cr := filepath.Clean(r)
		resolvedRoots = append(resolvedRoots, cr)
		if rr, err := filepath.EvalSymlinks(cr); err == nil {
			resolvedRoots = append(resolvedRoots, rr)
		}
	}
	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		if !pathInsideOrEqual(resolved, resolvedRoots) {
			return validationf("static target %q escapes site root via symlink", candidate)
		}
		return nil
	}
	if resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(candidate)); derr == nil {
		resolvedPath := filepath.Join(resolvedDir, filepath.Base(candidate))
		if !pathInsideOrEqual(resolvedPath, resolvedRoots) {
			return validationf("static target %q escapes site root via symlink", candidate)
		}
	}
	return nil
}

func validateStaticTarget(target, vhRoot, docRoot string) error {
	if target == "" {
		return nil
	}
	if hasUnsafeConfigChars(target) || strings.ContainsAny(target, `\:`) {
		return validationf("static target %q contains forbidden characters", target)
	}
	if strings.HasPrefix(target, "$SERVER_ROOT") {
		return validationf("static target %q must not reference $SERVER_ROOT", target)
	}
	if strings.HasPrefix(target, "$VH_ROOT/") {
		rel := strings.TrimPrefix(target, "$VH_ROOT/")
		if rel == "" || strings.Contains(rel, "$") {
			return validationf("static target %q must reference a clean subpath under $VH_ROOT/", target)
		}
		if err := checkCleanSubpathSegments(rel); err != nil {
			return validationf("static target %q: %w", target, err)
		}
		firstSeg := strings.SplitN(strings.TrimLeft(rel, "/"), "/", 2)[0]
		if strings.EqualFold(firstSeg, "logs") || strings.EqualFold(firstSeg, "conf") {
			return validationf("static target %q must not reference $VH_ROOT/%s", target, firstSeg)
		}
		if vhRoot != "" {
			expanded := filepath.Join(filepath.Clean(vhRoot), filepath.FromSlash(rel))
			if !pathInsideOrEqual(expanded, []string{vhRoot}) {
				return validationf("static target %q escapes $VH_ROOT", target)
			}
			if err := checkStaticSymlinkContainment(expanded, []string{vhRoot}); err != nil {
				return err
			}
		}
		return nil
	}
	if strings.Contains(target, "$") {
		return validationf("static target %q must not contain unsupported OLS variables", target)
	}
	if strings.HasPrefix(target, "/") {
		for _, seg := range strings.Split(target, "/") {
			if seg == ".." {
				return validationf("static target %q must not contain parent traversal", target)
			}
		}
		var roots []string
		if strings.TrimSpace(vhRoot) != "" {
			roots = append(roots, vhRoot)
		}
		if strings.TrimSpace(docRoot) != "" {
			roots = append(roots, docRoot)
		}
		if len(roots) == 0 {
			return validationf("static target %q must use $VH_ROOT/ or a relative subpath within docRoot", target)
		}
		clean := filepath.Clean(target)
		if !pathInsideOrEqual(clean, roots) {
			return validationf("static target %q must stay within site vh_root/doc_root", target)
		}
		return checkStaticSymlinkContainment(clean, roots)
	}
	if err := checkCleanSubpathSegments(target); err != nil {
		return validationf("static target %q: %w", target, err)
	}
	if strings.TrimSpace(docRoot) != "" {
		resolved := filepath.Join(filepath.Clean(docRoot), filepath.FromSlash(target))
		if !pathInsideOrEqual(resolved, []string{docRoot}) {
			return validationf("static target %q escapes doc_root", target)
		}
		return checkStaticSymlinkContainment(resolved, []string{docRoot})
	}
	return validationf("static target %q requires a site doc_root", target)
}

func checkCleanSubpathSegments(rel string) error {
	trimmed := strings.TrimRight(rel, "/")
	if trimmed == "" || trimmed == "." {
		return errors.New("subpath must not be empty or '.'")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment %q", seg)
		}
	}
	return nil
}

func resolveStaticRouteLocation(target, vhRoot, docRoot string) (string, error) {
	if target == "" {
		return docRoot, nil
	}
	if err := validateStaticTarget(target, vhRoot, docRoot); err != nil {
		return "", err
	}
	if strings.HasPrefix(target, "$VH_ROOT/") || strings.HasPrefix(target, "/") {
		return target, nil
	}
	return filepath.Join(filepath.Clean(docRoot), filepath.FromSlash(strings.TrimRight(target, "/"))), nil
}

func validateRoutes(routes []Route) ([]Route, error) {
	return validateRoutesForSite(routes, "", "")
}

func validateRoutesForSite(routes []Route, vhRoot, docRoot string) ([]Route, error) {
	if routes == nil {
		return nil, nil
	}
	out := make([]Route, len(routes))
	for i, rt := range routes {
		path := rt.Path
		if path == "" {
			path = "/"
		} else if !strings.HasPrefix(path, "/") || hasUnsafeConfigChars(path) {
			return nil, validationf("route[%d] path %q must start with / and contain no whitespace, control chars, or { } #", i, rt.Path)
		}
		if rt.MatchType != "" && rt.MatchType != "prefix" && rt.MatchType != "exact" {
			return nil, validationf("route[%d] match_type %q must be prefix or exact", i, rt.MatchType)
		}
		if rt.Action != "" && hasUnsafeConfigChars(rt.Action) {
			return nil, validationf("route[%d] action %q contains forbidden characters", i, rt.Action)
		}
		action := strings.ToLower(rt.Action)
		if action == "" {
			action = "proxy"
		}
		switch action {
		case "proxy", "redirect", "static", "websocket", "deny":
		default:
			return nil, validationf("route[%d] unsupported action %q (expected proxy|redirect|static|websocket|deny)", i, rt.Action)
		}
		if rt.Upstream != "" {
			if err := validateSafeOLSName(rt.Upstream); err != nil {
				return nil, validationf("route[%d] upstream: %w", i, err)
			}
		}
		if rt.Target != "" {
			if hasUnsafeConfigChars(rt.Target) {
				return nil, validationf("route[%d] target %q contains forbidden characters", i, rt.Target)
			}
			switch action {
			case "redirect":
				if err := validateRedirectTarget(rt.Target); err != nil {
					return nil, validationf("route[%d]: %w", i, err)
				}
			case "proxy":
				if _, err := ParseTarget(rt.Target); err != nil {
					return nil, validationf("route[%d]: %w", i, err)
				}
			case "websocket":
				if _, err := parseWSTarget(rt.Target); err != nil {
					return nil, validationf("route[%d]: %w", i, err)
				}
			case "static":
				if err := validateStaticTarget(rt.Target, vhRoot, docRoot); err != nil {
					return nil, validationf("route[%d]: %w", i, err)
				}
			}
		}
		statusCode := rt.StatusCode
		if action == "redirect" {
			if statusCode == 0 {
				statusCode = 301
			}
			switch statusCode {
			case 301, 302, 307, 308:
			default:
				return nil, validationf("route[%d] redirect status_code %d must be 301, 302, 307, or 308", i, statusCode)
			}
		}
		if err := validateExtraHeaders(rt.ExtraHeaders); err != nil {
			return nil, validationf("route[%d]: %w", i, err)
		}
		rt.Path = path
		rt.Action = action
		rt.StatusCode = statusCode
		out[i] = rt
	}
	return out, nil
}

// ParseTarget converts a user target string such as "127.0.0.1:3000",
// "http://127.0.0.1:3000", "https://api.internal:8443", or "uds:///run/app.sock"
// into a normalized Backend struct.
func ParseTarget(raw string) (Backend, error) {
	if raw == "" {
		return Backend{}, validationf("upstream target is required")
	}
	if hasUnsafeConfigChars(raw) {
		return Backend{}, validationf("invalid target %q: forbidden control, whitespace, or config delimiter character", raw)
	}
	if strings.HasPrefix(strings.ToLower(raw), "uds://") {
		sockPath := raw[6:]
		if err := validateUDSSocketPath(sockPath); err != nil {
			return Backend{}, err
		}
		return Backend{
			Scheme:  "uds",
			Address: sockPath,
			Weight:  1,
			Enabled: true,
		}, nil
	}
	withScheme := raw
	if !strings.Contains(raw, "://") {
		withScheme = "http://" + raw
	}
	u, err := url.Parse(withScheme)
	if err != nil || u.Host == "" || u.Opaque != "" || u.User != nil {
		return Backend{}, validationf("invalid upstream target %q", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return Backend{}, validationf("invalid upstream target %q: path, query, and fragment are not allowed", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Backend{}, validationf("unsupported upstream scheme %q (use http, https, or uds)", u.Scheme)
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return Backend{}, err
	}
	if netguard.IsCloudMetadataHost(host) {
		return Backend{}, validationf("upstream target host %q is blocked (cloud metadata endpoint)", host)
	}
	port := 0
	if ps := u.Port(); ps != "" {
		p, perr := strconv.Atoi(ps)
		if perr != nil || p < 1 || p > 65535 {
			return Backend{}, validationf("invalid upstream port %q", ps)
		}
		port = p
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}
	return Backend{
		Scheme:  scheme,
		Address: host,
		Port:    port,
		Weight:  1,
		Enabled: true,
	}, nil
}

// FormatBackendURL renders a Backend into an OLS proxy extprocessor address.
func FormatBackendURL(be Backend) string {
	scheme := strings.ToLower(strings.TrimSpace(be.Scheme))
	addr := strings.TrimSpace(be.Address)
	if scheme == "uds" {
		if strings.HasPrefix(addr, "uds://") {
			return addr
		}
		return "uds://" + addr
	}
	if scheme == "" {
		scheme = "http"
	}
	port := be.Port
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return scheme + "://" + net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
}

// FormatWebSocketAddress renders a Backend for an OLS `websocket <uri> {}` block.
func FormatWebSocketAddress(be Backend) string {
	scheme := strings.ToLower(strings.TrimSpace(be.Scheme))
	addr := strings.TrimSpace(be.Address)
	if scheme == "uds" {
		return FormatBackendURL(be)
	}
	port := be.Port
	if port <= 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(port))
}

// NormalizeDomainSlug derives a valid OLS/site name slug from a domain name.
func NormalizeDomainSlug(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	var b strings.Builder
	prevDash := false
	for i := 0; i < len(d); i++ {
		c := d[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
			continue
		}
		if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 58 {
		slug = strings.TrimRight(slug[:58], "-")
	}
	if slug == "" {
		slug = "site"
	}
	if len(slug) < 2 {
		slug += "-1"
	}
	return slug
}

func newBackendID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate backend id: %w", err)
	}
	return "be_" + hex.EncodeToString(b[:]), nil
}

func deterministicBackendID(siteName, upName string, idx int, be Backend) string {
	raw := fmt.Sprintf("%s|%s|%d|%s|%s|%d", siteName, upName, idx, be.Scheme, be.Address, be.Port)
	sum := sha256.Sum256([]byte(raw))
	return "be_" + hex.EncodeToString(sum[:4])
}

func ensureBackendIDs(siteName string, upstreams []Upstream) {
	for i := range upstreams {
		seen := make(map[string]bool, len(upstreams[i].Backends))
		for j := range upstreams[i].Backends {
			be := &upstreams[i].Backends[j]
			if be.ID == "" {
				be.ID = deterministicBackendID(siteName, upstreams[i].Name, j, *be)
			}
			if seen[be.ID] {
				be.ID = deterministicBackendID(siteName, upstreams[i].Name, j+1000, *be)
			}
			seen[be.ID] = true
		}
	}
}

func gcdInt(a, b int) int {
	if a < 0 {
		a = -a
	}
	if b < 0 {
		b = -b
	}
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// normalizeLoadBalancerSlots divides enabled backend weights by their GCD and
// fails closed if the normalized worker slot count exceeds MaxLoadBalancerSlots (32).
func normalizeLoadBalancerSlots(enabled []Backend) ([]int, error) {
	if len(enabled) == 0 {
		return nil, validationf("at least one enabled backend is required")
	}
	weights := make([]int, len(enabled))
	g := 0
	for i, be := range enabled {
		if be.Weight < 0 {
			return nil, validationf("backend[%d] weight %d must be non-negative", i, be.Weight)
		}
		w := be.Weight
		if w == 0 {
			w = 1
		}
		weights[i] = w
		if g == 0 {
			g = w
		} else {
			g = gcdInt(g, w)
		}
	}
	if g <= 0 {
		g = 1
	}
	slots := make([]int, len(weights))
	total := 0
	for i, w := range weights {
		s := w / g
		slots[i] = s
		total += s
		if total > MaxLoadBalancerSlots {
			return nil, validationf("loadbalancer normalized weight slots exceed %d; reduce weights or simplify ratios", MaxLoadBalancerSlots)
		}
	}
	return slots, nil
}

func normalizeBackends(in []Backend) ([]Backend, error) {
	out := make([]Backend, 0, len(in))
	seenIDs := make(map[string]bool, len(in))
	for i, be := range in {
		if be.Address == "" {
			return nil, validationf("backend[%d] address is required", i)
		}
		if hasUnsafeConfigChars(be.Address) {
			return nil, validationf("backend[%d] address %q contains forbidden control, whitespace, or config delimiter character", i, be.Address)
		}
		id := strings.TrimSpace(be.ID)
		if id == "" {
			var ierr error
			id, ierr = newBackendID()
			if ierr != nil {
				return nil, ierr
			}
		} else if !backendIDRE.MatchString(id) {
			return nil, validationf("backend[%d] invalid id %q", i, be.ID)
		}
		if seenIDs[id] {
			return nil, validationf("duplicate backend id %q", id)
		}
		seenIDs[id] = true

		addr := be.Address
		scheme := strings.ToLower(strings.TrimSpace(be.Scheme))
		if scheme == "" {
			if strings.HasPrefix(strings.ToLower(addr), "uds://") {
				scheme = "uds"
				addr = addr[6:]
			} else {
				scheme = "http"
			}
		} else if scheme == "uds" && strings.HasPrefix(strings.ToLower(addr), "uds://") {
			addr = addr[6:]
		}
		if scheme != "http" && scheme != "https" && scheme != "uds" {
			return nil, validationf("backend[%d] unsupported scheme %q", i, be.Scheme)
		}
		port := be.Port
		if scheme == "uds" {
			if err := validateUDSSocketPath(addr); err != nil {
				return nil, validationf("backend[%d]: %w", i, err)
			}
			if port != 0 {
				return nil, validationf("backend[%d] uds backend must not set port %d", i, port)
			}
		} else {
			if err := validateHost(addr); err != nil {
				return nil, validationf("backend[%d]: %w", i, err)
			}
			if netguard.IsCloudMetadataHost(addr) {
				return nil, validationf("backend[%d]: target host %q is blocked (cloud metadata endpoint)", i, addr)
			}
			if port == 0 {
				if scheme == "https" {
					port = 443
				} else {
					port = 80
				}
			}
			if port < 1 || port > 65535 {
				return nil, validationf("backend[%d] port %d out of range 1..65535", i, port)
			}
		}
		if be.Weight < 0 {
			return nil, validationf("backend[%d] weight %d must be non-negative", i, be.Weight)
		}
		weight := be.Weight
		if weight == 0 {
			weight = 1
		}
		out = append(out, Backend{
			ID:      id,
			Scheme:  scheme,
			Address: addr,
			Port:    port,
			Weight:  weight,
			Enabled: be.Enabled,
		})
	}
	return out, nil
}
