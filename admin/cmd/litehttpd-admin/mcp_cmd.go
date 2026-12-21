package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/diff"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/mcp"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/server"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	maxMCPAPIResponseBytes = 1 * 1024 * 1024
	maxTokenFileBytes      = 4096
	maxAuditFieldBytes     = 512
)

var mcpBoolFlags = map[string]bool{
	"read-only":   true,
	"allow-write": true,
	"direct":      true,
}

func cmdMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if err := rejectSpaceSeparatedBoolFlags(args, mcpBoolFlags); err != nil {
		return err
	}
	reordered := reorderFlags(args, mcpBoolFlags)
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to admin.json")
	readOnlyFlag := fs.Bool("read-only", true, "run in read-only mode (default true; write mode requires explicit --allow-write)")
	allowWrite := fs.Bool("allow-write", false, "explicitly enable write MCP tools")
	udsPath := fs.String("uds", "", "connect to litehttpd-admin UDS socket")
	baseURL := fs.String("url", "", "connect to litehttpd-admin HTTPS URL")
	tokenFile := fs.String("token-file", "", "path to file containing Bearer API token")
	direct := fs.Bool("direct", false, "run directly against local config/state without API server")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v (use --flag=false syntax for booleans)", fs.Args())
	}

	readOnlyExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "read-only" {
			readOnlyExplicit = true
		}
	})
	if *allowWrite && readOnlyExplicit && *readOnlyFlag {
		return errors.New("cannot combine --allow-write with --read-only=true")
	}
	if readOnlyExplicit && !*readOnlyFlag && !*allowWrite {
		return errors.New("write mode requires explicit --allow-write (cannot use --read-only=false alone)")
	}

	backend, err := selectMCPBackend(*cfgPath, strings.TrimSpace(*udsPath), strings.TrimSpace(*baseURL), strings.TrimSpace(*tokenFile), *direct, stderr)
	if err != nil {
		return err
	}
	srv := mcp.NewServer(backend, mcp.Options{
		Version:    version,
		AllowWrite: *allowWrite,
		Stderr:     stderr,
	})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx, stdin, stdout)
}

func selectMCPBackend(cfgPath, udsPath, baseURL, tokenFile string, direct bool, stderr io.Writer) (mcp.Backend, error) {
	if direct {
		if udsPath != "" || baseURL != "" {
			return nil, errors.New("--direct cannot be combined with --uds or --url")
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
		st, err := store.New(cfg.StateDir)
		if err != nil {
			return nil, err
		}
		return &directMCPBackend{cfg: cfg, st: st}, nil
	}
	if baseURL != "" {
		if udsPath != "" {
			return nil, errors.New("specify either --url or --uds, not both")
		}
		tok, err := loadBearerToken(tokenFile, true)
		if err != nil {
			return nil, err
		}
		b, berr := newHTTPSMCPBackend(baseURL, tok)
		if berr != nil {
			return nil, berr
		}
		b.auditOut = stderr
		return b, nil
	}
	sock := udsPath
	if sock == "" {
		cfg, err := config.Load(cfgPath)
		if err != nil {
			return nil, err
		}
		sock = strings.TrimSpace(cfg.ListenUDS)
	}
	if sock == "" {
		return nil, errors.New("no MCP backend configured: specify --uds <path>, configure listen_uds in admin.json, pass --url <https> --token-file <path>, or pass --direct")
	}
	tok, err := loadBearerToken(tokenFile, false)
	if err != nil {
		return nil, err
	}
	b, berr := newUDSMCPBackend(sock, tok)
	if berr != nil {
		return nil, berr
	}
	b.auditOut = stderr
	return b, nil
}

func loadBearerToken(tokenFile string, required bool) (string, error) {
	if tokenFile != "" {
		data, _, err := store.ReadRegularBounded(tokenFile, maxTokenFileBytes)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		val := strings.TrimSpace(string(data))
		if val == "" {
			return "", errors.New("token file is empty")
		}
		return val, nil
	}
	if envVal := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_TOKEN")); envVal != "" {
		return envVal, nil
	}
	if required {
		return "", errors.New("--url requires a Bearer token via --token-file or LITEHTTPD_ADMIN_TOKEN")
	}
	return "", nil
}

func newHTTPSMCPBackend(rawURL, bearerVal string) (*apiMCPBackend, error) {
	u, err := netguard.ValidateHTTPURL(rawURL, netguard.PolicyUpstreamProbe, false)
	if err != nil {
		return nil, fmt.Errorf("invalid --url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("--url must use https:// scheme")
	}
	client := netguard.NewHTTPClient(netguard.PolicyUpstreamProbe, 30*time.Second, nil)
	return &apiMCPBackend{
		baseURL: strings.TrimRight(u.String(), "/"),
		bearer:  bearerVal,
		client:  client,
	}, nil
}

func newUDSMCPBackend(sockPath, bearerVal string) (*apiMCPBackend, error) {
	if !filepath.IsAbs(sockPath) {
		return nil, fmt.Errorf("UDS path must be absolute: %q", sockPath)
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &apiMCPBackend{
		baseURL: "http://unix",
		bearer:  bearerVal,
		client:  client,
	}, nil
}

type apiMCPBackend struct {
	baseURL  string
	bearer   string
	client   *http.Client
	auditMu  sync.Mutex
	auditOut io.Writer
}

func (b *apiMCPBackend) doRaw(ctx context.Context, method, path string, body any) ([]byte, error) {
	data, _, err := b.doRawStatus(ctx, method, path, body)
	return data, err
}

func (b *apiMCPBackend) doRawStatus(ctx context.Context, method, path string, body any) (data []byte, status int, err error) {
	var reader io.Reader = http.NoBody
	if body != nil {
		raw, merr := json.Marshal(body)
		if merr != nil {
			return nil, 0, merr
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, reader)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+b.bearer)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort close after bounded read
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxMCPAPIResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(data) > maxMCPAPIResponseBytes {
		return nil, resp.StatusCode, errors.New("API response exceeded maximum size")
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, resp.StatusCode, errors.New("API returned 401 Unauthorized (supply a valid Bearer token via --token-file or LITEHTTPD_ADMIN_TOKEN)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("API %s %s returned HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return data, resp.StatusCode, nil
}

func (b *apiMCPBackend) doJSONStatus(ctx context.Context, method, path string, body any) (out any, status int, err error) {
	raw, status, err := b.doRawStatus(ctx, method, path, body)
	if err != nil {
		return nil, status, err
	}
	if uerr := json.Unmarshal(raw, &out); uerr != nil {
		return nil, status, fmt.Errorf("decode API response from %s %s: %w", method, path, uerr)
	}
	return out, status, nil
}

func (b *apiMCPBackend) doJSON(ctx context.Context, method, path string, body any) (any, error) {
	raw, err := b.doRaw(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	var out any
	if uerr := json.Unmarshal(raw, &out); uerr != nil {
		return nil, fmt.Errorf("decode API response from %s %s: %w", method, path, uerr)
	}
	return out, nil
}

func (b *apiMCPBackend) Doctor(ctx context.Context) (any, error) {
	health, err := b.doJSON(ctx, http.MethodGet, "/api/v1/health", nil)
	if err != nil {
		return nil, err
	}
	caps, cerr := b.doJSON(ctx, http.MethodGet, "/api/v1/capabilities", nil)
	if cerr != nil {
		return nil, cerr
	}
	return map[string]any{"health": health, "capabilities": caps}, nil
}

func (b *apiMCPBackend) ListSites(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/sites", nil)
}

func (b *apiMCPBackend) ListProxies(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/proxies", nil)
}

func (b *apiMCPBackend) DiscoverPorts(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/discover/ports", nil)
}

func (b *apiMCPBackend) DiscoverContainers(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/discover/containers", nil)
}

func (b *apiMCPBackend) AuditTLS(ctx context.Context, args map[string]any) (any, error) {
	payload := map[string]any{
		"domain":     argString(args, "domain"),
		"sni":        argString(args, "sni"),
		"local_addr": argString(args, "local_addr"),
		"cert_path":  argString(args, "cert_path"),
		"check_hsts": argBool(args, "check_hsts"),
		"check_ocsp": argBool(args, "check_ocsp"),
		"probe_pqc":  true,
	}
	if p := argInt(args, "port"); p > 0 {
		payload["public_port"] = p
	}
	return b.doJSON(ctx, http.MethodPost, "/api/v1/diag/tls", payload)
}

func withOptionalTimeout(ctx context.Context, args map[string]any) (context.Context, context.CancelFunc) {
	if ms := argInt(args, "timeout_ms"); ms > 0 {
		return context.WithTimeout(ctx, time.Duration(ms)*time.Millisecond)
	}
	return ctx, func() {}
}

func (b *apiMCPBackend) ProbeUpstream(ctx context.Context, args map[string]any) (any, error) {
	reqCtx, cancel := withOptionalTimeout(ctx, args)
	defer cancel()
	return b.doJSON(reqCtx, http.MethodPost, "/api/v1/diag/probe", map[string]any{"target": argString(args, "url")})
}

func (b *apiMCPBackend) TestSSE(ctx context.Context, args map[string]any) (any, error) {
	timeoutSec := 5
	if ms := argInt(args, "duration_ms"); ms > 0 {
		timeoutSec = max(1, (ms+999)/1000)
	}
	return b.doJSON(ctx, http.MethodPost, "/api/v1/diag/sse", map[string]any{
		"url":         argString(args, "url"),
		"timeout_sec": timeoutSec,
	})
}

func (b *apiMCPBackend) TestWS(ctx context.Context, args map[string]any) (any, error) {
	reqCtx, cancel := withOptionalTimeout(ctx, args)
	defer cancel()
	return b.doJSON(reqCtx, http.MethodPost, "/api/v1/diag/ws", map[string]any{"url": argString(args, "url")})
}

func (b *apiMCPBackend) AuditHtaccess(ctx context.Context, args map[string]any) (any, error) {
	return b.doJSON(ctx, http.MethodPost, "/api/v1/htaccess/audit", map[string]any{"site": argString(args, "site")})
}

func normalizeMCPLogFile(kind string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "", "error", "error.log":
		return "error.log", nil
	case "access", "access.log":
		return "access.log", nil
	case "stderr", "stderr.log":
		return "stderr.log", nil
	default:
		return "", fmt.Errorf("unsupported log kind %q (expected error, access, or stderr)", kind)
	}
}

func (b *apiMCPBackend) TailLogs(ctx context.Context, args map[string]any) (any, error) {
	lines := argInt(args, "lines")
	if lines <= 0 {
		lines = 100
	}
	fileName, err := normalizeMCPLogFile(argString(args, "kind"))
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	q.Set("file", fileName)
	q.Set("lines", fmt.Sprintf("%d", lines))
	return b.doJSON(ctx, http.MethodGet, "/api/v1/logs?"+q.Encode(), nil)
}

func (b *apiMCPBackend) CreateProxy(ctx context.Context, args map[string]any) (any, error) {
	if argBool(args, "dry_run") {
		return previewProxyArgs(args)
	}
	payload := map[string]any{
		"name":     argString(args, "name"),
		"domain":   argString(args, "domain"),
		"target":   argString(args, "upstream"),
		"profile":  argString(args, "profile"),
		"auto_ssl": argBool(args, "enable_ssl"),
	}
	if _, ok := args["force_https"]; ok {
		v := argBool(args, "force_https")
		payload["force_https"] = v
	}
	routes, rerr := buildAPIProxyRoutes(args)
	if rerr != nil {
		return nil, rerr
	}
	if len(routes) > 0 {
		payload["routes"] = routes
	}
	return b.doJSON(ctx, http.MethodPost, "/api/v1/proxies", payload)
}

func buildAPIProxyRoutes(args map[string]any) ([]map[string]any, error) {
	var out []map[string]any
	if raw, ok := args["routes"]; ok && raw != nil {
		switch typed := raw.(type) {
		case []any:
			for i, item := range typed {
				obj, objOK := item.(map[string]any)
				if !objOK {
					return nil, fmt.Errorf("routes[%d] must be an object", i)
				}
				cp := make(map[string]any, len(obj))
				for k, v := range obj {
					cp[k] = v
				}
				out = append(out, cp)
			}
		case []map[string]any:
			for _, obj := range typed {
				cp := make(map[string]any, len(obj))
				for k, v := range obj {
					cp[k] = v
				}
				out = append(out, cp)
			}
		default:
			return nil, errors.New("routes must be an array of route objects")
		}
	}
	sp := strings.TrimSpace(argString(args, "strip_prefix"))
	if sp == "" {
		return out, nil
	}
	if len(out) == 0 {
		routePath := sp
		if !strings.HasSuffix(routePath, "/") {
			routePath += "/"
		}
		return []map[string]any{{
			"id":           "mcp-strip-prefix",
			"match_type":   "prefix",
			"path":         routePath,
			"action":       "proxy",
			"target":       argString(args, "upstream"),
			"strip_prefix": true,
		}}, nil
	}
	normSP := strings.TrimRight(sp, "/")
	if normSP == "" {
		normSP = "/"
	}
	matched := false
	for _, rt := range out {
		rp, _ := rt["path"].(string)
		normRP := strings.TrimRight(strings.TrimSpace(rp), "/")
		if normRP == "" {
			normRP = "/"
		}
		if normRP == normSP {
			rt["strip_prefix"] = true
			matched = true
		}
	}
	if !matched {
		return nil, fmt.Errorf("strip_prefix %q does not match any provided route path", sp)
	}
	return out, nil
}

func (b *apiMCPBackend) IssueCert(ctx context.Context, args map[string]any) (any, error) {
	domains := argStringSlice(args, "domains")
	ch := strings.ToLower(argString(args, "challenge"))
	providerID := argString(args, "dns_provider_id")
	if ch == "" {
		if providerID != "" || hasWildcard(domains) || len(domains) > 1 {
			ch = acme.ChallengeDNS01
		} else {
			ch = acme.ChallengeHTTP01
		}
	}
	if argBool(args, "dry_run") {
		res, err := b.preflightIssueCert(ctx, domains, ch, providerID)
		if err != nil {
			return nil, err
		}
		if out, ok := res.(map[string]any); ok {
			if _, hasStaging := args["staging"]; hasStaging {
				out["staging"] = argBool(args, "staging")
			}
			if email := argString(args, "email"); email != "" {
				out["email"] = email
			}
		}
		return res, nil
	}
	payload := map[string]any{
		"domains":         domains,
		"challenge":       ch,
		"dns_provider_id": providerID,
		"site":            argString(args, "site"),
	}
	if _, hasStaging := args["staging"]; hasStaging {
		payload["staging"] = argBool(args, "staging")
	}
	if email := argString(args, "email"); email != "" {
		payload["email"] = email
	}
	return b.doJSON(ctx, http.MethodPost, "/api/v1/certs/issue", payload)
}

func (b *apiMCPBackend) preflightIssueCert(ctx context.Context, domains []string, ch, providerID string) (any, error) {
	if ch != acme.ChallengeHTTP01 && ch != acme.ChallengeDNS01 {
		return nil, fmt.Errorf("unsupported challenge %q (expected http-01 or dns-01)", ch)
	}
	certID, norm, err := acme.CanonicalCertID(domains)
	if err != nil {
		return nil, err
	}
	if ch == acme.ChallengeHTTP01 && (len(norm) > 1 || hasWildcard(norm)) {
		return nil, errors.New("http-01 supports a single non-wildcard domain; use dns-01")
	}
	out := map[string]any{
		"mode":      "preflight_only",
		"dry_run":   true,
		"cert_id":   certID,
		"domains":   norm,
		"challenge": ch,
	}
	if ch == acme.ChallengeDNS01 {
		if providerID == "" {
			return nil, errors.New("dns_provider_id is required for dns-01")
		}
		provs, status, perr := b.doJSONStatus(ctx, http.MethodGet, "/api/v1/dns-providers", nil)
		if perr != nil {
			if status == http.StatusForbidden {
				out["dns_provider_id"] = providerID
				out["providers_checked"] = false
				out["provider_preflight_skipped"] = "insufficient_scope"
			} else {
				return nil, perr
			}
		} else {
			matched, merr := matchDNSProviderID(provs, providerID)
			if merr != nil {
				return nil, merr
			}
			if !matched {
				return nil, fmt.Errorf("dns_provider_id %q not found", providerID)
			}
			out["dns_provider_id"] = providerID
			out["providers_checked"] = true
		}
	}
	if certs, cerr := b.doJSON(ctx, http.MethodGet, "/api/v1/certs", nil); cerr == nil {
		out["existing_certs_checked"] = certs != nil
	}
	return out, nil
}

func matchDNSProviderID(raw any, providerID string) (bool, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return false, errors.New("unexpected response from GET /api/v1/dns-providers")
	}
	list, ok := obj["providers"].([]any)
	if !ok {
		return false, errors.New("GET /api/v1/dns-providers response missing providers array")
	}
	for _, entry := range list {
		item, itemOK := entry.(map[string]any)
		if !itemOK {
			continue
		}
		if id, idOK := item["id"].(string); idOK && id == providerID {
			return true, nil
		}
	}
	return false, nil
}

func (b *apiMCPBackend) UpdateDefense(ctx context.Context, args map[string]any) (any, error) {
	siteName := argString(args, "site")
	payload := map[string]any{}
	if preset := argString(args, "preset"); preset != "" {
		payload["preset"] = preset
	}
	if pol, ok := args["policy"]; ok && pol != nil {
		payload["policy"] = pol
	}
	if argBool(args, "dry_run") {
		payload["scope"] = siteName
		return b.doJSON(ctx, http.MethodPost, "/api/v1/defense/preview", payload)
	}
	q := url.Values{}
	q.Set("scope", siteName)
	return b.doJSON(ctx, http.MethodPut, "/api/v1/defense?"+q.Encode(), payload)
}

func (b *apiMCPBackend) OpenAPISpec(ctx context.Context) ([]byte, error) {
	return b.doRaw(ctx, http.MethodGet, "/api/v1/openapi.json", nil)
}

func (b *apiMCPBackend) RTReport(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/telemetry/rtreport", nil)
}

func (b *apiMCPBackend) HealthStatus(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/healthmon/status", nil)
}

func (b *apiMCPBackend) ListSnapshots(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/ols/snapshots", nil)
}

func (b *apiMCPBackend) DiffSnapshot(ctx context.Context, args map[string]any) (any, error) {
	id := argString(args, "id")
	if id == "" || strings.ContainsAny(id, "/\\\x00") || strings.Contains(id, "..") {
		return nil, errors.New("invalid snapshot id")
	}
	return b.doJSON(ctx, http.MethodGet, "/api/v1/ols/snapshots/"+url.PathEscape(id)+"/diff", nil)
}

func (b *apiMCPBackend) ListAlerts(ctx context.Context) (any, error) {
	return b.doJSON(ctx, http.MethodGet, "/api/v1/alerts/history", nil)
}

func (b *apiMCPBackend) AuditToolCall(tool string, readOnly, allowed bool, result, detail string) {
	out := b.auditOut
	if out == nil {
		out = os.Stderr
	}
	ev := map[string]any{
		"ts":        time.Now().UTC().Format(time.RFC3339),
		"actor":     "mcp-api",
		"tool":      sanitizeAuditField(tool),
		"read_only": readOnly,
		"allowed":   allowed,
		"result":    sanitizeAuditField(result),
		"detail":    sanitizeAuditField(detail),
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	data = append(data, '\n')
	b.auditMu.Lock()
	defer b.auditMu.Unlock()
	if _, werr := out.Write(data); werr != nil {
		// Best-effort structured stderr audit log; do not disrupt JSON-RPC stdio stream.
		return
	}
}

func sanitizeAuditField(s string) string {
	var sb strings.Builder
	sb.Grow(min(len(s), maxAuditFieldBytes))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			sb.WriteByte(' ')
		} else {
			sb.WriteRune(r)
		}
		if sb.Len() >= maxAuditFieldBytes {
			break
		}
	}
	return strings.TrimSpace(sb.String())
}

type directMCPBackend struct {
	cfg config.Config
	st  *store.Store
}

func (b *directMCPBackend) AuditToolCall(tool string, readOnly, allowed bool, result, detail string) {
	if b.st == nil {
		return
	}
	_ = b.st.AppendAudit(store.AuditEvent{ //nolint:errcheck // best-effort local MCP audit log
		Actor:    fmt.Sprintf("mcp-local-uid:%d", os.Getuid()),
		Action:   "mcp." + tool,
		Target:   tool,
		Result:   result,
		RemoteIP: "stdio",
		Detail:   fmt.Sprintf("read_only=%v allowed=%v %s", readOnly, allowed, detail),
	})
}

func (b *directMCPBackend) Doctor(ctx context.Context) (any, error) {
	return buildDoctorReport(ctx, b.cfg), nil
}

func (b *directMCPBackend) ListSites(_ context.Context) (any, error) {
	mgr, err := newReadOnlySiteManager(b.cfg)
	if err != nil {
		return nil, err
	}
	sites, err := mgr.ListSites()
	if err != nil {
		return nil, err
	}
	return map[string]any{"sites": sites}, nil
}

func (b *directMCPBackend) ListProxies(_ context.Context) (any, error) {
	mgr, err := newReadOnlySiteManager(b.cfg)
	if err != nil {
		return nil, err
	}
	sites, err := mgr.ListSites()
	if err != nil {
		return nil, err
	}
	proxies := make([]site.Site, 0)
	for _, s := range sites {
		if s.Template == site.TemplateProxy || len(s.Upstreams) > 0 {
			proxies = append(proxies, s)
		}
	}
	return map[string]any{"proxies": proxies}, nil
}

func (b *directMCPBackend) DiscoverPorts(ctx context.Context) (any, error) {
	var published map[int]string
	if mgr, err := newReadOnlySiteManager(b.cfg); err == nil {
		published = mgr.ListPublishedPorts()
	}
	ports, err := discover.DiscoverPorts(ctx, published)
	if err != nil {
		return nil, err
	}
	if b.cfg.ContainerDiscovery {
		cres := discover.DiscoverContainers(ctx, discover.ContainerConfig{
			Enabled:    true,
			DockerSock: b.cfg.DockerSock,
			PodmanSock: b.cfg.PodmanSock,
		})
		if len(cres.Containers) > 0 {
			ports = discover.MergeContainersIntoPorts(ports, cres.Containers)
		}
	}
	return map[string]any{"ports": ports}, nil
}

func (b *directMCPBackend) DiscoverContainers(ctx context.Context) (any, error) {
	return discover.DiscoverContainers(ctx, discover.ContainerConfig{
		Enabled:    b.cfg.ContainerDiscovery,
		DockerSock: b.cfg.DockerSock,
		PodmanSock: b.cfg.PodmanSock,
	}), nil
}

func (b *directMCPBackend) AuditTLS(ctx context.Context, args map[string]any) (any, error) {
	certPath := strings.TrimSpace(argString(args, "cert_path"))
	if certPath != "" {
		confined, err := site.ConfineCertPath(certPath, site.AllowedCertRoots(b.cfg.StateDir, b.cfg.OLSRoot))
		if err != nil {
			return nil, err
		}
		certPath = confined
	}
	return diag.AuditTLS(ctx, diag.AuditTLSRequest{
		Domain:     argString(args, "domain"),
		SNI:        argString(args, "sni"),
		CertPath:   certPath,
		LocalAddr:  argString(args, "local_addr"),
		PublicPort: argInt(args, "port"),
		CheckHSTS:  argBool(args, "check_hsts"),
		CheckOCSP:  argBool(args, "check_ocsp"),
		ProbePQC:   true,
	}), nil
}

func (b *directMCPBackend) ProbeUpstream(ctx context.Context, args map[string]any) (any, error) {
	reqCtx, cancel := withOptionalTimeout(ctx, args)
	defer cancel()
	return diag.ProbeUpstream(reqCtx, argString(args, "url")), nil
}

func (b *directMCPBackend) TestSSE(ctx context.Context, args map[string]any) (any, error) {
	dur := 5 * time.Second
	if ms := argInt(args, "duration_ms"); ms > 0 {
		dur = time.Duration(ms) * time.Millisecond
	}
	return diag.TestSSEStreaming(ctx, argString(args, "url"), dur), nil
}

func (b *directMCPBackend) TestWS(ctx context.Context, args map[string]any) (any, error) {
	reqCtx, cancel := withOptionalTimeout(ctx, args)
	defer cancel()
	return diag.TestWebSocket(reqCtx, argString(args, "url")), nil
}

func (b *directMCPBackend) AuditHtaccess(ctx context.Context, args map[string]any) (any, error) {
	mgr, err := newReadOnlySiteManager(b.cfg)
	if err != nil {
		return nil, err
	}
	st, err := mgr.Get(argString(args, "site"))
	if err != nil {
		return nil, err
	}
	data, err := site.ReadConfinedFile(st.DocRoot, ".htaccess", site.MaxHtaccessBytes)
	if err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(b.st.Dir(), "mcp-htaudit-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }() //nolint:errcheck // best-effort temp cleanup
	target := filepath.Join(tmpDir, ".htaccess")
	if werr := store.AtomicWrite(target, data, 0o600); werr != nil {
		return nil, werr
	}
	return cli.NewRunner(b.cfg.OLSRoot).AuditHtaccess(ctx, target)
}

func (b *directMCPBackend) TailLogs(_ context.Context, args map[string]any) (any, error) {
	lines := argInt(args, "lines")
	if lines <= 0 {
		lines = 100
	}
	fileName, err := normalizeMCPLogFile(argString(args, "kind"))
	if err != nil {
		return nil, err
	}
	return diag.ReadLogs(b.cfg.OLSRoot, diag.LogQuery{File: fileName, Limit: lines})
}

func (b *directMCPBackend) CreateProxy(ctx context.Context, args map[string]any) (any, error) {
	if argBool(args, "dry_run") {
		return previewProxyArgs(args)
	}
	mgr, _, err := newSiteManager(b.cfg)
	if err != nil {
		return nil, err
	}
	var forceHTTPS *bool
	if _, ok := args["force_https"]; ok {
		v := argBool(args, "force_https")
		forceHTTPS = &v
	}
	routes, rerr := parseMCPRoutes(args)
	if rerr != nil {
		return nil, rerr
	}
	if sp := argString(args, "strip_prefix"); sp != "" && len(routes) == 0 {
		routePath := sp
		if !strings.HasSuffix(routePath, "/") {
			routePath += "/"
		}
		routes = append(routes, site.Route{
			ID:          "mcp-strip-prefix",
			MatchType:   "prefix",
			Path:        routePath,
			Action:      "proxy",
			Target:      argString(args, "upstream"),
			StripPrefix: true,
		})
	}
	created, warnings, err := mgr.CreateQuickProxy(ctx, site.QuickProxyRequest{
		Name:       argString(args, "name"),
		Domain:     argString(args, "domain"),
		Target:     argString(args, "upstream"),
		Profile:    argString(args, "profile"),
		Routes:     routes,
		ForceHTTPS: forceHTTPS,
		AutoSSL:    argBool(args, "enable_ssl"),
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"site": created, "warnings": warnings}, nil
}

func (b *directMCPBackend) IssueCert(ctx context.Context, args map[string]any) (any, error) {
	domains := argStringSlice(args, "domains")
	certID, norm, err := acme.CanonicalCertID(domains)
	if err != nil {
		return nil, err
	}
	ch := strings.ToLower(argString(args, "challenge"))
	providerID := argString(args, "dns_provider_id")
	if ch == "" {
		if providerID != "" || hasWildcard(norm) || len(norm) > 1 {
			ch = acme.ChallengeDNS01
		} else {
			ch = acme.ChallengeHTTP01
		}
	}
	acmeClient, vault := newACMEClientWithVault(b.cfg, b.st)
	dirOverride := ""
	if _, hasStaging := args["staging"]; hasStaging {
		if argBool(args, "staging") {
			dirOverride = acme.StagingDirectoryURL
		} else {
			dirOverride = acme.ProductionDirectoryURL
		}
	}
	emailOverride := argString(args, "email")
	if dirOverride != "" || emailOverride != "" {
		nextEmail := emailOverride
		if nextEmail == "" {
			nextEmail = acmeClient.Email
		}
		if serr := acmeClient.SetConfig(dirOverride, nextEmail); serr != nil {
			return nil, serr
		}
	}
	if argBool(args, "dry_run") {
		res, perr := directPreflightIssueCert(acmeClient, vault, certID, norm, ch, providerID)
		if perr != nil {
			return nil, perr
		}
		if out, ok := res.(map[string]any); ok {
			if _, hasStaging := args["staging"]; hasStaging {
				out["staging"] = argBool(args, "staging")
			}
			if emailOverride != "" {
				out["email"] = emailOverride
			}
		}
		return res, nil
	}
	var issued acme.IssuedCert
	switch ch {
	case acme.ChallengeDNS01:
		if providerID == "" {
			return nil, errors.New("dns_provider_id is required for dns-01")
		}
		prov, _, perr := vault.ResolveProvider(providerID)
		if perr != nil {
			return nil, perr
		}
		issued, err = acmeClient.IssueDNS01(ctx, norm, providerID, prov, false)
	case acme.ChallengeHTTP01:
		if len(norm) > 1 || hasWildcard(norm) {
			return nil, errors.New("http-01 supports a single non-wildcard domain; use dns-01")
		}
		issued, err = acmeClient.EnsureCertificate(ctx, norm[0], false)
	default:
		return nil, fmt.Errorf("unsupported challenge %q", ch)
	}
	if err != nil {
		return nil, err
	}
	resp := map[string]any{"certificate": issued}
	if sn := argString(args, "site"); sn != "" {
		mgr, _, merr := newSiteManager(b.cfg)
		if merr != nil {
			return nil, merr
		}
		attached, aerr := mgr.AttachSSL(ctx, sn, issued.CertPath, issued.KeyPath)
		if aerr != nil {
			return nil, aerr
		}
		resp["site"] = attached
	}
	return resp, nil
}

func directPreflightIssueCert(acmeClient *acme.Client, vault *acme.Vault, certID string, norm []string, ch, providerID string) (any, error) {
	if ch != acme.ChallengeHTTP01 && ch != acme.ChallengeDNS01 {
		return nil, fmt.Errorf("unsupported challenge %q", ch)
	}
	if ch == acme.ChallengeHTTP01 && (len(norm) > 1 || hasWildcard(norm)) {
		return nil, errors.New("http-01 supports a single non-wildcard domain; use dns-01")
	}
	out := map[string]any{
		"mode":      "preflight_only",
		"dry_run":   true,
		"cert_id":   certID,
		"domains":   norm,
		"challenge": ch,
	}
	if ch == acme.ChallengeDNS01 {
		if providerID == "" {
			return nil, errors.New("dns_provider_id is required for dns-01")
		}
		view, err := vault.Get(providerID)
		if err != nil {
			return nil, err
		}
		out["provider"] = view
	}
	needsRenew, notAfter := acmeClient.NeedsRenewalDomains(certID, norm, time.Now().UTC())
	out["needs_renewal"] = needsRenew
	if !notAfter.IsZero() {
		out["current_not_after"] = notAfter.UTC().Format(time.RFC3339)
	}
	return out, nil
}

func (b *directMCPBackend) UpdateDefense(_ context.Context, args map[string]any) (any, error) {
	siteName := argString(args, "site")
	pol, err := parseDefensePolicyArgs(args)
	if err != nil {
		return nil, err
	}
	if argBool(args, "dry_run") {
		return map[string]any{
			"dry_run": true,
			"site":    siteName,
			"preview": defense.RenderManagedBlock(pol),
		}, nil
	}
	mgr, err := newReadOnlySiteManager(b.cfg)
	if err != nil {
		return nil, err
	}
	st, err := mgr.Get(siteName)
	if err != nil {
		return nil, err
	}
	var merged string
	err = b.st.LockFile("htaccess.lock", func() error {
		cur := ""
		if curBytes, rerr := site.ReadConfinedFile(st.DocRoot, ".htaccess", site.MaxHtaccessBytes); rerr == nil {
			cur = string(curBytes)
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return rerr
		}
		var merr error
		merged, merr = defense.MergeManagedBlockStrict(cur, pol)
		if merr != nil {
			return merr
		}
		return site.WriteConfinedHtaccess(st.DocRoot, ".htaccess", []byte(merged))
	})
	if err != nil {
		return nil, err
	}
	epoch, epochErr := shm.BumpPolicyEpoch(b.cfg.MetricsSHMPath)
	out := map[string]any{
		"ok":           true,
		"site":         siteName,
		"preview":      defense.RenderManagedBlock(pol),
		"policy_epoch": epoch,
	}
	if epochErr != nil {
		out["epoch_warning"] = epochErr.Error()
	}
	return out, nil
}

func (b *directMCPBackend) OpenAPISpec(_ context.Context) ([]byte, error) {
	return openapi.MarshalJSON(version, server.DefaultRouteDescriptors())
}

func (b *directMCPBackend) RTReport(_ context.Context) (any, error) {
	return nil, errors.New("litehttpd_rtreport requires API mode (--uds or --url) connected to a running litehttpd-admin daemon")
}

func (b *directMCPBackend) HealthStatus(_ context.Context) (any, error) {
	return nil, errors.New("litehttpd_health_status requires API mode (--uds or --url) connected to a running litehttpd-admin daemon")
}

func (b *directMCPBackend) ListSnapshots(_ context.Context) (any, error) {
	metas, err := b.st.ListSnapshots()
	if err != nil {
		return nil, err
	}
	return map[string]any{"snapshots": metas}, nil
}

func (b *directMCPBackend) DiffSnapshot(ctx context.Context, args map[string]any) (any, error) {
	id := argString(args, "id")
	snap, err := b.st.LoadSnapshot(id)
	if err != nil {
		return nil, err
	}
	target, cerr := confineDirectOLSConfPath(b.cfg.OLSRoot, snap.Meta.TargetPath)
	if cerr != nil {
		return nil, cerr
	}
	cur, _, rerr := store.ReadRegularBounded(target, store.MaxSnapshotBytes)
	if rerr != nil {
		return nil, rerr
	}
	return diff.UnifiedContext(ctx, target+"@"+id, target, string(snap.Content), string(cur), diff.Options{}), nil
}

func (b *directMCPBackend) ListAlerts(_ context.Context) (any, error) {
	return nil, errors.New("litehttpd_list_alerts requires API mode (--uds or --url) connected to a running litehttpd-admin daemon")
}

func confineDirectOLSConfPath(olsRoot, targetPath string) (string, error) {
	if !filepath.IsAbs(olsRoot) || !filepath.IsAbs(targetPath) || strings.ContainsRune(targetPath, 0) {
		return "", errors.New("snapshot target path must be absolute")
	}
	confRoot := filepath.Join(filepath.Clean(olsRoot), "conf")
	cleanTarget := filepath.Clean(targetPath)
	rel, err := filepath.Rel(confRoot, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", errors.New("snapshot target path is outside allowed OLS conf directory")
	}
	if realRoot, rerr := filepath.EvalSymlinks(confRoot); rerr == nil {
		if realTarget, terr := filepath.EvalSymlinks(cleanTarget); terr == nil {
			rrel, relErr := filepath.Rel(realRoot, realTarget)
			if relErr != nil || rrel == "." || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
				return "", errors.New("snapshot target path escapes allowed OLS conf directory via symlink")
			}
		}
	}
	return cleanTarget, nil
}

func parseMCPRoutes(args map[string]any) ([]site.Route, error) {
	raw, exists := args["routes"]
	if !exists || raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var routes []site.Route
	if err := json.Unmarshal(data, &routes); err != nil {
		return nil, fmt.Errorf("invalid routes: %w", err)
	}
	return routes, nil
}

func previewProxyArgs(args map[string]any) (any, error) {
	domain := strings.ToLower(argString(args, "domain"))
	if err := config.ValidateDomain(domain); err != nil {
		return nil, err
	}
	be, err := site.ParseTarget(argString(args, "upstream"))
	if err != nil {
		return nil, err
	}
	prof := argString(args, "profile")
	if prof == "" {
		prof = site.ProfileWebApp
	}
	if _, perr := site.ValidateProfile(prof); perr != nil {
		return nil, perr
	}
	out := map[string]any{
		"dry_run":  true,
		"name":     argString(args, "name"),
		"domain":   domain,
		"upstream": site.FormatBackendURL(be),
		"profile":  prof,
	}
	if sp := argString(args, "strip_prefix"); sp != "" {
		out["strip_prefix"] = sp
	}
	if routes, ok := args["routes"]; ok && routes != nil {
		out["routes"] = routes
	}
	return out, nil
}

func parseDefensePolicyArgs(args map[string]any) (defense.SitePolicy, error) {
	if rawPol, ok := args["policy"]; ok && rawPol != nil {
		data, err := json.Marshal(rawPol)
		if err != nil {
			return defense.SitePolicy{}, err
		}
		var pol defense.SitePolicy
		if err := json.Unmarshal(data, &pol); err != nil {
			return defense.SitePolicy{}, err
		}
		return pol, nil
	}
	if presetName := argString(args, "preset"); presetName != "" {
		pol, ok := defense.Preset(presetName)
		if !ok {
			return defense.SitePolicy{}, fmt.Errorf("unknown defense preset: %s", presetName)
		}
		return pol, nil
	}
	return defense.SitePolicy{}, errors.New("policy or preset is required")
}

func argString(args map[string]any, key string) string {
	v, ok := args[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func argBool(args map[string]any, key string) bool {
	v, ok := args[key].(bool)
	return ok && v
}

func argInt(args map[string]any, key string) int {
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, err := v.Int64()
		if err == nil {
			return int(n)
		}
	}
	return 0
}

func argStringSlice(args map[string]any, key string) []string {
	arr, ok := args[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, sok := item.(string); sok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}
