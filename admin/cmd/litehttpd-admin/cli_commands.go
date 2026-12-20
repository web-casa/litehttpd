package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/alerts"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/server"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

type exitCodeError struct {
	code int
	msg  string
}

func (e exitCodeError) Error() string { return e.msg }

var testTxProbeFn func() error

func newSiteManager(cfg config.Config) (*site.Manager, *store.Store, error) {
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return nil, nil, err
	}
	runner := cli.NewRunner(cfg.OLSRoot)
	tx := &olsconf.Transaction{
		Store:      st,
		CLI:        runner,
		OLSRoot:    cfg.OLSRoot,
		ErrorLog:   cfg.OLSErrorLogPath(),
		MetricsSHM: cfg.MetricsSHMPath,
	}
	if cfg.OLSRoot != "" {
		tx.AllowedRoots = []string{filepath.Join(cfg.OLSRoot, "conf")}
	}
	if testTxProbeFn != nil {
		fn := testTxProbeFn
		tx.ProbeFn = func(context.Context) error { return fn() }
	}
	return &site.Manager{
		Store: st,
		Cfg:   cfg,
		Tx:    tx,
	}, st, nil
}

func newReadOnlySiteManager(cfg config.Config) (*site.Manager, error) {
	if !filepath.IsAbs(cfg.StateDir) {
		return nil, fmt.Errorf("state dir must be absolute: %s", cfg.StateDir)
	}
	st := store.OpenReadOnly(cfg.StateDir)
	return &site.Manager{
		Store: st,
		Cfg:   cfg,
	}, nil
}

// reorderFlags moves --flag / --flag value arguments ahead of positional args
// so Go's stdlib flag.FlagSet accepts flags before OR after positional arguments.
// Space-separated boolean values (e.g. --dry-run false) are normalized to
// --dry-run=false so they are never silently treated as positional arguments.
func reorderFlags(args []string, boolFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	pos := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			pos = append(pos, tok)
			continue
		}
		name := strings.TrimLeft(tok, "-")
		if !strings.Contains(name, "=") && boolFlags[name] {
			if i+1 < len(args) && (strings.EqualFold(args[i+1], "true") || strings.EqualFold(args[i+1], "false")) {
				flags = append(flags, tok+"="+strings.ToLower(args[i+1]))
				i++
				continue
			}
			flags = append(flags, tok)
			continue
		}
		flags = append(flags, tok)
		if strings.Contains(name, "=") {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, pos...)
}

func rejectSpaceSeparatedBoolFlags(args []string, boolFlags map[string]bool) error {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return nil
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		name := strings.TrimLeft(tok, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if boolFlags[name] {
			if i+1 < len(args) && (strings.EqualFold(args[i+1], "true") || strings.EqualFold(args[i+1], "false")) {
				return fmt.Errorf("boolean flag %s does not accept a separate value %q (use %s=%s)", tok, args[i+1], tok, strings.ToLower(args[i+1]))
			}
			continue
		}
		i++
	}
	return nil
}

func writeJSONOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func cmdProxy(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: litehttpd-admin proxy <add|list|test> [options]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "add":
		return cmdProxyAdd(rest, out)
	case "list":
		return cmdProxyList(rest, out)
	case "test":
		return cmdProxyTest(rest, out)
	default:
		return fmt.Errorf("unknown proxy subcommand %q (expected add, list, or test)", sub)
	}
}

func cmdProxyAdd(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"streaming": true, "dry-run": true, "json": true})
	fs := flag.NewFlagSet("proxy add", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	profile := fs.String("profile", site.ProfileWebApp, "application profile (webapp|api|nextjs|ai-chat|ai-inference|websocket|mcp)")
	httpsMode := fs.String("https", "off", "HTTPS mode (auto|off)")
	streaming := fs.Bool("streaming", false, "enable SSE streaming mode (respBuffer=0)")
	dryRun := fs.Bool("dry-run", false, "validate and preview without writing config")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: litehttpd-admin proxy add <domain> <target> [--profile ...] [--https auto|off] [--streaming] [--dry-run] [--json]")
	}
	domain := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	target := strings.TrimSpace(fs.Arg(1))
	if err := config.ValidateDomain(domain); err != nil {
		return err
	}
	be, err := site.ParseTarget(target)
	if err != nil {
		return err
	}
	prof, err := site.ValidateProfile(*profile)
	if err != nil {
		return err
	}
	httpsVal := strings.ToLower(strings.TrimSpace(*httpsMode))
	if httpsVal != "auto" && httpsVal != "off" {
		return fmt.Errorf("invalid --https value %q (expected auto or off)", *httpsMode)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *dryRun {
		preview := site.Site{
			Name:          site.NormalizeDomainSlug(domain),
			Domain:        domain,
			Domains:       []string{domain},
			Template:      site.TemplateProxy,
			Profile:       prof,
			ManagedState:  site.ManagedStateManaged,
			Enabled:       true,
			StreamingMode: *streaming,
			Upstreams:     []site.Upstream{{Name: "proxy_" + site.NormalizeDomainSlug(domain), Backends: []site.Backend{be}}},
			Routes:        []site.Route{{ID: "root", MatchType: "prefix", Path: "/", Action: "proxy", Upstream: "proxy_" + site.NormalizeDomainSlug(domain)}},
		}
		warnings := site.ApplyProfileDefaults(&preview)
		if *asJSON {
			return writeJSONOut(out, map[string]any{
				"dry_run":  true,
				"site":     preview,
				"https":    httpsVal,
				"warnings": warnings,
			})
		}
		if _, werr := fmt.Fprintf(out, "DRY-RUN proxy %s -> %s (profile=%s, streaming=%v, https=%s)\n", preview.Domain, site.FormatBackendURL(be), preview.Profile, preview.StreamingMode, httpsVal); werr != nil {
			return werr
		}
		for _, w := range warnings {
			if _, werr := fmt.Fprintf(out, "warning: %s\n", w); werr != nil {
				return werr
			}
		}
		return nil
	}

	mgr, st, err := newSiteManager(cfg)
	if err != nil {
		return err
	}
	var streamingPtr *bool
	if *streaming {
		v := true
		streamingPtr = &v
	}
	created, warnings, err := mgr.CreateQuickProxy(context.Background(), site.QuickProxyRequest{
		Domain:        domain,
		Target:        target,
		Profile:       prof,
		StreamingMode: streamingPtr,
		AutoSSL:       httpsVal == "auto",
	})
	if err != nil {
		return err
	}

	var certErr string
	if httpsVal == "auto" {
		filtered := warnings[:0]
		for _, w := range warnings {
			if strings.Contains(w, "auto_ssl is not executed automatically") {
				continue
			}
			filtered = append(filtered, w)
		}
		warnings = filtered
		dirURL := cfg.ACMEDirectoryURL
		if dirURL == "" {
			if cfg.ACMEStaging {
				dirURL = acme.StagingDirectoryURL
			} else {
				dirURL = acme.ProductionDirectoryURL
			}
		}
		acmeClient := acme.NewClient(st, cfg.ACMEChallengeDir(), dirURL, cfg.ACMEEmail)
		ic, ierr := acmeClient.EnsureCertificate(context.Background(), created.Domain, false)
		if ierr != nil {
			certErr = ierr.Error()
			warnings = append(warnings, "auto-SSL failed: "+certErr)
		} else if attached, aerr := mgr.AttachSSL(context.Background(), created.Name, ic.CertPath, ic.KeyPath); aerr != nil {
			certErr = aerr.Error()
			warnings = append(warnings, "attach SSL failed: "+certErr)
		} else {
			created = attached
		}
	}

	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"site":      created,
			"warnings":  warnings,
			"ssl_error": certErr,
		})
	}
	if _, werr := fmt.Fprintf(out, "Created proxy %s (%s -> %s, profile=%s, ssl=%v)\n", created.Name, created.Domain, site.FormatBackendURL(be), created.Profile, created.SSLEnabled); werr != nil {
		return werr
	}
	for _, w := range warnings {
		if _, werr := fmt.Fprintf(out, "warning: %s\n", w); werr != nil {
			return werr
		}
	}
	return nil
}

func cmdProxyList(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("proxy list", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	mgr, err := newReadOnlySiteManager(cfg)
	if err != nil {
		return err
	}
	sites, err := mgr.ListSites()
	if err != nil {
		return err
	}
	proxies := make([]site.Site, 0)
	for _, s := range sites {
		if s.Template == site.TemplateProxy || len(s.Upstreams) > 0 {
			proxies = append(proxies, s)
		}
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{"proxies": proxies})
	}
	if len(proxies) == 0 {
		_, err = fmt.Fprintln(out, "No reverse proxies configured.")
		return err
	}
	for _, p := range proxies {
		target := "-"
		if len(p.Upstreams) > 0 && len(p.Upstreams[0].Backends) > 0 {
			target = site.FormatBackendURL(p.Upstreams[0].Backends[0])
		} else if p.UpstreamPort > 0 {
			target = fmt.Sprintf("http://127.0.0.1:%d", p.UpstreamPort)
		}
		if _, werr := fmt.Fprintf(out, "%-20s %-28s %-14s %-10s %s\n", p.Name, p.Domain, p.Profile, p.ManagedState, target); werr != nil {
			return werr
		}
	}
	return nil
}

func resolveProxyTestTarget(cfg config.Config, input string) string {
	if strings.Contains(input, "://") || strings.Contains(input, ":") {
		return input
	}
	mgr, merr := newReadOnlySiteManager(cfg)
	if merr != nil {
		return input
	}
	sites, lerr := mgr.ListSites()
	if lerr != nil {
		return input
	}
	for _, s := range sites {
		if !strings.EqualFold(s.Name, input) && !strings.EqualFold(s.Domain, input) {
			continue
		}
		if len(s.Upstreams) > 0 && len(s.Upstreams[0].Backends) > 0 {
			return site.FormatBackendURL(s.Upstreams[0].Backends[0])
		}
		if s.UpstreamPort > 0 {
			return fmt.Sprintf("http://127.0.0.1:%d", s.UpstreamPort)
		}
		break
	}
	return input
}

func emitTestResult(out io.Writer, asJSON bool, payload any, textLine string, ok bool) error {
	if asJSON {
		if err := writeJSONOut(out, payload); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(out, textLine); err != nil {
		return err
	}
	if !ok {
		return exitCodeError{code: 1}
	}
	return nil
}

func cmdProxyTest(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"sse": true, "ws": true, "json": true})
	fs := flag.NewFlagSet("proxy test", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	sse := fs.Bool("sse", false, "run SSE streaming buffer test")
	ws := fs.Bool("ws", false, "run RFC 6455 WebSocket upgrade test")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: litehttpd-admin proxy test <domain-or-target> [--sse] [--ws] [--json]")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	target := resolveProxyTestTarget(cfg, strings.TrimSpace(fs.Arg(0)))
	ctx := context.Background()

	if *ws {
		wsURL := target
		if !strings.Contains(wsURL, "://") {
			wsURL = "ws://" + wsURL + "/"
		}
		res := diag.TestWebSocket(ctx, wsURL)
		line := fmt.Sprintf("WS %s: accepted=%v status=%d (%s)", res.Target, res.Accepted, res.StatusCode, res.DiagnosisEN)
		return emitTestResult(out, *asJSON, res, line, res.Accepted)
	}
	if *sse {
		sseURL := target
		if !strings.Contains(sseURL, "://") {
			sseURL = "http://" + sseURL + "/"
		}
		res := diag.TestSSEStreaming(ctx, sseURL, 5*time.Second)
		line := fmt.Sprintf("SSE %s: healthy=%v status=%d buffered=%v events=%d (%s)", res.Target, res.Healthy, res.StatusCode, res.Buffered, len(res.EventTimesMs), res.DiagnosisEN)
		return emitTestResult(out, *asJSON, res, line, res.Healthy)
	}
	res := diag.ProbeUpstream(ctx, target)
	line := fmt.Sprintf("Probe %s: healthy=%v reachable=%v dial=%dms status=%d (%s)", res.Target, res.Healthy, res.Reachable, res.DialMs, res.StatusCode, res.DiagnosisEN)
	return emitTestResult(out, *asJSON, res, line, res.Healthy)
}

func cmdSites(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: litehttpd-admin sites list [--config ...] [--json]")
	}
	reordered := reorderFlags(args[1:], map[string]bool{"json": true})
	fs := flag.NewFlagSet("sites list", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	mgr, err := newReadOnlySiteManager(cfg)
	if err != nil {
		return err
	}
	sites, err := mgr.ListSites()
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{"sites": sites})
	}
	if len(sites) == 0 {
		_, err = fmt.Fprintln(out, "No sites configured.")
		return err
	}
	for _, s := range sites {
		if _, werr := fmt.Fprintf(out, "%-20s %-28s %-12s %-10s ssl=%v\n", s.Name, s.Domain, s.Profile, s.ManagedState, s.SSLEnabled); werr != nil {
			return werr
		}
	}
	return nil
}

// DoctorReport aggregates system, OLS, SHM, firewalld, certificate, and port checks.
type DoctorReport struct {
	Healthy      bool                      `json:"healthy"`
	OLSSyntax    DoctorCheck               `json:"ols_syntax"`
	Capabilities discover.Capabilities     `json:"capabilities"`
	SHM          DoctorCheck               `json:"shm"`
	Firewalld    DoctorCheck               `json:"firewalld"`
	Certificates []site.CertificateInfo    `json:"certificates"`
	CertWarnings []string                  `json:"cert_warnings,omitempty"`
	Ports        []discover.DiscoveredPort `json:"ports"`
	BlockingErrs []string                  `json:"blocking_errors,omitempty"`
}

// DoctorCheck records the status of a single diagnostic probe.
type DoctorCheck struct {
	OK      bool   `json:"ok"`
	Status  string `json:"status"` // "ok" | "warn" | "error"
	Message string `json:"message"`
}

func cmdDoctor(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	rep := buildDoctorReport(context.Background(), cfg)
	if *asJSON {
		if err := writeJSONOut(out, rep); err != nil {
			return err
		}
	} else {
		if err := printDoctorReport(out, rep); err != nil {
			return err
		}
	}
	if !rep.Healthy {
		return exitCodeError{code: 1}
	}
	return nil
}

func buildDoctorReport(ctx context.Context, cfg config.Config) DoctorReport {
	rep := DoctorReport{Healthy: true}
	runner := cli.NewRunner(cfg.OLSRoot)

	// 1. OLS syntax check (-t).
	testRes, terr := runner.TestOLSConfig(ctx)
	switch {
	case terr != nil && (errors.Is(terr, os.ErrNotExist) || strings.Contains(terr.Error(), "not found")):
		rep.OLSSyntax = DoctorCheck{OK: true, Status: "warn", Message: "openlitespeed binary not found: " + terr.Error()}
	case terr != nil:
		rep.OLSSyntax = DoctorCheck{OK: false, Status: "error", Message: terr.Error()}
		rep.BlockingErrs = append(rep.BlockingErrs, "OLS syntax check failed: "+terr.Error())
	case !testRes.OK:
		msg := strings.Join(testRes.Errors, "; ")
		rep.OLSSyntax = DoctorCheck{OK: false, Status: "error", Message: msg}
		rep.BlockingErrs = append(rep.BlockingErrs, "OLS syntax error: "+msg)
	default:
		rep.OLSSyntax = DoctorCheck{OK: true, Status: "ok", Message: fmt.Sprintf("exit=%d warnings=%d", testRes.ExitCode, len(testRes.Warnings))}
	}

	// 2. Capabilities.
	rep.Capabilities = discover.DetectCapabilities(discover.CapabilityProbeOpts{
		OLSRoot:       cfg.OLSRoot,
		FirewalldSock: cfg.FirewalldSock,
		SHMPath:       cfg.MetricsSHMPath,
	})

	// 3. SHM metrics.
	if m, merr := shm.ReadMetrics(cfg.MetricsSHMPath); merr != nil {
		rep.SHM = DoctorCheck{OK: true, Status: "warn", Message: "unavailable: " + merr.Error()}
	} else {
		rep.SHM = DoctorCheck{OK: true, Status: "ok", Message: fmt.Sprintf("gen=%d cl9=%v policy_epoch=%d", m.Generation, m.HasCL9, m.PolicyEpoch)}
	}

	// 4. Firewalld socket.
	fwClient := firewalld.NewClient(cfg.FirewalldSock)
	if fwStat, ferr := fwClient.Aggregate(ctx); ferr != nil {
		rep.Firewalld = DoctorCheck{OK: true, Status: "warn", Message: "unavailable: " + ferr.Error()}
	} else {
		rep.Firewalld = DoctorCheck{OK: true, Status: "ok", Message: fmt.Sprintf("backend=%s active=%d", fwStat.Backend, fwStat.ActiveCount)}
	}

	// 5. Certificates & listening ports.
	var published map[int]string
	if mgr, merr := newReadOnlySiteManager(cfg); merr != nil {
		rep.BlockingErrs = append(rep.BlockingErrs, "site manager unavailable: "+merr.Error())
	} else {
		published = mgr.ListPublishedPorts()
		if certs, cerr := mgr.ListCertificates(ctx); cerr != nil {
			msg := "certificate inspection failed: " + cerr.Error()
			rep.CertWarnings = append(rep.CertWarnings, msg)
			rep.BlockingErrs = append(rep.BlockingErrs, msg)
		} else {
			rep.Certificates = certs
			for _, ci := range certs {
				switch {
				case ci.Error != "":
					rep.CertWarnings = append(rep.CertWarnings, fmt.Sprintf("%s (%s): %s", ci.Scope, ci.CertPath, ci.Error))
					rep.BlockingErrs = append(rep.BlockingErrs, fmt.Sprintf("certificate unreadable or invalid for %s (%s): %s", ci.Scope, ci.CertPath, ci.Error))
				case !ci.Valid:
					rep.CertWarnings = append(rep.CertWarnings, fmt.Sprintf("%s (%s): certificate expired or not yet valid", ci.Scope, ci.Domain))
					rep.BlockingErrs = append(rep.BlockingErrs, fmt.Sprintf("certificate invalid for %s (%s)", ci.Scope, ci.Domain))
				case ci.DaysRemaining < 30:
					rep.CertWarnings = append(rep.CertWarnings, fmt.Sprintf("%s (%s): expires in %d day(s)", ci.Scope, ci.Domain, ci.DaysRemaining))
				}
			}
		}
	}
	if rep.Certificates == nil {
		rep.Certificates = []site.CertificateInfo{}
	}
	if ports, perr := discover.DiscoverPorts(ctx, published); perr != nil {
		rep.BlockingErrs = append(rep.BlockingErrs, "port discovery failed: "+perr.Error())
	} else {
		rep.Ports = ports
	}
	if rep.Ports == nil {
		rep.Ports = []discover.DiscoveredPort{}
	}
	rep.Healthy = len(rep.BlockingErrs) == 0
	return rep
}

func printDoctorReport(out io.Writer, rep DoctorReport) error {
	lines := make([]string, 0, 7+len(rep.CertWarnings)+len(rep.BlockingErrs))
	lines = append(lines,
		fmt.Sprintf("Healthy:       %v", rep.Healthy),
		fmt.Sprintf("Engine:        %s (version=%s)", rep.Capabilities.Engine, rep.Capabilities.OLSVersion),
		fmt.Sprintf("OLS Syntax:    [%s] %s", rep.OLSSyntax.Status, rep.OLSSyntax.Message),
		fmt.Sprintf("SHM Metrics:   [%s] %s", rep.SHM.Status, rep.SHM.Message),
		fmt.Sprintf("Firewalld:     [%s] %s", rep.Firewalld.Status, rep.Firewalld.Message),
		fmt.Sprintf("Certificates:  %d inspected, %d warning(s)", len(rep.Certificates), len(rep.CertWarnings)),
		fmt.Sprintf("Listening:     %d port(s)", len(rep.Ports)),
	)
	for _, w := range rep.CertWarnings {
		lines = append(lines, "  cert-warning: "+w)
	}
	for _, e := range rep.BlockingErrs {
		lines = append(lines, "  error: "+e)
	}
	_, err := fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

func newACMEClientWithVault(cfg config.Config, st *store.Store) (*acme.Client, *acme.Vault) {
	dirURL := cfg.ACMEDirectoryURL
	if dirURL == "" {
		if cfg.ACMEStaging {
			dirURL = acme.StagingDirectoryURL
		} else {
			dirURL = acme.ProductionDirectoryURL
		}
	}
	client := acme.NewClient(st, cfg.ACMEChallengeDir(), dirURL, cfg.ACMEEmail)
	vault := acme.NewVault(st)
	client.Vault = vault
	return client, vault
}

func splitCommaList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func hasWildcard(domains []string) bool {
	for _, d := range domains {
		if strings.HasPrefix(strings.TrimSpace(d), "*.") {
			return true
		}
	}
	return false
}

func parseTTLDur(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "D") {
		daysStr := strings.TrimSpace(s[:len(s)-1])
		days, err := strconv.Atoi(daysStr)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid --ttl value %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	dur, err := time.ParseDuration(s)
	if err != nil || dur < 0 {
		return 0, fmt.Errorf("invalid --ttl value %q", raw)
	}
	return dur, nil
}

func resolveSiteLocalHTTPSAddrFromCfg(cfg config.Config, siteName, domain string) string {
	data, _, _, err := olsconf.ReadConfigWithETag(cfg.OLSConfigPath())
	if err != nil {
		return "127.0.0.1:443"
	}
	doc, perr := olsconf.Parse(string(data))
	if perr != nil {
		return "127.0.0.1:443"
	}
	listeners := doc.ListListenerConfigs()
	domLower := strings.ToLower(strings.TrimSpace(domain))
	fallback := ""
	for _, lc := range listeners {
		if lc.Secure != "1" {
			continue
		}
		ep := listenerAddrToLoopback(lc.Address)
		if ep == "" {
			continue
		}
		for _, mp := range lc.Maps {
			if siteName != "" && strings.EqualFold(mp.VHost, siteName) {
				return ep
			}
			for _, d := range strings.FieldsFunc(mp.Domains, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				dl := strings.ToLower(strings.TrimSpace(d))
				if domLower != "" && dl == domLower {
					return ep
				}
				if dl == "*" && fallback == "" {
					fallback = ep
				}
			}
		}
	}
	if fallback != "" {
		return fallback
	}
	return "127.0.0.1:443"
}

func listenerAddrToLoopback(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	port := olsconf.ParsePort(raw)
	if port <= 0 || port > 65535 {
		return ""
	}
	host := raw
	if idx := strings.LastIndexByte(raw, ':'); idx >= 0 {
		host = strings.TrimSpace(raw[:idx])
	}
	host = strings.Trim(host, "[]")
	switch strings.ToUpper(host) {
	case "", "*", "0.0.0.0", "ANY", "127.0.0.1", "LOCALHOST":
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	case "::", "::1":
		return net.JoinHostPort("::1", strconv.Itoa(port))
	default:
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
}

func cmdCert(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: litehttpd-admin cert <issue|audit> [options]")
	}
	switch args[0] {
	case "issue":
		return cmdCertIssue(args[1:], out)
	case "audit":
		return cmdCertAudit(args[1:], out)
	default:
		return fmt.Errorf("unknown cert subcommand %q (expected issue or audit)", args[0])
	}
}

func cmdCertIssue(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"force": true, "json": true})
	fs := flag.NewFlagSet("cert issue", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	challenge := fs.String("challenge", "", "challenge type (http-01|dns-01)")
	providerID := fs.String("dns-provider", "", "DNS provider ID (required for dns-01)")
	siteName := fs.String("site", "", "optional site name to attach issued certificate")
	force := fs.Bool("force", false, "force renewal even if certificate is still valid")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: litehttpd-admin cert issue <domain[,domain2]> [--config ...] [--challenge http-01|dns-01] [--dns-provider <id>] [--site <name>] [--force] [--json]")
	}
	domains := splitCommaList(fs.Arg(0))
	if len(domains) == 0 {
		return errors.New("at least one domain is required")
	}
	ch := strings.ToLower(strings.TrimSpace(*challenge))
	if ch == "" {
		if strings.TrimSpace(*providerID) != "" || hasWildcard(domains) || len(domains) > 1 {
			ch = acme.ChallengeDNS01
		} else {
			ch = acme.ChallengeHTTP01
		}
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	mgr, st, err := newSiteManager(cfg)
	if err != nil {
		return err
	}
	acmeClient, vault := newACMEClientWithVault(cfg, st)
	ctx := context.Background()

	var issued acme.IssuedCert
	switch ch {
	case acme.ChallengeDNS01:
		pid := strings.TrimSpace(*providerID)
		if pid == "" {
			return errors.New("--dns-provider is required for dns-01 challenge")
		}
		prov, _, perr := vault.ResolveProvider(pid)
		if perr != nil {
			return perr
		}
		issued, err = acmeClient.IssueDNS01(ctx, domains, pid, prov, *force)
	case acme.ChallengeHTTP01:
		if len(domains) > 1 || hasWildcard(domains) {
			return errors.New("http-01 supports a single non-wildcard domain; use --challenge dns-01")
		}
		issued, err = acmeClient.EnsureCertificate(ctx, domains[0], *force)
	default:
		return fmt.Errorf("unsupported challenge %q (expected http-01 or dns-01)", ch)
	}
	if err != nil {
		return err
	}
	resp := map[string]any{"certificate": issued}
	if sn := strings.TrimSpace(*siteName); sn != "" {
		attached, aerr := mgr.AttachSSL(ctx, sn, issued.CertPath, issued.KeyPath)
		if aerr != nil {
			return aerr
		}
		resp["site"] = attached
	}
	if *asJSON {
		return writeJSONOut(out, resp)
	}
	_, werr := fmt.Fprintf(out, "Issued cert %s (challenge=%s, reused=%v, cert=%s)\n", issued.CertID, issued.Challenge, issued.Reused, issued.CertPath)
	return werr
}

func cmdCertAudit(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"skip-public": true, "probe-pqc": true, "check-hsts": true, "json": true})
	fs := flag.NewFlagSet("cert audit", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	siteName := fs.String("site", "", "optional site name to load domain/cert/listener defaults")
	localAddr := fs.String("local-addr", "", "override local OLS endpoint (host:port)")
	skipPublic := fs.Bool("skip-public", false, "skip public DNS endpoint probe")
	probePQC := fs.Bool("probe-pqc", true, "probe post-quantum key exchange support")
	checkHSTS := fs.Bool("check-hsts", false, "perform HEAD HSTS check on valid public cert")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}

	req := diag.AuditTLSRequest{
		LocalAddr:  strings.TrimSpace(*localAddr),
		SkipPublic: *skipPublic,
		ProbePQC:   *probePQC,
		CheckHSTS:  *checkHSTS,
	}
	if fs.NArg() > 0 {
		req.Domain = strings.TrimSpace(fs.Arg(0))
	}
	if sn := strings.TrimSpace(*siteName); sn != "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		mgr, err := newReadOnlySiteManager(cfg)
		if err != nil {
			return err
		}
		det, derr := mgr.GetSiteDetail(context.Background(), sn)
		if derr != nil {
			return derr
		}
		if req.Domain == "" {
			req.Domain = det.Site.Domain
		}
		if req.CertPath == "" {
			if det.Site.CertPath != "" {
				req.CertPath = det.Site.CertPath
			} else if det.Detail.SSL.CertFile != "" {
				req.CertPath = det.Detail.SSL.CertFile
			}
		}
		if req.LocalAddr == "" {
			req.LocalAddr = resolveSiteLocalHTTPSAddrFromCfg(cfg, sn, req.Domain)
		}
	}
	if req.Domain == "" {
		return errors.New("usage: litehttpd-admin cert audit [<domain>] [--site <name>] [--local-addr <host:port>] [--skip-public] [--probe-pqc] [--check-hsts] [--json]")
	}
	rep := diag.AuditTLS(context.Background(), req)
	if *asJSON {
		if err := writeJSONOut(out, rep); err != nil {
			return err
		}
	} else {
		line := fmt.Sprintf("TLS Audit %s (sni=%s): status=%s local_pqc=%s public_pqc=%s\n%s",
			rep.Domain, rep.SNI, rep.Status, rep.Local.PQCSupport, rep.Public.PQCSupport, rep.DiagnosisEN)
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	if rep.Status == "error" {
		return exitCodeError{code: 1}
	}
	return nil
}

func cmdToken(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: litehttpd-admin token <create|list|revoke> [options]")
	}
	switch args[0] {
	case "create":
		return cmdTokenCreate(args[1:], out)
	case "list":
		return cmdTokenList(args[1:], out)
	case "revoke":
		return cmdTokenRevoke(args[1:], out)
	default:
		return fmt.Errorf("unknown token subcommand %q (expected create, list, or revoke)", args[0])
	}
}

func cmdTokenCreate(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	name := fs.String("name", "", "human-readable token name")
	scopesRaw := fs.String("scopes", "", "comma-separated scopes (read,diag:read,proxy:write,cert:write,defense:write,admin)")
	ttlRaw := fs.String("ttl", "90d", "token lifetime (e.g. 90d, 24h)")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	scopes := splitCommaList(*scopesRaw)
	ttl, err := parseTTLDur(*ttlRaw)
	if err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	view, issuedValue, err := authMgr.CreateAPIToken(*name, scopes, ttl)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"token":     view,
			"plaintext": issuedValue,
		})
	}
	_, werr := fmt.Fprintf(out, "ID:        %s\nName:      %s\nScopes:    %s\nExpiresAt: %s\nToken:     %s\nNote: Save this token now; it will not be shown again.\n",
		view.ID, view.Name, strings.Join(view.Scopes, ","), view.ExpiresAt, issuedValue)
	return werr
}

func cmdTokenList(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"json": true})
	fs := flag.NewFlagSet("token list", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	views, err := authMgr.ListAPITokens()
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONOut(out, map[string]any{
			"tokens":           views,
			"available_scopes": auth.AllScopes(),
		})
	}
	if len(views) == 0 {
		_, werr := fmt.Fprintln(out, "No API tokens configured.")
		return werr
	}
	for _, v := range views {
		status := "active"
		if v.Revoked {
			status = "revoked"
		}
		if _, werr := fmt.Fprintf(out, "%-10s %-20s %-28s %-8s %s\n", v.ID, v.Name, strings.Join(v.Scopes, ","), status, v.ExpiresAt); werr != nil {
			return werr
		}
	}
	return nil
}

func cmdTokenRevoke(args []string, out io.Writer) error {
	reordered := reorderFlags(args, nil)
	fs := flag.NewFlagSet("token revoke", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: litehttpd-admin token revoke <id> [--config ...]")
	}
	id := strings.TrimSpace(fs.Arg(0))
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	if err := authMgr.RevokeAPIToken(id); err != nil {
		return err
	}
	_, werr := fmt.Fprintf(out, "Revoked API token %s.\n", id)
	return werr
}

func cmdOpenAPI(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("openapi", flag.ContinueOnError)
	fs.SetOutput(out)
	outPath := fs.String("out", "", "write OpenAPI JSON to file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	routes := server.DefaultRouteDescriptors()
	data, err := openapi.MarshalJSON(version, routes)
	if err != nil {
		return err
	}
	if verr := openapi.ValidateParity(data, routes); verr != nil {
		return verr
	}
	if target := strings.TrimSpace(*outPath); target != "" {
		if werr := store.AtomicWrite(target, data, 0o644); werr != nil {
			return werr
		}
		_, werr := fmt.Fprintf(out, "Wrote OpenAPI 3.1.0 spec to %s\n", target)
		return werr
	}
	_, err = out.Write(data)
	return err
}

func cmdConfig(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: litehttpd-admin config <export|import> [options]")
	}
	switch args[0] {
	case "export":
		return cmdConfigExport(args[1:], out)
	case "import":
		return cmdConfigImport(args[1:], out)
	default:
		return fmt.Errorf("unknown config subcommand %q (expected export or import)", args[0])
	}
}

func cmdConfigExport(args []string, out io.Writer) error {
	reordered := reorderFlags(args, nil)
	fs := flag.NewFlagSet("config export", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	outPath := fs.String("out", "", "write exported BundleV1 JSON to file instead of stdout")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	_, data, err := server.ExportConfigBundle(context.Background(), cfg, version)
	if err != nil {
		return err
	}
	if target := strings.TrimSpace(*outPath); target != "" {
		if werr := store.AtomicWrite(target, data, 0o600); werr != nil {
			return werr
		}
		_, werr := fmt.Fprintf(out, "Exported sanitized config bundle v1 to %s (%d bytes)\n", target, len(data))
		return werr
	}
	_, err = out.Write(data)
	return err
}

func cmdConfigImport(args []string, out io.Writer) error {
	reordered := reorderFlags(args, map[string]bool{"dry-run": true, "json": true})
	fs := flag.NewFlagSet("config import", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	filePath := fs.String("file", "", "path to BundleV1 JSON file")
	dryRun := fs.Bool("dry-run", false, "validate and preview without modifying state")
	credPolicy := fs.String("credential-policy", bundle.CredentialKeepExisting, "credential policy (keep_existing|require_reenter|clear)")
	overwriteRaw := fs.String("overwrite", "", "comma-separated existing site names authorized for overwrite")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	target := strings.TrimSpace(*filePath)
	if target == "" {
		return errors.New("usage: litehttpd-admin config import --file <path> [--config ...] [--dry-run] [--credential-policy keep_existing|require_reenter|clear] [--overwrite <site1,site2>] [--json]")
	}
	raw, _, err := store.ReadRegularBounded(target, bundle.MaxBundleBytes)
	if err != nil {
		return fmt.Errorf("read bundle %s: %w", target, err)
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	overwrite := splitCommaList(*overwriteRaw)
	ctx := context.Background()
	var signingKey []byte
	var st *store.Store
	if *dryRun {
		var kerr error
		signingKey, kerr = server.LoadBundleSigningKeyOrEphemeral(cfg.StateDir)
		if kerr != nil {
			return kerr
		}
	} else {
		var serr error
		st, serr = store.New(cfg.StateDir)
		if serr != nil {
			return serr
		}
		var kerr error
		signingKey, kerr = server.LoadOrCreateBundleSigningKey(st)
		if kerr != nil {
			return kerr
		}
	}
	preview, err := server.PreviewConfigBundle(ctx, cfg, raw, bundle.PreviewOptions{
		CredentialPolicy: *credPolicy,
		OverwriteSites:   overwrite,
		SigningKey:       signingKey,
	})
	if err != nil {
		return err
	}
	if *dryRun {
		if *asJSON {
			if werr := writeJSONOut(out, preview); werr != nil {
				return werr
			}
		} else {
			if _, werr := fmt.Fprintf(out, "DRY-RUN config import: can_apply=%v policy=%s conflicts=%v unauthorized=%v requires_reentry=%v\n%s\n",
				preview.CanApply, preview.CredentialPolicy, preview.Conflicts, preview.UnauthorizedConflicts, preview.RequiresCredentialReentry, preview.Diff.Summary); werr != nil {
				return werr
			}
		}
		if !preview.CanApply {
			return exitCodeError{code: 1}
		}
		return nil
	}
	if !preview.CanApply {
		return fmt.Errorf("config import blocked (unauthorized_conflicts=%v, requires_credential_reentry=%v)", preview.UnauthorizedConflicts, preview.RequiresCredentialReentry)
	}
	mgr, _, err := newSiteManager(cfg)
	if err != nil {
		return err
	}
	alertsEng := alerts.NewEngine(st, alerts.NewVault(st), nil)
	summary, err := server.ApplyConfigBundle(ctx, st, cfg, mgr.Tx, alertsEng, raw, bundle.ApplyOptions{
		CredentialPolicy: *credPolicy,
		OverwriteSites:   overwrite,
		PreviewToken:     preview.PreviewToken,
		SigningKey:       signingKey,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONOut(out, summary)
	}
	_, werr := fmt.Fprintf(out, "Applied config bundle v1: sites=%d access_lists=%d\n", summary.SitesApplied, summary.AccessListsApplied)
	return werr
}

func cmdPHP(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: litehttpd-admin php list [--config ...] [--json]")
	}
	reordered := reorderFlags(args[1:], map[string]bool{"json": true})
	fs := flag.NewFlagSet("php list", flag.ContinueOnError)
	fs.SetOutput(out)
	cfgPath := fs.String("config", "", "path to admin.json")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	inv, err := site.DetectPHPVersions(context.Background(), cfg.OLSRoot)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONOut(out, inv)
	}
	if _, werr := fmt.Fprintf(out, "OLS Root: %s\nVersions:\n", inv.OLSRoot); werr != nil {
		return werr
	}
	for _, v := range inv.Versions {
		state := "missing"
		if v.Installed {
			if v.Safe {
				state = "installed"
			} else {
				state = "unsafe"
			}
		}
		extra := v.ExactVersion
		if extra == "" && v.UnsafeReason != "" {
			extra = v.UnsafeReason
		} else if extra == "" && v.ProbeError != "" {
			extra = v.ProbeError
		}
		if _, werr := fmt.Fprintf(out, "  %-10s %-10s %-22s %s\n", v.Key, state, v.RelPath, extra); werr != nil {
			return werr
		}
	}
	if len(inv.Pools) > 0 {
		if _, werr := fmt.Fprintln(out, "Global LSAPI Pools:"); werr != nil {
			return werr
		}
		for _, p := range inv.Pools {
			if _, werr := fmt.Fprintf(out, "  %-16s %s (%s)\n", p.Name, p.Address, p.Path); werr != nil {
				return werr
			}
		}
	}
	return nil
}
