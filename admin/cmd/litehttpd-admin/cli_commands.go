package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

type exitCodeError struct {
	code int
	msg  string
}

func (e exitCodeError) Error() string { return e.msg }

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
		flags = append(flags, tok)
		name := strings.TrimLeft(tok, "-")
		if strings.Contains(name, "=") || boolFlags[name] {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return append(flags, pos...)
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
