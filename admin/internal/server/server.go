// Package server implements the standalone HTTPS & SO_PEERCRED-protected UDS
// HTTP server, REST/SSE APIs, security headers, and embedded SPA delivery.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	posixpath "path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/alerts"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/healthmon"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
	"github.com/web-casa/litehttpd/admin/internal/telemetry"
	"github.com/web-casa/litehttpd/admin/internal/webui"
)

const (
	MaxJSONBodyBytes                = 1 * 1024 * 1024
	settingsFile                    = "settings.json"
	cspHeader                       = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	maxDashboardStreams             = 8
	maxDashboardStreamsPerPrincipal = 2
	sseWriteTimeout                 = 10 * time.Second
)

// Settings holds runtime-editable panel preferences persisted in settings.json.
type Settings struct {
	IPAllowlist      []string `json:"ip_allowlist"`
	SecretPathPrefix string   `json:"secret_path_prefix"`
	PanelDomain      string   `json:"panel_domain"`
	ACMEStaging      bool     `json:"acme_staging"`
	ACMEEmail        string   `json:"acme_email,omitempty"`
}

type persistedSettings struct {
	IPAllowlist      []string `json:"ip_allowlist"`
	SecretPathPrefix string   `json:"secret_path_prefix"`
	PanelDomain      string   `json:"panel_domain"`
	ACMEStaging      *bool    `json:"acme_staging,omitempty"`
	ACMEEmail        string   `json:"acme_email,omitempty"`
}

// Server ties together all litehttpd-admin subsystems.
type Server struct {
	Version     string
	Cfg         config.Config
	Store       *store.Store
	Auth        *auth.Manager
	Certs       *acme.CertManager
	ACME        *acme.Client
	Vault       *acme.Vault
	CLI         *cli.Runner
	FWD         *firewalld.Client
	OLS         *olsconf.Transaction
	Sites       *site.Manager
	AccessLists *accesslist.Manager
	AlertsVault *alerts.Vault
	Alerts      *alerts.Engine
	Telemetry   *telemetry.Collector
	HealthMon   *healthmon.Manager
	AccessLog   *diag.AccessLogStreamer
	Proc        *shm.ProcCollector
	RTReportDir string

	auditWriteErrors        atomic.Uint64
	settingsMu              sync.RWMutex
	settings                Settings
	bundleKeyMu             sync.Mutex
	bundleKey               []byte
	streamMu                sync.Mutex
	dashStreamsTotal        int
	dashStreamsPerPrincipal map[string]int
	renewalDone             <-chan struct{}
	mux                     *http.ServeMux
	uiFS                    fs.FS
}

// New initializes all subsystems and constructs the HTTP handler.
func New(cfg config.Config, version string) (*Server, error) {
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if cerr := config.EnsureACMEChallengeDir(cfg.EffectiveACMEWebroot()); cerr != nil {
		return nil, cerr
	}

	// Load persisted runtime settings overriding initial config if present.
	settings := Settings{
		IPAllowlist:      append([]string(nil), cfg.IPAllowlist...),
		SecretPathPrefix: cfg.SecretPathPrefix,
		PanelDomain:      cfg.PanelDomain,
		ACMEStaging:      cfg.ACMEStaging,
		ACMEEmail:        cfg.ACMEEmail,
	}
	var saved persistedSettings
	if rerr := st.ReadJSON(settingsFile, &saved); rerr == nil {
		if saved.IPAllowlist != nil {
			settings.IPAllowlist = saved.IPAllowlist
		}
		if saved.SecretPathPrefix != "" || cfg.SecretPathPrefix == "" {
			settings.SecretPathPrefix = saved.SecretPathPrefix
		}
		if saved.PanelDomain != "" {
			settings.PanelDomain = saved.PanelDomain
		}
		if saved.ACMEEmail != "" {
			settings.ACMEEmail = saved.ACMEEmail
		}
		if saved.ACMEStaging != nil {
			settings.ACMEStaging = *saved.ACMEStaging
		}
	}

	allowlist, err := config.ParseAllowlist(settings.IPAllowlist)
	if err != nil {
		return nil, err
	}
	authMgr, err := auth.NewManager(st, allowlist, settings.SecretPathPrefix)
	if err != nil {
		return nil, err
	}
	certs, err := acme.NewCertManager(cfg.TLSDir(), settings.PanelDomain)
	if err != nil {
		return nil, err
	}

	dirURL := cfg.ACMEDirectoryURL
	if dirURL == "" {
		if settings.ACMEStaging {
			dirURL = acme.StagingDirectoryURL
		} else {
			dirURL = acme.ProductionDirectoryURL
		}
	}
	acmeClient := acme.NewClient(st, cfg.ACMEChallengeDir(), dirURL, settings.ACMEEmail)
	vault := acme.NewVault(st)
	acmeClient.Vault = vault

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
	siteMgr := &site.Manager{
		Store: st,
		Cfg:   cfg,
		Tx:    tx,
	}
	tx.ExtraRootsProvider = func() []string {
		sites, lerr := siteMgr.List()
		if lerr != nil {
			return nil
		}
		roots := make([]string, 0, len(sites))
		for _, st := range sites {
			if dr := strings.TrimSpace(st.DocRoot); dr != "" && filepath.IsAbs(dr) {
				roots = append(roots, filepath.Clean(dr))
			}
		}
		return roots
	}
	accessListMgr := &accesslist.Manager{
		Store: st,
		OnChange: func(ctx context.Context, list *accesslist.AccessList) error {
			_, serr := siteMgr.SyncAccessListToSites(ctx, list)
			return serr
		},
	}
	siteMgr.AccessListResolver = func(id string) (*accesslist.AccessList, error) {
		al, gerr := accessListMgr.GetRaw(id)
		if gerr != nil {
			return nil, gerr
		}
		return &al, nil
	}
	alertsVault := alerts.NewVault(st)
	alertsEngine := alerts.NewEngine(st, alertsVault, nil)
	procCol := shm.NewProcCollector()
	telemetryCol := telemetry.NewCollector(telemetry.Config{
		Store:          st,
		MetricsSHMPath: cfg.MetricsSHMPath,
		RTReportDir:    shm.DefaultRTReportDir,
		Proc:           procCol,
		OnSample: func(sample telemetry.Sample) {
			detail := ""
			if !sample.System.OLSRunning {
				detail = "OpenLiteSpeed master process is not running."
			}
			alertsEngine.EvaluateOLS(sample.System.OLSRunning, detail)
			if sample.HasSHM {
				alertsEngine.EvaluateDefenseSpike(sample.Point.DefenseBlockedDelta)
			}
			if sample.HasRT {
				for _, app := range sample.RT.ExtApps {
					target := app.Name
					if app.VHost != "" {
						target = app.VHost + "/" + app.Name
					}
					alertsEngine.EvaluateExtAppWaitQ(target, app.WaitQDepth)
				}
			}
		},
	})
	healthMon := &healthmon.Manager{
		Store: st,
		Sites: siteMgr,
		OnAlert: func(ev healthmon.AlertEvent) {
			switch ev.Kind {
			case "upstream_down", "all_backends_unhealthy":
				alertsEngine.EvaluateUpstream(ev.Site, ev.Backend, false)
			case "upstream_recovered":
				alertsEngine.EvaluateUpstream(ev.Site, ev.Backend, true)
			}
		},
	}
	uiFS, err := webui.FS()
	if err != nil {
		return nil, err
	}
	bundleKey, err := LoadOrCreateBundleSigningKey(st)
	if err != nil {
		return nil, err
	}

	s := &Server{
		Version:                 version,
		Cfg:                     cfg,
		Store:                   st,
		Auth:                    authMgr,
		Certs:                   certs,
		ACME:                    acmeClient,
		Vault:                   vault,
		CLI:                     runner,
		FWD:                     firewalld.NewClient(cfg.FirewalldSock),
		OLS:                     tx,
		Sites:                   siteMgr,
		AccessLists:             accessListMgr,
		AlertsVault:             alertsVault,
		Alerts:                  alertsEngine,
		Telemetry:               telemetryCol,
		HealthMon:               healthMon,
		AccessLog:               diag.NewAccessLogStreamer(diag.DefaultAccessLogWindow),
		Proc:                    procCol,
		settings:                settings,
		bundleKey:               bundleKey,
		dashStreamsPerPrincipal: make(map[string]int),
		mux:                     http.NewServeMux(),
		uiFS:                    uiFS,
	}

	acmeClient.OnCertUpdated = func(domain, certPath, keyPath string) error {
		s.settingsMu.RLock()
		panelDom := s.settings.PanelDomain
		s.settingsMu.RUnlock()
		if panelDom != "" && strings.EqualFold(domain, panelDom) {
			certPEM, err := os.ReadFile(certPath)
			if err != nil {
				return err
			}
			keyPEM, err := os.ReadFile(keyPath)
			if err != nil {
				return err
			}
			if ierr := s.Certs.InstallAndReload(certPEM, keyPEM); ierr != nil {
				return ierr
			}
		}
		s.evaluateManagedCertAlerts()
		return nil
	}

	acmeClient.OnSiteCertUpdated = func(certID string, _ []string, certPath, _ string) error {
		if s.OLS == nil || s.OLS.SkipReload {
			s.evaluateManagedCertAlerts()
			return nil
		}
		if !s.isCertReferencedByAnySite(certID, certPath) {
			s.evaluateManagedCertAlerts()
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if s.CLI != nil {
			if _, err := s.CLI.ReloadOLS(ctx); err != nil {
				return err
			}
		}
		if s.OLS.ProbeFn != nil {
			if perr := s.OLS.ProbeFn(ctx); perr != nil {
				return perr
			}
		} else if !s.Proc.Collect().OLSRunning {
			return errors.New("OLS master process not alive after certificate reload")
		}
		s.evaluateManagedCertAlerts()
		return nil
	}

	s.registerRoutes()
	return s, nil
}

func (s *Server) isCertReferencedByAnySite(certID, certPath string) bool {
	if certID != "" && s.ACME != nil {
		if meta, err := s.ACME.GetCertMeta(certID); err == nil && len(meta.ReferencedSites) > 0 {
			return true
		}
	}
	cleanTarget := filepath.Clean(certPath)
	if sites, err := s.Sites.List(); err == nil {
		for _, st := range sites {
			if st.CertPath != "" && filepath.Clean(st.CertPath) == cleanTarget {
				return true
			}
		}
	}
	return false
}

// Handler returns the root HTTP handler with security headers, IP allowlist, and prefix guard.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addSecurityHeaders(w, r)
		if !s.Auth.AllowRemoteIP(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}

		prefix := s.Auth.SecretPrefix()
		path := r.URL.Path
		if prefix != "" {
			if path == prefix {
				http.Redirect(w, r, prefix+"/", http.StatusFound)
				return
			}
			if !strings.HasPrefix(path, prefix+"/") {
				http.NotFound(w, r)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(path, prefix)
			r = r2
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			s.mux.ServeHTTP(w, r)
			return
		}
		s.serveSPA(w, r, prefix)
	})
}

// ListenAndServe starts TCP HTTPS (if ListenAddr != "") and/or UDS (if ListenUDS != ""),
// runs the background ACME renewal loop, and shuts down gracefully on ctx cancellation.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if _, err := s.Auth.EnsureSetupToken(); err != nil {
		return fmt.Errorf("ensure setup token: %w", err)
	}
	if rerr := s.Auth.ReconcileTOTPState(); rerr != nil {
		fmt.Fprintf(os.Stderr, "warning: TOTP state reconciliation failed: %v\n", rerr)
		s.audit("system", "auth_totp_reconcile", "auth_totp.enc.json", "failed", "local", rerr.Error())
	}
	if rerr := s.ACME.RecoverPendingTransactions(); rerr != nil {
		s.audit("system", "acme_tx_recover", "tx_journal.json", "failed", "local", rerr.Error())
	}
	if n := s.ACME.RecoverPendingDNSCleanups(ctx, s.Vault); n > 0 {
		s.audit("system", "acme_dns_cleanup_recover", "dns_cleanup.json", "ok", "local", fmt.Sprintf("recovered=%d", n))
	}
	if s.AlertsVault != nil {
		if rerr := s.AlertsVault.RecoverPendingRotation(); rerr != nil {
			fmt.Fprintf(os.Stderr, "warning: alert vault key rotation recovery failed: %v\n", rerr)
			s.audit("system", "alerts_key_recover", "alerts.key", "failed", "local", rerr.Error())
		}
	}
	if s.OLS != nil {
		rep, rerr := s.OLS.RecoverPendingMultiTx()
		if rerr != nil || rep.Blocked {
			msg := rep.Error
			if msg == "" && rerr != nil {
				msg = rerr.Error()
			}
			fmt.Fprintf(os.Stderr, "warning: OLS multi-tx recovery blocked writes: %s\n", msg)
			s.audit("system", "ols_tx_recover", "olsconf_tx_journal.json", "failed", "local", msg)
		} else if rep.Recovered {
			s.audit("system", "ols_tx_recover", "olsconf_tx_journal.json", "ok", "local", "snapshot="+rep.SnapshotID)
		}
	}

	bgCtx, bgCancel := context.WithCancel(ctx)
	renewalDone := s.ACME.StartRenewalLoop(bgCtx, 24*time.Hour, func() []string {
		s.evaluateManagedCertAlerts()
		var domains []string
		s.settingsMu.RLock()
		if s.settings.PanelDomain != "" {
			domains = append(domains, s.settings.PanelDomain)
		}
		s.settingsMu.RUnlock()
		if sites, err := s.Sites.List(); err == nil {
			for _, st := range sites {
				if st.SSLEnabled && st.Domain != "" {
					domains = append(domains, st.Domain)
				}
			}
		}
		return domains
	})
	var alertsDone, telemetryDone, healthMonDone <-chan struct{}
	if s.Alerts != nil {
		alertsDone = s.Alerts.Start(bgCtx)
	}
	if s.Telemetry != nil {
		telemetryDone = s.Telemetry.Start(bgCtx)
	}
	if s.HealthMon != nil {
		healthMonDone = s.HealthMon.Start(bgCtx)
	}
	s.settingsMu.Lock()
	s.renewalDone = renewalDone
	s.settingsMu.Unlock()
	defer func() {
		bgCancel()
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for _, ch := range []<-chan struct{}{renewalDone, alertsDone, telemetryDone, healthMonDone} {
			if ch == nil {
				continue
			}
			select {
			case <-ch:
			case <-timer.C:
				return
			}
		}
	}()

	handler := s.Handler()
	var servers []*http.Server
	errCh := make(chan error, 2)

	if addr := strings.TrimSpace(s.Cfg.ListenAddr); addr != "" {
		tlsCfg := &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: s.Certs.GetCertificate,
		}
		ln, err := tls.Listen("tcp", addr, tlsCfg)
		if err != nil {
			return fmt.Errorf("listen https %s: %w", addr, err)
		}
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      0, // SSE stream
			IdleTimeout:       60 * time.Second,
			TLSConfig:         tlsCfg,
		}
		servers = append(servers, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("https serve: %w", err)
			}
		}()
	}

	if uds := strings.TrimSpace(s.Cfg.ListenUDS); uds != "" {
		udsDir := filepath.Dir(uds)
		if err := ensureSafeUDSDir(udsDir); err != nil {
			return err
		}
		_ = os.Remove(uds) //nolint:errcheck // best-effort stale socket removal
		var lc net.ListenConfig
		rawLn, err := lc.Listen(ctx, "unix", uds)
		if err != nil {
			return fmt.Errorf("listen uds %s: %w", uds, err)
		}
		if cerr := os.Chmod(uds, 0o660); cerr != nil { //nolint:gosec // G302: UDS socket allows group peers gated by SO_PEERCRED
			_ = rawLn.Close()  //nolint:errcheck // best-effort close on error path
			_ = os.Remove(uds) //nolint:errcheck // best-effort cleanup on error path
			return fmt.Errorf("chmod uds %s: %w", uds, cerr)
		}
		ln, err := wrapPeerCredListener(rawLn, s.Cfg.UDSAllowedUIDs)
		if err != nil {
			_ = rawLn.Close()  //nolint:errcheck // best-effort close on error path
			_ = os.Remove(uds) //nolint:errcheck // best-effort cleanup on error path
			return err
		}
		srv := &http.Server{
			Handler:           handler,
			ConnContext:       withPeerUIDConnContext,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      0,
			IdleTimeout:       60 * time.Second,
		}
		servers = append(servers, srv)
		go func() {
			defer func() { _ = os.Remove(uds) }() //nolint:errcheck // best-effort socket cleanup on shutdown
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("uds serve: %w", err)
			}
		}()
	}

	flushCtx, flushCancel := context.WithCancel(ctx)
	defer flushCancel()
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-flushCtx.Done():
				return
			case <-t.C:
				_ = s.Auth.FlushTokenUsage() //nolint:errcheck // best-effort periodic token usage flush
			}
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shCtx) //nolint:errcheck // best-effort graceful shutdown
	}
	_ = s.Auth.FlushTokenUsage() //nolint:errcheck // best-effort flush of throttled token usage on shutdown
	return nil
}

func isAllowedOSSystemSymlink(path string) bool {
	if path != "/var/run" && path != "/tmp" {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	return (path == "/var/run" && resolved == "/run") || (path == "/tmp" && resolved == "/private/tmp")
}

func checkUDSPathAncestors(cleanDir string) error {
	vol := filepath.VolumeName(cleanDir)
	rest := strings.TrimPrefix(cleanDir, vol)
	cur := vol + string(filepath.Separator)
	for _, seg := range strings.Split(rest, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		next := filepath.Join(cur, seg)
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("stat uds path component %s: %w", next, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !isAllowedOSSystemSymlink(next) {
				return fmt.Errorf("uds directory path component %s is a symlink", next)
			}
			cur = next
			continue
		}
		if !info.IsDir() {
			return fmt.Errorf("uds path component %s is not a directory", next)
		}
		cur = next
	}
	return nil
}

func isOwnedByRootOrSelf(info os.FileInfo) (uint32, error) {
	uid, err := fileOwnerUID(info)
	if err != nil {
		return 0, err
	}
	euid := os.Geteuid()
	if uid != 0 && (euid < 0 || int64(uid) != int64(euid)) {
		return uid, fmt.Errorf("untrusted owner uid %d (expected 0 or %d)", uid, euid)
	}
	return uid, nil
}

func ensureSafeUDSDir(dir string) error {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("resolve uds dir %s: %w", dir, err)
	}
	cleanDir := filepath.Clean(absDir)
	if aerr := checkUDSPathAncestors(cleanDir); aerr != nil {
		return aerr
	}

	info, err := os.Lstat(cleanDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat uds dir %s: %w", cleanDir, err)
		}
		createPerm := os.FileMode(0o750)
		parentInfo, perr := os.Stat(filepath.Dir(cleanDir))
		if perr == nil && parentInfo.Mode().Perm()&0o002 != 0 {
			createPerm = 0o700
		}
		if merr := os.MkdirAll(cleanDir, createPerm); merr != nil {
			return fmt.Errorf("mkdir uds dir %s: %w", cleanDir, merr)
		}
		if cerr := os.Chmod(cleanDir, createPerm); cerr != nil { //nolint:gosec // G302: newly created UDS dir uses 0700 under world-writable parent or 0750 otherwise
			return fmt.Errorf("chmod uds dir %s: %w", cleanDir, cerr)
		}
		info, err = os.Lstat(cleanDir)
		if err != nil {
			return fmt.Errorf("stat created uds dir %s: %w", cleanDir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("uds parent path %s is not a real directory", cleanDir)
		}
		if _, oerr := isOwnedByRootOrSelf(info); oerr != nil {
			return fmt.Errorf("uds dir %s: %w", cleanDir, oerr)
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("uds parent path %s is not a real directory", cleanDir)
	}
	uid, oerr := isOwnedByRootOrSelf(info)
	if oerr != nil {
		return fmt.Errorf("uds dir %s: %w", cleanDir, oerr)
	}
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("refusing world-writable uds parent dir %s (mode %04o)", cleanDir, perm)
	}
	if uid != 0 && perm&0o020 != 0 {
		return fmt.Errorf("refusing group-writable non-root uds parent dir %s (mode %04o)", cleanDir, perm)
	}
	parentInfo, perr := os.Stat(filepath.Dir(cleanDir))
	if perr == nil && parentInfo.Mode().Perm()&0o002 != 0 && perm != 0o700 {
		return fmt.Errorf("refusing uds dir %s under world-writable parent without mode 0700 (mode %04o)", cleanDir, perm)
	}
	return nil
}

func rateLimitKey(r *http.Request) string {
	if uid, ok := peerUIDFromContext(r.Context()); ok {
		return fmt.Sprintf("unix:%d", uid)
	}
	return auth.RemoteIP(r)
}

func clientIP(r *http.Request) string {
	return rateLimitKey(r)
}

func extractBearerToken(authHdr string) (string, bool) {
	if len(authHdr) < 7 || !strings.EqualFold(authHdr[:7], "bearer ") {
		return "", false
	}
	val := strings.TrimSpace(authHdr[7:])
	if val == "" {
		return "", false
	}
	return val, true
}

func (s *Server) requireRouteAuth(spec routeSpec) http.HandlerFunc {
	target := spec.Method + " " + spec.Path
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		authValues := r.Header.Values("Authorization")
		if len(authValues) > 0 {
			s.handleBearerRouteAuth(w, r, spec, target, ip, authValues)
			return
		}
		if !s.Auth.AllowAPIRequest(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		_, sess, err := s.Auth.GetSession(r)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if spec.CSRF {
			if cerr := auth.VerifyCSRF(r, sess); cerr != nil {
				s.audit(sess.Username, "auth.csrf_denied", target, "denied", ip, cerr.Error())
				writeJSON(w, http.StatusForbidden, map[string]string{"error": cerr.Error()})
				return
			}
		}
		principal := auth.SessionPrincipal(sess)
		if spec.Scope != "" && !principal.HasScope(spec.Scope) {
			s.audit(principal.AuditActor(), "auth.scope_denied", target, "denied", ip, "required_scope="+spec.Scope)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":          "insufficient role permissions",
				"required_scope": spec.Scope,
			})
			return
		}
		if !s.enforceAccessPolicy(w, r, spec, target, ip, principal) {
			return
		}
		spec.AuthedHandler(w, r, principal)
	}
}

func (s *Server) enforceAccessPolicy(w http.ResponseWriter, _ *http.Request, spec routeSpec, target, ip string, principal auth.Principal) bool {
	switch spec.AccessPolicy {
	case PolicyAdminOnly:
		if !principal.HasScope(auth.ScopeAdmin) {
			s.audit(principal.AuditActor(), "auth.policy_denied", target, "denied", ip, "policy="+spec.AccessPolicy)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":         "admin role required",
				"access_policy": spec.AccessPolicy,
			})
			return false
		}
	case PolicyAdminSessionOrScopedToken:
		if principal.IsSession() && !principal.HasScope(auth.ScopeAdmin) {
			s.audit(principal.AuditActor(), "auth.policy_denied", target, "denied", ip, "policy="+spec.AccessPolicy)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":         "admin role required",
				"access_policy": spec.AccessPolicy,
			})
			return false
		}
		if principal.IsToken() && principal.IsSiteRestricted() {
			s.audit(principal.AuditActor(), "auth.policy_denied", target, "denied", ip, "policy="+spec.AccessPolicy)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":         "unrestricted token required",
				"access_policy": spec.AccessPolicy,
			})
			return false
		}
	case PolicyUnrestrictedOp:
		if principal.IsSiteRestricted() {
			s.audit(principal.AuditActor(), "auth.policy_denied", target, "denied", ip, "policy="+spec.AccessPolicy)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":         "unrestricted site scope required",
				"access_policy": spec.AccessPolicy,
			})
			return false
		}
	}
	return true
}

func (s *Server) handleBearerRouteAuth(w http.ResponseWriter, r *http.Request, spec routeSpec, target, ip string, authValues []string) {
	if len(authValues) != 1 {
		_, err := s.Auth.AuthenticateBearer("", ip)
		if errors.Is(err, auth.ErrRateLimited) {
			s.audit("anonymous", "auth.bearer_rate_limited", target, "denied", ip, err.Error())
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			return
		}
		s.audit("anonymous", "auth.bearer_rejected", target, "denied", ip, "multiple Authorization headers")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid authorization header"})
		return
	}
	authHdr := strings.TrimSpace(authValues[0])
	bearerVal, ok := extractBearerToken(authHdr)
	if !ok {
		_, err := s.Auth.AuthenticateBearer("", ip)
		if errors.Is(err, auth.ErrRateLimited) {
			s.audit("anonymous", "auth.bearer_rate_limited", target, "denied", ip, err.Error())
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			return
		}
		s.audit("anonymous", "auth.bearer_rejected", target, "denied", ip, "unsupported authorization scheme")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid authorization header"})
		return
	}
	principal, err := s.Auth.AuthenticateBearer(bearerVal, ip)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			actor := "anonymous"
			var rle *auth.TokenRateLimitError
			if errors.As(err, &rle) {
				actor = rle.Principal.AuditActor()
			}
			s.audit(actor, "auth.bearer_rate_limited", target, "denied", ip, err.Error())
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
			return
		}
		s.audit("anonymous", "auth.bearer_rejected", target, "denied", ip, err.Error())
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	if spec.AuthMode == openapi.AuthSessionOnly {
		s.audit(principal.AuditActor(), "auth.session_required", target, "denied", ip, "bearer token rejected on session-only endpoint")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "session authentication required"})
		return
	}
	if spec.Scope != "" && !principal.HasScope(spec.Scope) {
		s.audit(principal.AuditActor(), "auth.scope_denied", target, "denied", ip, "required_scope="+spec.Scope)
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":          "insufficient token scope",
			"required_scope": spec.Scope,
		})
		return
	}
	if !s.enforceAccessPolicy(w, r, spec, target, ip, principal) {
		return
	}
	// CSRF is intentionally exempted strictly for authenticated Bearer requests.
	spec.AuthedHandler(w, r, principal)
}

func (s *Server) serveSPA(w http.ResponseWriter, r *http.Request, prefix string) {
	if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
		cleanRel := strings.TrimRight(posixpath.Clean("/"+r.URL.Path), "/")
		canonical := prefix + "/"
		if cleanRel != "" {
			canonical = prefix + cleanRel
		}
		if r.URL.RawQuery != "" {
			canonical += "?" + r.URL.RawQuery
		}
		if !strings.HasPrefix(canonical, "/") || strings.HasPrefix(canonical, "//") || strings.HasPrefix(canonical, "/\\") {
			canonical = "/"
		}
		http.Redirect(w, r, canonical, http.StatusPermanentRedirect) //nolint:gosec // G710: canonical is strictly same-origin single-leading-slash path
		return
	}
	reqPath := strings.TrimPrefix(posixpath.Clean("/"+r.URL.Path), "/")
	if reqPath != "" && reqPath != "index.html" {
		if f, err := s.uiFS.Open(reqPath); err == nil {
			st, serr := f.Stat()
			_ = f.Close() //nolint:errcheck // best-effort file close
			if serr == nil && !st.IsDir() {
				http.FileServer(http.FS(s.uiFS)).ServeHTTP(w, r)
				return
			}
		}
	}
	idx, err := fs.ReadFile(s.uiFS, "index.html")
	if err != nil {
		http.Error(w, "UI bundle unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(idx); werr != nil {
		return
	}
}

func addSecurityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", cspHeader)
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) //nolint:errcheck // client disconnect during response write
}

func sanitizeAuditField(s string, maxRunes int) string {
	if s == "" || maxRunes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxRunes*4))
	count := 0
	for _, r := range s {
		if count >= maxRunes {
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		count++
	}
	return b.String()
}

func unauthAuditActor(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 3 || len(trimmed) > 32 {
		return "anonymous"
	}
	for _, r := range trimmed {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '.' && r != '_' && r != '-' {
			return "anonymous"
		}
	}
	return trimmed
}

func safeAuditTarget(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" {
		u.User = nil
		u.RawQuery = ""
		u.Fragment = ""
		return u.String()
	}
	if pathOnly, _, hasQ := strings.Cut(trimmed, "?"); hasQ {
		trimmed = pathOnly
	}
	return diag.RedactLogLine(trimmed)
}

func (s *Server) audit(actor, action, target, result, remoteIP, detail string) {
	if err := s.Store.AppendAudit(store.AuditEvent{
		Actor:    sanitizeAuditField(actor, 128),
		Action:   action,
		Target:   sanitizeAuditField(target, 256),
		Result:   result,
		RemoteIP: remoteIP,
		Detail:   sanitizeAuditField(detail, 1024),
	}); err != nil {
		s.auditWriteErrors.Add(1)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !s.Auth.AllowAPIRequest(rateLimitKey(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	sys := s.Proc.Collect()
	_, shmErr := shm.ReadMetrics(s.Cfg.MetricsSHMPath)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"version":            s.Version,
		"release_ui":         webui.IsReleaseUI(),
		"ols_running":        sys.OLSRunning,
		"shm_available":      shmErr == nil,
		"recovery_blocked":   s.OLS != nil && s.OLS.IsRecoveryBlocked(),
		"tls_expires_at":     s.Certs.NotAfter().UTC().Format(time.RFC3339),
		"audit_write_errors": s.auditWriteErrors.Load(),
	})
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	if !s.Auth.AllowAPIRequest(rateLimitKey(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
		return
	}
	st, err := s.Auth.SetupStatus()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	ip := rateLimitKey(r)
	if !s.Auth.AllowAuthRequest(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many setup attempts"})
		return
	}
	// Explicitly reject setup tokens passed via URL query string!
	if r.URL.Query().Get("token") != "" || r.URL.Query().Get("setup_token") != "" {
		s.audit("anonymous", "setup", "query-token-rejected", "denied", ip, "setup token must not be sent in URL")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "setup token must be sent in JSON request body, never in URL"})
		return
	}
	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.ConsumeSetup(req.Token, req.Username, req.Password); err != nil {
		status := http.StatusForbidden
		switch {
		case errors.Is(err, auth.ErrSetupLocked):
			status = http.StatusLocked
		case errors.Is(err, auth.ErrSetupExpired):
			status = http.StatusGone
		case errors.Is(err, auth.ErrSetupConsumed):
			status = http.StatusConflict
		case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrInvalidUsername):
			status = http.StatusBadRequest
		}
		s.audit(unauthAuditActor(req.Username), "setup", "setup.json", "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	sid, sess, err := s.Auth.CreateSessionWithMeta(req.Username, ip, r.UserAgent(), auth.AuthMethodPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, sid)
	s.audit(sess.Username, "setup", "users.json", "ok", ip, "initial admin created")
	writeJSON(w, http.StatusOK, map[string]any{
		"username":        sess.Username,
		"role":            sess.Role,
		"scopes":          nonNilStrings(auth.RoleScopes(sess.Role)),
		"site_scope_mode": sess.SiteScopeMode,
		"allowed_sites":   nonNilStrings(sess.AllowedSites),
		"totp_enabled":    sess.TOTPEnabled,
		"csrf_token":      sess.CSRFToken,
		"expires_at":      sess.ExpiresAt.UTC().Format(time.RFC3339),
		"session_id":      sess.ID,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	s.Auth.RevokeSession(r)
	auth.ClearSessionCookie(w)
	s.audit(principal.AuditActor(), "logout", "session", "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	ip := clientIP(r)
	if !s.Auth.AllowAuthRequest(ip) {
		s.audit(principal.AuditActor(), "password_change", principal.Name, "denied", ip, "rate limit exceeded")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many password change attempts"})
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.Authenticate(principal.Name, req.CurrentPassword); err != nil {
		if errors.Is(err, auth.ErrAuthBusy) {
			s.audit(principal.AuditActor(), "password_change", principal.Name, "failed", ip, err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		s.audit(principal.AuditActor(), "password_change", principal.Name, "failed", ip, "current password incorrect")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password incorrect"})
		return
	}
	if err := s.Auth.SetPassword(principal.Name, req.NewPassword); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrAuthBusy) {
			status = http.StatusServiceUnavailable
		}
		s.audit(principal.AuditActor(), "password_change", principal.Name, "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	sid, newSess, err := s.Auth.CreateSessionWithMeta(principal.Name, ip, r.UserAgent(), auth.AuthMethodPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, sid)
	s.audit(principal.AuditActor(), "password_change", principal.Name, "ok", ip, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"csrf_token": newSess.CSRFToken,
		"session_id": newSess.ID,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	if principal.IsSiteRestricted() {
		writeJSON(w, http.StatusOK, map[string]any{
			"timestamp":     time.Now().UTC().Format(time.RFC3339),
			"restricted":    true,
			"allowed_sites": nonNilStrings(principal.AllowedSites),
		})
		return
	}
	m, mErr := shm.ReadMetrics(s.Cfg.MetricsSHMPath)
	sys := s.Proc.Collect()
	resp := map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"shm":       m,
		"system":    sys,
	}
	if mErr != nil && principal.HasScope(auth.ScopeAdmin) {
		resp["shm_error"] = mErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) acquireDashboardStream(principalKey string) (func(), bool) {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.dashStreamsPerPrincipal == nil {
		s.dashStreamsPerPrincipal = make(map[string]int)
	}
	if s.dashStreamsTotal >= maxDashboardStreams || s.dashStreamsPerPrincipal[principalKey] >= maxDashboardStreamsPerPrincipal {
		return nil, false
	}
	s.dashStreamsTotal++
	s.dashStreamsPerPrincipal[principalKey]++
	var once sync.Once
	return func() {
		once.Do(func() {
			s.streamMu.Lock()
			defer s.streamMu.Unlock()
			if s.dashStreamsTotal > 0 {
				s.dashStreamsTotal--
			}
			if n := s.dashStreamsPerPrincipal[principalKey]; n <= 1 {
				delete(s.dashStreamsPerPrincipal, principalKey)
			} else {
				s.dashStreamsPerPrincipal[principalKey] = n - 1
			}
		})
	}, true
}

func writeSSEEvent(w http.ResponseWriter, rc *http.ResponseController, flusher http.Flusher, event string, data []byte) bool {
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return false
	}
	if err := rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return false
	}
	if err := rc.Flush(); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			flusher.Flush()
			return true
		}
		return false
	}
	return true
}

func streamIncludeLogs(p auth.Principal) bool {
	if p.IsSiteRestricted() {
		return false
	}
	return (p.IsSession() && p.HasScope(auth.ScopeAdmin)) ||
		(p.IsToken() && p.HasScope(auth.ScopeDiagRead))
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	principalKey := principal.Kind + ":" + principal.ID
	release, allowed := s.acquireDashboardStream(principalKey)
	if !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent dashboard streams"})
		return
	}
	defer release()

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	restricted := principal.IsSiteRestricted()
	allowedSites := nonNilStrings(principal.AllowedSites)
	includeLogs := streamIncludeLogs(principal)
	errLogPath := s.Cfg.OLSErrorLogPath()
	logOffset := int64(0)
	logOffsetInit := false
	if includeLogs {
		if info, err := os.Stat(errLogPath); err == nil {
			if info.Size() > 4096 {
				logOffset = info.Size() - 4096
			}
			logOffsetInit = true
		}
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	sendTick := func() bool {
		var payload map[string]any
		if restricted {
			payload = map[string]any{
				"ts":            time.Now().UTC().Format(time.RFC3339),
				"restricted":    true,
				"allowed_sites": allowedSites,
			}
		} else {
			m, merr := shm.ReadMetrics(s.Cfg.MetricsSHMPath)
			if merr != nil {
				m = shm.Metrics{}
			}
			sys := s.Proc.Collect()
			payload = map[string]any{
				"ts":     time.Now().UTC().Format(time.RFC3339),
				"shm":    m,
				"system": sys,
			}
		}
		if b, err := json.Marshal(payload); err == nil {
			if !writeSSEEvent(w, rc, flusher, "metrics", b) {
				return false
			}
		}
		if includeLogs && !restricted {
			if !logOffsetInit {
				if info, err := os.Stat(errLogPath); err == nil {
					if info.Size() > 4096 {
						logOffset = info.Size() - 4096
					}
					logOffsetInit = true
				}
			}
			lines, newOff := tailNewLines(errLogPath, logOffset)
			logOffset = newOff
			for _, ln := range lines {
				redacted := diag.RedactLogLine(ln)
				if b, err := json.Marshal(map[string]string{"line": redacted}); err == nil {
					if !writeSSEEvent(w, rc, flusher, "log", b) {
						return false
					}
				}
			}
		}
		return true
	}

	if !sendTick() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			live, ok := s.revalidateDashboardStreamPrincipal(r, principal)
			if !ok {
				return
			}
			restricted = live.IsSiteRestricted()
			allowedSites = nonNilStrings(live.AllowedSites)
			includeLogs = streamIncludeLogs(live)
			if !sendTick() {
				return
			}
		}
	}
}

func (s *Server) revalidateDashboardStreamPrincipal(r *http.Request, principal auth.Principal) (auth.Principal, bool) {
	if principal.IsSession() {
		liveSess, err := s.Auth.ValidateSession(r)
		if err != nil {
			s.audit(principal.AuditActor(), "stream_terminated", "/api/v1/dashboard/stream", "denied", clientIP(r), err.Error())
			return auth.Principal{}, false
		}
		live := auth.SessionPrincipal(liveSess)
		if !live.HasScope(auth.ScopeRead) {
			s.audit(live.AuditActor(), "stream_terminated", "/api/v1/dashboard/stream", "denied", clientIP(r), "read scope revoked")
			return auth.Principal{}, false
		}
		return live, true
	}
	bearerVal, ok := extractBearerToken(strings.TrimSpace(r.Header.Get("Authorization")))
	if !ok {
		s.audit(principal.AuditActor(), "stream_terminated", "/api/v1/dashboard/stream", "denied", clientIP(r), "missing bearer token")
		return auth.Principal{}, false
	}
	live, err := s.Auth.ValidateBearerNoQuota(bearerVal)
	if err != nil {
		s.audit(principal.AuditActor(), "stream_terminated", "/api/v1/dashboard/stream", "denied", clientIP(r), err.Error())
		return auth.Principal{}, false
	}
	if !live.HasScope(auth.ScopeRead) {
		s.audit(live.AuditActor(), "stream_terminated", "/api/v1/dashboard/stream", "denied", clientIP(r), "read scope revoked")
		return auth.Principal{}, false
	}
	return live, true
}

func tailNewLines(path string, offset int64) (lines []string, newOffset int64) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, offset
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, offset
	}
	if info.Size() < offset {
		offset = 0 // log rotated
	}
	if info.Size() == offset {
		return nil, offset
	}
	if offset > 0 {
		if _, serr := f.Seek(offset, io.SeekStart); serr != nil {
			return nil, offset
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, 32*1024))
	if err != nil {
		return nil, offset
	}
	newOff := offset + int64(len(data))
	rawLines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var out []string
	for _, ln := range rawLines {
		if strings.TrimSpace(ln) != "" {
			out = append(out, ln)
		}
	}
	if len(out) > 25 {
		out = out[len(out)-25:]
	}
	return out, newOff
}

func (s *Server) handleGetDefense(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	scope := normalizeDefenseScope(r.URL.Query().Get("scope"))
	if !s.authorizeDefenseScope(w, r, principal, scope) {
		return
	}
	if scope != "global" {
		s.handleGetSiteDefense(w, r, scope)
		return
	}
	confPath := s.Cfg.OLSConfigPath()
	data, etag, _, err := olsconf.ReadConfigWithETag(confPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":         "global",
			"defense":       olsconf.DefenseConfig{Enabled: "0", ExtraParams: map[string]string{}},
			"policy_status": s.CLI.PolicyStatus(r.Context(), s.Cfg.MetricsSHMPath),
			"warning":       err.Error(),
		})
		return
	}
	doc, err := olsconf.Parse(string(data))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scope":         "global",
		"etag":          etag,
		"defense":       doc.GetDefenseConfig(),
		"policy_status": s.CLI.PolicyStatus(r.Context(), s.Cfg.MetricsSHMPath),
	})
}

func (s *Server) handlePutDefense(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	scope := normalizeDefenseScope(r.URL.Query().Get("scope"))
	if !s.authorizeDefenseScope(w, r, principal, scope) {
		return
	}
	if scope != "global" {
		s.handlePutSiteDefense(w, r, principal, scope)
		return
	}
	var req struct {
		ExpectedETag string                `json:"expected_etag"`
		Defense      olsconf.DefenseConfig `json:"defense"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	confPath := s.Cfg.OLSConfigPath()
	data, _, _, err := olsconf.ReadConfigWithETag(confPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	doc, err := olsconf.Parse(string(data))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if derr := doc.SetDefenseConfig(req.Defense); derr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
		return
	}
	res, err := s.OLS.Apply(r.Context(), olsconf.ApplyRequest{
		TargetPath:   confPath,
		Candidate:    olsconf.Render(doc),
		ExpectedETag: req.ExpectedETag,
		Note:         "update defense config by " + principal.AuditActor(),
	})
	if err != nil {
		s.audit(principal.AuditActor(), "defense_update", confPath, "failed", clientIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(principal.AuditActor(), "defense_update", confPath, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFWDStatus(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	st, err := s.FWD.Aggregate(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFWDBans(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	st, err := s.FWD.Status(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFWDBan(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		IP     string `json:"ip"`
		TTL    uint64 `json:"ttl"`
		Source string `json:"source"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	canonical, err := s.FWD.Ban(r.Context(), req.IP, req.TTL, req.Source)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, firewalld.ErrBadArgument) || errors.Is(err, firewalld.ErrRemote) {
			status = http.StatusBadRequest
		}
		s.audit(principal.AuditActor(), "firewalld_ban", req.IP, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "firewalld_ban", canonical, "ok", clientIP(r), fmt.Sprintf("ttl=%d source=%s", req.TTL, req.Source))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": canonical})
}

func (s *Server) handleFWDUnban(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		IP string `json:"ip"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	canonical, err := s.FWD.Unban(r.Context(), req.IP)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, firewalld.ErrBadArgument) || errors.Is(err, firewalld.ErrRemote) {
			status = http.StatusBadRequest
		}
		s.audit(principal.AuditActor(), "firewalld_unban", req.IP, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "firewalld_unban", canonical, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": canonical})
}

func (s *Server) handleHtaccessList(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	sites, err := s.Sites.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	type item struct {
		Site    string `json:"site"`
		DocRoot string `json:"doc_root"`
		RelPath string `json:"rel_path"`
		Exists  bool   `json:"exists"`
	}
	out := make([]item, 0, len(sites))
	for _, st := range sites {
		if !principal.CanAccessSite(st.Name) {
			continue
		}
		_, err := site.ReadConfinedFile(st.DocRoot, ".htaccess", site.MaxHtaccessBytes)
		out = append(out, item{
			Site:    st.Name,
			DocRoot: st.DocRoot,
			RelPath: ".htaccess",
			Exists:  err == nil,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out})
}

func (s *Server) resolveSiteDocRoot(siteName string) (string, error) {
	if siteName == "" {
		return s.Cfg.SitesRoot, nil
	}
	st, err := s.Sites.Get(siteName)
	if err != nil {
		return "", err
	}
	return st.DocRoot, nil
}

func validateHtaccessRelPath(rel string) error {
	if err := site.ValidateRelPath(rel); err != nil {
		return err
	}
	if filepath.Base(rel) != ".htaccess" || filepath.Base(filepath.Clean(rel)) != ".htaccess" {
		return errors.New("only .htaccess files may be accessed here")
	}
	return nil
}

func (s *Server) confineWPRoot(wpRoot string) (string, error) {
	wpRoot = strings.TrimSpace(wpRoot)
	if wpRoot == "" {
		return "", nil
	}
	if !filepath.IsAbs(wpRoot) || strings.ContainsRune(wpRoot, 0) {
		return "", errors.New("wp_root must be an absolute path")
	}
	sitesRootClean := filepath.Clean(s.Cfg.SitesRoot)
	clean := filepath.Clean(wpRoot)
	rel, err := filepath.Rel(sitesRootClean, clean)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "/../") {
		return "", errors.New("wp_root must be strictly inside sites_root")
	}
	root, err := os.OpenRoot(sitesRootClean)
	if err != nil {
		return "", fmt.Errorf("open sites_root: %w", err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	f, err := root.Open(rel)
	if err != nil {
		return "", fmt.Errorf("wp_root rejected: %w", err)
	}
	info, statErr := f.Stat()
	_ = f.Close() //nolint:errcheck // best-effort file close
	if statErr != nil || !info.IsDir() {
		return "", errors.New("wp_root must be a directory inside sites_root")
	}
	sitesRootReal, err := filepath.EvalSymlinks(sitesRootClean)
	if err != nil {
		return "", fmt.Errorf("resolve sites_root: %w", err)
	}
	realTarget, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("resolve wp_root: %w", err)
	}
	realRel, err := filepath.Rel(sitesRootReal, realTarget)
	if err != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, "../") || strings.Contains(realRel, "/../") {
		return "", errors.New("wp_root escapes sites_root via symlink")
	}
	return realTarget, nil
}

func (s *Server) handleHtaccessGet(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	siteName := r.URL.Query().Get("site")
	rel := r.URL.Query().Get("path")
	if rel == "" {
		rel = ".htaccess"
	}
	if err := validateHtaccessRelPath(rel); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	docRoot, confinedRel, ok := s.authorizeAndResolveHtaccess(w, r, principal, siteName, rel)
	if !ok {
		return
	}
	data, err := site.ReadConfinedFile(docRoot, confinedRel, site.MaxHtaccessBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{"site": siteName, "path": rel, "content": "", "exists": false})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":    siteName,
		"path":    rel,
		"content": string(data),
		"etag":    store.SHA256Hex(data),
		"exists":  true,
	})
}

func (s *Server) handleHtaccessPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Site         string `json:"site"`
		Path         string `json:"path"`
		Content      string `json:"content"`
		ExpectedETag string `json:"expected_etag"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Path == "" {
		req.Path = ".htaccess"
	}
	auditTarget := sanitizeAuditField(req.Site+":"+req.Path, 192)
	if err := validateHtaccessRelPath(req.Path); err != nil {
		s.audit(principal.AuditActor(), "htaccess_update", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	docRoot, confinedRel, ok := s.authorizeAndResolveHtaccess(w, r, principal, req.Site, req.Path)
	if !ok {
		return
	}
	err := s.Store.LockFile("htaccess.lock", func() error {
		if req.ExpectedETag != "" {
			cur, rerr := site.ReadConfinedFile(docRoot, confinedRel, site.MaxHtaccessBytes)
			if rerr != nil {
				if errors.Is(rerr, os.ErrNotExist) {
					return olsconf.ErrETagConflict
				}
				return rerr
			}
			if store.SHA256Hex(cur) != req.ExpectedETag {
				return olsconf.ErrETagConflict
			}
		}
		return site.WriteConfinedHtaccess(docRoot, confinedRel, []byte(req.Content))
	})
	if err != nil {
		s.audit(principal.AuditActor(), "htaccess_update", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]string{"error": err.Error()})
		return
	}
	var epoch uint64
	epochBumped := false
	epochWarning := ""
	if e, berr := shm.BumpPolicyEpoch(s.Cfg.MetricsSHMPath); berr == nil {
		epoch = e
		epochBumped = true
	} else {
		epochWarning = berr.Error()
	}
	s.audit(principal.AuditActor(), "htaccess_save", auditTarget, "ok", clientIP(r), fmt.Sprintf("epoch_bumped=%v", epochBumped))
	resp := map[string]any{
		"ok":           true,
		"etag":         store.SHA256Hex([]byte(req.Content)),
		"epoch_bumped": epochBumped,
		"policy_epoch": epoch,
	}
	if epochWarning != "" {
		resp["epoch_warning"] = epochWarning
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHtaccessAudit(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Site    string `json:"site"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	auditTarget := req.Site
	if req.Content != "" && auditTarget == "" {
		auditTarget = "inline"
	}
	var data []byte
	if req.Content != "" {
		if principal.IsSiteRestricted() && !s.authorizeSite(w, r, principal, strings.TrimSpace(req.Site)) {
			return
		}
		data = []byte(req.Content)
	} else {
		rel := req.Path
		if rel == "" {
			rel = ".htaccess"
		}
		auditTarget = req.Site + ":" + rel
		if err := validateHtaccessRelPath(rel); err != nil {
			s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "failed", clientIP(r), err.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		docRoot, confinedRel, ok := s.authorizeAndResolveHtaccess(w, r, principal, req.Site, rel)
		if !ok {
			return
		}
		var err error
		data, err = site.ReadConfinedFile(docRoot, confinedRel, site.MaxHtaccessBytes)
		if err != nil {
			s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "failed", clientIP(r), err.Error())
			if errors.Is(err, os.ErrNotExist) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	tmpDir, err := os.MkdirTemp(s.Store.Dir(), "htaudit-*")
	if err != nil {
		s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }() //nolint:errcheck // best-effort temp audit dir cleanup
	target := filepath.Join(tmpDir, ".htaccess")
	if werr := os.WriteFile(target, data, 0o600); werr != nil { //nolint:gosec // G703: target is fixed ".htaccess" inside fresh os.MkdirTemp dir
		s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "failed", clientIP(r), werr.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": werr.Error()})
		return
	}
	rep, err := s.CLI.AuditHtaccess(r.Context(), target)
	if err != nil {
		s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "htaccess_audit", auditTarget, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleHtaccessExplain(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Site   string `json:"site"`
		URI    string `json:"uri"`
		Method string `json:"method"`
		IP     string `json:"ip"`
		Host   string `json:"host"`
		UA     string `json:"ua"`
		HTTPS  bool   `json:"https"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	auditTarget := req.Site + ":" + safeAuditTarget(req.URI)
	if !s.authorizeSite(w, r, principal, strings.TrimSpace(req.Site)) {
		return
	}
	docRoot, err := s.resolveSiteDocRoot(req.Site)
	if err != nil {
		s.audit(principal.AuditActor(), "htaccess_explain", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	raw, err := s.CLI.Explain(r.Context(), cli.ExplainRequest{
		Root:   docRoot,
		URI:    req.URI,
		Method: req.Method,
		IP:     req.IP,
		Host:   req.Host,
		UA:     req.UA,
		HTTPS:  req.HTTPS,
	})
	if err != nil {
		s.audit(principal.AuditActor(), "htaccess_explain", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "htaccess_explain", auditTarget, "ok", clientIP(r), "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(raw); werr != nil {
		return
	}
}

func (s *Server) handleOLSGet(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	confPath := s.Cfg.OLSConfigPath()
	data, etag, _, err := olsconf.ReadConfigWithETag(confPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	doc, err := olsconf.Parse(string(data))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"path":        confPath,
			"etag":        etag,
			"raw":         string(data),
			"parse_error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":           confPath,
		"etag":           etag,
		"raw":            string(data),
		"tuning":         doc.GetServerTuning(),
		"ext_processors": doc.ListExtProcessors(),
		"listeners":      doc.ListListeners(),
		"vhosts":         doc.ListVHosts(),
	})
}

func (s *Server) handleOLSPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		ExpectedETag  string                 `json:"expected_etag"`
		Raw           string                 `json:"raw"`
		Tuning        *olsconf.ServerTuning  `json:"tuning"`
		ExtProcessors []olsconf.ExtProcessor `json:"ext_processors"`
		StrictAudit   bool                   `json:"strict_audit"`
		Note          string                 `json:"note"`
		WPRoot        string                 `json:"wp_root"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	wpRoot, err := s.confineWPRoot(req.WPRoot)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	confPath := s.Cfg.OLSConfigPath()
	candidate := req.Raw
	if candidate == "" {
		data, _, _, rerr := olsconf.ReadConfigWithETag(confPath)
		if rerr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": rerr.Error()})
			return
		}
		doc, perr := olsconf.Parse(string(data))
		if perr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": perr.Error()})
			return
		}
		if req.Tuning != nil {
			if terr := doc.SetServerTuning(*req.Tuning); terr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": terr.Error()})
				return
			}
		}
		for _, ep := range req.ExtProcessors {
			if uerr := doc.UpdateExtProcessor(ep); uerr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
				return
			}
		}
		candidate = olsconf.Render(doc)
	}
	res, err := s.OLS.Apply(r.Context(), olsconf.ApplyRequest{
		TargetPath:   confPath,
		Candidate:    candidate,
		ExpectedETag: req.ExpectedETag,
		StrictAudit:  req.StrictAudit,
		Note:         req.Note,
		WPRoot:       wpRoot,
	})
	if err != nil {
		s.audit(principal.AuditActor(), "ols_config_apply", confPath, "failed", clientIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(principal.AuditActor(), "ols_config_apply", confPath, "ok", clientIP(r), "snapshot="+res.SnapshotID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSAudit(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Raw    string `json:"raw"`
		WPRoot string `json:"wp_root"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	auditTarget := s.Cfg.OLSConfigPath()
	if req.Raw != "" {
		auditTarget = "inline"
	}
	wpRoot, err := s.confineWPRoot(req.WPRoot)
	if err != nil {
		s.audit(principal.AuditActor(), "ols_audit", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := s.Cfg.OLSConfigPath()
	if req.Raw != "" {
		tmpDir, terr := os.MkdirTemp(s.Store.Dir(), "olsaudit-*")
		if terr != nil {
			s.audit(principal.AuditActor(), "ols_audit", auditTarget, "failed", clientIP(r), terr.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": terr.Error()})
			return
		}
		defer func() { _ = os.RemoveAll(tmpDir) }() //nolint:errcheck // best-effort temp audit dir cleanup
		target = filepath.Join(tmpDir, "httpd_config.conf")
		if werr := os.WriteFile(target, []byte(req.Raw), 0o600); werr != nil {
			s.audit(principal.AuditActor(), "ols_audit", auditTarget, "failed", clientIP(r), werr.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": werr.Error()})
			return
		}
	}
	rep, err := s.CLI.AuditOLSConfig(r.Context(), target, wpRoot)
	if err != nil {
		s.audit(principal.AuditActor(), "ols_audit", auditTarget, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "ols_audit", auditTarget, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleOLSSnapshots(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	snaps, err := s.Store.ListSnapshots()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
}

func (s *Server) handleOLSRollback(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req struct {
		ExpectedETag string `json:"expected_etag"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	res, err := s.OLS.Rollback(r.Context(), id, req.ExpectedETag)
	if err != nil {
		status := conflictOrBad(err)
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		s.audit(principal.AuditActor(), "ols_rollback", id, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(principal.AuditActor(), "ols_rollback", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSitesList(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	sites, err := s.Sites.ListSites()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if principal.IsSiteRestricted() {
		filtered := make([]site.Site, 0, len(sites))
		for _, st := range sites {
			if principal.CanAccessSite(st.Name) {
				filtered = append(filtered, st)
			}
		}
		sites = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleSitesCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req site.CreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, err := s.Sites.Create(r.Context(), req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "site_create", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "site_create", st.Name, "ok", clientIP(r), st.Template+" "+st.Domain)
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleSitesDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	if err := s.Sites.Delete(r.Context(), name); err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "site_delete", name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "site_delete", name, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSitesSSL(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	var req struct {
		Challenge       string   `json:"challenge"`
		DNSProviderID   string   `json:"dns_provider_id"`
		Domains         []string `json:"domains"`
		IncludeWildcard bool     `json:"include_wildcard"`
		Force           bool     `json:"force"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	st, err := s.Sites.Get(name)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	challenge := strings.ToLower(strings.TrimSpace(req.Challenge))
	if challenge == "" {
		challenge = acme.ChallengeHTTP01
	}
	domains := req.Domains
	if len(domains) == 0 {
		domains = []string{st.Domain}
		if challenge == acme.ChallengeDNS01 && req.IncludeWildcard && !strings.HasPrefix(st.Domain, "*.") {
			domains = append(domains, "*."+st.Domain)
		}
	}
	if principal.IsSiteRestricted() {
		if challenge == acme.ChallengeDNS01 || strings.TrimSpace(req.DNSProviderID) != "" {
			s.audit(principal.AuditActor(), "auth.scope_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", clientIP(r), "required_scope="+auth.ScopeAdmin+" reason=dns01_provider")
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":          "site-restricted operators cannot use global DNS-01 providers",
				"required_scope": auth.ScopeAdmin,
			})
			return
		}
		if req.IncludeWildcard {
			s.audit(principal.AuditActor(), "auth.site_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", clientIP(r), "wildcard_cert_denied")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "restricted users cannot issue wildcard certificates"})
			return
		}
		if !s.authorizeCertDomains(w, r, principal, domains) {
			return
		}
	}
	issued, status, err := s.issueCertificateByChallenge(r, domains, challenge, strings.TrimSpace(req.DNSProviderID), req.Force)
	if err != nil {
		s.audit(principal.AuditActor(), "site_ssl", name, "failed", clientIP(r), "challenge="+challenge+" "+err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.Sites.AttachSSL(r.Context(), name, issued.CertPath, issued.KeyPath)
	if err != nil {
		s.audit(principal.AuditActor(), "site_ssl", name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	s.recordCertSiteRef(issued.CertID, name)
	s.audit(principal.AuditActor(), "site_ssl", name, "ok", clientIP(r), strings.Join(domains, ",")+" challenge="+challenge)
	writeJSON(w, http.StatusOK, map[string]any{"site": updated, "certificate": issued})
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	s.settingsMu.RLock()
	cur := s.settings
	s.settingsMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":        cur,
		"tls_fingerprint": s.Certs.Fingerprint(),
		"tls_expires_at":  s.Certs.NotAfter().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req Settings
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := config.ValidateSecretPrefix(req.SecretPathPrefix); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	allowlist, err := config.ParseAllowlist(req.IPAllowlist)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.PanelDomain != "" {
		if err := config.ValidateDomain(req.PanelDomain); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	if req.IPAllowlist == nil {
		req.IPAllowlist = []string{}
	}
	dirURL := s.Cfg.ACMEDirectoryURL
	if dirURL == "" {
		if req.ACMEStaging {
			dirURL = acme.StagingDirectoryURL
		} else {
			dirURL = acme.ProductionDirectoryURL
		}
	}
	if err := s.ACME.SetConfig(dirURL, req.ACMEEmail); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	stagingVal := req.ACMEStaging
	if err := s.Store.WriteJSON(settingsFile, persistedSettings{
		IPAllowlist:      req.IPAllowlist,
		SecretPathPrefix: req.SecretPathPrefix,
		PanelDomain:      req.PanelDomain,
		ACMEStaging:      &stagingVal,
		ACMEEmail:        req.ACMEEmail,
	}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.settingsMu.Lock()
	s.settings = req
	s.settingsMu.Unlock()
	s.Auth.UpdatePolicy(allowlist, req.SecretPathPrefix)

	var certIssued *acme.IssuedCert
	if req.PanelDomain != "" && r.URL.Query().Get("issue_ssl") == "1" {
		if ic, err := s.ACME.EnsureCertificate(r.Context(), req.PanelDomain, false); err == nil {
			certIssued = &ic
		}
	}
	s.audit(principal.AuditActor(), "settings_update", "settings.json", "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":    req,
		"certificate": certIssued,
	})
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	events, err := s.Store.ReadAudit(limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func classifySiteError(err error) int {
	switch {
	case errors.Is(err, site.ErrSiteNotFound), errors.Is(err, store.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound
	case errors.Is(err, site.ErrSiteExists), errors.Is(err, site.ErrConflict), errors.Is(err, olsconf.ErrETagConflict), errors.Is(err, defense.ErrMalformedManagedBlock):
		return http.StatusConflict
	case errors.Is(err, site.ErrValidation), errors.Is(err, site.ErrBadSiteName), errors.Is(err, site.ErrBadTemplate),
		errors.Is(err, olsconf.ErrUnbalancedBraces), errors.Is(err, olsconf.ErrRoundTripFailed), errors.Is(err, olsconf.ErrAuditBlocked):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func conflictOrBad(err error) int {
	return classifySiteError(err)
}
