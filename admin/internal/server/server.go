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
	"os"
	posixpath "path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
	"github.com/web-casa/litehttpd/admin/internal/webui"
)

const (
	MaxJSONBodyBytes = 1 * 1024 * 1024
	settingsFile     = "settings.json"
	cspHeader        = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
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
	Version string
	Cfg     config.Config
	Store   *store.Store
	Auth    *auth.Manager
	Certs   *acme.CertManager
	ACME    *acme.Client
	CLI     *cli.Runner
	FWD     *firewalld.Client
	OLS     *olsconf.Transaction
	Sites   *site.Manager
	Proc    *shm.ProcCollector

	auditWriteErrors atomic.Uint64
	settingsMu       sync.RWMutex
	settings         Settings
	mux              *http.ServeMux
	uiFS             fs.FS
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
	uiFS, err := webui.FS()
	if err != nil {
		return nil, err
	}

	s := &Server{
		Version:  version,
		Cfg:      cfg,
		Store:    st,
		Auth:     authMgr,
		Certs:    certs,
		ACME:     acmeClient,
		CLI:      runner,
		FWD:      firewalld.NewClient(cfg.FirewalldSock),
		OLS:      tx,
		Sites:    siteMgr,
		Proc:     shm.NewProcCollector(),
		settings: settings,
		mux:      http.NewServeMux(),
		uiFS:     uiFS,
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
			return s.Certs.InstallAndReload(certPEM, keyPEM)
		}
		return nil
	}

	s.registerRoutes()
	return s, nil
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

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/setup/status", s.handleSetupStatus)
	s.mux.HandleFunc("POST /api/v1/setup", s.handleSetup)

	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.requireAuth(true, s.handleLogout))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(false, s.handleMe))
	s.mux.HandleFunc("POST /api/v1/auth/password", s.requireAuth(true, s.handleChangePassword))

	s.mux.HandleFunc("GET /api/v1/dashboard/metrics", s.requireAuth(false, s.handleMetrics))
	s.mux.HandleFunc("GET /api/v1/dashboard/stream", s.requireAuth(false, s.handleStream))

	s.mux.HandleFunc("GET /api/v1/capabilities", s.requireAuth(false, s.handleCapabilities))
	s.mux.HandleFunc("GET /api/v1/meta/fields", s.requireAuth(false, s.handleMetaFields))
	s.mux.HandleFunc("GET /api/v1/discover/ports", s.requireAuth(false, s.handleDiscoverPorts))

	s.mux.HandleFunc("GET /api/v1/proxies", s.requireAuth(false, s.handleProxiesList))
	s.mux.HandleFunc("POST /api/v1/proxies", s.requireAuth(true, s.handleProxiesCreate))
	s.mux.HandleFunc("PUT /api/v1/proxies/{name}", s.requireAuth(true, s.handleProxiesUpdate))
	s.mux.HandleFunc("DELETE /api/v1/proxies/{name}", s.requireAuth(true, s.handleProxiesDelete))

	s.mux.HandleFunc("GET /api/v1/defense", s.requireAuth(false, s.handleGetDefense))
	s.mux.HandleFunc("PUT /api/v1/defense", s.requireAuth(true, s.handlePutDefense))
	s.mux.HandleFunc("POST /api/v1/defense/preview", s.requireAuth(true, s.handleDefensePreview))

	s.mux.HandleFunc("GET /api/v1/firewalld/status", s.requireAuth(false, s.handleFWDStatus))
	s.mux.HandleFunc("GET /api/v1/firewalld/bans", s.requireAuth(false, s.handleFWDBans))
	s.mux.HandleFunc("POST /api/v1/firewalld/ban", s.requireAuth(true, s.handleFWDBan))
	s.mux.HandleFunc("POST /api/v1/firewalld/unban", s.requireAuth(true, s.handleFWDUnban))
	s.mux.HandleFunc("POST /api/v1/firewalld/flush", s.requireAuth(true, s.handleFWDFlush))

	s.mux.HandleFunc("GET /api/v1/htaccess/list", s.requireAuth(false, s.handleHtaccessList))
	s.mux.HandleFunc("GET /api/v1/htaccess/file", s.requireAuth(false, s.handleHtaccessGet))
	s.mux.HandleFunc("PUT /api/v1/htaccess/file", s.requireAuth(true, s.handleHtaccessPut))
	s.mux.HandleFunc("POST /api/v1/htaccess/audit", s.requireAuth(true, s.handleHtaccessAudit))
	s.mux.HandleFunc("POST /api/v1/htaccess/explain", s.requireAuth(true, s.handleHtaccessExplain))
	s.mux.HandleFunc("GET /api/v1/htaccess/snippets", s.requireAuth(false, s.handleHtaccessSnippets))

	s.mux.HandleFunc("GET /api/v1/ols/config", s.requireAuth(false, s.handleOLSGet))
	s.mux.HandleFunc("PUT /api/v1/ols/config", s.requireAuth(true, s.handleOLSPut))
	s.mux.HandleFunc("POST /api/v1/ols/audit", s.requireAuth(true, s.handleOLSAudit))
	s.mux.HandleFunc("GET /api/v1/ols/snapshots", s.requireAuth(false, s.handleOLSSnapshots))
	s.mux.HandleFunc("POST /api/v1/ols/snapshots/{id}/rollback", s.requireAuth(true, s.handleOLSRollback))
	s.mux.HandleFunc("GET /api/v1/ols/server", s.requireAuth(false, s.handleOLSServerGet))
	s.mux.HandleFunc("PUT /api/v1/ols/server", s.requireAuth(true, s.handleOLSServerPut))
	s.mux.HandleFunc("GET /api/v1/ols/listeners", s.requireAuth(false, s.handleOLSListenersList))
	s.mux.HandleFunc("POST /api/v1/ols/listeners", s.requireAuth(true, s.handleOLSListenerUpsert))
	s.mux.HandleFunc("PUT /api/v1/ols/listeners/{name}", s.requireAuth(true, s.handleOLSListenerUpsert))
	s.mux.HandleFunc("DELETE /api/v1/ols/listeners/{name}", s.requireAuth(true, s.handleOLSListenerDelete))
	s.mux.HandleFunc("GET /api/v1/ols/extprocessors", s.requireAuth(false, s.handleOLSExtProcessorsList))
	s.mux.HandleFunc("POST /api/v1/ols/extprocessors", s.requireAuth(true, s.handleOLSExtProcessorUpsert))
	s.mux.HandleFunc("PUT /api/v1/ols/extprocessors/{name}", s.requireAuth(true, s.handleOLSExtProcessorUpsert))
	s.mux.HandleFunc("DELETE /api/v1/ols/extprocessors/{name}", s.requireAuth(true, s.handleOLSExtProcessorDelete))
	s.mux.HandleFunc("GET /api/v1/ols/scripthandlers", s.requireAuth(false, s.handleOLSScriptHandlersList))
	s.mux.HandleFunc("POST /api/v1/ols/scripthandlers", s.requireAuth(true, s.handleOLSScriptHandlerUpsert))
	s.mux.HandleFunc("PUT /api/v1/ols/scripthandlers/{suffix}", s.requireAuth(true, s.handleOLSScriptHandlerUpsert))
	s.mux.HandleFunc("DELETE /api/v1/ols/scripthandlers/{suffix}", s.requireAuth(true, s.handleOLSScriptHandlerDelete))
	s.mux.HandleFunc("POST /api/v1/ols/test", s.requireAuth(true, s.handleOLSTest))
	s.mux.HandleFunc("POST /api/v1/ols/reload", s.requireAuth(true, s.handleOLSReload))

	s.mux.HandleFunc("GET /api/v1/sites", s.requireAuth(false, s.handleSitesList))
	s.mux.HandleFunc("POST /api/v1/sites", s.requireAuth(true, s.handleSitesCreate))
	s.mux.HandleFunc("GET /api/v1/sites/{name}/detail", s.requireAuth(false, s.handleSitesDetailGet))
	s.mux.HandleFunc("PUT /api/v1/sites/{name}/detail", s.requireAuth(true, s.handleSitesDetailPut))
	s.mux.HandleFunc("POST /api/v1/sites/{name}/ssl/custom", s.requireAuth(true, s.handleSitesCustomSSL))
	s.mux.HandleFunc("DELETE /api/v1/sites/{name}", s.requireAuth(true, s.handleSitesDelete))
	s.mux.HandleFunc("POST /api/v1/sites/{name}/ssl", s.requireAuth(true, s.handleSitesSSL))

	s.mux.HandleFunc("POST /api/v1/diag/probe", s.requireAuth(true, s.handleDiagProbe))
	s.mux.HandleFunc("POST /api/v1/diag/sse", s.requireAuth(true, s.handleDiagSSE))
	s.mux.HandleFunc("POST /api/v1/diag/ws", s.requireAuth(true, s.handleDiagWS))
	s.mux.HandleFunc("POST /api/v1/diag/route-preview", s.requireAuth(true, s.handleDiagRoutePreview))
	s.mux.HandleFunc("POST /api/v1/diag/inspect", s.requireAuth(true, s.handleDiagInspect))
	s.mux.HandleFunc("GET /api/v1/logs", s.requireAuth(false, s.handleLogs))
	s.mux.HandleFunc("GET /api/v1/certs", s.requireAuth(false, s.handleCertsList))

	s.mux.HandleFunc("GET /api/v1/settings", s.requireAuth(false, s.handleSettingsGet))
	s.mux.HandleFunc("PUT /api/v1/settings", s.requireAuth(true, s.handleSettingsPut))
	s.mux.HandleFunc("GET /api/v1/audit-log", s.requireAuth(false, s.handleAuditLog))
}

// ListenAndServe starts TCP HTTPS (if ListenAddr != "") and/or UDS (if ListenUDS != ""),
// runs the background ACME renewal loop, and shuts down gracefully on ctx cancellation.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if _, err := s.Auth.EnsureSetupToken(); err != nil {
		return fmt.Errorf("ensure setup token: %w", err)
	}

	s.ACME.StartRenewalLoop(ctx, 24*time.Hour, func() []string {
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
	return nil
}

func ensureSafeUDSDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat uds dir %s: %w", dir, err)
		}
		if merr := os.MkdirAll(dir, 0o750); merr != nil {
			return fmt.Errorf("mkdir uds dir %s: %w", dir, merr)
		}
		if cerr := os.Chmod(dir, 0o750); cerr != nil { //nolint:gosec // G302: newly created UDS dir allows group access for authorized local peers
			return fmt.Errorf("chmod uds dir %s: %w", dir, cerr)
		}
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("uds parent path %s is not a real directory", dir)
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("refusing world-writable uds parent dir %s (mode %04o)", dir, info.Mode().Perm())
	}
	return nil
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess auth.Session)

func rateLimitKey(r *http.Request) string {
	if uid, ok := peerUIDFromContext(r.Context()); ok {
		return fmt.Sprintf("unix:%d", uid)
	}
	return auth.RemoteIP(r)
}

func (s *Server) requireAuth(checkCSRF bool, next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.Auth.AllowAPIRequest(rateLimitKey(r)) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded"})
			return
		}
		_, sess, err := s.Auth.GetSession(r)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		if checkCSRF {
			if err := auth.VerifyCSRF(r, sess); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
				return
			}
		}
		next(w, r, sess)
	}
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
		if !strings.HasPrefix(canonical, "/") || strings.HasPrefix(canonical, "//") {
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

func (s *Server) audit(actor, action, target, result, remoteIP, detail string) {
	if err := s.Store.AppendAudit(store.AuditEvent{
		Actor:    actor,
		Action:   action,
		Target:   target,
		Result:   result,
		RemoteIP: remoteIP,
		Detail:   detail,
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
		s.audit(req.Username, "setup", "setup.json", "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	sid, sess, err := s.Auth.CreateSession(req.Username, ip)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, sid)
	s.audit(req.Username, "setup", "users.json", "ok", ip, "initial admin created")
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"csrf_token": sess.CSRFToken,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := rateLimitKey(r)
	if !s.Auth.AllowAuthRequest(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.Authenticate(req.Username, req.Password); err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, auth.ErrAuthBusy) {
			status = http.StatusServiceUnavailable
		}
		s.audit(req.Username, "login", "session", "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	sid, sess, err := s.Auth.CreateSession(req.Username, ip)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, sid)
	s.audit(req.Username, "login", "session", "ok", ip, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"csrf_token": sess.CSRFToken,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	s.Auth.RevokeSession(r)
	auth.ClearSessionCookie(w)
	s.audit(sess.Username, "logout", "session", "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, sess auth.Session) {
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.Authenticate(sess.Username, req.CurrentPassword); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current password incorrect"})
		return
	}
	if err := s.Auth.SetPassword(sess.Username, req.NewPassword); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sid, newSess, err := s.Auth.CreateSession(sess.Username, auth.RemoteIP(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, sid)
	s.audit(sess.Username, "password_change", sess.Username, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"csrf_token": newSess.CSRFToken,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	m, mErr := shm.ReadMetrics(s.Cfg.MetricsSHMPath)
	sys := s.Proc.Collect()
	resp := map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"shm":       m,
		"system":    sys,
	}
	if mErr != nil {
		resp["shm_error"] = mErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	errLogPath := s.Cfg.OLSErrorLogPath()
	logOffset := int64(0)
	if info, err := os.Stat(errLogPath); err == nil {
		if info.Size() > 4096 {
			logOffset = info.Size() - 4096
		}
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	sendTick := func() {
		m, merr := shm.ReadMetrics(s.Cfg.MetricsSHMPath)
		if merr != nil {
			m = shm.Metrics{}
		}
		sys := s.Proc.Collect()
		payload := map[string]any{
			"ts":     time.Now().UTC().Format(time.RFC3339),
			"shm":    m,
			"system": sys,
		}
		if b, err := json.Marshal(payload); err == nil {
			_, _ = fmt.Fprintf(w, "event: metrics\ndata: %s\n\n", b) //nolint:errcheck // client disconnect terminates SSE stream
		}
		lines, newOff := tailNewLines(errLogPath, logOffset)
		logOffset = newOff
		for _, ln := range lines {
			if b, err := json.Marshal(map[string]string{"line": ln}); err == nil {
				_, _ = fmt.Fprintf(w, "event: log\ndata: %s\n\n", b) //nolint:errcheck // client disconnect terminates SSE stream
			}
		}
		flusher.Flush()
	}

	sendTick()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := s.Auth.ValidateSession(r); err != nil {
				return
			}
			sendTick()
		}
	}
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

func (s *Server) handleGetDefense(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	scope := normalizeDefenseScope(r.URL.Query().Get("scope"))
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

func (s *Server) handlePutDefense(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	scope := normalizeDefenseScope(r.URL.Query().Get("scope"))
	if scope != "global" {
		s.handlePutSiteDefense(w, r, sess, scope)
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
		Note:         "update defense config by " + sess.Username,
	})
	if err != nil {
		s.audit(sess.Username, "defense_update", confPath, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(sess.Username, "defense_update", confPath, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFWDStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := s.FWD.Aggregate(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFWDBans(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st, err := s.FWD.Status(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFWDBan(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
		s.audit(sess.Username, "firewalld_ban", req.IP, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "firewalld_ban", canonical, "ok", auth.RemoteIP(r), fmt.Sprintf("ttl=%d source=%s", req.TTL, req.Source))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": canonical})
}

func (s *Server) handleFWDUnban(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
		s.audit(sess.Username, "firewalld_unban", req.IP, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "firewalld_unban", canonical, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": canonical})
}

func (s *Server) handleHtaccessList(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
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

func (s *Server) handleHtaccessGet(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	siteName := r.URL.Query().Get("site")
	rel := r.URL.Query().Get("path")
	if rel == "" {
		rel = ".htaccess"
	}
	if err := validateHtaccessRelPath(rel); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	docRoot, err := s.resolveSiteDocRoot(siteName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	data, err := site.ReadConfinedFile(docRoot, rel, site.MaxHtaccessBytes)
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

func (s *Server) handleHtaccessPut(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
	if err := validateHtaccessRelPath(req.Path); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	docRoot, err := s.resolveSiteDocRoot(req.Site)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	err = s.Store.LockFile("htaccess.lock", func() error {
		if req.ExpectedETag != "" {
			cur, rerr := site.ReadConfinedFile(docRoot, req.Path, site.MaxHtaccessBytes)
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
		return site.WriteConfinedHtaccess(docRoot, req.Path, []byte(req.Content))
	})
	if err != nil {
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
	s.audit(sess.Username, "htaccess_save", req.Site+":"+req.Path, "ok", auth.RemoteIP(r), fmt.Sprintf("epoch_bumped=%v", epochBumped))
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

func (s *Server) handleHtaccessAudit(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		Site    string `json:"site"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var data []byte
	if req.Content != "" {
		data = []byte(req.Content)
	} else {
		rel := req.Path
		if rel == "" {
			rel = ".htaccess"
		}
		if err := validateHtaccessRelPath(rel); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		docRoot, err := s.resolveSiteDocRoot(req.Site)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		data, err = site.ReadConfinedFile(docRoot, rel, site.MaxHtaccessBytes)
		if err != nil {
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
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }() //nolint:errcheck // best-effort temp audit dir cleanup
	target := filepath.Join(tmpDir, ".htaccess")
	if werr := os.WriteFile(target, data, 0o600); werr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": werr.Error()})
		return
	}
	rep, err := s.CLI.AuditHtaccess(r.Context(), target)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleHtaccessExplain(w http.ResponseWriter, r *http.Request, _ auth.Session) {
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
	docRoot, err := s.resolveSiteDocRoot(req.Site)
	if err != nil {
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
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(raw); werr != nil {
		return
	}
}

func (s *Server) handleOLSGet(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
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

func (s *Server) handleOLSPut(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
		s.audit(sess.Username, "ols_config_apply", confPath, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(sess.Username, "ols_config_apply", confPath, "ok", auth.RemoteIP(r), "snapshot="+res.SnapshotID)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSAudit(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var req struct {
		Raw    string `json:"raw"`
		WPRoot string `json:"wp_root"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	wpRoot, err := s.confineWPRoot(req.WPRoot)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target := s.Cfg.OLSConfigPath()
	if req.Raw != "" {
		tmpDir, terr := os.MkdirTemp(s.Store.Dir(), "olsaudit-*")
		if terr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": terr.Error()})
			return
		}
		defer func() { _ = os.RemoveAll(tmpDir) }() //nolint:errcheck // best-effort temp audit dir cleanup
		target = filepath.Join(tmpDir, "httpd_config.conf")
		if werr := os.WriteFile(target, []byte(req.Raw), 0o600); werr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": werr.Error()})
			return
		}
	}
	rep, err := s.CLI.AuditOLSConfig(r.Context(), target, wpRoot)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleOLSSnapshots(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	snaps, err := s.Store.ListSnapshots()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
}

func (s *Server) handleOLSRollback(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
		s.audit(sess.Username, "ols_rollback", id, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(sess.Username, "ols_rollback", id, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSitesList(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	sites, err := s.Sites.ListSites()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (s *Server) handleSitesCreate(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req site.CreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, err := s.Sites.Create(r.Context(), req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "site_create", req.Name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "site_create", st.Name, "ok", auth.RemoteIP(r), st.Template+" "+st.Domain)
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleSitesDelete(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
	if err := s.Sites.Delete(r.Context(), name); err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "site_delete", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "site_delete", name, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSitesSSL(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
	var req struct {
		Force bool `json:"force"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	st, err := s.Sites.Get(name)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	issued, err := s.ACME.EnsureCertificate(r.Context(), st.Domain, req.Force)
	if err != nil {
		s.audit(sess.Username, "site_ssl", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	updated, err := s.Sites.AttachSSL(r.Context(), name, issued.CertPath, issued.KeyPath)
	if err != nil {
		s.audit(sess.Username, "site_ssl", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "site_ssl", name, "ok", auth.RemoteIP(r), st.Domain)
	writeJSON(w, http.StatusOK, map[string]any{"site": updated, "certificate": issued})
}

func (s *Server) handleSettingsGet(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	s.settingsMu.RLock()
	cur := s.settings
	s.settingsMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":        cur,
		"tls_fingerprint": s.Certs.Fingerprint(),
		"tls_expires_at":  s.Certs.NotAfter().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request, sess auth.Session) {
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
	s.audit(sess.Username, "settings_update", "settings.json", "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":    req,
		"certificate": certIssued,
	})
}

func (s *Server) handleAuditLog(w http.ResponseWriter, r *http.Request, _ auth.Session) {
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
