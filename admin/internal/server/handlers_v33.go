package server

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/alerts"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/diff"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/healthmon"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
	"github.com/web-casa/litehttpd/admin/internal/telemetry"
)

const (
	maxBundleHTTPBodyBytes = bundle.MaxBundleBytes + 256*1024
	bundleSitesLockName    = "sites.lock"
	bundleSitesFileName    = "sites.json"
	bundleAlertRulesFile   = "alert_rules.json"
	bundleExportFilename   = "litehttpd-config-bundle-v1.json"
	bundleSigningKeyFile   = "bundle_preview.key"
	bundleSigningKeyLock   = "bundle_preview.key.lock"
	bundleHtaccessLockName = "htaccess.lock"
	maxBundleLBSlots       = site.MaxLoadBalancerSlots
)

var (
	bundlePHPVersionRE = regexp.MustCompile(`^lsphp\d{2}$`)
	bundleSafeIDRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

func (s *Server) rtReportDir() string {
	if strings.TrimSpace(s.RTReportDir) != "" {
		return s.RTReportDir
	}
	return shm.DefaultRTReportDir
}

func (s *Server) evaluateManagedCertAlerts() {
	if s.Alerts == nil {
		return
	}
	seen := make(map[string]bool)
	if s.Sites != nil {
		if certs, err := s.Sites.ListCertificates(context.Background()); err == nil {
			for _, ci := range certs {
				if ci.Error != "" || ci.Domain == "" {
					continue
				}
				seen[filepath.Clean(ci.CertPath)] = true
				s.Alerts.EvaluateCert(ci.Domain, float64(ci.DaysRemaining))
			}
		}
	}
	if s.ACME != nil {
		if metas, err := s.ACME.ListCertMeta(); err == nil {
			for _, meta := range metas {
				cleanPath := filepath.Clean(meta.CertPath)
				if seen[cleanPath] || len(meta.Domains) == 0 {
					continue
				}
				if days, ok := certDaysRemainingFromFile(cleanPath); ok {
					s.Alerts.EvaluateCert(meta.Domains[0], days)
				}
			}
		}
	}
}

func certDaysRemainingFromFile(path string) (float64, bool) {
	data, _, err := store.ReadRegularBounded(path, 1<<20)
	if err != nil {
		return 0, false
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return 0, false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, false
	}
	return leaf.NotAfter.Sub(time.Now().UTC()).Hours() / 24, true
}

// --- 1. Access Lists ---

func classifyAccessListError(err error) int {
	switch {
	case errors.Is(err, accesslist.ErrValidation):
		return http.StatusBadRequest
	case errors.Is(err, accesslist.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, accesslist.ErrConflict), errors.Is(err, accesslist.ErrReferenced):
		return http.StatusConflict
	default:
		return classifySiteError(err)
	}
}

func (s *Server) handleAccessListsList(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	items, err := s.AccessLists.List()
	if err != nil {
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []accesslist.AccessList{}
	}
	if principal.IsSiteRestricted() {
		type restrictedAccessListRef struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			IPMode       string `json:"ip_mode"`
			EdgeAuthMode string `json:"edge_auth_mode,omitempty"`
			UpdatedAt    string `json:"updated_at"`
		}
		refs := make([]restrictedAccessListRef, 0, len(items))
		for _, al := range items {
			refs = append(refs, restrictedAccessListRef{
				ID:           al.ID,
				Name:         al.Name,
				IPMode:       al.IPMode,
				EdgeAuthMode: al.EdgeAuthMode,
				UpdatedAt:    al.UpdatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items":   refs,
			"presets": []string{},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"presets": accesslist.PresetNames(),
	})
}

func (s *Server) handleAccessListCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req accesslist.CreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	item, keys, err := s.AccessLists.Create(r.Context(), req)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_create", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	if keys == nil {
		keys = []accesslist.CreatedAPIKey{}
	}
	s.audit(principal.AuditActor(), "access_list_create", item.ID, "ok", clientIP(r), item.Name)
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":             item,
		"created_api_keys": keys,
	})
}

func (s *Server) handleAccessListUpdate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req accesslist.UpdateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.AccessLists.Update(r.Context(), id, req)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_update", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	synced, _ := s.Sites.ListSitesUsingAccessList(id) //nolint:errcheck // best-effort reporting after committed update
	if synced == nil {
		synced = []string{}
	}
	s.audit(principal.AuditActor(), "access_list_update", id, "ok", clientIP(r), fmt.Sprintf("synced=%d", len(synced)))
	writeJSON(w, http.StatusOK, map[string]any{
		"item":         item,
		"synced_sites": synced,
	})
}

func (s *Server) handleAccessListDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	force := parseBoolQuery(r.URL.Query().Get("force"))
	if err := accesslist.ValidateID(id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var (
		refs        []string
		unbound     = []string{}
		conflictRef bool
		respStatus  int
		respErr     error
	)
	lockErr := s.AccessLists.WithLock(r.Context(), func() error {
		var err error
		refs, err = s.Sites.ListSitesUsingAccessList(id)
		if err != nil {
			respStatus = http.StatusInternalServerError
			respErr = err
			return err
		}
		if len(refs) > 0 && !force {
			conflictRef = true
			return nil
		}
		if force && len(refs) > 0 {
			unbound, err = s.Sites.UnbindAccessListFromSites(r.Context(), id)
			if err != nil {
				respStatus = classifySiteError(err)
				respErr = err
				return err
			}
			if unbound == nil {
				unbound = []string{}
			}
		}
		if derr := s.AccessLists.DeleteLocked(id, refs, force); derr != nil {
			respStatus = classifyAccessListError(derr)
			respErr = derr
			return derr
		}
		return nil
	})
	if conflictRef {
		s.audit(principal.AuditActor(), "access_list_delete", id, "denied", clientIP(r), "referenced by sites")
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":            "access list is referenced by sites; pass force=true to unbind and delete",
			"referenced_sites": refs,
		})
		return
	}
	if lockErr != nil {
		if respErr == nil {
			respErr = lockErr
			respStatus = classifyAccessListError(lockErr)
		}
		s.audit(principal.AuditActor(), "access_list_delete", id, "failed", clientIP(r), respErr.Error())
		writeJSON(w, respStatus, map[string]string{"error": respErr.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_delete", id, "ok", clientIP(r), fmt.Sprintf("force=%v unbound=%d", force, len(unbound)))
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":       true,
		"unbound_sites": unbound,
	})
}

func (s *Server) handleAccessListUserUpsert(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req accesslist.BasicUserInput
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.AccessLists.AddBasicUser(r.Context(), id, req)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_user_upsert", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_user_upsert", id, "ok", clientIP(r), "user="+sanitizeAuditField(req.Username, 64))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleAccessListUserDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	username := r.PathValue("username")
	item, err := s.AccessLists.RemoveBasicUser(r.Context(), id, username)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_user_delete", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_user_delete", id, "ok", clientIP(r), "user="+sanitizeAuditField(username, 64))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleAccessListKeyCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req struct {
		Label string `json:"label"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	item, createdKey, err := s.AccessLists.CreateAPIKey(r.Context(), id, req.Label)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_key_create", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_key_create", id, "ok", clientIP(r), "key_id="+createdKey.Entry.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":        item,
		"created_key": createdKey,
	})
}

func (s *Server) handleAccessListKeyDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	keyID := r.PathValue("keyId")
	item, err := s.AccessLists.RevokeAPIKey(r.Context(), id, keyID)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_key_delete", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_key_delete", id, "ok", clientIP(r), "key_id="+sanitizeAuditField(keyID, 32))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleSiteAccessListPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	var req struct {
		AccessListID string `json:"access_list_id"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	alID := strings.TrimSpace(req.AccessListID)
	var (
		st         site.Site
		respStatus int
		respErr    error
	)
	// Hold access_lists.lock -> sites.lock -> olsconf.lock to eliminate bind vs delete race.
	lockErr := s.AccessLists.WithLock(r.Context(), func() error {
		var listPtr *accesslist.AccessList
		if alID != "" {
			al, err := s.AccessLists.GetRawLocked(alID)
			if err != nil {
				respStatus = classifyAccessListError(err)
				respErr = err
				return err
			}
			listPtr = &al
		}
		bound, err := s.Sites.BindAccessList(r.Context(), name, listPtr)
		if err != nil {
			respStatus = classifySiteError(err)
			respErr = err
			return err
		}
		st = bound
		return nil
	})
	if lockErr != nil {
		if respErr == nil {
			respErr = lockErr
			respStatus = classifyAccessListError(lockErr)
		}
		s.audit(principal.AuditActor(), "site_access_list_bind", name, "failed", clientIP(r), respErr.Error())
		writeJSON(w, respStatus, map[string]string{"error": respErr.Error()})
		return
	}
	s.audit(principal.AuditActor(), "site_access_list_bind", name, "ok", clientIP(r), "access_list_id="+alID)
	writeJSON(w, http.StatusOK, map[string]any{"site": st})
}

// --- 2. Health Monitor ---

func (s *Server) handleHealthMonStatus(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	items, err := s.HealthMon.Status()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []healthmon.SiteStatus{}
	}
	if principal.IsSiteRestricted() {
		filtered := make([]healthmon.SiteStatus, 0, len(items))
		for _, item := range items {
			if principal.CanAccessSite(item.SiteName) {
				filtered = append(filtered, item)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleHealthMonHistory(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	siteName := strings.TrimSpace(r.URL.Query().Get("site"))
	if siteName == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "site query parameter is required"})
		return
	}
	if !s.authorizeSite(w, r, principal, siteName) {
		return
	}
	backends, err := s.HealthMon.History(siteName)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if backends == nil {
		backends = []healthmon.BackendHistory{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"site":     siteName,
		"backends": backends,
	})
}

func (s *Server) handleHealthMonConfigGet(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	siteName := strings.TrimSpace(r.PathValue("site"))
	if !s.authorizeSite(w, r, principal, siteName) {
		return
	}
	if _, err := s.Sites.Get(siteName); err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": s.HealthMon.GetConfig(siteName)})
}

func (s *Server) handleHealthMonConfigPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	siteName := strings.TrimSpace(r.PathValue("site"))
	if !s.authorizeSite(w, r, principal, siteName) {
		return
	}
	if _, err := s.Sites.Get(siteName); err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	var req healthmon.SiteConfig
	if !decodeJSON(w, r, &req) {
		return
	}
	saved, err := s.HealthMon.SetConfig(r.Context(), siteName, req)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, healthmon.ErrValidation) {
			status = http.StatusBadRequest
		}
		s.audit(principal.AuditActor(), "healthmon_config_update", siteName, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "healthmon_config_update", siteName, "ok", clientIP(r), fmt.Sprintf("enabled=%v auto_eject=%v", saved.Enabled, saved.AutoEject))
	writeJSON(w, http.StatusOK, map[string]any{"config": saved})
}

func (s *Server) handleHealthMonProbe(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	siteName := strings.TrimSpace(r.PathValue("site"))
	if !s.authorizeSite(w, r, principal, siteName) {
		return
	}
	st, err := s.HealthMon.ProbeSite(r.Context(), siteName)
	if err != nil {
		s.audit(principal.AuditActor(), "healthmon_probe", siteName, "failed", clientIP(r), err.Error())
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "healthmon_probe", siteName, "ok", clientIP(r), fmt.Sprintf("backends=%d", len(st.Backends)))
	writeJSON(w, http.StatusOK, map[string]any{"status": st})
}

// --- 3. RTReport / Telemetry / Prometheus ---

func (s *Server) handleTelemetryRTReport(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	snap, _ := shm.ReadRTReport(s.rtReportDir()) //nolint:errcheck // returns empty sampled snapshot when OLS rtreport dir is unavailable
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleTelemetrySeries(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	tier := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("tier")))
	if tier == "" {
		tier = telemetry.Tier1h
	}
	if tier != telemetry.Tier1h && tier != telemetry.Tier24h && tier != telemetry.Tier7d {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tier must be one of: 1h, 24h, 7d"})
		return
	}
	pts := s.Telemetry.Series(tier)
	if pts == nil {
		pts = []telemetry.Point{}
	}
	latestSample := s.Telemetry.Latest()
	var latest *telemetry.Point
	if latestSample.Point.TS > 0 {
		pt := latestSample.Point
		latest = &pt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tier":   tier,
		"points": pts,
		"latest": latest,
	})
}

func (s *Server) handleMetricsPrometheus(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	in := telemetry.PromInput{}
	if m, err := shm.ReadMetrics(s.Cfg.MetricsSHMPath); err == nil && m.Available {
		in.SHM = &m
	}
	if rt, err := shm.ReadRTReport(s.rtReportDir()); err == nil {
		in.RTReport = &rt
	}
	sys := s.Proc.Collect()
	in.System = &sys

	in.Certs = s.collectPromCerts(r.Context())
	in.Upstreams = s.collectPromUpstreams()
	if s.Alerts != nil {
		st := s.Alerts.Stats()
		in.Alerts = telemetry.PromAlerts{
			SentTotal:    st.SentTotal,
			DroppedTotal: st.DroppedTotal,
		}
	}

	out := telemetry.RenderPrometheus(in)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(out); err != nil {
		return
	}
}

func (s *Server) collectPromCerts(ctx context.Context) []telemetry.PromCert {
	var out []telemetry.PromCert
	seen := make(map[string]bool)
	if s.Sites != nil {
		if certs, err := s.Sites.ListCertificates(ctx); err == nil {
			for _, ci := range certs {
				if ci.Error != "" || ci.Domain == "" {
					continue
				}
				seen[filepath.Clean(ci.CertPath)] = true
				out = append(out, telemetry.PromCert{
					Domain:        ci.Domain,
					DaysRemaining: float64(ci.DaysRemaining),
				})
			}
		}
	}
	if s.ACME != nil {
		if metas, err := s.ACME.ListCertMeta(); err == nil {
			for _, meta := range metas {
				cleanPath := filepath.Clean(meta.CertPath)
				if seen[cleanPath] || len(meta.Domains) == 0 {
					continue
				}
				if days, ok := certDaysRemainingFromFile(cleanPath); ok {
					out = append(out, telemetry.PromCert{
						Domain:        meta.Domains[0],
						DaysRemaining: days,
					})
				}
			}
		}
	}
	return out
}

func (s *Server) collectPromUpstreams() []telemetry.PromUpstream {
	if s.HealthMon == nil {
		return nil
	}
	statuses, err := s.HealthMon.Status()
	if err != nil {
		return nil
	}
	var out []telemetry.PromUpstream
	for _, st := range statuses {
		for _, be := range st.Backends {
			if be.Healthy == nil {
				continue
			}
			out = append(out, telemetry.PromUpstream{
				Site:      st.SiteName,
				Backend:   be.BackendID,
				Healthy:   *be.Healthy,
				LatencyMs: float64(be.LastRTMs),
			})
		}
	}
	return out
}

// --- 4. Access Log Live Tail (SSE) ---

type accessLogFilter struct {
	statusClass string
	ip          string
	queryLower  string
}

func parseAccessLogFilter(r *http.Request) (accessLogFilter, error) {
	q := r.URL.Query()
	statusClass := strings.ToLower(strings.TrimSpace(q.Get("status")))
	switch statusClass {
	case "", "2xx", "3xx", "4xx", "5xx":
	default:
		return accessLogFilter{}, errors.New("status filter must be one of: 2xx, 3xx, 4xx, 5xx")
	}
	return accessLogFilter{
		statusClass: statusClass,
		ip:          strings.TrimSpace(q.Get("ip")),
		queryLower:  strings.ToLower(strings.TrimSpace(q.Get("q"))),
	}, nil
}

func (f accessLogFilter) matches(ev diag.AccessLogEvent) bool {
	if f.statusClass != "" {
		switch f.statusClass {
		case "2xx":
			if ev.Status < 200 || ev.Status >= 300 {
				return false
			}
		case "3xx":
			if ev.Status < 300 || ev.Status >= 400 {
				return false
			}
		case "4xx":
			if ev.Status < 400 || ev.Status >= 500 {
				return false
			}
		case "5xx":
			if ev.Status < 500 || ev.Status >= 600 {
				return false
			}
		}
	}
	if f.ip != "" && ev.ClientIP != f.ip {
		return false
	}
	if f.queryLower != "" {
		if !strings.Contains(strings.ToLower(ev.Raw), f.queryLower) &&
			!strings.Contains(strings.ToLower(ev.Path), f.queryLower) {
			return false
		}
	}
	return true
}

func (s *Server) revalidateStreamPrincipal(r *http.Request, principal auth.Principal, target string) bool {
	if principal.IsSession() {
		if _, err := s.Auth.ValidateSession(r); err != nil {
			s.audit(principal.AuditActor(), "stream_terminated", target, "denied", clientIP(r), err.Error())
			return false
		}
		return true
	}
	bearerVal, ok := extractBearerToken(strings.TrimSpace(r.Header.Get("Authorization")))
	if !ok {
		s.audit(principal.AuditActor(), "stream_terminated", target, "denied", clientIP(r), "missing bearer token")
		return false
	}
	if _, err := s.Auth.ValidateBearerNoQuota(bearerVal); err != nil {
		s.audit(principal.AuditActor(), "stream_terminated", target, "denied", clientIP(r), err.Error())
		return false
	}
	return true
}

func (s *Server) handleAccessLogStream(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	filter, ferr := parseAccessLogFilter(r)
	if ferr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": ferr.Error()})
		return
	}
	siteName := strings.TrimSpace(r.URL.Query().Get("site"))
	baseRoot, relPath, rerr := diag.ResolveAccessLogPath(s.Cfg.OLSRoot, siteName)
	if rerr != nil {
		status := http.StatusBadRequest
		if strings.Contains(rerr.Error(), "not found") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": rerr.Error()})
		return
	}

	streamCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	startFromEnd := true
	ready := make(chan struct{})
	evCh, errCh, statsFn, cleanup, serr := s.AccessLog.SubscribeWithStats(streamCtx, diag.StreamOptions{
		BaseRoot:     baseRoot,
		RelPath:      relPath,
		PrincipalKey: principal.Kind + ":" + principal.ID,
		StartFromEnd: &startFromEnd,
		IncludeQuery: false,
		Ready:        ready,
	})
	if serr != nil {
		if errors.Is(serr, diag.ErrTooManyStreams) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": serr.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": serr.Error()})
		return
	}
	defer cleanup()

	select {
	case <-ready:
	case <-streamCtx.Done():
		return
	}

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	sendStats := func() bool {
		b, err := json.Marshal(statsFn())
		if err != nil {
			return true
		}
		return writeSSEEvent(w, rc, flusher, "stats", b)
	}
	if !sendStats() {
		return
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case err, open := <-errCh:
			if open && err != nil {
				s.audit(principal.AuditActor(), "stream_terminated", "/api/v1/diag/access-log/stream", "failed", clientIP(r), err.Error())
			}
			return
		case ev, open := <-evCh:
			if !open {
				return
			}
			if !filter.matches(ev) {
				continue
			}
			if b, err := json.Marshal(ev); err == nil {
				if !writeSSEEvent(w, rc, flusher, "log", b) {
					return
				}
			}
		case <-ticker.C:
			if !s.revalidateStreamPrincipal(r, principal, "/api/v1/diag/access-log/stream") {
				return
			}
			if !sendStats() {
				return
			}
		}
	}
}

// --- 5. Firewalld Dynamic Whitelist ---

func classifyFirewalldWhitelistError(err error) int {
	if errors.Is(err, firewalld.ErrBadArgument) {
		return http.StatusBadRequest
	}
	if errors.Is(err, firewalld.ErrRemote) {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "parent_ban_conflict") || strings.Contains(msg, "overlaps static protected") || strings.Contains(msg, "err protected") || strings.Contains(msg, ": protected") {
			return http.StatusConflict
		}
		if strings.Contains(msg, "not_found") {
			return http.StatusNotFound
		}
		return http.StatusBadRequest
	}
	return http.StatusBadGateway
}

func (s *Server) handleFWDWhitelistList(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	wl, err := s.FWD.WhitelistList(r.Context())
	if err != nil {
		writeJSON(w, classifyFirewalldWhitelistError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, wl)
}

func (s *Server) handleFWDWhitelistAdd(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Target string `json:"target"`
		Note   string `json:"note"`
		Force  bool   `json:"force"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.FWD.WhitelistAdd(r.Context(), req.Target, req.Note, req.Force)
	if err != nil {
		s.audit(principal.AuditActor(), "firewalld_whitelist_add", req.Target, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyFirewalldWhitelistError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "firewalld_whitelist_add", req.Target, "ok", clientIP(r), fmt.Sprintf("force=%v", req.Force))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

func (s *Server) handleFWDWhitelistDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Target string `json:"target"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res, err := s.FWD.WhitelistDelete(r.Context(), req.Target)
	if err != nil {
		s.audit(principal.AuditActor(), "firewalld_whitelist_delete", req.Target, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyFirewalldWhitelistError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "firewalld_whitelist_delete", req.Target, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "result": res})
}

// --- 6. Alerts Center ---

func classifyAlertsError(err error) int {
	switch {
	case errors.Is(err, alerts.ErrChannelNotFound):
		return http.StatusNotFound
	case errors.Is(err, alerts.ErrInvalidChannel):
		return http.StatusBadRequest
	case errors.Is(err, alerts.ErrVaultKeyMissing), errors.Is(err, alerts.ErrVaultKeyCorrupt):
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) handleAlertChannelsList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	items, err := s.AlertsVault.List()
	if err != nil {
		writeJSON(w, classifyAlertsError(err), map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []alerts.ChannelView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAlertChannelCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req alerts.ChannelInput
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.AlertsVault.Create(req)
	if err != nil {
		s.audit(principal.AuditActor(), "alert_channel_create", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAlertsError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "alert_channel_create", item.ID, "ok", clientIP(r), "type="+item.Type)
	writeJSON(w, http.StatusCreated, map[string]any{"item": item})
}

func (s *Server) handleAlertChannelUpdate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req alerts.ChannelInput
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.AlertsVault.Update(id, req)
	if err != nil {
		s.audit(principal.AuditActor(), "alert_channel_update", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAlertsError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "alert_channel_update", item.ID, "ok", clientIP(r), "type="+item.Type)
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleAlertChannelDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	if err := s.AlertsVault.Delete(id); err != nil {
		s.audit(principal.AuditActor(), "alert_channel_delete", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAlertsError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "alert_channel_delete", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleAlertChannelTest(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	if err := s.Alerts.TestChannel(r.Context(), id); err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, alerts.ErrChannelNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, alerts.ErrVaultKeyMissing) || errors.Is(err, alerts.ErrVaultKeyCorrupt) {
			status = http.StatusInternalServerError
		}
		s.audit(principal.AuditActor(), "alert_channel_test", id, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "alert_channel_test", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAlertRulesList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	items := s.Alerts.Rules()
	if items == nil {
		items = []alerts.Rule{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAlertRulesPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Items []alerts.Rule `json:"items"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Alerts.UpdateRules(req.Items); err != nil {
		s.audit(principal.AuditActor(), "alert_rules_update", "alert_rules.json", "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "alert_rules_update", "alert_rules.json", "ok", clientIP(r), fmt.Sprintf("count=%d", len(req.Items)))
	writeJSON(w, http.StatusOK, map[string]any{"items": s.Alerts.Rules()})
}

func (s *Server) handleAlertHistory(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= alerts.MaxHistoryEntries {
			limit = n
		}
	}
	items := s.Alerts.History(limit)
	if items == nil {
		items = []alerts.HistoryEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"stats": s.Alerts.Stats(),
	})
}

// --- 7. Snapshots Unified Diff & Multi-File Snapshots ---

func (s *Server) allowedOLSConfigRoots() []string {
	if roots := s.OLS.GetAllowedRoots(); len(roots) > 0 {
		return roots
	}
	if strings.TrimSpace(s.Cfg.OLSRoot) != "" {
		return []string{filepath.Join(filepath.Clean(s.Cfg.OLSRoot), "conf")}
	}
	return nil
}

func confineOLSConfigFile(rawPath string, roots []string) (rootDir, relPath string, err error) {
	if !filepath.IsAbs(rawPath) || strings.ContainsRune(rawPath, 0) {
		return "", "", errors.New("snapshot target path must be absolute")
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == filepath.Separator }) {
		if seg == ".." {
			return "", "", errors.New("snapshot target path must not contain '..'")
		}
	}
	clean := filepath.Clean(rawPath)
	for _, r := range roots {
		cr := filepath.Clean(r)
		rel, rerr := filepath.Rel(cr, clean)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			continue
		}
		if baseReal, berr := filepath.EvalSymlinks(cr); berr == nil {
			if targetReal, terr := filepath.EvalSymlinks(clean); terr == nil {
				rrel, rrErr := filepath.Rel(baseReal, targetReal)
				if rrErr != nil || rrel == "." || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
					return "", "", errors.New("snapshot target escapes allowed OLS config root via symlink")
				}
			} else if !errors.Is(terr, os.ErrNotExist) {
				return "", "", fmt.Errorf("resolve snapshot target: %w", terr)
			}
		}
		return cr, rel, nil
	}
	return "", "", errors.New("snapshot target path is outside allowed OLS config roots")
}

func readConfinedRegularBytes(rootDir, relPath string, maxBytes int64) (data []byte, exists bool, err error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	f, err := root.OpenFile(relPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort close

	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, false, errors.New("target file is not a bounded regular file")
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if rerr != nil {
		return nil, false, rerr
	}
	if int64(len(data)) > maxBytes {
		return nil, false, errors.New("target file exceeded size limit")
	}
	return data, true, nil
}

func (s *Server) handleOLSSnapshotDiff(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	id := r.PathValue("id")
	snap, err := s.Store.LoadSnapshot(id)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrBadID) {
			status = http.StatusBadRequest
		} else if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	rootDir, relPath, cerr := confineOLSConfigFile(snap.Meta.TargetPath, s.allowedOLSConfigRoots())
	if cerr != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": cerr.Error()})
		return
	}
	curBytes, _, rerr := readConfinedRegularBytes(rootDir, relPath, store.MaxSnapshotBytes)
	if rerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": rerr.Error()})
		return
	}
	res := diff.UnifiedContext(r.Context(), snap.Meta.TargetPath+" (snapshot)", snap.Meta.TargetPath+" (current)", string(snap.Content), string(curBytes), diff.Options{})
	writeJSON(w, http.StatusOK, map[string]any{
		"id":          id,
		"target_path": snap.Meta.TargetPath,
		"diff":        res,
	})
}

func (s *Server) handleOLSMultiSnapshotsList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	items, err := s.OLS.ListMultiSnapshots()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []olsconf.MultiSnapshotMeta{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) allowedMultiSnapshotRoots() []string {
	if s.OLS != nil {
		if roots := s.OLS.SnapshotAllowedRoots(); len(roots) > 0 {
			return roots
		}
	}
	return s.allowedOLSConfigRoots()
}

func (s *Server) handleOLSMultiSnapshotDiff(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	id := r.PathValue("id")
	b, err := s.OLS.LoadMultiSnapshot(id)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	roots := s.allowedMultiSnapshotRoots()
	type fileDiffItem struct {
		Path   string      `json:"path"`
		Status string      `json:"status"`
		Diff   diff.Result `json:"diff"`
	}
	files := make([]fileDiffItem, 0, len(b.Files))
	for _, f := range b.Files {
		rootDir, relPath, cerr := confineOLSConfigFile(f.Path, roots)
		if cerr != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": cerr.Error()})
			return
		}
		curBytes, exists, rerr := readConfinedRegularBytes(rootDir, relPath, store.MaxSnapshotBytes)
		if rerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": rerr.Error()})
			return
		}
		oldStr := ""
		if f.Existed {
			oldStr = string(f.Content)
		}
		newStr := ""
		if exists {
			newStr = string(curBytes)
		}
		d := diff.UnifiedContext(r.Context(), f.Path+" (snapshot)", f.Path+" (current)", oldStr, newStr, diff.Options{})
		status := "unchanged"
		switch {
		case !f.Existed && exists:
			status = "added"
		case f.Existed && !exists:
			status = "deleted"
		case d.Changed:
			status = "modified"
		}
		files = append(files, fileDiffItem{
			Path:   f.Path,
			Status: status,
			Diff:   d,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":    id,
		"files": files,
	})
}

func (s *Server) handleOLSMultiSnapshotRollback(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	res, err := s.OLS.RollbackMulti(r.Context(), id)
	if err != nil {
		status := conflictOrBad(err)
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, olsconf.ErrRecoveryBlocked) {
			status = http.StatusConflict
		}
		s.audit(principal.AuditActor(), "ols_multi_rollback", id, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(principal.AuditActor(), "ols_multi_rollback", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{
		"rolled_back": true,
		"id":          id,
		"result":      res,
	})
}

// --- 8. Typed Sanitized Config Bundle Export / Import ---

// bundleSiteDiskRecord mirrors site.siteDiskRecord for atomic updates under sites.lock
// without re-entering site.Manager's public lock wrappers.
type bundleSiteDiskRecord struct {
	Name          string          `json:"name"`
	Domain        string          `json:"domain"`
	Domains       []string        `json:"domains,omitempty"`
	Template      string          `json:"template"`
	Profile       string          `json:"profile,omitempty"`
	ManagedState  string          `json:"managed_state,omitempty"`
	Enabled       *bool           `json:"enabled,omitempty"`
	Listeners     []string        `json:"listeners,omitempty"`
	Upstreams     []site.Upstream `json:"upstreams,omitempty"`
	Routes        []site.Route    `json:"routes,omitempty"`
	StreamingMode bool            `json:"streaming_mode,omitempty"`
	WebSocketPath string          `json:"websocket_path,omitempty"`
	ForceHTTPS    bool            `json:"force_https,omitempty"`
	DefensePreset string          `json:"defense_preset,omitempty"`
	AccessListID  string          `json:"access_list_id,omitempty"`
	HeaderPreset  string          `json:"header_preset,omitempty"`
	PHPVersion    string          `json:"php_version,omitempty"`
	Generation    uint64          `json:"generation,omitempty"`
	DocRoot       string          `json:"doc_root"`
	VHRoot        string          `json:"vh_root"`
	VHConfPath    string          `json:"vh_conf_path"`
	UpstreamPort  int             `json:"upstream_port,omitempty"`
	SSLEnabled    bool            `json:"ssl_enabled"`
	CertPath      string          `json:"cert_path,omitempty"`
	KeyPath       string          `json:"key_path,omitempty"`
	CreatedAt     string          `json:"created_at"`
}

type bundleSitesDiskStore struct {
	Sites []bundleSiteDiskRecord `json:"sites"`
}

type bundleAccessListDiskStore struct {
	Lists []accesslist.AccessList `json:"access_lists"`
}

type configBundleStateProvider struct {
	st      *store.Store
	cfg     config.Config
	version string
}

func (p configBundleStateProvider) ExportState(_ context.Context) (bundle.BundleV1, map[string]string, error) {
	b, err := buildBundleStateFromStore(p.st, p.cfg, p.version)
	if err != nil {
		return bundle.BundleV1{}, nil, err
	}
	etags := computeBundleETagsFromStore(p.st, p.cfg)
	return b, etags, nil
}

// ExportConfigBundle builds a redacted typed BundleV1 directly from cfg/state_dir (shared by API and CLI).
func ExportConfigBundle(ctx context.Context, cfg config.Config, version string) (bundle.BundleV1, []byte, error) {
	st := store.OpenReadOnly(cfg.StateDir)
	return bundle.Export(ctx, configBundleStateProvider{st: st, cfg: cfg, version: version}, version, time.Now().UTC())
}

// PreviewConfigBundle validates rawBundle against live state in cfg/state_dir (shared by API and CLI).
func PreviewConfigBundle(ctx context.Context, cfg config.Config, rawBundle []byte, opts bundle.PreviewOptions) (bundle.PreviewResult, error) {
	st := store.OpenReadOnly(cfg.StateDir)
	curState, curETags, err := (configBundleStateProvider{st: st, cfg: cfg}).ExportState(ctx)
	if err != nil {
		return bundle.PreviewResult{}, err
	}
	return bundle.Preview(ctx, rawBundle, curState, curETags, opts)
}

// ConfigApplySummary summarizes a committed configuration bundle import.
type ConfigApplySummary struct {
	Applied            bool `json:"applied"`
	SitesApplied       int  `json:"sites_applied"`
	AccessListsApplied int  `json:"access_lists_applied"`
}

// ApplyConfigBundle applies a previewed BundleV1 under strict global lock order:
// access_lists.lock -> sites.lock -> olsconf.lock -> alerts.lock.
func ApplyConfigBundle(ctx context.Context, st *store.Store, cfg config.Config, tx *olsconf.Transaction, alertsEng *alerts.Engine, rawBundle []byte, opts bundle.ApplyOptions) (ConfigApplySummary, error) {
	var summary ConfigApplySummary
	err := st.LockFileWithContext(ctx, accesslist.LockName, func() error {
		return st.LockFileWithContext(ctx, bundleSitesLockName, func() error {
			applier := &lockedBundleApplier{
				st:        st,
				cfg:       cfg,
				tx:        tx,
				alertsEng: alertsEng,
				summary:   &summary,
			}
			return bundle.Apply(ctx, rawBundle, applier, opts)
		})
	})
	if err != nil {
		return ConfigApplySummary{}, err
	}
	summary.Applied = true
	return summary, nil
}

func buildBundleStateFromStore(st *store.Store, cfg config.Config, version string) (bundle.BundleV1, error) {
	out := bundle.BundleV1{
		SchemaVersion:   bundle.SchemaVersion,
		PanelVersion:    version,
		Sites:           []bundle.ExportedSite{},
		AccessLists:     []bundle.ExportedAccessList{},
		DefensePolicies: []bundle.ExportedDefense{},
		AlertRules:      []bundle.ExportedAlertRule{},
	}

	var sds bundleSitesDiskStore
	if err := st.ReadJSON(bundleSitesFileName, &sds); err != nil && !errors.Is(err, store.ErrNotFound) {
		return bundle.BundleV1{}, err
	}
	for _, rec := range sds.Sites {
		if rec.ManagedState != "" && rec.ManagedState != site.ManagedStateManaged {
			continue
		}
		out.Sites = append(out.Sites, exportSiteRecord(rec))
		if defPol, ok := exportSiteDefensePolicy(rec); ok {
			out.DefensePolicies = append(out.DefensePolicies, defPol)
		}
	}

	var als bundleAccessListDiskStore
	if err := st.ReadJSON(accesslist.StoreFile, &als); err != nil && !errors.Is(err, store.ErrNotFound) {
		return bundle.BundleV1{}, err
	}
	for _, al := range als.Lists {
		out.AccessLists = append(out.AccessLists, exportAccessListRecord(al))
	}

	var rules []alerts.Rule
	if err := st.ReadJSON(bundleAlertRulesFile, &rules); err == nil {
		for _, r := range rules {
			out.AlertRules = append(out.AlertRules, exportAlertRuleRecord(r))
		}
	}

	if data, _, _, err := olsconf.ReadConfigWithETag(cfg.OLSConfigPath()); err == nil {
		if doc, perr := olsconf.Parse(string(data)); perr == nil {
			out.ServerTuningSafe = exportSafeTuning(doc)
		}
	}
	return out, nil
}

func exportSiteRecord(rec bundleSiteDiskRecord) bundle.ExportedSite {
	enabled := true
	if rec.Enabled != nil {
		enabled = *rec.Enabled
	}
	domains := append([]string(nil), rec.Domains...)
	if len(domains) == 0 && rec.Domain != "" {
		domains = []string{rec.Domain}
	}
	var backends []bundle.ExportedBackend
	for _, up := range rec.Upstreams {
		for _, be := range up.Backends {
			scheme := strings.ToLower(strings.TrimSpace(be.Scheme))
			if scheme != "http" && scheme != "https" {
				continue
			}
			if be.Port < 1 || be.Port > 65535 || strings.TrimSpace(be.Address) == "" {
				continue
			}
			weight := be.Weight
			if weight < 0 || weight > 1000 {
				weight = 1
			}
			backends = append(backends, bundle.ExportedBackend{
				Scheme:  scheme,
				Address: be.Address,
				Port:    be.Port,
				Weight:  weight,
				Enabled: be.Enabled,
			})
		}
	}
	var routes []bundle.ExportedRoute
	for _, rt := range rec.Routes {
		if rt.MatchType != "prefix" && rt.MatchType != "exact" {
			continue
		}
		if rt.ID != "" && !bundleSafeIDRE.MatchString(rt.ID) {
			continue
		}
		if rt.Upstream != "" && !bundleSafeIDRE.MatchString(rt.Upstream) {
			continue
		}
		routes = append(routes, bundle.ExportedRoute{
			ID:          rt.ID,
			MatchType:   rt.MatchType,
			Path:        rt.Path,
			Action:      rt.Action,
			Upstream:    rt.Upstream,
			Target:      rt.Target,
			StripPrefix: rt.StripPrefix,
			StatusCode:  rt.StatusCode,
			WebSocket:   rt.WebSocket,
		})
	}
	phpVer := ""
	if bundlePHPVersionRE.MatchString(rec.PHPVersion) {
		phpVer = rec.PHPVersion
	}
	hdrPreset := rec.HeaderPreset
	switch hdrPreset {
	case "", "none", "strict_security", "cors_api", "hide_server":
	default:
		hdrPreset = ""
	}
	return bundle.ExportedSite{
		Name:          rec.Name,
		Domains:       domains,
		Template:      rec.Template,
		Profile:       rec.Profile,
		Backends:      backends,
		Routes:        routes,
		StreamingMode: rec.StreamingMode,
		WebSocketPath: rec.WebSocketPath,
		ForceHTTPS:    rec.ForceHTTPS,
		HeaderPreset:  hdrPreset,
		AccessListID:  rec.AccessListID,
		PHPVersion:    phpVer,
		DefensePreset: rec.DefensePreset,
		Enabled:       enabled,
	}
}

func exportSiteDefensePolicy(rec bundleSiteDiskRecord) (bundle.ExportedDefense, bool) {
	if rec.DocRoot == "" {
		return bundle.ExportedDefense{}, false
	}
	raw, err := site.ReadConfinedFile(rec.DocRoot, ".htaccess", site.MaxHtaccessBytes)
	if err != nil {
		return bundle.ExportedDefense{}, false
	}
	pol, hasBlock := defense.ParseManagedBlock(string(raw))
	if !hasBlock {
		return bundle.ExportedDefense{}, false
	}
	pol.PreservedLines = nil
	return bundle.ExportedDefense{
		Site:   rec.Name,
		Preset: rec.DefensePreset,
		Policy: &pol,
	}, true
}

func exportAccessListRecord(al accesslist.AccessList) bundle.ExportedAccessList {
	users := make([]bundle.ExportedBasicUser, 0, len(al.BasicUsers))
	for _, u := range al.BasicUsers {
		users = append(users, bundle.ExportedBasicUser{Username: u.Username})
	}
	keys := make([]bundle.ExportedAPIKey, 0, len(al.APIKeys))
	for _, k := range al.APIKeys {
		keys = append(keys, bundle.ExportedAPIKey{KeyID: k.ID, Label: k.Label})
	}
	var edgeJWT *bundle.ExportedEdgeJWT
	if al.EdgeJWT != nil {
		ej := &bundle.ExportedEdgeJWT{
			Enabled:     al.EdgeJWT.Enabled,
			Mode:        al.EdgeJWT.Mode,
			EdDSAPubKey: al.EdgeJWT.EdDSAPubKey,
			Issuer:      al.EdgeJWT.Issuer,
			Audience:    al.EdgeJWT.Audience,
			LeewaySec:   al.EdgeJWT.LeewaySec,
			Header:      al.EdgeJWT.Header,
		}
		if strings.EqualFold(strings.TrimSpace(al.EdgeJWT.Mode), accesslist.EdgeJWTModeHS256File) &&
			(strings.TrimSpace(al.EdgeJWT.HS256SecretFile) != "" || al.EdgeJWT.HasHS256Secret) {
			ej.HasHS256SecretFile = true
		}
		edgeJWT = ej
	}
	return bundle.ExportedAccessList{
		ID:                  al.ID,
		Name:                al.Name,
		Description:         al.Description,
		IPMode:              al.IPMode,
		IPCIDRs:             append([]string(nil), al.IPCIDRs...),
		Presets:             append([]string(nil), al.Presets...),
		PathPrefixes:        append([]string(nil), al.PathPrefixes...),
		AuthRealmTitle:      al.AuthRealmTitle,
		BasicUsers:          users,
		APIKeys:             keys,
		EdgeAuthMode:        al.EdgeAuthMode,
		EdgeAPIKeyHeader:    al.EdgeAPIKeyHeader,
		EdgeJWT:             edgeJWT,
		RedactedCredentials: true,
		UpdatedAt:           al.UpdatedAt,
	}
}

func exportAlertRuleRecord(r alerts.Rule) bundle.ExportedAlertRule {
	sev := r.Severity
	if sev == "" {
		sev = "warning"
	}
	thr := int(math.Round(r.Threshold))
	if thr < 0 {
		thr = 0
	}
	cdSec := r.CooldownMinutes * 60
	if cdSec < 0 {
		cdSec = 0
	}
	return bundle.ExportedAlertRule{
		ID:          r.ID,
		Type:        r.ID,
		Enabled:     r.Enabled,
		Threshold:   thr,
		CooldownSec: cdSec,
		Severity:    sev,
		ChannelIDs:  append([]string(nil), r.Channels...),
	}
}

func exportSafeTuning(doc *olsconf.Document) *bundle.SafeTuning {
	tun := doc.GetServerTuning()
	comp := doc.GetCompressionConfig()
	out := &bundle.SafeTuning{}
	hasAny := false
	if v, ok := parseOLSBool(comp.EnableGzipCompress); ok {
		out.EnableGzip = &v
		hasAny = true
	} else if v, ok := parseOLSBool(tun.EnableGzipCompress); ok {
		out.EnableGzip = &v
		hasAny = true
	}
	if n, ok := parseBoundedInt(comp.GzipCompressLevel, 1, 9); ok {
		out.GzipCompressLevel = &n
		hasAny = true
	}
	if v, ok := parseOLSBool(comp.EnableBrCompress); ok {
		out.EnableBr = &v
		hasAny = true
	} else if v, ok := parseOLSBool(tun.EnableBrCompress); ok {
		out.EnableBr = &v
		hasAny = true
	}
	if n, ok := parseBoundedInt(comp.BrStaticCompressLevel, 1, 11); ok {
		out.BrCompressLevel = &n
		hasAny = true
	}
	if v, ok := parseOLSBool(tun.QUICEnable); ok {
		out.EnableQUIC = &v
		hasAny = true
	}
	if n, ok := parseBoundedInt(tun.KeepAliveTimeout, 1, 300); ok {
		out.KeepAliveTimeout = &n
		hasAny = true
	}
	if n, ok := parseBoundedInt(tun.MaxKeepAliveReq, 1, 100000); ok {
		out.MaxKeepAliveReq = &n
		hasAny = true
	}
	if n, ok := parseBoundedInt(tun.MaxConnections, 10, 1000000); ok {
		out.MaxConnections = &n
		hasAny = true
	}
	if n, ok := parseBoundedInt(tun.MaxSSLConnections, 10, 1000000); ok {
		out.MaxSSLConnections = &n
		hasAny = true
	}
	if n, ok := parseBoundedInt(tun.ConnTimeout, 1, 3600); ok {
		out.ConnTimeout = &n
		hasAny = true
	}
	if !hasAny {
		return nil
	}
	return out
}

func parseOLSBool(raw string) (val, ok bool) {
	switch strings.TrimSpace(raw) {
	case "1":
		return true, true
	case "0":
		return false, true
	default:
		return false, false
	}
}

func parseBoundedInt(raw string, minVal, maxVal int) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < minVal || n > maxVal {
		return 0, false
	}
	return n, true
}

// LoadOrCreateBundleSigningKey loads or atomically creates the 32-byte server HMAC
// key used to sign and verify config bundle PreviewTokens inside st.
func LoadOrCreateBundleSigningKey(st *store.Store) ([]byte, error) {
	if st == nil {
		return nil, bundle.ErrSigningKeyRequired
	}
	var out []byte
	err := st.LockFile(bundleSigningKeyLock, func() error {
		keyPath := st.Path(bundleSigningKeyFile)
		data, info, rerr := store.ReadRegularBounded(keyPath, 4096)
		if rerr == nil {
			if info.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("%s has overly permissive mode %04o (expected 0600)", bundleSigningKeyFile, info.Mode().Perm())
			}
			if len(data) < bundle.MinSigningKeyBytes {
				return fmt.Errorf("%s is shorter than %d bytes", bundleSigningKeyFile, bundle.MinSigningKeyBytes)
			}
			out = append([]byte(nil), data...)
			return nil
		}
		if !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", bundleSigningKeyFile, rerr)
		}
		buf := make([]byte, bundle.MinSigningKeyBytes)
		if _, gerr := rand.Read(buf); gerr != nil {
			return fmt.Errorf("generate %s: %w", bundleSigningKeyFile, gerr)
		}
		if werr := store.AtomicWrite(keyPath, buf, 0o600); werr != nil {
			return fmt.Errorf("write %s: %w", bundleSigningKeyFile, werr)
		}
		out = buf
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// LoadBundleSigningKeyOrEphemeral reads an existing signing key from stateDir without
// mutating stateDir, falling back to an ephemeral 32-byte key for read-only dry-runs.
func LoadBundleSigningKeyOrEphemeral(stateDir string) ([]byte, error) {
	keyPath := filepath.Join(stateDir, bundleSigningKeyFile)
	data, info, err := store.ReadRegularBounded(keyPath, 4096)
	if err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s has overly permissive mode %04o (expected 0600)", bundleSigningKeyFile, info.Mode().Perm())
		}
		if len(data) < bundle.MinSigningKeyBytes {
			return nil, fmt.Errorf("%s is shorter than %d bytes", bundleSigningKeyFile, bundle.MinSigningKeyBytes)
		}
		return append([]byte(nil), data...), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", bundleSigningKeyFile, err)
	}
	buf := make([]byte, bundle.MinSigningKeyBytes)
	if _, gerr := rand.Read(buf); gerr != nil {
		return nil, fmt.Errorf("generate ephemeral bundle preview key: %w", gerr)
	}
	return buf, nil
}

func (s *Server) bundleSigningKey() ([]byte, error) {
	s.bundleKeyMu.Lock()
	defer s.bundleKeyMu.Unlock()
	if len(s.bundleKey) >= bundle.MinSigningKeyBytes {
		return append([]byte(nil), s.bundleKey...), nil
	}
	if s.Store == nil {
		return nil, bundle.ErrSigningKeyRequired
	}
	key, err := LoadOrCreateBundleSigningKey(s.Store)
	if err != nil {
		return nil, err
	}
	s.bundleKey = key
	return append([]byte(nil), key...), nil
}

func computeBundleETagsFromStore(st *store.Store, cfg config.Config) map[string]string {
	etags := make(map[string]string)
	etags["access_lists"] = fileSHAOrAbsent(st.Path(accesslist.StoreFile))
	var als bundleAccessListDiskStore
	if err := st.ReadJSON(accesslist.StoreFile, &als); err == nil {
		for _, al := range als.Lists {
			if rawAL, merr := json.Marshal(al); merr == nil {
				etags["access_list:"+al.ID] = store.SHA256Hex(rawAL)
			}
		}
	}
	etags["alert_rules"] = fileSHAOrAbsent(st.Path(bundleAlertRulesFile))
	if _, etag, _, err := olsconf.ReadConfigWithETag(cfg.OLSConfigPath()); err == nil {
		etags["httpd_config"] = etag
	} else {
		etags["httpd_config"] = "absent"
	}
	var sds bundleSitesDiskStore
	if err := st.ReadJSON(bundleSitesFileName, &sds); err == nil {
		for _, rec := range sds.Sites {
			rawRec, _ := json.Marshal(rec) //nolint:errcheck // struct marshal cannot fail
			vhTag := "absent"
			if rec.VHConfPath != "" {
				if _, et, _, rerr := olsconf.ReadConfigWithETag(rec.VHConfPath); rerr == nil {
					vhTag = et
				}
			}
			etags["site:"+rec.Name] = store.SHA256Hex(append(rawRec, []byte(":"+vhTag)...))
			if rec.DocRoot != "" {
				if htBytes, herr := site.ReadConfinedFile(rec.DocRoot, ".htaccess", site.MaxHtaccessBytes); herr == nil {
					etags["defense:"+rec.Name] = store.SHA256Hex(htBytes)
				}
			}
		}
	}
	return etags
}

func fileSHAOrAbsent(path string) string {
	data, _, err := store.ReadRegularBounded(path, 8*1024*1024)
	if err != nil {
		return "absent"
	}
	return store.SHA256Hex(data)
}

type lockedBundleApplier struct {
	st        *store.Store
	cfg       config.Config
	tx        *olsconf.Transaction
	alertsEng *alerts.Engine
	summary   *ConfigApplySummary
}

func (a *lockedBundleApplier) CurrentETags(_ context.Context) (map[string]string, error) {
	return computeBundleETagsFromStore(a.st, a.cfg), nil
}

type bundleSingleSnap struct {
	id   string
	etag string
}

type bundleMultiSnap struct {
	id         string
	extraRoots []string
}

type bundleFileBackup struct {
	path         string
	data         []byte
	existed      bool
	perm         os.FileMode
	uid          int
	gid          int
	hasOwnership bool
}

type bundleHtaccessBackup struct {
	docRoot string
	data    []byte
	existed bool
}

var bundleHeaderPresetLines = map[string][]string{
	site.HeaderPresetStrictSecurity: {
		`set Strict-Transport-Security "max-age=31536000; includeSubDomains"`,
		`set X-Content-Type-Options "nosniff"`,
		`set X-Frame-Options "SAMEORIGIN"`,
		`set Referrer-Policy "strict-origin-when-cross-origin"`,
		`set Permissions-Policy "camera=(), microphone=(), geolocation=()"`,
	},
	site.HeaderPresetCORSAPI: {
		`set Access-Control-Allow-Origin "*"`,
		`set Access-Control-Allow-Methods "GET, POST, PUT, PATCH, DELETE, OPTIONS"`,
		`set Access-Control-Allow-Headers "Authorization, Content-Type, X-Requested-With"`,
		`set Access-Control-Max-Age "86400"`,
	},
	site.HeaderPresetHideServer: {
		`unset Server`,
		`unset X-Powered-By`,
	},
}

const (
	bundleStripPrefixBegin     = "# BEGIN LiteHTTPD StripPrefix"
	bundleStripPrefixEnd       = "# END LiteHTTPD StripPrefix"
	bundleAccessListACLComment = "# litehttpd:accesslist-acl 1"
)

func (a *lockedBundleApplier) ApplyBundle(ctx context.Context, b bundle.BundleV1, opts bundle.ApplyOptions) error {
	if a.tx != nil && a.tx.IsRecoveryBlocked() {
		return olsconf.ErrRecoveryBlocked
	}

	// Pre-validate all alert rules, safe tuning, sites, and defense policies before any disk writes.
	if err := a.prevalidateBundle(b, opts.CredentialPolicy); err != nil {
		return err
	}

	prevALBytes, prevALExists := readOptionalStateFile(a.st.Path(accesslist.StoreFile))
	prevSitesBytes, prevSitesExists := readOptionalStateFile(a.st.Path(bundleSitesFileName))
	prevAlertBytes, prevAlertExists := readOptionalStateFile(a.st.Path(bundleAlertRulesFile))
	var (
		appliedMultiSnaps  []bundleMultiSnap
		appliedSingleSnaps []bundleSingleSnap
		createdDirs        []string
		htBackups          []bundleHtaccessBackup
		nonTxBackups       []bundleFileBackup
	)

	rollback := func(cause error) error {
		var rbErrs []string
		if rerr := restoreOptionalStateFile(a.st.Path(accesslist.StoreFile), prevALBytes, prevALExists); rerr != nil {
			rbErrs = append(rbErrs, "access_lists restore: "+rerr.Error())
		}
		if rerr := restoreOptionalStateFile(a.st.Path(bundleSitesFileName), prevSitesBytes, prevSitesExists); rerr != nil {
			rbErrs = append(rbErrs, "sites restore: "+rerr.Error())
		}
		if rerr := restoreOptionalStateFile(a.st.Path(bundleAlertRulesFile), prevAlertBytes, prevAlertExists); rerr != nil {
			rbErrs = append(rbErrs, "alert_rules restore: "+rerr.Error())
		}
		if len(htBackups) > 0 {
			if rerr := a.restoreHtaccessBackups(htBackups); rerr != nil {
				rbErrs = append(rbErrs, "htaccess restore: "+rerr.Error())
			}
			if a.cfg.MetricsSHMPath != "" {
				if _, berr := shm.BumpPolicyEpoch(a.cfg.MetricsSHMPath); berr != nil && !errors.Is(berr, os.ErrNotExist) {
					rbErrs = append(rbErrs, "epoch bump: "+berr.Error())
				}
			}
		}
		if len(nonTxBackups) > 0 {
			if rerr := restoreBundleFileBackups(nonTxBackups); rerr != nil {
				rbErrs = append(rbErrs, "non-tx file restore: "+rerr.Error())
			}
		}
		if a.tx != nil {
			for i := len(appliedSingleSnaps) - 1; i >= 0; i-- {
				snap := appliedSingleSnaps[i]
				if _, rerr := a.tx.Rollback(context.WithoutCancel(ctx), snap.id, snap.etag); rerr != nil {
					rbErrs = append(rbErrs, "rollback "+snap.id+": "+rerr.Error())
				}
			}
			for i := len(appliedMultiSnaps) - 1; i >= 0; i-- {
				snap := appliedMultiSnaps[i]
				if _, rerr := a.tx.RollbackMultiWithExtraRoots(context.WithoutCancel(ctx), snap.id, snap.extraRoots); rerr != nil {
					rbErrs = append(rbErrs, "rollback-multi "+snap.id+": "+rerr.Error())
				}
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			if rerr := os.RemoveAll(createdDirs[i]); rerr != nil {
				rbErrs = append(rbErrs, "rmdir "+createdDirs[i]+": "+rerr.Error())
			}
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (rollback errors: %s)", cause, strings.Join(rbErrs, "; "))
		}
		return cause
	}

	appliedALs, err := a.applyAccessListsLocked(b.AccessLists, opts.CredentialPolicy)
	if err != nil {
		return rollback(err)
	}
	a.summary.AccessListsApplied = len(b.AccessLists)

	siteApplyRes, serr := a.applySitesLocked(ctx, b.Sites, appliedALs)
	appliedSiteRecords := siteApplyRes.records
	appliedMultiSnaps = siteApplyRes.multiSnaps
	createdDirs = siteApplyRes.createdDirs
	nonTxBackups = siteApplyRes.nonTxBackups
	htBackups = make([]bundleHtaccessBackup, 0, len(siteApplyRes.htBackups))
	htBackups = append(htBackups, siteApplyRes.htBackups...)
	if serr != nil {
		return rollback(serr)
	}
	if siteApplyRes.edgeHTChanged && a.cfg.MetricsSHMPath != "" {
		_, _ = shm.BumpPolicyEpoch(a.cfg.MetricsSHMPath) //nolint:errcheck // best-effort CL9 epoch bump after edge auth sync
	}
	a.summary.SitesApplied = len(b.Sites)

	defHTBackups, derr := a.applyDefensePoliciesLocked(b.DefensePolicies, appliedSiteRecords)
	htBackups = append(htBackups, defHTBackups...)
	if derr != nil {
		return rollback(derr)
	}
	if b.ServerTuningSafe != nil {
		res, terr := a.applySafeTuningLocked(ctx, b.ServerTuningSafe)
		if res.SnapshotID != "" {
			appliedSingleSnaps = append(appliedSingleSnaps, bundleSingleSnap{id: res.SnapshotID, etag: res.NewETag})
		}
		if terr != nil {
			return rollback(terr)
		}
	}
	if len(b.AlertRules) > 0 && a.alertsEng != nil {
		if aerr := a.applyAlertRulesLocked(b.AlertRules); aerr != nil {
			return rollback(aerr)
		}
	}
	return nil
}

func (a *lockedBundleApplier) prevalidateBundle(b bundle.BundleV1, credPolicy string) error {
	if len(b.AlertRules) > 0 {
		defaults := make(map[string]alerts.Rule, 8)
		for _, d := range alerts.DefaultRules() {
			defaults[d.ID] = d
		}
		for _, r := range b.AlertRules {
			if _, ok := defaults[r.ID]; !ok {
				return fmt.Errorf("%w: unknown alert rule %q", bundle.ErrInvalidBundle, r.ID)
			}
			if r.Threshold < 0 || r.CooldownSec < 0 {
				return fmt.Errorf("%w: alert rule %q threshold and cooldown must be non-negative", bundle.ErrInvalidBundle, r.ID)
			}
		}
	}

	var baseHTTPDBytes []byte
	var httpdExists bool
	httpdPath := a.cfg.OLSConfigPath()
	if httpdPath != "" {
		raw, _, _, herr := olsconf.ReadConfigWithETag(httpdPath)
		if herr == nil {
			baseHTTPDBytes = raw
			httpdExists = true
		} else if !errors.Is(herr, os.ErrNotExist) {
			return herr
		}
	}

	if b.ServerTuningSafe != nil {
		if err := validateSafeTuningBounds(b.ServerTuningSafe); err != nil {
			return err
		}
		if !httpdExists {
			return fmt.Errorf("cannot apply server tuning: %s does not exist", httpdPath)
		}
		tunDoc, perr := olsconf.Parse(string(baseHTTPDBytes))
		if perr != nil {
			return perr
		}
		if err := applySafeTuningToDoc(tunDoc, b.ServerTuningSafe); err != nil {
			return err
		}
	}

	// Build prospective access list map without touching disk.
	var alDS bundleAccessListDiskStore
	if err := a.st.ReadJSON(accesslist.StoreFile, &alDS); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	alMap := make(map[string]accesslist.AccessList, len(alDS.Lists)+len(b.AccessLists))
	for _, al := range alDS.Lists {
		alMap[al.ID] = al
	}
	for _, in := range b.AccessLists {
		cur, existed := alMap[in.ID]
		next, merr := buildImportedAccessList(in, cur, existed, credPolicy, "")
		if merr != nil {
			return merr
		}
		alMap[in.ID] = next
	}

	var sds bundleSitesDiskStore
	if err := a.st.ReadJSON(bundleSitesFileName, &sds); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	siteMap := make(map[string]bundleSiteDiskRecord, len(sds.Sites)+len(b.Sites))
	for _, rec := range sds.Sites {
		siteMap[rec.Name] = rec
	}

	hDoc, hErr := olsconf.Parse(string(baseHTTPDBytes))
	if hErr != nil {
		return hErr
	}
	for _, in := range b.Sites {
		prev, exists := siteMap[in.Name]
		vhRoot, docRoot, vhConfPath := prev.VHRoot, prev.DocRoot, prev.VHConfPath
		if !exists {
			if strings.TrimSpace(a.cfg.SitesRoot) == "" || strings.TrimSpace(a.cfg.OLSRoot) == "" {
				return fmt.Errorf("%w: sites_root and ols_root are required to import new site %q", bundle.ErrInvalidBundle, in.Name)
			}
			vhRoot = filepath.Join(a.cfg.SitesRoot, in.Name)
			docRoot = filepath.Join(vhRoot, "public")
			vhConfPath = filepath.Join(a.cfg.OLSVHostsDir(), in.Name, "vhconf.conf")
		}
		nextRec := buildBundleSiteRecord(prev, exists, in, docRoot, vhRoot, vhConfPath)
		var prevVHDoc *olsconf.Document
		if exists && prev.VHConfPath != "" {
			if existingVH, _, _, rerr := olsconf.ReadConfigWithETag(prev.VHConfPath); rerr == nil {
				if parsed, perr := olsconf.Parse(string(existingVH)); perr == nil {
					prevVHDoc = parsed
				}
			}
		}
		var alPtr *accesslist.AccessList
		if nextRec.AccessListID != "" {
			if al, ok := alMap[nextRec.AccessListID]; ok {
				alCopy := al
				alPtr = &alCopy
			}
		}
		if _, berr := buildBundleVHConf(nextRec, prevVHDoc, alPtr, a.cfg.EffectiveACMEWebroot()); berr != nil {
			return fmt.Errorf("site %q: %w", in.Name, berr)
		}
		if verr := a.prevalidateBundleSiteEdgeAuth(nextRec, exists, alPtr); verr != nil {
			return fmt.Errorf("site %q: %w", in.Name, verr)
		}
		if hDoc.FindBlock("virtualhost", nextRec.Name) == nil {
			if aerr := hDoc.AddVHostBlockChecked(nextRec.Name, nextRec.VHRoot, nextRec.VHConfPath); aerr != nil {
				return fmt.Errorf("site %q: %w", in.Name, aerr)
			}
		}
		if lerr := bindBundleSiteListeners(hDoc, nextRec); lerr != nil {
			return fmt.Errorf("site %q: %w", in.Name, lerr)
		}
		siteMap[nextRec.Name] = nextRec
	}

	for _, dp := range b.DefensePolicies {
		if dp.Policy == nil {
			continue
		}
		rec, ok := siteMap[dp.Site]
		if !ok || rec.DocRoot == "" {
			continue
		}
		existing := ""
		if data, err := site.ReadConfinedFile(rec.DocRoot, ".htaccess", site.MaxHtaccessBytes); err == nil {
			existing = string(data)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("defense policy %q: %w", dp.Site, err)
		}
		if _, merr := defense.MergeManagedBlockStrict(existing, *dp.Policy); merr != nil {
			return fmt.Errorf("defense policy %q: %w", dp.Site, merr)
		}
	}
	return nil
}

func validateSafeTuningBounds(tun *bundle.SafeTuning) error {
	check := func(name string, ptr *int, minV, maxV int) error {
		if ptr != nil && (*ptr < minV || *ptr > maxV) {
			return fmt.Errorf("%w: %s=%d out of bounds [%d, %d]", bundle.ErrInvalidBundle, name, *ptr, minV, maxV)
		}
		return nil
	}
	if err := check("gzip_compress_level", tun.GzipCompressLevel, 1, 9); err != nil {
		return err
	}
	if err := check("br_compress_level", tun.BrCompressLevel, 1, 11); err != nil {
		return err
	}
	if err := check("keep_alive_timeout", tun.KeepAliveTimeout, 1, 300); err != nil {
		return err
	}
	if err := check("max_keep_alive_req", tun.MaxKeepAliveReq, 1, 100000); err != nil {
		return err
	}
	if err := check("max_connections", tun.MaxConnections, 10, 1000000); err != nil {
		return err
	}
	if err := check("max_ssl_connections", tun.MaxSSLConnections, 10, 1000000); err != nil {
		return err
	}
	return check("conn_timeout", tun.ConnTimeout, 1, 3600)
}

func collectMissingDirs(target string) []string {
	clean := filepath.Clean(target)
	var missing []string
	cur := clean
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// Reverse so shallowest newly-created directory comes first.
	for i, j := 0, len(missing)-1; i < j; i, j = i+1, j-1 {
		missing[i], missing[j] = missing[j], missing[i]
	}
	return missing
}

func mkdirAllTrackingCreated(target string, perm os.FileMode) ([]string, error) {
	missing := collectMissingDirs(target)
	if len(missing) == 0 {
		return nil, nil
	}
	if err := os.MkdirAll(target, perm); err != nil { //nolint:gosec // G301: caller passes explicit dir mode
		return nil, err
	}
	return missing, nil
}

func readOptionalStateFile(path string) ([]byte, bool) {
	data, _, err := store.ReadRegularBounded(path, 8*1024*1024)
	if err != nil {
		return nil, false
	}
	return data, true
}

func restoreOptionalStateFile(path string, data []byte, existed bool) error {
	if !existed {
		dir := filepath.Dir(path)
		root, err := os.OpenRoot(dir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close
		if err := root.Remove(filepath.Base(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return store.AtomicWrite(path, data, 0o600)
}

func captureBundleFileBackup(path string) (bundleFileBackup, error) {
	data, info, err := store.ReadRegularBounded(path, olsconf.MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return bundleFileBackup{path: path, existed: false, perm: 0o644}, nil
		}
		return bundleFileBackup{}, err
	}
	bk := bundleFileBackup{
		path:    path,
		data:    data,
		existed: true,
		perm:    info.Mode().Perm(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		bk.uid = int(st.Uid)
		bk.gid = int(st.Gid)
		bk.hasOwnership = true
	}
	return bk, nil
}

func restoreBundleFileBackups(backups []bundleFileBackup) error {
	var errs []string
	for i := len(backups) - 1; i >= 0; i-- {
		bk := backups[i]
		if !bk.existed {
			if rerr := os.Remove(bk.path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", bk.path, rerr))
			}
			continue
		}
		perm := bk.perm
		if perm == 0 {
			perm = 0o644
		}
		if bk.hasOwnership && os.Geteuid() == 0 {
			if werr := store.AtomicWriteOwner(bk.path, bk.data, perm, bk.uid, bk.gid); werr != nil {
				errs = append(errs, fmt.Sprintf("restore %s: %v", bk.path, werr))
			}
			continue
		}
		if werr := store.AtomicWrite(bk.path, bk.data, perm); werr != nil {
			errs = append(errs, fmt.Sprintf("restore %s: %v", bk.path, werr))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (a *lockedBundleApplier) applyAccessListsLocked(incoming []bundle.ExportedAccessList, credPolicy string) (map[string]accesslist.AccessList, error) {
	var ds bundleAccessListDiskStore
	if err := a.st.ReadJSON(accesslist.StoreFile, &ds); err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	byID := make(map[string]accesslist.AccessList, len(ds.Lists))
	for _, al := range ds.Lists {
		byID[al.ID] = al
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for _, in := range incoming {
		cur, existed := byID[in.ID]
		next, merr := buildImportedAccessList(in, cur, existed, credPolicy, nowStr)
		if merr != nil {
			return nil, merr
		}
		byID[in.ID] = next
	}
	if len(incoming) > 0 {
		out := make([]accesslist.AccessList, 0, len(byID))
		for _, al := range byID {
			out = append(out, al)
		}
		if err := a.st.WriteJSON(accesslist.StoreFile, bundleAccessListDiskStore{Lists: out}); err != nil {
			return nil, err
		}
	}
	return byID, nil
}

type bundleSitesApplyResult struct {
	records       map[string]bundleSiteDiskRecord
	multiSnaps    []bundleMultiSnap
	createdDirs   []string
	htBackups     []bundleHtaccessBackup
	nonTxBackups  []bundleFileBackup
	edgeHTChanged bool
}

func (a *lockedBundleApplier) applySitesLocked(ctx context.Context, incoming []bundle.ExportedSite, alMap map[string]accesslist.AccessList) (bundleSitesApplyResult, error) {
	var sds bundleSitesDiskStore
	if rerr := a.st.ReadJSON(bundleSitesFileName, &sds); rerr != nil && !errors.Is(rerr, store.ErrNotFound) {
		return bundleSitesApplyResult{}, rerr
	}
	idxByName := make(map[string]int, len(sds.Sites))
	out := bundleSitesApplyResult{
		records: make(map[string]bundleSiteDiskRecord, len(sds.Sites)),
	}
	for i, rec := range sds.Sites {
		idxByName[rec.Name] = i
		out.records[rec.Name] = rec
	}

	if len(incoming) == 0 {
		return out, nil
	}

	for _, in := range incoming {
		rec, exists := out.records[in.Name]
		vhRoot := rec.VHRoot
		docRoot := rec.DocRoot
		vhConfPath := rec.VHConfPath
		if !exists {
			vhRoot = filepath.Join(a.cfg.SitesRoot, in.Name)
			docRoot = filepath.Join(vhRoot, "public")
			vhConfPath = filepath.Join(a.cfg.OLSVHostsDir(), in.Name, "vhconf.conf")
			newDocDirs, merr := mkdirAllTrackingCreated(docRoot, 0o755)
			if merr != nil {
				return out, merr
			}
			out.createdDirs = append(out.createdDirs, newDocDirs...)
			vhDir := filepath.Dir(vhConfPath)
			newVHDirs, merr := mkdirAllTrackingCreated(vhDir, 0o755)
			if merr != nil {
				return out, merr
			}
			out.createdDirs = append(out.createdDirs, newVHDirs...)
		}

		nextRec := buildBundleSiteRecord(rec, exists, in, docRoot, vhRoot, vhConfPath)
		snap, siteHTBackup, siteNonTxBackups, htMod, aerr := a.applyBundleSiteOLS(ctx, nextRec, !exists, alMap)
		if snap.id != "" {
			out.multiSnaps = append(out.multiSnaps, snap)
		}
		if siteHTBackup != nil {
			out.htBackups = append(out.htBackups, *siteHTBackup)
		}
		if len(siteNonTxBackups) > 0 {
			out.nonTxBackups = append(out.nonTxBackups, siteNonTxBackups...)
		}
		if htMod {
			out.edgeHTChanged = true
		}
		if aerr != nil {
			return out, aerr
		}

		out.records[nextRec.Name] = nextRec
		if idx, ok := idxByName[nextRec.Name]; ok {
			sds.Sites[idx] = nextRec
		} else {
			idxByName[nextRec.Name] = len(sds.Sites)
			sds.Sites = append(sds.Sites, nextRec)
		}
	}

	if werr := a.st.WriteJSON(bundleSitesFileName, sds); werr != nil {
		return out, werr
	}
	return out, nil
}

func buildBundleSiteRecord(prev bundleSiteDiskRecord, exists bool, in bundle.ExportedSite, docRoot, vhRoot, vhConfPath string) bundleSiteDiskRecord {
	enabled := in.Enabled
	rec := bundleSiteDiskRecord{
		Name:          in.Name,
		Domain:        in.Domains[0],
		Domains:       append([]string(nil), in.Domains...),
		Template:      in.Template,
		Profile:       in.Profile,
		ManagedState:  site.ManagedStateManaged,
		Enabled:       &enabled,
		Listeners:     append([]string(nil), prev.Listeners...),
		StreamingMode: in.StreamingMode,
		WebSocketPath: in.WebSocketPath,
		ForceHTTPS:    in.ForceHTTPS,
		DefensePreset: in.DefensePreset,
		AccessListID:  in.AccessListID,
		HeaderPreset:  in.HeaderPreset,
		PHPVersion:    in.PHPVersion,
		Generation:    prev.Generation + 1,
		DocRoot:       docRoot,
		VHRoot:        vhRoot,
		VHConfPath:    vhConfPath,
		SSLEnabled:    prev.SSLEnabled,
		CertPath:      prev.CertPath,
		KeyPath:       prev.KeyPath,
		CreatedAt:     prev.CreatedAt,
	}
	if !exists || rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if len(in.Backends) > 0 {
		backends := make([]site.Backend, len(in.Backends))
		for i, be := range in.Backends {
			w := be.Weight
			if w <= 0 {
				w = 1
			}
			backends[i] = site.Backend{
				ID:      fmt.Sprintf("be_%08x", i+1),
				Scheme:  be.Scheme,
				Address: be.Address,
				Port:    be.Port,
				Weight:  w,
				Enabled: be.Enabled,
			}
		}
		up := site.Upstream{Name: "proxy_" + in.Name, Backends: backends}
		if len(prev.Upstreams) > 0 {
			up.RespBuffer = prev.Upstreams[0].RespBuffer
			up.InitTimeout = prev.Upstreams[0].InitTimeout
			up.MaxConns = prev.Upstreams[0].MaxConns
			up.PersistConn = prev.Upstreams[0].PersistConn
		}
		rec.Upstreams = []site.Upstream{up}
	}
	if len(in.Routes) > 0 {
		routes := make([]site.Route, len(in.Routes))
		for i, rt := range in.Routes {
			routes[i] = site.Route{
				ID:          rt.ID,
				MatchType:   rt.MatchType,
				Path:        rt.Path,
				Action:      rt.Action,
				Upstream:    rt.Upstream,
				Target:      rt.Target,
				StripPrefix: rt.StripPrefix,
				StatusCode:  rt.StatusCode,
				WebSocket:   rt.WebSocket,
			}
		}
		rec.Routes = routes
	}
	return rec
}

func (a *lockedBundleApplier) applyBundleSiteOLS(ctx context.Context, rec bundleSiteDiskRecord, isNew bool, alMap map[string]accesslist.AccessList) (snap bundleMultiSnap, htBackup *bundleHtaccessBackup, nonTxBackups []bundleFileBackup, edgeHTChanged bool, err error) {
	var prevVHDoc *olsconf.Document
	if !isNew && rec.VHConfPath != "" {
		if existing, _, _, rerr := olsconf.ReadConfigWithETag(rec.VHConfPath); rerr == nil {
			if parsed, perr := olsconf.Parse(string(existing)); perr == nil {
				prevVHDoc = parsed
			}
		}
	}
	var alPtr *accesslist.AccessList
	if rec.AccessListID != "" {
		if al, ok := alMap[rec.AccessListID]; ok {
			alCopy := al
			alPtr = &alCopy
		}
	}
	vhDoc, berr := buildBundleVHConf(rec, prevVHDoc, alPtr, a.cfg.EffectiveACMEWebroot())
	if berr != nil {
		return bundleMultiSnap{}, nil, nil, false, berr
	}
	vhRendered := olsconf.Render(vhDoc)
	changes := []olsconf.FileChange{{
		Path:    rec.VHConfPath,
		Content: []byte(vhRendered),
		Perm:    0o644,
	}}
	htPath := filepath.Join(a.cfg.OLSVHostsDir(), rec.Name, accesslist.HtpasswdFilename)
	if alPtr != nil && accesslist.HasAuth(*alPtr) {
		workerGID := site.ResolveOLSWorkerGID(a.cfg.OLSRoot)
		if a.cfg.OLSRoot != "" {
			if herr := site.HardenVHostAuthDir(a.cfg.OLSRoot, htPath, workerGID); herr != nil {
				return bundleMultiSnap{}, nil, nil, false, herr
			}
		}
		changes = append(changes, olsconf.FileChange{
			Path:         htPath,
			Content:      accesslist.RenderHtpasswd(*alPtr),
			Perm:         0o640,
			UID:          0,
			GID:          workerGID,
			HasOwnership: true,
		})
	} else {
		// Explicitly delete any stale htpasswd file when access list is unbound or has no auth users/keys.
		changes = append(changes, olsconf.FileChange{
			Path:   htPath,
			Delete: true,
		})
	}

	edgePlan, eerr := a.prepareBundleEdgeAuthHtaccess(rec, alPtr)
	if eerr != nil {
		return bundleMultiSnap{}, nil, nil, false, eerr
	}

	httpdPath := a.cfg.OLSConfigPath()
	hBytes, hETag, _, herr := olsconf.ReadConfigWithETag(httpdPath)
	if herr != nil && !errors.Is(herr, os.ErrNotExist) {
		return bundleMultiSnap{}, nil, nil, false, herr
	}
	hDoc, perr := olsconf.Parse(string(hBytes))
	if perr != nil {
		return bundleMultiSnap{}, nil, nil, false, perr
	}
	if hDoc.FindBlock("virtualhost", rec.Name) == nil {
		if aerr := hDoc.AddVHostBlockChecked(rec.Name, rec.VHRoot, rec.VHConfPath); aerr != nil {
			return bundleMultiSnap{}, nil, nil, false, aerr
		}
	}
	if lerr := bindBundleSiteListeners(hDoc, rec); lerr != nil {
		return bundleMultiSnap{}, nil, nil, false, lerr
	}
	hRendered := olsconf.Render(hDoc)
	if isNew || hRendered != string(hBytes) {
		changes = append(changes, olsconf.FileChange{
			Path:           httpdPath,
			Content:        []byte(hRendered),
			Perm:           0o644,
			ExpectedSHA256: hETag,
		})
	}

	if a.tx == nil {
		bk, fBackups, werr := a.applyBundleSiteNonTx(changes, edgePlan)
		return bundleMultiSnap{}, bk, fBackups, edgePlan.changed && werr == nil, werr
	}
	var extraRoots []string
	if edgePlan.changed {
		if !filepath.IsAbs(edgePlan.docRoot) {
			return bundleMultiSnap{}, nil, nil, false, fmt.Errorf("edge auth document root must be absolute: %q", edgePlan.docRoot)
		}
		extraRoots = []string{filepath.Clean(edgePlan.docRoot)}
		fc := olsconf.FileChange{
			Path:    filepath.Join(edgePlan.docRoot, ".htaccess"),
			Content: edgePlan.merged,
			Perm:    0o644,
		}
		if edgePlan.existed {
			fc.ExpectedSHA256 = edgePlan.origETag
		} else {
			fc.MustNotExist = true
		}
		changes = append(changes, fc)
	}
	res, err := a.tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
		Changes:           changes,
		Note:              "config bundle import site " + rec.Name,
		SkipReload:        a.tx.SkipReload,
		ExtraAllowedRoots: extraRoots,
	})
	return bundleMultiSnap{id: res.SnapshotID, extraRoots: extraRoots}, nil, nil, edgePlan.changed && err == nil, err
}

func (a *lockedBundleApplier) applyBundleSiteNonTx(changes []olsconf.FileChange, edgePlan bundleEdgeHTPlan) (*bundleHtaccessBackup, []bundleFileBackup, error) {
	backups := make([]bundleFileBackup, 0, len(changes))
	for _, ch := range changes {
		bk, berr := captureBundleFileBackup(ch.Path)
		if berr != nil {
			return nil, backups, berr
		}
		backups = append(backups, bk)
	}
	var touched []bundleFileBackup
	for i, ch := range changes {
		if ch.Delete {
			if rerr := os.Remove(ch.Path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				if rbErr := restoreBundleFileBackups(touched); rbErr != nil {
					return nil, nil, fmt.Errorf("%w (non-tx rollback failed: %w)", rerr, rbErr)
				}
				return nil, nil, rerr
			}
			touched = append(touched, backups[i])
			continue
		}
		if werr := store.AtomicWrite(ch.Path, ch.Content, ch.Perm); werr != nil {
			if rbErr := restoreBundleFileBackups(touched); rbErr != nil {
				return nil, nil, fmt.Errorf("%w (non-tx rollback failed: %w)", werr, rbErr)
			}
			return nil, nil, werr
		}
		touched = append(touched, backups[i])
		if ch.HasOwnership && os.Geteuid() == 0 {
			if cerr := os.Chown(ch.Path, ch.UID, ch.GID); cerr != nil {
				if rbErr := restoreBundleFileBackups(touched); rbErr != nil {
					return nil, nil, fmt.Errorf("%w (non-tx rollback failed: %w)", cerr, rbErr)
				}
				return nil, nil, cerr
			}
		}
	}
	var bk *bundleHtaccessBackup
	if edgePlan.changed {
		err := a.st.LockFile(bundleHtaccessLockName, func() error {
			cur, rerr := site.ReadConfinedFile(edgePlan.docRoot, ".htaccess", site.MaxHtaccessBytes)
			switch {
			case rerr == nil:
				if !edgePlan.existed || store.SHA256Hex(cur) != edgePlan.origETag {
					return olsconf.ErrETagConflict
				}
			case errors.Is(rerr, os.ErrNotExist):
				if edgePlan.existed {
					return olsconf.ErrETagConflict
				}
			default:
				return rerr
			}
			bk = &bundleHtaccessBackup{
				docRoot: edgePlan.docRoot,
				data:    edgePlan.prev,
				existed: edgePlan.existed,
			}
			return site.WriteConfinedHtaccess(edgePlan.docRoot, ".htaccess", edgePlan.merged)
		})
		if err != nil {
			return bk, touched, err
		}
	}
	return bk, touched, nil
}

func buildBundleVHConf(rec bundleSiteDiskRecord, prevVHDoc *olsconf.Document, al *accesslist.AccessList, acmeChallengeDir string) (*olsconf.Document, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "docRoot                   %s\n", rec.DocRoot)
	b.WriteString("enableGzip                1\n")
	b.WriteString("enableBr                  1\n")

	var proxyBuf strings.Builder
	var stripRules []string
	if len(rec.Upstreams) > 0 || len(rec.Routes) > 0 {
		var err error
		stripRules, err = writeBundleProxyBlocks(&proxyBuf, rec)
		if err != nil {
			return nil, err
		}
	}

	b.WriteString("\nrewrite {\n")
	b.WriteString("  enable                  1\n")
	b.WriteString("  autoLoadHtaccess        0\n")
	if len(stripRules) > 0 {
		rulesBody := bundleStripPrefixBegin + "\n" + strings.Join(stripRules, "\n") + "\n" + bundleStripPrefixEnd
		marker := olsconf.SafeHeredocMarker("END_rules", rulesBody)
		fmt.Fprintf(&b, "  %-23s <<<%s\n%s\n  %s\n", "rules", marker, rulesBody, marker)
	}
	b.WriteString("}\n")
	b.WriteString("\nallowOverride             255\n")
	if strings.TrimSpace(acmeChallengeDir) != "" {
		b.WriteString("\ncontext /.well-known/acme-challenge/ {\n")
		b.WriteString("  type                    static\n")
		fmt.Fprintf(&b, "  location                %s\n", acmeChallengeDir)
		b.WriteString("  allowBrowse             1\n")
		b.WriteString("  enableRewrite           0\n")
		b.WriteString("  autoLoadHtaccess        0\n")
		b.WriteString("  allowOverride           0\n")
		b.WriteString("}\n")
	}

	if rec.Template == site.TemplateWordPress {
		lsphpPath := "$SERVER_ROOT/fcgi-bin/lsphp"
		if bundlePHPVersionRE.MatchString(rec.PHPVersion) {
			lsphpPath = "$SERVER_ROOT/fcgi-bin/" + rec.PHPVersion
		}
		fmt.Fprintf(&b, "\nextprocessor lsphp_%s {\n", rec.Name)
		b.WriteString("  type                    lsapi\n")
		fmt.Fprintf(&b, "  address                 uds://tmp/lshttpd/lsphp_%s.sock\n", rec.Name)
		fmt.Fprintf(&b, "  path                    %s\n", lsphpPath)
		b.WriteString("  autoStart               1\n")
		b.WriteString("  maxConns                35\n")
		b.WriteString("  instances               1\n")
		b.WriteString("  persistConn             0\n")
		b.WriteString("  env                     PHP_LSAPI_CHILDREN=35\n")
		b.WriteString("}\n")
		b.WriteString("\nscripthandler {\n")
		fmt.Fprintf(&b, "  add                     lsapi:lsphp_%s php\n", rec.Name)
		b.WriteString("}\n")
	}

	if proxyBuf.Len() > 0 {
		b.WriteString(proxyBuf.String())
	} else {
		b.WriteString("\ncontext / {\n")
		b.WriteString("  type                    static\n")
		fmt.Fprintf(&b, "  location                %s\n", rec.DocRoot)
		b.WriteString("  allowBrowse             1\n")
		b.WriteString("}\n")
	}

	vhDoc, err := olsconf.Parse(b.String())
	if err != nil {
		return nil, err
	}

	if rec.SSLEnabled {
		if prevVHDoc != nil {
			if sslBlk := prevVHDoc.FindBlock("vhssl", ""); sslBlk != nil {
				vhDoc.Nodes = append(vhDoc.Nodes, sslBlk)
			} else if rec.CertPath != "" && rec.KeyPath != "" {
				appendBundleVHSSL(vhDoc, rec.KeyPath, rec.CertPath)
			}
		} else if rec.CertPath != "" && rec.KeyPath != "" {
			appendBundleVHSSL(vhDoc, rec.KeyPath, rec.CertPath)
		}
	}

	stripManagedAccessListFromVHDoc(vhDoc)
	if rec.AccessListID != "" && al != nil {
		realm, ac, aerr := accesslist.BuildOLSConfig(rec.Name, *al)
		if aerr != nil {
			return nil, aerr
		}
		if realm != nil {
			if uerr := vhDoc.UpsertRealm(*realm); uerr != nil {
				return nil, uerr
			}
		}
		if realm == nil && ac == nil && !accesslist.HasEdgeAuth(*al) {
			ac = &olsconf.AccessControl{Deny: "ALL"}
		}
		if realm != nil || ac != nil {
			prefixes := al.PathPrefixes
			if len(prefixes) == 0 {
				prefixes = []string{"/"}
			}
			authName := al.AuthRealmTitle
			if authName == "" {
				authName = "Protected Area"
			}
			for _, prefix := range prefixes {
				if prefix == "" {
					prefix = "/"
				}
				if uerr := applyBundleAccessGateToContext(vhDoc, rec, prefix, realm, authName, ac); uerr != nil {
					return nil, uerr
				}
			}
		}
	}
	if _, verr := olsconf.VerifyRoundTrip(olsconf.Render(vhDoc)); verr != nil {
		return nil, fmt.Errorf("rendered vhconf failed round-trip: %w", verr)
	}
	return vhDoc, nil
}

type bundleEdgeHTPlan struct {
	docRoot  string
	merged   []byte
	prev     []byte
	existed  bool
	origETag string
	changed  bool
}

func buildImportedAccessList(in bundle.ExportedAccessList, cur accesslist.AccessList, existed bool, credPolicy, nowStr string) (accesslist.AccessList, error) {
	edgeMode := strings.ToLower(strings.TrimSpace(in.EdgeAuthMode))
	if edgeMode == "" {
		edgeMode = accesslist.EdgeAuthModeOff
	}
	if edgeMode != accesslist.EdgeAuthModeOff && edgeMode != accesslist.EdgeAuthModeNative {
		return accesslist.AccessList{}, fmt.Errorf("%w: access list %q invalid edge_auth_mode %q", bundle.ErrInvalidBundle, in.ID, in.EdgeAuthMode)
	}
	next := accesslist.AccessList{
		ID:               in.ID,
		Name:             in.Name,
		Description:      in.Description,
		IPMode:           in.IPMode,
		IPCIDRs:          append([]string(nil), in.IPCIDRs...),
		Presets:          append([]string(nil), in.Presets...),
		PathPrefixes:     append([]string(nil), in.PathPrefixes...),
		AuthRealmTitle:   in.AuthRealmTitle,
		EdgeAuthMode:     edgeMode,
		EdgeAPIKeyHeader: in.EdgeAPIKeyHeader,
		UpdatedAt:        nowStr,
	}
	if existed && credPolicy == bundle.CredentialKeepExisting {
		next.BasicUsers = cur.BasicUsers
		next.APIKeys = cur.APIKeys
		next.EdgeAPIKeys = append([]accesslist.EdgeAPIKeyEntry(nil), cur.EdgeAPIKeys...)
	}
	if in.EdgeJWT != nil {
		ej := &accesslist.EdgeJWTConfig{
			Enabled:         in.EdgeJWT.Enabled,
			Mode:            strings.ToLower(strings.TrimSpace(in.EdgeJWT.Mode)),
			EdDSAPubKey:     in.EdgeJWT.EdDSAPubKey,
			HS256SecretFile: strings.TrimSpace(in.EdgeJWT.HS256SecretFile),
			HasHS256Secret:  in.EdgeJWT.HasHS256SecretFile,
			Issuer:          in.EdgeJWT.Issuer,
			Audience:        in.EdgeJWT.Audience,
			LeewaySec:       in.EdgeJWT.LeewaySec,
			Header:          in.EdgeJWT.Header,
		}
		if ej.Mode == accesslist.EdgeJWTModeHS256File && ej.HS256SecretFile == "" &&
			existed && credPolicy == bundle.CredentialKeepExisting &&
			cur.EdgeJWT != nil && strings.EqualFold(strings.TrimSpace(cur.EdgeJWT.Mode), accesslist.EdgeJWTModeHS256File) &&
			strings.TrimSpace(cur.EdgeJWT.HS256SecretFile) != "" {
			ej.HS256SecretFile = strings.TrimSpace(cur.EdgeJWT.HS256SecretFile)
			ej.HasHS256Secret = true
		}
		if ej.Enabled && ej.Mode == accesslist.EdgeJWTModeHS256File && ej.HS256SecretFile == "" {
			return accesslist.AccessList{}, fmt.Errorf("%w: access list %q requires hs256_secret_file rebinding or credential_policy=keep_existing on an existing list", bundle.ErrInvalidBundle, in.ID)
		}
		if ej.Enabled {
			if verr := accesslist.ValidateEdgeJWTConfig(ej); verr != nil {
				return accesslist.AccessList{}, fmt.Errorf("%w: access list %q %w", bundle.ErrInvalidBundle, in.ID, verr)
			}
		}
		next.EdgeJWT = ej
	}
	if existed && credPolicy != bundle.CredentialKeepExisting && credPolicy != bundle.CredentialClear &&
		edgeMode == accesslist.EdgeAuthModeNative && len(cur.EdgeAPIKeys) > 0 &&
		!accesslist.HasEdgeAuth(next) && !accesslist.HasAuth(next) &&
		(next.IPMode == "" || next.IPMode == accesslist.IPModeOff) {
		return accesslist.AccessList{}, fmt.Errorf("%w: access list %q would lose all native edge auth methods under credential_policy=%q", bundle.ErrInvalidBundle, in.ID, credPolicy)
	}
	return next, nil
}

func requireRealBundleDocRoot(docRoot string) error {
	if strings.TrimSpace(docRoot) == "" {
		return fmt.Errorf("%w: native edge auth requires a site with a document root", bundle.ErrInvalidBundle)
	}
	clean := filepath.Clean(docRoot)
	info, err := os.Lstat(clean)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: native edge auth requires an existing non-symlink document root %q", bundle.ErrInvalidBundle, docRoot)
	}
	return nil
}

func validateBundleEdgeJWTSecretFile(olsRoot, docRoot string, list accesslist.AccessList) error {
	if err := site.ValidateEdgeJWTSecretFileForSite(olsRoot, docRoot, list); err != nil {
		return fmt.Errorf("%w: %w", bundle.ErrInvalidBundle, err)
	}
	return nil
}

func (a *lockedBundleApplier) prevalidateBundleSiteEdgeAuth(rec bundleSiteDiskRecord, exists bool, alPtr *accesslist.AccessList) error {
	hasEdge := alPtr != nil && accesslist.HasEdgeAuth(*alPtr)
	edgeBlock := ""
	if alPtr != nil {
		if verr := validateBundleEdgeJWTSecretFile(a.cfg.OLSRoot, rec.DocRoot, *alPtr); verr != nil {
			return verr
		}
		var rerr error
		edgeBlock, rerr = accesslist.RenderEdgeAuthHtaccessBlock(*alPtr)
		if rerr != nil {
			return fmt.Errorf("%w: %w", bundle.ErrInvalidBundle, rerr)
		}
	}
	if hasEdge {
		if strings.TrimSpace(rec.DocRoot) == "" {
			return fmt.Errorf("%w: native edge auth requires a site with a document root", bundle.ErrInvalidBundle)
		}
		if exists {
			if err := requireRealBundleDocRoot(rec.DocRoot); err != nil {
				return err
			}
		}
	}
	if !exists || strings.TrimSpace(rec.DocRoot) == "" {
		return nil
	}
	existing := ""
	if data, rerr := site.ReadConfinedFile(rec.DocRoot, ".htaccess", site.MaxHtaccessBytes); rerr == nil {
		existing = string(data)
	} else if !errors.Is(rerr, os.ErrNotExist) {
		if edgeBlock == "" {
			if _, stErr := os.Lstat(filepath.Clean(rec.DocRoot)); errors.Is(stErr, os.ErrNotExist) {
				return nil
			}
		}
		return rerr
	}
	merged, merr := mergeBundleEdgeAuthHtaccess(existing, edgeBlock)
	if merr != nil {
		return fmt.Errorf("%w: %w", bundle.ErrInvalidBundle, merr)
	}
	if int64(len(merged)) > site.MaxHtaccessBytes {
		return fmt.Errorf("%w: updated .htaccess exceeds max size %d", bundle.ErrInvalidBundle, site.MaxHtaccessBytes)
	}
	return nil
}

func (a *lockedBundleApplier) prepareBundleEdgeAuthHtaccess(rec bundleSiteDiskRecord, alPtr *accesslist.AccessList) (bundleEdgeHTPlan, error) {
	hasEdge := alPtr != nil && accesslist.HasEdgeAuth(*alPtr)
	edgeBlock := ""
	if alPtr != nil {
		if verr := validateBundleEdgeJWTSecretFile(a.cfg.OLSRoot, rec.DocRoot, *alPtr); verr != nil {
			return bundleEdgeHTPlan{}, verr
		}
		var rerr error
		edgeBlock, rerr = accesslist.RenderEdgeAuthHtaccessBlock(*alPtr)
		if rerr != nil {
			return bundleEdgeHTPlan{}, fmt.Errorf("%w: %w", bundle.ErrInvalidBundle, rerr)
		}
	}
	if hasEdge {
		if err := requireRealBundleDocRoot(rec.DocRoot); err != nil {
			return bundleEdgeHTPlan{}, err
		}
	}
	if strings.TrimSpace(rec.DocRoot) == "" {
		return bundleEdgeHTPlan{}, nil
	}
	docRootClean := filepath.Clean(rec.DocRoot)
	var prev []byte
	var existed bool
	var origETag string
	err := a.st.LockFile(bundleHtaccessLockName, func() error {
		data, rerr := site.ReadConfinedFile(docRootClean, ".htaccess", site.MaxHtaccessBytes)
		switch {
		case rerr == nil:
			prev = data
			existed = true
			origETag = store.SHA256Hex(data)
		case errors.Is(rerr, os.ErrNotExist):
		default:
			if edgeBlock == "" {
				if _, stErr := os.Lstat(docRootClean); errors.Is(stErr, os.ErrNotExist) {
					return nil
				}
			}
			return rerr
		}
		return nil
	})
	if err != nil {
		return bundleEdgeHTPlan{}, err
	}
	merged, merr := mergeBundleEdgeAuthHtaccess(string(prev), edgeBlock)
	if merr != nil {
		return bundleEdgeHTPlan{}, fmt.Errorf("%w: %w", bundle.ErrInvalidBundle, merr)
	}
	changed := (existed && merged != string(prev)) || (!existed && edgeBlock != "")
	if !changed {
		return bundleEdgeHTPlan{}, nil
	}
	if int64(len(merged)) > site.MaxHtaccessBytes {
		return bundleEdgeHTPlan{}, fmt.Errorf("%w: updated .htaccess exceeds max size %d", bundle.ErrInvalidBundle, site.MaxHtaccessBytes)
	}
	if derr := requireRealBundleDocRoot(docRootClean); derr != nil {
		return bundleEdgeHTPlan{}, derr
	}
	return bundleEdgeHTPlan{
		docRoot:  docRootClean,
		merged:   []byte(merged),
		prev:     prev,
		existed:  existed,
		origETag: origETag,
		changed:  true,
	}, nil
}

func mergeBundleEdgeAuthHtaccess(existing, block string) (string, error) {
	before, after, found, err := scanBundleEdgeAuthMarkers(existing)
	if err != nil {
		return "", err
	}
	if !found {
		if block == "" {
			return existing, nil
		}
		if existing == "" {
			return block, nil
		}
		if strings.HasPrefix(existing, "\n") || strings.HasPrefix(existing, "\r\n") {
			return block + existing, nil
		}
		return block + "\n" + existing, nil
	}
	if block == "" {
		switch {
		case before == "" && after == "":
			return "", nil
		case before == "":
			return strings.TrimPrefix(strings.TrimPrefix(after, "\r\n"), "\n"), nil
		case after == "":
			if strings.HasSuffix(before, "\r\n\r\n") {
				return strings.TrimSuffix(before, "\r\n"), nil
			}
			if strings.HasSuffix(before, "\n\n") {
				return strings.TrimSuffix(before, "\n"), nil
			}
			return before, nil
		default:
			return before + strings.TrimPrefix(strings.TrimPrefix(after, "\r\n"), "\n"), nil
		}
	}
	return before + block + after, nil
}

func scanBundleEdgeAuthMarkers(src string) (before, after string, found bool, err error) {
	inBlock := false
	blockStart := -1
	offset := 0
	for offset < len(src) {
		nlRel := strings.IndexByte(src[offset:], '\n')
		lineEnd := len(src)
		nextOffset := len(src)
		if nlRel >= 0 {
			lineEnd = offset + nlRel
			nextOffset = lineEnd + 1
		}
		line := strings.TrimSuffix(src[offset:lineEnd], "\r")
		switch {
		case matchBundleEdgeMarker(line, accesslist.EdgeAuthBlockBegin):
			if inBlock || found || nlRel < 0 {
				return "", "", false, errors.New("malformed edge auth block: invalid begin marker")
			}
			inBlock = true
			blockStart = offset
		case matchBundleEdgeMarker(line, accesslist.EdgeAuthBlockEnd):
			if !inBlock {
				return "", "", false, errors.New("malformed edge auth block: stray end marker")
			}
			inBlock = false
			found = true
			before = src[:blockStart]
			after = src[nextOffset:]
		}
		offset = nextOffset
	}
	if inBlock {
		return "", "", false, errors.New("malformed edge auth block: unclosed begin marker")
	}
	return before, after, found, nil
}

func matchBundleEdgeMarker(line, marker string) bool {
	return strings.HasPrefix(line, marker) && strings.TrimRight(line[len(marker):], " \t") == ""
}

func appendBundleVHSSL(doc *olsconf.Document, keyPath, certPath string) {
	sslText := fmt.Sprintf("\nvhssl {\n  keyFile                 %s\n  certFile                %s\n  certChain               1\n}\n", keyPath, certPath)
	if parsed, err := olsconf.Parse(sslText); err == nil {
		doc.Nodes = append(doc.Nodes, parsed.Nodes...)
	}
}

func stripManagedAccessListFromVHDoc(doc *olsconf.Document) {
	kept := make([]*olsconf.Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "realm") && strings.HasPrefix(n.Value, accesslist.RealmPrefix) {
			continue
		}
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "context") {
			realmVal, hasRealm := olsconf.GetDirective(n.Children, "realm")
			managedRealm := hasRealm && strings.HasPrefix(realmVal, accesslist.RealmPrefix)
			managedACL := false
			for _, ch := range n.Children {
				if ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == bundleAccessListACLComment {
					managedACL = true
					break
				}
			}
			if managedRealm || managedACL {
				children := make([]*olsconf.Node, 0, len(n.Children))
				for _, ch := range n.Children {
					if managedRealm && ch.Kind == olsconf.NodeDirective && (strings.EqualFold(ch.Key, "realm") || strings.EqualFold(ch.Key, "authName")) {
						n.Dirty = true
						continue
					}
					if managedACL && ch.Kind == olsconf.NodeBlock && strings.EqualFold(ch.Key, "accessControl") {
						n.Dirty = true
						continue
					}
					if managedACL && ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == bundleAccessListACLComment {
						n.Dirty = true
						continue
					}
					children = append(children, ch)
				}
				n.Children = children
			}
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
}

func applyBundleAccessGateToContext(doc *olsconf.Document, rec bundleSiteDiskRecord, prefix string, realm *olsconf.VHostRealm, authName string, ac *olsconf.AccessControl) error {
	realmName := ""
	useAuthName := ""
	if realm != nil {
		realmName = realm.Name
		useAuthName = authName
	}
	var existing *olsconf.Node
	for _, n := range doc.Nodes {
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "context") && n.Value == prefix {
			existing = n
			break
		}
	}
	if existing != nil {
		det := olsconf.ExtractVHostDetail(&olsconf.Document{Nodes: []*olsconf.Node{existing}})
		ctxModel := det.Contexts[0]
		ctxModel.Realm = realmName
		ctxModel.AuthName = useAuthName
		if ac != nil {
			ctxModel.AccessControl = ac
		}
		if err := doc.UpsertContext(ctxModel); err != nil {
			return err
		}
	} else {
		ctxModel := olsconf.VHostContext{
			URI:           prefix,
			Realm:         realmName,
			AuthName:      useAuthName,
			AccessControl: ac,
		}
		if len(rec.Upstreams) > 0 && rec.Template == site.TemplateProxy {
			enabledCnt := 0
			for _, be := range rec.Upstreams[0].Backends {
				if be.Enabled {
					enabledCnt++
				}
			}
			if enabledCnt > 1 {
				ctxModel.Type = "loadbalancer"
			} else {
				ctxModel.Type = "proxy"
			}
			ctxModel.Handler = rec.Upstreams[0].Name
			ctxModel.AddDefaultCharset = "off"
		} else {
			loc := rec.DocRoot
			if prefix != "/" {
				loc = filepath.Join(rec.DocRoot, filepath.FromSlash(strings.Trim(prefix, "/")))
			}
			ctxModel.Type = "static"
			ctxModel.Location = loc
			ctxModel.AllowBrowse = "1"
		}
		if err := doc.UpsertContext(ctxModel); err != nil {
			return err
		}
	}
	if ac != nil {
		for _, n := range doc.Nodes {
			if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "context") && n.Value == prefix {
				n.Children = append(n.Children, &olsconf.Node{
					Kind:    olsconf.NodeRaw,
					Indent:  "  ",
					Raw:     "  " + bundleAccessListACLComment + "\n",
					Newline: "\n",
				})
				n.Dirty = true
				break
			}
		}
	}
	return nil
}

func resolveBundleStaticLocation(siteName, docRoot, target string) (string, error) {
	if target == "" {
		return docRoot, nil
	}
	if verr := bundle.ValidateStaticSubpath(target); verr != nil {
		return "", fmt.Errorf("%w: site %q %w", bundle.ErrInvalidBundle, siteName, verr)
	}
	docClean := filepath.Clean(docRoot)
	cand := filepath.Join(docClean, filepath.FromSlash(strings.TrimRight(target, "/")))
	rel, rerr := filepath.Rel(docClean, cand)
	if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: site %q static/spa target %q escapes docRoot", bundle.ErrInvalidBundle, siteName, target)
	}
	if docReal, derr := filepath.EvalSymlinks(docClean); derr == nil {
		checkPath := cand
		if candReal, cerr := filepath.EvalSymlinks(cand); cerr == nil {
			checkPath = candReal
		} else if parentReal, perr := filepath.EvalSymlinks(filepath.Dir(cand)); perr == nil {
			checkPath = filepath.Join(parentReal, filepath.Base(cand))
		}
		rrel, rerr2 := filepath.Rel(docReal, checkPath)
		if rerr2 != nil || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
			return "", fmt.Errorf("%w: site %q static/spa target %q escapes docRoot via symlink", bundle.ErrInvalidBundle, siteName, target)
		}
	}
	return cand, nil
}

func writeBundleProxyBlocks(b *strings.Builder, rec bundleSiteDiskRecord) ([]string, error) {
	lbHandlers := make(map[string]bool, len(rec.Upstreams))
	for _, up := range rec.Upstreams {
		isLB, err := writeBundleUpstreamExtProcessors(b, up)
		if err != nil {
			return nil, err
		}
		if isLB {
			lbHandlers[up.Name] = true
		}
	}
	routes := rec.Routes
	if len(routes) == 0 && len(rec.Upstreams) > 0 {
		routes = []site.Route{{ID: "root", MatchType: "prefix", Path: "/", Action: "proxy", Upstream: rec.Upstreams[0].Name}}
	}
	var routeBuf strings.Builder
	var stripRules []string
	spec, _ := site.LookupProfileSpec(rec.Profile)
	charset := "off"
	if spec.AddDefaultCharset != "" {
		charset = spec.AddDefaultCharset
	}
	presetLines := bundleHeaderPresetLines[strings.ToLower(strings.TrimSpace(rec.HeaderPreset))]
	for i, rt := range routes {
		action := strings.ToLower(strings.TrimSpace(rt.Action))
		if action == "" {
			action = "proxy"
		}
		path := rt.Path
		if path == "" {
			path = "/"
		}
		switch action {
		case "websocket":
			addr := rt.Target
			if addr == "" && len(rec.Upstreams) > 0 {
				if be := firstEnabledBundleBackend(rec.Upstreams[0]); be != nil {
					addr = site.FormatWebSocketAddress(*be)
				}
			} else if addr != "" {
				be, perr := site.ParseTarget(addr)
				if perr != nil {
					return nil, perr
				}
				addr = site.FormatWebSocketAddress(be)
			}
			if addr != "" {
				fmt.Fprintf(&routeBuf, "\nwebsocket %s {\n  address                 %s\n}\n", path, addr)
			}
		case "redirect":
			code := rt.StatusCode
			if code == 0 {
				code = 301
			}
			fmt.Fprintf(&routeBuf, "\ncontext %s {\n  type                    redirect\n  statusCode              %d\n", path, code)
			if rt.Target != "" {
				fmt.Fprintf(&routeBuf, "  location                %s\n", rt.Target)
			}
			routeBuf.WriteString("}\n")
		case "static", "spa":
			loc, lerr := resolveBundleStaticLocation(rec.Name, rec.DocRoot, rt.Target)
			if lerr != nil {
				return nil, lerr
			}
			fmt.Fprintf(&routeBuf, "\ncontext %s {\n  type                    static\n  location                %s\n  allowBrowse             1\n}\n", path, loc)
		case "deny":
			fmt.Fprintf(&routeBuf, "\ncontext %s {\n  type                    static\n  location                %s\n  allowBrowse             0\n}\n", path, rec.DocRoot)
		default:
			handler := rt.Upstream
			if rt.Target != "" {
				be, perr := site.ParseTarget(rt.Target)
				if perr != nil {
					return nil, perr
				}
				targetURL := site.FormatBackendURL(be)
				reused := ""
				for _, up := range rec.Upstreams {
					if (rt.Upstream == "" || up.Name == rt.Upstream) && len(up.Backends) == 1 && site.FormatBackendURL(up.Backends[0]) == targetURL {
						reused = up.Name
						break
					}
				}
				if reused != "" {
					handler = reused
				} else {
					extraName := fmt.Sprintf("ext_%s_r%d", rec.Name, i)
					extraUp := site.Upstream{Name: extraName, Backends: []site.Backend{be}}
					if len(rec.Upstreams) > 0 {
						extraUp.RespBuffer = rec.Upstreams[0].RespBuffer
						extraUp.InitTimeout = rec.Upstreams[0].InitTimeout
						extraUp.MaxConns = rec.Upstreams[0].MaxConns
						extraUp.PersistConn = rec.Upstreams[0].PersistConn
					}
					if isLB, err := writeBundleUpstreamExtProcessors(b, extraUp); err != nil {
						return nil, err
					} else if isLB {
						lbHandlers[extraName] = true
					}
					handler = extraName
				}
			} else if len(rec.Upstreams) > 0 {
				matched := false
				for _, up := range rec.Upstreams {
					if up.Name == handler {
						matched = true
						break
					}
				}
				if !matched {
					handler = rec.Upstreams[0].Name
				}
			}
			ctxType := "proxy"
			if lbHandlers[handler] {
				ctxType = "loadbalancer"
			}
			fmt.Fprintf(&routeBuf, "\ncontext %s {\n", path)
			fmt.Fprintf(&routeBuf, "  type                    %s\n", ctxType)
			fmt.Fprintf(&routeBuf, "  handler                 %s\n", handler)
			fmt.Fprintf(&routeBuf, "  addDefaultCharset       %s\n", charset)
			if rt.StripPrefix {
				routeBuf.WriteString("  # litehttpd:stripPrefix 1\n")
				if prefix := strings.TrimRight(path, "/"); prefix != "" && handler != "" {
					stripRules = append(stripRules, fmt.Sprintf("RewriteRule ^%s/?(.*)$ http://%s/$1 [P,L]", regexp.QuoteMeta(prefix), handler))
				}
			}
			if len(presetLines) > 0 {
				extra := strings.Join(presetLines, "\n")
				marker := olsconf.SafeHeredocMarker("END_extraHeaders", extra)
				fmt.Fprintf(&routeBuf, "  %-23s <<<%s\n%s\n  %s\n", "extraHeaders", marker, extra, marker)
			}
			routeBuf.WriteString("}\n")
		}
	}
	b.WriteString(routeBuf.String())

	if len(rec.Upstreams) > 0 {
		wsEmitted := make(map[string]bool)
		if rec.WebSocketPath != "" {
			if be := firstEnabledBundleBackend(rec.Upstreams[0]); be != nil {
				fmt.Fprintf(b, "\nwebsocket %s {\n  address                 %s\n}\n", rec.WebSocketPath, site.FormatWebSocketAddress(*be))
				wsEmitted[rec.WebSocketPath] = true
			}
		}
		for _, rt := range routes {
			if !rt.WebSocket || strings.EqualFold(rt.Action, "websocket") {
				continue
			}
			path := rt.Path
			if path == "" {
				path = "/ws"
			}
			if wsEmitted[path] {
				continue
			}
			if be := firstEnabledBundleBackend(rec.Upstreams[0]); be != nil {
				fmt.Fprintf(b, "\nwebsocket %s {\n  address                 %s\n}\n", path, site.FormatWebSocketAddress(*be))
				wsEmitted[path] = true
			}
		}
	}
	return stripRules, nil
}

func writeBundleUpstreamExtProcessors(b *strings.Builder, up site.Upstream) (bool, error) {
	enabled := make([]site.Backend, 0, len(up.Backends))
	for _, be := range up.Backends {
		if be.Enabled {
			enabled = append(enabled, be)
		}
	}
	if len(enabled) == 0 {
		return false, fmt.Errorf("upstream %q has no enabled backends", up.Name)
	}
	respBuf := up.RespBuffer
	if respBuf == "" {
		respBuf = "0"
	}
	initTO := up.InitTimeout
	if initTO <= 0 {
		initTO = 60
	}
	maxConns := up.MaxConns
	if maxConns <= 0 {
		maxConns = 100
	}
	persist := "0"
	if up.PersistConn {
		persist = "1"
	}
	if len(enabled) == 1 {
		fmt.Fprintf(b, "\nextprocessor %s {\n", up.Name)
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(b, "  address                 %s\n", site.FormatBackendURL(enabled[0]))
		fmt.Fprintf(b, "  maxConns                %d\n", maxConns)
		fmt.Fprintf(b, "  initTimeout             %d\n", initTO)
		b.WriteString("  retryTimeout            0\n")
		fmt.Fprintf(b, "  persistConn             %s\n", persist)
		fmt.Fprintf(b, "  respBuffer              %s\n", respBuf)
		b.WriteString("}\n")
		return false, nil
	}
	slots, err := normalizeBundleLBSlots(enabled)
	if err != nil {
		return false, err
	}
	workers := make([]string, 0, maxBundleLBSlots)
	for i, be := range enabled {
		nodeName := fmt.Sprintf("%s_b%d", up.Name, i+1)
		fmt.Fprintf(b, "\nextprocessor %s {\n", nodeName)
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(b, "  address                 %s\n", site.FormatBackendURL(be))
		fmt.Fprintf(b, "  maxConns                %d\n", maxConns)
		fmt.Fprintf(b, "  initTimeout             %d\n", initTO)
		b.WriteString("  retryTimeout            0\n")
		fmt.Fprintf(b, "  persistConn             %s\n", persist)
		fmt.Fprintf(b, "  respBuffer              %s\n", respBuf)
		b.WriteString("}\n")
		for r := 0; r < slots[i]; r++ {
			workers = append(workers, "proxy::"+nodeName)
		}
	}
	fmt.Fprintf(b, "\nextprocessor %s {\n", up.Name)
	b.WriteString("  type                    loadbalancer\n")
	fmt.Fprintf(b, "  workers                 %s\n", strings.Join(workers, ","))
	b.WriteString("}\n")
	return true, nil
}

func normalizeBundleLBSlots(enabled []site.Backend) ([]int, error) {
	weights := make([]int, len(enabled))
	g := 0
	for i, be := range enabled {
		w := be.Weight
		if w <= 0 {
			w = 1
		}
		weights[i] = w
		if g == 0 {
			g = w
		} else {
			a, b := g, w
			for b != 0 {
				a, b = b, a%b
			}
			g = a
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
		if total > maxBundleLBSlots {
			return nil, fmt.Errorf("loadbalancer normalized weight slots exceed %d", maxBundleLBSlots)
		}
	}
	return slots, nil
}

func firstEnabledBundleBackend(up site.Upstream) *site.Backend {
	for i := range up.Backends {
		if up.Backends[i].Enabled {
			return &up.Backends[i]
		}
	}
	return nil
}

func bindBundleSiteListeners(doc *olsconf.Document, rec bundleSiteDiskRecord) error {
	enabled := rec.Enabled == nil || *rec.Enabled
	if !enabled {
		return doc.SetVHostListenerMappings(rec.Name, nil)
	}
	doms := strings.Join(rec.Domains, ", ")
	if len(rec.Listeners) == 0 {
		return doc.EnsureListenerMapChecked("HTTP", "*:80", "0", rec.Name, doms)
	}
	bindings := make([]olsconf.ListenerBinding, 0, len(rec.Listeners))
	for _, raw := range rec.Listeners {
		lnName := strings.TrimSpace(raw)
		if lnName == "" {
			continue
		}
		if blk := doc.FindBlock("listener", lnName); blk != nil {
			bindings = append(bindings, olsconf.ListenerBinding{ListenerName: blk.Value, Domains: doms})
			continue
		}
		var canon, addr, sec string
		switch strings.ToLower(lnName) {
		case "http":
			canon, addr, sec = "HTTP", "*:80", "0"
		case "https":
			canon, addr, sec = "HTTPS", "*:443", "1"
		case "default":
			canon, addr, sec = "Default", "*:8088", "0"
		default:
			return fmt.Errorf("listener %q does not exist", lnName)
		}
		if doc.FindBlock("listener", canon) == nil {
			if err := doc.UpsertListener(olsconf.ListenerConfig{Name: canon, Address: addr, Secure: sec}); err != nil {
				return err
			}
		}
		bindings = append(bindings, olsconf.ListenerBinding{ListenerName: canon, Domains: doms})
	}
	return doc.SetVHostListenerMappings(rec.Name, bindings)
}

func (a *lockedBundleApplier) applyDefensePoliciesLocked(policies []bundle.ExportedDefense, records map[string]bundleSiteDiskRecord) ([]bundleHtaccessBackup, error) {
	if len(policies) == 0 {
		return nil, nil
	}
	var backups []bundleHtaccessBackup
	err := a.st.LockFile(bundleHtaccessLockName, func() error {
		for _, dp := range policies {
			if dp.Policy == nil {
				continue
			}
			rec, ok := records[dp.Site]
			if !ok || rec.DocRoot == "" {
				continue
			}
			var prevBytes []byte
			existed := false
			data, rerr := site.ReadConfinedFile(rec.DocRoot, ".htaccess", site.MaxHtaccessBytes)
			if rerr == nil {
				prevBytes = data
				existed = true
			} else if !errors.Is(rerr, os.ErrNotExist) {
				return rerr
			}
			merged, merr := defense.MergeManagedBlockStrict(string(prevBytes), *dp.Policy)
			if merr != nil {
				return merr
			}
			backups = append(backups, bundleHtaccessBackup{
				docRoot: rec.DocRoot,
				data:    prevBytes,
				existed: existed,
			})
			if werr := site.WriteConfinedHtaccess(rec.DocRoot, ".htaccess", []byte(merged)); werr != nil {
				return werr
			}
		}
		return nil
	})
	if len(backups) > 0 && a.cfg.MetricsSHMPath != "" {
		_, _ = shm.BumpPolicyEpoch(a.cfg.MetricsSHMPath) //nolint:errcheck // best-effort CL9 epoch bump
	}
	return backups, err
}

func (a *lockedBundleApplier) restoreHtaccessBackups(backups []bundleHtaccessBackup) error {
	return a.st.LockFile(bundleHtaccessLockName, func() error {
		for i := len(backups) - 1; i >= 0; i-- {
			bk := backups[i]
			if !bk.existed {
				if root, err := os.OpenRoot(bk.docRoot); err == nil {
					_ = root.Remove(".htaccess") //nolint:errcheck // best-effort rollback remove
					_ = root.Close()             //nolint:errcheck // best-effort root close
				}
				continue
			}
			_ = site.WriteConfinedHtaccess(bk.docRoot, ".htaccess", bk.data) //nolint:errcheck // best-effort rollback restore
		}
		return nil
	})
}

func applySafeTuningToDoc(doc *olsconf.Document, tun *bundle.SafeTuning) error {
	st := doc.GetServerTuning()
	comp := doc.GetCompressionConfig()
	if tun.EnableGzip != nil {
		v := boolToOLS(*tun.EnableGzip)
		comp.EnableGzipCompress = v
		st.EnableGzipCompress = v
	}
	if tun.GzipCompressLevel != nil {
		comp.GzipCompressLevel = strconv.Itoa(*tun.GzipCompressLevel)
	}
	if tun.EnableBr != nil {
		v := boolToOLS(*tun.EnableBr)
		comp.EnableBrCompress = v
		st.EnableBrCompress = v
	}
	if tun.BrCompressLevel != nil {
		comp.BrStaticCompressLevel = strconv.Itoa(*tun.BrCompressLevel)
	}
	if tun.EnableQUIC != nil {
		st.QUICEnable = boolToOLS(*tun.EnableQUIC)
	}
	if tun.KeepAliveTimeout != nil {
		st.KeepAliveTimeout = strconv.Itoa(*tun.KeepAliveTimeout)
	}
	if tun.MaxKeepAliveReq != nil {
		st.MaxKeepAliveReq = strconv.Itoa(*tun.MaxKeepAliveReq)
	}
	if tun.MaxConnections != nil {
		st.MaxConnections = strconv.Itoa(*tun.MaxConnections)
	}
	if tun.MaxSSLConnections != nil {
		st.MaxSSLConnections = strconv.Itoa(*tun.MaxSSLConnections)
	}
	if tun.ConnTimeout != nil {
		st.ConnTimeout = strconv.Itoa(*tun.ConnTimeout)
	}
	if cerr := doc.SetCompressionConfig(comp); cerr != nil {
		return cerr
	}
	return doc.SetServerTuning(st)
}

func (a *lockedBundleApplier) applySafeTuningLocked(ctx context.Context, tun *bundle.SafeTuning) (olsconf.ApplyResult, error) {
	httpdPath := a.cfg.OLSConfigPath()
	raw, etag, _, err := olsconf.ReadConfigWithETag(httpdPath)
	if err != nil {
		return olsconf.ApplyResult{}, err
	}
	doc, err := olsconf.Parse(string(raw))
	if err != nil {
		return olsconf.ApplyResult{}, err
	}
	if aerr := applySafeTuningToDoc(doc, tun); aerr != nil {
		return olsconf.ApplyResult{}, aerr
	}
	rendered := olsconf.Render(doc)
	if a.tx == nil {
		return olsconf.ApplyResult{}, store.AtomicWrite(httpdPath, []byte(rendered), 0o644)
	}
	return a.tx.Apply(ctx, olsconf.ApplyRequest{
		TargetPath:   httpdPath,
		Candidate:    rendered,
		ExpectedETag: etag,
		Note:         "config bundle import safe tuning",
	})
}

func boolToOLS(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func (a *lockedBundleApplier) applyAlertRulesLocked(incoming []bundle.ExportedAlertRule) error {
	rules := make([]alerts.Rule, 0, len(incoming))
	for _, in := range incoming {
		sev := in.Severity
		if sev == "warn" {
			sev = "warning"
		}
		cdMin := alerts.DefaultCooldownMinutes
		if in.CooldownSec > 0 {
			cdMin = (in.CooldownSec + 59) / 60
		}
		rules = append(rules, alerts.Rule{
			ID:              in.ID,
			Enabled:         in.Enabled,
			Severity:        sev,
			Threshold:       float64(in.Threshold),
			CooldownMinutes: cdMin,
			Channels:        append([]string(nil), in.ChannelIDs...),
		})
	}
	return a.alertsEng.UpdateRules(rules)
}

func decodeBundleHTTPJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBundleHTTPBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

func classifyBundleError(err error) int {
	switch {
	case errors.Is(err, bundle.ErrSigningKeyRequired):
		return http.StatusInternalServerError
	case errors.Is(err, bundle.ErrInvalidBundle), errors.Is(err, bundle.ErrCredentialsRequired):
		return http.StatusBadRequest
	case errors.Is(err, bundle.ErrDriftDetected), errors.Is(err, bundle.ErrOverwriteRequired), errors.Is(err, olsconf.ErrRecoveryBlocked):
		return http.StatusConflict
	default:
		return classifySiteError(err)
	}
}

func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	_, data, err := ExportConfigBundle(r.Context(), s.Cfg, s.Version)
	if err != nil {
		s.audit(principal.AuditActor(), "config_export", bundleExportFilename, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "config_export", bundleExportFilename, "ok", clientIP(r), fmt.Sprintf("bytes=%d", len(data)))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+bundleExportFilename+`"`)
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(data); werr != nil {
		return
	}
}

func (s *Server) handleConfigImportPreview(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Bundle           json.RawMessage `json:"bundle"`
		CredentialPolicy string          `json:"credential_policy"`
		OverwriteSites   []string        `json:"overwrite_sites"`
	}
	if !decodeBundleHTTPJSON(w, r, &req) {
		return
	}
	if len(req.Bundle) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bundle is required"})
		return
	}
	signingKey, kerr := s.bundleSigningKey()
	if kerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": kerr.Error()})
		return
	}
	res, err := PreviewConfigBundle(r.Context(), s.Cfg, req.Bundle, bundle.PreviewOptions{
		CredentialPolicy: req.CredentialPolicy,
		OverwriteSites:   req.OverwriteSites,
		SigningKey:       signingKey,
	})
	if err != nil {
		s.audit(principal.AuditActor(), "config_import_preview", "bundle", "failed", clientIP(r), err.Error())
		writeJSON(w, classifyBundleError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "config_import_preview", "bundle", "ok", clientIP(r), fmt.Sprintf("can_apply=%v", res.CanApply))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleConfigImportApply(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Bundle           json.RawMessage     `json:"bundle"`
		PreviewToken     bundle.PreviewToken `json:"preview_token"`
		CredentialPolicy string              `json:"credential_policy"`
		OverwriteSites   []string            `json:"overwrite_sites"`
	}
	if !decodeBundleHTTPJSON(w, r, &req) {
		return
	}
	if len(req.Bundle) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bundle is required"})
		return
	}
	signingKey, kerr := s.bundleSigningKey()
	if kerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": kerr.Error()})
		return
	}
	summary, err := ApplyConfigBundle(r.Context(), s.Store, s.Cfg, s.OLS, s.Alerts, req.Bundle, bundle.ApplyOptions{
		CredentialPolicy: req.CredentialPolicy,
		OverwriteSites:   req.OverwriteSites,
		PreviewToken:     req.PreviewToken,
		SigningKey:       signingKey,
	})
	if err != nil {
		s.audit(principal.AuditActor(), "config_import_apply", "bundle", "failed", clientIP(r), err.Error())
		writeJSON(w, classifyBundleError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "config_import_apply", "bundle", "ok", clientIP(r), fmt.Sprintf("sites=%d access_lists=%d", summary.SitesApplied, summary.AccessListsApplied))
	writeJSON(w, http.StatusOK, summary)
}

// --- 9. Multi-Version LSPHP ---

func (s *Server) handlePHPVersionsList(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	inv, err := site.DetectPHPVersions(r.Context(), s.Cfg.OLSRoot)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

func (s *Server) handlePHPPoolUpsert(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req site.PHPPoolRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	pool, warnings, err := s.Sites.UpsertGlobalPHPPool(r.Context(), req)
	if err != nil {
		s.audit(principal.AuditActor(), "php_pool_upsert", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	s.audit(principal.AuditActor(), "php_pool_upsert", pool.Name, "ok", clientIP(r), "version="+req.VersionKey)
	writeJSON(w, http.StatusOK, map[string]any{
		"pool":     pool,
		"warnings": warnings,
	})
}

func (s *Server) handleSitePHPPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	var req struct {
		VersionKey string `json:"version_key"`
		CustomPool string `json:"custom_pool"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	st, warnings, err := s.Sites.SetSitePHPVersion(r.Context(), name, req.VersionKey, req.CustomPool)
	if err != nil {
		s.audit(principal.AuditActor(), "site_php_update", name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	s.audit(principal.AuditActor(), "site_php_update", name, "ok", clientIP(r), "php="+st.PHPVersion)
	writeJSON(w, http.StatusOK, map[string]any{
		"site":     st,
		"warnings": warnings,
	})
}
