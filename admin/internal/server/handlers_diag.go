package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func (s *Server) handleDiagProbe(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Target string `json:"target"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res := diag.ProbeUpstream(r.Context(), req.Target)
	auditRes := "ok"
	if res.Error != "" {
		auditRes = "failed"
	}
	s.audit(principal.AuditActor(), "diag_probe", safeAuditTarget(req.Target), auditRes, clientIP(r), res.Error)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiagSSE(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		URL        string `json:"url"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	dur := time.Duration(req.TimeoutSec) * time.Second
	res := diag.TestSSEStreaming(r.Context(), req.URL, dur)
	auditRes := "ok"
	if res.Error != "" {
		auditRes = "failed"
	}
	s.audit(principal.AuditActor(), "diag_sse", safeAuditTarget(req.URL), auditRes, clientIP(r), res.Error)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiagWS(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		URL string `json:"url"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res := diag.TestWebSocket(r.Context(), req.URL)
	auditRes := "ok"
	if res.Error != "" {
		auditRes = "failed"
	}
	s.audit(principal.AuditActor(), "diag_ws", safeAuditTarget(req.URL), auditRes, clientIP(r), res.Error)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDiagRoutePreview(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	var req struct {
		RequestPath string `json:"request_path"`
		Prefix      string `json:"prefix"`
		StripPrefix bool   `json:"strip_prefix"`
		Upstream    string `json:"upstream"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	res := diag.PreviewRouteTransform(req.RequestPath, req.Prefix, req.StripPrefix, req.Upstream)
	writeJSON(w, http.StatusOK, res)
}

type inspectRequest struct {
	Site       string `json:"site"`
	URL        string `json:"url"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	Method     string `json:"method"`
	IP         string `json:"ip"`
	UA         string `json:"ua"`
	HTTPS      bool   `json:"https"`
	LiveProbe  bool   `json:"live_probe"`
	RunExplain bool   `json:"run_explain"`
}

func (s *Server) handleDiagInspect(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	var req inspectRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	normalizeInspectRequest(&req)

	resp := map[string]any{
		"host":   req.Host,
		"path":   req.Path,
		"method": req.Method,
		"https":  req.HTTPS,
	}
	var warnings []string

	doc, _, _, err := s.loadHTTPDDocument()
	var matchedVHost string
	var matchedListener *olsconf.ListenerConfig
	if err != nil {
		warnings = append(warnings, "httpd_config.conf unavailable: "+err.Error())
	} else {
		matchedListener, matchedVHost = matchListenerAndVHost(doc, req.Host, req.HTTPS)
		if req.Site != "" && matchedVHost == "" {
			matchedVHost = req.Site
		}
	}
	if matchedListener != nil {
		resp["matched_listener"] = matchedListener
	}
	if matchedVHost == "" && req.Site != "" {
		matchedVHost = req.Site
	}
	resp["matched_vhost"] = matchedVHost

	var probeTarget string
	var matchedCtx *olsconf.VHostContext
	if matchedVHost != "" {
		det, derr := s.Sites.GetSiteDetail(r.Context(), matchedVHost)
		if derr == nil {
			matchedCtx = matchLongestContext(det.Detail.Contexts, req.Path)
			if matchedCtx != nil {
				resp["matched_context"] = matchedCtx
				ep := findExtProc(det.Detail.ExtProcessors, matchedCtx.Handler)
				if ep != nil {
					resp["matched_upstream"] = ep
					probeTarget = ep.Address
				}
				resp["route_preview"] = diag.PreviewRouteTransform(req.Path, matchedCtx.URI, matchedCtx.StripPrefix, probeTarget)
			}
			resp["tls_status"] = map[string]any{
				"ssl_enabled":   det.Site.SSLEnabled,
				"cert_path":     det.Site.CertPath,
				"ssl_days_left": det.Site.SSLDaysLeft,
			}
			if req.RunExplain && det.Site.DocRoot != "" {
				raw, exErr := s.CLI.Explain(r.Context(), cli.ExplainRequest{
					Root:   det.Site.DocRoot,
					VHRoot: det.Site.VHRoot,
					URI:    req.Path,
					Method: req.Method,
					IP:     req.IP,
					Host:   req.Host,
					UA:     req.UA,
					HTTPS:  req.HTTPS,
				})
				if exErr != nil {
					resp["explain_error"] = exErr.Error()
				} else {
					var parsed any
					if json.Unmarshal(raw, &parsed) == nil {
						resp["explain"] = parsed
					} else {
						resp["explain"] = string(raw)
					}
				}
			}
		} else {
			warnings = append(warnings, "vhost detail unavailable: "+derr.Error())
		}
	}

	if req.LiveProbe {
		target := probeTarget
		if target == "" && req.URL != "" {
			target = req.URL
		}
		if target != "" {
			resp["live_probe"] = diag.ProbeUpstream(r.Context(), target)
		} else {
			warnings = append(warnings, "no upstream or URL available for live probe")
		}
	}
	if len(warnings) > 0 {
		resp["warnings"] = warnings
	}
	writeJSON(w, http.StatusOK, resp)
}

func normalizeInspectRequest(req *inspectRequest) {
	if req.URL != "" {
		if u, err := url.Parse(req.URL); err == nil {
			if req.Host == "" {
				req.Host = u.Hostname()
			}
			if req.Path == "" {
				req.Path = u.RequestURI()
			}
			if strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss") {
				req.HTTPS = true
			}
		}
	}
	if req.Path == "" {
		req.Path = "/"
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.IP == "" {
		req.IP = "127.0.0.1"
	}
	if req.Host == "" && req.Site != "" {
		req.Host = req.Site
	}
}

func matchListenerAndVHost(doc *olsconf.Document, host string, isHTTPS bool) (matchedLn *olsconf.ListenerConfig, matchedVHost string) {
	wantSecure := "0"
	if isHTTPS {
		wantSecure = "1"
	}
	hostLower := strings.ToLower(strings.TrimSpace(host))
	var wildcardLn *olsconf.ListenerConfig
	var wildcardVH string
	for _, lc := range doc.ListListenerConfigs() {
		sec := lc.Secure
		if sec == "" {
			sec = "0"
		}
		if sec != wantSecure {
			continue
		}
		for _, mp := range lc.Maps {
			for _, raw := range strings.FieldsFunc(mp.Domains, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t'
			}) {
				d := strings.ToLower(strings.TrimSpace(raw))
				if hostLower != "" && d == hostLower {
					copyLn := lc
					return &copyLn, mp.VHost
				}
				if d == "*" && wildcardVH == "" {
					copyLn := lc
					wildcardLn = &copyLn
					wildcardVH = mp.VHost
				}
			}
		}
	}
	return wildcardLn, wildcardVH
}

func matchLongestContext(contexts []olsconf.VHostContext, reqPath string) *olsconf.VHostContext {
	cleanPath, _, _ := strings.Cut(reqPath, "?")
	if cleanPath == "" {
		cleanPath = "/"
	}
	var best *olsconf.VHostContext
	bestLen := -1
	for i := range contexts {
		uri := contexts[i].URI
		if uri == "" {
			continue
		}
		if strings.HasPrefix(cleanPath, uri) && len(uri) > bestLen {
			bestLen = len(uri)
			best = &contexts[i]
		}
	}
	return best
}

func findExtProc(eps []olsconf.ExtProcessor, name string) *olsconf.ExtProcessor {
	if name == "" {
		return nil
	}
	for i := range eps {
		if strings.EqualFold(eps[i].Name, name) {
			return &eps[i]
		}
	}
	return nil
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	q := r.URL.Query()
	fileParam := strings.TrimSpace(q.Get("file"))
	switch strings.ToLower(fileParam) {
	case "", "error", "error.log":
		fileParam = "error.log"
	case "stderr", "stderr.log":
		fileParam = "stderr.log"
	case "access", "access.log":
		fileParam = "access.log"
	}
	limit := 0
	for _, key := range []string{"lines", "limit"} {
		if raw := strings.TrimSpace(q.Get(key)); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 {
				limit = n
				break
			}
		}
	}
	page, err := diag.ReadLogs(s.Cfg.OLSRoot, diag.LogQuery{
		File:  fileParam,
		Level: q.Get("level"),
		Query: q.Get("q"),
		Limit: limit,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no such file") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if page.Entries == nil {
		page.Entries = []diag.LogEntry{}
	}
	writeJSON(w, http.StatusOK, page)
}
