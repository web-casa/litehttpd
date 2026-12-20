package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/fieldmeta"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	caps := discover.DetectCapabilities(discover.CapabilityProbeOpts{
		OLSRoot:       s.Cfg.OLSRoot,
		FirewalldSock: s.Cfg.FirewalldSock,
		SHMPath:       s.Cfg.MetricsSHMPath,
	})
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) handleMetaFields(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	section := strings.TrimSpace(r.URL.Query().Get("section"))
	if section != "" {
		writeJSON(w, http.StatusOK, map[string]any{"fields": fieldmeta.BySection(section)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"fields": fieldmeta.All()})
}

func (s *Server) handleDiscoverPorts(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	published := s.Sites.ListPublishedPorts()
	ports, err := discover.DiscoverPorts(r.Context(), published)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.Cfg.ContainerDiscovery {
		cres := discover.DiscoverContainers(r.Context(), discover.ContainerConfig{
			Enabled:    true,
			DockerSock: s.Cfg.DockerSock,
			PodmanSock: s.Cfg.PodmanSock,
		})
		if len(cres.Containers) > 0 {
			ports = discover.MergeContainersIntoPorts(ports, cres.Containers)
		}
	}
	if !principal.HasScope(auth.ScopeDiagRead) {
		for i := range ports {
			ports[i].Cmdline = ""
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ports": ports})
}

type proxyResponse struct {
	site.Site
	Warnings []string `json:"warnings,omitempty"`
}

func isProxySite(st site.Site) bool {
	if st.Template == site.TemplateProxy || len(st.Upstreams) > 0 {
		return true
	}
	for _, rt := range st.Routes {
		act := strings.ToLower(strings.TrimSpace(rt.Action))
		if act == "proxy" || act == "websocket" {
			return true
		}
	}
	return false
}

func (s *Server) handleProxiesList(w http.ResponseWriter, _ *http.Request, principal auth.Principal) {
	sites, err := s.Sites.ListSites()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	proxies := make([]site.Site, 0)
	for _, st := range sites {
		if isProxySite(st) && principal.CanAccessSite(st.Name) {
			proxies = append(proxies, st)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": proxies})
}

func (s *Server) handleProxiesCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req site.QuickProxyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, warnings, err := s.Sites.CreateQuickProxy(r.Context(), req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "proxy_create", req.Domain, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "proxy_create", st.Name, "ok", clientIP(r), st.Domain+" "+st.Profile)
	writeJSON(w, http.StatusCreated, proxyResponse{Site: st, Warnings: warnings})
}

func (s *Server) handleProxiesUpdate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	var req site.QuickProxyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, warnings, err := s.Sites.UpdateProxy(r.Context(), name, req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "proxy_update", name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "proxy_update", st.Name, "ok", clientIP(r), st.Domain+" "+st.Profile)
	writeJSON(w, http.StatusOK, proxyResponse{Site: st, Warnings: warnings})
}

func (s *Server) handleProxiesDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	if err := s.Sites.Delete(r.Context(), name); err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "proxy_delete", name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "proxy_delete", name, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSitesDetailGet(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	det, err := s.Sites.GetSiteDetail(r.Context(), name)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleSitesDetailPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	var req site.SiteDetailUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	if !principal.HasScope(auth.ScopeAdmin) {
		cur, gerr := s.Sites.GetSiteDetail(r.Context(), name)
		if gerr != nil {
			writeJSON(w, classifySiteError(gerr), map[string]string{"error": gerr.Error()})
			return
		}
		if reqScope, ok := requiredSiteDetailScope(cur.Detail, cur.ListenerBindings, req.Detail, req.ListenerBindings, principal); !ok {
			s.audit(principal.AuditActor(), "auth.scope_denied", "PUT /api/v1/sites/"+name+"/detail", "denied", clientIP(r), "required_scope="+reqScope)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":          "insufficient token scope for requested site detail section",
				"required_scope": reqScope,
			})
			return
		}
		// Never let non-admin callers trigger a rewrite of global httpd_config.conf
		// when their submitted listener_bindings match the existing state.
		req.ListenerBindings = nil
	}
	updated, res, err := s.Sites.UpdateSiteDetail(r.Context(), name, req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "site_detail_update", name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(principal.AuditActor(), "site_detail_update", name, "ok", clientIP(r), "snapshot="+res.SnapshotID)
	writeJSON(w, http.StatusOK, map[string]any{
		"detail": updated,
		"result": res,
	})
}

func requiredSiteDetailScope(cur olsconf.VHostDetail, curBindings []olsconf.ListenerBinding, next olsconf.VHostDetail, nextBindings []olsconf.ListenerBinding, principal auth.Principal) (requiredScope string, allowed bool) {
	if nextBindings != nil && !equalListenerBindings(curBindings, nextBindings) && !principal.HasScope(auth.ScopeAdmin) {
		return auth.ScopeAdmin, false
	}
	if cur.SSL != next.SSL && !principal.HasScope(auth.ScopeCertWrite) {
		return auth.ScopeCertWrite, false
	}
	if cur.AccessControl != next.AccessControl && !principal.HasScope(auth.ScopeDefenseWrite) {
		return auth.ScopeDefenseWrite, false
	}
	if cur.Logs != next.Logs ||
		!equalExtProcessors(cur.ExtProcessors, next.ExtProcessors) ||
		!equalScriptHandlers(cur.ScriptHandlers, next.ScriptHandlers) {
		if !principal.HasScope(auth.ScopeAdmin) {
			return auth.ScopeAdmin, false
		}
	}
	return "", true
}

func equalListenerBindings(a, b []olsconf.ListenerBinding) bool {
	if len(a) != len(b) {
		return false
	}
	normA := canonicalListenerBindings(a)
	normB := canonicalListenerBindings(b)
	return equalStringSlices(normA, normB)
}

func canonicalListenerBindings(in []olsconf.ListenerBinding) []string {
	out := make([]string, len(in))
	for i, b := range in {
		name := strings.ToLower(strings.TrimSpace(b.ListenerName))
		tokens := strings.FieldsFunc(b.Domains, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		for j := range tokens {
			tokens[j] = strings.ToLower(strings.TrimSpace(tokens[j]))
		}
		sort.Strings(tokens)
		out[i] = name + "|" + strings.Join(tokens, ",")
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalExtProcessors(a, b []olsconf.ExtProcessor) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Name != y.Name || x.Type != y.Type || x.Address != y.Address ||
			x.MaxConns != y.MaxConns || x.Instances != y.Instances ||
			x.PersistConn != y.PersistConn || x.Backlog != y.Backlog ||
			x.ChildrenEnv != y.ChildrenEnv || x.RespBuffer != y.RespBuffer ||
			x.InitTimeout != y.InitTimeout || x.RetryTimeout != y.RetryTimeout ||
			x.AutoStart != y.AutoStart ||
			x.Path != y.Path || x.Workers != y.Workers ||
			x.MemSoftLimit != y.MemSoftLimit || x.MemHardLimit != y.MemHardLimit ||
			x.ProcSoftLimit != y.ProcSoftLimit || x.ProcHardLimit != y.ProcHardLimit ||
			!equalStringSlices(x.Env, y.Env) {
			return false
		}
	}
	return true
}

func equalScriptHandlers(a, b []olsconf.ScriptHandler) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) handleSitesCustomSSL(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	if !s.authorizeSite(w, r, principal, name) {
		return
	}
	var req struct {
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		ChainPEM string `json:"chain_pem,omitempty"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.CertPEM) == "" || strings.TrimSpace(req.KeyPEM) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cert_pem and key_pem are required"})
		return
	}
	st, certInfo, err := s.Sites.ImportCustomSSL(r.Context(), name, req.CertPEM, req.KeyPEM, req.ChainPEM)
	if err != nil {
		status := classifySiteError(err)
		s.audit(principal.AuditActor(), "site_ssl_custom", name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "site_ssl_custom", name, "ok", clientIP(r), certInfo.NotAfter)
	writeJSON(w, http.StatusOK, map[string]any{"site": st, "certificate": certInfo})
}
