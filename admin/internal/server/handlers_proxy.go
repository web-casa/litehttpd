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
	if !principal.HasScope(auth.ScopeAdmin) {
		cur, gerr := s.Sites.GetSiteDetail(r.Context(), name)
		if gerr != nil {
			writeJSON(w, classifySiteError(gerr), map[string]string{"error": gerr.Error()})
			return
		}
		if proxyRequestMutatesDomainsListenersOrEnabled(cur, req) {
			s.audit(principal.AuditActor(), "auth.scope_denied", "PUT /api/v1/proxies/"+name, "denied", clientIP(r), "required_scope="+auth.ScopeAdmin)
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":          "insufficient token scope to modify domains, listeners, or enabled state",
				"required_scope": auth.ScopeAdmin,
			})
			return
		}
	}
	if (req.DefensePreset != "" || req.ClearDefensePreset) && !principal.HasScope(auth.ScopeDefenseWrite) {
		s.audit(principal.AuditActor(), "auth.scope_denied", "PUT /api/v1/proxies/"+name, "denied", clientIP(r), "required_scope="+auth.ScopeDefenseWrite)
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":          "insufficient token scope to modify defense_preset",
			"required_scope": auth.ScopeDefenseWrite,
		})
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
	if req.DefensePolicy != nil && !principal.HasScope(auth.ScopeDefenseWrite) {
		s.audit(principal.AuditActor(), "auth.scope_denied", "PUT /api/v1/sites/"+name+"/detail", "denied", clientIP(r), "required_scope="+auth.ScopeDefenseWrite)
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":          "insufficient token scope to modify defense_policy",
			"required_scope": auth.ScopeDefenseWrite,
		})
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

func proxyRequestMutatesDomainsListenersOrEnabled(cur site.SiteDetail, req site.QuickProxyRequest) bool {
	if req.Enabled != nil && *req.Enabled != cur.Site.Enabled {
		return true
	}
	if req.Domain != "" || len(req.Domains) > 0 {
		primary := req.Domain
		if primary == "" {
			primary = cur.Site.Domain
		}
		nextDoms := canonicalDomainList(primary, req.Domains)
		curDoms := canonicalDomainList(cur.Site.Domain, cur.Site.Domains)
		if !equalStringSlices(curDoms, nextDoms) {
			return true
		}
		if liveDoms := canonicalDomainsFromBindings(cur.ListenerBindings); len(liveDoms) > 0 && !equalStringSlices(liveDoms, nextDoms) {
			return true
		}
		if vhDom := strings.TrimSpace(cur.Detail.General.VHDomain); vhDom != "" && vhDom != "$VH_DOMAIN" && vhDom != "*" {
			vhDoms := canonicalDomainList(vhDom, splitDomainTokens(cur.Detail.General.VHAliases))
			if !equalStringSlices(vhDoms, nextDoms) {
				return true
			}
		}
	}
	if req.Listeners != nil {
		nextLns := canonicalListenerNames(req.Listeners)
		if len(cur.ListenerBindings) > 0 {
			liveLns := canonicalListenersFromBindings(cur.ListenerBindings)
			if !equalStringSlices(liveLns, nextLns) {
				return true
			}
		} else {
			curLns := canonicalListenerNames(cur.Site.Listeners)
			if !equalStringSlices(curLns, nextLns) {
				return true
			}
		}
	}
	return false
}

func splitDomainTokens(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
}

func canonicalDomainsFromBindings(bindings []olsconf.ListenerBinding) []string {
	seen := make(map[string]bool)
	var out []string
	for _, b := range bindings {
		for _, tok := range splitDomainTokens(b.Domains) {
			d := strings.ToLower(strings.TrimSpace(tok))
			if d == "" || d == "*" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func canonicalListenersFromBindings(bindings []olsconf.ListenerBinding) []string {
	names := make([]string, 0, len(bindings))
	for _, b := range bindings {
		names = append(names, b.ListenerName)
	}
	return canonicalListenerNames(names)
}

func canonicalDomainList(primary string, extras []string) []string {
	seen := make(map[string]bool, 1+len(extras))
	out := make([]string, 0, 1+len(extras))
	add := func(raw string) {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	add(primary)
	for _, e := range extras {
		add(e)
	}
	sort.Strings(out)
	return out
}

func canonicalListenerNames(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		l := strings.ToLower(strings.TrimSpace(raw))
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	sort.Strings(out)
	return out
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
	if siteDetailRequiresAdmin(cur, next) && !principal.HasScope(auth.ScopeAdmin) {
		return auth.ScopeAdmin, false
	}
	return "", true
}

func siteDetailRequiresAdmin(cur, next olsconf.VHostDetail) bool {
	if (next.General.DocRoot != "" && next.General.DocRoot != cur.General.DocRoot) ||
		(next.General.VHDomain != "" && next.General.VHDomain != cur.General.VHDomain) ||
		(next.General.VHAliases != "" && next.General.VHAliases != cur.General.VHAliases) ||
		(next.General.AutoIndex != "" && next.General.AutoIndex != cur.General.AutoIndex) ||
		(next.General.IndexFiles != "" && next.General.IndexFiles != cur.General.IndexFiles) ||
		(next.General.UseServerIndex != "" && next.General.UseServerIndex != cur.General.UseServerIndex) ||
		(next.General.AdminEmails != "" && next.General.AdminEmails != cur.General.AdminEmails) {
		return true
	}
	if cur.Expires != next.Expires {
		return true
	}
	if rewriteSectionChanged(cur.Rewrite, next.Rewrite) {
		return true
	}
	if next.Realms != nil && !equalRealms(cur.Realms, next.Realms) {
		return true
	}
	if next.Contexts != nil && !equalContexts(cur.Contexts, next.Contexts) {
		return true
	}
	if next.WebSockets != nil && !equalWebSockets(cur.WebSockets, next.WebSockets) {
		return true
	}
	if cur.Logs != next.Logs {
		return true
	}
	if next.ExtProcessors != nil && !equalExtProcessors(cur.ExtProcessors, next.ExtProcessors) {
		return true
	}
	if next.ScriptHandlers != nil && !equalScriptHandlers(cur.ScriptHandlers, next.ScriptHandlers) {
		return true
	}
	return false
}

func rewriteSectionChanged(cur, next olsconf.VHostRewrite) bool {
	return (next.Enable != "" && next.Enable != cur.Enable) ||
		(next.AutoLoadHtaccess != "" && next.AutoLoadHtaccess != cur.AutoLoadHtaccess) ||
		(next.LogLevel != "" && next.LogLevel != cur.LogLevel) ||
		(next.Rules != "" && next.Rules != cur.Rules)
}

func equalRealms(a, b []olsconf.VHostRealm) bool {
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

func equalWebSockets(a, b []olsconf.VHostWebSocket) bool {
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

func equalContexts(a, b []olsconf.VHostContext) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.URI != y.URI || x.Type != y.Type || x.Location != y.Location ||
			x.Handler != y.Handler || x.AllowBrowse != y.AllowBrowse ||
			x.AddDefaultCharset != y.AddDefaultCharset || x.ExtraHeaders != y.ExtraHeaders ||
			x.EnableExpires != y.EnableExpires || x.ExpiresDefault != y.ExpiresDefault ||
			x.StatusCode != y.StatusCode || x.StripPrefix != y.StripPrefix ||
			x.Realm != y.Realm || x.AuthName != y.AuthName {
			return false
		}
		if (x.AccessControl == nil) != (y.AccessControl == nil) {
			return false
		}
		if x.AccessControl != nil && *x.AccessControl != *y.AccessControl {
			return false
		}
	}
	return true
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
