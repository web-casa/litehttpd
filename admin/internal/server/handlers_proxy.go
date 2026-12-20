package server

import (
	"net/http"
	"strings"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/fieldmeta"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

func (s *Server) handleCapabilities(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	caps := discover.DetectCapabilities(discover.CapabilityProbeOpts{
		OLSRoot:       s.Cfg.OLSRoot,
		FirewalldSock: s.Cfg.FirewalldSock,
		SHMPath:       s.Cfg.MetricsSHMPath,
	})
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) handleMetaFields(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	section := strings.TrimSpace(r.URL.Query().Get("section"))
	if section != "" {
		writeJSON(w, http.StatusOK, map[string]any{"fields": fieldmeta.BySection(section)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"fields": fieldmeta.All()})
}

func (s *Server) handleDiscoverPorts(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	published := s.Sites.ListPublishedPorts()
	ports, err := discover.DiscoverPorts(r.Context(), published)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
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

func (s *Server) handleProxiesList(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	sites, err := s.Sites.ListSites()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	proxies := make([]site.Site, 0)
	for _, st := range sites {
		if isProxySite(st) {
			proxies = append(proxies, st)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"proxies": proxies})
}

func (s *Server) handleProxiesCreate(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var req site.QuickProxyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, warnings, err := s.Sites.CreateQuickProxy(r.Context(), req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "proxy_create", req.Domain, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "proxy_create", st.Name, "ok", auth.RemoteIP(r), st.Domain+" "+st.Profile)
	writeJSON(w, http.StatusCreated, proxyResponse{Site: st, Warnings: warnings})
}

func (s *Server) handleProxiesUpdate(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
	var req site.QuickProxyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, warnings, err := s.Sites.UpdateProxy(r.Context(), name, req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "proxy_update", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "proxy_update", st.Name, "ok", auth.RemoteIP(r), st.Domain+" "+st.Profile)
	writeJSON(w, http.StatusOK, proxyResponse{Site: st, Warnings: warnings})
}

func (s *Server) handleProxiesDelete(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
	if err := s.Sites.Delete(r.Context(), name); err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "proxy_delete", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "proxy_delete", name, "ok", auth.RemoteIP(r), "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSitesDetailGet(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	name := r.PathValue("name")
	det, err := s.Sites.GetSiteDetail(r.Context(), name)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleSitesDetailPut(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
	var req site.SiteDetailUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	updated, res, err := s.Sites.UpdateSiteDetail(r.Context(), name, req)
	if err != nil {
		status := classifySiteError(err)
		s.audit(sess.Username, "site_detail_update", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	s.audit(sess.Username, "site_detail_update", name, "ok", auth.RemoteIP(r), "snapshot="+res.SnapshotID)
	writeJSON(w, http.StatusOK, map[string]any{
		"detail": updated,
		"result": res,
	})
}

func (s *Server) handleSitesCustomSSL(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	name := r.PathValue("name")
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
		s.audit(sess.Username, "site_ssl_custom", name, "failed", auth.RemoteIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(sess.Username, "site_ssl_custom", name, "ok", auth.RemoteIP(r), certInfo.NotAfter)
	writeJSON(w, http.StatusOK, map[string]any{"site": st, "certificate": certInfo})
}

func (s *Server) handleCertsList(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	certs, err := s.Sites.ListCertificates(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": certs})
}
