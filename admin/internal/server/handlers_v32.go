package server

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/discover"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	data, err := openapi.MarshalJSON(s.Version, s.RouteDescriptors())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if _, werr := w.Write(data); werr != nil {
		return
	}
}

func (s *Server) handleDiscoverContainers(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	res := discover.DiscoverContainers(r.Context(), discover.ContainerConfig{
		Enabled:    s.Cfg.ContainerDiscovery,
		DockerSock: s.Cfg.DockerSock,
		PodmanSock: s.Cfg.PodmanSock,
	})
	writeJSON(w, http.StatusOK, res)
}

type diagTLSRequest struct {
	Site       string `json:"site"`
	Domain     string `json:"domain"`
	SNI        string `json:"sni"`
	CertPath   string `json:"cert_path"`
	LocalAddr  string `json:"local_addr"`
	PublicPort int    `json:"public_port"`
	SkipPublic bool   `json:"skip_public"`
	CheckHSTS  bool   `json:"check_hsts"`
	CheckOCSP  bool   `json:"check_ocsp"`
	ProbePQC   *bool  `json:"probe_pqc"`
}

func (s *Server) handleDiagTLS(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req diagTLSRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	probePQC := true
	if req.ProbePQC != nil {
		probePQC = *req.ProbePQC
	}
	callerCertPath := strings.TrimSpace(req.CertPath)
	auditReq := diag.AuditTLSRequest{
		Domain:     strings.TrimSpace(req.Domain),
		SNI:        strings.TrimSpace(req.SNI),
		CertPath:   callerCertPath,
		LocalAddr:  strings.TrimSpace(req.LocalAddr),
		PublicPort: req.PublicPort,
		SkipPublic: req.SkipPublic,
		CheckHSTS:  req.CheckHSTS,
		CheckOCSP:  req.CheckOCSP,
		ProbePQC:   probePQC,
	}
	if callerCertPath != "" {
		confined, cerr := s.confineCertPath(callerCertPath)
		if cerr != nil {
			s.audit(principal.AuditActor(), "diag_tls", auditReq.Domain, "denied", clientIP(r), cerr.Error())
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": cerr.Error()})
			return
		}
		auditReq.CertPath = confined
	}
	if siteName := strings.TrimSpace(req.Site); siteName != "" {
		if err := s.populateTLSAuditFromSite(r, siteName, &auditReq); err != nil {
			s.audit(principal.AuditActor(), "diag_tls", siteName, "failed", clientIP(r), err.Error())
			writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
			return
		}
	}
	report := diag.AuditTLS(r.Context(), auditReq)
	result := "ok"
	if report.Status == "error" {
		result = "failed"
	}
	s.audit(principal.AuditActor(), "diag_tls", report.Domain, result, clientIP(r), "status="+report.Status+" sni="+report.SNI)
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) allowedCertRoots() []string {
	var roots []string
	if s.Cfg.StateDir != "" {
		roots = append(roots,
			filepath.Join(s.Cfg.StateDir, "acme"),
			filepath.Join(s.Cfg.StateDir, "certs"),
			filepath.Join(s.Cfg.StateDir, "tls"),
		)
	}
	if s.Cfg.OLSRoot != "" {
		roots = append(roots, filepath.Join(s.Cfg.OLSRoot, "conf"))
	}
	roots = append(roots, "/etc/letsencrypt", "/etc/pki", "/etc/ssl")
	return roots
}

func isPathStrictlyInside(target string, roots []string) bool {
	for _, r := range roots {
		cr := filepath.Clean(r)
		rel, err := filepath.Rel(cr, target)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

func (s *Server) confineCertPath(rawPath string) (string, error) {
	if !filepath.IsAbs(rawPath) || strings.ContainsRune(rawPath, 0) {
		return "", errors.New("cert_path must be an absolute path")
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == filepath.Separator }) {
		if seg == ".." {
			return "", errors.New("cert_path must not contain '..'")
		}
	}
	clean := filepath.Clean(rawPath)
	roots := s.allowedCertRoots()
	if !isPathStrictlyInside(clean, roots) {
		return "", errors.New("cert_path is outside allowed certificate directories")
	}
	if resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(clean)); derr == nil {
		resolvedPath := filepath.Join(resolvedDir, filepath.Base(clean))
		resolvedRoots := make([]string, 0, len(roots)*2)
		for _, r := range roots {
			resolvedRoots = append(resolvedRoots, r)
			if rr, rerr := filepath.EvalSymlinks(r); rerr == nil {
				resolvedRoots = append(resolvedRoots, rr)
			}
		}
		if !isPathStrictlyInside(resolvedPath, resolvedRoots) {
			return "", errors.New("cert_path escapes allowed certificate directories via symlink")
		}
	}
	return clean, nil
}

func (s *Server) populateTLSAuditFromSite(r *http.Request, siteName string, auditReq *diag.AuditTLSRequest) error {
	det, derr := s.Sites.GetSiteDetail(r.Context(), siteName)
	if derr != nil {
		return derr
	}
	if auditReq.Domain == "" {
		auditReq.Domain = det.Site.Domain
	}
	if auditReq.CertPath == "" {
		switch {
		case det.Site.CertPath != "":
			auditReq.CertPath = det.Site.CertPath
		case det.Detail.SSL.CertFile != "":
			auditReq.CertPath = det.Detail.SSL.CertFile
		}
	}
	if auditReq.LocalAddr == "" {
		auditReq.LocalAddr = s.resolveSiteLocalHTTPSAddr(siteName, auditReq.Domain)
	}
	return nil
}

func (s *Server) resolveSiteLocalHTTPSAddr(siteName, domain string) string {
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		return "127.0.0.1:443"
	}
	listeners := doc.ListListenerConfigs()
	for _, lc := range listeners {
		if lc.Secure != "1" {
			continue
		}
		for _, mp := range lc.Maps {
			if strings.EqualFold(mp.VHost, siteName) {
				if addr := listenerLoopbackEndpoint(lc.Address); addr != "" {
					return addr
				}
			}
		}
	}
	if ln, _ := matchListenerAndVHost(doc, domain, true); ln != nil {
		if addr := listenerLoopbackEndpoint(ln.Address); addr != "" {
			return addr
		}
	}
	return "127.0.0.1:443"
}

func listenerLoopbackEndpoint(raw string) string {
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

func classifyVaultError(err error) int {
	switch {
	case errors.Is(err, acme.ErrProviderNotFound):
		return http.StatusNotFound
	case errors.Is(err, acme.ErrProviderInUse):
		return http.StatusConflict
	case errors.Is(err, acme.ErrInvalidProvider):
		return http.StatusBadRequest
	case errors.Is(err, acme.ErrVaultKeyMissing), errors.Is(err, acme.ErrVaultKeyCorrupt):
		return http.StatusInternalServerError
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) handleDNSProvidersList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	if s.Vault == nil {
		writeJSON(w, http.StatusOK, map[string]any{"providers": []acme.DNSProviderView{}})
		return
	}
	list, err := s.Vault.List()
	if err != nil {
		writeJSON(w, classifyVaultError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": list})
}

func (s *Server) handleDNSProvidersCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req acme.DNSProviderInput
	if !decodeJSON(w, r, &req) {
		return
	}
	view, err := s.Vault.Create(req)
	if err != nil {
		s.audit(principal.AuditActor(), "dns_provider_create", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyVaultError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "dns_provider_create", view.ID, "ok", clientIP(r), "type="+view.Type)
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) handleDNSProvidersUpdate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	var req acme.DNSProviderInput
	if !decodeJSON(w, r, &req) {
		return
	}
	view, err := s.Vault.Update(id, req)
	if err != nil {
		s.audit(principal.AuditActor(), "dns_provider_update", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyVaultError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "dns_provider_update", view.ID, "ok", clientIP(r), "type="+view.Type)
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleDNSProvidersDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	force := parseBoolQuery(r.URL.Query().Get("force"))
	if err := s.Vault.Delete(id, force); err != nil {
		s.audit(principal.AuditActor(), "dns_provider_delete", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyVaultError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "dns_provider_delete", id, "ok", clientIP(r), fmt.Sprintf("force=%v", force))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleDNSProvidersTest(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	prov, view, err := s.Vault.ResolveProvider(id)
	if err != nil {
		s.audit(principal.AuditActor(), "dns_provider_test", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyVaultError(err), map[string]string{"error": err.Error()})
		return
	}
	if terr := prov.TestCredentials(r.Context()); terr != nil {
		s.audit(principal.AuditActor(), "dns_provider_test", view.ID, "failed", clientIP(r), "type="+view.Type+" "+terr.Error())
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":       false,
			"provider": view,
			"error":    terr.Error(),
		})
		return
	}
	s.audit(principal.AuditActor(), "dns_provider_test", view.ID, "ok", clientIP(r), "type="+view.Type)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"provider": view,
	})
}

func parseBoolQuery(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func hasWildcardDomain(domains []string) bool {
	for _, d := range domains {
		if strings.HasPrefix(strings.TrimSpace(d), "*.") {
			return true
		}
	}
	return false
}

func (s *Server) handleCertsIssue(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Domains       []string `json:"domains"`
		Domain        string   `json:"domain"`
		Challenge     string   `json:"challenge"`
		DNSProviderID string   `json:"dns_provider_id"`
		Force         bool     `json:"force"`
		Site          string   `json:"site"`
		Staging       *bool    `json:"staging,omitempty"`
		Email         string   `json:"email,omitempty"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	domains := req.Domains
	if len(domains) == 0 && strings.TrimSpace(req.Domain) != "" {
		domains = []string{strings.TrimSpace(req.Domain)}
	}
	if len(domains) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domains or domain is required"})
		return
	}
	if principal.IsSiteRestricted() {
		if siteName := strings.TrimSpace(req.Site); siteName != "" {
			if !s.authorizeSite(w, r, principal, siteName) {
				return
			}
		}
		if !s.authorizeCertDomains(w, r, principal, domains) {
			return
		}
	}
	challenge := strings.ToLower(strings.TrimSpace(req.Challenge))
	if challenge == "" {
		if req.DNSProviderID != "" || hasWildcardDomain(domains) || len(domains) > 1 {
			challenge = acme.ChallengeDNS01
		} else {
			challenge = acme.ChallengeHTTP01
		}
	}
	acmeClient, cerr := s.resolveACMEClientForRequest(req.Staging, req.Email)
	if cerr != nil {
		s.audit(principal.AuditActor(), "cert_issue", strings.Join(domains, ","), "failed", clientIP(r), cerr.Error())
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": cerr.Error()})
		return
	}
	issued, status, err := s.issueCertificateByChallengeWithClient(r, acmeClient, domains, challenge, strings.TrimSpace(req.DNSProviderID), req.Force)
	if err != nil {
		s.audit(principal.AuditActor(), "cert_issue", strings.Join(domains, ","), "failed", clientIP(r), "challenge="+challenge+" "+err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	resp := map[string]any{"certificate": issued}
	if siteName := strings.TrimSpace(req.Site); siteName != "" {
		updated, aerr := s.Sites.AttachSSL(r.Context(), siteName, issued.CertPath, issued.KeyPath)
		if aerr != nil {
			s.audit(principal.AuditActor(), "cert_issue", siteName, "failed", clientIP(r), aerr.Error())
			writeJSON(w, classifySiteError(aerr), map[string]string{"error": aerr.Error()})
			return
		}
		s.recordCertSiteRef(issued.CertID, siteName)
		resp["site"] = updated
	}
	s.audit(principal.AuditActor(), "cert_issue", issued.CertID, "ok", clientIP(r), "challenge="+challenge)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) resolveACMEClientForRequest(staging *bool, rawEmail string) (*acme.Client, error) {
	email := strings.TrimSpace(rawEmail)
	if email != "" {
		addr, err := mail.ParseAddress(email)
		if err != nil || addr.Address != email {
			return nil, fmt.Errorf("invalid ACME contact email %q", email)
		}
	}
	if staging == nil && email == "" {
		return s.ACME, nil
	}
	dirURL := s.ACME.DirectoryURL
	if staging != nil {
		if *staging {
			dirURL = acme.StagingDirectoryURL
		} else {
			dirURL = acme.ProductionDirectoryURL
		}
	}
	nextEmail := s.ACME.Email
	if email != "" {
		nextEmail = email
	}
	if dirURL == s.ACME.DirectoryURL && nextEmail == s.ACME.Email {
		return s.ACME, nil
	}
	// Clone per-request ACME client so staging/email overrides never mutate global settings or race concurrent requests.
	clone := &acme.Client{
		Store:             s.ACME.Store,
		DirectoryURL:      dirURL,
		Email:             nextEmail,
		ChallengeDir:      s.ACME.ChallengeDir,
		HTTPClient:        s.ACME.HTTPClient,
		PollInterval:      s.ACME.PollInterval,
		PollTimeout:       s.ACME.PollTimeout,
		DNSPollInterval:   s.ACME.DNSPollInterval,
		DNSPollTimeout:    s.ACME.DNSPollTimeout,
		TXTResolver:       s.ACME.TXTResolver,
		Vault:             s.ACME.Vault,
		OnCertUpdated:     s.ACME.OnCertUpdated,
		OnSiteCertUpdated: s.ACME.OnSiteCertUpdated,
	}
	return clone, nil
}

func (s *Server) issueCertificateByChallenge(r *http.Request, domains []string, challenge, providerID string, force bool) (acme.IssuedCert, int, error) {
	return s.issueCertificateByChallengeWithClient(r, s.ACME, domains, challenge, providerID, force)
}

func (s *Server) issueCertificateByChallengeWithClient(r *http.Request, client *acme.Client, domains []string, challenge, providerID string, force bool) (acme.IssuedCert, int, error) {
	switch challenge {
	case acme.ChallengeDNS01:
		if providerID == "" {
			return acme.IssuedCert{}, http.StatusBadRequest, errors.New("dns_provider_id is required for dns-01 challenge")
		}
		if s.Vault == nil {
			return acme.IssuedCert{}, http.StatusInternalServerError, errors.New("DNS provider vault is unavailable")
		}
		prov, _, perr := s.Vault.ResolveProvider(providerID)
		if perr != nil {
			return acme.IssuedCert{}, classifyVaultError(perr), perr
		}
		ic, ierr := client.IssueDNS01(r.Context(), domains, providerID, prov, force)
		if ierr != nil {
			return acme.IssuedCert{}, http.StatusBadGateway, ierr
		}
		return ic, http.StatusOK, nil
	case acme.ChallengeHTTP01:
		if len(domains) > 1 || hasWildcardDomain(domains) {
			return acme.IssuedCert{}, http.StatusBadRequest, errors.New("http-01 supports a single non-wildcard domain; use dns-01 for wildcard or multi-SAN certificates")
		}
		ic, ierr := client.EnsureCertificate(r.Context(), domains[0], force)
		if ierr != nil {
			return acme.IssuedCert{}, http.StatusBadGateway, ierr
		}
		return ic, http.StatusOK, nil
	default:
		return acme.IssuedCert{}, http.StatusBadRequest, fmt.Errorf("unsupported challenge %q (expected http-01 or dns-01)", challenge)
	}
}

func (s *Server) recordCertSiteRef(certID, siteName string) {
	if certID == "" || siteName == "" || s.ACME == nil {
		return
	}
	meta, err := s.ACME.GetCertMeta(certID)
	if err != nil {
		return
	}
	for _, existing := range meta.ReferencedSites {
		if existing == siteName {
			return
		}
	}
	sites := append(append([]string(nil), meta.ReferencedSites...), siteName)
	_ = s.ACME.SetCertReferencedSites(certID, sites) //nolint:errcheck // best-effort metadata reference tracking
}

type certListEntry struct {
	site.CertificateInfo
	CertID          string   `json:"cert_id,omitempty"`
	Challenge       string   `json:"challenge,omitempty"`
	DNSProviderID   string   `json:"dns_provider_id,omitempty"`
	ReferencedSites []string `json:"referenced_sites,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
}

func (s *Server) handleCertsList(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	certs, err := s.Sites.ListCertificates(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	metas, _ := s.ACME.ListCertMeta() //nolint:errcheck // graceful degradation if cert_meta.json absent or unreadable
	metaByPath := make(map[string]acme.CertMeta, len(metas))
	for _, m := range metas {
		metaByPath[filepath.Clean(m.CertPath)] = m
	}
	seenPaths := make(map[string]bool, len(certs))
	out := make([]certListEntry, 0, len(certs)+len(metas))
	for _, ci := range certs {
		entry := certListEntry{CertificateInfo: ci}
		cleanPath := filepath.Clean(ci.CertPath)
		seenPaths[cleanPath] = true
		if meta, ok := metaByPath[cleanPath]; ok {
			entry.CertID = meta.CertID
			entry.Challenge = meta.Challenge
			entry.DNSProviderID = meta.DNSProviderID
			entry.ReferencedSites = meta.ReferencedSites
			entry.LastError = meta.LastError
			if len(entry.SANs) == 0 && len(meta.Domains) > 0 {
				entry.SANs = meta.Domains
			}
		}
		out = append(out, entry)
	}
	for _, meta := range metas {
		cleanPath := filepath.Clean(meta.CertPath)
		if seenPaths[cleanPath] {
			continue
		}
		out = append(out, buildManagedCertEntry(meta))
	}
	if principal.IsSiteRestricted() {
		allSites, serr := s.Sites.List()
		if serr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": serr.Error()})
			return
		}
		allowedSites, allowedDomains := authorizedSiteSets(principal, allSites)
		filtered := make([]certListEntry, 0, len(out))
		for _, entry := range out {
			if !certEntryAllowed(entry, allowedSites, allowedDomains) {
				continue
			}
			if projected, ok := projectCertEntryForPrincipal(entry, allowedSites, allowedDomains); ok {
				filtered = append(filtered, projected)
			}
		}
		out = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

func buildManagedCertEntry(meta acme.CertMeta) certListEntry {
	dom := ""
	if len(meta.Domains) > 0 {
		dom = meta.Domains[0]
	}
	ci := site.CertificateInfo{
		Scope:    meta.CertID,
		Source:   "acme",
		Domain:   dom,
		SANs:     meta.Domains,
		CertPath: meta.CertPath,
		KeyPath:  meta.KeyPath,
	}
	if data, err := os.ReadFile(meta.CertPath); err == nil {
		if block, _ := pem.Decode(data); block != nil && block.Type == "CERTIFICATE" {
			if leaf, perr := x509.ParseCertificate(block.Bytes); perr == nil {
				now := time.Now().UTC()
				ci.Issuer = leaf.Issuer.CommonName
				if ci.Issuer == "" {
					ci.Issuer = leaf.Issuer.String()
				}
				ci.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
				ci.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
				ci.DaysRemaining = int(leaf.NotAfter.Sub(now).Hours() / 24)
				ci.Valid = !now.Before(leaf.NotBefore) && now.Before(leaf.NotAfter)
				if len(leaf.DNSNames) > 0 {
					ci.SANs = leaf.DNSNames
				}
			} else {
				ci.Error = perr.Error()
			}
		} else {
			ci.Error = "no PEM CERTIFICATE block found"
		}
	} else {
		ci.Error = err.Error()
	}
	return certListEntry{
		CertificateInfo: ci,
		CertID:          meta.CertID,
		Challenge:       meta.Challenge,
		DNSProviderID:   meta.DNSProviderID,
		ReferencedSites: meta.ReferencedSites,
		LastError:       meta.LastError,
	}
}

func (s *Server) handleTokensList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	views, err := s.Auth.ListAPITokens()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens":           views,
		"available_scopes": auth.AllScopes(),
	})
}

func (s *Server) handleTokensCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Name     string   `json:"name"`
		Scopes   []string `json:"scopes"`
		TTLDays  int      `json:"ttl_days"`
		TTLHours int      `json:"ttl_hours"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	const maxTokenTTLDays = 365
	if req.TTLDays < 0 || req.TTLHours < 0 || req.TTLDays > maxTokenTTLDays || req.TTLHours > maxTokenTTLDays*24 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": auth.ErrInvalidTokenTTL.Error()})
		return
	}
	if req.TTLDays > 0 && req.TTLHours > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "specify either ttl_days or ttl_hours, not both"})
		return
	}
	var ttl time.Duration
	if req.TTLDays > 0 {
		ttl = time.Duration(req.TTLDays) * 24 * time.Hour
	} else if req.TTLHours > 0 {
		ttl = time.Duration(req.TTLHours) * time.Hour
	}
	view, issuedValue, err := s.Auth.CreateAPIToken(req.Name, req.Scopes, ttl)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrTooManyTokens) {
			status = http.StatusConflict
		}
		s.audit(principal.AuditActor(), "token_create", req.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "token_create", view.ID, "ok", clientIP(r), fmt.Sprintf("name=%s scopes=%s", view.Name, strings.Join(view.Scopes, ",")))
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     view,
		"plaintext": issuedValue,
	})
}

func (s *Server) handleTokensRevoke(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	if err := s.Auth.RevokeAPIToken(id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		s.audit(principal.AuditActor(), "token_revoke", id, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "token_revoke", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
