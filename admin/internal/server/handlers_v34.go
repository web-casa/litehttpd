package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

// AccessPolicy classifies per-route authorization enforced identically for Cookie
// Sessions and Bearer Tokens in enforceAccessPolicy and inside PolicySiteScoped /
// PolicyFilteredList handlers.
const (
	PolicyPublic                    = openapi.PolicyPublic
	PolicySessionSelf               = openapi.PolicySessionSelf
	PolicyAdminOnly                 = openapi.PolicyAdminOnly
	PolicyAdminSessionOrScopedToken = openapi.PolicyAdminSessionOrScopedToken
	PolicyUnrestrictedOp            = openapi.PolicyUnrestrictedOp
	PolicySiteScoped                = openapi.PolicySiteScoped
	PolicyFilteredList              = openapi.PolicyFilteredList
)

func isValidAccessPolicy(policy string) bool {
	return openapi.IsValidAccessPolicy(policy)
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func (s *Server) authorizeSite(w http.ResponseWriter, r *http.Request, principal auth.Principal, siteName string) bool {
	if !principal.IsSiteRestricted() {
		return true
	}
	if principal.CanAccessSite(siteName) {
		return true
	}
	ip := clientIP(r)
	s.audit(principal.AuditActor(), "auth.site_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", ip, "site="+sanitizeAuditField(siteName, 64))
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "access denied for site",
		"site":  siteName,
	})
	return false
}

func (s *Server) authorizeDefenseScope(w http.ResponseWriter, r *http.Request, principal auth.Principal, scope string) bool {
	if scope == "global" {
		if (principal.IsSession() && !principal.HasScope(auth.ScopeAdmin)) ||
			(principal.IsToken() && principal.IsSiteRestricted()) {
			s.audit(principal.AuditActor(), "auth.policy_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", clientIP(r), "policy="+PolicyAdminSessionOrScopedToken+" scope=global")
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":         "admin role required for global defense policy",
				"access_policy": PolicyAdminSessionOrScopedToken,
			})
			return false
		}
		return true
	}
	return s.authorizeSite(w, r, principal, scope)
}

// authorizeAndResolveHtaccess validates access to (siteName, relPath) against ALL sites'
// canonical DocRoots so nested/overlapping roots or symlinks cannot bypass site isolation.
// It returns the exact authorized DocRoot and site-relative path to use for confined file I/O.
func (s *Server) authorizeAndResolveHtaccess(w http.ResponseWriter, r *http.Request, principal auth.Principal, siteName, relPath string) (docRoot, confinedRel string, ok bool) {
	trimmedSite := strings.TrimSpace(siteName)
	if !principal.IsSiteRestricted() {
		dr, err := s.resolveSiteDocRoot(trimmedSite)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return "", "", false
		}
		return dr, relPath, true
	}
	if trimmedSite != "" {
		if !s.authorizeSite(w, r, principal, trimmedSite) {
			return "", "", false
		}
		return s.authorizeNamedHtaccessTarget(w, r, principal, trimmedSite, relPath)
	}
	return s.authorizeUnscopedHtaccessTarget(w, r, principal, relPath)
}

func (s *Server) authorizeNamedHtaccessTarget(w http.ResponseWriter, r *http.Request, principal auth.Principal, siteName, relPath string) (docRoot, confinedRel string, ok bool) {
	if s.Sites == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "sites manager unavailable"})
		return "", "", false
	}
	st, err := s.Sites.Get(siteName)
	if err != nil {
		writeJSON(w, classifySiteError(err), map[string]string{"error": err.Error()})
		return "", "", false
	}
	if strings.TrimSpace(st.DocRoot) == "" {
		s.denyHtaccess(w, r, principal, "empty_doc_root", "site document root is unavailable")
		return "", "", false
	}
	canonDocRoot, derr := canonicalPathResolvingAncestors(st.DocRoot)
	if derr != nil {
		s.denyHtaccess(w, r, principal, "doc_root_resolve_failed", "cannot resolve site document root")
		return "", "", false
	}
	absTarget := filepath.Clean(filepath.Join(canonDocRoot, relPath))
	canonTarget, terr := canonicalPathResolvingAncestors(absTarget)
	if terr != nil || !isInsideOrEqualDir(canonTarget, canonDocRoot) {
		s.denyHtaccess(w, r, principal, "htaccess_symlink_escape", "restricted users cannot access .htaccess outside the authorized site root")
		return "", "", false
	}
	sites, lerr := s.Sites.List()
	if lerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": lerr.Error()})
		return "", "", false
	}
	owners := deepestContainingSites(canonTarget, sites)
	if !namedSiteIsSoleAuthorizedOwner(siteName, owners, principal) {
		s.denyHtaccess(w, r, principal, "nested_or_ambiguous_htaccess_owner", "target .htaccess falls inside another site's document root")
		return "", "", false
	}
	relInside, rerr := filepath.Rel(canonDocRoot, canonTarget)
	if rerr != nil || validateHtaccessRelPath(relInside) != nil {
		s.denyHtaccess(w, r, principal, "htaccess_rel_invalid", "invalid .htaccess target path")
		return "", "", false
	}
	return canonDocRoot, relInside, true
}

func (s *Server) authorizeUnscopedHtaccessTarget(w http.ResponseWriter, r *http.Request, principal auth.Principal, relPath string) (docRoot, confinedRel string, ok bool) {
	if s.Sites == nil || strings.TrimSpace(s.Cfg.SitesRoot) == "" {
		s.denyHtaccess(w, r, principal, "unowned_htaccess_path", "restricted users may only access .htaccess files owned by an authorized site")
		return "", "", false
	}
	canonSitesRoot, srErr := canonicalPathResolvingAncestors(s.Cfg.SitesRoot)
	if srErr != nil {
		s.denyHtaccess(w, r, principal, "sites_root_resolve_failed", "restricted users may only access .htaccess files owned by an authorized site")
		return "", "", false
	}
	absTarget := filepath.Clean(filepath.Join(canonSitesRoot, relPath))
	canonTarget, tErr := canonicalPathResolvingAncestors(absTarget)
	if tErr != nil || !isInsideOrEqualDir(canonTarget, canonSitesRoot) {
		s.denyHtaccess(w, r, principal, "htaccess_symlink_escape", "restricted users may only access .htaccess files owned by an authorized site")
		return "", "", false
	}
	sites, lerr := s.Sites.List()
	if lerr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": lerr.Error()})
		return "", "", false
	}
	owners := deepestContainingSites(canonTarget, sites)
	if len(owners) == 0 {
		s.denyHtaccess(w, r, principal, "unowned_htaccess_path", "restricted users may only access .htaccess files owned by an authorized site")
		return "", "", false
	}
	if len(owners) > 1 {
		s.denyHtaccess(w, r, principal, "ambiguous_htaccess_owner", "target .htaccess matches multiple overlapping site roots")
		return "", "", false
	}
	owner := owners[0]
	if !s.authorizeSite(w, r, principal, owner.name) {
		return "", "", false
	}
	relInside, rerr := filepath.Rel(owner.canonDocRoot, canonTarget)
	if rerr != nil || validateHtaccessRelPath(relInside) != nil {
		s.denyHtaccess(w, r, principal, "htaccess_rel_invalid", "invalid .htaccess target path")
		return "", "", false
	}
	return owner.canonDocRoot, relInside, true
}

func (s *Server) denyHtaccess(w http.ResponseWriter, r *http.Request, principal auth.Principal, reason, msg string) {
	s.audit(principal.AuditActor(), "auth.site_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", clientIP(r), reason)
	writeJSON(w, http.StatusForbidden, map[string]string{"error": msg})
}

type siteOwnerMatch struct {
	name         string
	canonDocRoot string
}

func deepestContainingSites(canonTarget string, sites []site.Site) []siteOwnerMatch {
	maxLen := -1
	var matches []siteOwnerMatch
	for _, st := range sites {
		if strings.TrimSpace(st.DocRoot) == "" {
			continue
		}
		canonRoot, err := canonicalPathResolvingAncestors(st.DocRoot)
		if err != nil {
			continue
		}
		if !isInsideOrEqualDir(canonTarget, canonRoot) {
			continue
		}
		n := len(canonRoot)
		if n > maxLen {
			maxLen = n
			matches = []siteOwnerMatch{{name: st.Name, canonDocRoot: canonRoot}}
		} else if n == maxLen {
			matches = append(matches, siteOwnerMatch{name: st.Name, canonDocRoot: canonRoot})
		}
	}
	return matches
}

func namedSiteIsSoleAuthorizedOwner(requested string, owners []siteOwnerMatch, principal auth.Principal) bool {
	if len(owners) == 0 {
		return false
	}
	foundRequested := false
	for _, ow := range owners {
		if !principal.CanAccessSite(ow.name) {
			return false
		}
		if strings.EqualFold(ow.name, requested) {
			foundRequested = true
		}
	}
	return foundRequested
}

func canonicalPathResolvingAncestors(raw string) (string, error) {
	return canonicalPathWithDepth(raw, 0)
}

func canonicalPathWithDepth(raw string, depth int) (string, error) {
	if depth > 16 || strings.TrimSpace(raw) == "" {
		return "", errors.New("invalid or deeply linked path")
	}
	clean := filepath.Clean(raw)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(resolved), nil
	}
	var tail []string
	cur := clean
	for {
		if info, lerr := os.Lstat(cur); lerr == nil { //nolint:gosec // G703: canonicalPathWithDepth resolves symlinks for ownership checks before os.OpenRoot confinement
			if info.Mode()&os.ModeSymlink != 0 {
				linkTarget, rerr := os.Readlink(cur)
				if rerr != nil {
					return "", rerr
				}
				if !filepath.IsAbs(linkTarget) {
					linkTarget = filepath.Join(filepath.Dir(cur), linkTarget)
				}
				joined := linkTarget
				for i := len(tail) - 1; i >= 0; i-- {
					joined = filepath.Join(joined, tail[i])
				}
				return canonicalPathWithDepth(joined, depth+1)
			}
			resolved, eerr := filepath.EvalSymlinks(cur)
			if eerr != nil {
				return "", eerr
			}
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return "", lerr
		}
		tail = append(tail, filepath.Base(cur))
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", os.ErrNotExist
		}
		cur = parent
	}
}

func isInsideOrEqualDir(target, dir string) bool {
	rel, err := filepath.Rel(dir, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func authorizedSiteSets(principal auth.Principal, sites []site.Site) (allowedSites, allowedDomains map[string]bool) {
	allowedSites = make(map[string]bool)
	allowedDomains = make(map[string]bool)
	for _, st := range sites {
		if !principal.CanAccessSite(st.Name) {
			continue
		}
		allowedSites[strings.ToLower(strings.TrimSpace(st.Name))] = true
		if d := strings.ToLower(strings.TrimSpace(st.Domain)); d != "" {
			allowedDomains[d] = true
		}
		for _, d := range st.Domains {
			if norm := strings.ToLower(strings.TrimSpace(d)); norm != "" {
				allowedDomains[norm] = true
			}
		}
	}
	return allowedSites, allowedDomains
}

func certEntryAllowed(entry certListEntry, allowedSites, allowedDomains map[string]bool) bool {
	if scope := strings.ToLower(strings.TrimSpace(entry.Scope)); scope != "" && allowedSites[scope] {
		return true
	}
	for _, ref := range entry.ReferencedSites {
		if allowedSites[strings.ToLower(strings.TrimSpace(ref))] {
			return true
		}
	}
	if dom := strings.ToLower(strings.TrimSpace(entry.Domain)); dom != "" && allowedDomains[dom] {
		return true
	}
	for _, san := range entry.SANs {
		if norm := strings.ToLower(strings.TrimSpace(san)); norm != "" && allowedDomains[norm] {
			return true
		}
	}
	return false
}

// projectCertEntryForPrincipal strips unauthorized sites, unauthorized SANs, and
// operational/filesystem metadata from shared certificate entries returned to
// site-restricted principals.
func projectCertEntryForPrincipal(entry certListEntry, allowedSites, allowedDomains map[string]bool) (certListEntry, bool) {
	out := entry
	out.ReferencedSites = nil
	out.SANs = nil
	for _, ref := range entry.ReferencedSites {
		if allowedSites[strings.ToLower(strings.TrimSpace(ref))] {
			out.ReferencedSites = append(out.ReferencedSites, ref)
		}
	}
	var droppedDomains map[string]bool
	for _, san := range entry.SANs {
		if allowedDomains[strings.ToLower(strings.TrimSpace(san))] {
			out.SANs = append(out.SANs, san)
		} else if norm := strings.ToLower(strings.TrimSpace(san)); norm != "" {
			if droppedDomains == nil {
				droppedDomains = make(map[string]bool)
			}
			droppedDomains[norm] = true
		}
	}
	if dom := strings.ToLower(strings.TrimSpace(out.Domain)); dom != "" && !allowedDomains[dom] {
		if droppedDomains == nil {
			droppedDomains = make(map[string]bool)
		}
		droppedDomains[dom] = true
		if len(out.SANs) > 0 {
			out.Domain = out.SANs[0]
		} else {
			out.Domain = ""
		}
	}
	if issuer := strings.ToLower(strings.TrimSpace(out.Issuer)); issuer != "" && droppedDomains[issuer] {
		out.Issuer = ""
	}
	if scope := strings.ToLower(strings.TrimSpace(out.Scope)); scope != "" && !allowedSites[scope] {
		if len(out.ReferencedSites) > 0 {
			out.Scope = out.ReferencedSites[0]
		} else {
			out.Scope = ""
		}
	}
	out.DNSProviderID = ""
	out.CertPath = ""
	out.KeyPath = ""
	out.LastError = ""
	out.Error = ""
	if len(out.ReferencedSites) == 0 && len(out.SANs) == 0 && out.Domain == "" {
		return certListEntry{}, false
	}
	return out, true
}

func (s *Server) authorizeCertDomains(w http.ResponseWriter, r *http.Request, principal auth.Principal, domains []string) bool {
	if !principal.IsSiteRestricted() {
		return true
	}
	ip := clientIP(r)
	if hasWildcardDomain(domains) {
		s.audit(principal.AuditActor(), "auth.site_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", ip, "wildcard_cert_denied")
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "restricted users cannot issue wildcard certificates",
		})
		return false
	}
	sites, err := s.Sites.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return false
	}
	_, allowedDomains := authorizedSiteSets(principal, sites)
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || !allowedDomains[d] {
			s.audit(principal.AuditActor(), "auth.site_denied", safeAuditTarget(r.Method+" "+r.URL.Path), "denied", ip, "domain="+sanitizeAuditField(d, 128))
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":  "domain is not authorized for this account",
				"domain": raw,
			})
			return false
		}
	}
	return true
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	res, err := s.Auth.AuthenticateLogin(req.Username, req.Password, ip, r.UserAgent())
	if err != nil {
		status := http.StatusUnauthorized
		switch {
		case errors.Is(err, auth.ErrAuthBusy), errors.Is(err, auth.ErrTOTPUnavailable), errors.Is(err, auth.ErrSessionLimitReached):
			status = http.StatusServiceUnavailable
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		}
		s.audit(unauthAuditActor(req.Username), "login", "session", "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if res.MFARequired {
		s.audit(unauthAuditActor(req.Username), "login_mfa_challenge", "session", "ok", ip, "")
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_required":    true,
			"challenge_token": res.ChallengeToken,
			"expires_at":      res.ExpiresAt.UTC().Format(time.RFC3339),
		})
		return
	}
	auth.SetSessionCookie(w, res.RawCookie)
	s.audit(res.Session.Username, "login", "session", "ok", ip, "auth_method="+res.Session.AuthMethod)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":                 res.Session.Username,
		"role":                     res.User.Role,
		"scopes":                   nonNilStrings(auth.RoleScopes(res.User.Role)),
		"site_scope_mode":          res.User.SiteScopeMode,
		"allowed_sites":            nonNilStrings(res.User.AllowedSites),
		"totp_enabled":             res.User.TOTPEnabled,
		"recovery_codes_remaining": res.User.RecoveryCodesRemaining,
		"csrf_token":               res.Session.CSRFToken,
		"expires_at":               res.Session.ExpiresAt.UTC().Format(time.RFC3339),
		"session_id":               res.Session.ID,
	})
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ip := rateLimitKey(r)
	if !s.Auth.AllowAuthRequest(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many verification attempts"})
		return
	}
	var req struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	rawCookie, sess, recoveryRemaining, err := s.Auth.VerifyMFAChallenge(req.ChallengeToken, req.Code, ip, r.UserAgent())
	if err != nil {
		var status int
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrTOTPUnavailable), errors.Is(err, auth.ErrSessionLimitReached), errors.Is(err, auth.ErrAuthBusy):
			status = http.StatusServiceUnavailable
		case errors.Is(err, auth.ErrInvalidMFAChallenge), errors.Is(err, auth.ErrInvalidMFACode):
			status = http.StatusUnauthorized
		default:
			status = http.StatusInternalServerError
		}
		s.audit("anonymous", "login_mfa_verify", "session", "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, rawCookie)
	s.audit(sess.Username, "login_mfa_verify", "session", "ok", ip, "auth_method="+sess.AuthMethod)
	writeJSON(w, http.StatusOK, map[string]any{
		"username":                 sess.Username,
		"role":                     sess.Role,
		"scopes":                   nonNilStrings(auth.RoleScopes(sess.Role)),
		"site_scope_mode":          sess.SiteScopeMode,
		"allowed_sites":            nonNilStrings(sess.AllowedSites),
		"totp_enabled":             true,
		"recovery_codes_remaining": recoveryRemaining,
		"csrf_token":               sess.CSRFToken,
		"expires_at":               sess.ExpiresAt.UTC().Format(time.RFC3339),
		"session_id":               sess.ID,
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	if principal.IsSession() {
		resp := map[string]any{
			"username":                 principal.Name,
			"role":                     principal.Role,
			"scopes":                   nonNilStrings(principal.Scopes),
			"site_scope_mode":          principal.SiteScopeMode,
			"allowed_sites":            nonNilStrings(principal.AllowedSites),
			"totp_enabled":             principal.TOTPEnabled,
			"recovery_codes_remaining": 0,
			"csrf_token":               principal.CSRFToken,
			"session_id":               principal.SessionID,
			"auth_kind":                principal.Kind,
			"principal_id":             principal.ID,
		}
		if sess, err := s.Auth.ValidateSession(r); err == nil {
			resp["expires_at"] = sess.ExpiresAt.UTC().Format(time.RFC3339)
			if sess.ID != "" {
				resp["session_id"] = sess.ID
			}
		}
		if u, err := s.Auth.GetUser(principal.Name); err == nil {
			resp["role"] = u.Role
			resp["scopes"] = nonNilStrings(auth.RoleScopes(u.Role))
			resp["site_scope_mode"] = u.SiteScopeMode
			resp["allowed_sites"] = nonNilStrings(u.AllowedSites)
			resp["totp_enabled"] = u.TOTPEnabled
			resp["recovery_codes_remaining"] = u.RecoveryCodesRemaining
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":        principal.Name,
		"csrf_token":      principal.CSRFToken,
		"auth_kind":       principal.Kind,
		"principal_id":    principal.ID,
		"scopes":          nonNilStrings(principal.Scopes),
		"site_scope_mode": auth.SiteScopeAll,
		"allowed_sites":   []string{},
	})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	resp, err := s.Auth.BeginTOTPSetup(principal.Name)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
			status = http.StatusConflict
		case errors.Is(err, auth.ErrUserNotFound):
			status = http.StatusNotFound
		case errors.Is(err, auth.ErrInvalidCreds):
			status = http.StatusUnauthorized
		}
		s.audit(principal.AuditActor(), "totp_setup", principal.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "totp_setup", principal.Name, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	ip := clientIP(r)
	var req struct {
		Code string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	rawCur := ""
	if c, err := r.Cookie(auth.SessionCookieName); err == nil {
		rawCur = c.Value
	}
	newRawCookie, newSess, recoveryCodes, err := s.Auth.ConfirmTOTPEnable(principal.Name, req.Code, rawCur, ip, r.UserAgent())
	if err != nil {
		var partial *auth.TOTPEnablePartialError
		if errors.As(err, &partial) && partial.Committed {
			auth.ClearSessionCookie(w)
			s.audit(principal.AuditActor(), "totp_enable", principal.Name, "partial", ip, err.Error())
			writeJSON(w, http.StatusOK, map[string]any{
				"enabled":          true,
				"recovery_codes":   nonNilStrings(partial.RecoveryCodes),
				"relogin_required": true,
				"session_rotated":  false,
			})
			return
		}
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
			status = http.StatusConflict
		case errors.Is(err, auth.ErrTOTPSetupMissing), errors.Is(err, auth.ErrInvalidMFACode):
			status = http.StatusBadRequest
		case errors.Is(err, auth.ErrUserNotFound):
			status = http.StatusNotFound
		}
		s.audit(principal.AuditActor(), "totp_enable", principal.Name, "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	auth.SetSessionCookie(w, newRawCookie)
	s.audit(principal.AuditActor(), "totp_enable", principal.Name, "ok", ip, "session_rotated=true")
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": nonNilStrings(recoveryCodes),
		"csrf_token":     newSess.CSRFToken,
		"session_id":     newSess.ID,
		"expires_at":     newSess.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	ip := clientIP(r)
	if !s.Auth.AllowAuthRequest(ip) {
		s.audit(principal.AuditActor(), "totp_disable", principal.Name, "denied", ip, "rate limit exceeded")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.DisableTOTP(principal.Name, req.Password, req.Code); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrAuthBusy), errors.Is(err, auth.ErrTOTPUnavailable):
			status = http.StatusServiceUnavailable
		case errors.Is(err, auth.ErrInvalidCreds), errors.Is(err, auth.ErrInvalidMFACode):
			status = http.StatusUnauthorized
		case errors.Is(err, auth.ErrTOTPNotEnabled):
			status = http.StatusConflict
		}
		s.audit(principal.AuditActor(), "totp_disable", principal.Name, "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	auth.ClearSessionCookie(w)
	s.audit(principal.AuditActor(), "totp_disable", principal.Name, "ok", ip, "")
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}

func (s *Server) handleTOTPRecoveryRegenerate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	ip := clientIP(r)
	if !s.Auth.AllowAuthRequest(ip) {
		s.audit(principal.AuditActor(), "totp_recovery_regenerate", principal.Name, "denied", ip, "rate limit exceeded")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many requests"})
		return
	}
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	codes, err := s.Auth.RegenerateRecoveryCodes(principal.Name, req.Password, req.Code)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			status = http.StatusTooManyRequests
		case errors.Is(err, auth.ErrAuthBusy), errors.Is(err, auth.ErrTOTPUnavailable):
			status = http.StatusServiceUnavailable
		case errors.Is(err, auth.ErrInvalidCreds), errors.Is(err, auth.ErrInvalidMFACode):
			status = http.StatusUnauthorized
		case errors.Is(err, auth.ErrTOTPNotEnabled):
			status = http.StatusConflict
		}
		s.audit(principal.AuditActor(), "totp_recovery_regenerate", principal.Name, "failed", ip, err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	authMethod := auth.AuthMethodTOTP
	if curSess, serr := s.Auth.ValidateSession(r); serr == nil && curSess.AuthMethod != "" {
		authMethod = curSess.AuthMethod
	}
	newRawCookie, newSess, serr := s.Auth.CreateSessionWithMeta(principal.Name, ip, r.UserAgent(), authMethod)
	if serr != nil {
		auth.ClearSessionCookie(w)
		s.audit(principal.AuditActor(), "totp_recovery_regenerate", principal.Name, "partial", ip, serr.Error())
		writeJSON(w, http.StatusOK, map[string]any{
			"recovery_codes":   nonNilStrings(codes),
			"relogin_required": true,
			"session_rotated":  false,
		})
		return
	}
	s.Auth.RevokeSession(r)
	auth.SetSessionCookie(w, newRawCookie)
	s.audit(principal.AuditActor(), "totp_recovery_regenerate", principal.Name, "ok", ip, "session_rotated=true")
	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": nonNilStrings(codes),
		"csrf_token":     newSess.CSRFToken,
		"session_id":     newSess.ID,
	})
}

type sessionItemResponse struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	Role       string `json:"role,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	AuthMethod string `json:"auth_method"`
	CreatedAt  string `json:"created_at"`
	LastSeen   string `json:"last_seen"`
	ExpiresAt  string `json:"expires_at"`
	IsCurrent  bool   `json:"is_current"`
}

func (s *Server) handleSessionsList(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	filterUser := strings.TrimSpace(r.URL.Query().Get("username"))
	if !principal.HasScope(auth.ScopeAdmin) {
		filterUser = ""
	}
	sessions := s.Auth.ListSessions(principal, filterUser)
	roles := map[string]string{}
	if principal.HasScope(auth.ScopeAdmin) {
		if users, err := s.Auth.ListUsers(); err == nil {
			for _, u := range users {
				roles[u.Username] = u.Role
			}
		}
	} else {
		roles[principal.Name] = principal.Role
	}
	items := make([]sessionItemResponse, 0, len(sessions))
	for _, sv := range sessions {
		items = append(items, sessionItemResponse{
			ID:         sv.ID,
			Username:   sv.Username,
			Role:       roles[sv.Username],
			RemoteIP:   sv.RemoteIP,
			UserAgent:  sv.UserAgent,
			AuthMethod: sv.AuthMethod,
			CreatedAt:  sv.CreatedAt,
			LastSeen:   sv.LastSeen,
			ExpiresAt:  sv.ExpiresAt,
			IsCurrent:  sv.IsCurrent,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSessionRevoke(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.Auth.RevokeSessionByID(principal, id); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, auth.ErrSessionNotFound):
			status = http.StatusNotFound
		case errors.Is(err, auth.ErrForbidden):
			status = http.StatusForbidden
		}
		s.audit(principal.AuditActor(), "session_revoke", id, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if principal.SessionID != "" && id == principal.SessionID {
		auth.ClearSessionCookie(w)
	}
	s.audit(principal.AuditActor(), "session_revoke", id, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleSessionsRevokeOthers(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	revoked, err := s.Auth.RevokeOtherSessions(principal.Name, principal.SessionID)
	if err != nil {
		s.audit(principal.AuditActor(), "session_revoke_others", principal.Name, "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "session_revoke_others", principal.Name, "ok", clientIP(r), fmt.Sprintf("revoked=%d", revoked))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": revoked})
}

func classifyUserError(err error) int {
	switch {
	case errors.Is(err, auth.ErrUserNotFound):
		return http.StatusNotFound
	case errors.Is(err, auth.ErrUserExists), errors.Is(err, auth.ErrLastAdmin):
		return http.StatusConflict
	case errors.Is(err, auth.ErrInvalidUsername),
		errors.Is(err, auth.ErrWeakPassword),
		errors.Is(err, auth.ErrInvalidRole),
		errors.Is(err, auth.ErrInvalidSiteScope),
		errors.Is(err, auth.ErrInvalidSiteName):
		return http.StatusBadRequest
	case errors.Is(err, auth.ErrAuthBusy):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func (s *Server) handleUsersList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	items, err := s.Auth.ListUsers()
	if err != nil {
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	if items == nil {
		items = []auth.UserView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req auth.CreateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.Auth.CreateUser(req)
	if err != nil {
		s.audit(principal.AuditActor(), "user_create", unauthAuditActor(req.Username), "failed", clientIP(r), err.Error())
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "user_create", item.Username, "ok", clientIP(r), "role="+item.Role+" scope="+item.SiteScopeMode)
	writeJSON(w, http.StatusCreated, map[string]any{"item": item})
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	username := strings.TrimSpace(r.PathValue("username"))
	var req auth.UpdateUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	item, err := s.Auth.UpdateUser(username, req)
	if err != nil {
		s.audit(principal.AuditActor(), "user_update", unauthAuditActor(username), "failed", clientIP(r), err.Error())
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "user_update", item.Username, "ok", clientIP(r), "role="+item.Role+" enabled="+strconv.FormatBool(item.Enabled)+" scope="+item.SiteScopeMode)
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	username := strings.TrimSpace(r.PathValue("username"))
	if err := s.Auth.DeleteUser(username); err != nil {
		s.audit(principal.AuditActor(), "user_delete", unauthAuditActor(username), "failed", clientIP(r), err.Error())
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "user_delete", username, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username})
}

func (s *Server) handleUserResetPassword(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	username := strings.TrimSpace(r.PathValue("username"))
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.Auth.AdminResetPassword(username, req.Password); err != nil {
		s.audit(principal.AuditActor(), "user_reset_password", unauthAuditActor(username), "failed", clientIP(r), err.Error())
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "user_reset_password", username, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUserResetTOTP(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	username := strings.TrimSpace(r.PathValue("username"))
	if err := s.Auth.AdminResetTOTP(username); err != nil {
		s.audit(principal.AuditActor(), "user_reset_totp", unauthAuditActor(username), "failed", clientIP(r), err.Error())
		writeJSON(w, classifyUserError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "user_reset_totp", username, "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAccessListEdgeKeyCreate(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	var req struct {
		Label     string `json:"label"`
		RateLimit string `json:"rate_limit"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	_, created, err := s.AccessLists.AddEdgeAPIKey(r.Context(), id, req.Label, req.RateLimit)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_edge_key_create", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_edge_key_create", id, "ok", clientIP(r), "key_id="+created.Entry.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"item": created})
}

func (s *Server) handleAccessListEdgeKeyDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	id := r.PathValue("id")
	keyID := r.PathValue("keyId")
	item, err := s.AccessLists.DeleteEdgeAPIKey(r.Context(), id, keyID)
	if err != nil {
		s.audit(principal.AuditActor(), "access_list_edge_key_delete", id, "failed", clientIP(r), err.Error())
		writeJSON(w, classifyAccessListError(err), map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "access_list_edge_key_delete", id, "ok", clientIP(r), "key_id="+sanitizeAuditField(keyID, 32))
	writeJSON(w, http.StatusOK, map[string]any{"item": item})
}
