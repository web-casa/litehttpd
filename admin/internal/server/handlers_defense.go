package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

func normalizeDefenseScope(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "global"
	}
	return s
}

func (s *Server) handleGetSiteDefense(w http.ResponseWriter, r *http.Request, siteName string) {
	st, err := s.Sites.Get(siteName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	htPath := filepath.Join(st.DocRoot, ".htaccess")
	var content string
	var etag string
	if data, rerr := site.ReadConfinedFile(st.DocRoot, ".htaccess", site.MaxHtaccessBytes); rerr == nil {
		content = string(data)
		etag = store.SHA256Hex(data)
	} else if !errors.Is(rerr, os.ErrNotExist) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": rerr.Error()})
		return
	}
	pol, hasBlock := defense.ParseManagedBlock(content)
	writeJSON(w, http.StatusOK, map[string]any{
		"scope":         siteName,
		"policy":        pol,
		"has_block":     hasBlock,
		"preview":       defense.RenderManagedBlock(pol),
		"htaccess_path": htPath,
		"etag":          etag,
		"policy_status": s.CLI.PolicyStatus(r.Context(), s.Cfg.MetricsSHMPath),
	})
}

func (s *Server) handlePutSiteDefense(w http.ResponseWriter, r *http.Request, principal auth.Principal, siteName string) {
	var req struct {
		ExpectedETag string              `json:"expected_etag"`
		Policy       *defense.SitePolicy `json:"policy"`
		Preset       string              `json:"preset"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	var pol defense.SitePolicy
	switch {
	case req.Policy != nil:
		pol = *req.Policy
	case strings.TrimSpace(req.Preset) != "":
		p, ok := defense.Preset(req.Preset)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown defense preset: " + req.Preset})
			return
		}
		pol = p
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy or preset is required"})
		return
	}
	st, err := s.Sites.Get(siteName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	var merged string
	var wrote bool
	err = s.Store.LockFile("htaccess.lock", func() error {
		cur := ""
		existed := false
		curBytes, rerr := site.ReadConfinedFile(st.DocRoot, ".htaccess", site.MaxHtaccessBytes)
		switch {
		case rerr == nil:
			existed = true
			cur = string(curBytes)
			if req.ExpectedETag != "" && store.SHA256Hex(curBytes) != req.ExpectedETag {
				return olsconf.ErrETagConflict
			}
		case !errors.Is(rerr, os.ErrNotExist):
			return rerr
		case req.ExpectedETag != "":
			return olsconf.ErrETagConflict
		}
		var merr error
		merged, merr = defense.MergeManagedBlockStrict(cur, pol)
		if merr != nil {
			return merr
		}
		if (existed && merged == cur) || (!existed && merged == "") {
			return nil
		}
		wrote = true
		return site.WriteConfinedHtaccess(st.DocRoot, ".htaccess", []byte(merged))
	})
	if err != nil {
		s.audit(principal.AuditActor(), "defense_site_update", siteName, "failed", clientIP(r), err.Error())
		writeJSON(w, conflictOrBad(err), map[string]string{"error": err.Error()})
		return
	}
	var epoch uint64
	epochBumped := false
	epochWarn := ""
	if wrote {
		if e, berr := shm.BumpPolicyEpoch(s.Cfg.MetricsSHMPath); berr == nil {
			epoch = e
			epochBumped = true
		} else {
			epochWarn = berr.Error()
		}
	}
	s.audit(principal.AuditActor(), "defense_site_update", siteName, "ok", clientIP(r), "")
	resp := map[string]any{
		"ok":           true,
		"scope":        siteName,
		"policy":       pol,
		"preview":      defense.RenderManagedBlock(pol),
		"etag":         store.SHA256Hex([]byte(merged)),
		"epoch_bumped": epochBumped,
		"policy_epoch": epoch,
	}
	if epochWarn != "" {
		resp["epoch_warning"] = epochWarn
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDefensePreview(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Scope   string                 `json:"scope"`
		Defense *olsconf.DefenseConfig `json:"defense"`
		Policy  *defense.SitePolicy    `json:"policy"`
		Preset  string                 `json:"preset"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	scope := normalizeDefenseScope(req.Scope)
	if !s.authorizeDefenseScope(w, r, principal, scope) {
		return
	}
	if scope == "global" {
		if req.Defense == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "defense object is required for global preview"})
			return
		}
		base := "module litehttpd_htaccess {\n  ls_enabled 1\n}\n"
		if data, _, _, rerr := olsconf.ReadConfigWithETag(s.Cfg.OLSConfigPath()); rerr == nil {
			base = string(data)
		}
		doc, err := olsconf.Parse(base)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if derr := doc.SetDefenseConfig(*req.Defense); derr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
			return
		}
		var snippet string
		if blk := doc.FindBlock("module", "litehttpd_htaccess"); blk != nil {
			snippet = olsconf.Render(&olsconf.Document{Nodes: []*olsconf.Node{blk}})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":   "global",
			"preview": snippet,
		})
		return
	}

	var pol defense.SitePolicy
	switch {
	case req.Policy != nil:
		pol = *req.Policy
	case strings.TrimSpace(req.Preset) != "":
		p, ok := defense.Preset(req.Preset)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown defense preset: " + req.Preset})
			return
		}
		pol = p
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy or preset is required for site preview"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scope":   scope,
		"preview": defense.RenderManagedBlock(pol),
	})
}

func (s *Server) handleHtaccessSnippets(w http.ResponseWriter, r *http.Request, _ auth.Principal) {
	all := defense.Snippets()
	category := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if category == "" {
		writeJSON(w, http.StatusOK, map[string]any{"snippets": all})
		return
	}
	filtered := make([]defense.DirectiveSnippet, 0)
	for _, sn := range all {
		if strings.EqualFold(sn.Category, category) {
			filtered = append(filtered, sn)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"snippets": filtered})
}

func (s *Server) handleFWDFlush(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		Scope string `json:"scope"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "all"
	}
	msg, err := s.FWD.Flush(r.Context(), scope)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, firewalld.ErrBadArgument) || errors.Is(err, firewalld.ErrRemote) {
			status = http.StatusBadRequest
		}
		s.audit(principal.AuditActor(), "firewalld_flush", scope, "failed", clientIP(r), err.Error())
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "firewalld_flush", scope, "ok", clientIP(r), msg)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "scope": scope, "result": msg})
}
