package server

import (
	"net/http"
	"strings"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func (s *Server) loadHTTPDDocument() (doc *olsconf.Document, etag, confPath string, err error) {
	confPath = s.Cfg.OLSConfigPath()
	data, etag, _, err := olsconf.ReadConfigWithETag(confPath)
	if err != nil {
		return nil, "", confPath, err
	}
	doc, perr := olsconf.Parse(string(data))
	if perr != nil {
		return nil, etag, confPath, perr
	}
	return doc, etag, confPath, nil
}

func (s *Server) applyHTTPDDocument(r *http.Request, principal auth.Principal, doc *olsconf.Document, expectedETag, action, target, note string, strict bool) (olsconf.ApplyResult, error) {
	confPath := s.Cfg.OLSConfigPath()
	res, err := s.OLS.Apply(r.Context(), olsconf.ApplyRequest{
		TargetPath:   confPath,
		Candidate:    olsconf.Render(doc),
		ExpectedETag: expectedETag,
		StrictAudit:  strict,
		Note:         note,
	})
	if err != nil {
		s.audit(principal.AuditActor(), action, target, "failed", clientIP(r), err.Error())
		return res, err
	}
	s.audit(principal.AuditActor(), action, target, "ok", clientIP(r), "snapshot="+res.SnapshotID)
	return res, nil
}

func (s *Server) handleOLSServerGet(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	confPath := s.Cfg.OLSConfigPath()
	data, etag, _, err := olsconf.ReadConfigWithETag(confPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	doc, perr := olsconf.Parse(string(data))
	if perr != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"etag":        etag,
			"path":        confPath,
			"parse_error": perr.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"etag":        etag,
		"path":        confPath,
		"general":     doc.GetServerGeneral(),
		"compression": doc.GetCompressionConfig(),
		"tuning":      doc.GetServerTuning(),
		"security":    doc.GetServerSecurity(),
		"logs":        doc.GetServerLogs(),
		"modules":     doc.ListModules(),
		"parse_error": "",
	})
}

func (s *Server) handleOLSServerPut(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		ExpectedETag string                     `json:"expected_etag"`
		General      *olsconf.ServerGeneral     `json:"general"`
		Compression  *olsconf.CompressionConfig `json:"compression"`
		Tuning       *olsconf.ServerTuning      `json:"tuning"`
		Security     *olsconf.ServerSecurity    `json:"security"`
		Logs         *olsconf.ServerLogs        `json:"logs"`
		Modules      []olsconf.ModuleConfig     `json:"modules"`
		StrictAudit  bool                       `json:"strict_audit"`
		Note         string                     `json:"note"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	doc, _, confPath, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if serr := applyServerSections(doc, req.General, req.Compression, req.Tuning, req.Security, req.Logs, req.Modules); serr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": serr.Error()})
		return
	}
	note := req.Note
	if note == "" {
		note = "update OLS server config by " + principal.AuditActor()
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_server_update", confPath, note, req.StrictAudit)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func applyServerSections(
	doc *olsconf.Document,
	general *olsconf.ServerGeneral,
	comp *olsconf.CompressionConfig,
	tuning *olsconf.ServerTuning,
	sec *olsconf.ServerSecurity,
	logs *olsconf.ServerLogs,
	mods []olsconf.ModuleConfig,
) error {
	if general != nil {
		if err := doc.SetServerGeneral(*general); err != nil {
			return err
		}
	}
	if comp != nil {
		if err := doc.SetCompressionConfig(*comp); err != nil {
			return err
		}
	}
	if tuning != nil {
		if err := doc.SetServerTuning(*tuning); err != nil {
			return err
		}
	}
	if sec != nil {
		if err := doc.SetServerSecurity(*sec); err != nil {
			return err
		}
	}
	if logs != nil {
		if err := doc.SetServerLogs(*logs); err != nil {
			return err
		}
	}
	for _, m := range mods {
		if err := doc.UpsertModule(m); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) handleOLSListenersList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	doc, etag, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"etag":      etag,
		"listeners": doc.ListListenerConfigs(),
	})
}

func (s *Server) handleOLSListenerUpsert(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		ExpectedETag string                 `json:"expected_etag"`
		Listener     olsconf.ListenerConfig `json:"listener"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if pathName := r.PathValue("name"); pathName != "" {
		req.Listener.Name = pathName
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if uerr := doc.UpsertListener(req.Listener); uerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_listener_upsert", req.Listener.Name, "upsert listener "+req.Listener.Name, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, res)
}

func (s *Server) handleOLSListenerDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	var req struct {
		ExpectedETag string `json:"expected_etag"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !doc.DeleteListener(name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "listener not found"})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_listener_delete", name, "delete listener "+name, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSExtProcessorsList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	doc, etag, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	eps := doc.ListExtProcessors()
	if eps == nil {
		eps = []olsconf.ExtProcessor{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"etag":           etag,
		"ext_processors": eps,
	})
}

func (s *Server) handleOLSExtProcessorUpsert(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		ExpectedETag string               `json:"expected_etag"`
		ExtProcessor olsconf.ExtProcessor `json:"ext_processor"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if pathName := r.PathValue("name"); pathName != "" {
		req.ExtProcessor.Name = pathName
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if uerr := doc.UpsertExtProcessor(req.ExtProcessor); uerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_extproc_upsert", req.ExtProcessor.Name, "upsert extprocessor "+req.ExtProcessor.Name, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, res)
}

func (s *Server) handleOLSExtProcessorDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	name := r.PathValue("name")
	var req struct {
		ExpectedETag string `json:"expected_etag"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !doc.DeleteExtProcessor(name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "extprocessor not found"})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_extproc_delete", name, "delete extprocessor "+name, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSScriptHandlersList(w http.ResponseWriter, _ *http.Request, _ auth.Principal) {
	doc, etag, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	shs := doc.ListScriptHandlers()
	if shs == nil {
		shs = []olsconf.ScriptHandler{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"etag":            etag,
		"script_handlers": shs,
	})
}

func (s *Server) handleOLSScriptHandlerUpsert(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	var req struct {
		ExpectedETag  string                `json:"expected_etag"`
		ScriptHandler olsconf.ScriptHandler `json:"script_handler"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if suf := r.PathValue("suffix"); suf != "" {
		req.ScriptHandler.Suffix = suf
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if uerr := doc.UpsertScriptHandler(req.ScriptHandler); uerr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_scripthandler_upsert", req.ScriptHandler.Suffix, "upsert scripthandler "+req.ScriptHandler.Suffix, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, res)
}

func (s *Server) handleOLSScriptHandlerDelete(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	suffix := r.PathValue("suffix")
	var req struct {
		ExpectedETag string `json:"expected_etag"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	doc, _, _, err := s.loadHTTPDDocument()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !doc.DeleteScriptHandler(suffix) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "script handler not found"})
		return
	}
	res, err := s.applyHTTPDDocument(r, principal, doc, req.ExpectedETag, "ols_scripthandler_delete", suffix, "delete scripthandler "+suffix, false)
	if err != nil {
		writeJSON(w, conflictOrBad(err), map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSTest(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	res, err := s.CLI.TestOLSConfig(r.Context())
	if err != nil {
		s.audit(principal.AuditActor(), "ols_test", "openlitespeed", "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "ols_test", "openlitespeed", "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOLSReload(w http.ResponseWriter, r *http.Request, principal auth.Principal) {
	out, err := s.CLI.ReloadOLS(r.Context())
	if err != nil {
		s.audit(principal.AuditActor(), "ols_reload", "lswsctrl", "failed", clientIP(r), err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "output": strings.TrimSpace(out), "error": err.Error()})
		return
	}
	s.audit(principal.AuditActor(), "ols_reload", "lswsctrl", "ok", clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}
