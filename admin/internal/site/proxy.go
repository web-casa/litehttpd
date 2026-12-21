package site

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

// QuickProxyRequest defines inputs for two-field quick reverse proxy creation and updates.
type QuickProxyRequest struct {
	Name               string    `json:"name,omitempty"`
	Domain             string    `json:"domain"`
	Domains            []string  `json:"domains,omitempty"`
	Target             string    `json:"target,omitempty"`
	Backends           []Backend `json:"backends,omitempty"`
	Profile            string    `json:"profile,omitempty"`
	StreamingMode      *bool     `json:"streaming_mode,omitempty"`
	WebSocket          *bool     `json:"websocket,omitempty"`
	WebSocketPath      string    `json:"websocket_path,omitempty"`
	ForceHTTPS         *bool     `json:"force_https,omitempty"`
	Routes             []Route   `json:"routes,omitempty"`
	Listeners          []string  `json:"listeners,omitempty"`
	DefensePreset      string    `json:"defense_preset,omitempty"`
	ClearDefensePreset bool      `json:"clear_defense_preset,omitempty"`
	HeaderPreset       string    `json:"header_preset,omitempty"`
	ClearHeaderPreset  bool      `json:"clear_header_preset,omitempty"`
	AutoSSL            bool      `json:"auto_ssl,omitempty"`
	Enabled            *bool     `json:"enabled,omitempty"`
}

// SiteDetail aggregates full vhconf.conf settings, listener bindings, raw config,
// and managed 5D defense state for a site (managed or imported).
type SiteDetail struct {
	Site             Site                      `json:"site"`
	Detail           olsconf.VHostDetail       `json:"detail"`
	ListenerBindings []olsconf.ListenerBinding `json:"listener_bindings"`
	VHConfRaw        string                    `json:"vhconf_raw"`
	VHConfETag       string                    `json:"vhconf_etag"`
	HTTPDETag        string                    `json:"httpd_etag"`
	DefensePolicy    defense.SitePolicy        `json:"defense_policy"`
	HasDefenseBlock  bool                      `json:"has_defense_block"`
}

// SiteDetailUpdate defines an atomic update payload for a site's vhconf.conf,
// listener bindings, and optional managed 5D defense block.
type SiteDetailUpdate struct {
	Detail               olsconf.VHostDetail       `json:"detail"`
	ListenerBindings     []olsconf.ListenerBinding `json:"listener_bindings,omitempty"`
	ExpectedVHETag       string                    `json:"expected_vh_etag,omitempty"`
	ExpectedHTTPDETag    string                    `json:"expected_httpd_etag,omitempty"`
	ExpectedHtaccessETag string                    `json:"expected_htaccess_etag,omitempty"`
	DefensePolicy        *defense.SitePolicy       `json:"defense_policy,omitempty"`
	StrictAudit          bool                      `json:"strict_audit,omitempty"`
	Note                 string                    `json:"note,omitempty"`
}

// CertificateInfo describes an inspected X.509 certificate across sites or listeners.
type CertificateInfo struct {
	Scope         string   `json:"scope"`
	Source        string   `json:"source"` // "acme" | "custom" | "listener"
	Domain        string   `json:"domain"`
	SANs          []string `json:"sans,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	NotBefore     string   `json:"not_before,omitempty"`
	NotAfter      string   `json:"not_after,omitempty"`
	DaysRemaining int      `json:"days_remaining"`
	Valid         bool     `json:"valid"`
	CertPath      string   `json:"cert_path"`
	KeyPath       string   `json:"key_path,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// CreateQuickProxy provisions a reverse proxy from minimal domain + target inputs,
// auto-generating a clean site slug when Name is omitted.
func (m *Manager) CreateQuickProxy(ctx context.Context, req QuickProxyRequest) (Site, []string, error) {
	domains, err := normalizeDomains(req.Domain, req.Domains)
	if err != nil {
		return Site{}, nil, err
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		existing, lerr := m.listManaged()
		if lerr != nil {
			return Site{}, nil, lerr
		}
		name = uniqueSlug(NormalizeDomainSlug(domains[0]), existing)
	}
	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	if profile == "" {
		profile = ProfileWebApp
	}
	if _, perr := ValidateProfile(profile); perr != nil {
		return Site{}, nil, perr
	}
	spec, _ := LookupProfileSpec(profile)

	streaming := spec.StreamingMode
	if req.StreamingMode != nil {
		streaming = *req.StreamingMode
	}
	ws := spec.EnableWebSocket
	if req.WebSocket != nil {
		ws = *req.WebSocket
	}
	forceHTTPS := false
	if req.ForceHTTPS != nil {
		forceHTTPS = *req.ForceHTTPS
	}

	created, warnings, err := m.createWithWarningsOpts(ctx, CreateRequest{
		Name:           name,
		Domain:         domains[0],
		Domains:        domains,
		Template:       TemplateProxy,
		Profile:        profile,
		UpstreamTarget: req.Target,
		Backends:       req.Backends,
		Routes:         req.Routes,
		StreamingMode:  streaming,
		WebSocket:      ws,
		WebSocketPath:  req.WebSocketPath,
		ForceHTTPS:     forceHTTPS,
		Listeners:      req.Listeners,
		DefensePreset:  req.DefensePreset,
		HeaderPreset:   req.HeaderPreset,
		AutoSSL:        req.AutoSSL,
		Enabled:        req.Enabled,
	}, req.StreamingMode != nil, req.WebSocket != nil)
	if err != nil {
		return Site{}, nil, err
	}
	if req.AutoSSL {
		warnings = append(warnings, fmt.Sprintf("auto_ssl is not executed automatically during proxy creation; trigger ACME issuance via POST /api/v1/sites/%s/ssl", created.Name))
	}
	return created, warnings, nil
}

func uniqueSlug(base string, existing []Site) string {
	taken := make(map[string]bool, len(existing))
	for _, s := range existing {
		taken[s.Name] = true
	}
	if !taken[base] {
		return base
	}
	for i := 2; i < 1000; i++ {
		suffix := fmt.Sprintf("-%d", i)
		prefix := base
		if len(prefix)+len(suffix) > 63 {
			prefix = strings.TrimRight(prefix[:63-len(suffix)], "-")
		}
		cand := prefix + suffix
		if !taken[cand] {
			return cand
		}
	}
	return fmt.Sprintf("%s-%d", base[:min(len(base), 50)], time.Now().Unix()%100000)
}

// UpdateProxy updates target/backends, profile, routes, streaming/WebSocket flags,
// listeners, domains, force_https, enabled state, or defense preset atomically
// and non-destructively (preserving unrelated vhconf.conf settings).
func (m *Manager) UpdateProxy(ctx context.Context, name string, req QuickProxyRequest) (Site, []string, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	var out Site
	var warnings []string

	err := m.Store.LockFile(sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i, s := range sites {
			if s.Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}

		s := sites[idx]
		vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
		if cerr != nil {
			return cerr
		}
		s.VHConfPath = vhConfPath

		curVHBytes, origVHETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
		if rerr != nil {
			return fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
		}
		curVHDoc, perr := olsconf.Parse(string(curVHBytes))
		if perr != nil {
			return fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
		}
		curDet := olsconf.ExtractVHostDetail(curVHDoc)

		httpdConfPath := m.Cfg.OLSConfigPath()
		origHTTPD, origHTTPDETag, _, herr := olsconf.ReadConfigWithETag(httpdConfPath)
		if herr != nil {
			return fmt.Errorf("read httpd_config.conf: %w", herr)
		}
		hDoc, hperr := olsconf.Parse(string(origHTTPD))
		if hperr != nil {
			return fmt.Errorf("parse httpd_config.conf: %w", hperr)
		}

		liveBindings := extractListenerBindingsForVHost(hDoc, s.Name)
		liveListeners := uniqueBindingListenerNames(liveBindings)
		liveDomains := uniqueBindingDomains(liveBindings)

		// Preserve currently bound listeners (e.g., attached SSL) when caller does not override Listeners.
		if req.Listeners == nil && len(s.Listeners) == 0 && len(liveListeners) > 0 {
			s.Listeners = append([]string(nil), liveListeners...)
		}

		prevSite := s
		prevForceHTTPS := s.ForceHTTPS
		prevDefensePreset := s.DefensePreset

		var enableWS bool
		var applyErr error
		warnings, enableWS, applyErr = applyProxyUpdateFields(&s, req, curDet)
		if applyErr != nil {
			return applyErr
		}

		if err := applyProxyToVHostDoc(curVHDoc, prevSite, s, req.Routes != nil, enableWS, s.WebSocketPath); err != nil {
			return err
		}
		if aErr := m.reapplySiteAccessList(curVHDoc, s); aErr != nil {
			return aErr
		}
		vhConf := olsconf.Render(curVHDoc)
		if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
			return fmt.Errorf("updated vhconf failed round-trip: %w", verr)
		}

		domainsChanged := (req.Domain != "" || len(req.Domains) > 0) &&
			(!equalStringSetsFold(prevSite.Domains, s.Domains) || (len(liveDomains) > 0 && !equalStringSetsFold(liveDomains, s.Domains)))
		listenersChanged := req.Listeners != nil && !equalStringSetsFold(liveListeners, s.Listeners)
		enabledChanged := req.Enabled != nil && *req.Enabled != prevSite.Enabled
		needHTTPDWrite := domainsChanged || listenersChanged || enabledChanged

		var updatedHTTPD string
		if needHTTPDWrite {
			if aerr := hDoc.AddVHostBlockChecked(s.Name, s.VHRoot, s.VHConfPath); aerr != nil {
				return fmt.Errorf("%w: %w", ErrValidation, aerr)
			}
			if lerr := bindSiteListeners(hDoc, s); lerr != nil {
				return lerr
			}
			updatedHTTPD = olsconf.Render(hDoc)
		}

		forceHTTPSChanged := s.ForceHTTPS != prevForceHTTPS
		defenseChanged := s.DefensePreset != prevDefensePreset || req.ClearDefensePreset
		needHtaccessCheck := (forceHTTPSChanged || defenseChanged) && s.DocRoot != ""

		commitConfigsAndMeta := func() error {
			var curHTBytes []byte
			var curHT string
			var htExisted bool
			var mergedHT string
			var needHTWrite bool

			if needHtaccessCheck {
				data, hrerr := ReadConfinedFile(s.DocRoot, ".htaccess", MaxHtaccessBytes)
				if hrerr == nil {
					htExisted = true
					curHTBytes = data
					curHT = string(data)
				} else if !errors.Is(hrerr, os.ErrNotExist) {
					return fmt.Errorf("read .htaccess: %w", hrerr)
				}
				baseHT := curHT
				if !htExisted && (s.DefensePreset != "" || s.ForceHTTPS) {
					baseHT = renderInitialHtaccess(s)
				}
				var merr error
				if !htExisted {
					mergedHT, merr = baseHT, nil
				} else {
					mergedHT, merr = mergeProxyHtaccessUpdate(baseHT, s, defenseChanged, req.ClearDefensePreset, forceHTTPSChanged)
				}
				if merr != nil {
					return merr
				}
				needHTWrite = (!htExisted && mergedHT != "") || (htExisted && mergedHT != curHT)
			}

			changes := []olsconf.FileChange{
				{Path: s.VHConfPath, Content: []byte(vhConf), Perm: 0o644, ExpectedSHA256: origVHETag},
			}
			if needHTTPDWrite {
				changes = append(changes, olsconf.FileChange{Path: httpdConfPath, Content: []byte(updatedHTTPD), Perm: 0o644, ExpectedSHA256: origHTTPDETag})
			}

			var applyRes olsconf.MultiApplyResult
			if m.Tx != nil {
				var aerr error
				applyRes, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
					Changes:    changes,
					Note:       "update proxy " + s.Name,
					SkipReload: m.Tx.SkipReload,
				})
				if aerr != nil {
					return aerr
				}
			} else {
				if werr := store.AtomicWrite(s.VHConfPath, []byte(vhConf), 0o644); werr != nil {
					return werr
				}
				if needHTTPDWrite {
					if werr := store.AtomicWrite(httpdConfPath, []byte(updatedHTTPD), 0o644); werr != nil {
						return werr
					}
				}
			}

			rollbackOLS := func(reason string, origErr error) error {
				if m.Tx != nil && applyRes.SnapshotID != "" {
					rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
					defer rbCancel()
					if _, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
						return fmt.Errorf("%s: %w (rollback failed: %w)", reason, origErr, rbErr)
					}
				}
				return fmt.Errorf("%s: %w", reason, origErr)
			}

			htWritten := false
			if needHTWrite {
				if werr := WriteConfinedHtaccess(s.DocRoot, ".htaccess", []byte(mergedHT)); werr != nil {
					return rollbackOLS("update .htaccess", werr)
				}
				htWritten = true
				m.bumpPolicyEpochQuietly()
			}

			s.Generation++
			sites[idx] = s
			if werr := m.saveManaged(sites); werr != nil {
				var extraErrs []string
				if htWritten {
					if htExisted {
						if rErr := WriteConfinedHtaccess(s.DocRoot, ".htaccess", curHTBytes); rErr != nil {
							extraErrs = append(extraErrs, fmt.Sprintf("restore .htaccess failed: %v", rErr))
						} else {
							m.bumpPolicyEpochQuietly()
						}
					} else if rErr := removeConfinedFile(s.DocRoot, ".htaccess"); rErr != nil {
						extraErrs = append(extraErrs, fmt.Sprintf("remove new .htaccess failed: %v", rErr))
					} else {
						m.bumpPolicyEpochQuietly()
					}
				}
				if m.Tx != nil && applyRes.SnapshotID != "" {
					rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
					defer rbCancel()
					if _, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
						extraErrs = append(extraErrs, fmt.Sprintf("rollback failed: %v", rbErr))
					}
				}
				if len(extraErrs) > 0 {
					return fmt.Errorf("persist %s: %w (%s)", sitesFile, werr, strings.Join(extraErrs, "; "))
				}
				return fmt.Errorf("persist %s: %w", sitesFile, werr)
			}
			return nil
		}

		if needHtaccessCheck {
			if lockErr := m.Store.LockFile("htaccess.lock", commitConfigsAndMeta); lockErr != nil {
				return lockErr
			}
		} else if cerr := commitConfigsAndMeta(); cerr != nil {
			return cerr
		}

		enrichCertDaysLeft(&s)
		out = s
		return nil
	})
	if err != nil {
		return Site{}, nil, err
	}
	return out, warnings, nil
}

func applyProxyUpdateFields(s *Site, req QuickProxyRequest, curDet olsconf.VHostDetail) (warnings []string, enableWS bool, err error) {
	if req.Domain != "" || len(req.Domains) > 0 {
		primary := req.Domain
		if primary == "" {
			primary = s.Domain
		}
		doms, derr := normalizeDomains(primary, req.Domains)
		if derr != nil {
			return nil, false, derr
		}
		s.Domain = doms[0]
		s.Domains = doms
	}
	if req.Profile != "" {
		prof, perr := ValidateProfile(req.Profile)
		if perr != nil {
			return nil, false, perr
		}
		s.Profile = prof
		spec, _ := LookupProfileSpec(prof)
		if req.StreamingMode == nil {
			s.StreamingMode = spec.StreamingMode
		}
	}
	if req.StreamingMode != nil {
		s.StreamingMode = *req.StreamingMode
	}
	if req.ForceHTTPS != nil {
		s.ForceHTTPS = *req.ForceHTTPS
	}
	if req.Enabled != nil {
		s.Enabled = *req.Enabled
	}
	if req.Listeners != nil {
		lns, lerr := normalizeListenerNamesStrict(req.Listeners)
		if lerr != nil {
			return nil, false, lerr
		}
		s.Listeners = lns
	}
	if req.ClearDefensePreset && req.DefensePreset != "" {
		return nil, false, validationf("cannot specify both clear_defense_preset and defense_preset")
	}
	if req.ClearDefensePreset {
		s.DefensePreset = ""
	} else if req.DefensePreset != "" {
		if _, ok := defense.Preset(req.DefensePreset); !ok {
			return nil, false, validationf("unknown defense preset %q", req.DefensePreset)
		}
		s.DefensePreset = strings.ToLower(strings.TrimSpace(req.DefensePreset))
	}
	if req.ClearHeaderPreset && req.HeaderPreset != "" {
		return nil, false, validationf("cannot specify both clear_header_preset and header_preset")
	}
	if req.ClearHeaderPreset {
		s.HeaderPreset = ""
	} else if req.HeaderPreset != "" {
		hp, herr := ValidateHeaderPreset(req.HeaderPreset)
		if herr != nil {
			return nil, false, herr
		}
		s.HeaderPreset = hp
	}
	if req.WebSocketPath != "" {
		if werr := validateWebSocketPath(req.WebSocketPath); werr != nil {
			return nil, false, werr
		}
		s.WebSocketPath = req.WebSocketPath
	}
	if strings.TrimSpace(req.Target) != "" || len(req.Backends) > 0 {
		up, upPort, uerr := buildPrimaryUpstream(s.Name, req.Target, 0, req.Backends)
		if uerr != nil {
			return nil, false, uerr
		}
		s.Upstreams = []Upstream{up}
		s.UpstreamPort = upPort
	}
	if req.Routes != nil {
		validatedRoutes, rerr := validateRoutesForSite(req.Routes, s.VHRoot, s.DocRoot)
		if rerr != nil {
			return nil, false, rerr
		}
		s.Routes = validatedRoutes
	} else if len(s.Routes) == 0 && len(s.Upstreams) > 0 {
		s.Routes = []Route{{
			ID:        "root",
			MatchType: "prefix",
			Path:      "/",
			Action:    "proxy",
			Upstream:  s.Upstreams[0].Name,
		}}
	}
	warnings = applyProfileDefaultsOpts(s, req.StreamingMode != nil)

	switch {
	case req.WebSocket != nil:
		enableWS = *req.WebSocket
	case req.Profile != "":
		spec, _ := LookupProfileSpec(s.Profile)
		enableWS = spec.EnableWebSocket
	default:
		enableWS = len(curDet.WebSockets) > 0
	}
	if enableWS && s.WebSocketPath == "" {
		if len(curDet.WebSockets) > 0 && curDet.WebSockets[0].URI != "" {
			s.WebSocketPath = curDet.WebSockets[0].URI
		} else {
			s.WebSocketPath = "/ws"
		}
	}
	return warnings, enableWS, nil
}

func applyProxyToVHostDoc(doc *olsconf.Document, prev, next Site, routesReplaced, enableWS bool, wsPath string) error {
	return applyProxyToVHostDocFiltered(doc, prev, next, routesReplaced, enableWS, wsPath, nil)
}

func applyProxyToVHostDocFiltered(doc *olsconf.Document, prev, next Site, routesReplaced, enableWS bool, wsPath string, ejected map[string]bool) error {
	// Identify previous managed proxy extprocessors so custom/lsphp extprocessors stay intact.
	removeEP := make(map[string]bool)
	removeEPPrefix := make([]string, 0, 4+len(prev.Upstreams)+len(next.Upstreams))
	removeEPPrefix = append(removeEPPrefix,
		"proxy_"+prev.Name+"_b",
		"ext_"+prev.Name+"_r",
		"proxy_"+next.Name+"_b",
		"ext_"+next.Name+"_r",
	)
	removeEP["proxy_"+prev.Name] = true
	removeEP["proxy_"+next.Name] = true
	for _, up := range prev.Upstreams {
		removeEP[up.Name] = true
		removeEPPrefix = append(removeEPPrefix, up.Name+"_b")
	}
	for _, up := range next.Upstreams {
		removeEP[up.Name] = true
		removeEPPrefix = append(removeEPPrefix, up.Name+"_b")
	}

	// Identify managed contexts to replace.
	removeCtx := make(map[string]bool)
	if routesReplaced {
		if len(prev.Routes) == 0 {
			removeCtx["/"] = true
		}
		for _, rt := range prev.Routes {
			if !strings.EqualFold(rt.Action, "websocket") {
				p := rt.Path
				if p == "" {
					p = "/"
				}
				removeCtx[p] = true
			}
		}
	}
	for _, rt := range next.Routes {
		if !strings.EqualFold(rt.Action, "websocket") {
			p := rt.Path
			if p == "" {
				p = "/"
			}
			removeCtx[p] = true
		}
	}
	if len(next.Routes) == 0 && len(next.Upstreams) > 0 {
		removeCtx["/"] = true
	}

	// Identify previous managed websocket URIs to replace.
	removeWS := make(map[string]bool)
	if prev.WebSocketPath != "" {
		removeWS[prev.WebSocketPath] = true
	}
	if wsPath != "" {
		removeWS[wsPath] = true
	}
	for _, rt := range prev.Routes {
		if strings.EqualFold(rt.Action, "websocket") || rt.WebSocket {
			p := rt.Path
			if p == "" {
				p = "/"
			}
			removeWS[p] = true
		}
	}
	for _, rt := range next.Routes {
		if strings.EqualFold(rt.Action, "websocket") || rt.WebSocket {
			p := rt.Path
			if p == "" {
				p = "/"
			}
			removeWS[p] = true
		}
	}
	// Legacy sites without persisted WebSocketPath may have had a managed WS block on "/ws" or "/".
	if prev.WebSocketPath == "" && len(prev.Upstreams) > 0 {
		if be := firstEnabledBackend(prev.Upstreams[0]); be != nil {
			prevAddr := FormatWebSocketAddress(*be)
			for _, n := range doc.Nodes {
				if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "websocket") && (n.Value == "/" || n.Value == "/ws") {
					if addr, ok := olsconf.GetDirective(n.Children, "address"); ok && addr == prevAddr {
						removeWS[n.Value] = true
					}
				}
			}
		}
	}

	// Render new managed proxy blocks (extprocessors, contexts, websockets) and parse into CST nodes.
	var proxyBuf strings.Builder
	stripRules, err := writeProxyBlocksFiltered(&proxyBuf, next, enableWS, wsPath, ejected)
	if err != nil {
		return err
	}
	newDoc, perr := olsconf.Parse(proxyBuf.String())
	if perr != nil {
		return fmt.Errorf("parse generated proxy blocks: %w", perr)
	}

	// Filter out replaced managed blocks while keeping everything else untouched.
	kept := make([]*olsconf.Node, 0, len(doc.Nodes)+len(newDoc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == olsconf.NodeBlock {
			key := strings.ToLower(n.Key)
			if key == "extprocessor" && isManagedProxyEP(n.Value, removeEP, removeEPPrefix) {
				continue
			}
			if key == "context" && removeCtx[n.Value] && n.Value != "/.well-known/acme-challenge/" {
				continue
			}
			if key == "websocket" && removeWS[n.Value] {
				continue
			}
		}
		kept = append(kept, n)
	}
	for _, n := range newDoc.Nodes {
		if n.Kind == olsconf.NodeBlock {
			kept = append(kept, n)
		}
	}
	doc.Nodes = kept

	// Merge managed StripPrefix rules inside rewrite {} while preserving custom rewrite rules verbatim.
	return applyManagedStripPrefixRewrite(doc, stripRules)
}

func isManagedProxyEP(name string, exact map[string]bool, prefixes []string) bool {
	if exact[name] {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func applyManagedStripPrefixRewrite(doc *olsconf.Document, stripRules []string) error {
	det := olsconf.ExtractVHostDetail(doc)
	newBlock := ""
	if len(stripRules) > 0 {
		newBlock = renderStripPrefixBlock(stripRules)
	}
	mergedRules, err := mergeMarkedBlock(det.Rewrite.Rules, stripPrefixBegin, stripPrefixEnd, newBlock)
	if err != nil {
		return err
	}
	rwBlk := doc.FindBlock("rewrite", "")
	if rwBlk == nil {
		if mergedRules == "" {
			return nil
		}
		return olsconf.ApplyVHostDetail(doc, olsconf.VHostDetail{
			Rewrite: olsconf.VHostRewrite{
				Enable: "1",
				Rules:  mergedRules,
			},
		})
	}
	if mergedRules == "" {
		// Remove the rules directive cleanly if empty after stripping the managed block.
		kept := make([]*olsconf.Node, 0, len(rwBlk.Children))
		changed := false
		for _, ch := range rwBlk.Children {
			if ch.Kind == olsconf.NodeDirective && strings.EqualFold(ch.Key, "rules") {
				changed = true
				continue
			}
			kept = append(kept, ch)
		}
		if changed {
			rwBlk.Children = kept
			rwBlk.Dirty = true
		}
		return nil
	}
	enable := det.Rewrite.Enable
	if len(stripRules) > 0 {
		enable = "1"
	}
	return olsconf.ApplyVHostDetail(doc, olsconf.VHostDetail{
		Rewrite: olsconf.VHostRewrite{
			Enable: enable,
			Rules:  mergedRules,
		},
	})
}

func mergeMarkedBlock(existing, beginMarker, endMarker, newBlock string) (string, error) {
	lines := strings.Split(existing, "\n")
	if existing == "" {
		lines = nil
	}
	inBlock := false
	found := false
	startIdx := -1
	endIdx := -1
	for i, raw := range lines {
		t := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		switch t {
		case beginMarker:
			if inBlock {
				return "", fmt.Errorf("%w: nested begin marker %q", ErrConflict, beginMarker)
			}
			if found {
				return "", fmt.Errorf("%w: duplicate managed block %q", ErrConflict, beginMarker)
			}
			inBlock = true
			startIdx = i
		case endMarker:
			if !inBlock {
				return "", fmt.Errorf("%w: stray end marker %q", ErrConflict, endMarker)
			}
			inBlock = false
			found = true
			endIdx = i
		}
	}
	if inBlock {
		return "", fmt.Errorf("%w: unclosed begin marker %q", ErrConflict, beginMarker)
	}

	if !found {
		if newBlock == "" {
			return existing, nil
		}
		if strings.TrimSpace(existing) == "" {
			return newBlock, nil
		}
		sep := "\n"
		if !strings.HasSuffix(existing, "\n") {
			sep = "\n\n"
		}
		return existing + sep + newBlock, nil
	}

	before := strings.Join(lines[:startIdx], "\n")
	after := strings.Join(lines[endIdx+1:], "\n")
	if newBlock == "" {
		before = strings.TrimRight(before, "\n")
		after = strings.TrimLeft(after, "\n")
		switch {
		case before == "" && after == "":
			return "", nil
		case before == "":
			return after, nil
		case after == "":
			return before, nil
		default:
			return before + "\n\n" + after, nil
		}
	}
	var out strings.Builder
	if before != "" {
		out.WriteString(before)
		out.WriteByte('\n')
	}
	out.WriteString(newBlock)
	if after != "" {
		out.WriteByte('\n')
		out.WriteString(after)
	}
	return out.String(), nil
}

func mergeForceHTTPSBlock(existing string, enabled bool) (string, error) {
	if enabled && strings.Contains(existing, "RewriteCond %{HTTPS} !=on") && !strings.Contains(existing, forceHTTPSBegin) {
		return existing, nil
	}
	newBlock := ""
	if enabled {
		newBlock = strings.TrimSuffix(renderForceHTTPSBlock(), "\n")
	}
	out, err := mergeMarkedBlock(existing, forceHTTPSBegin, forceHTTPSEnd, newBlock)
	if err != nil {
		return "", err
	}
	if !enabled && !strings.Contains(existing, forceHTTPSBegin) {
		const legacyWithNL = "# Force HTTPS\nRewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n"
		const legacyNoNL = "# Force HTTPS\nRewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]"
		switch {
		case strings.Contains(out, legacyWithNL):
			out = strings.Replace(out, "\n"+legacyWithNL, "\n", 1)
			out = strings.Replace(out, legacyWithNL, "", 1)
		case strings.Contains(out, legacyNoNL):
			out = strings.Replace(out, "\n"+legacyNoNL, "", 1)
			out = strings.Replace(out, legacyNoNL, "", 1)
		}
	}
	return out, nil
}

func mergeProxyHtaccessUpdate(existing string, s Site, defenseChanged, clearDefense, forceHTTPSChanged bool) (string, error) {
	out := existing
	if clearDefense {
		var err error
		out, err = defense.MergeManagedBlockStrict(out, defense.SitePolicy{})
		if err != nil {
			return "", err
		}
	} else if defenseChanged && s.DefensePreset != "" {
		if pol, ok := defense.Preset(s.DefensePreset); ok {
			var err error
			out, err = defense.MergeManagedBlockStrict(out, pol)
			if err != nil {
				return "", err
			}
		}
	}
	if forceHTTPSChanged {
		var err error
		out, err = mergeForceHTTPSBlock(out, s.ForceHTTPS)
		if err != nil {
			return "", err
		}
	}
	return out, nil
}

func removeConfinedFile(rootDir, relPath string) error {
	if err := ValidateRelPath(relPath); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close
	if err := root.Remove(relPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// GetSiteDetail reads full vhconf.conf settings, listener bindings, raw text,
// ETags, and managed 5D defense state for either a managed or imported site.
func (m *Manager) GetSiteDetail(_ context.Context, name string) (SiteDetail, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	s, err := m.Get(name)
	if err != nil {
		return SiteDetail{}, err
	}
	vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
	if cerr != nil {
		return SiteDetail{}, cerr
	}
	s.VHConfPath = vhConfPath
	vhBytes, vhETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
	if rerr != nil {
		return SiteDetail{}, fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
	}
	vhDoc, perr := olsconf.Parse(string(vhBytes))
	if perr != nil {
		return SiteDetail{}, fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
	}
	det := olsconf.ExtractVHostDetail(vhDoc)

	var httpdETag string
	var bindings []olsconf.ListenerBinding
	if hBytes, hETag, _, herr := olsconf.ReadConfigWithETag(m.Cfg.OLSConfigPath()); herr == nil {
		httpdETag = hETag
		if hDoc, hperr := olsconf.Parse(string(hBytes)); hperr == nil {
			bindings = extractListenerBindingsForVHost(hDoc, s.Name)
		}
	}
	if bindings == nil {
		bindings = []olsconf.ListenerBinding{}
	}

	var pol defense.SitePolicy
	hasBlock := false
	if s.DocRoot != "" {
		if htBytes, herr := ReadConfinedFile(s.DocRoot, ".htaccess", MaxHtaccessBytes); herr == nil {
			pol, hasBlock = defense.ParseManagedBlock(string(htBytes))
		}
	}

	return SiteDetail{
		Site:             s,
		Detail:           det,
		ListenerBindings: bindings,
		VHConfRaw:        string(vhBytes),
		VHConfETag:       vhETag,
		HTTPDETag:        httpdETag,
		DefensePolicy:    pol,
		HasDefenseBlock:  hasBlock,
	}, nil
}

// AllowedCertRoots returns the directories permitted for explicit TLS certificate
// file paths configured via API or diagnostic audits.
func AllowedCertRoots(stateDir, olsRoot string) []string {
	var roots []string
	if stateDir != "" {
		roots = append(roots,
			filepath.Join(stateDir, "acme"),
			filepath.Join(stateDir, "certs"),
			filepath.Join(stateDir, "tls"),
		)
	}
	if olsRoot != "" {
		roots = append(roots, filepath.Join(olsRoot, "conf"))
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

// ConfineCertPath verifies rawPath is absolute, traversal-free, strictly inside
// roots, and does not escape roots via symlinks.
func ConfineCertPath(rawPath string, roots []string) (string, error) {
	if !filepath.IsAbs(rawPath) || strings.ContainsRune(rawPath, 0) {
		return "", errors.New("cert_path must be an absolute path")
	}
	for _, seg := range strings.FieldsFunc(rawPath, func(r rune) bool { return r == '/' || r == filepath.Separator }) {
		if seg == ".." {
			return "", errors.New("cert_path must not contain '..'")
		}
	}
	clean := filepath.Clean(rawPath)
	if !isPathStrictlyInside(clean, roots) {
		return "", errors.New("cert_path is outside allowed certificate directories")
	}
	resolvedRoots := make([]string, 0, len(roots)*2)
	for _, r := range roots {
		resolvedRoots = append(resolvedRoots, r)
		if rr, rerr := filepath.EvalSymlinks(r); rerr == nil {
			resolvedRoots = append(resolvedRoots, rr)
		}
	}
	if resolvedTarget, terr := filepath.EvalSymlinks(clean); terr == nil {
		if !isPathStrictlyInside(resolvedTarget, resolvedRoots) {
			return "", errors.New("cert_path escapes allowed certificate directories via symlink")
		}
	} else if resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(clean)); derr == nil {
		resolvedPath := filepath.Join(resolvedDir, filepath.Base(clean))
		if !isPathStrictlyInside(resolvedPath, resolvedRoots) {
			return "", errors.New("cert_path escapes allowed certificate directories via symlink")
		}
	}
	return clean, nil
}

// UpdateSiteDetail atomically updates a site's vhconf.conf, optional listener
// bindings in httpd_config.conf, and optional managed 5D defense block via ApplyMulti.
func (m *Manager) UpdateSiteDetail(ctx context.Context, name string, upd SiteDetailUpdate) (SiteDetail, olsconf.MultiApplyResult, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	var res olsconf.MultiApplyResult
	s, err := m.Get(name)
	if err != nil {
		return SiteDetail{}, res, err
	}
	vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
	if cerr != nil {
		return SiteDetail{}, res, cerr
	}
	s.VHConfPath = vhConfPath

	vhBytes, vhETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
	if rerr != nil {
		return SiteDetail{}, res, fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
	}
	if upd.ExpectedVHETag != "" && vhETag != upd.ExpectedVHETag {
		return SiteDetail{}, res, fmt.Errorf("%w: vhconf expected %s, got %s", olsconf.ErrETagConflict, upd.ExpectedVHETag, vhETag)
	}
	vhDoc, perr := olsconf.Parse(string(vhBytes))
	if perr != nil {
		return SiteDetail{}, res, fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
	}
	curDet := olsconf.ExtractVHostDetail(vhDoc)
	certRoots := AllowedCertRoots(m.Cfg.StateDir, m.Cfg.OLSRoot)
	if cf := strings.TrimSpace(upd.Detail.SSL.CertFile); cf != "" && cf != strings.TrimSpace(curDet.SSL.CertFile) {
		confined, ferr := ConfineCertPath(cf, certRoots)
		if ferr != nil {
			return SiteDetail{}, res, validationf("ssl.cert_file: %w", ferr)
		}
		upd.Detail.SSL.CertFile = confined
	}
	if kf := strings.TrimSpace(upd.Detail.SSL.KeyFile); kf != "" && kf != strings.TrimSpace(curDet.SSL.KeyFile) {
		confined, ferr := ConfineCertPath(kf, certRoots)
		if ferr != nil {
			return SiteDetail{}, res, validationf("ssl.key_file: %w", ferr)
		}
		upd.Detail.SSL.KeyFile = confined
	}
	if cc := strings.TrimSpace(upd.Detail.SSL.CertChain); cc != "" && cc != "0" && cc != "1" && cc != strings.TrimSpace(curDet.SSL.CertChain) {
		confined, ferr := ConfineCertPath(cc, certRoots)
		if ferr != nil {
			return SiteDetail{}, res, validationf("ssl.cert_chain: %w", ferr)
		}
		upd.Detail.SSL.CertChain = confined
	}
	if aerr := olsconf.ApplyVHostDetail(vhDoc, upd.Detail); aerr != nil {
		return SiteDetail{}, res, fmt.Errorf("%w: %w", ErrValidation, aerr)
	}
	expVH := upd.ExpectedVHETag
	if expVH == "" {
		expVH = vhETag
	}
	changes := []olsconf.FileChange{{
		Path:           s.VHConfPath,
		Content:        []byte(olsconf.Render(vhDoc)),
		Perm:           0o644,
		ExpectedSHA256: expVH,
	}}

	if upd.ListenerBindings != nil {
		httpdPath := m.Cfg.OLSConfigPath()
		hBytes, hETag, _, herr := olsconf.ReadConfigWithETag(httpdPath)
		if herr != nil {
			return SiteDetail{}, res, fmt.Errorf("read httpd_config.conf: %w", herr)
		}
		if upd.ExpectedHTTPDETag != "" && hETag != upd.ExpectedHTTPDETag {
			return SiteDetail{}, res, fmt.Errorf("%w: httpd_config expected %s, got %s", olsconf.ErrETagConflict, upd.ExpectedHTTPDETag, hETag)
		}
		hDoc, hperr := olsconf.Parse(string(hBytes))
		if hperr != nil {
			return SiteDetail{}, res, fmt.Errorf("parse httpd_config.conf: %w", hperr)
		}
		if serr := hDoc.SetVHostListenerMappings(s.Name, upd.ListenerBindings); serr != nil {
			return SiteDetail{}, res, fmt.Errorf("%w: %w", ErrValidation, serr)
		}
		expHTTPD := upd.ExpectedHTTPDETag
		if expHTTPD == "" {
			expHTTPD = hETag
		}
		changes = append(changes, olsconf.FileChange{
			Path:           httpdPath,
			Content:        []byte(olsconf.Render(hDoc)),
			Perm:           0o644,
			ExpectedSHA256: expHTTPD,
		})
	}

	note := upd.Note
	if note == "" {
		note = "update site detail " + s.Name
	}

	commit := func() error {
		var curHT string
		var htExisted bool
		var mergedHT string
		var needHTWrite bool

		if upd.DefensePolicy != nil && s.DocRoot != "" {
			curBytes, hrerr := ReadConfinedFile(s.DocRoot, ".htaccess", MaxHtaccessBytes)
			switch {
			case hrerr == nil:
				htExisted = true
				curHT = string(curBytes)
				if upd.ExpectedHtaccessETag != "" && store.SHA256Hex(curBytes) != upd.ExpectedHtaccessETag {
					return fmt.Errorf("%w: .htaccess expected %s, got %s", olsconf.ErrETagConflict, upd.ExpectedHtaccessETag, store.SHA256Hex(curBytes))
				}
			case errors.Is(hrerr, os.ErrNotExist):
				if upd.ExpectedHtaccessETag != "" {
					return fmt.Errorf("%w: .htaccess does not exist (expected %s)", olsconf.ErrETagConflict, upd.ExpectedHtaccessETag)
				}
			default:
				return fmt.Errorf("read .htaccess: %w", hrerr)
			}
			var merr error
			mergedHT, merr = defense.MergeManagedBlockStrict(curHT, *upd.DefensePolicy)
			if merr != nil {
				return merr
			}
			needHTWrite = (!htExisted && mergedHT != "") || (htExisted && mergedHT != curHT)
		}

		if m.Tx != nil {
			var aerr error
			res, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
				Changes:     changes,
				Note:        note,
				StrictAudit: upd.StrictAudit,
				SkipReload:  m.Tx.SkipReload,
			})
			if aerr != nil {
				return aerr
			}
		} else {
			for _, ch := range changes {
				if werr := store.AtomicWrite(ch.Path, ch.Content, ch.Perm); werr != nil {
					return werr
				}
			}
		}

		if needHTWrite {
			if werr := WriteConfinedHtaccess(s.DocRoot, ".htaccess", []byte(mergedHT)); werr != nil {
				if m.Tx != nil && res.SnapshotID != "" {
					rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
					defer rbCancel()
					if _, rbErr := m.Tx.RollbackMulti(rbCtx, res.SnapshotID); rbErr != nil {
						return fmt.Errorf("update .htaccess 5D block: %w (rollback failed: %w)", werr, rbErr)
					}
				}
				return fmt.Errorf("update .htaccess 5D block: %w", werr)
			}
			m.bumpPolicyEpochQuietly()
		}
		return nil
	}

	if upd.DefensePolicy != nil && s.DocRoot != "" {
		if lerr := m.Store.LockFile("htaccess.lock", commit); lerr != nil {
			return SiteDetail{}, res, lerr
		}
	} else if cerr2 := commit(); cerr2 != nil {
		return SiteDetail{}, res, cerr2
	}

	updated, err := m.GetSiteDetail(ctx, s.Name)
	return updated, res, err
}

// ImportCustomSSL validates a PEM certificate/key pair (and optional chain),
// stages them inside a new versioned directory confined under
// state_dir/certs/<name>/<version>/, updates vhssl, and ensures the :443 SSL
// listener mapping atomically via ApplyMulti.
func (m *Manager) ImportCustomSSL(ctx context.Context, name, certPEM, keyPEM, chainPEM string) (Site, CertificateInfo, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !isValidSiteName(name) {
		return Site{}, CertificateInfo{}, ErrBadSiteName
	}
	certText := strings.TrimSpace(certPEM)
	if strings.TrimSpace(chainPEM) != "" {
		certText += "\n" + strings.TrimSpace(chainPEM)
	}
	certText += "\n"
	keyText := strings.TrimSpace(keyPEM) + "\n"

	pair, err := tls.X509KeyPair([]byte(certText), []byte(keyText))
	if err != nil {
		return Site{}, CertificateInfo{}, validationf("invalid certificate/key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return Site{}, CertificateInfo{}, validationf("certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Site{}, CertificateInfo{}, validationf("parse leaf certificate: %w", err)
	}

	var outSite Site
	var outCert CertificateInfo

	err = m.Store.LockFile(sitesLock, func() error {
		sites, lerr := m.listManaged()
		if lerr != nil {
			return lerr
		}
		idx := -1
		for i, s := range sites {
			if s.Name == name {
				idx = i
				break
			}
		}
		var target Site
		if idx >= 0 {
			target = sites[idx]
		} else {
			imp, gerr := m.getImportedLocked(name)
			if gerr != nil {
				return gerr
			}
			target = imp
		}
		if !isValidSiteName(target.Name) {
			return ErrBadSiteName
		}
		vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, target.VHConfPath)
		if cerr != nil {
			return cerr
		}
		target.VHConfPath = vhConfPath

		vhBytes, origVHETag, _, rerr := olsconf.ReadConfigWithETag(target.VHConfPath)
		if rerr != nil {
			return rerr
		}
		vhDoc, perr := olsconf.Parse(string(vhBytes))
		if perr != nil {
			return perr
		}

		httpdPath := m.Cfg.OLSConfigPath()
		hBytes, origHTTPDETag, _, herr := olsconf.ReadConfigWithETag(httpdPath)
		if herr != nil {
			return herr
		}
		hDoc, hperr := olsconf.Parse(string(hBytes))
		if hperr != nil {
			return hperr
		}

		// Stage cert and key in a new versioned directory strictly confined under state_dir/certs/.
		certsBase := filepath.Join(m.Cfg.StateDir, "certs")
		verDirRel, certPath, keyPath, cleanupNewVer, serr := stageVersionedCert(certsBase, target.Name, []byte(certText), []byte(keyText))
		if serr != nil {
			return serr
		}
		_ = verDirRel

		if aerr := vhDoc.UpdateVHostSSL(certPath, keyPath); aerr != nil {
			cleanupNewVer()
			return fmt.Errorf("%w: %w", ErrValidation, aerr)
		}
		doms := strings.Join(target.Domains, ", ")
		if doms == "" {
			doms = target.Domain
		}
		if lerr := hDoc.EnsureListenerMapChecked("SSL", "*:443", "1", target.Name, doms); lerr != nil {
			cleanupNewVer()
			return fmt.Errorf("%w: %w", ErrValidation, lerr)
		}
		if serr := hDoc.EnsureListenerDefaultSSL(443, certPath, keyPath); serr != nil {
			cleanupNewVer()
			return fmt.Errorf("%w: %w", ErrValidation, serr)
		}

		var applyRes olsconf.MultiApplyResult
		if m.Tx != nil {
			var aerr error
			applyRes, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
				Changes: []olsconf.FileChange{
					{Path: target.VHConfPath, Content: []byte(olsconf.Render(vhDoc)), Perm: 0o644, ExpectedSHA256: origVHETag},
					{Path: httpdPath, Content: []byte(olsconf.Render(hDoc)), Perm: 0o644, ExpectedSHA256: origHTTPDETag},
				},
				Note:       "import custom SSL for " + target.Name,
				SkipReload: m.Tx.SkipReload,
			})
			if aerr != nil {
				if applyRes.RolledBack || applyRes.SnapshotID == "" {
					cleanupNewVer()
				}
				return aerr
			}
		} else {
			if werr := store.AtomicWrite(target.VHConfPath, []byte(olsconf.Render(vhDoc)), 0o644); werr != nil {
				cleanupNewVer()
				return werr
			}
			if werr := store.AtomicWrite(httpdPath, []byte(olsconf.Render(hDoc)), 0o644); werr != nil {
				cleanupNewVer()
				return werr
			}
		}

		target.SSLEnabled = true
		target.CertPath = certPath
		target.KeyPath = keyPath
		if idx >= 0 {
			target.Generation++
			sites[idx] = target
			if werr := m.saveManaged(sites); werr != nil {
				if m.Tx != nil && applyRes.SnapshotID != "" {
					rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
					defer rbCancel()
					if _, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
						return fmt.Errorf("persist %s: %w (rollback failed: %w)", sitesFile, werr, rbErr)
					}
					cleanupNewVer()
					return fmt.Errorf("persist %s (rolled back OLS configs): %w", sitesFile, werr)
				}
				return fmt.Errorf("persist %s: %w", sitesFile, werr)
			}
		}
		enrichCertDaysLeft(&target)
		outSite = target
		outCert = certInfoFromLeaf(target.Name, "custom", target.Domain, certPath, keyPath, leaf)
		return nil
	})
	if err != nil {
		return Site{}, CertificateInfo{}, err
	}
	return outSite, outCert, nil
}

func stageVersionedCert(certsBase, siteName string, certBytes, keyBytes []byte) (verRel, certPath, keyPath string, cleanup func(), err error) {
	if !isValidSiteName(siteName) {
		return "", "", "", nil, ErrBadSiteName
	}
	if info, lerr := os.Lstat(certsBase); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", "", "", nil, fmt.Errorf("certs base path %s is not a real directory", certsBase)
		}
		if cerr := os.Chmod(certsBase, 0o700); cerr != nil { //nolint:gosec // G302: certs base directory requires owner traverse bit 0700
			return "", "", "", nil, fmt.Errorf("chmod certs base dir: %w", cerr)
		}
	} else if errors.Is(lerr, os.ErrNotExist) {
		if merr := mkdirAllExact(certsBase, certsBase, 0o700); merr != nil {
			return "", "", "", nil, fmt.Errorf("create certs base dir: %w", merr)
		}
	} else {
		return "", "", "", nil, fmt.Errorf("stat certs base dir: %w", lerr)
	}

	baseRoot, err := os.OpenRoot(certsBase)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("open certs base root: %w", err)
	}
	defer func() { _ = baseRoot.Close() }() //nolint:errcheck // best-effort root close

	if merr := baseRoot.Mkdir(siteName, 0o700); merr != nil && !errors.Is(merr, os.ErrExist) {
		return "", "", "", nil, fmt.Errorf("create site cert dir: %w", merr)
	}
	if cerr := baseRoot.Chmod(siteName, 0o700); cerr != nil {
		return "", "", "", nil, fmt.Errorf("chmod site cert dir: %w", cerr)
	}

	var rnd [4]byte
	if _, rerr := rand.Read(rnd[:]); rerr != nil {
		return "", "", "", nil, rerr
	}
	ver := time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(rnd[:])
	verRel = filepath.Join(siteName, ver)
	if merr := baseRoot.Mkdir(verRel, 0o700); merr != nil {
		return "", "", "", nil, fmt.Errorf("create versioned cert dir: %w", merr)
	}
	if cerr := baseRoot.Chmod(verRel, 0o700); cerr != nil {
		_ = baseRoot.RemoveAll(verRel) //nolint:errcheck // best-effort cleanup on error path
		return "", "", "", nil, fmt.Errorf("chmod versioned cert dir: %w", cerr)
	}

	verRoot, err := baseRoot.OpenRoot(verRel)
	if err != nil {
		_ = baseRoot.RemoveAll(verRel) //nolint:errcheck // best-effort cleanup on error path
		return "", "", "", nil, fmt.Errorf("open versioned cert root: %w", err)
	}
	defer func() { _ = verRoot.Close() }() //nolint:errcheck // best-effort root close

	cleanup = func() {
		if r, oerr := os.OpenRoot(certsBase); oerr == nil {
			_ = r.RemoveAll(verRel) //nolint:errcheck // best-effort rollback cleanup
			_ = r.Close()           //nolint:errcheck // best-effort root close
		}
	}

	if werr := writeFileInRoot(verRoot, "fullchain.pem", certBytes, 0o644); werr != nil {
		cleanup()
		return "", "", "", nil, fmt.Errorf("write certificate: %w", werr)
	}
	if werr := writeFileInRoot(verRoot, "privkey.pem", keyBytes, 0o600); werr != nil {
		cleanup()
		return "", "", "", nil, fmt.Errorf("write private key: %w", werr)
	}

	verAbs := filepath.Join(certsBase, siteName, ver)
	return verRel, filepath.Join(verAbs, "fullchain.pem"), filepath.Join(verAbs, "privkey.pem"), cleanup, nil
}

func writeFileInRoot(root *os.Root, name string, content []byte, perm os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	if err := f.Chmod(perm); err != nil { //nolint:gosec // G302: caller explicitly chooses 0644 cert / 0600 key mode under UMask=0077
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	return f.Close()
}

// ListCertificates inspects X.509 certificates configured across all sites and listeners.
func (m *Manager) ListCertificates(_ context.Context) ([]CertificateInfo, error) {
	out := make([]CertificateInfo, 0)
	sites, err := m.ListSites()
	if err != nil {
		return nil, err
	}
	customPrefix := filepath.Clean(filepath.Join(m.Cfg.StateDir, "certs")) + string(os.PathSeparator)
	for _, s := range sites {
		if s.CertPath == "" {
			continue
		}
		src := "acme"
		if strings.HasPrefix(filepath.Clean(s.CertPath), customPrefix) {
			src = "custom"
		}
		out = append(out, inspectCertFile(s.Name, src, s.Domain, s.CertPath, s.KeyPath))
	}

	hBytes, _, _, rerr := olsconf.ReadConfigWithETag(m.Cfg.OLSConfigPath())
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read httpd_config.conf for certificates: %w", rerr)
	}
	hDoc, perr := olsconf.Parse(string(hBytes))
	if perr != nil {
		return nil, fmt.Errorf("parse httpd_config.conf for certificates: %w", perr)
	}
	for _, lc := range hDoc.ListListenerConfigs() {
		if lc.CertFile == "" {
			continue
		}
		certPath := expandOLSVars(lc.CertFile, m.Cfg.OLSRoot, "", "")
		keyPath := expandOLSVars(lc.KeyFile, m.Cfg.OLSRoot, "", "")
		out = append(out, inspectCertFile(lc.Name, "listener", lc.Address, certPath, keyPath))
	}
	return out, nil
}

// ListPublishedPorts returns a map of TCP port -> site name for all proxied upstream backends.
func (m *Manager) ListPublishedPorts() map[int]string {
	out := make(map[int]string)
	sites, err := m.ListSites()
	if err != nil {
		return out
	}
	for _, s := range sites {
		if s.UpstreamPort > 0 {
			out[s.UpstreamPort] = s.Name
		}
		for _, up := range s.Upstreams {
			for _, be := range up.Backends {
				if be.Scheme != "uds" && be.Port > 0 {
					out[be.Port] = s.Name
				}
			}
		}
	}
	return out
}

func (m *Manager) getImportedLocked(name string) (Site, error) {
	hBytes, _, _, rerr := olsconf.ReadConfigWithETag(m.Cfg.OLSConfigPath())
	if rerr != nil {
		return Site{}, ErrSiteNotFound
	}
	doc, perr := olsconf.Parse(string(hBytes))
	if perr != nil {
		return Site{}, ErrSiteNotFound
	}
	lm := collectVHostListeners(doc)
	for _, vh := range doc.ListAllVHosts() {
		if vh.Name != name {
			continue
		}
		if !isValidSiteName(vh.Name) {
			return Site{}, validationf("imported virtualhost name %q is invalid", vh.Name)
		}
		vhRoot := expandOLSVars(vh.VHRoot, m.Cfg.OLSRoot, "", vh.Name)
		vhConfPath := expandOLSVars(vh.ConfigFile, m.Cfg.OLSRoot, vhRoot, vh.Name)
		if _, cerr := confineVHConfPath(m.Cfg.OLSRoot, vhConfPath); cerr != nil {
			return Site{}, cerr
		}
		imp, ok := buildImportedSiteChecked(m.Cfg.OLSRoot, vh, lm[vh.Name])
		if !ok {
			return Site{}, validationf("imported virtualhost %q failed validation", vh.Name)
		}
		return imp, nil
	}
	return Site{}, ErrSiteNotFound
}

type vhostListenerMeta struct {
	listeners []string
	domains   []string
}

func collectVHostListeners(doc *olsconf.Document) map[string]vhostListenerMeta {
	out := make(map[string]vhostListenerMeta)
	seenLn := make(map[string]map[string]bool)
	seenDom := make(map[string]map[string]bool)
	for _, lc := range doc.ListListenerConfigs() {
		for _, mp := range lc.Maps {
			meta := out[mp.VHost]
			if seenLn[mp.VHost] == nil {
				seenLn[mp.VHost] = make(map[string]bool)
				seenDom[mp.VHost] = make(map[string]bool)
			}
			if !seenLn[mp.VHost][lc.Name] {
				seenLn[mp.VHost][lc.Name] = true
				meta.listeners = append(meta.listeners, lc.Name)
			}
			for _, raw := range strings.FieldsFunc(mp.Domains, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t'
			}) {
				d := strings.ToLower(strings.TrimSpace(raw))
				if d == "" || d == "*" {
					continue
				}
				if !seenDom[mp.VHost][d] {
					seenDom[mp.VHost][d] = true
					meta.domains = append(meta.domains, d)
				}
			}
			out[mp.VHost] = meta
		}
	}
	return out
}

func extractListenerBindingsForVHost(doc *olsconf.Document, vhostName string) []olsconf.ListenerBinding {
	var out []olsconf.ListenerBinding
	for _, lc := range doc.ListListenerConfigs() {
		for _, mp := range lc.Maps {
			if mp.VHost == vhostName {
				out = append(out, olsconf.ListenerBinding{
					ListenerName: lc.Name,
					Domains:      mp.Domains,
				})
			}
		}
	}
	return out
}

func uniqueBindingListenerNames(bindings []olsconf.ListenerBinding) []string {
	if len(bindings) == 0 {
		return nil
	}
	lns := make([]string, 0, len(bindings))
	seen := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		if b.ListenerName != "" && !seen[b.ListenerName] {
			seen[b.ListenerName] = true
			lns = append(lns, b.ListenerName)
		}
	}
	return lns
}

func uniqueBindingDomains(bindings []olsconf.ListenerBinding) []string {
	if len(bindings) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, b := range bindings {
		for _, raw := range strings.FieldsFunc(b.Domains, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		}) {
			d := strings.ToLower(strings.TrimSpace(raw))
			if d == "" || d == "*" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func equalStringSetsFold(a, b []string) bool {
	setA := make(map[string]bool, len(a))
	for _, s := range a {
		if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
			setA[norm] = true
		}
	}
	setB := make(map[string]bool, len(b))
	for _, s := range b {
		if norm := strings.ToLower(strings.TrimSpace(s)); norm != "" {
			setB[norm] = true
		}
	}
	if len(setA) != len(setB) {
		return false
	}
	for k := range setA {
		if !setB[k] {
			return false
		}
	}
	return true
}

func buildImportedSiteChecked(olsRoot string, vh olsconf.VHostBlock, meta vhostListenerMeta) (Site, bool) {
	if !isValidSiteName(vh.Name) {
		return Site{}, false
	}
	vhRoot := expandOLSVars(vh.VHRoot, olsRoot, "", vh.Name)
	vhConfPath := expandOLSVars(vh.ConfigFile, olsRoot, vhRoot, vh.Name)
	if vhConfPath == "" {
		return Site{}, false
	}
	confinedPath, err := confineVHConfPath(olsRoot, vhConfPath)
	if err != nil {
		return Site{}, false
	}
	return buildImportedSiteWithPaths(olsRoot, vh, meta, vhRoot, confinedPath), true
}

func buildImportedSiteWithPaths(olsRoot string, vh olsconf.VHostBlock, meta vhostListenerMeta, vhRoot, vhConfPath string) Site {
	s := Site{
		Name:         vh.Name,
		Domains:      meta.domains,
		Listeners:    meta.listeners,
		Template:     TemplateStatic,
		Profile:      ProfileCustom,
		ManagedState: ManagedStateImported,
		Enabled:      true,
		VHRoot:       vhRoot,
		VHConfPath:   vhConfPath,
	}
	if len(meta.domains) > 0 {
		s.Domain = meta.domains[0]
	} else {
		s.Domain = vh.Name
	}

	if vhConfPath == "" {
		return s
	}
	vhBytes, _, _, rerr := olsconf.ReadConfigWithETag(vhConfPath)
	if rerr != nil {
		return s
	}
	vhDoc, perr := olsconf.Parse(string(vhBytes))
	if perr != nil {
		return s
	}
	det := olsconf.ExtractVHostDetail(vhDoc)
	s.DocRoot = expandOLSVars(det.General.DocRoot, olsRoot, vhRoot, vh.Name)
	if det.SSL.CertFile != "" {
		s.SSLEnabled = true
		s.CertPath = expandOLSVars(det.SSL.CertFile, olsRoot, vhRoot, vh.Name)
		s.KeyPath = expandOLSVars(det.SSL.KeyFile, olsRoot, vhRoot, vh.Name)
	}
	if len(s.Domains) == 0 && det.General.VHDomain != "" {
		s.Domain = det.General.VHDomain
		s.Domains = []string{det.General.VHDomain}
	}
	for _, ep := range det.ExtProcessors {
		if strings.EqualFold(ep.Type, "proxy") {
			s.Template = TemplateProxy
			be, berr := ParseTarget(ep.Address)
			if berr == nil {
				if be.ID == "" {
					be.ID = ep.Name
				}
				if s.UpstreamPort == 0 && be.Scheme != "uds" {
					s.UpstreamPort = be.Port
				}
				s.Upstreams = append(s.Upstreams, Upstream{
					Name:        ep.Name,
					Backends:    []Backend{be},
					RespBuffer:  ep.RespBuffer,
					InitTimeout: parseIntQuiet(ep.InitTimeout),
					MaxConns:    parseIntQuiet(ep.MaxConns),
					PersistConn: ep.PersistConn == "1",
				})
			}
		} else if strings.EqualFold(ep.Type, "lsapi") && s.Template != TemplateProxy {
			s.Template = TemplateWordPress
			s.Profile = ProfilePHP
		}
	}
	for _, c := range det.Contexts {
		if c.URI == "/.well-known/acme-challenge/" {
			continue
		}
		act := c.Type
		if strings.EqualFold(act, "loadbalancer") {
			act = "proxy"
		}
		s.Routes = append(s.Routes, Route{
			ID:           strings.Trim(c.URI, "/"),
			MatchType:    "prefix",
			Path:         c.URI,
			Action:       act,
			Upstream:     c.Handler,
			Target:       c.Location,
			StripPrefix:  c.StripPrefix,
			StatusCode:   parseIntQuiet(c.StatusCode),
			ExtraHeaders: c.ExtraHeaders,
		})
	}
	return s
}

func expandOLSVars(raw, olsRoot, vhRoot, vhName string) string {
	out := strings.TrimSpace(raw)
	if out == "" {
		return ""
	}
	if olsRoot != "" {
		out = strings.ReplaceAll(out, "$SERVER_ROOT", olsRoot)
	}
	if vhRoot != "" {
		out = strings.ReplaceAll(out, "$VH_ROOT", vhRoot)
	}
	if vhName != "" {
		out = strings.ReplaceAll(out, "$VH_NAME", vhName)
	}
	return out
}

func parseIntQuiet(s string) int {
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n); err != nil {
		return 0
	}
	return n
}

func inspectCertFile(scope, source, domain, certPath, keyPath string) CertificateInfo {
	info := CertificateInfo{
		Scope:    scope,
		Source:   source,
		Domain:   domain,
		CertPath: certPath,
		KeyPath:  keyPath,
	}
	data, _, err := store.ReadRegularBounded(certPath, 256*1024)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	block, _ := pem.Decode(data)
	if block == nil {
		info.Error = "no PEM certificate block found"
		return info
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	return certInfoFromLeaf(scope, source, domain, certPath, keyPath, cert)
}

func certInfoFromLeaf(scope, source, domain, certPath, keyPath string, leaf *x509.Certificate) CertificateInfo {
	now := time.Now().UTC()
	sans := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	daysLeft := int(leaf.NotAfter.Sub(now).Hours() / 24)
	valid := !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
	issuer := leaf.Issuer.CommonName
	if issuer == "" && len(leaf.Issuer.Organization) > 0 {
		issuer = leaf.Issuer.Organization[0]
	}
	if domain == "" {
		if len(sans) > 0 {
			domain = sans[0]
		} else {
			domain = leaf.Subject.CommonName
		}
	}
	return CertificateInfo{
		Scope:         scope,
		Source:        source,
		Domain:        domain,
		SANs:          sans,
		Issuer:        issuer,
		NotBefore:     leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:      leaf.NotAfter.UTC().Format(time.RFC3339),
		DaysRemaining: daysLeft,
		Valid:         valid,
		CertPath:      certPath,
		KeyPath:       keyPath,
	}
}

func enrichCertDaysLeft(s *Site) {
	if s.CertPath == "" {
		return
	}
	ci := inspectCertFile(s.Name, "site", s.Domain, s.CertPath, s.KeyPath)
	if ci.Error == "" {
		days := ci.DaysRemaining
		s.SSLDaysLeft = &days
	}
}
