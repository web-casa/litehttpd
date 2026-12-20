package site

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const accessListMetaComment = "# litehttpd:accesslist 1"

// GetVHConfETag returns the current SHA-256 ETag of siteName's vhconf.conf.
func (m *Manager) GetVHConfETag(siteName string) (string, error) {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	s, err := m.Get(siteName)
	if err != nil {
		return "", err
	}
	vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
	if cerr != nil {
		return "", cerr
	}
	_, etag, _, rerr := olsconf.ReadConfigWithETag(vhConfPath)
	if rerr != nil {
		return "", rerr
	}
	return etag, nil
}

// ListSitesUsingAccessList returns names of all managed sites currently bound to accessListID.
func (m *Manager) ListSitesUsingAccessList(accessListID string) ([]string, error) {
	sites, err := m.listManaged()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range sites {
		if s.AccessListID == accessListID {
			out = append(out, s.Name)
		}
	}
	return out, nil
}

// BindAccessList attaches list (or unbinds when list is nil) to siteName using
// OLS-native vhconf.conf realm + context accessControl and placing lht_access.htpasswd
// outside the web root at <olsRoot>/conf/vhosts/<site>/lht_access.htpasswd (0:workerGID 0640).
// Lock order: sites.lock -> olsconf.lock.
func (m *Manager) BindAccessList(ctx context.Context, siteName string, list *accesslist.AccessList) (Site, error) {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	var out Site
	err := m.Store.LockFileWithContext(ctx, sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i := range sites {
			if sites[i].Name == siteName {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}
		updated, berr := m.bindAccessListLocked(ctx, sites, idx, list)
		if berr != nil {
			return berr
		}
		out = updated
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	return out, nil
}

type bindUndo struct {
	idx          int
	site         Site
	prevSite     Site
	snapshotID   string
	vhConfPath   string
	prevVH       []byte
	htpasswdPath string
	hadHT        bool
	prevHT       []byte
	workerGID    int
}

// SyncAccessListToSites propagates an updated AccessList to every managed site bound to list.ID.
// If updating any bound site fails, all previously updated sites in the batch are rolled back
// in reverse order (both OLS configs and sites.json).
// Designed to be called directly or from accesslist.Manager.OnChange while holding access_lists.lock
// (lock order: access_lists.lock -> sites.lock -> olsconf.lock).
func (m *Manager) SyncAccessListToSites(ctx context.Context, list *accesslist.AccessList) ([]string, error) {
	if list == nil {
		return nil, nil
	}
	var synced []string
	err := m.Store.LockFileWithContext(ctx, sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		applied := make([]bindUndo, 0)
		for i := range sites {
			if sites[i].AccessListID != list.ID {
				continue
			}
			undo, berr := m.bindAccessListLockedWithUndo(ctx, sites, i, list)
			if berr != nil {
				rbErr := m.rollbackSyncedSites(ctx, sites, applied)
				if rbErr != nil {
					return fmt.Errorf("sync access list %s to site %s: %w (rollback failed: %w)", list.ID, sites[i].Name, berr, rbErr)
				}
				return fmt.Errorf("sync access list %s to site %s: %w", list.ID, sites[i].Name, berr)
			}
			applied = append(applied, undo)
			synced = append(synced, sites[i].Name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return synced, nil
}

func (m *Manager) rollbackSyncedSites(ctx context.Context, sites []Site, applied []bindUndo) error {
	if len(applied) == 0 {
		return nil
	}
	rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer rbCancel()

	var errs []string
	for j := len(applied) - 1; j >= 0; j-- {
		rec := applied[j]
		if m.Tx != nil && rec.snapshotID != "" {
			if _, rbErr := m.Tx.RollbackMulti(rbCtx, rec.snapshotID); rbErr != nil {
				errs = append(errs, fmt.Sprintf("rollback site %s: %v", rec.prevSite.Name, rbErr))
			}
		} else if m.Tx == nil {
			if werr := store.AtomicWrite(rec.vhConfPath, rec.prevVH, 0o644); werr != nil {
				errs = append(errs, fmt.Sprintf("restore vhconf %s: %v", rec.prevSite.Name, werr))
			}
			if rec.hadHT {
				if werr := store.AtomicWriteOwner(rec.htpasswdPath, rec.prevHT, 0o640, 0, rec.workerGID); werr != nil {
					errs = append(errs, fmt.Sprintf("restore htpasswd %s: %v", rec.prevSite.Name, werr))
				}
			} else if rErr := removeConfinedFile(filepath.Dir(rec.htpasswdPath), accesslist.HtpasswdFilename); rErr != nil {
				errs = append(errs, fmt.Sprintf("remove htpasswd %s: %v", rec.prevSite.Name, rErr))
			}
		}
		sites[rec.idx] = rec.prevSite
	}
	if werr := m.saveManaged(sites); werr != nil {
		errs = append(errs, fmt.Sprintf("restore %s: %v", sitesFile, werr))
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// UnbindAccessListFromSites removes accessListID from every managed site referencing it.
func (m *Manager) UnbindAccessListFromSites(ctx context.Context, accessListID string) ([]string, error) {
	var unbound []string
	err := m.Store.LockFileWithContext(ctx, sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		for i := range sites {
			if sites[i].AccessListID != accessListID {
				continue
			}
			if _, berr := m.bindAccessListLocked(ctx, sites, i, nil); berr != nil {
				return fmt.Errorf("unbind access list %s from site %s: %w", accessListID, sites[i].Name, berr)
			}
			unbound = append(unbound, sites[i].Name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return unbound, nil
}

func (m *Manager) bindAccessListLocked(ctx context.Context, sites []Site, idx int, list *accesslist.AccessList) (Site, error) {
	undo, err := m.bindAccessListLockedWithUndo(ctx, sites, idx, list)
	if err != nil {
		return Site{}, err
	}
	return undo.site, nil
}

func (m *Manager) bindAccessListLockedWithUndo(ctx context.Context, sites []Site, idx int, list *accesslist.AccessList) (bindUndo, error) {
	prevSite := sites[idx]
	s := prevSite
	vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
	if cerr != nil {
		return bindUndo{}, cerr
	}
	s.VHConfPath = vhConfPath

	vhBytes, origVHETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
	if rerr != nil {
		return bindUndo{}, fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
	}
	vhDoc, perr := olsconf.Parse(string(vhBytes))
	if perr != nil {
		return bindUndo{}, fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
	}

	if err := applyAccessListToVHostDoc(vhDoc, s, list); err != nil {
		return bindUndo{}, err
	}
	vhConf := olsconf.Render(vhDoc)
	if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
		return bindUndo{}, fmt.Errorf("updated vhconf failed round-trip: %w", verr)
	}

	htpasswdPath := filepath.Join(m.Cfg.OLSVHostsDir(), s.Name, accesslist.HtpasswdFilename)
	workerGID := ResolveOLSWorkerGID(m.Cfg.OLSRoot)
	changes := []olsconf.FileChange{{
		Path:           s.VHConfPath,
		Content:        []byte(vhConf),
		Perm:           0o644,
		ExpectedSHA256: origVHETag,
	}}

	needHtpasswd := list != nil && accesslist.HasAuth(*list)
	if needHtpasswd {
		if merr := HardenVHostAuthDir(m.Cfg.OLSRoot, htpasswdPath, workerGID); merr != nil {
			return bindUndo{}, merr
		}
		changes = append(changes, olsconf.FileChange{
			Path:         htpasswdPath,
			Content:      accesslist.RenderHtpasswd(*list),
			Perm:         0o640,
			UID:          0,
			GID:          workerGID,
			HasOwnership: true,
		})
	} else {
		changes = append(changes, olsconf.FileChange{
			Path:   htpasswdPath,
			Delete: true,
		})
	}

	note := "unbind access list from " + s.Name
	if list != nil {
		note = "bind access list " + list.ID + " to " + s.Name
	}

	var prevHT []byte
	var hadHT bool
	var applyRes olsconf.MultiApplyResult
	if m.Tx != nil {
		var aerr error
		applyRes, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
			Changes:    changes,
			Note:       note,
			SkipReload: m.Tx.SkipReload,
		})
		if aerr != nil {
			return bindUndo{}, aerr
		}
	} else {
		if oldHT, _, herr := store.ReadRegularBounded(htpasswdPath, 4*1024*1024); herr == nil {
			hadHT = true
			prevHT = oldHT
		} else if !errors.Is(herr, os.ErrNotExist) {
			return bindUndo{}, fmt.Errorf("read existing htpasswd %s: %w", htpasswdPath, herr)
		}
		if werr := store.AtomicWrite(s.VHConfPath, []byte(vhConf), 0o644); werr != nil {
			return bindUndo{}, werr
		}
		if needHtpasswd {
			if werr := store.AtomicWriteOwner(htpasswdPath, accesslist.RenderHtpasswd(*list), 0o640, 0, workerGID); werr != nil {
				if rbErr := store.AtomicWrite(s.VHConfPath, vhBytes, 0o644); rbErr != nil {
					return bindUndo{}, fmt.Errorf("write htpasswd %s: %w (restore vhconf failed: %w)", htpasswdPath, werr, rbErr)
				}
				return bindUndo{}, werr
			}
		} else if rErr := removeConfinedFile(filepath.Dir(htpasswdPath), accesslist.HtpasswdFilename); rErr != nil {
			if rbErr := store.AtomicWrite(s.VHConfPath, vhBytes, 0o644); rbErr != nil {
				return bindUndo{}, fmt.Errorf("remove htpasswd %s: %w (restore vhconf failed: %w)", htpasswdPath, rErr, rbErr)
			}
			return bindUndo{}, rErr
		}
	}

	if list != nil {
		s.AccessListID = list.ID
	} else {
		s.AccessListID = ""
	}
	s.Generation++
	sites[idx] = s
	if werr := m.saveManaged(sites); werr != nil {
		sites[idx] = prevSite
		if m.Tx != nil && applyRes.SnapshotID != "" {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			if _, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
				return bindUndo{}, fmt.Errorf("persist %s: %w (rollback failed: %w)", sitesFile, werr, rbErr)
			}
		} else if m.Tx == nil {
			var extraErrs []string
			if rbErr := store.AtomicWrite(s.VHConfPath, vhBytes, 0o644); rbErr != nil {
				extraErrs = append(extraErrs, fmt.Sprintf("restore vhconf: %v", rbErr))
			}
			if hadHT {
				if rbErr := store.AtomicWriteOwner(htpasswdPath, prevHT, 0o640, 0, workerGID); rbErr != nil {
					extraErrs = append(extraErrs, fmt.Sprintf("restore htpasswd: %v", rbErr))
				}
			} else if rbErr := removeConfinedFile(filepath.Dir(htpasswdPath), accesslist.HtpasswdFilename); rbErr != nil {
				extraErrs = append(extraErrs, fmt.Sprintf("remove htpasswd: %v", rbErr))
			}
			if len(extraErrs) > 0 {
				return bindUndo{}, fmt.Errorf("persist %s: %w (rollback failed: %s)", sitesFile, werr, strings.Join(extraErrs, "; "))
			}
		}
		return bindUndo{}, fmt.Errorf("persist %s: %w", sitesFile, werr)
	}
	enrichCertDaysLeft(&s)
	return bindUndo{
		idx:          idx,
		site:         s,
		prevSite:     prevSite,
		snapshotID:   applyRes.SnapshotID,
		vhConfPath:   s.VHConfPath,
		prevVH:       vhBytes,
		htpasswdPath: htpasswdPath,
		hadHT:        hadHT,
		prevHT:       prevHT,
		workerGID:    workerGID,
	}, nil
}

// ApplyEjectedBackends renders vhconf.conf excluding runtime-ejected backend IDs
// without ever modifying sites.json or admin-desired Backend.Enabled state.
// Lock order: sites.lock -> olsconf.lock.
func (m *Manager) ApplyEjectedBackends(ctx context.Context, siteName string, expectedGen uint64, expectedVHETag string, ejectedIDs map[string]bool) error {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	return m.Store.LockFileWithContext(ctx, sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i := range sites {
			if sites[i].Name == siteName {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}
		s := sites[idx]
		if s.Generation != expectedGen {
			return fmt.Errorf("%w: site %s generation mismatch (expected %d, got %d)", ErrConflict, siteName, expectedGen, s.Generation)
		}
		vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
		if cerr != nil {
			return cerr
		}
		s.VHConfPath = vhConfPath

		curVHBytes, curVHETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
		if rerr != nil {
			return fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
		}
		if expectedVHETag != "" && curVHETag != expectedVHETag {
			return fmt.Errorf("%w: vhconf ETag mismatch (expected %s, got %s)", ErrConflict, expectedVHETag, curVHETag)
		}

		// Refuse to eject the last surviving enabled backend of any upstream.
		for _, up := range s.Upstreams {
			enabledTotal := 0
			surviving := 0
			for _, be := range up.Backends {
				if !be.Enabled {
					continue
				}
				enabledTotal++
				if !ejectedIDs[be.ID] {
					surviving++
				}
			}
			if enabledTotal > 0 && surviving == 0 {
				return validationf("refusing to eject last surviving enabled backend in upstream %q", up.Name)
			}
		}

		curVHDoc, perr := olsconf.Parse(string(curVHBytes))
		if perr != nil {
			return fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
		}
		curDet := olsconf.ExtractVHostDetail(curVHDoc)
		enableWS := len(curDet.WebSockets) > 0

		if err := applyProxyToVHostDocFiltered(curVHDoc, s, s, false, enableWS, s.WebSocketPath, ejectedIDs); err != nil {
			return err
		}
		if aErr := m.reapplySiteAccessList(curVHDoc, s); aErr != nil {
			return aErr
		}
		vhConf := olsconf.Render(curVHDoc)
		if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
			return fmt.Errorf("updated vhconf failed round-trip: %w", verr)
		}

		note := fmt.Sprintf("healthmon reconcile backends for %s (%d ejected)", s.Name, len(ejectedIDs))
		if m.Tx != nil {
			_, aerr := m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
				Changes: []olsconf.FileChange{{
					Path:           s.VHConfPath,
					Content:        []byte(vhConf),
					Perm:           0o644,
					ExpectedSHA256: curVHETag,
				}},
				Note:       note,
				SkipReload: m.Tx.SkipReload,
			})
			return aerr
		}
		return store.AtomicWrite(s.VHConfPath, []byte(vhConf), 0o644)
	})
}

func (m *Manager) reapplySiteAccessList(doc *olsconf.Document, s Site) error {
	if s.AccessListID == "" {
		return nil
	}
	if m.AccessListResolver == nil {
		return fmt.Errorf("site %s references access list %s but AccessListResolver is not configured", s.Name, s.AccessListID)
	}
	al, rErr := m.AccessListResolver(s.AccessListID)
	if rErr != nil {
		return fmt.Errorf("resolve access list %s for site %s: %w", s.AccessListID, s.Name, rErr)
	}
	if al == nil {
		return fmt.Errorf("resolve access list %s for site %s: not found", s.AccessListID, s.Name)
	}
	return applyAccessListToVHostDoc(doc, s, al)
}

func applyAccessListToVHostDoc(doc *olsconf.Document, s Site, list *accesslist.AccessList) error {
	// Strip previously managed access-list realms, sub-contexts, and context auth bindings.
	clearManagedAccessListNodes(doc)
	if list == nil {
		return nil
	}

	realm, ac, err := accesslist.BuildOLSConfig(s.Name, *list)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if realm == nil && ac == nil {
		// Defense in depth: a bound AccessList with neither auth credentials
		// nor IP rules must fail closed instead of opening the protected site.
		ac = &olsconf.AccessControl{Deny: "ALL"}
	}
	if realm != nil {
		if uerr := doc.UpsertRealm(*realm); uerr != nil {
			return fmt.Errorf("%w: %w", ErrValidation, uerr)
		}
	}

	prefixes := list.PathPrefixes
	if len(prefixes) == 0 {
		prefixes = []string{"/"}
	}
	realmName := ""
	authName := ""
	if realm != nil {
		realmName = realm.Name
		authName = list.AuthRealmTitle
		if authName == "" {
			authName = "Protected Area"
		}
	}

	rootProxyType, rootProxyHandler, rootCharset := findRootProxyHandler(doc)
	for _, prefix := range prefixes {
		if err := applyGateToContext(doc, s, prefix, rootProxyType, rootProxyHandler, rootCharset, realmName, authName, ac); err != nil {
			return err
		}
	}
	return nil
}

func clearManagedAccessListNodes(doc *olsconf.Document) {
	kept := make([]*olsconf.Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "realm") && strings.HasPrefix(n.Value, accesslist.RealmPrefix) {
			continue
		}
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "context") {
			if hasAccessListMeta(n) {
				continue
			}
			stripManagedAccessListFromContext(n)
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
}

func hasAccessListMeta(blk *olsconf.Node) bool {
	for _, ch := range blk.Children {
		if ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == accessListMetaComment {
			return true
		}
	}
	return false
}

func stripManagedAccessListFromContext(blk *olsconf.Node) {
	realmVal, hasRealm := olsconf.GetDirective(blk.Children, "realm")
	managedRealm := hasRealm && strings.HasPrefix(realmVal, accesslist.RealmPrefix)
	managedACL := hasManagedACLMarker(blk)
	if !managedRealm && !managedACL {
		return
	}
	kept := make([]*olsconf.Node, 0, len(blk.Children))
	for _, ch := range blk.Children {
		if managedRealm && ch.Kind == olsconf.NodeDirective && (strings.EqualFold(ch.Key, "realm") || strings.EqualFold(ch.Key, "authName")) {
			blk.Dirty = true
			continue
		}
		if managedACL && ch.Kind == olsconf.NodeBlock && strings.EqualFold(ch.Key, "accessControl") {
			blk.Dirty = true
			continue
		}
		if managedACL && ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == accessListACLComment {
			blk.Dirty = true
			continue
		}
		kept = append(kept, ch)
	}
	blk.Children = kept
}

const accessListACLComment = "# litehttpd:accesslist-acl 1"

func hasManagedACLMarker(blk *olsconf.Node) bool {
	for _, ch := range blk.Children {
		if ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == accessListACLComment {
			return true
		}
	}
	return false
}

func findRootProxyHandler(doc *olsconf.Document) (ctxType, handler, charset string) {
	for _, n := range doc.Nodes {
		if n.Kind == olsconf.NodeBlock && strings.EqualFold(n.Key, "context") && n.Value == "/" {
			typ, _ := olsconf.GetDirective(n.Children, "type")
			if strings.EqualFold(typ, "proxy") || strings.EqualFold(typ, "loadbalancer") {
				handler, _ = olsconf.GetDirective(n.Children, "handler")
				charset, _ = olsconf.GetDirective(n.Children, "addDefaultCharset")
				return strings.ToLower(strings.TrimSpace(typ)), handler, charset
			}
		}
	}
	return "", "", ""
}

func applyGateToContext(doc *olsconf.Document, s Site, prefix, rootProxyType, rootProxyHandler, rootCharset, realmName, authName string, ac *olsconf.AccessControl) error {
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
		ctxModel.AuthName = authName
		if ac != nil {
			ctxModel.AccessControl = ac
		}
		if err := doc.UpsertContext(ctxModel); err != nil {
			return fmt.Errorf("%w: %w", ErrValidation, err)
		}
		if ac != nil {
			ensureContextMarker(doc, prefix, accessListACLComment)
		}
		return nil
	}

	ctxModel := olsconf.VHostContext{
		URI:           prefix,
		Realm:         realmName,
		AuthName:      authName,
		AccessControl: ac,
	}
	if rootProxyHandler != "" {
		if rootProxyType == "" {
			rootProxyType = "proxy"
		}
		ctxModel.Type = rootProxyType
		ctxModel.Handler = rootProxyHandler
		if rootCharset == "" {
			rootCharset = "off"
		}
		ctxModel.AddDefaultCharset = rootCharset
	} else {
		loc := s.DocRoot
		if prefix != "/" {
			loc = filepath.Join(s.DocRoot, filepath.FromSlash(strings.Trim(prefix, "/")))
		}
		ctxModel.Type = "static"
		ctxModel.Location = loc
		ctxModel.AllowBrowse = "1"
	}
	if err := doc.UpsertContext(ctxModel); err != nil {
		return fmt.Errorf("%w: %w", ErrValidation, err)
	}
	ensureContextMarker(doc, prefix, accessListMetaComment)
	return nil
}

func ensureContextMarker(doc *olsconf.Document, uri, marker string) {
	for _, n := range doc.Nodes {
		if n.Kind != olsconf.NodeBlock || !strings.EqualFold(n.Key, "context") || n.Value != uri {
			continue
		}
		for _, ch := range n.Children {
			if ch.Kind == olsconf.NodeRaw && strings.TrimSpace(ch.Raw) == marker {
				return
			}
		}
		n.Children = append(n.Children, &olsconf.Node{
			Kind:    olsconf.NodeRaw,
			Indent:  "  ",
			Raw:     "  " + marker + "\n",
			Newline: "\n",
		})
		n.Dirty = true
		return
	}
}

// HardenVHostAuthDir validates that htpasswdPath's parent directory resides strictly
// inside <olsRoot>/conf (without symlink escape), creates it with mode 0750, and
// sets root:workerGID ownership when running as root.
func HardenVHostAuthDir(olsRoot, htpasswdPath string, workerGID int) error {
	if strings.TrimSpace(olsRoot) == "" || !filepath.IsAbs(olsRoot) {
		return validationf("OLS root must be an absolute path")
	}
	if strings.TrimSpace(htpasswdPath) == "" || !filepath.IsAbs(htpasswdPath) || strings.ContainsRune(htpasswdPath, 0) {
		return validationf("htpasswd path %q must be absolute", htpasswdPath)
	}
	confBase := filepath.Join(filepath.Clean(olsRoot), "conf")
	dir := filepath.Dir(filepath.Clean(htpasswdPath))
	rel, err := filepath.Rel(confBase, dir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return validationf("htpasswd directory %q must reside strictly inside %s", dir, confBase)
	}
	if baseReal, berr := filepath.EvalSymlinks(confBase); berr == nil {
		if aerr := ensureAuthDirAncestorWithin(baseReal, dir, confBase); aerr != nil {
			return aerr
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil { //nolint:gosec // G301: vhost auth dir needs 0750 for root:workerGID traversal
		return fmt.Errorf("create vhost auth dir %s: %w", dir, err)
	}
	if baseReal, berr := filepath.EvalSymlinks(confBase); berr == nil {
		dirReal, derr := filepath.EvalSymlinks(dir)
		if derr != nil {
			return fmt.Errorf("resolve vhost auth dir %s: %w", dir, derr)
		}
		rrel, rerr := filepath.Rel(baseReal, dirReal)
		if rerr != nil || rrel == "." || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
			return validationf("htpasswd directory %q escapes %s via symlink", dir, confBase)
		}
	}
	if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // G302: restrict htpasswd parent dir to root:workerGID
		return fmt.Errorf("chmod vhost auth dir %s: %w", dir, err)
	}
	if workerGID >= 0 && os.Geteuid() == 0 {
		if err := os.Chown(dir, 0, workerGID); err != nil {
			return fmt.Errorf("chown vhost auth dir %s: %w", dir, err)
		}
	}
	return nil
}

func ensureAuthDirAncestorWithin(baseReal, dir, confBase string) error {
	cur := dir
	for {
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			rrel, rerr := filepath.Rel(baseReal, realPath)
			if rerr != nil || (cur == dir && rrel == ".") || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
				return validationf("htpasswd directory %q escapes %s via symlink", dir, confBase)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("resolve vhost auth dir %s: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

// ResolveOLSWorkerGID determines the OLS worker group GID from <olsRoot>/conf/httpd_config.conf,
// falling back to nobody, nogroup, or 0.
func ResolveOLSWorkerGID(olsRoot string) int {
	httpdConfPath := filepath.Join(filepath.Clean(olsRoot), "conf", "httpd_config.conf")
	return resolveOLSWorkerGID(httpdConfPath)
}

func resolveOLSWorkerGID(httpdConfPath string) int {
	if data, _, _, err := olsconf.ReadConfigWithETag(httpdConfPath); err == nil {
		if doc, perr := olsconf.Parse(string(data)); perr == nil {
			gen := doc.GetServerGeneral()
			if grp := strings.TrimSpace(gen.Group); grp != "" {
				if gid, ok := lookupGroupGID(grp); ok {
					return gid
				}
			}
		}
	}
	for _, fallback := range []string{"nobody", "nogroup"} {
		if gid, ok := lookupGroupGID(fallback); ok {
			return gid
		}
	}
	return 0
}

func lookupGroupGID(name string) (int, bool) {
	if g, err := user.LookupGroup(name); err == nil {
		if gid, perr := strconv.Atoi(g.Gid); perr == nil && gid >= 0 {
			return gid, true
		}
	}
	data, _, err := store.ReadRegularBounded("/etc/group", 256*1024)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) >= 3 && fields[0] == name {
			if gid, perr := strconv.Atoi(fields[2]); perr == nil && gid >= 0 {
				return gid, true
			}
		}
	}
	return 0, false
}
