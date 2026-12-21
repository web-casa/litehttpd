package site

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	idx               int
	site              Site
	prevSite          Site
	snapshotID        string
	vhConfPath        string
	prevVH            []byte
	htpasswdPath      string
	hadHT             bool
	prevHT            []byte
	docRoot           string
	extraAllowedRoots []string
	htChanged         bool
	hadHTAccess       bool
	prevHTAccess      []byte
	workerGID         int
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
		if rbErr := m.restoreUndoRecord(rbCtx, rec); rbErr != nil {
			errs = append(errs, fmt.Sprintf("rollback site %s: %v", rec.prevSite.Name, rbErr))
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

func (m *Manager) restoreUndoRecord(rbCtx context.Context, rec bindUndo) error {
	if m.Tx != nil && rec.snapshotID != "" {
		_, rbErr := m.Tx.RollbackMultiWithExtraRoots(rbCtx, rec.snapshotID, rec.extraAllowedRoots)
		return rbErr
	}
	return m.restoreBackupFilesWithLock(
		rec.vhConfPath,
		rec.prevVH,
		rec.htpasswdPath,
		rec.hadHT,
		rec.prevHT,
		rec.workerGID,
		rec.docRoot,
		rec.htChanged,
		rec.hadHTAccess,
		rec.prevHTAccess,
	)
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

type accessListSyncPlan struct {
	prevSite          Site
	site              Site
	vhBytes           []byte
	origVHETag        string
	vhConf            string
	htpasswdPath      string
	needHtpasswd      bool
	htpasswdContent   []byte
	workerGID         int
	docRootClean      string
	extraAllowedRoots []string
	htaccessPath      string
	hadHTAccess       bool
	prevHTAccess      []byte
	origHTAccessETag  string
	nextHTAccess      []byte
	htChanged         bool
	changes           []olsconf.FileChange
	note              string
}

func (m *Manager) bindAccessListLockedWithUndo(ctx context.Context, sites []Site, idx int, list *accesslist.AccessList) (bindUndo, error) {
	plan, err := m.prepareAccessListSync(sites[idx], list)
	if err != nil {
		return bindUndo{}, err
	}
	applyRes, hadHT, prevHT, err := m.applyAccessListChanges(ctx, plan)
	if err != nil {
		return bindUndo{}, err
	}

	nextSite := plan.site
	if list != nil {
		nextSite.AccessListID = list.ID
	} else {
		nextSite.AccessListID = ""
	}
	nextSite.Generation++
	sites[idx] = nextSite
	if werr := m.saveManaged(sites); werr != nil {
		sites[idx] = plan.prevSite
		if rbErr := m.rollbackAccessListChanges(ctx, plan, applyRes.SnapshotID, hadHT, prevHT); rbErr != nil {
			return bindUndo{}, fmt.Errorf("persist %s: %w (rollback failed: %w)", sitesFile, werr, rbErr)
		}
		return bindUndo{}, fmt.Errorf("persist %s: %w", sitesFile, werr)
	}
	if plan.htChanged {
		m.bumpPolicyEpochQuietly()
	}
	enrichCertDaysLeft(&nextSite)
	return bindUndo{
		idx:               idx,
		site:              nextSite,
		prevSite:          plan.prevSite,
		snapshotID:        applyRes.SnapshotID,
		vhConfPath:        plan.site.VHConfPath,
		prevVH:            plan.vhBytes,
		htpasswdPath:      plan.htpasswdPath,
		hadHT:             hadHT,
		prevHT:            prevHT,
		docRoot:           plan.docRootClean,
		htChanged:         plan.htChanged,
		hadHTAccess:       plan.hadHTAccess,
		prevHTAccess:      plan.prevHTAccess,
		workerGID:         plan.workerGID,
		extraAllowedRoots: append([]string(nil), plan.extraAllowedRoots...),
	}, nil
}

func (m *Manager) prepareAccessListSync(prevSite Site, list *accesslist.AccessList) (accessListSyncPlan, error) {
	s := prevSite
	vhConfPath, cerr := confineVHConfPath(m.Cfg.OLSRoot, s.VHConfPath)
	if cerr != nil {
		return accessListSyncPlan{}, cerr
	}
	s.VHConfPath = vhConfPath

	vhBytes, origVHETag, _, rerr := olsconf.ReadConfigWithETag(s.VHConfPath)
	if rerr != nil {
		return accessListSyncPlan{}, fmt.Errorf("read vhconf %s: %w", s.VHConfPath, rerr)
	}
	vhDoc, perr := olsconf.Parse(string(vhBytes))
	if perr != nil {
		return accessListSyncPlan{}, fmt.Errorf("parse vhconf %s: %w", s.VHConfPath, perr)
	}
	if err := applyAccessListToVHostDoc(vhDoc, s, list); err != nil {
		return accessListSyncPlan{}, err
	}
	vhConf := olsconf.Render(vhDoc)
	if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
		return accessListSyncPlan{}, fmt.Errorf("updated vhconf failed round-trip: %w", verr)
	}

	plan := accessListSyncPlan{
		prevSite:   prevSite,
		site:       s,
		vhBytes:    vhBytes,
		origVHETag: origVHETag,
		vhConf:     vhConf,
		changes: []olsconf.FileChange{{
			Path:           s.VHConfPath,
			Content:        []byte(vhConf),
			Perm:           0o644,
			ExpectedSHA256: origVHETag,
		}},
		note: "unbind access list from " + s.Name,
	}
	if list != nil {
		plan.note = "bind access list " + list.ID + " to " + s.Name
	}
	if err := m.prepareHtpasswdChange(&plan, list); err != nil {
		return accessListSyncPlan{}, err
	}
	if err := m.prepareEdgeAuthHtaccessChange(&plan, list); err != nil {
		return accessListSyncPlan{}, err
	}
	return plan, nil
}

func (m *Manager) prepareHtpasswdChange(plan *accessListSyncPlan, list *accesslist.AccessList) error {
	plan.htpasswdPath = filepath.Join(m.Cfg.OLSVHostsDir(), plan.site.Name, accesslist.HtpasswdFilename)
	plan.workerGID = ResolveOLSWorkerGID(m.Cfg.OLSRoot)
	plan.needHtpasswd = list != nil && accesslist.HasAuth(*list)
	if !plan.needHtpasswd {
		plan.changes = append(plan.changes, olsconf.FileChange{
			Path:   plan.htpasswdPath,
			Delete: true,
		})
		return nil
	}
	if merr := HardenVHostAuthDir(m.Cfg.OLSRoot, plan.htpasswdPath, plan.workerGID); merr != nil {
		return merr
	}
	plan.htpasswdContent = accesslist.RenderHtpasswd(*list)
	plan.changes = append(plan.changes, olsconf.FileChange{
		Path:         plan.htpasswdPath,
		Content:      plan.htpasswdContent,
		Perm:         0o640,
		UID:          0,
		GID:          plan.workerGID,
		HasOwnership: true,
	})
	return nil
}

func (m *Manager) prepareEdgeAuthHtaccessChange(plan *accessListSyncPlan, list *accesslist.AccessList) error {
	hasEdge := list != nil && accesslist.HasEdgeAuth(*list)
	edgeBlock := ""
	if list != nil {
		if verr := ValidateEdgeJWTSecretFileForSite(m.Cfg.OLSRoot, plan.site.DocRoot, *list); verr != nil {
			return verr
		}
		var rerr error
		edgeBlock, rerr = accesslist.RenderEdgeAuthHtaccessBlock(*list)
		if rerr != nil {
			return fmt.Errorf("%w: %w", ErrValidation, rerr)
		}
	}
	if hasEdge {
		if err := requireRealDocRootForEdgeAuth(plan.site.DocRoot); err != nil {
			return err
		}
	}
	if strings.TrimSpace(plan.site.DocRoot) == "" {
		return nil
	}

	docRootClean := filepath.Clean(plan.site.DocRoot)
	plan.docRootClean = docRootClean
	existingHT, hadHT, origETag, skip, rerr := readExistingHtaccess(docRootClean, edgeBlock == "")
	if rerr != nil {
		return rerr
	}
	if skip {
		return nil
	}
	plan.hadHTAccess = hadHT
	plan.prevHTAccess = existingHT
	plan.origHTAccessETag = origETag

	merged, merr := mergeEdgeAuthHtaccess(string(existingHT), edgeBlock)
	if merr != nil {
		return fmt.Errorf("%w: %w", ErrValidation, merr)
	}
	plan.htChanged = (hadHT && merged != string(existingHT)) || (!hadHT && edgeBlock != "")
	if !plan.htChanged {
		return nil
	}
	plan.nextHTAccess = []byte(merged)
	if int64(len(plan.nextHTAccess)) > MaxHtaccessBytes {
		return fmt.Errorf("%w: updated .htaccess exceeds max size %d", ErrValidation, MaxHtaccessBytes)
	}
	if err := requireRealDocRootForEdgeAuth(docRootClean); err != nil {
		return err
	}
	plan.htaccessPath = filepath.Join(docRootClean, ".htaccess")
	if m.Tx != nil {
		return m.appendTxHtaccessChange(plan, docRootClean)
	}
	return nil
}

func requireRealDocRootForEdgeAuth(docRoot string) error {
	if strings.TrimSpace(docRoot) == "" {
		return validationf("native edge auth requires a site with an existing document root")
	}
	docRootClean := filepath.Clean(docRoot)
	linfo, lerr := os.Lstat(docRootClean)
	if lerr != nil || !linfo.IsDir() || linfo.Mode()&os.ModeSymlink != 0 {
		return validationf("native edge auth requires a site with an existing document root: %q", docRoot)
	}
	return nil
}

func readExistingHtaccess(docRootClean string, allowMissingDocRoot bool) (data []byte, exists bool, etag string, skip bool, err error) {
	existingHT, hReadErr := ReadConfinedFile(docRootClean, ".htaccess", MaxHtaccessBytes)
	switch {
	case hReadErr == nil:
		sum := sha256.Sum256(existingHT)
		return existingHT, true, hex.EncodeToString(sum[:]), false, nil
	case errors.Is(hReadErr, os.ErrNotExist):
		return nil, false, "", false, nil
	default:
		if allowMissingDocRoot {
			if _, stErr := os.Lstat(docRootClean); errors.Is(stErr, os.ErrNotExist) {
				return nil, false, "", true, nil
			}
		}
		return nil, false, "", false, fmt.Errorf("read %s/.htaccess: %w", docRootClean, hReadErr)
	}
}

func (m *Manager) appendTxHtaccessChange(plan *accessListSyncPlan, docRootClean string) error {
	if !filepath.IsAbs(docRootClean) {
		return validationf("edge auth document root must be absolute: %q", docRootClean)
	}
	plan.extraAllowedRoots = []string{filepath.Clean(docRootClean)}
	fc := olsconf.FileChange{
		Path:    plan.htaccessPath,
		Content: plan.nextHTAccess,
		Perm:    0o644,
	}
	if plan.hadHTAccess {
		fc.ExpectedSHA256 = plan.origHTAccessETag
	} else {
		fc.MustNotExist = true
	}
	plan.changes = append(plan.changes, fc)
	return nil
}

func (m *Manager) applyAccessListChanges(ctx context.Context, plan accessListSyncPlan) (applyRes olsconf.MultiApplyResult, hadHT bool, prevHT []byte, err error) {
	if m.Tx != nil {
		// Capture existing htpasswd best-effort so rollback can still restore disk files if SnapshotID is empty.
		if oldHT, _, herr := store.ReadRegularBounded(plan.htpasswdPath, 4*1024*1024); herr == nil {
			hadHT = true
			prevHT = oldHT
		}
		applyRes, err = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
			Changes:           plan.changes,
			Note:              plan.note,
			SkipReload:        m.Tx.SkipReload,
			ExtraAllowedRoots: plan.extraAllowedRoots,
		})
		return applyRes, hadHT, prevHT, err
	}
	hadHT, prevHT, err = m.applyAccessListNonTx(plan)
	return olsconf.MultiApplyResult{}, hadHT, prevHT, err
}

func (m *Manager) applyAccessListNonTx(plan accessListSyncPlan) (hadHT bool, prevHT []byte, err error) {
	if oldHT, _, herr := store.ReadRegularBounded(plan.htpasswdPath, 4*1024*1024); herr == nil {
		hadHT = true
		prevHT = oldHT
	} else if !errors.Is(herr, os.ErrNotExist) {
		return false, nil, fmt.Errorf("read existing htpasswd %s: %w", plan.htpasswdPath, herr)
	}
	run := func() error {
		return m.commitAccessListNonTx(plan, hadHT, prevHT)
	}
	if plan.htChanged && m.Store != nil {
		err = m.Store.LockFile("htaccess.lock", run)
	} else {
		err = run()
	}
	return hadHT, prevHT, err
}

func (m *Manager) commitAccessListNonTx(plan accessListSyncPlan, hadHT bool, prevHT []byte) error {
	if plan.htChanged {
		if verr := verifyHtaccessETag(plan.docRootClean, plan.hadHTAccess, plan.origHTAccessETag); verr != nil {
			return verr
		}
	}
	if werr := store.AtomicWrite(plan.site.VHConfPath, []byte(plan.vhConf), 0o644); werr != nil {
		return werr
	}
	if err := applyHtpasswdNonTx(plan); err != nil {
		return err
	}
	if !plan.htChanged {
		return nil
	}
	if werr := WriteConfinedHtaccess(plan.docRootClean, ".htaccess", plan.nextHTAccess); werr != nil {
		if rbErr := restoreBackupFiles(plan.site.VHConfPath, plan.vhBytes, plan.htpasswdPath, hadHT, prevHT, plan.workerGID, plan.docRootClean, false, false, nil); rbErr != nil {
			return fmt.Errorf("write %s: %w (rollback failed: %w)", plan.htaccessPath, werr, rbErr)
		}
		return werr
	}
	return nil
}

func applyHtpasswdNonTx(plan accessListSyncPlan) error {
	var err error
	if plan.needHtpasswd {
		err = store.AtomicWriteOwner(plan.htpasswdPath, plan.htpasswdContent, 0o640, 0, plan.workerGID)
	} else {
		err = removeConfinedFile(filepath.Dir(plan.htpasswdPath), accesslist.HtpasswdFilename)
	}
	if err == nil {
		return nil
	}
	if rbErr := store.AtomicWrite(plan.site.VHConfPath, plan.vhBytes, 0o644); rbErr != nil {
		return fmt.Errorf("update htpasswd %s: %w (restore vhconf failed: %w)", plan.htpasswdPath, err, rbErr)
	}
	return err
}

func verifyHtaccessETag(docRootClean string, hadHTAccess bool, expectedETag string) error {
	cur, err := ReadConfinedFile(docRootClean, ".htaccess", MaxHtaccessBytes)
	switch {
	case err == nil:
		if !hadHTAccess {
			return fmt.Errorf("%w: %s/.htaccess was created concurrently", ErrConflict, docRootClean)
		}
		sum := sha256.Sum256(cur)
		if hex.EncodeToString(sum[:]) != expectedETag {
			return fmt.Errorf("%w: %s/.htaccess was modified concurrently", ErrConflict, docRootClean)
		}
		return nil
	case errors.Is(err, os.ErrNotExist):
		if hadHTAccess {
			return fmt.Errorf("%w: %s/.htaccess was removed concurrently", ErrConflict, docRootClean)
		}
		return nil
	default:
		return fmt.Errorf("re-read %s/.htaccess: %w", docRootClean, err)
	}
}

func (m *Manager) rollbackAccessListChanges(ctx context.Context, plan accessListSyncPlan, snapshotID string, hadHT bool, prevHT []byte) error {
	if m.Tx != nil && snapshotID != "" {
		rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer rbCancel()
		_, rbErr := m.Tx.RollbackMultiWithExtraRoots(rbCtx, snapshotID, plan.extraAllowedRoots)
		return rbErr
	}
	return m.restoreBackupFilesWithLock(
		plan.site.VHConfPath,
		plan.vhBytes,
		plan.htpasswdPath,
		hadHT,
		prevHT,
		plan.workerGID,
		plan.docRootClean,
		plan.htChanged,
		plan.hadHTAccess,
		plan.prevHTAccess,
	)
}

func (m *Manager) restoreBackupFilesWithLock(vhConfPath string, prevVH []byte, htpasswdPath string, hadHT bool, prevHT []byte, workerGID int, docRoot string, htChanged, hadHTAccess bool, prevHTAccess []byte) error {
	run := func() error {
		return restoreBackupFiles(vhConfPath, prevVH, htpasswdPath, hadHT, prevHT, workerGID, docRoot, htChanged, hadHTAccess, prevHTAccess)
	}
	if htChanged && m.Store != nil {
		return m.Store.LockFile("htaccess.lock", run)
	}
	return run()
}

func restoreBackupFiles(vhConfPath string, prevVH []byte, htpasswdPath string, hadHT bool, prevHT []byte, workerGID int, docRoot string, htChanged, hadHTAccess bool, prevHTAccess []byte) error {
	var extraErrs []string
	if rbErr := store.AtomicWrite(vhConfPath, prevVH, 0o644); rbErr != nil {
		extraErrs = append(extraErrs, fmt.Sprintf("restore vhconf: %v", rbErr))
	}
	if hadHT {
		if rbErr := store.AtomicWriteOwner(htpasswdPath, prevHT, 0o640, 0, workerGID); rbErr != nil {
			extraErrs = append(extraErrs, fmt.Sprintf("restore htpasswd: %v", rbErr))
		}
	} else if rbErr := removeConfinedFile(filepath.Dir(htpasswdPath), accesslist.HtpasswdFilename); rbErr != nil {
		extraErrs = append(extraErrs, fmt.Sprintf("remove htpasswd: %v", rbErr))
	}
	if htChanged {
		if hadHTAccess {
			if rbErr := WriteConfinedHtaccess(docRoot, ".htaccess", prevHTAccess); rbErr != nil {
				extraErrs = append(extraErrs, fmt.Sprintf("restore .htaccess: %v", rbErr))
			}
		} else if rbErr := removeConfinedFile(docRoot, ".htaccess"); rbErr != nil {
			extraErrs = append(extraErrs, fmt.Sprintf("remove .htaccess: %v", rbErr))
		}
	}
	if len(extraErrs) > 0 {
		return errors.New(strings.Join(extraErrs, "; "))
	}
	return nil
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

	if accesslist.HasEdgeAuth(*list) {
		if val, ok := olsconf.GetDirective(doc.Nodes, "allowOverride"); ok && isAllowOverrideDisabled(val) {
			return validationf("native edge auth requires allowOverride enabled in vhconf for site %s (got %q)", s.Name, val)
		}
	}
	realm, ac, err := accesslist.BuildOLSConfig(s.Name, *list)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrValidation, err)
	}
	if realm == nil && ac == nil {
		if accesslist.HasEdgeAuth(*list) {
			// Native Edge Auth enforces 401/429 in docRoot/.htaccess; do not inject deny ALL into vhconf.conf.
			return nil
		}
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

func isAllowOverrideDisabled(raw string) bool {
	v := strings.TrimSpace(raw)
	if v == "" || strings.EqualFold(v, "none") {
		return true
	}
	if n, err := strconv.ParseInt(v, 0, 64); err == nil {
		return n == 0
	}
	return false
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

func ensureConfFileAncestorWithin(baseReal, dir, confBase string) error {
	cur := dir
	for {
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			rrel, rerr := filepath.Rel(baseReal, realPath)
			if rerr != nil || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
				return validationf("hs256_secret_file directory %q escapes %s via symlink", dir, confBase)
			}
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("resolve hs256_secret_file dir %s: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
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

// ValidateEdgeJWTSecretFileForSite validates that an enabled hs256_file JWT secret path
// resides strictly inside an allowed outside-webroot secret root (<olsRoot>/conf or /etc/litehttpd)
// without symlink escape, matching C11 auth_open_confined_secret_file().
func ValidateEdgeJWTSecretFileForSite(olsRoot, docRoot string, list accesslist.AccessList) error {
	if !accesslist.HasEdgeAuth(list) || list.EdgeJWT == nil || !list.EdgeJWT.Enabled || list.EdgeJWT.Mode != accesslist.EdgeJWTModeHS256File {
		return nil
	}
	secretPath := strings.TrimSpace(list.EdgeJWT.HS256SecretFile)
	if err := accesslist.ValidateEdgeHS256SecretFile(secretPath); err != nil {
		return fmt.Errorf("%w: %w", ErrValidation, err)
	}
	cleanSecret := filepath.Clean(secretPath)
	confBase := filepath.Join(filepath.Clean(olsRoot), "conf")
	allowedBases := []string{confBase, "/etc/litehttpd"}
	matchedBase := ""
	for _, base := range allowedBases {
		rel, err := filepath.Rel(base, cleanSecret)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			matchedBase = base
			break
		}
	}
	if matchedBase == "" {
		return validationf("hs256_secret_file %q must reside strictly inside %s or /etc/litehttpd", secretPath, confBase)
	}
	if baseReal, berr := filepath.EvalSymlinks(matchedBase); berr == nil {
		if aerr := ensureConfFileAncestorWithin(baseReal, filepath.Dir(cleanSecret), matchedBase); aerr != nil {
			return aerr
		}
		if secReal, serr := filepath.EvalSymlinks(cleanSecret); serr == nil {
			srel, rerr := filepath.Rel(baseReal, secReal)
			if rerr != nil || srel == "." || srel == ".." || strings.HasPrefix(srel, ".."+string(os.PathSeparator)) || filepath.IsAbs(srel) {
				return validationf("hs256_secret_file %q escapes %s via symlink", secretPath, matchedBase)
			}
		} else if !errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("resolve hs256_secret_file %q: %w", secretPath, serr)
		}
	}
	if docRoot != "" {
		cleanDoc := filepath.Clean(docRoot)
		if drel, derr := filepath.Rel(cleanDoc, cleanSecret); derr == nil && (drel == "." || (drel != ".." && !strings.HasPrefix(drel, ".."+string(os.PathSeparator)))) {
			return validationf("hs256_secret_file %q must reside outside docRoot %s", secretPath, cleanDoc)
		}
	}
	return nil
}

func mergeEdgeAuthHtaccess(existing, block string) (string, error) {
	before, after, found, err := scanEdgeAuthMarkers(existing)
	if err != nil {
		return "", err
	}
	if !found {
		if block == "" {
			return existing, nil
		}
		if existing == "" {
			return block, nil
		}
		if strings.HasPrefix(existing, "\n") || strings.HasPrefix(existing, "\r\n") {
			return block + existing, nil
		}
		return block + "\n" + existing, nil
	}
	if block == "" {
		switch {
		case before == "" && after == "":
			return "", nil
		case before == "":
			return stripOneLeadingNewline(after), nil
		case after == "":
			if strings.HasSuffix(before, "\r\n\r\n") {
				return strings.TrimSuffix(before, "\r\n"), nil
			}
			if strings.HasSuffix(before, "\n\n") {
				return strings.TrimSuffix(before, "\n"), nil
			}
			return before, nil
		default:
			return before + stripOneLeadingNewline(after), nil
		}
	}
	var b strings.Builder
	b.WriteString(before)
	b.WriteString(block)
	b.WriteString(after)
	return b.String(), nil
}

func stripOneLeadingNewline(s string) string {
	if strings.HasPrefix(s, "\r\n") {
		return s[2:]
	}
	if strings.HasPrefix(s, "\n") {
		return s[1:]
	}
	return s
}

func scanEdgeAuthMarkers(src string) (before, after string, found bool, err error) {
	inBlock := false
	blockStart := -1
	offset := 0
	for offset < len(src) {
		nlRel := strings.IndexByte(src[offset:], '\n')
		lineEnd := len(src)
		nextOffset := len(src)
		if nlRel >= 0 {
			lineEnd = offset + nlRel
			nextOffset = lineEnd + 1
		}
		line := strings.TrimSuffix(src[offset:lineEnd], "\r")
		switch {
		case matchEdgeMarkerLine(line, accesslist.EdgeAuthBlockBegin):
			if inBlock {
				return "", "", false, errors.New("malformed edge auth block: nested begin marker")
			}
			if found {
				return "", "", false, errors.New("malformed edge auth block: duplicate managed block")
			}
			if nlRel < 0 {
				return "", "", false, errors.New("malformed edge auth block: unclosed begin marker")
			}
			inBlock = true
			blockStart = offset
		case matchEdgeMarkerLine(line, accesslist.EdgeAuthBlockEnd):
			if !inBlock {
				return "", "", false, errors.New("malformed edge auth block: stray end marker")
			}
			inBlock = false
			found = true
			before = src[:blockStart]
			after = src[nextOffset:]
		}
		offset = nextOffset
	}
	if inBlock {
		return "", "", false, errors.New("malformed edge auth block: unclosed begin marker")
	}
	return before, after, found, nil
}

func matchEdgeMarkerLine(line, marker string) bool {
	if !strings.HasPrefix(line, marker) {
		return false
	}
	return strings.TrimRight(line[len(marker):], " \t") == ""
}
