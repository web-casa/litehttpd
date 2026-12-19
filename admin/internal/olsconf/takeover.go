package olsconf

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	httpdBackupName      = "httpd_config.conf.pre-takeover"
	httpdMetaName        = "httpd_config.conf.pre-takeover.meta"
	httpdPreRevertName   = "httpd_config.conf.pre-revert"
	maxSentinelBytes     = 64 * 1024
	takeoverRollbackWait = 15 * time.Second
	portFreeTimeout      = 5 * time.Second
	portPollInterval     = 250 * time.Millisecond
)

type sentinelSnapshot struct {
	Exists bool
	Data   []byte
	Mode   os.FileMode
	UID    int
	GID    int
}

type takeoverMeta struct {
	EnableWebAdminExists bool        `json:"enable_webadmin_exists"`
	EnableWebAdminData   []byte      `json:"enable_webadmin_data,omitempty"`
	EnableWebAdminMode   os.FileMode `json:"enable_webadmin_mode,omitempty"`
	EnableWebAdminUID    int         `json:"enable_webadmin_uid,omitempty"`
	EnableWebAdminGID    int         `json:"enable_webadmin_gid,omitempty"`
	HasOrigOwnership     bool        `json:"has_orig_ownership,omitempty"`
	OrigMode             os.FileMode `json:"orig_mode,omitempty"`
	OrigUID              int         `json:"orig_uid,omitempty"`
	OrigGID              int         `json:"orig_gid,omitempty"`
}

// Package-level hooks allow deterministic unit testing without binding host :7080.
var (
	probeAdminHealth7080Fn = defaultProbeAdminHealth7080
	listenTCP7080Fn        = defaultListenTCP7080
)

// Takeover7080 disables OpenLiteSpeed's legacy WebAdmin listener cleanly by
// setting "disableWebAdmin 1" in httpd_config.conf (and removing any legacy
// admin/conf/enable_webadmin sentinel file after validation and reload succeed),
// preserving backups before editing, and verifying :7080 is free or already
// served by litehttpd-admin (or reverting when revert=true).
func Takeover7080(ctx context.Context, st *store.Store, runner *cli.Runner, olsRoot string, revert, checkPort bool) (string, error) {
	httpdConf := filepath.Join(olsRoot, "conf", "httpd_config.conf")
	enableFlag := filepath.Join(olsRoot, "admin", "conf", "enable_webadmin")
	backupPath := st.Path(httpdBackupName)

	var msg string
	err := st.LockFile(olsLockName, func() error {
		var opErr error
		if revert {
			msg, opErr = revertTakeover7080Locked(ctx, st, runner, httpdConf, enableFlag, backupPath)
			return opErr
		}
		msg, opErr = applyTakeover7080Locked(ctx, st, runner, httpdConf, enableFlag, backupPath, checkPort)
		return opErr
	})
	if err != nil {
		return "", err
	}
	return msg, nil
}

func applyTakeover7080Locked(ctx context.Context, st *store.Store, runner *cli.Runner, httpdConf, enableFlag, backupPath string, checkPort bool) (string, error) {
	orig, origInfo, err := store.ReadRegularBounded(httpdConf, MaxConfigBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "No OLS httpd_config.conf found; port 7080 takeover not required.", nil
		}
		return "", fmt.Errorf("read %s: %w", httpdConf, err)
	}
	sentinel, err := snapshotSentinel(enableFlag)
	if err != nil {
		return "", err
	}

	updated, changed, err := DisableWebAdmin(string(orig))
	if err != nil {
		return "", err
	}
	if !changed && !sentinel.Exists {
		return handleNoOpTakeover(ctx, checkPort)
	}

	origPerm, origUID, origGID := fileOwnership(origInfo, 0o640)
	if err := saveTakeoverState(st, backupPath, orig, origPerm, origUID, origGID, sentinel, changed); err != nil {
		return "", err
	}

	if changed {
		if err := store.AtomicWriteOwner(httpdConf, []byte(updated), origPerm, origUID, origGID); err != nil {
			return "", fmt.Errorf("update httpd_config.conf: %w", err)
		}
	}

	if err := validateAndReloadTakeover(ctx, runner, httpdConf, orig, origPerm, origUID, origGID, changed, enableFlag, sentinel); err != nil {
		return "", err
	}

	removedFlag := false
	if sentinel.Exists {
		removed, rerr := removeSentinel(enableFlag)
		if rerr != nil {
			rbErr := rollbackTakeover(ctx, runner, httpdConf, orig, origPerm, origUID, origGID, changed, enableFlag, sentinel, false, runner != nil)
			return "", formatWithRollback(fmt.Sprintf("remove %s: %v", enableFlag, rerr), rbErr)
		}
		removedFlag = removed
	}

	if checkPort {
		adminRunning, perr := verifyPort7080AfterTakeover(ctx)
		if perr != nil {
			rbErr := rollbackTakeover(ctx, runner, httpdConf, orig, origPerm, origUID, origGID, changed, enableFlag, sentinel, removedFlag, runner != nil)
			return "", formatWithRollback(perr.Error(), rbErr)
		}
		if adminRunning {
			return fmt.Sprintf("Backed up %s to %s, set disableWebAdmin 1, reloaded OLS, and verified litehttpd-admin is already running on :7080.", httpdConf, backupPath), nil
		}
		return fmt.Sprintf("Backed up %s to %s, set disableWebAdmin 1, reloaded OLS, and verified :7080 is free.", httpdConf, backupPath), nil
	}
	return fmt.Sprintf("Backed up %s to %s and set disableWebAdmin 1.", httpdConf, backupPath), nil
}

func validateAndReloadTakeover(
	ctx context.Context,
	runner *cli.Runner,
	httpdConf string,
	orig []byte,
	origPerm os.FileMode,
	origUID, origGID int,
	changed bool,
	enableFlag string,
	sentinel sentinelSnapshot,
) error {
	if runner == nil {
		return nil
	}
	testRes, err := runner.TestOLSConfig(ctx)
	if err != nil || !testRes.OK {
		rbErr := rollbackTakeover(ctx, runner, httpdConf, orig, origPerm, origUID, origGID, changed, enableFlag, sentinel, false, false)
		return formatWithRollback(formatConfigTestFailure(testRes, err), rbErr)
	}
	if _, err := runner.ReloadOLS(ctx); err != nil {
		rbErr := rollbackTakeover(ctx, runner, httpdConf, orig, origPerm, origUID, origGID, changed, enableFlag, sentinel, false, true)
		return formatWithRollback("reload OLS failed: "+err.Error(), rbErr)
	}
	return nil
}

func handleNoOpTakeover(ctx context.Context, checkPort bool) (string, error) {
	if !checkPort {
		return "OLS httpd_config.conf already sets disableWebAdmin 1; no changes applied.", nil
	}
	if probeAdminHealth7080Fn(ctx) {
		return "OLS httpd_config.conf already sets disableWebAdmin 1; litehttpd-admin is already running on :7080.", nil
	}
	ln, err := listenTCP7080Fn(ctx)
	if err != nil {
		return "", fmt.Errorf("OLS httpd_config.conf already sets disableWebAdmin 1, but port :7080 is still bound: %w", err)
	}
	_ = ln.Close() //nolint:errcheck // best-effort port probe listener close
	return "OLS httpd_config.conf already sets disableWebAdmin 1; verified :7080 is free.", nil
}

// DisableWebAdmin ensures exactly one top-level "disableWebAdmin 1" directive is
// present in httpd_config.conf, removing any duplicate occurrences.
func DisableWebAdmin(src string) (updated string, changed bool, err error) {
	doc, err := VerifyRoundTrip(src)
	if err != nil {
		return "", false, err
	}
	count := 0
	firstVal := ""
	for _, n := range doc.Nodes {
		if n.Kind == NodeDirective && strings.EqualFold(n.Key, "disableWebAdmin") {
			if count == 0 {
				firstVal = strings.TrimSpace(n.Value)
			}
			count++
		}
	}
	if count == 1 && firstVal == "1" {
		return src, false, nil
	}
	if count == 0 {
		if err := SetDirective(&doc.Nodes, "", "disableWebAdmin", "1"); err != nil {
			return "", false, err
		}
		return Render(doc), true, nil
	}
	kept := make([]*Node, 0, len(doc.Nodes)-count+1)
	seen := false
	for _, n := range doc.Nodes {
		if n.Kind == NodeDirective && strings.EqualFold(n.Key, "disableWebAdmin") {
			if seen {
				continue
			}
			seen = true
			nl := n.Newline
			if nl == "" {
				nl = "\n"
			}
			n.Value = "1"
			n.Raw = n.Indent + n.Key + computePadding(n.Key, n.Indent, n.Raw) + "1" + nl
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
	return Render(doc), true, nil
}

func revertTakeover7080Locked(ctx context.Context, st *store.Store, runner *cli.Runner, httpdConf, enableFlag, backupPath string) (string, error) {
	backupData, _, err := store.ReadRegularBounded(backupPath, MaxConfigBytes)
	if err != nil {
		return "", fmt.Errorf("read backup %s: %w", backupPath, err)
	}
	meta, err := loadTakeoverMeta(st)
	if err != nil {
		return "", fmt.Errorf("read takeover meta %s: %w", httpdMetaName, err)
	}

	curData, curInfo, curErr := store.ReadRegularBounded(httpdConf, MaxConfigBytes)
	curExists := curErr == nil
	if curErr != nil && !errors.Is(curErr, os.ErrNotExist) {
		return "", fmt.Errorf("read current %s: %w", httpdConf, curErr)
	}
	if curExists {
		if werr := store.AtomicWrite(st.Path(httpdPreRevertName), curData, 0o600); werr != nil {
			return "", fmt.Errorf("snapshot pre-revert backup: %w", werr)
		}
	}
	curSentinel, err := snapshotSentinel(enableFlag)
	if err != nil {
		return "", err
	}

	perm, uid, gid := os.FileMode(0o640), -1, -1
	if curExists {
		perm, uid, gid = fileOwnership(curInfo, 0o640)
	} else if meta.HasOrigOwnership {
		perm, uid, gid = meta.OrigMode, meta.OrigUID, meta.OrigGID
	}

	if err := store.AtomicWriteOwner(httpdConf, backupData, perm, uid, gid); err != nil {
		return "", fmt.Errorf("restore httpd_config.conf: %w", err)
	}
	if meta.EnableWebAdminExists {
		if err := restoreSentinel(enableFlag, sentinelFromMeta(meta)); err != nil {
			rbErr := rollbackRevert(ctx, runner, httpdConf, curData, curExists, perm, uid, gid, enableFlag, curSentinel, false)
			return "", formatWithRollback("restore enable_webadmin: "+err.Error(), rbErr)
		}
	}

	if runner != nil {
		testRes, err := runner.TestOLSConfig(ctx)
		if err != nil || !testRes.OK {
			rbErr := rollbackRevert(ctx, runner, httpdConf, curData, curExists, perm, uid, gid, enableFlag, curSentinel, false)
			return "", formatWithRollback("revert "+formatConfigTestFailure(testRes, err), rbErr)
		}
		if _, err := runner.ReloadOLS(ctx); err != nil {
			rbErr := rollbackRevert(ctx, runner, httpdConf, curData, curExists, perm, uid, gid, enableFlag, curSentinel, true)
			return "", formatWithRollback("reload OLS after revert failed: "+err.Error(), rbErr)
		}
	}
	if meta.EnableWebAdminExists {
		return "Reverted httpd_config.conf and enable_webadmin from pre-takeover backup and reloaded OLS.", nil
	}
	return "Reverted httpd_config.conf from pre-takeover backup and reloaded OLS.", nil
}

func saveTakeoverState(
	st *store.Store,
	backupPath string,
	orig []byte,
	origPerm os.FileMode,
	origUID, origGID int,
	sentinel sentinelSnapshot,
	refreshBackup bool,
) error {
	needBackup := refreshBackup
	if !needBackup {
		if _, lerr := os.Lstat(backupPath); errors.Is(lerr, os.ErrNotExist) {
			needBackup = true
		} else if lerr != nil {
			return fmt.Errorf("stat backup %s: %w", backupPath, lerr)
		}
	}
	if needBackup {
		if werr := store.AtomicWrite(backupPath, orig, 0o600); werr != nil {
			return fmt.Errorf("save backup %s: %w", backupPath, werr)
		}
	}
	meta := takeoverMeta{
		EnableWebAdminExists: sentinel.Exists,
		EnableWebAdminData:   sentinel.Data,
		EnableWebAdminMode:   sentinel.Mode,
		EnableWebAdminUID:    sentinel.UID,
		EnableWebAdminGID:    sentinel.GID,
		HasOrigOwnership:     true,
		OrigMode:             origPerm,
		OrigUID:              origUID,
		OrigGID:              origGID,
	}
	if err := st.WriteJSON(httpdMetaName, meta); err != nil {
		return fmt.Errorf("save takeover meta %s: %w", httpdMetaName, err)
	}
	return nil
}

func loadTakeoverMeta(st *store.Store) (takeoverMeta, error) {
	var meta takeoverMeta
	if err := st.ReadJSON(httpdMetaName, &meta); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return takeoverMeta{}, nil
		}
		return takeoverMeta{}, err
	}
	return meta, nil
}

func snapshotSentinel(path string) (sentinelSnapshot, error) {
	data, info, err := store.ReadRegularBounded(path, maxSentinelBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sentinelSnapshot{}, nil
		}
		return sentinelSnapshot{}, fmt.Errorf("read %s: %w", path, err)
	}
	perm, uid, gid := fileOwnership(info, 0o600)
	return sentinelSnapshot{
		Exists: true,
		Data:   data,
		Mode:   perm,
		UID:    uid,
		GID:    gid,
	}, nil
}

func sentinelFromMeta(meta takeoverMeta) sentinelSnapshot {
	mode := meta.EnableWebAdminMode
	if mode == 0 {
		mode = 0o600
	}
	return sentinelSnapshot{
		Exists: meta.EnableWebAdminExists,
		Data:   meta.EnableWebAdminData,
		Mode:   mode,
		UID:    meta.EnableWebAdminUID,
		GID:    meta.EnableWebAdminGID,
	}
}

func restoreSentinel(path string, snap sentinelSnapshot) error {
	if !snap.Exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if merr := os.MkdirAll(dir, 0o755); merr != nil { //nolint:gosec // G301: OLS admin conf dir must be traversable
			return merr
		}
	}
	mode := snap.Mode
	if mode == 0 {
		mode = 0o600
	}
	return store.AtomicWriteOwner(path, snap.Data, mode, snap.UID, snap.GID)
}

func removeSentinel(path string) (bool, error) {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func fileOwnership(info os.FileInfo, defaultPerm os.FileMode) (perm os.FileMode, uid, gid int) {
	perm = defaultPerm
	uid, gid = -1, -1
	if info == nil {
		return perm, uid, gid
	}
	perm = info.Mode().Perm()
	if sst, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(sst.Uid), int(sst.Gid)
	}
	return perm, uid, gid
}

func rollbackTakeover(
	ctx context.Context,
	runner *cli.Runner,
	httpdConf string,
	orig []byte,
	origPerm os.FileMode,
	origUID, origGID int,
	changed bool,
	enableFlag string,
	sentinel sentinelSnapshot,
	removedFlag bool,
	needReload bool,
) error {
	rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), takeoverRollbackWait)
	defer rbCancel()

	var errs []string
	if changed {
		if err := store.AtomicWriteOwner(httpdConf, orig, origPerm, origUID, origGID); err != nil {
			errs = append(errs, "restore httpd_config.conf: "+err.Error())
		}
	}
	if removedFlag {
		if err := restoreSentinel(enableFlag, sentinel); err != nil {
			errs = append(errs, "restore enable_webadmin: "+err.Error())
		}
	}
	if needReload && runner != nil {
		if _, err := runner.ReloadOLS(rbCtx); err != nil {
			errs = append(errs, "reload OLS: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func rollbackRevert(
	ctx context.Context,
	runner *cli.Runner,
	httpdConf string,
	curData []byte,
	curExists bool,
	perm os.FileMode,
	uid, gid int,
	enableFlag string,
	curSentinel sentinelSnapshot,
	needReload bool,
) error {
	rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), takeoverRollbackWait)
	defer rbCancel()

	var errs []string
	if curExists {
		if err := store.AtomicWriteOwner(httpdConf, curData, perm, uid, gid); err != nil {
			errs = append(errs, "restore pre-revert httpd_config.conf: "+err.Error())
		}
	} else {
		if err := removeConfined(httpdConf); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, "remove httpd_config.conf: "+err.Error())
		}
	}
	if err := restoreSentinel(enableFlag, curSentinel); err != nil {
		errs = append(errs, "restore pre-revert enable_webadmin: "+err.Error())
	}
	if needReload && runner != nil {
		if _, err := runner.ReloadOLS(rbCtx); err != nil {
			errs = append(errs, "reload OLS: "+err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func formatConfigTestFailure(res cli.ConfigTestResult, err error) string {
	if err != nil {
		return "openlitespeed -t failed: " + err.Error()
	}
	if len(res.Errors) > 0 {
		return "openlitespeed -t rejected config: " + strings.Join(res.Errors, "; ")
	}
	return fmt.Sprintf("openlitespeed -t rejected config (exit %d)", res.ExitCode)
}

func formatWithRollback(cause string, rbErr error) error {
	if rbErr != nil {
		return fmt.Errorf("%s; rollback ALSO failed: %w", cause, rbErr)
	}
	return fmt.Errorf("%s (rolled back)", cause)
}

func verifyPort7080AfterTakeover(ctx context.Context) (adminRunning bool, err error) {
	deadline := time.Now().Add(portFreeTimeout)
	for {
		if probeAdminHealth7080Fn(ctx) {
			return true, nil
		}
		ln, lerr := listenTCP7080Fn(ctx)
		if lerr == nil {
			_ = ln.Close() //nolint:errcheck // best-effort port probe listener close
			return false, nil
		}
		if time.Now().After(deadline) {
			return false, fmt.Errorf("port :7080 is still bound after reloading OLS: %w", lerr)
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(portPollInterval):
		}
	}
}

func defaultListenTCP7080(ctx context.Context) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", ":7080") //nolint:gosec // G102: intentionally probes wildcard :7080 availability
}

func defaultProbeAdminHealth7080(ctx context.Context) bool {
	pctx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout: 1 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, //nolint:gosec // G402: loopback-only self-signed litehttpd-admin health probe
			},
		},
	}
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, "https://127.0.0.1:7080/api/v1/health", http.NoBody)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var payload struct {
		OK bool `json:"ok"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&payload); err != nil {
		return false
	}
	return payload.OK
}
