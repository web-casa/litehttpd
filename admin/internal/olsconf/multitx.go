package olsconf

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	multiSnapSubdir      = "snapshots/multi"
	multiTxJournalFile   = "olsconf_tx_journal.json"
	maxMultiSnaps        = 64
	maxMultiFiles        = 32
	maxMultiBytes        = 64 * 1024 * 1024
	multiSnapMetaReserve = 256 * 1024

	txStateStaging    = "staging"
	txStateCommitting = "committing"
	txStateVerifying  = "verifying"
	txStateDone       = "done"
)

var multiSnapIDRE = regexp.MustCompile(`^\d{8}T\d{6}Z-[a-f0-9]{8}$`)

// FileChange describes one atomic file mutation inside a MultiApplyRequest.
type FileChange struct {
	Path           string      `json:"path"`
	Content        []byte      `json:"content,omitempty"`
	Perm           os.FileMode `json:"perm,omitempty"`
	Delete         bool        `json:"delete,omitempty"`
	ExpectedSHA256 string      `json:"expected_sha256,omitempty"`
	MustNotExist   bool        `json:"must_not_exist,omitempty"`
	UID            int         `json:"uid,omitempty"`
	GID            int         `json:"gid,omitempty"`
	HasOwnership   bool        `json:"has_ownership,omitempty"`
}

// CheckStep records one validation or operational stage inside a multi-file transaction.
type CheckStep struct {
	Name    string `json:"name"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

// MultiApplyRequest describes a multi-file atomic OLS config transaction.
type MultiApplyRequest struct {
	Changes           []FileChange `json:"changes"`
	Note              string       `json:"note,omitempty"`
	StrictAudit       bool         `json:"strict_audit,omitempty"`
	SkipReload        bool         `json:"skip_reload,omitempty"`
	IsRollback        bool         `json:"is_rollback,omitempty"`
	ExtraAllowedRoots []string     `json:"-"`
}

// MultiApplyResult summarizes the outcome of Transaction.ApplyMulti.
type MultiApplyResult struct {
	SnapshotID string      `json:"snapshot_id,omitempty"`
	Files      []string    `json:"files"`
	CheckSteps []CheckStep `json:"check_steps"`
	Reloaded   bool        `json:"reloaded"`
	RolledBack bool        `json:"rolled_back"`
	Warnings   []string    `json:"warnings,omitempty"`
	Error      string      `json:"error,omitempty"`
}

// MultiSnapshotMeta summarizes a stored multi-file snapshot bundle.
type MultiSnapshotMeta struct {
	ID        string   `json:"id"`
	CreatedAt string   `json:"created_at"`
	Note      string   `json:"note,omitempty"`
	Files     []string `json:"files"`
}

// MultiSnapshotFile describes one file captured in a multi-file snapshot bundle.
type MultiSnapshotFile struct {
	Path    string      `json:"path"`
	Existed bool        `json:"existed"`
	Content []byte      `json:"content,omitempty"`
	SHA256  string      `json:"sha256,omitempty"`
	Perm    os.FileMode `json:"perm"`
	UID     int         `json:"uid"`
	GID     int         `json:"gid"`
}

// MultiSnapshotBundle holds metadata and full file contents of a multi-file snapshot.
type MultiSnapshotBundle struct {
	Meta  MultiSnapshotMeta   `json:"meta"`
	Files []MultiSnapshotFile `json:"files"`
}

// MultiTxJournal records persistent crash-recovery state for an ApplyMulti transaction.
type MultiTxJournal struct {
	TxID       string   `json:"tx_id"`
	SnapshotID string   `json:"snapshot_id"`
	State      string   `json:"state"` // staging | committing | verifying | done
	Files      []string `json:"files"`
	UpdatedAt  string   `json:"updated_at"`
}

// RecoveryReport summarizes the outcome of Transaction.RecoverPendingMultiTx.
type RecoveryReport struct {
	Recovered  bool     `json:"recovered"`
	TxID       string   `json:"tx_id,omitempty"`
	SnapshotID string   `json:"snapshot_id,omitempty"`
	PrevState  string   `json:"prev_state,omitempty"`
	Files      []string `json:"files,omitempty"`
	Blocked    bool     `json:"blocked"`
	Error      string   `json:"error,omitempty"`
}

type confinedTarget struct {
	change  FileChange
	rootDir string
	relPath string
}

type stagedMultiFile struct {
	root   *os.Root
	rel    string
	tmpRel string
	snap   MultiSnapshotFile
}

// ApplyMulti atomically snapshots, validates, writes, tests, reloads, and probes
// multiple OLS configuration files as a single rollbackable transaction.
// Listener health probing is strictly decoupled from upstream proxy/extprocessor backends.
func (t *Transaction) ApplyMulti(ctx context.Context, req MultiApplyRequest) (MultiApplyResult, error) {
	res := MultiApplyResult{
		Files:      make([]string, 0, len(req.Changes)),
		CheckSteps: []CheckStep{},
	}
	roots, err := t.allowedRootsWithExtra(req.ExtraAllowedRoots)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	targets, err := validateMultiChanges(req.Changes, roots)
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	for _, tg := range targets {
		res.Files = append(res.Files, tg.change.Path)
	}

	err = t.Store.LockFile(olsLockName, func() error {
		if t.IsRecoveryBlocked() {
			return ErrRecoveryBlocked
		}
		return t.applyMultiLocked(ctx, req, targets, &res)
	})
	if err != nil {
		res.Error = err.Error()
	}
	return res, err
}

// RollbackMulti restores every file captured in a multi-file snapshot bundle.
// Roots returned by ExtraRootsProvider are scoped solely to this rollback call
// without widening AllowedRoots for normal writes.
func (t *Transaction) RollbackMulti(ctx context.Context, snapshotID string) (MultiApplyResult, error) {
	return t.RollbackMultiWithExtraRoots(ctx, snapshotID, t.extraRootsFromProvider())
}

// RollbackMultiWithExtraRoots restores every file captured in a multi-file snapshot
// bundle, scoping extraRoots strictly to this single rollback call without widening
// t.AllowedRoots.
func (t *Transaction) RollbackMultiWithExtraRoots(ctx context.Context, snapshotID string, extraRoots []string) (MultiApplyResult, error) {
	bundle, err := t.LoadMultiSnapshotWithExtraRoots(snapshotID, extraRoots)
	if err != nil {
		return MultiApplyResult{Error: err.Error()}, err
	}
	changes := make([]FileChange, 0, len(bundle.Files))
	for _, f := range bundle.Files {
		if !f.Existed {
			changes = append(changes, FileChange{Path: f.Path, Delete: true})
			continue
		}
		changes = append(changes, FileChange{
			Path:         f.Path,
			Content:      f.Content,
			Perm:         f.Perm,
			UID:          f.UID,
			GID:          f.GID,
			HasOwnership: f.UID >= 0 && f.GID >= 0,
		})
	}
	return t.ApplyMulti(ctx, MultiApplyRequest{
		Changes:           changes,
		Note:              "rollback multi snapshot " + snapshotID,
		SkipReload:        t.SkipReload,
		IsRollback:        true,
		ExtraAllowedRoots: extraRoots,
	})
}

// ListMultiSnapshots lists stored multi-file snapshot bundles sorted newest first.
func (t *Transaction) ListMultiSnapshots() ([]MultiSnapshotMeta, error) {
	dir := filepath.Join(t.Store.Dir(), multiSnapSubdir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []MultiSnapshotMeta{}, nil
		}
		return nil, err
	}
	metas := make([]MultiSnapshotMeta, 0)
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !multiSnapIDRE.MatchString(id) {
			continue
		}
		data, _, rerr := store.ReadRegularBounded(filepath.Join(dir, name), maxMultiBytes)
		if rerr != nil {
			continue
		}
		var b MultiSnapshotBundle
		if json.Unmarshal(data, &b) == nil {
			metas = append(metas, b.Meta)
		}
	}
	sort.Slice(metas, func(i, j int) bool { return metas[i].ID > metas[j].ID })
	return metas, nil
}

func base64EncodedSize(rawLen int64) int64 {
	if rawLen <= 0 {
		return 0
	}
	return ((rawLen + 2) / 3) * 4
}

func validateMultiChanges(in []FileChange, roots []string) ([]confinedTarget, error) {
	if len(in) == 0 {
		return nil, errors.New("at least one file change is required")
	}
	if len(in) > maxMultiFiles {
		return nil, fmt.Errorf("too many files in multi-file transaction: %d (max %d)", len(in), maxMultiFiles)
	}
	seen := make(map[string]bool, len(in))
	out := make([]confinedTarget, len(in))
	var totalEncoded int64
	for i, ch := range in {
		if ch.Delete && ch.MustNotExist {
			return nil, fmt.Errorf("file %s cannot specify both delete and must_not_exist", ch.Path)
		}
		rootDir, relPath, err := resolveConfinedTarget(ch.Path, roots)
		if err != nil {
			return nil, err
		}
		clean := filepath.Clean(ch.Path)
		if seen[clean] {
			return nil, fmt.Errorf("duplicate path in multi-file transaction: %q", clean)
		}
		if !ch.Delete {
			if len(ch.Content) > MaxConfigBytes {
				return nil, fmt.Errorf("file %s exceeds max size %d", clean, MaxConfigBytes)
			}
			totalEncoded += base64EncodedSize(int64(len(ch.Content)))
			if totalEncoded+multiSnapMetaReserve > maxMultiBytes {
				return nil, fmt.Errorf("multi-file transaction exceeds max encoded snapshot size %d", maxMultiBytes)
			}
		}
		seen[clean] = true
		ch.Path = clean
		out[i] = confinedTarget{
			change:  ch,
			rootDir: rootDir,
			relPath: relPath,
		}
	}
	return out, nil
}

func (t *Transaction) applyMultiLocked(ctx context.Context, req MultiApplyRequest, targets []confinedTarget, res *MultiApplyResult) error {
	// Step 1: verify lossless CST round-trip on all non-delete .conf files (skipped on rollback).
	if req.IsRollback {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "roundtrip", OK: true, Message: "skipped (rollback)"})
	} else {
		for _, tg := range targets {
			ch := tg.change
			if ch.Delete || !strings.HasSuffix(strings.ToLower(ch.Path), ".conf") {
				continue
			}
			if _, err := VerifyRoundTrip(string(ch.Content)); err != nil {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "roundtrip", OK: false, Message: fmt.Sprintf("%s: %v", ch.Path, err)})
				return fmt.Errorf("round-trip failed for %s: %w", ch.Path, err)
			}
		}
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "roundtrip", OK: true})
	}

	// Step 2: inside lock, check ETag/absence preconditions and snapshot every target file via os.OpenRoot.
	snaps, err := captureAndCheckMultiSnapshots(targets)
	if err != nil {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "snapshot", OK: false, Message: err.Error()})
		return err
	}
	snapID, err := t.saveMultiSnapshot(snaps, req.Note)
	if err != nil {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "snapshot", OK: false, Message: err.Error()})
		return err
	}
	res.SnapshotID = snapID
	res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "snapshot", OK: true, Message: snapID})

	txID, err := newMultiID()
	if err != nil {
		t.cleanupMultiSnapshot(res)
		return fmt.Errorf("generate multi-tx id: %w", err)
	}
	if jerr := t.writeMultiTxJournal(txID, snapID, txStateStaging, res.Files); jerr != nil {
		t.cleanupMultiSnapshot(res)
		return fmt.Errorf("write tx journal staging: %w", jerr)
	}

	changes := make([]FileChange, len(targets))
	for i, tg := range targets {
		changes[i] = tg.change
	}

	// Step 3: optional litehttpd-audit on staged .conf copies.
	if err := t.auditMultiChanges(ctx, changes, req.StrictAudit, res); err != nil {
		if jerr := t.writeMultiTxJournal(txID, snapID, txStateDone, res.Files); jerr != nil {
			t.txRecoveryBlocked.Store(true)
			return fmt.Errorf("%w (also failed to finalize tx journal: %w)", err, jerr)
		}
		t.cleanupMultiSnapshot(res)
		return err
	}

	errLogOffset := fileSize(t.ErrorLog)

	// Step 4: stage and Sync() all temp files, persist committing journal, then execute rename/delete.
	applied, werr := installMultiTargets(targets, snaps, req.IsRollback, func() error {
		return t.writeMultiTxJournal(txID, snapID, txStateCommitting, res.Files)
	})
	if werr != nil {
		var rbErr error
		if len(applied) > 0 {
			rbErr = rollbackMultiFiles(ctx, nil, applied, targets, false)
		}
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "write", OK: false, Message: werr.Error()})
		return t.finishMultiWriteError(txID, snapID, res, werr, rbErr, len(applied) > 0)
	}
	res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "write", OK: true, Message: fmt.Sprintf("%d file(s)", len(targets))})

	if jerr := t.writeMultiTxJournal(txID, snapID, txStateVerifying, res.Files); jerr != nil {
		rbErr := rollbackMultiFiles(ctx, nil, applied, targets, false)
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "write", OK: false, Message: jerr.Error()})
		return t.finishMultiWriteError(txID, snapID, res, fmt.Errorf("write tx journal verifying: %w", jerr), rbErr, true)
	}

	// Step 5: openlitespeed -t (tolerating [WARN]-only exit 1).
	if !t.SkipTest && t.CLI != nil {
		testRes, terr := t.CLI.TestOLSConfig(ctx)
		if len(testRes.Warnings) > 0 {
			res.Warnings = append(res.Warnings, testRes.Warnings...)
		}
		if terr != nil || !testRes.OK {
			msg := formatConfigTestFailure(testRes, terr)
			res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "config_test", OK: false, Message: msg})
			rbErr := rollbackMultiFiles(ctx, t.CLI, applied, targets, false)
			return t.finishMultiRollback(txID, snapID, res, msg, rbErr)
		}
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "config_test", OK: true})
	} else {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "config_test", OK: true, Message: "skipped"})
	}

	// Step 6: reload + listener-only health probe (decoupled from upstream backends).
	if !req.SkipReload && t.CLI != nil {
		if _, rerr := t.CLI.ReloadOLS(ctx); rerr != nil {
			res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "reload", OK: false, Message: rerr.Error()})
			rbErr := rollbackMultiFiles(ctx, t.CLI, applied, targets, true)
			return t.finishMultiRollback(txID, snapID, res, "lswsctrl reload failed: "+rerr.Error(), rbErr)
		}
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "reload", OK: true})
		res.Reloaded = true

		if perr := t.probeMultiHealth(ctx, errLogOffset, changes); perr != nil {
			res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "health_probe", OK: false, Message: perr.Error()})
			res.Reloaded = false
			rbErr := rollbackMultiFiles(ctx, t.CLI, applied, targets, true)
			return t.finishMultiRollback(txID, snapID, res, "post-reload health probe failed: "+perr.Error(), rbErr)
		}
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "health_probe", OK: true})
	} else {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "reload", OK: true, Message: "skipped"})
	}

	if jerr := t.writeMultiTxJournal(txID, snapID, txStateDone, res.Files); jerr != nil {
		t.txRecoveryBlocked.Store(true)
		return fmt.Errorf("config applied and verified, but failed to finalize tx journal: %w", jerr)
	}
	if t.MetricsSHM != "" {
		_, _ = shm.BumpPolicyEpoch(t.MetricsSHM) //nolint:errcheck // best-effort CL9 epoch bump
	}
	return nil
}

func (t *Transaction) auditMultiChanges(ctx context.Context, changes []FileChange, strict bool, res *MultiApplyResult) error {
	if t.CLI == nil {
		res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: true, Message: "skipped"})
		return nil
	}
	for _, ch := range changes {
		if ch.Delete || !strings.HasSuffix(strings.ToLower(ch.Path), ".conf") {
			continue
		}
		tmpDir, err := os.MkdirTemp(t.Store.Dir(), "audit-multi-*")
		if err != nil {
			res.Warnings = append(res.Warnings, "audit temp dir failed: "+err.Error())
			if strict {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: err.Error()})
				return fmt.Errorf("%w: %w", ErrAuditBlocked, err)
			}
			continue
		}
		root, rerr := os.OpenRoot(tmpDir)
		if rerr != nil {
			_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp cleanup
			res.Warnings = append(res.Warnings, "audit open root failed: "+rerr.Error())
			if strict {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: rerr.Error()})
				return fmt.Errorf("%w: %w", ErrAuditBlocked, rerr)
			}
			continue
		}
		base := filepath.Base(ch.Path)
		f, oerr := root.OpenFile(base, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if oerr != nil {
			_ = root.Close()         //nolint:errcheck // best-effort close
			_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp cleanup
			if strict {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: oerr.Error()})
				return fmt.Errorf("%w: %w", ErrAuditBlocked, oerr)
			}
			res.Warnings = append(res.Warnings, "audit stage failed: "+oerr.Error())
			continue
		}
		_, werr := f.Write(ch.Content)
		cerr := f.Close()
		_ = root.Close() //nolint:errcheck // best-effort close
		if werr != nil || cerr != nil {
			_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp cleanup
			cause := werr
			if cause == nil {
				cause = cerr
			}
			if strict {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: cause.Error()})
				return fmt.Errorf("%w: %w", ErrAuditBlocked, cause)
			}
			res.Warnings = append(res.Warnings, "audit write failed: "+cause.Error())
			continue
		}
		rep, aerr := t.CLI.AuditOLSConfig(ctx, filepath.Join(tmpDir, base), "")
		_ = os.RemoveAll(tmpDir) //nolint:errcheck // best-effort temp cleanup
		if aerr != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("audit %s: %v", base, aerr))
			if strict {
				res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: aerr.Error()})
				return fmt.Errorf("%w: %w", ErrAuditBlocked, aerr)
			}
			continue
		}
		if strict && (rep.ErrorCount() > 0 || rep.Summary.StrictFailed) {
			msg := fmt.Sprintf("%s: %d audit error(s)", base, rep.ErrorCount())
			res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: false, Message: msg})
			return fmt.Errorf("%w: %s", ErrAuditBlocked, msg)
		}
	}
	res.CheckSteps = append(res.CheckSteps, CheckStep{Name: "audit", OK: true})
	return nil
}

func captureAndCheckMultiSnapshots(targets []confinedTarget) ([]MultiSnapshotFile, error) {
	snaps := make([]MultiSnapshotFile, len(targets))
	roots := make(map[string]*os.Root)
	defer func() {
		for _, r := range roots {
			_ = r.Close() //nolint:errcheck // best-effort root close
		}
	}()

	var totalEncoded int64
	for i, tg := range targets {
		ch := tg.change
		root, ok := roots[tg.rootDir]
		if !ok {
			var oerr error
			root, oerr = os.OpenRoot(tg.rootDir)
			if oerr != nil {
				if errors.Is(oerr, os.ErrNotExist) {
					if ch.ExpectedSHA256 != "" {
						return nil, fmt.Errorf("%w: %s does not exist (expected %s)", ErrETagConflict, ch.Path, ch.ExpectedSHA256)
					}
					snaps[i] = MultiSnapshotFile{Path: ch.Path, Existed: false, Perm: 0o644, UID: -1, GID: -1}
					continue
				}
				return nil, fmt.Errorf("open root %s: %w", tg.rootDir, oerr)
			}
			roots[tg.rootDir] = root
		}

		data, info, err := readRegularBoundedOpenRoot(root, tg.relPath, MaxConfigBytes)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if ch.ExpectedSHA256 != "" {
					return nil, fmt.Errorf("%w: %s does not exist (expected %s)", ErrETagConflict, ch.Path, ch.ExpectedSHA256)
				}
				snaps[i] = MultiSnapshotFile{Path: ch.Path, Existed: false, Perm: 0o644, UID: -1, GID: -1}
				continue
			}
			return nil, fmt.Errorf("snapshot %s: %w", ch.Path, err)
		}
		gotSHA := store.SHA256Hex(data)
		if ch.MustNotExist {
			return nil, fmt.Errorf("%w: %s already exists", ErrETagConflict, ch.Path)
		}
		if ch.ExpectedSHA256 != "" && gotSHA != ch.ExpectedSHA256 {
			return nil, fmt.Errorf("%w: %s expected %s, got %s", ErrETagConflict, ch.Path, ch.ExpectedSHA256, gotSHA)
		}
		totalEncoded += base64EncodedSize(int64(len(data)))
		if totalEncoded+multiSnapMetaReserve > maxMultiBytes {
			return nil, fmt.Errorf("snapshot bundle exceeds max encoded size %d", maxMultiBytes)
		}
		perm, uid, gid := fileOwnership(info, 0o644)
		snaps[i] = MultiSnapshotFile{
			Path:    ch.Path,
			Existed: true,
			Content: data,
			SHA256:  gotSHA,
			Perm:    perm,
			UID:     uid,
			GID:     gid,
		}
	}
	return snaps, nil
}

func installMultiTargets(targets []confinedTarget, snaps []MultiSnapshotFile, isRollback bool, beforeCommit func() error) (applied []MultiSnapshotFile, err error) {
	roots := make(map[string]*os.Root)
	defer func() {
		for _, r := range roots {
			_ = r.Close() //nolint:errcheck // best-effort root close
		}
	}()
	getRoot := func(dir string) (*os.Root, error) {
		if r, ok := roots[dir]; ok {
			return r, nil
		}
		r, oerr := os.OpenRoot(dir)
		if oerr != nil {
			return nil, oerr
		}
		roots[dir] = r
		return r, nil
	}

	staged := make([]stagedMultiFile, 0, len(targets))
	cleanupStaged := func(fromIdx int) {
		for i := fromIdx; i < len(staged); i++ {
			_ = staged[i].root.Remove(staged[i].tmpRel) //nolint:errcheck // best-effort staged temp cleanup
		}
	}

	// Phase A: create parent directories, write, chown, chmod, Sync(), and Close() ALL temp files.
	for i, tg := range targets {
		ch := tg.change
		if ch.Delete {
			continue
		}
		dirRel := filepath.Dir(tg.relPath)
		root, rerr := getRoot(tg.rootDir)
		if rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				if merr := os.MkdirAll(tg.rootDir, 0o755); merr != nil { //nolint:gosec // G301: OLS config roots must be traversable
					cleanupStaged(0)
					return nil, fmt.Errorf("create root dir %s: %w", tg.rootDir, merr)
				}
				root, rerr = getRoot(tg.rootDir)
			}
			if rerr != nil {
				cleanupStaged(0)
				return nil, fmt.Errorf("open root %s: %w", tg.rootDir, rerr)
			}
		}
		if dirRel != "." {
			if merr := root.MkdirAll(dirRel, 0o755); merr != nil {
				cleanupStaged(0)
				return nil, fmt.Errorf("create parent dir %s: %w", filepath.Dir(ch.Path), merr)
			}
		}
		perm, uid, gid := resolveWriteOwnership(ch, snaps[i])
		tmpRel, serr := stageTempInRoot(root, tg.relPath, ch.Content, perm, uid, gid, isRollback)
		if serr != nil {
			cleanupStaged(0)
			return nil, fmt.Errorf("stage %s: %w", ch.Path, serr)
		}
		staged = append(staged, stagedMultiFile{
			root:   root,
			rel:    tg.relPath,
			tmpRel: tmpRel,
			snap:   snaps[i],
		})
	}

	if beforeCommit != nil {
		if berr := beforeCommit(); berr != nil {
			cleanupStaged(0)
			return nil, fmt.Errorf("persist committing journal: %w", berr)
		}
	}

	// Phase B: rename all staged temp files, then execute deletions, then fsync touched dirs.
	type dirKey struct {
		root *os.Root
		dir  string
	}
	dirsToSync := make(map[dirKey]bool)
	applied = make([]MultiSnapshotFile, 0, len(targets))

	for idx, sf := range staged {
		if rerr := sf.root.Rename(sf.tmpRel, sf.rel); rerr != nil {
			cleanupStaged(idx)
			return applied, fmt.Errorf("rename %s: %w", sf.snap.Path, rerr)
		}
		applied = append(applied, sf.snap)
		dirsToSync[dirKey{root: sf.root, dir: filepath.Dir(sf.rel)}] = true
	}

	for i, tg := range targets {
		if !tg.change.Delete || !snaps[i].Existed {
			continue
		}
		root, rerr := getRoot(tg.rootDir)
		if rerr != nil {
			return applied, fmt.Errorf("open root %s for delete: %w", tg.rootDir, rerr)
		}
		if derr := root.Remove(tg.relPath); derr != nil && !errors.Is(derr, os.ErrNotExist) {
			return applied, fmt.Errorf("delete %s: %w", tg.change.Path, derr)
		}
		applied = append(applied, snaps[i])
		dirsToSync[dirKey{root: root, dir: filepath.Dir(tg.relPath)}] = true
	}

	for dk := range dirsToSync {
		if serr := syncDirInRoot(dk.root, dk.dir); serr != nil {
			return applied, serr
		}
	}
	return applied, nil
}

func resolveWriteOwnership(ch FileChange, snap MultiSnapshotFile) (perm os.FileMode, uid, gid int) {
	perm = ch.Perm
	if perm == 0 {
		perm = snap.Perm
	}
	if perm == 0 {
		perm = 0o644
	}
	if ch.HasOwnership {
		return perm, ch.UID, ch.GID
	}
	return perm, snap.UID, snap.GID
}

func rollbackMultiFiles(ctx context.Context, runner interface {
	ReloadOLS(context.Context) (string, error)
}, applied []MultiSnapshotFile, targets []confinedTarget, needReload bool) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), takeoverRollbackWait)
	defer cancel()

	byPath := make(map[string]confinedTarget, len(targets))
	for _, tg := range targets {
		byPath[tg.change.Path] = tg
	}

	var errs []string
	for i := len(applied) - 1; i >= 0; i-- {
		s := applied[i]
		tg, ok := byPath[s.Path]
		rootDir, relPath := filepath.Dir(s.Path), filepath.Base(s.Path)
		if ok {
			rootDir, relPath = tg.rootDir, tg.relPath
		}
		if !s.Existed {
			if rerr := removeInRoot(rootDir, relPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", s.Path, rerr))
			}
			continue
		}
		if _, werr := atomicWriteInRoot(rootDir, relPath, s.Content, s.Perm, s.UID, s.GID, true); werr != nil {
			errs = append(errs, fmt.Sprintf("restore %s: %v", s.Path, werr))
		}
	}
	if needReload && runner != nil {
		if _, rerr := runner.ReloadOLS(rbCtx); rerr != nil {
			errs = append(errs, "reload after rollback: "+rerr.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (t *Transaction) finishMultiWriteError(txID, snapID string, res *MultiApplyResult, cause, rbErr error, touched bool) error {
	if !touched {
		res.RolledBack = false
		if jerr := t.writeMultiTxJournal(txID, snapID, txStateDone, res.Files); jerr != nil {
			t.txRecoveryBlocked.Store(true)
			return fmt.Errorf("%w (also failed to finalize tx journal: %w)", cause, jerr)
		}
		t.cleanupMultiSnapshot(res)
		return cause
	}
	if rbErr != nil {
		res.RolledBack = false
		t.txRecoveryBlocked.Store(true)
		return fmt.Errorf("%w; rollback FAILED: %w", cause, rbErr)
	}
	res.RolledBack = true
	if jerr := t.writeMultiTxJournal(txID, snapID, txStateDone, res.Files); jerr != nil {
		t.txRecoveryBlocked.Store(true)
		return fmt.Errorf("%w (rolled back, but failed to finalize tx journal: %w)", cause, jerr)
	}
	t.cleanupMultiSnapshot(res)
	return cause
}

func (t *Transaction) finishMultiRollback(txID, snapID string, res *MultiApplyResult, cause string, rbErr error) error {
	if rbErr != nil {
		res.RolledBack = false
		t.txRecoveryBlocked.Store(true)
		return fmt.Errorf("%s; rollback FAILED: %w", cause, rbErr)
	}
	res.RolledBack = true
	if jerr := t.writeMultiTxJournal(txID, snapID, txStateDone, res.Files); jerr != nil {
		t.txRecoveryBlocked.Store(true)
		return fmt.Errorf("%s (rolled back, but failed to finalize tx journal: %w)", cause, jerr)
	}
	t.cleanupMultiSnapshot(res)
	return fmt.Errorf("%s (rolled back)", cause)
}

func newMultiID() (string, error) {
	var randBytes [4]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", err
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(randBytes[:]), nil
}

func (t *Transaction) writeMultiTxJournal(txID, snapID, state string, files []string) error {
	j := MultiTxJournal{
		TxID:       txID,
		SnapshotID: snapID,
		State:      state,
		Files:      append([]string(nil), files...),
		UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	return t.Store.WriteJSON(multiTxJournalFile, j)
}

// RecoverPendingMultiTx inspects olsconf_tx_journal.json on startup under olsconf.lock.
// Any transaction left in "committing" or "verifying" is rolled back from its snapshot
// bundle and marked "done". If recovery fails, writes are blocked fail-closed until
// a subsequent RecoverPendingMultiTx succeeds.
func (t *Transaction) RecoverPendingMultiTx() (RecoveryReport, error) {
	var rep RecoveryReport
	err := t.Store.LockFile(olsLockName, func() error {
		var j MultiTxJournal
		rerr := t.Store.ReadJSON(multiTxJournalFile, &j)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				t.txRecoveryBlocked.Store(false)
				return nil
			}
			t.txRecoveryBlocked.Store(true)
			rep.Blocked = true
			rep.Error = rerr.Error()
			return fmt.Errorf("read multi-tx journal: %w", rerr)
		}

		rep.TxID = j.TxID
		rep.SnapshotID = j.SnapshotID
		rep.PrevState = j.State
		rep.Files = append([]string(nil), j.Files...)

		switch j.State {
		case txStateDone:
			t.txRecoveryBlocked.Store(false)
			return nil
		case txStateStaging:
			if werr := t.writeMultiTxJournal(j.TxID, j.SnapshotID, txStateDone, j.Files); werr != nil {
				t.txRecoveryBlocked.Store(true)
				rep.Blocked = true
				rep.Error = werr.Error()
				return fmt.Errorf("finalize staging multi-tx journal: %w", werr)
			}
			res := MultiApplyResult{SnapshotID: j.SnapshotID}
			t.cleanupMultiSnapshot(&res)
			t.txRecoveryBlocked.Store(false)
			rep.Recovered = true
			return nil
		case txStateCommitting, txStateVerifying:
			return t.recoverCommittedOrVerifyingLocked(j, &rep)
		default:
			err := fmt.Errorf("unknown multi-tx journal state %q", j.State)
			t.txRecoveryBlocked.Store(true)
			rep.Blocked = true
			rep.Error = err.Error()
			return err
		}
	})
	return rep, err
}

func (t *Transaction) recoverCommittedOrVerifyingLocked(j MultiTxJournal, rep *RecoveryReport) error {
	extra := t.extraRootsFromProvider()
	roots, err := t.allowedRootsWithExtra(extra)
	if err != nil {
		t.txRecoveryBlocked.Store(true)
		rep.Blocked = true
		rep.Error = err.Error()
		return err
	}
	bundle, err := t.LoadMultiSnapshotWithExtraRoots(j.SnapshotID, extra)
	if err != nil {
		t.txRecoveryBlocked.Store(true)
		rep.Blocked = true
		rep.Error = err.Error()
		return fmt.Errorf("recover multi-tx %s load snapshot %s: %w", j.TxID, j.SnapshotID, err)
	}
	targets := make([]confinedTarget, len(bundle.Files))
	for i, f := range bundle.Files {
		rootDir, relPath, rerr := resolveConfinedTarget(f.Path, roots)
		if rerr != nil {
			t.txRecoveryBlocked.Store(true)
			rep.Blocked = true
			rep.Error = rerr.Error()
			return rerr
		}
		targets[i] = confinedTarget{
			change:  FileChange{Path: f.Path},
			rootDir: rootDir,
			relPath: relPath,
		}
	}
	needReload := t.CLI != nil && !t.SkipReload
	if rbErr := rollbackMultiFiles(context.Background(), t.CLI, bundle.Files, targets, needReload); rbErr != nil {
		t.txRecoveryBlocked.Store(true)
		rep.Blocked = true
		rep.Error = rbErr.Error()
		return fmt.Errorf("recover multi-tx %s rollback failed: %w", j.TxID, rbErr)
	}
	if werr := t.writeMultiTxJournal(j.TxID, j.SnapshotID, txStateDone, j.Files); werr != nil {
		t.txRecoveryBlocked.Store(true)
		rep.Blocked = true
		rep.Error = werr.Error()
		return fmt.Errorf("recover multi-tx %s finalize journal failed: %w", j.TxID, werr)
	}
	res := MultiApplyResult{SnapshotID: j.SnapshotID}
	t.cleanupMultiSnapshot(&res)
	t.txRecoveryBlocked.Store(false)
	rep.Recovered = true
	return nil
}

func (t *Transaction) probeMultiHealth(ctx context.Context, errLogOffset int64, changes []FileChange) error {
	if t.ProbeFn != nil {
		return t.ProbeFn(ctx)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(350 * time.Millisecond):
	}
	if line := findFreshError(t.ErrorLog, errLogOffset); line != "" {
		return fmt.Errorf("fresh OLS error log entry: %s", line)
	}
	pc := shm.NewProcCollector()
	if !pc.Collect().OLSRunning {
		return errors.New("OLS master process not alive after reload")
	}
	httpdSrc := t.httpdConfigForProbe(changes)
	if httpdSrc == "" {
		return nil
	}
	// Only probe OLS listener sockets — NEVER proxy/extprocessor/websocket backends.
	if doc, perr := Parse(httpdSrc); perr == nil {
		for _, li := range doc.ListListeners() {
			addr := listenerLoopbackAddr(li.Address)
			if addr == "" {
				continue
			}
			if derr := probeLocalPort(addr); derr != nil {
				return fmt.Errorf("listener %s (%s) loopback probe failed: %w", li.Name, addr, derr)
			}
		}
	}
	return nil
}

func (t *Transaction) httpdConfigForProbe(changes []FileChange) string {
	for _, ch := range changes {
		if !ch.Delete && strings.EqualFold(filepath.Base(ch.Path), "httpd_config.conf") {
			return string(ch.Content)
		}
	}
	if t.OLSRoot != "" {
		if data, _, err := readRegularBoundedRoot(filepath.Join(filepath.Clean(t.OLSRoot), "conf"), "httpd_config.conf", MaxConfigBytes); err == nil {
			return string(data)
		}
	}
	return ""
}

func (t *Transaction) saveMultiSnapshot(files []MultiSnapshotFile, note string) (string, error) {
	if len(files) > maxMultiFiles {
		return "", fmt.Errorf("too many files in multi snapshot: %d (max %d)", len(files), maxMultiFiles)
	}
	now := time.Now().UTC()
	id, err := newMultiID()
	if err != nil {
		return "", err
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	bundle := MultiSnapshotBundle{
		Meta: MultiSnapshotMeta{
			ID:        id,
			CreatedAt: now.Format(time.RFC3339),
			Note:      note,
			Files:     paths,
		},
		Files: files,
	}
	data, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", err
	}
	if len(data)+1 > maxMultiBytes {
		return "", fmt.Errorf("multi snapshot exceeds max size %d bytes (%d)", maxMultiBytes, len(data)+1)
	}
	dir := filepath.Join(t.Store.Dir(), multiSnapSubdir)
	if merr := os.MkdirAll(dir, 0o700); merr != nil {
		return "", merr
	}
	if werr := store.AtomicWrite(filepath.Join(dir, id+".json"), append(data, '\n'), 0o600); werr != nil {
		return "", werr
	}
	t.pruneMultiSnapshots(dir)
	return id, nil
}

// LoadMultiSnapshot loads and verifies a multi-file snapshot bundle by ID,
// enforcing allowed-root confinement (including validated ExtraRootsProvider
// roots for managed site docRoots), duplicate rejection, and SHA-256 checksums.
func (t *Transaction) LoadMultiSnapshot(id string) (MultiSnapshotBundle, error) {
	return t.LoadMultiSnapshotWithExtraRoots(id, t.extraRootsFromProvider())
}

// LoadMultiSnapshotWithExtraRoots is like LoadMultiSnapshot, scoping extraRoots
// strictly to this single validation call without widening t.AllowedRoots.
func (t *Transaction) LoadMultiSnapshotWithExtraRoots(id string, extraRoots []string) (MultiSnapshotBundle, error) {
	if !multiSnapIDRE.MatchString(id) {
		return MultiSnapshotBundle{}, store.ErrBadID
	}
	roots, err := t.allowedRootsWithExtra(extraRoots)
	if err != nil {
		return MultiSnapshotBundle{}, err
	}
	path := filepath.Join(t.Store.Dir(), multiSnapSubdir, id+".json")
	data, _, err := store.ReadRegularBounded(path, maxMultiBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MultiSnapshotBundle{}, store.ErrNotFound
		}
		return MultiSnapshotBundle{}, err
	}
	var b MultiSnapshotBundle
	if uerr := json.Unmarshal(data, &b); uerr != nil {
		return MultiSnapshotBundle{}, uerr
	}
	if len(b.Files) == 0 || len(b.Files) > maxMultiFiles {
		return MultiSnapshotBundle{}, fmt.Errorf("multi snapshot %s has invalid file count %d", id, len(b.Files))
	}
	seen := make(map[string]bool, len(b.Files))
	for i := range b.Files {
		f := &b.Files[i]
		if _, _, rerr := resolveConfinedTarget(f.Path, roots); rerr != nil {
			return MultiSnapshotBundle{}, fmt.Errorf("multi snapshot %s rejected path %s: %w", id, f.Path, rerr)
		}
		clean := filepath.Clean(f.Path)
		if seen[clean] {
			return MultiSnapshotBundle{}, fmt.Errorf("multi snapshot %s contains duplicate path %s", id, clean)
		}
		seen[clean] = true
		f.Path = clean
		if f.Existed && store.SHA256Hex(f.Content) != f.SHA256 {
			return MultiSnapshotBundle{}, fmt.Errorf("multi snapshot %s checksum mismatch on %s", id, f.Path)
		}
	}
	return b, nil
}

func (t *Transaction) cleanupMultiSnapshot(res *MultiApplyResult) {
	if res.SnapshotID == "" {
		return
	}
	id := res.SnapshotID
	if !multiSnapIDRE.MatchString(id) {
		return
	}
	dir := filepath.Join(t.Store.Dir(), multiSnapSubdir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	_ = root.Remove(id + ".json")       //nolint:errcheck // best-effort cleanup
	res.SnapshotID = ""
}

func (t *Transaction) pruneMultiSnapshots(dir string) {
	metas, err := t.ListMultiSnapshots()
	if err != nil || len(metas) <= maxMultiSnaps {
		return
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	for _, old := range metas[maxMultiSnaps:] {
		if multiSnapIDRE.MatchString(old.ID) {
			_ = root.Remove(old.ID + ".json") //nolint:errcheck // best-effort pruning
		}
	}
}
