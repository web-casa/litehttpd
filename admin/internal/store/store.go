// Package store provides zero-DB atomic JSON persistence, cross-process flock
// locking, bounded NDJSON audit logging, and OLS config snapshots.
package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	MaxAuditLogBytes = 10 * 1024 * 1024 // 10 MiB before rotation to .1
	MaxSnapshots     = 64
	MaxSnapshotBytes = 8 * 1024 * 1024
)

var (
	ErrNotFound  = errors.New("not found")
	ErrBadID     = errors.New("invalid identifier")
	snapshotIDRE = regexp.MustCompile(`^\d{8}T\d{6}Z-[a-f0-9]{8}$`)
)

// Store manages atomic JSON state files under a single private directory.
type Store struct {
	dir     string
	auditMu sync.Mutex
}

// New initializes state_dir and its subdirectories with restrictive permissions.
func New(stateDir string) (*Store, error) {
	if !filepath.IsAbs(stateDir) {
		return nil, fmt.Errorf("state dir must be absolute: %s", stateDir)
	}
	for _, sub := range []struct {
		path string
		mode os.FileMode
	}{
		{stateDir, 0o700},
		{filepath.Join(stateDir, "snapshots"), 0o700},
		{filepath.Join(stateDir, "tls"), 0o700},
		{filepath.Join(stateDir, "acme"), 0o700},
		{filepath.Join(stateDir, "acme", "certs"), 0o700},
	} {
		if err := os.MkdirAll(sub.path, sub.mode); err != nil {
			return nil, fmt.Errorf("create dir %s: %w", sub.path, err)
		}
		if err := os.Chmod(sub.path, sub.mode); err != nil {
			return nil, fmt.Errorf("chmod dir %s: %w", sub.path, err)
		}
	}
	return &Store{dir: stateDir}, nil
}

// OpenReadOnly returns a Store handle pointing at stateDir without creating
// directories or modifying permissions.
func OpenReadOnly(stateDir string) *Store {
	return &Store{dir: stateDir}
}

// Dir returns the store root directory.
func (s *Store) Dir() string {
	return s.dir
}

// Path joins a relative file name beneath the store root.
func (s *Store) Path(name string) string {
	return filepath.Join(s.dir, name)
}

func (s *Store) openLockFile(name string) (*os.File, string, error) {
	clean := filepath.Base(name)
	if clean == "" || clean == "." || clean == ".." {
		return nil, "", fmt.Errorf("invalid lock name %q", name)
	}
	lockPath := filepath.Join(s.dir, clean)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("open lock %s: %w", lockPath, err)
	}
	return f, lockPath, nil
}

// LockFile acquires an exclusive cross-process advisory flock on state_dir/<name>
// and invokes fn while holding it.
func (s *Store) LockFile(name string, fn func() error) error {
	f, lockPath, err := s.openLockFile(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("flock %s: %w", lockPath, err)
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // best-effort unlock on deferred close
	}()
	return fn()
}

// LockFileWithContext acquires an exclusive cross-process advisory flock on
// state_dir/<name> using non-blocking LOCK_EX|LOCK_NB with bounded backoff polling
// and aborts promptly when ctx is canceled or times out.
func (s *Store) LockFileWithContext(ctx context.Context, name string, fn func() error) error {
	if ctx == nil {
		return errors.New("lock context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, lockPath, err := s.openLockFile(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close

	const (
		initialBackoff = 5 * time.Millisecond
		maxBackoff     = 50 * time.Millisecond
	)
	backoff := initialBackoff
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("flock %s: %w", lockPath, err)
		}
		if cerr := ctx.Err(); cerr != nil {
			return fmt.Errorf("flock %s: %w", lockPath, cerr)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("flock %s: %w", lockPath, ctx.Err())
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
	defer func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // best-effort unlock on deferred close
	}()
	return fn()
}

// VerifyRegularNoHardlink ensures an existing file is regular and has link count 1.
func VerifyRegularNoHardlink(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%s: unable to inspect stat metadata", path)
	}
	if st.Nlink != 1 {
		return nil, fmt.Errorf("%s has unexpected link count %d", path, st.Nlink)
	}
	return info, nil
}

// AtomicWrite writes data to path via same-dir temp file -> fsync -> rename -> dir fsync.
func AtomicWrite(path string, data []byte, perm os.FileMode) error {
	if existing, err := os.Lstat(path); err == nil {
		if !existing.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %s", path)
		}
		if st, ok := existing.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return fmt.Errorf("refusing to overwrite multi-linked file %s (nlink=%d)", path, st.Nlink)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:errcheck // best-effort temp cleanup
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("chmod temp %s: %w", tmpPath, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("write temp %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("sync temp %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false
	return syncDir(dir)
}

// AtomicWriteOwner writes data to path with explicit ownership and mode restoration.
func AtomicWriteOwner(path string, data []byte, perm os.FileMode, uid, gid int) error {
	if existing, err := os.Lstat(path); err == nil {
		if !existing.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %s", path)
		}
		if st, ok := existing.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return fmt.Errorf("refusing to overwrite multi-linked file %s (nlink=%d)", path, st.Nlink)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}

	dir := filepath.Dir(path)
	base := filepath.Base(path)
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath) //nolint:errcheck // best-effort temp cleanup
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("write temp %s: %w", tmpPath, err)
	}
	if uid >= 0 && gid >= 0 && os.Geteuid() == 0 {
		if err := tmp.Chown(uid, gid); err != nil {
			_ = tmp.Close() //nolint:errcheck // best-effort close on error path
			return fmt.Errorf("chown temp %s: %w", tmpPath, err)
		}
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("chmod temp %s: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close() //nolint:errcheck // best-effort close on error path
		return fmt.Errorf("sync temp %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false
	return syncDir(dir)
}

func syncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %s for sync: %w", dir, err)
	}
	defer func() { _ = df.Close() }() //nolint:errcheck // best-effort dir handle close
	if err := df.Sync(); err != nil {
		return fmt.Errorf("sync dir %s: %w", dir, err)
	}
	return nil
}

// ReadRegularBounded reads a regular file using O_NOFOLLOW up to maxBytes.
// Retries briefly if a concurrent atomic rename unlinks the just-opened inode (Nlink == 0),
// while strictly rejecting hardlinks (Nlink > 1) and non-regular files.
func ReadRegularBounded(path string, maxBytes int64) (data []byte, info os.FileInfo, err error) {
	const maxUnlinkRetries = 3
	for attempt := 0; attempt <= maxUnlinkRetries; attempt++ {
		data, info, err = readRegularBoundedOnce(path, maxBytes)
		if err == nil {
			return data, info, nil
		}
		if !errors.Is(err, errConcurrentUnlink) || attempt == maxUnlinkRetries {
			return nil, nil, err
		}
	}
	return nil, nil, err
}

var errConcurrentUnlink = errors.New("concurrently unlinked during read")

func readRegularBoundedOnce(path string, maxBytes int64) (data []byte, info os.FileInfo, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	info, err = f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		if st.Nlink == 0 {
			return nil, nil, fmt.Errorf("%s has unexpected link count 0: %w", path, errConcurrentUnlink)
		}
		return nil, nil, fmt.Errorf("%s has unexpected link count %d", path, st.Nlink)
	}
	if info.Size() > maxBytes {
		return nil, nil, fmt.Errorf("%s exceeds max size %d", path, maxBytes)
	}
	data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("%s grew beyond max size %d", path, maxBytes)
	}
	return data, info, nil
}

// WriteJSON atomically writes v as formatted JSON (0600) under state_dir.
func (s *Store) WriteJSON(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", name, err)
	}
	data = append(data, '\n')
	return AtomicWrite(s.Path(name), data, 0o600)
}

// ReadJSON reads and decodes state_dir/<name> into dst.
func (s *Store) ReadJSON(name string, dst any) error {
	data, _, err := ReadRegularBounded(s.Path(name), 4*1024*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("decode %s: %w", name, err)
	}
	return nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// AuditEvent is a structured entry written to audit.ndjson.
type AuditEvent struct {
	Timestamp string `json:"ts"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target,omitempty"`
	Result    string `json:"result"`
	RemoteIP  string `json:"remote_ip,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// AppendAudit appends one JSON line to audit.ndjson (0600), rotating at MaxAuditLogBytes.
func (s *Store) AppendAudit(ev AuditEvent) error {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	logPath := s.Path("audit.ndjson")
	if info, lerr := os.Lstat(logPath); lerr == nil && info.Size()+int64(len(line)) > MaxAuditLogBytes {
		_ = os.Rename(logPath, logPath+".1") //nolint:errcheck // best-effort audit log rotation
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// ReadAudit returns up to limit most recent audit events (newest first).
func (s *Store) ReadAudit(limit int) ([]AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	data, _, err := ReadRegularBounded(s.Path("audit.ndjson"), MaxAuditLogBytes+4096)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []AuditEvent{}, nil
		}
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	events := make([]AuditEvent, 0, min(limit, len(lines)))
	for i := len(lines) - 1; i >= 0 && len(events) < limit; i-- {
		raw := strings.TrimSpace(lines[i])
		if raw == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(raw), &ev); err == nil {
			events = append(events, ev)
		}
	}
	return events, nil
}

// SnapshotMeta stores immutable metadata for a backed-up OLS config file.
type SnapshotMeta struct {
	ID         string      `json:"id"`
	CreatedAt  string      `json:"created_at"`
	TargetPath string      `json:"target_path"`
	SHA256     string      `json:"sha256"`
	UID        uint32      `json:"uid"`
	GID        uint32      `json:"gid"`
	Mode       os.FileMode `json:"mode"`
	Size       int         `json:"size"`
	Note       string      `json:"note,omitempty"`
}

// Snapshot holds both metadata and exact file bytes.
type Snapshot struct {
	Meta    SnapshotMeta
	Content []byte
}

// SaveSnapshot stores content and ownership metadata under state_dir/snapshots/.
func (s *Store) SaveSnapshot(targetPath string, content []byte, info os.FileInfo, note string) (SnapshotMeta, error) {
	var randBytes [4]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return SnapshotMeta{}, err
	}
	now := time.Now().UTC()
	id := now.Format("20060102T150405Z") + "-" + hex.EncodeToString(randBytes[:])

	var uid, gid uint32
	mode := os.FileMode(0o644)
	if info != nil {
		mode = info.Mode().Perm()
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid = st.Uid
			gid = st.Gid
		}
	}
	meta := SnapshotMeta{
		ID:         id,
		CreatedAt:  now.Format(time.RFC3339),
		TargetPath: targetPath,
		SHA256:     SHA256Hex(content),
		UID:        uid,
		GID:        gid,
		Mode:       mode,
		Size:       len(content),
		Note:       note,
	}
	snapDir := filepath.Join(s.dir, "snapshots")
	if err := AtomicWrite(filepath.Join(snapDir, id+".conf"), content, 0o600); err != nil {
		return SnapshotMeta{}, err
	}
	metaJSON, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return SnapshotMeta{}, err
	}
	if err := AtomicWrite(filepath.Join(snapDir, id+".json"), append(metaJSON, '\n'), 0o600); err != nil {
		return SnapshotMeta{}, err
	}
	s.pruneSnapshots()
	return meta, nil
}

// ListSnapshots returns snapshot metadata sorted newest first.
func (s *Store) ListSnapshots() ([]SnapshotMeta, error) {
	snapDir := filepath.Join(s.dir, "snapshots")
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		return nil, err
	}
	metas := make([]SnapshotMeta, 0)
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		id := strings.TrimSuffix(name, ".json")
		if !snapshotIDRE.MatchString(id) {
			continue
		}
		data, _, err := ReadRegularBounded(filepath.Join(snapDir, name), 64*1024)
		if err != nil {
			continue
		}
		var m SnapshotMeta
		if err := json.Unmarshal(data, &m); err == nil {
			metas = append(metas, m)
		}
	}
	sort.Slice(metas, func(i, j int) bool {
		return metas[i].ID > metas[j].ID
	})
	return metas, nil
}

// LoadSnapshot loads snapshot metadata and verifies the content SHA-256 digest.
func (s *Store) LoadSnapshot(id string) (Snapshot, error) {
	if !snapshotIDRE.MatchString(id) {
		return Snapshot{}, ErrBadID
	}
	snapDir := filepath.Join(s.dir, "snapshots")
	metaBytes, _, err := ReadRegularBounded(filepath.Join(snapDir, id+".json"), 64*1024)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{}, ErrNotFound
		}
		return Snapshot{}, err
	}
	var meta SnapshotMeta
	if uerr := json.Unmarshal(metaBytes, &meta); uerr != nil {
		return Snapshot{}, uerr
	}
	content, _, err := ReadRegularBounded(filepath.Join(snapDir, id+".conf"), MaxSnapshotBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Snapshot{}, ErrNotFound
		}
		return Snapshot{}, err
	}
	if SHA256Hex(content) != meta.SHA256 {
		return Snapshot{}, fmt.Errorf("snapshot %s checksum mismatch", id)
	}
	return Snapshot{Meta: meta, Content: content}, nil
}

// DeleteSnapshot removes a snapshot's metadata and content files strictly inside state_dir/snapshots/.
func (s *Store) DeleteSnapshot(id string) error {
	if !snapshotIDRE.MatchString(id) {
		return ErrBadID
	}
	snapDir := filepath.Join(s.dir, "snapshots")
	root, err := os.OpenRoot(snapDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close
	var errs []error
	for _, name := range []string{id + ".conf", id + ".json"} {
		if rerr := root.Remove(name); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			errs = append(errs, rerr)
		}
	}
	return errors.Join(errs...)
}

func (s *Store) pruneSnapshots() {
	metas, err := s.ListSnapshots()
	if err != nil || len(metas) <= MaxSnapshots {
		return
	}
	snapDir := filepath.Join(s.dir, "snapshots")
	for _, old := range metas[MaxSnapshots:] {
		_ = os.Remove(filepath.Join(snapDir, old.ID+".conf")) //nolint:errcheck // best-effort snapshot pruning
		_ = os.Remove(filepath.Join(snapDir, old.ID+".json")) //nolint:errcheck // best-effort snapshot pruning
	}
}
