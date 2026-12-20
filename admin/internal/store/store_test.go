package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestAtomicWriteSnapshotAndAudit(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Atomic JSON write + read.
	payload := map[string]string{"hello": "world"}
	if werr := st.WriteJSON("test.json", payload); werr != nil {
		t.Fatal(werr)
	}
	info, err := os.Stat(st.Path("test.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600, got %o", info.Mode().Perm())
	}
	var got map[string]string
	if rerr := st.ReadJSON("test.json", &got); rerr != nil || got["hello"] != "world" {
		t.Fatalf("unexpected read result: %v %v", got, rerr)
	}

	// Refuse symlink overwrite.
	link := filepath.Join(st.Dir(), "link.txt")
	if serr := os.Symlink(st.Path("test.json"), link); serr != nil {
		t.Fatal(serr)
	}
	if werr := AtomicWrite(link, []byte("x"), 0o600); werr == nil {
		t.Fatal("expected symlink overwrite refusal")
	}

	// Snapshot save/list/load integrity verification.
	meta, err := st.SaveSnapshot("/etc/fake.conf", []byte("httpdWorkers 2\n"), info, "unit")
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.ListSnapshots()
	if err != nil || len(list) != 1 || list[0].ID != meta.ID {
		t.Fatalf("unexpected snapshots: %v %v", list, err)
	}
	snap, err := st.LoadSnapshot(meta.ID)
	if err != nil || string(snap.Content) != "httpdWorkers 2\n" {
		t.Fatalf("snapshot load failed: %v %q", err, snap.Content)
	}
	if _, lerr := st.LoadSnapshot("../bad"); lerr == nil {
		t.Fatal("expected invalid snapshot ID rejection")
	}
	if derr := st.DeleteSnapshot("../bad"); derr == nil {
		t.Fatal("expected invalid snapshot ID rejection on delete")
	}
	delMeta, err := st.SaveSnapshot("/etc/temp.conf", []byte("temp\n"), info, "delete-me")
	if err != nil {
		t.Fatal(err)
	}
	if derr := st.DeleteSnapshot(delMeta.ID); derr != nil {
		t.Fatalf("DeleteSnapshot failed: %v", derr)
	}
	if _, lerr := st.LoadSnapshot(delMeta.ID); lerr == nil {
		t.Fatal("expected deleted snapshot to be missing")
	}
	if derr := st.DeleteSnapshot(delMeta.ID); derr != nil {
		t.Fatalf("expected idempotent DeleteSnapshot, got %v", derr)
	}

	// Audit log append & read newest-first.
	_ = st.AppendAudit(AuditEvent{Actor: "a", Action: "first", Result: "ok"})
	_ = st.AppendAudit(AuditEvent{Actor: "b", Action: "second", Result: "ok"})
	events, err := st.ReadAudit(10)
	if err != nil || len(events) != 2 || events[0].Action != "second" {
		t.Fatalf("unexpected audit events: %v %v", events, err)
	}

	// VerifyRegularNoHardlink and ReadRegularBounded edge cases.
	if _, verr := VerifyRegularNoHardlink(st.Path("test.json")); verr != nil {
		t.Fatalf("VerifyRegularNoHardlink failed on valid file: %v", verr)
	}
	if _, verr := VerifyRegularNoHardlink(link); verr == nil {
		t.Fatal("expected symlink rejection in VerifyRegularNoHardlink")
	}
	if _, _, rerr := ReadRegularBounded(st.Path("test.json"), 2); rerr == nil {
		t.Fatal("expected bounded read size rejection")
	}
	if _, _, rerr := ReadRegularBounded(st.Path("missing.json"), 1024); rerr == nil {
		t.Fatal("expected missing file error")
	}
	if _, aerr := st.ReadAudit(0); aerr != nil {
		t.Fatalf("ReadAudit(0) failed: %v", aerr)
	}
	if perr := AtomicWriteOwner(st.Path("owned.txt"), []byte("ok"), 0o600, -1, -1); perr != nil {
		t.Fatalf("AtomicWriteOwner failed: %v", perr)
	}
	// Non-matching snapshot ID files ignored by ListSnapshots.
	_ = AtomicWrite(filepath.Join(st.Dir(), "snapshots", "ignore.json"), []byte("{}"), 0o600)
	list2, lerr := st.ListSnapshots()
	if lerr != nil || len(list2) != 1 {
		t.Fatalf("expected 1 valid snapshot, got %+v err=%v", list2, lerr)
	}
	locked := false
	if ferr := st.LockFile("test.lock", func() error {
		locked = true
		return nil
	}); ferr != nil || !locked {
		t.Fatalf("LockFile failed: locked=%v err=%v", locked, ferr)
	}
}

func TestOpenReadOnlyDoesNotCreateDir(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	ro := OpenReadOnly(missingDir)
	if ro.Dir() != missingDir {
		t.Fatalf("unexpected Dir: %q", ro.Dir())
	}
	var dst map[string]any
	if err := ro.ReadJSON("sites.json", &dst); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("OpenReadOnly must not create directory %s (stat err=%v)", missingDir, err)
	}
}

func TestLockFileWithContext(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Nil context and invalid lock name rejected.
	if lerr := st.LockFileWithContext(nil, "ctx.lock", func() error { return nil }); lerr == nil { //nolint:staticcheck // intentional nil-context guard test
		t.Fatal("expected nil context rejected")
	}
	if lerr := st.LockFileWithContext(context.Background(), "..", func() error { return nil }); lerr == nil {
		t.Fatal("expected invalid lock name rejected")
	}

	// Pre-canceled context returns immediately without executing fn.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ran := false
	if lerr := st.LockFileWithContext(canceledCtx, "ctx.lock", func() error {
		ran = true
		return nil
	}); !errors.Is(lerr, context.Canceled) || ran {
		t.Fatalf("expected context.Canceled without running fn, got err=%v ran=%v", lerr, ran)
	}

	// Happy path acquires and releases lock.
	if lerr := st.LockFileWithContext(context.Background(), "ctx.lock", func() error {
		ran = true
		return nil
	}); lerr != nil || !ran {
		t.Fatalf("expected LockFileWithContext success, got err=%v ran=%v", lerr, ran)
	}

	// Contended lock times out instead of blocking indefinitely.
	holder, err := os.OpenFile(st.Path("ctx.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if ferr := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); ferr != nil {
		t.Fatal(ferr)
	}

	timeoutCtx, tcancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer tcancel()
	start := time.Now()
	ran = false
	err = st.LockFileWithContext(timeoutCtx, "ctx.lock", func() error {
		ran = true
		return nil
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || ran {
		t.Fatalf("expected context.DeadlineExceeded while lock held, got err=%v ran=%v", err, ran)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("LockFileWithContext blocked too long: %v", elapsed)
	}

	// Once released, LockFileWithContext succeeds promptly.
	if ferr := syscall.Flock(int(holder.Fd()), syscall.LOCK_UN); ferr != nil {
		t.Fatal(ferr)
	}
	if lerr := st.LockFileWithContext(context.Background(), "ctx.lock", func() error {
		ran = true
		return nil
	}); lerr != nil || !ran {
		t.Fatalf("expected LockFileWithContext to succeed after unlock, got err=%v ran=%v", lerr, ran)
	}
}
