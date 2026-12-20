package secrets

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

type testEnvelope struct {
	KeyVersion int      `json:"key_version"`
	Records    []Record `json:"records"`
}

func newTestBox(t *testing.T, aadPrefix string) (*store.Store, *SealedStore) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	box, err := New(Config{
		Store:       st,
		KeyFile:     "alerts.key",
		NextKeyFile: "alerts.key.next",
		KeyLockFile: "alerts_key.lock",
		EncFile:     "alerts.enc.json",
		EncLockFile: "alerts.lock",
		AADPrefix:   aadPrefix,
	})
	if err != nil {
		t.Fatal(err)
	}
	return st, box
}

func readTestEnv(st *store.Store) (env testEnvelope, exists bool, err error) {
	err = st.ReadJSON("alerts.enc.json", &env)
	if errors.Is(err, store.ErrNotFound) {
		return testEnvelope{KeyVersion: 1, Records: []Record{}}, false, nil
	}
	if err != nil {
		return testEnvelope{}, true, err
	}
	if env.Records == nil {
		env.Records = []Record{}
	}
	return env, true, nil
}

func TestConfigValidationAndAADSeparation(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{KeyFile: "a", NextKeyFile: "b", KeyLockFile: "c", EncFile: "d", EncLockFile: "e"}); err == nil {
		t.Fatal("expected nil store rejected")
	}
	if _, err := New(Config{Store: st, KeyFile: "../evil.key", NextKeyFile: "b", KeyLockFile: "c", EncFile: "d", EncLockFile: "e"}); err == nil {
		t.Fatal("expected path traversal key_file rejected")
	}
	if got := string(FormatAAD("", "dp_1", "cloudflare")); got != "v1:4:dp_1:10:cloudflare" {
		t.Fatalf("unexpected default AAD format: %q", got)
	}
	if got := string(FormatAAD("alert:", "ch_1", "smtp")); got != "alert:v1:4:ch_1:4:smtp" {
		t.Fatalf("unexpected prefixed AAD format: %q", got)
	}
}

func TestSealedStoreEmptyMissingCorruptAndTamperRejection(t *testing.T) {
	st, box := newTestBox(t, "alert:")

	// Empty store recovery is a no-op.
	if err := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, rerr := readTestEnv(st)
		return env.Records, exists, rerr
	}); err != nil {
		t.Fatalf("RecoverPendingRotation on empty store failed: %v", err)
	}

	// Create key + record.
	var rec Record
	err := box.WithLocks(func() error {
		env, exists, rerr := readTestEnv(st)
		if rerr != nil {
			return rerr
		}
		keyBytes, kerr := box.LoadOrCreateKeyLocked(exists, env.Records)
		if kerr != nil {
			return kerr
		}
		nonce, ct, eerr := box.Encrypt(keyBytes, "ch_1", "webhook", []byte(`{"url":"https://example.com/hook"}`))
		if eerr != nil {
			return eerr
		}
		rec = Record{ID: "ch_1", Type: "webhook", KeyVersion: 1, Nonce: nonce, Ciphertext: ct}
		env.Records = append(env.Records, rec)
		return st.WriteJSON("alerts.enc.json", env)
	})
	if err != nil {
		t.Fatalf("initial seal failed: %v", err)
	}

	keyPath := st.Path("alerts.key")
	origKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Round-trip decrypt works.
	plain, err := box.Decrypt(origKey, rec)
	if err != nil || string(plain) != `{"url":"https://example.com/hook"}` {
		t.Fatalf("decrypt failed: %q err=%v", plain, err)
	}

	// AAD tampering (changed ID, Type, or domain prefix) must fail authentication.
	tamperedID := rec
	tamperedID.ID = "ch_2"
	if _, derr := box.Decrypt(origKey, tamperedID); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered ID, got %v", derr)
	}
	tamperedType := rec
	tamperedType.Type = "slack"
	if _, derr := box.Decrypt(origKey, tamperedType); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered Type, got %v", derr)
	}
	if _, derr := Open(origKey, FormatAAD("", rec.ID, rec.Type), rec.Nonce, rec.Ciphertext); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed across domain AAD prefix mismatch, got %v", derr)
	}

	// Corrupt ciphertext / nonce rejected.
	ctBytes, _ := base64.StdEncoding.DecodeString(rec.Ciphertext)
	ctBytes[0] ^= 0xff
	badCT := rec
	badCT.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	if _, derr := box.Decrypt(origKey, badCT); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on corrupted ciphertext, got %v", derr)
	}
	badNonce := rec
	badNonce.Nonce = "not-valid-base64!"
	if _, derr := box.Decrypt(origKey, badNonce); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on invalid nonce, got %v", derr)
	}
	badEnc := rec
	badEnc.Ciphertext = "***"
	if _, derr := box.Decrypt(origKey, badEnc); !errors.Is(derr, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on invalid ciphertext base64, got %v", derr)
	}

	// Missing key while enc file exists -> ErrKeyMissing fail-closed (never regenerated).
	if rerr := os.Remove(keyPath); rerr != nil {
		t.Fatal(rerr)
	}
	err = box.WithLocks(func() error {
		env, exists, rerr := readTestEnv(st)
		if rerr != nil {
			return rerr
		}
		_, kerr := box.LoadOrCreateKeyLocked(exists, env.Records)
		return kerr
	})
	if !errors.Is(err, ErrKeyMissing) {
		t.Fatalf("expected ErrKeyMissing, got %v", err)
	}
	if _, serr := os.Stat(keyPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("missing key must not be regenerated when enc file exists")
	}

	// Unsafe mode (0644) -> ErrKeyCorrupt.
	if werr := store.AtomicWrite(keyPath, origKey, 0o644); werr != nil {
		t.Fatal(werr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, err := readTestEnv(st)
		return env.Records, exists, err
	}); !errors.Is(rerr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt for 0644 key, got %v", rerr)
	}

	// Wrong length -> ErrKeyCorrupt.
	if werr := store.AtomicWrite(keyPath, []byte("short"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, _, eerr := box.Encrypt([]byte("short"), "a", "b", []byte("x")); !errors.Is(eerr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt from Encrypt with short key, got %v", eerr)
	}
	if _, derr := box.Decrypt([]byte("short"), rec); !errors.Is(derr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt from Decrypt with short key, got %v", derr)
	}

	// Hardlink on key file -> ErrKeyCorrupt.
	if werr := store.AtomicWrite(keyPath, origKey, 0o600); werr != nil {
		t.Fatal(werr)
	}
	hl := st.Path("alerts.key.hardlink")
	if lerr := os.Link(keyPath, hl); lerr != nil {
		t.Fatal(lerr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, err := readTestEnv(st)
		return env.Records, exists, err
	}); !errors.Is(rerr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt for hard-linked key, got %v", rerr)
	}
	_ = os.Remove(hl)

	// Symlink on next key file -> ErrKeyCorrupt.
	nextPath := st.Path("alerts.key.next")
	if serr := os.Symlink(keyPath, nextPath); serr != nil {
		t.Fatal(serr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, err := readTestEnv(st)
		return env.Records, exists, err
	}); !errors.Is(rerr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt for symlinked next key, got %v", rerr)
	}
	_ = os.Remove(nextPath)
}

func TestSealedStoreRotateKeyAndCrashRecovery(t *testing.T) {
	st, box := newTestBox(t, "alert:")

	var plainOrig = []byte(`{"token":"bot-secret-123"}`)
	if err := box.WithLocks(func() error {
		keyBytes, kerr := box.LoadOrCreateKeyLocked(false, nil)
		if kerr != nil {
			return kerr
		}
		nonce, ct, eerr := box.Encrypt(keyBytes, "tg_1", "telegram", plainOrig)
		if eerr != nil {
			return eerr
		}
		return st.WriteJSON("alerts.enc.json", testEnvelope{
			KeyVersion: 1,
			Records:    []Record{{ID: "tg_1", Type: "telegram", KeyVersion: 1, Nonce: nonce, Ciphertext: ct}},
		})
	}); err != nil {
		t.Fatal(err)
	}

	keyPath := st.Path("alerts.key")
	nextPath := st.Path("alerts.key.next")
	keyV1, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Full happy-path rotation: v1 -> v2.
	if rerr := box.RotateKey(
		func() (int, []Record, bool, error) {
			env, exists, re := readTestEnv(st)
			return env.KeyVersion, env.Records, exists, re
		},
		func(newVer int, rotated []Record) error {
			return st.WriteJSON("alerts.enc.json", testEnvelope{KeyVersion: newVer, Records: rotated})
		},
	); rerr != nil {
		t.Fatalf("RotateKey failed: %v", rerr)
	}
	keyV2, _ := os.ReadFile(keyPath)
	if bytes.Equal(keyV1, keyV2) {
		t.Fatal("expected rotated key bytes to differ from v1")
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected alerts.key.next cleaned up after RotateKey")
	}
	envV2, _, _ := readTestEnv(st)
	if envV2.KeyVersion != 2 || envV2.Records[0].KeyVersion != 2 {
		t.Fatalf("expected key_version=2, got %+v", envV2)
	}
	if got, derr := box.Decrypt(keyV2, envV2.Records[0]); derr != nil || !bytes.Equal(got, plainOrig) {
		t.Fatalf("decrypt after rotation failed: %q err=%v", got, derr)
	}

	// Failure in Step 2 (writeFn error) MUST retain nextKey so recovery stays safe
	// if writeFn replaced alerts.enc.json before returning a post-rename error.
	writeErr := errors.New("simulated disk full")
	err = box.RotateKey(
		func() (int, []Record, bool, error) {
			env, exists, rerr := readTestEnv(st)
			return env.KeyVersion, env.Records, exists, rerr
		},
		func(_ int, _ []Record) error {
			return writeErr
		},
	)
	if !errors.Is(err, writeErr) {
		t.Fatalf("expected writeErr, got %v", err)
	}
	if _, serr := os.Stat(nextPath); serr != nil {
		t.Fatalf("expected alerts.key.next retained after step 2 failure, got %v", serr)
	}
	if cur, _ := os.ReadFile(keyPath); !bytes.Equal(cur, keyV2) {
		t.Fatal("expected alerts.key unchanged after step 2 failure")
	}
	// Recovering when encFile is still decryptable by keyV2 cleans up orphaned nextKey.
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); rerr != nil {
		t.Fatalf("recovery after pre-rename write failure failed: %v", rerr)
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected orphan alerts.key.next cleaned up after recovery")
	}

	// Simulated post-rename syncDir error: writeFn persists rotated encFile and then fails.
	// Retaining nextKey allows RecoverPendingRotation to promote the new key without data loss.
	syncErr := errors.New("simulated post-rename syncDir failure")
	err = box.RotateKey(
		func() (int, []Record, bool, error) {
			env, exists, rerr := readTestEnv(st)
			return env.KeyVersion, env.Records, exists, rerr
		},
		func(newVer int, rotated []Record) error {
			if werr := st.WriteJSON("alerts.enc.json", testEnvelope{KeyVersion: newVer, Records: rotated}); werr != nil {
				return werr
			}
			return syncErr
		},
	)
	if !errors.Is(err, syncErr) {
		t.Fatalf("expected syncErr, got %v", err)
	}
	if _, serr := os.Stat(nextPath); serr != nil {
		t.Fatalf("expected alerts.key.next retained after post-rename sync error, got %v", serr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); rerr != nil {
		t.Fatalf("recovery after post-rename syncDir error failed: %v", rerr)
	}
	keyRecovered, _ := os.ReadFile(keyPath)
	envRecovered, _, _ := readTestEnv(st)
	if got, derr := box.Decrypt(keyRecovered, envRecovered.Records[0]); derr != nil || !bytes.Equal(got, plainOrig) {
		t.Fatalf("decrypt after post-rename recovery failed: %q err=%v", got, derr)
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected alerts.key.next removed after post-rename promotion")
	}
	// Reset keyV2 reference for subsequent crash point tests.
	keyV2 = keyRecovered

	// Crash point 1: nextKey written, enc file still matches keyV2 -> remove orphan nextKey, keep keyV2.
	orphan := make([]byte, KeyBytes)
	if _, rerr := rand.Read(orphan); rerr != nil {
		t.Fatal(rerr)
	}
	if werr := store.AtomicWrite(nextPath, orphan, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); rerr != nil {
		t.Fatalf("crash point 1 recovery failed: %v", rerr)
	}
	if cur, _ := os.ReadFile(keyPath); !bytes.Equal(cur, keyV2) {
		t.Fatal("crash point 1 should retain keyV2")
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("crash point 1 should delete orphan alerts.key.next")
	}

	// Crash point 3: nextKey written AND enc file re-encrypted with keyV3, keyPath still holds keyV2 -> promote keyV3.
	keyV3 := make([]byte, KeyBytes)
	if _, rerr := rand.Read(keyV3); rerr != nil {
		t.Fatal(rerr)
	}
	nonce3, ct3, eerr := box.Encrypt(keyV3, "tg_1", "telegram", plainOrig)
	if eerr != nil {
		t.Fatal(eerr)
	}
	if werr := store.AtomicWrite(nextPath, keyV3, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if werr := st.WriteJSON("alerts.enc.json", testEnvelope{
		KeyVersion: 3,
		Records:    []Record{{ID: "tg_1", Type: "telegram", KeyVersion: 3, Nonce: nonce3, Ciphertext: ct3}},
	}); werr != nil {
		t.Fatal(werr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); rerr != nil {
		t.Fatalf("crash point 3 recovery failed: %v", rerr)
	}
	if cur, _ := os.ReadFile(keyPath); !bytes.Equal(cur, keyV3) {
		t.Fatal("crash point 3 should promote keyV3")
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("crash point 3 should remove alerts.key.next after promotion")
	}

	// Crash point 4: both keyPath and nextPath hold keyV3 -> idempotent cleanup.
	if werr := store.AtomicWrite(nextPath, keyV3, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); rerr != nil {
		t.Fatalf("crash point 4 recovery failed: %v", rerr)
	}
	if _, serr := os.Stat(nextPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("crash point 4 should clean up leftover alerts.key.next")
	}

	// Unrecoverable mismatch (neither key decrypts records) -> ErrKeyCorrupt fail-closed.
	wrongKey := make([]byte, KeyBytes)
	if _, rerr := rand.Read(wrongKey); rerr != nil {
		t.Fatal(rerr)
	}
	if werr := store.AtomicWrite(keyPath, wrongKey, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if werr := store.AtomicWrite(nextPath, orphan, 0o600); werr != nil {
		t.Fatal(werr)
	}
	if rerr := box.RecoverPendingRotation(func() ([]Record, bool, error) {
		env, exists, e := readTestEnv(st)
		return env.Records, exists, e
	}); !errors.Is(rerr, ErrKeyCorrupt) {
		t.Fatalf("expected ErrKeyCorrupt when neither key decrypts records, got %v", rerr)
	}
}
