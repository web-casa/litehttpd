// Package secrets provides a reusable, domain-isolated pure-stdlib AES-256-GCM
// encryption box with strict 0600 single-link key validation, fail-closed missing-key
// handling, and crash-recoverable 4-step single-file key rotation.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// KeyBytes is the required AES-256 master key length in bytes.
	KeyBytes = 32
	// NonceBytes is the required AES-GCM nonce length in bytes.
	NonceBytes = 12
)

var (
	// ErrKeyMissing indicates an encrypted store file exists without its master key.
	ErrKeyMissing = errors.New("master key file is missing while encrypted store exists")
	// ErrKeyCorrupt indicates a master key file is invalid, unsafe, or cannot recover rotation.
	ErrKeyCorrupt = errors.New("master key file is corrupt or has unsafe permissions")
	// ErrDecryptFailed indicates AES-256-GCM decryption or authentication failed.
	ErrDecryptFailed = errors.New("decryption authentication failed")
)

// Config configures one domain-isolated SealedStore bound to a single key file
// and a single encrypted JSON store file.
type Config struct {
	Store       *store.Store
	KeyFile     string
	NextKeyFile string
	KeyLockFile string
	EncFile     string
	EncLockFile string
	AADPrefix   string
}

// Record holds the encrypted envelope fields bound into AES-256-GCM AAD.
type Record struct {
	ID         string
	Type       string
	KeyVersion int
	Nonce      string
	Ciphertext string
}

// SealedStore manages AES-256-GCM encryption and crash-safe key lifecycle for
// one isolated secret domain.
//
// Lock order invariant: ALWAYS acquire EncLockFile BEFORE KeyLockFile.
type SealedStore struct {
	cfg Config
}

// New validates cfg and constructs a SealedStore.
func New(cfg Config) (*SealedStore, error) {
	if cfg.Store == nil {
		return nil, errors.New("secrets store must not be nil")
	}
	for _, item := range []struct {
		label string
		name  string
	}{
		{"key_file", cfg.KeyFile},
		{"next_key_file", cfg.NextKeyFile},
		{"key_lock_file", cfg.KeyLockFile},
		{"enc_file", cfg.EncFile},
		{"enc_lock_file", cfg.EncLockFile},
	} {
		if err := validateBaseFileName(item.label, item.name); err != nil {
			return nil, err
		}
	}
	return &SealedStore{cfg: cfg}, nil
}

func validateBaseFileName(label, name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("invalid %s %q", label, name)
	}
	clean := filepath.Base(name)
	if clean != name || clean == "." || clean == ".." {
		return fmt.Errorf("invalid %s %q", label, name)
	}
	return nil
}

// Config returns a copy of the SealedStore configuration.
func (s *SealedStore) Config() Config {
	return s.cfg
}

// FormatAAD builds a domain-separated, length-prefixed AES-GCM AAD byte slice.
// When prefix is "", the format is "v1:<len(id)>:<id>:<len(typ)>:<typ>".
func FormatAAD(prefix, id, typ string) []byte {
	return []byte(fmt.Sprintf("%sv1:%d:%s:%d:%s", prefix, len(id), id, len(typ), typ))
}

// Seal encrypts plaintext with AES-256-GCM using a fresh 12-byte random nonce and aad.
func Seal(keyBytes, aad, plaintext []byte) (nonceB64, ctB64 string, err error) {
	if len(keyBytes) != KeyBytes {
		return "", "", fmt.Errorf("%w: expected %d-byte key, got %d", ErrKeyCorrupt, KeyBytes, len(keyBytes))
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return "", "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, NonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ct), nil
}

// Open authenticates and decrypts base64-encoded nonce and ciphertext with AES-256-GCM.
func Open(keyBytes, aad []byte, nonceB64, ctB64 string) ([]byte, error) {
	if len(keyBytes) != KeyBytes {
		return nil, fmt.Errorf("%w: expected %d-byte key, got %d", ErrKeyCorrupt, KeyBytes, len(keyBytes))
	}
	block, err := aes.NewCipher(keyBytes)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil || len(nonce) != NonceBytes {
		return nil, fmt.Errorf("%w: invalid nonce", ErrDecryptFailed)
	}
	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ciphertext encoding", ErrDecryptFailed)
	}
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// AAD builds the domain-separated, length-prefixed AES-GCM additional data.
// When AADPrefix is "", the output matches v3.2.0 vault format:
// "v1:<len(id)>:<id>:<len(typ)>:<typ>".
func (s *SealedStore) AAD(id, typ string) []byte {
	return FormatAAD(s.cfg.AADPrefix, id, typ)
}

// LockEnc acquires the outer encrypted-store advisory flock.
func (s *SealedStore) LockEnc(fn func() error) error {
	return s.cfg.Store.LockFile(s.cfg.EncLockFile, fn)
}

// LockKey acquires the inner leaf key advisory flock.
func (s *SealedStore) LockKey(fn func() error) error {
	return s.cfg.Store.LockFile(s.cfg.KeyLockFile, fn)
}

// WithLocks acquires EncLockFile followed by KeyLockFile in strict lock order.
func (s *SealedStore) WithLocks(fn func() error) error {
	return s.LockEnc(func() error {
		return s.LockKey(fn)
	})
}

// Encrypt seals plaintext with AES-256-GCM using a fresh 12-byte random nonce
// and domain-separated length-prefixed AAD.
func (s *SealedStore) Encrypt(keyBytes []byte, id, typ string, plaintext []byte) (nonceB64, ctB64 string, err error) {
	return Seal(keyBytes, s.AAD(id, typ), plaintext)
}

// Decrypt authenticates and decrypts rec using keyBytes and domain-separated AAD.
func (s *SealedStore) Decrypt(keyBytes []byte, rec Record) ([]byte, error) {
	plain, err := Open(keyBytes, s.AAD(rec.ID, rec.Type), rec.Nonce, rec.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: record %s", err, rec.ID)
	}
	return plain, nil
}

func (s *SealedStore) loadRawKeyFile(keyPath string, encExists bool) ([]byte, error) {
	info, err := store.VerifyRegularNoHardlink(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if encExists {
				return nil, fmt.Errorf("%w: %s is missing while %s exists", ErrKeyMissing, s.cfg.KeyFile, s.cfg.EncFile)
			}
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("%w: %w", ErrKeyCorrupt, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: mode %04o must not be group/world accessible", ErrKeyCorrupt, info.Mode().Perm())
	}
	keyBytes, _, rerr := store.ReadRegularBounded(keyPath, KeyBytes+1)
	if rerr != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyCorrupt, rerr)
	}
	if len(keyBytes) != KeyBytes {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrKeyCorrupt, KeyBytes, len(keyBytes))
	}
	return keyBytes, nil
}

func (s *SealedStore) canDecryptAll(keyBytes []byte, records []Record) bool {
	for _, rec := range records {
		if _, err := s.Decrypt(keyBytes, rec); err != nil {
			return false
		}
	}
	return true
}

// LoadKeyLocked loads and validates KeyFile, recovering any crash-interrupted
// NextKeyFile rotation. Caller must hold EncLockFile -> KeyLockFile.
func (s *SealedStore) LoadKeyLocked(encExists bool, records []Record) ([]byte, error) {
	keyPath := s.cfg.Store.Path(s.cfg.KeyFile)
	nextKeyPath := s.cfg.Store.Path(s.cfg.NextKeyFile)
	if _, err := store.VerifyRegularNoHardlink(nextKeyPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s.loadRawKeyFile(keyPath, encExists)
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrKeyCorrupt, s.cfg.NextKeyFile, err)
	}

	nextKey, nextErr := s.loadRawKeyFile(nextKeyPath, false)
	curKey, curErr := s.loadRawKeyFile(keyPath, encExists)

	if encExists && len(records) > 0 {
		if nextErr == nil && s.canDecryptAll(nextKey, records) {
			if werr := store.AtomicWrite(keyPath, nextKey, 0o600); werr != nil {
				return nil, fmt.Errorf("finalize rotated %s: %w", s.cfg.KeyFile, werr)
			}
			_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
			return nextKey, nil
		}
		if curErr == nil && s.canDecryptAll(curKey, records) {
			_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
			return curKey, nil
		}
		if curErr != nil {
			return nil, curErr
		}
		return nil, fmt.Errorf("%w: pending key rotation could not decrypt stored records", ErrKeyCorrupt)
	}

	if curErr == nil {
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
		return curKey, nil
	}
	if encExists && nextErr == nil {
		if werr := store.AtomicWrite(keyPath, nextKey, 0o600); werr != nil {
			return nil, fmt.Errorf("finalize rotated %s: %w", s.cfg.KeyFile, werr)
		}
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
		return nextKey, nil
	}
	if !encExists && errors.Is(curErr, os.ErrNotExist) {
		_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup of orphaned next key
	}
	return nil, curErr
}

// LoadOrCreateKeyLocked loads an existing master key or generates a fresh 32-byte
// key ONLY when neither EncFile nor KeyFile exists. Caller must hold EncLockFile -> KeyLockFile.
func (s *SealedStore) LoadOrCreateKeyLocked(encExists bool, records []Record) ([]byte, error) {
	keyBytes, err := s.LoadKeyLocked(encExists, records)
	if err == nil {
		return keyBytes, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	fresh := make([]byte, KeyBytes)
	if _, rerr := rand.Read(fresh); rerr != nil {
		return nil, fmt.Errorf("generate master key %s: %w", s.cfg.KeyFile, rerr)
	}
	if werr := store.AtomicWrite(s.cfg.Store.Path(s.cfg.KeyFile), fresh, 0o600); werr != nil {
		return nil, fmt.Errorf("write %s: %w", s.cfg.KeyFile, werr)
	}
	return fresh, nil
}

// RecoverPendingRotation reconciles any leftover NextKeyFile after a crash.
// A completely empty store (no EncFile and no KeyFile) returns nil.
func (s *SealedStore) RecoverPendingRotation(readFn func() (records []Record, encExists bool, err error)) error {
	if readFn == nil {
		return errors.New("recovery read callback must not be nil")
	}
	return s.WithLocks(func() error {
		records, encExists, rerr := readFn()
		if rerr != nil {
			return rerr
		}
		_, err := s.LoadKeyLocked(encExists, records)
		if errors.Is(err, os.ErrNotExist) && !encExists {
			return nil
		}
		return err
	})
}

// RotateKey re-encrypts all records with a newly generated 32-byte key under
// strict EncLockFile -> KeyLockFile locking using the 4-step crash-safe sequence:
//  1. Atomically write NextKeyFile (0600)
//  2. Persist re-encrypted EncFile (key_version+1) via writeFn
//  3. Atomically promote NextKeyFile -> KeyFile (0600)
//  4. Remove NextKeyFile (best-effort; leftovers recover on next load)
func (s *SealedStore) RotateKey(
	readFn func() (curVersion int, records []Record, encExists bool, err error),
	writeFn func(newVersion int, rotated []Record) error,
) error {
	if readFn == nil || writeFn == nil {
		return errors.New("rotate callbacks must not be nil")
	}
	return s.WithLocks(func() error {
		curVersion, records, encExists, rerr := readFn()
		if rerr != nil {
			return rerr
		}
		return s.RotateKeyLocked(curVersion, records, encExists, writeFn)
	})
}

// RotateKeyLocked performs the 4-step crash-safe rotation while the caller holds
// EncLockFile -> KeyLockFile.
func (s *SealedStore) RotateKeyLocked(
	curVersion int,
	records []Record,
	encExists bool,
	writeFn func(newVersion int, rotated []Record) error,
) error {
	if writeFn == nil {
		return errors.New("rotate write callback must not be nil")
	}
	oldKey, kerr := s.LoadKeyLocked(encExists, records)
	if kerr != nil {
		return kerr
	}
	plaintexts := make([][]byte, len(records))
	for i, rec := range records {
		plain, derr := s.Decrypt(oldKey, rec)
		if derr != nil {
			return derr
		}
		plaintexts[i] = plain
	}

	newKey := make([]byte, KeyBytes)
	if _, rer := rand.Read(newKey); rer != nil {
		return fmt.Errorf("generate rotated key %s: %w", s.cfg.KeyFile, rer)
	}
	if curVersion <= 0 {
		curVersion = 1
	}
	newVersion := curVersion + 1
	rotated := make([]Record, len(records))
	for i, rec := range records {
		nonceB64, ctB64, eerr := s.Encrypt(newKey, rec.ID, rec.Type, plaintexts[i])
		if eerr != nil {
			return eerr
		}
		rec.KeyVersion = newVersion
		rec.Nonce = nonceB64
		rec.Ciphertext = ctB64
		rotated[i] = rec
	}

	keyPath := s.cfg.Store.Path(s.cfg.KeyFile)
	nextKeyPath := s.cfg.Store.Path(s.cfg.NextKeyFile)
	if werr := store.AtomicWrite(nextKeyPath, newKey, 0o600); werr != nil {
		return fmt.Errorf("write rotated %s: %w", s.cfg.NextKeyFile, werr)
	}
	if werr := writeFn(newVersion, rotated); werr != nil {
		// Retain NextKeyFile so LoadKeyLocked/RecoverPendingRotation can promote it
		// if writeFn replaced EncFile before failing (e.g., post-rename syncDir error),
		// or remove it as an orphan if KeyFile still decrypts all stored records.
		return fmt.Errorf("persist rotated %s (retaining %s for safe recovery): %w", s.cfg.EncFile, s.cfg.NextKeyFile, werr)
	}
	if werr := store.AtomicWrite(keyPath, newKey, 0o600); werr != nil {
		// Keep NextKeyFile so the next load/recovery finishes promotion cleanly.
		return fmt.Errorf("promote rotated %s (will recover from %s on next load): %w", s.cfg.KeyFile, s.cfg.NextKeyFile, werr)
	}
	_ = os.Remove(nextKeyPath) //nolint:errcheck // best-effort cleanup after promotion
	return nil
}
