package acme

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

	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	certMetaFilePath = "acme/cert_meta.json"
	certMetaLockFile = "cert_meta.lock"
	txJournalFile    = "acme/tx_journal.json"
	txJournalLock    = "tx_journal.lock"

	txStageStaged                = "staged"
	txStageSwitching             = "switching"
	txStageReloading             = "reloading"
	txStageRollbackReloadPending = "rollback_reload_pending"
)

// CertMeta tracks managed ACME certificates for automatic renewal and provider reference checks.
type CertMeta struct {
	CertID          string   `json:"cert_id"`
	Domains         []string `json:"domains"`
	DirectoryURL    string   `json:"directory_url"`
	Challenge       string   `json:"challenge"` // "http-01" | "dns-01"
	DNSProviderID   string   `json:"dns_provider_id,omitempty"`
	CertPath        string   `json:"cert_path"`
	KeyPath         string   `json:"key_path"`
	ActiveVersion   string   `json:"active_version,omitempty"`
	ReferencedSites []string `json:"referenced_sites,omitempty"`
	LastRenewedAt   string   `json:"last_renewed_at,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
}

type certMetaFile struct {
	Certs []CertMeta `json:"certs"`
}

type txJournal struct {
	CertID    string   `json:"cert_id"`
	Domains   []string `json:"domains,omitempty"`
	Stage     string   `json:"stage"`
	PrevVer   string   `json:"prev_ver,omitempty"`
	NextVer   string   `json:"next_ver"`
	CertPath  string   `json:"cert_path"`
	KeyPath   string   `json:"key_path"`
	CreatedAt string   `json:"created_at"`
}

func newCertVersionID() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate cert version ID: %w", err)
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:]), nil
}

// validateCertBundle verifies private key matching, full PEM chain parseability,
// validity period, and exact/hostname coverage of every requested domain.
func validateCertBundle(certPEM, keyPEM []byte, domains []string, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	// Validate every certificate block in the chain parses cleanly.
	rest := certPEM
	certCount := 0
	var leaf *x509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, perr := x509.ParseCertificate(block.Bytes)
		if perr != nil {
			return nil, fmt.Errorf("invalid certificate #%d in chain: %w", certCount+1, perr)
		}
		if certCount == 0 {
			leaf = parsed
		}
		certCount++
	}
	if certCount == 0 || leaf == nil {
		return nil, errors.New("no valid PEM CERTIFICATE block in chain")
	}
	if !leaf.NotAfter.After(now) {
		return nil, fmt.Errorf("certificate is expired (not_after=%s)", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if now.Before(leaf.NotBefore.Add(-5 * time.Minute)) {
		return nil, fmt.Errorf("certificate is not yet valid (not_before=%s)", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if err := leafMatchesAllDomains(leaf, domains); err != nil {
		return nil, err
	}
	return leaf, nil
}

func (c *Client) versionDir(certID, ver string) string {
	return filepath.Join(c.Store.Dir(), "acme", "certs", certID, "versions", ver)
}

func (c *Client) writeVersionPair(certID, ver string, certPEM, keyPEM []byte) error {
	dir := c.versionDir(certID, ver)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create version dir %s: %w", dir, err)
	}
	if err := store.AtomicWrite(filepath.Join(dir, "privkey.pem"), keyPEM, 0o600); err != nil {
		return err
	}
	return store.AtomicWrite(filepath.Join(dir, "fullchain.pem"), certPEM, 0o644)
}

func (c *Client) writeTxJournalLocked(j txJournal) error {
	return c.Store.WriteJSON(txJournalFile, j)
}

func (c *Client) clearTxJournalLocked() error {
	if err := os.Remove(c.Store.Path(txJournalFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (c *Client) writeTxJournal(j txJournal) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()
	return c.Store.LockFile(txJournalLock, func() error {
		return c.writeTxJournalLocked(j)
	})
}

func (c *Client) buildReloadCallback(certID string, domains []string, certPath, keyPath string) func() error {
	if c.OnCertUpdated == nil && c.OnSiteCertUpdated == nil {
		return nil
	}
	domCopy := append([]string(nil), domains...)
	return func() error {
		if c.OnCertUpdated != nil {
			for _, d := range domCopy {
				if err := c.OnCertUpdated(d, certPath, keyPath); err != nil {
					return err
				}
			}
		}
		if c.OnSiteCertUpdated != nil {
			if err := c.OnSiteCertUpdated(certID, domCopy, certPath, keyPath); err != nil {
				return err
			}
		}
		return nil
	}
}

func (c *Client) restoreFromPrevVersion(j txJournal) error {
	if j.PrevVer == "" {
		var errs []string
		if err := os.Remove(j.KeyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, "remove key: "+err.Error())
		}
		if err := os.Remove(j.CertPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, "remove cert: "+err.Error())
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}
	prevDir := c.versionDir(j.CertID, j.PrevVer)
	prevCert, _, cerr := store.ReadRegularBounded(filepath.Join(prevDir, "fullchain.pem"), maxACMERespBytes)
	if cerr != nil {
		return fmt.Errorf("read previous cert version %s: %w", j.PrevVer, cerr)
	}
	prevKey, _, kerr := store.ReadRegularBounded(filepath.Join(prevDir, "privkey.pem"), maxACMERespBytes)
	if kerr != nil {
		return fmt.Errorf("read previous key version %s: %w", j.PrevVer, kerr)
	}
	if werr := store.AtomicWrite(j.KeyPath, prevKey, 0o600); werr != nil {
		return fmt.Errorf("restore key: %w", werr)
	}
	if werr := store.AtomicWrite(j.CertPath, prevCert, 0o644); werr != nil {
		return fmt.Errorf("restore cert: %w", werr)
	}
	return nil
}

// installVersionedCertTx validates certPEM/keyPEM, serializes globally under txMu + txJournalLock,
// snapshots the actual on-disk active pair into versions/backup-<ts-rand>/, persists tx_journal.json
// across staged -> switching -> reloading, swaps active files atomically, executes reloadFn,
// optionally writes cert_meta.json BEFORE clearing tx_journal.json, and retains tx_journal.json
// with stage="rollback_reload_pending" if a secondary rollback reload fails.
func (c *Client) installVersionedCertTx(certID string, domains []string, certPEM, keyPEM []byte, meta *CertMeta, reloadFn func() error) (string, error) {
	if _, err := validateCertBundle(certPEM, keyPEM, domains, time.Now().UTC()); err != nil {
		return "", err
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()

	var installedVer string
	err := c.Store.LockFile(txJournalLock, func() error {
		ver, txErr := c.installVersionedCertTxLocked(certID, domains, certPEM, keyPEM, meta, reloadFn)
		installedVer = ver
		return txErr
	})
	return installedVer, err
}

func (c *Client) installVersionedCertTxLocked(certID string, domains []string, certPEM, keyPEM []byte, meta *CertMeta, reloadFn func() error) (string, error) {
	certPath, keyPath := c.CertPathsForID(certID)
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return "", err
	}
	nextVer, err := newCertVersionID()
	if err != nil {
		return "", err
	}

	oldCert, oldCertExists, err := snapshotOptionalFile(certPath)
	if err != nil {
		return "", fmt.Errorf("snapshot existing cert %s: %w", certPath, err)
	}
	oldKey, oldKeyExists, err := snapshotOptionalFile(keyPath)
	if err != nil {
		return "", fmt.Errorf("snapshot existing key %s: %w", keyPath, err)
	}

	// Always snapshot the ACTUAL active bytes on disk into an immutable backup directory
	// instead of trusting possibly stale meta.ActiveVersion.
	prevVer := ""
	if oldCertExists && oldKeyExists {
		prevVer = "backup-" + nextVer
		if werr := c.writeVersionPair(certID, prevVer, oldCert, oldKey); werr != nil {
			return "", fmt.Errorf("stage previous cert backup: %w", werr)
		}
	}
	if werr := c.writeVersionPair(certID, nextVer, certPEM, keyPEM); werr != nil {
		return "", fmt.Errorf("stage new cert version %s: %w", nextVer, werr)
	}

	j := txJournal{
		CertID:    certID,
		Domains:   append([]string(nil), domains...),
		Stage:     txStageStaged,
		PrevVer:   prevVer,
		NextVer:   nextVer,
		CertPath:  certPath,
		KeyPath:   keyPath,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if jerr := c.writeTxJournalLocked(j); jerr != nil {
		return "", fmt.Errorf("write tx journal: %w", jerr)
	}

	j.Stage = txStageSwitching
	if jerr := c.writeTxJournalLocked(j); jerr != nil {
		_ = c.clearTxJournalLocked() //nolint:errcheck // best-effort journal clear before switching
		return "", fmt.Errorf("update tx journal to switching: %w", jerr)
	}

	restorePair := func() error {
		if prevVer != "" {
			return c.restoreFromPrevVersion(j)
		}
		var errs []string
		if rerr := restoreOptionalFile(keyPath, oldKey, oldKeyExists, 0o600); rerr != nil {
			errs = append(errs, "restore key: "+rerr.Error())
		}
		if rerr := restoreOptionalFile(certPath, oldCert, oldCertExists, 0o644); rerr != nil {
			errs = append(errs, "restore cert: "+rerr.Error())
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}

	if werr := store.AtomicWrite(keyPath, keyPEM, 0o600); werr != nil {
		return "", c.finishPreReloadFailure(werr, "install key "+keyPath, restorePair)
	}
	if werr := store.AtomicWrite(certPath, certPEM, 0o644); werr != nil {
		return "", c.finishPreReloadFailure(werr, "install cert "+certPath, restorePair)
	}

	j.Stage = txStageReloading
	if jerr := c.writeTxJournalLocked(j); jerr != nil {
		return "", c.finishPreReloadFailure(jerr, "update tx journal to reloading", restorePair)
	}

	if reloadFn != nil {
		if rerr := reloadFn(); rerr != nil {
			return "", c.handleReloadFailure(j, rerr, oldCertExists && oldKeyExists, restorePair, reloadFn)
		}
	}

	if meta != nil {
		m := *meta
		if m.CertID == "" {
			m.CertID = certID
		}
		if len(m.Domains) == 0 {
			m.Domains = append([]string(nil), domains...)
		}
		if m.CertPath == "" {
			m.CertPath = certPath
		}
		if m.KeyPath == "" {
			m.KeyPath = keyPath
		}
		m.ActiveVersion = nextVer
		if merr := c.recordCertMeta(m); merr != nil {
			// Retain tx_journal.json so startup recovery reconciles active files and metadata.
			return nextVer, fmt.Errorf("certificate installed and reloaded, but failed to persist cert metadata: %w", merr)
		}
	}

	if cerr := c.clearTxJournalLocked(); cerr != nil {
		return nextVer, fmt.Errorf("certificate installed and reloaded, but failed to clear tx journal: %w", cerr)
	}
	return nextVer, nil
}

func (c *Client) finishPreReloadFailure(cause error, op string, restorePair func() error) error {
	rbErr := restorePair()
	if rbErr == nil {
		_ = c.clearTxJournalLocked() //nolint:errcheck // pair restored cleanly
		return fmt.Errorf("%s: %w", op, cause)
	}
	return fmt.Errorf("%s: %w (rollback failed: %w)", op, cause, rbErr)
}

func (c *Client) handleReloadFailure(j txJournal, rerr error, hadPrevious bool, restorePair, reloadFn func() error) error {
	if rbErr := restorePair(); rbErr != nil {
		// Leave tx_journal.json on disk so startup recovery can retry rollback.
		return fmt.Errorf("certificate reload failed: %w (file rollback failed: %w)", rerr, rbErr)
	}
	if hadPrevious {
		if secReloadErr := reloadFn(); secReloadErr != nil {
			j.Stage = txStageRollbackReloadPending
			if jerr := c.writeTxJournalLocked(j); jerr != nil {
				return fmt.Errorf("certificate reload failed: %w (files rolled back, secondary reload failed: %w, persist journal failed: %w)", rerr, secReloadErr, jerr)
			}
			return fmt.Errorf("certificate reload failed: %w (files rolled back, but secondary reload to restore previous cert failed: %w)", rerr, secReloadErr)
		}
	}
	_ = c.clearTxJournalLocked() //nolint:errcheck // active files restored and reloaded cleanly
	return fmt.Errorf("certificate reload failed (rolled back to previous cert): %w", rerr)
}

// RecoverPendingTransactions inspects tx_journal.json after an unclean restart
// (or a failed secondary rollback reload) under the global txMu + txJournalLock,
// restores active files from PrevVer, retries reload, and clears tx_journal.json
// ONLY when rollback and reload both succeed.
func (c *Client) RecoverPendingTransactions() error {
	c.txMu.Lock()
	defer c.txMu.Unlock()

	return c.Store.LockFile(txJournalLock, func() error {
		var j txJournal
		if rerr := c.Store.ReadJSON(txJournalFile, &j); rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return nil
			}
			return rerr
		}

		if j.Stage == txStageStaged {
			return c.clearTxJournalLocked()
		}

		if rerr := c.restoreFromPrevVersion(j); rerr != nil {
			return fmt.Errorf("recover tx %s: %w", j.CertID, rerr)
		}

		domains := j.Domains
		if len(domains) == 0 {
			if meta, merr := c.GetCertMeta(j.CertID); merr == nil && len(meta.Domains) > 0 {
				domains = meta.Domains
			}
		}
		if len(domains) > 0 {
			if cb := c.buildReloadCallback(j.CertID, domains, j.CertPath, j.KeyPath); cb != nil {
				if reloadErr := cb(); reloadErr != nil {
					j.Stage = txStageRollbackReloadPending
					if jerr := c.writeTxJournalLocked(j); jerr != nil {
						return errors.Join(reloadErr, jerr)
					}
					return reloadErr
				}
			}
		}
		return c.clearTxJournalLocked()
	})
}

// ListCertMeta returns all persisted managed certificate metadata entries.
func (c *Client) ListCertMeta() ([]CertMeta, error) {
	var out []CertMeta
	err := c.Store.LockFile(certMetaLockFile, func() error {
		var f certMetaFile
		rerr := c.Store.ReadJSON(certMetaFilePath, &f)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				out = []CertMeta{}
				return nil
			}
			return rerr
		}
		if f.Certs == nil {
			out = []CertMeta{}
			return nil
		}
		out = append([]CertMeta(nil), f.Certs...)
		return nil
	})
	return out, err
}

// GetCertMeta returns metadata for certID or store.ErrNotFound.
func (c *Client) GetCertMeta(certID string) (CertMeta, error) {
	var out CertMeta
	err := c.Store.LockFile(certMetaLockFile, func() error {
		var f certMetaFile
		rerr := c.Store.ReadJSON(certMetaFilePath, &f)
		if rerr != nil {
			return rerr
		}
		for _, m := range f.Certs {
			if m.CertID == certID {
				out = m
				return nil
			}
		}
		return store.ErrNotFound
	})
	return out, err
}

func (c *Client) recordCertMeta(meta CertMeta) error {
	return c.Store.LockFile(certMetaLockFile, func() error {
		var f certMetaFile
		if err := c.Store.ReadJSON(certMetaFilePath, &f); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		found := false
		for i := range f.Certs {
			if f.Certs[i].CertID != meta.CertID {
				continue
			}
			if len(meta.ReferencedSites) == 0 && len(f.Certs[i].ReferencedSites) > 0 {
				meta.ReferencedSites = f.Certs[i].ReferencedSites
			}
			meta.LastError = ""
			f.Certs[i] = meta
			found = true
			break
		}
		if !found {
			meta.LastError = ""
			f.Certs = append(f.Certs, meta)
		}
		return c.Store.WriteJSON(certMetaFilePath, f)
	})
}

func (c *Client) updateCertMetaError(certID, errMsg string) {
	_ = c.Store.LockFile(certMetaLockFile, func() error { //nolint:errcheck // best-effort renewal status update
		var f certMetaFile
		if err := c.Store.ReadJSON(certMetaFilePath, &f); err != nil {
			return err
		}
		for i := range f.Certs {
			if f.Certs[i].CertID == certID {
				f.Certs[i].LastError = errMsg
				return c.Store.WriteJSON(certMetaFilePath, f)
			}
		}
		return nil
	})
}

// SetCertReferencedSites updates the list of OLS sites referencing certID.
func (c *Client) SetCertReferencedSites(certID string, sites []string) error {
	return c.Store.LockFile(certMetaLockFile, func() error {
		var f certMetaFile
		if err := c.Store.ReadJSON(certMetaFilePath, &f); err != nil {
			return err
		}
		for i := range f.Certs {
			if f.Certs[i].CertID == certID {
				f.Certs[i].ReferencedSites = append([]string(nil), sites...)
				return c.Store.WriteJSON(certMetaFilePath, f)
			}
		}
		return store.ErrNotFound
	})
}

func (c *Client) isManagedCertPath(p string) bool {
	if p == "" {
		return false
	}
	base := filepath.Clean(filepath.Join(c.Store.Dir(), "acme")) + string(os.PathSeparator)
	return strings.HasPrefix(filepath.Clean(p), base)
}

// RenewManagedCerts recovers incomplete transactions/cleanups, checks every entry
// in cert_meta.json (both http-01 and dns-01), and handles legacy HTTP-01 domains
// not yet recorded in cert_meta.json. Custom certificates outside state_dir/acme/
// are never touched.
func (c *Client) RenewManagedCerts(ctx context.Context, vault *Vault, legacyDomains []string) {
	if ctx.Err() != nil {
		return
	}
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()

	if ctx.Err() != nil {
		return
	}
	if rerr := c.RecoverPendingTransactions(); rerr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "acme: tx recovery error: %v\n", rerr) //nolint:errcheck // best-effort diagnostic log
	}
	if ctx.Err() != nil {
		return
	}
	c.RecoverPendingDNSCleanups(ctx, vault)

	if ctx.Err() != nil {
		return
	}
	metas, err := c.ListCertMeta()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "acme: list cert_meta failed: %v\n", err) //nolint:errcheck // best-effort diagnostic log
		metas = nil
	}
	seenCertIDs := make(map[string]bool, len(metas))
	for _, meta := range metas {
		if ctx.Err() != nil {
			return
		}
		seenCertIDs[meta.CertID] = true
		if !c.isManagedCertPath(meta.CertPath) {
			continue
		}
		if len(meta.Domains) == 0 {
			continue
		}
		if needs, _ := c.NeedsRenewalDomains(meta.CertID, meta.Domains, time.Now().UTC()); !needs {
			continue
		}
		if meta.Challenge == ChallengeDNS01 {
			if vault == nil {
				msg := "cannot renew dns-01 cert without configured vault"
				c.updateCertMetaError(meta.CertID, msg)
				_, _ = fmt.Fprintf(os.Stderr, "acme: renewal failed for %s: %s\n", meta.CertID, msg) //nolint:errcheck // best-effort diagnostic log
				continue
			}
			prov, _, perr := vault.ResolveProvider(meta.DNSProviderID)
			if perr != nil {
				c.updateCertMetaError(meta.CertID, perr.Error())
				_, _ = fmt.Fprintf(os.Stderr, "acme: renewal provider resolve failed for %s: %v\n", meta.CertID, perr) //nolint:errcheck // best-effort diagnostic log
				continue
			}
			if _, rerr := c.issueDNS01Locked(ctx, meta.Domains, meta.DNSProviderID, prov, false); rerr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "acme: dns-01 renewal failed for %s: %v\n", meta.CertID, rerr) //nolint:errcheck // best-effort diagnostic log
			}
			continue
		}
		if _, rerr := c.ensureCertificateLocked(ctx, meta.Domains[0], false); rerr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "acme: http-01 renewal failed for %s: %v\n", meta.CertID, rerr) //nolint:errcheck // best-effort diagnostic log
		}
	}

	for _, dom := range legacyDomains {
		if ctx.Err() != nil {
			return
		}
		certID, _, cerr := CanonicalCertID([]string{dom})
		if cerr != nil || seenCertIDs[certID] {
			continue
		}
		seenCertIDs[certID] = true
		if needs, _ := c.NeedsRenewal(dom, time.Now().UTC()); needs {
			if _, rerr := c.ensureCertificateLocked(ctx, dom, false); rerr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "acme: renewal failed for %s: %v\n", dom, rerr) //nolint:errcheck // best-effort diagnostic log
			}
		}
	}
}
