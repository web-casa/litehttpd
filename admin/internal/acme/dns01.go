package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"

	dnsCleanupFilePath = "acme/dns_cleanup.json"
	dnsCleanupLockFile = "dns_cleanup.lock"

	defaultDNSPollInterval     = 3 * time.Second
	defaultDNSPollTimeout      = 90 * time.Second
	maxRetryAfterWait          = 30 * time.Second
	maxCleanupRecoveryAttempts = 10
	maxCertIDBytes             = 128
)

var (
	ErrDNS01ChallengeFail = errors.New("ACME DNS-01 challenge failed")
	ErrCNAMEDelegation    = errors.New("ACME challenge record uses CNAME delegation")
)

// DNSProvider abstracts TXT record management for ACME DNS-01 validation.
type DNSProvider interface {
	Type() string
	Present(ctx context.Context, fqdn, value string) (recordID string, err error)
	Cleanup(ctx context.Context, fqdn, value, recordID string) error
	TestCredentials(ctx context.Context) error
}

// TXTResolver abstracts DNS TXT and CNAME lookups for propagation polling and CNAME checks.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
}

type netTXTResolver struct{}

func (netTXTResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (netTXTResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, name)
}

func encodeJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func decodeJSON(data []byte, dst any) error {
	return json.Unmarshal(data, dst)
}

func trimTrailingDot(s string) string {
	return strings.TrimSuffix(strings.TrimSpace(s), ".")
}

func baseDomainFromChallengeFQDN(fqdn string) string {
	clean := trimTrailingDot(strings.ToLower(fqdn))
	return strings.TrimPrefix(clean, "_acme-challenge.")
}

// SafeCertDirName maps leading "*." to "_wildcard." so '*' never enters filesystem paths.
func SafeCertDirName(domain string) string {
	d := trimTrailingDot(strings.ToLower(domain))
	if strings.HasPrefix(d, "*.") {
		return "_wildcard." + strings.TrimPrefix(d, "*.")
	}
	return d
}

// CanonicalCertID validates, normalizes, deduplicates, sorts domains, and returns a
// stable filesystem-safe certificate identifier.
// Single-domain certs map directly to SafeCertDirName(d) for backward compatibility.
func CanonicalCertID(domains []string) (certID string, normalized []string, err error) {
	seen := make(map[string]bool, len(domains))
	normalized = make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if verr := config.ValidateWildcardOrDomain(d); verr != nil {
			return "", nil, verr
		}
		if !seen[d] {
			seen[d] = true
			normalized = append(normalized, d)
		}
	}
	if len(normalized) == 0 {
		return "", nil, errors.New("at least one valid domain is required")
	}
	sort.Strings(normalized)
	if len(normalized) == 1 {
		certID = SafeCertDirName(normalized[0])
	} else {
		sum := sha256.Sum256([]byte(strings.Join(normalized, ",")))
		certID = fmt.Sprintf("%s-%s", SafeCertDirName(normalized[0]), hex.EncodeToString(sum[:4]))
	}
	if len(certID) > maxCertIDBytes {
		sum := sha256.Sum256([]byte(strings.Join(normalized, ",")))
		certID = fmt.Sprintf("%s-%s", certID[:110], hex.EncodeToString(sum[:8]))
	}
	if strings.ContainsAny(certID, "/*\\\x00") || strings.Contains(certID, "..") {
		return "", nil, fmt.Errorf("unsafe derived cert ID %q", certID)
	}
	return certID, normalized, nil
}

// leafMatchesAllDomains checks that leaf covers every requested domain.
// Wildcard names ("*.example.com") are matched literally against leaf.DNSNames
// because x509.Certificate.VerifyHostname rejects wildcard query strings.
func leafMatchesAllDomains(leaf *x509.Certificate, domains []string) error {
	if leaf == nil {
		return errors.New("missing leaf certificate")
	}
	if len(domains) == 0 {
		return errors.New("no domains requested for verification")
	}
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if strings.HasPrefix(d, "*.") {
			matched := false
			for _, san := range leaf.DNSNames {
				if strings.EqualFold(san, d) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("certificate SANs do not contain exact wildcard %q", d)
			}
			continue
		}
		if err := leaf.VerifyHostname(d); err != nil {
			return fmt.Errorf("certificate does not match %q: %w", d, err)
		}
	}
	return nil
}

// CertMatchesAllDomains verifies that the PEM certificate file at certPath covers all domains.
func CertMatchesAllDomains(certPath string, domains []string) error {
	raw, _, err := store.ReadRegularBounded(certPath, maxACMERespBytes)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("no PEM certificate block found")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	return leafMatchesAllDomains(leaf, domains)
}

func (c *Client) lockCertID(certID string) func() {
	c.certLocksMu.Lock()
	if c.certLocks == nil {
		c.certLocks = make(map[string]*sync.Mutex)
	}
	mu := c.certLocks[certID]
	if mu == nil {
		mu = &sync.Mutex{}
		c.certLocks[certID] = mu
	}
	c.certLocksMu.Unlock()

	mu.Lock()
	return mu.Unlock
}

func (c *Client) txtResolver() TXTResolver {
	if c.TXTResolver != nil {
		return c.TXTResolver
	}
	return netTXTResolver{}
}

func (c *Client) dnsPollInterval() time.Duration {
	if c.DNSPollInterval > 0 {
		return c.DNSPollInterval
	}
	return defaultDNSPollInterval
}

func (c *Client) dnsPollTimeout() time.Duration {
	if c.DNSPollTimeout > 0 {
		return c.DNSPollTimeout
	}
	return defaultDNSPollTimeout
}

type dnsCleanupFile struct {
	Entries []dnsCleanupEntry `json:"entries"`
}

type dnsCleanupEntry struct {
	ID         string `json:"id"`
	OwnerID    string `json:"owner_id,omitempty"`
	PID        int    `json:"pid,omitempty"`
	ProviderID string `json:"provider_id"`
	FQDN       string `json:"fqdn"`
	Value      string `json:"value"`
	RecordID   string `json:"record_id,omitempty"`
	CreatedAt  string `json:"created_at"`
	Attempts   int    `json:"attempts,omitempty"`
	LastError  string `json:"last_error,omitempty"`
}

func newCleanupEntryID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return "dc_" + hex.EncodeToString(b[:])
}

func newDNSOwnerID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "iss_" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return "iss_" + hex.EncodeToString(b[:])
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func (c *Client) isActiveDNSOwner(ownerID string) bool {
	if ownerID == "" {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.activeDNSOwners[ownerID]
}

func (c *Client) addDNSCleanupEntry(entry dnsCleanupEntry) error {
	return c.Store.LockFile(dnsCleanupLockFile, func() error {
		var f dnsCleanupFile
		if err := c.Store.ReadJSON(dnsCleanupFilePath, &f); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		f.Entries = append(f.Entries, entry)
		return c.Store.WriteJSON(dnsCleanupFilePath, f)
	})
}

func (c *Client) updateDNSCleanupEntryRecordID(entryID, recordID string) error {
	return c.Store.LockFile(dnsCleanupLockFile, func() error {
		var f dnsCleanupFile
		if err := c.Store.ReadJSON(dnsCleanupFilePath, &f); err != nil {
			return err
		}
		for i := range f.Entries {
			if f.Entries[i].ID == entryID {
				f.Entries[i].RecordID = recordID
				return c.Store.WriteJSON(dnsCleanupFilePath, f)
			}
		}
		return nil
	})
}

func (c *Client) recordDNSCleanupFailure(entryID, errMsg string) int {
	if len(errMsg) > 200 {
		errMsg = errMsg[:200]
	}
	var attempts int
	_ = c.Store.LockFile(dnsCleanupLockFile, func() error { //nolint:errcheck // best-effort failure tracking
		var f dnsCleanupFile
		if err := c.Store.ReadJSON(dnsCleanupFilePath, &f); err != nil {
			return err
		}
		for i := range f.Entries {
			if f.Entries[i].ID == entryID {
				f.Entries[i].Attempts++
				f.Entries[i].LastError = errMsg
				attempts = f.Entries[i].Attempts
				return c.Store.WriteJSON(dnsCleanupFilePath, f)
			}
		}
		return nil
	})
	return attempts
}

func (c *Client) removeDNSCleanupEntry(entryID string) error {
	return c.Store.LockFile(dnsCleanupLockFile, func() error {
		var f dnsCleanupFile
		if err := c.Store.ReadJSON(dnsCleanupFilePath, &f); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			return err
		}
		next := make([]dnsCleanupEntry, 0, len(f.Entries))
		for _, e := range f.Entries {
			if e.ID != entryID {
				next = append(next, e)
			}
		}
		f.Entries = next
		return c.Store.WriteJSON(dnsCleanupFilePath, f)
	})
}

// RecoverPendingDNSCleanups retries TXT record cleanup for entries persisted in
// state_dir/acme/dns_cleanup.json after crashes or transient cleanup errors.
// It skips in-flight issuances owned by this process or an alive PID within
// pollTimeout + 5 minutes, and stops retrying after maxCleanupRecoveryAttempts.
// It returns the number of entries successfully cleaned and removed.
func (c *Client) RecoverPendingDNSCleanups(ctx context.Context, vault *Vault) int {
	if vault == nil {
		return 0
	}
	var entries []dnsCleanupEntry
	err := c.Store.LockFile(dnsCleanupLockFile, func() error {
		var f dnsCleanupFile
		rerr := c.Store.ReadJSON(dnsCleanupFilePath, &f)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return nil
			}
			return rerr
		}
		entries = append([]dnsCleanupEntry(nil), f.Entries...)
		return nil
	})
	if err != nil || len(entries) == 0 {
		return 0
	}
	staleAfter := c.dnsPollTimeout() + 5*time.Minute
	recovered := 0
	for _, entry := range entries {
		if ctx.Err() != nil {
			break
		}
		if entry.Attempts >= maxCleanupRecoveryAttempts {
			continue
		}
		if c.isActiveDNSOwner(entry.OwnerID) {
			continue
		}
		if entry.PID > 0 && isProcessAlive(entry.PID) {
			if createdAt, terr := time.Parse(time.RFC3339, entry.CreatedAt); terr == nil && time.Since(createdAt) < staleAfter {
				continue
			}
		}
		prov, _, perr := vault.ResolveProvider(entry.ProviderID)
		if perr != nil {
			if n := c.recordDNSCleanupFailure(entry.ID, perr.Error()); n >= maxCleanupRecoveryAttempts {
				_, _ = fmt.Fprintf(os.Stderr, "acme: DNS-01 cleanup entry %s (%s) reached max attempts (%d): %v\n", entry.ID, entry.FQDN, n, perr) //nolint:errcheck // best-effort diagnostic log
			}
			continue
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cerr := prov.Cleanup(cleanCtx, entry.FQDN, entry.Value, entry.RecordID)
		cancel()
		if cerr != nil {
			if n := c.recordDNSCleanupFailure(entry.ID, cerr.Error()); n >= maxCleanupRecoveryAttempts {
				_, _ = fmt.Fprintf(os.Stderr, "acme: DNS-01 cleanup entry %s (%s) reached max attempts (%d): %v\n", entry.ID, entry.FQDN, n, cerr) //nolint:errcheck // best-effort diagnostic log
			}
			continue
		}
		if rerr := c.removeDNSCleanupEntry(entry.ID); rerr == nil {
			recovered++
		}
	}
	return recovered
}

type pendingDNSChallenge struct {
	authzURL string
	chURL    string
	fqdn     string
	txtValue string
}

type presentedTXTRecord struct {
	entryID  string
	fqdn     string
	value    string
	recordID string
}

// IssueDNS01 issues or renews a single- or multi-SAN (including wildcard) certificate
// via RFC 8555 DNS-01 and installs it through the recoverable versioned cert transaction.
func (c *Client) IssueDNS01(ctx context.Context, domains []string, providerID string, provider DNSProvider, force bool) (IssuedCert, error) {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.issueDNS01Locked(ctx, domains, providerID, provider, force)
}

func (c *Client) issueDNS01Locked(ctx context.Context, domains []string, providerID string, provider DNSProvider, force bool) (IssuedCert, error) {
	if provider == nil {
		return IssuedCert{}, errors.New("DNS-01 provider is required")
	}
	certID, normalized, err := CanonicalCertID(domains)
	if err != nil {
		return IssuedCert{}, err
	}
	unlock := c.lockCertID(certID)
	defer unlock()

	certPath, keyPath := c.CertPathsForID(certID)
	if !force {
		needs, notAfter := c.NeedsRenewalDomains(certID, normalized, time.Now().UTC())
		if !needs {
			return IssuedCert{
				CertID:        certID,
				Domain:        normalized[0],
				Domains:       normalized,
				Challenge:     ChallengeDNS01,
				DNSProviderID: providerID,
				CertPath:      certPath,
				KeyPath:       keyPath,
				NotAfter:      notAfter,
				Reused:        true,
			}, nil
		}
	}

	certPEM, keyPEM, notAfter, err := c.runDNS01Order(ctx, normalized, providerID, provider)
	if err != nil {
		c.updateCertMetaError(certID, err.Error())
		return IssuedCert{}, err
	}

	c.mu.Lock()
	dirURL := c.DirectoryURL
	c.mu.Unlock()
	meta := CertMeta{
		CertID:        certID,
		Domains:       normalized,
		DirectoryURL:  dirURL,
		Challenge:     ChallengeDNS01,
		DNSProviderID: providerID,
		CertPath:      certPath,
		KeyPath:       keyPath,
		LastRenewedAt: time.Now().UTC().Format(time.RFC3339),
	}
	reloadFn := c.buildReloadCallback(certID, normalized, certPath, keyPath)
	ver, err := c.installVersionedCertTx(certID, normalized, certPEM, keyPEM, &meta, reloadFn)
	if err != nil {
		c.updateCertMetaError(certID, err.Error())
		return IssuedCert{}, err
	}
	return IssuedCert{
		CertID:        certID,
		Domain:        normalized[0],
		Domains:       normalized,
		Challenge:     ChallengeDNS01,
		DNSProviderID: providerID,
		Version:       ver,
		CertPath:      certPath,
		KeyPath:       keyPath,
		NotAfter:      notAfter,
		Reused:        false,
	}, nil
}

func (c *Client) runDNS01Order(ctx context.Context, domains []string, providerID string, provider DNSProvider) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	ownerID := newDNSOwnerID()
	c.mu.Lock()
	if c.activeDNSOwners == nil {
		c.activeDNSOwners = make(map[string]bool)
	}
	c.activeDNSOwners[ownerID] = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.activeDNSOwners, ownerID)
		c.mu.Unlock()
	}()

	if derr := c.ensureDirectory(ctx); derr != nil {
		return nil, nil, time.Time{}, derr
	}
	if aerr := c.ensureAccount(ctx); aerr != nil {
		return nil, nil, time.Time{}, aerr
	}

	identifiers := make([]map[string]string, len(domains))
	for i, d := range domains {
		identifiers[i] = map[string]string{"type": "dns", "value": d}
	}
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	c.mu.Lock()
	var newOrderURL string
	if c.directory != nil {
		newOrderURL = c.directory.NewOrder
	}
	c.mu.Unlock()
	if newOrderURL == "" {
		return nil, nil, time.Time{}, errors.New("ACME directory metadata is unavailable")
	}
	orderURL, err := c.signedPost(ctx, newOrderURL, map[string]any{"identifiers": identifiers}, &order)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("newOrder: %w", err)
	}
	if len(order.Authorizations) == 0 || order.Finalize == "" {
		return nil, nil, time.Time{}, errors.New("ACME order missing authorizations or finalize URL")
	}

	pending, err := c.collectPendingDNSChallenges(ctx, order.Authorizations)
	if err != nil {
		return nil, nil, time.Time{}, err
	}

	if len(pending) > 0 {
		if cerr := c.validateNoCNAMEDelegation(ctx, pending); cerr != nil {
			return nil, nil, time.Time{}, cerr
		}

		var presented []presentedTXTRecord
		// Register cleanup BEFORE presenting the first TXT record, using an independent
		// background timeout so caller cancellation still deletes created records.
		defer func() {
			if len(presented) == 0 {
				return
			}
			cleanCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for i := len(presented) - 1; i >= 0; i-- {
				rec := presented[i]
				if cerr := provider.Cleanup(cleanCtx, rec.fqdn, rec.value, rec.recordID); cerr != nil {
					_, _ = fmt.Fprintf(os.Stderr, "acme: DNS-01 cleanup failed for %s: %v\n", rec.fqdn, cerr) //nolint:errcheck // best-effort diagnostic log
					continue
				}
				_ = c.removeDNSCleanupEntry(rec.entryID) //nolint:errcheck // entry remains for recovery if remove fails
			}
		}()

		expectedByFQDN := make(map[string][]string)
		for _, ch := range pending {
			entry := dnsCleanupEntry{
				ID:         newCleanupEntryID(),
				OwnerID:    ownerID,
				PID:        os.Getpid(),
				ProviderID: providerID,
				FQDN:       ch.fqdn,
				Value:      ch.txtValue,
				RecordID:   "",
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			}
			if jerr := c.addDNSCleanupEntry(entry); jerr != nil {
				return nil, nil, time.Time{}, fmt.Errorf("persist DNS-01 cleanup intent for %s: %w", ch.fqdn, jerr)
			}
			presented = append(presented, presentedTXTRecord{
				entryID:  entry.ID,
				fqdn:     ch.fqdn,
				value:    ch.txtValue,
				recordID: "",
			})
			recordID, perr := provider.Present(ctx, ch.fqdn, ch.txtValue)
			if perr != nil {
				return nil, nil, time.Time{}, fmt.Errorf("DNS-01 present %s: %w", ch.fqdn, perr)
			}
			if recordID != "" {
				presented[len(presented)-1].recordID = recordID
				if uerr := c.updateDNSCleanupEntryRecordID(entry.ID, recordID); uerr != nil {
					_, _ = fmt.Fprintf(os.Stderr, "acme: update DNS-01 cleanup record_id for %s failed: %v\n", ch.fqdn, uerr) //nolint:errcheck // best-effort diagnostic log
				}
			}
			expectedByFQDN[ch.fqdn] = append(expectedByFQDN[ch.fqdn], ch.txtValue)
		}

		if perr := c.waitForTXTPropagation(ctx, expectedByFQDN); perr != nil {
			return nil, nil, time.Time{}, perr
		}

		if verr := c.triggerAndPollDNSChallenges(ctx, pending); verr != nil {
			return nil, nil, time.Time{}, verr
		}
	}

	return c.finalizeAndDownloadCert(ctx, orderURL, order.Finalize, domains)
}

func (c *Client) collectPendingDNSChallenges(ctx context.Context, authzURLs []string) ([]pendingDNSChallenge, error) {
	var pending []pendingDNSChallenge
	for _, authzURL := range authzURLs {
		var authz struct {
			Status     string `json:"status"`
			Wildcard   bool   `json:"wildcard"`
			Identifier struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifier"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if _, aerr := c.signedPostAsGet(ctx, authzURL, &authz); aerr != nil {
			return nil, fmt.Errorf("fetch authorization: %w", aerr)
		}
		switch authz.Status {
		case "valid":
			continue
		case "invalid", "deactivated", "expired", "revoked":
			return nil, fmt.Errorf("%w: authorization for %s is %s", ErrDNS01ChallengeFail, authz.Identifier.Value, authz.Status)
		case "pending":
		default:
			return nil, fmt.Errorf("%w: unexpected authorization status %q for %s", ErrDNS01ChallengeFail, authz.Status, authz.Identifier.Value)
		}

		var chURL, chToken string
		for _, ch := range authz.Challenges {
			if ch.Type == ChallengeDNS01 {
				chURL = ch.URL
				chToken = ch.Token
				break
			}
		}
		if chURL == "" {
			return nil, fmt.Errorf("%w: no dns-01 challenge offered for %s", ErrDNS01ChallengeFail, authz.Identifier.Value)
		}
		if !tokenRE.MatchString(chToken) {
			return nil, ErrInvalidToken
		}
		keyAuth, kerr := c.keyAuthorization(chToken)
		if kerr != nil {
			return nil, kerr
		}
		txtSum := sha256.Sum256([]byte(keyAuth))
		txtValue := base64.RawURLEncoding.EncodeToString(txtSum[:])

		base := trimTrailingDot(strings.ToLower(authz.Identifier.Value))
		base = strings.TrimPrefix(base, "*.")
		pending = append(pending, pendingDNSChallenge{
			authzURL: authzURL,
			chURL:    chURL,
			fqdn:     "_acme-challenge." + base,
			txtValue: txtValue,
		})
	}
	return pending, nil
}

func (c *Client) validateNoCNAMEDelegation(ctx context.Context, pending []pendingDNSChallenge) error {
	resolver := c.txtResolver()
	checked := make(map[string]bool, len(pending))
	for _, ch := range pending {
		fqdn := trimTrailingDot(strings.ToLower(ch.fqdn))
		if checked[fqdn] {
			continue
		}
		checked[fqdn] = true
		cname, err := resolver.LookupCNAME(ctx, fqdn)
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				continue
			}
			return fmt.Errorf("lookup CNAME for %s failed: %w", fqdn, err)
		}
		target := trimTrailingDot(strings.ToLower(cname))
		if target != "" && target != fqdn {
			return fmt.Errorf("%w: %s points to CNAME %s; automatic CNAME delegation is not supported — configure the provider for the delegated zone directly or remove the CNAME", ErrCNAMEDelegation, fqdn, target)
		}
	}
	return nil
}

func (c *Client) waitForTXTPropagation(ctx context.Context, expected map[string][]string) error {
	resolver := c.txtResolver()
	interval := c.dnsPollInterval()
	deadline := time.Now().Add(c.dnsPollTimeout())
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		allFound := true
		for fqdn, wants := range expected {
			vals, err := resolver.LookupTXT(ctx, fqdn)
			if err != nil {
				allFound = false
				break
			}
			have := make(map[string]bool, len(vals))
			for _, v := range vals {
				have[v] = true
			}
			for _, w := range wants {
				if !have[w] {
					allFound = false
					break
				}
			}
			if !allFound {
				break
			}
		}
		if allFound {
			return nil
		}
		if time.Now().After(deadline) {
			// Best-effort check: proceed to CA validation in case local DNS cache lags behind authoritative servers.
			_, _ = fmt.Fprintf(os.Stderr, "acme: best-effort TXT propagation check timed out; proceeding with CA validation\n") //nolint:errcheck // best-effort diagnostic log
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
}

func (c *Client) triggerAndPollDNSChallenges(ctx context.Context, pending []pendingDNSChallenge) error {
	for _, ch := range pending {
		if _, err := c.signedPost(ctx, ch.chURL, map[string]any{}, nil); err != nil {
			return fmt.Errorf("trigger dns-01 challenge for %s: %w", ch.fqdn, err)
		}
	}
	for _, ch := range pending {
		if err := c.pollStatusWithRetryAfter(ctx, ch.authzURL, "valid", "invalid"); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrDNS01ChallengeFail, ch.fqdn, err)
		}
	}
	return nil
}

func (c *Client) finalizeAndDownloadCert(ctx context.Context, orderURL, finalizeURL string, domains []string) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	domKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domains[0]},
		DNSNames: domains,
	}, domKey)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	var finResp struct {
		Status      string `json:"status"`
		Certificate string `json:"certificate"`
	}
	if _, ferr := c.signedPost(ctx, finalizeURL, map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}, &finResp); ferr != nil {
		return nil, nil, time.Time{}, fmt.Errorf("finalize order: %w", ferr)
	}

	certURL := finResp.Certificate
	if certURL == "" {
		certURL, err = c.pollOrderForCertURL(ctx, orderURL)
		if err != nil {
			return nil, nil, time.Time{}, err
		}
	}
	rawCert, err := c.downloadCert(ctx, certURL)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(domKey)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	leaf, err := validateCertBundle(rawCert, keyPEM, domains, time.Now().UTC())
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("issued certificate failed verification: %w", err)
	}
	return rawCert, keyPEM, leaf.NotAfter, nil
}

func (c *Client) pollOrderForCertURL(ctx context.Context, orderURL string) (string, error) {
	deadline := time.Now().Add(c.PollTimeout)
	for time.Now().Before(deadline) {
		var order struct {
			Status      string `json:"status"`
			Certificate string `json:"certificate"`
		}
		_, retryAfter, err := c.signedPostAsGetMeta(ctx, orderURL, &order)
		if err != nil {
			return "", fmt.Errorf("poll order: %w", err)
		}
		if order.Status == "valid" && order.Certificate != "" {
			return order.Certificate, nil
		}
		if order.Status == "invalid" {
			return "", errors.New("ACME order transitioned to invalid")
		}
		wait := c.effectivePollWait(retryAfter, deadline)
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(wait):
		}
	}
	return "", errors.New("timed out waiting for certificate URL")
}

func (c *Client) pollStatusWithRetryAfter(ctx context.Context, targetURL, want, fail string) error {
	deadline := time.Now().Add(c.PollTimeout)
	for time.Now().Before(deadline) {
		var resp struct {
			Status string `json:"status"`
		}
		_, retryAfter, err := c.signedPostAsGetMeta(ctx, targetURL, &resp)
		if err != nil {
			return err
		}
		if resp.Status == want {
			return nil
		}
		if resp.Status == fail {
			return fmt.Errorf("resource status became %s", fail)
		}
		wait := c.effectivePollWait(retryAfter, deadline)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return errors.New("timed out polling ACME resource")
}

func (c *Client) effectivePollWait(retryAfter time.Duration, deadline time.Time) time.Duration {
	wait := c.PollInterval
	if retryAfter > 0 {
		wait = retryAfter
	}
	if wait > maxRetryAfterWait {
		wait = maxRetryAfterWait
	}
	if wait <= 0 {
		wait = 10 * time.Millisecond
	}
	if rem := time.Until(deadline); rem > 0 && wait > rem {
		wait = rem
	}
	return wait
}

func parseRetryAfter(hdr string) time.Duration {
	s := strings.TrimSpace(hdr)
	if s == "" {
		return 0
	}
	if secs, err := strconv.Atoi(s); err == nil && secs >= 0 {
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfterWait {
			return maxRetryAfterWait
		}
		return d
	}
	if t, err := http.ParseTime(s); err == nil {
		if d := time.Until(t); d > 0 {
			if d > maxRetryAfterWait {
				return maxRetryAfterWait
			}
			return d
		}
	}
	return 0
}
