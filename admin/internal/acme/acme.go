// Package acme implements a 100% pure-stdlib RFC 8555 ACME v2 HTTP-01 client
// plus a hot-reloadable panel TLS CertManager with ECDSA P-256 auto-generation.
package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	ProductionDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"
	StagingDirectoryURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	RenewBefore            = 30 * 24 * time.Hour
	maxACMERespBytes       = 1 * 1024 * 1024
	maxBadNonceRetries     = 3
	renewLockFile          = "acme-renew.lock"
)

var (
	tokenRE          = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	ErrInvalidToken  = errors.New("invalid ACME HTTP-01 challenge token")
	ErrChallengeFail = errors.New("ACME HTTP-01 challenge failed")
)

// CertManager manages the panel TLS certificate with zero-downtime hot reload.
type CertManager struct {
	certPath string
	keyPath  string

	mu          sync.RWMutex
	cert        *tls.Certificate
	fingerprint string
	notAfter    time.Time
}

// NewCertManager loads an existing panel TLS pair or generates a self-signed ECDSA P-256 cert.
// If panel.crt or panel.key already exists on disk but fails to load, NewCertManager returns an
// explicit error instead of silently clobbering existing certificate material.
func NewCertManager(tlsDir, extraDomain string) (*CertManager, error) {
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return nil, err
	}
	cm := &CertManager{
		certPath: filepath.Join(tlsDir, "panel.crt"),
		keyPath:  filepath.Join(tlsDir, "panel.key"),
	}
	_, certErr := os.Lstat(cm.certPath)
	_, keyErr := os.Lstat(cm.keyPath)
	if !errors.Is(certErr, os.ErrNotExist) || !errors.Is(keyErr, os.ErrNotExist) {
		if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat existing panel cert %s: %w", cm.certPath, certErr)
		}
		if keyErr != nil && !errors.Is(keyErr, os.ErrNotExist) {
			return nil, fmt.Errorf("stat existing panel key %s: %w", cm.keyPath, keyErr)
		}
		if err := cm.Reload(); err != nil {
			return nil, fmt.Errorf("refusing to overwrite existing unreadable panel TLS pair (%s, %s): %w", cm.certPath, cm.keyPath, err)
		}
		return cm, nil
	}
	if err := generateSelfSigned(cm.certPath, cm.keyPath, extraDomain); err != nil {
		return nil, err
	}
	if err := cm.Reload(); err != nil {
		return nil, err
	}
	return cm, nil
}

// Reload loads certPath & keyPath atomically into memory.
func (cm *CertManager) Reload() error {
	pair, err := tls.LoadX509KeyPair(cm.certPath, cm.keyPath)
	if err != nil {
		return err
	}
	if len(pair.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	pair.Leaf = leaf
	fp := auth.FormatFingerprint(leaf.Raw)

	cm.mu.Lock()
	cm.cert = &pair
	cm.fingerprint = fp
	cm.notAfter = leaf.NotAfter
	cm.mu.Unlock()
	return nil
}

// InstallAndReload verifies, atomically installs certPEM/keyPEM, and hot-reloads GetCertificate.
// If writing either file or reloading fails, the previous cert+key pair is restored atomically.
func (cm *CertManager) InstallAndReload(certPEM, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("invalid TLS key pair: %w", err)
	}
	return installCertPairAtomic(cm.certPath, cm.keyPath, certPEM, keyPEM, cm.Reload)
}

func snapshotOptionalFile(path string) (data []byte, exists bool, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return raw, true, nil
}

func restoreOptionalFile(path string, data []byte, exists bool, perm os.FileMode) error {
	if !exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return store.AtomicWrite(path, data, perm)
}

func installCertPairAtomic(certPath, keyPath string, certPEM, keyPEM []byte, reloadFn func() error) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("invalid TLS key pair: %w", err)
	}
	oldCert, oldCertExists, err := snapshotOptionalFile(certPath)
	if err != nil {
		return fmt.Errorf("snapshot existing cert %s: %w", certPath, err)
	}
	oldKey, oldKeyExists, err := snapshotOptionalFile(keyPath)
	if err != nil {
		return fmt.Errorf("snapshot existing key %s: %w", keyPath, err)
	}
	rollback := func(cause error) error {
		var rbErrs []string
		if rerr := restoreOptionalFile(keyPath, oldKey, oldKeyExists, 0o600); rerr != nil {
			rbErrs = append(rbErrs, "restore key: "+rerr.Error())
		}
		if rerr := restoreOptionalFile(certPath, oldCert, oldCertExists, 0o644); rerr != nil {
			rbErrs = append(rbErrs, "restore cert: "+rerr.Error())
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (pair rollback failed: %s)", cause, strings.Join(rbErrs, "; "))
		}
		return cause
	}
	if err := store.AtomicWrite(keyPath, keyPEM, 0o600); err != nil {
		return rollback(err)
	}
	if err := store.AtomicWrite(certPath, certPEM, 0o644); err != nil {
		return rollback(err)
	}
	if reloadFn != nil {
		if err := reloadFn(); err != nil {
			return rollback(fmt.Errorf("certificate installed but reload callback failed: %w", err))
		}
	}
	return nil
}

// GetCertificate implements tls.Config.GetCertificate for zero-downtime hot reload.
func (cm *CertManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	if cm.cert == nil {
		return nil, errors.New("panel TLS certificate not loaded")
	}
	return cm.cert, nil
}

// Fingerprint returns the SHA-256 fingerprint of the active leaf certificate.
func (cm *CertManager) Fingerprint() string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.fingerprint
}

// NotAfter returns the expiry timestamp of the active leaf certificate.
func (cm *CertManager) NotAfter() time.Time {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.notAfter
}

// CertPath returns the active panel certificate file path.
func (cm *CertManager) CertPath() string { return cm.certPath }

// KeyPath returns the active panel private key file path.
func (cm *CertManager) KeyPath() string { return cm.keyPath }

func generateSelfSigned(certPath, keyPath, extraDomain string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	dnsNames := []string{"localhost"}
	if extraDomain != "" && config.ValidateDomain(extraDomain) == nil {
		dnsNames = append(dnsNames, extraDomain)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "litehttpd-admin",
			Organization: []string{"LiteHTTPD"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := store.AtomicWrite(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return store.AtomicWrite(certPath, certPEM, 0o644)
}

// IssuedCert holds paths and metadata for an issued domain certificate.
type IssuedCert struct {
	CertID        string    `json:"cert_id,omitempty"`
	Domain        string    `json:"domain"`
	Domains       []string  `json:"domains,omitempty"`
	Challenge     string    `json:"challenge,omitempty"`
	DNSProviderID string    `json:"dns_provider_id,omitempty"`
	Version       string    `json:"version,omitempty"`
	CertPath      string    `json:"cert_path"`
	KeyPath       string    `json:"key_path"`
	NotAfter      time.Time `json:"not_after"`
	Reused        bool      `json:"reused"`
}

// Client is a pure-stdlib ACME v2 (RFC 8555) HTTP-01 and DNS-01 client.
type Client struct {
	Store             *store.Store
	DirectoryURL      string
	Email             string
	ChallengeDir      string
	HTTPClient        *http.Client
	PollInterval      time.Duration
	PollTimeout       time.Duration
	DNSPollInterval   time.Duration
	DNSPollTimeout    time.Duration
	TXTResolver       TXTResolver
	Vault             *Vault
	OnCertUpdated     func(domain, certPath, keyPath string) error
	OnSiteCertUpdated func(certID string, domains []string, certPath, keyPath string) error

	cfgMu  sync.RWMutex
	acctMu sync.Mutex
	txMu   sync.Mutex

	mu              sync.Mutex
	directory       *directoryResp
	accountKey      *ecdsa.PrivateKey
	accountURL      string
	nonces          []string
	activeDNSOwners map[string]bool
	certLocksMu     sync.Mutex
	certLocks       map[string]*sync.Mutex
}

type directoryResp struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
}

type acmeError struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (e *acmeError) Error() string {
	return fmt.Sprintf("acme error %d (%s): %s", e.Status, e.Type, e.Detail)
}

// NewClient constructs an ACME v2 client backed by Store.
func NewClient(st *store.Store, challengeDir, dirURL, email string) *Client {
	if dirURL == "" {
		dirURL = ProductionDirectoryURL
	}
	return &Client{
		Store:        st,
		DirectoryURL: dirURL,
		Email:        email,
		ChallengeDir: challengeDir,
		HTTPClient:   netguard.NewHTTPClient(netguard.PolicyPublicOnly, 30*time.Second, nil),
		PollInterval: 2 * time.Second,
		PollTimeout:  90 * time.Second,
	}
}

// SetConfig updates DirectoryURL and Email atomically under lock.
// Changing DirectoryURL clears cached directory metadata, account URL/key, and nonces
// so staging <-> production switches never reuse stale account state.
func (c *Client) SetConfig(dirURL, email string) error {
	dirURL = strings.TrimSpace(dirURL)
	email = strings.TrimSpace(email)
	if email != "" {
		addr, err := mail.ParseAddress(email)
		if err != nil || addr.Address != email {
			return fmt.Errorf("invalid ACME contact email %q", email)
		}
	}
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if dirURL != "" && dirURL != c.DirectoryURL {
		c.DirectoryURL = dirURL
		c.directory = nil
		c.accountURL = ""
		c.accountKey = nil
		c.nonces = nil
	}
	c.Email = email
	return nil
}

func (c *Client) accountKeyFilename(dirURL string) string {
	switch dirURL {
	case StagingDirectoryURL:
		return "account-staging.key"
	case ProductionDirectoryURL:
		return "account-prod.key"
	default:
		sum := sha256.Sum256([]byte(dirURL))
		return fmt.Sprintf("account-%x.key", sum[:8])
	}
}

// CertPathsForID returns the persistent cert and key file paths for a canonical certID.
func (c *Client) CertPathsForID(certID string) (certPath, keyPath string) {
	dir := filepath.Join(c.Store.Dir(), "acme", "certs", certID)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
}

// CertPaths returns the persistent cert and key file paths for domain.
func (c *Client) CertPaths(domain string) (certPath, keyPath string) {
	return c.CertPathsForID(SafeCertDirName(domain))
}

// NeedsRenewalDomains checks whether certID lacks a valid certificate covering all
// domains or expires within RenewBefore.
func (c *Client) NeedsRenewalDomains(certID string, domains []string, now time.Time) (bool, time.Time) {
	certPath, keyPath := c.CertPathsForID(certID)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(pair.Certificate) == 0 {
		return true, time.Time{}
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return true, time.Time{}
	}
	if err := leafMatchesAllDomains(leaf, domains); err != nil {
		return true, leaf.NotAfter
	}
	if now.Before(leaf.NotBefore.Add(-5 * time.Minute)) {
		return true, leaf.NotAfter
	}
	return leaf.NotAfter.Sub(now) < RenewBefore, leaf.NotAfter
}

// NeedsRenewal checks whether domain lacks a valid certificate or expires within RenewBefore.
func (c *Client) NeedsRenewal(domain string, now time.Time) (bool, time.Time) {
	clean := strings.ToLower(strings.TrimSpace(domain))
	return c.NeedsRenewalDomains(SafeCertDirName(clean), []string{clean}, now)
}

// EnsureCertificate obtains or renews an HTTP-01 certificate for domain under flock
// and installs it through the recoverable versioned cert transaction.
// Existing valid certificates are never overwritten on failure.
func (c *Client) EnsureCertificate(ctx context.Context, domain string, force bool) (IssuedCert, error) {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.ensureCertificateLocked(ctx, domain, force)
}

func (c *Client) ensureCertificateLocked(ctx context.Context, domain string, force bool) (IssuedCert, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if err := config.ValidateDomain(domain); err != nil {
		return IssuedCert{}, err
	}
	certID := SafeCertDirName(domain)
	unlock := c.lockCertID(certID)
	defer unlock()

	var out IssuedCert
	err := c.Store.LockFile(renewLockFile, func() error {
		certPath, keyPath := c.CertPathsForID(certID)
		if !force {
			needs, notAfter := c.NeedsRenewalDomains(certID, []string{domain}, time.Now().UTC())
			if !needs {
				out = IssuedCert{
					CertID:    certID,
					Domain:    domain,
					Domains:   []string{domain},
					Challenge: ChallengeHTTP01,
					CertPath:  certPath,
					KeyPath:   keyPath,
					NotAfter:  notAfter,
					Reused:    true,
				}
				return nil
			}
		}
		certPEM, keyPEM, notAfter, err := c.issueHTTP01(ctx, domain)
		if err != nil {
			c.updateCertMetaError(certID, err.Error())
			return err
		}
		c.mu.Lock()
		dirURL := c.DirectoryURL
		c.mu.Unlock()
		meta := CertMeta{
			CertID:        certID,
			Domains:       []string{domain},
			DirectoryURL:  dirURL,
			Challenge:     ChallengeHTTP01,
			CertPath:      certPath,
			KeyPath:       keyPath,
			LastRenewedAt: time.Now().UTC().Format(time.RFC3339),
		}
		reloadFn := c.buildReloadCallback(certID, []string{domain}, certPath, keyPath)
		ver, err := c.installVersionedCertTx(certID, []string{domain}, certPEM, keyPEM, &meta, reloadFn)
		if err != nil {
			c.updateCertMetaError(certID, err.Error())
			return err
		}
		out = IssuedCert{
			CertID:    certID,
			Domain:    domain,
			Domains:   []string{domain},
			Challenge: ChallengeHTTP01,
			Version:   ver,
			CertPath:  certPath,
			KeyPath:   keyPath,
			NotAfter:  notAfter,
			Reused:    false,
		}
		return nil
	})
	return out, err
}

// StartRenewalLoop runs one immediate renewal pass at startup, then periodic checks
// for all managed cert_meta.json entries and legacy domains returned by domainsFn.
// The returned channel is closed when the background goroutine exits.
func (c *Client) StartRenewalLoop(ctx context.Context, interval time.Duration, domainsFn func() []string) <-chan struct{} {
	done := make(chan struct{})
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	runOnce := func() {
		if ctx.Err() != nil {
			return
		}
		var legacy []string
		if domainsFn != nil {
			legacy = domainsFn()
		}
		if ctx.Err() != nil {
			return
		}
		c.RenewManagedCerts(ctx, c.Vault, legacy)
	}
	go func() {
		defer close(done)
		if ctx.Err() != nil {
			return
		}
		runOnce()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()
	return done
}

func (c *Client) issueHTTP01(ctx context.Context, domain string) (certPEM, keyPEM []byte, notAfter time.Time, err error) {
	if derr := c.ensureDirectory(ctx); derr != nil {
		return nil, nil, time.Time{}, derr
	}
	if aerr := c.ensureAccount(ctx); aerr != nil {
		return nil, nil, time.Time{}, aerr
	}

	// Create order.
	orderReq := map[string]any{
		"identifiers": []map[string]string{{"type": "dns", "value": domain}},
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
	orderURL, err := c.signedPost(ctx, newOrderURL, orderReq, &order)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("newOrder: %w", err)
	}
	if len(order.Authorizations) == 0 || order.Finalize == "" {
		return nil, nil, time.Time{}, errors.New("ACME order missing authorizations or finalize URL")
	}

	// Fetch authorization & HTTP-01 challenge.
	for _, authzURL := range order.Authorizations {
		var authz struct {
			Status     string `json:"status"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if _, aerr := c.signedPostAsGet(ctx, authzURL, &authz); aerr != nil {
			return nil, nil, time.Time{}, fmt.Errorf("fetch authorization: %w", aerr)
		}
		if authz.Status == "valid" {
			continue
		}
		var chURL, chToken string
		for _, ch := range authz.Challenges {
			if ch.Type == "http-01" {
				chURL = ch.URL
				chToken = ch.Token
				break
			}
		}
		if chURL == "" || !tokenRE.MatchString(chToken) {
			return nil, nil, time.Time{}, ErrInvalidToken
		}

		keyAuth, kerr := c.keyAuthorization(chToken)
		if kerr != nil {
			return nil, nil, time.Time{}, kerr
		}
		cleanup, cerr := c.writeChallengeFile(chToken, keyAuth)
		if cerr != nil {
			return nil, nil, time.Time{}, cerr
		}

		// Notify ACME server challenge is ready and poll authorization.
		_, trigErr := c.signedPost(ctx, chURL, map[string]any{}, nil)
		var pollErr error
		if trigErr == nil {
			pollErr = c.pollStatus(ctx, authzURL, "valid", "invalid")
		}
		cleanup()
		if trigErr != nil {
			return nil, nil, time.Time{}, fmt.Errorf("trigger challenge: %w", trigErr)
		}
		if pollErr != nil {
			return nil, nil, time.Time{}, fmt.Errorf("%w: %w", ErrChallengeFail, pollErr)
		}
	}

	// Generate domain ECDSA P-256 key and CSR.
	domKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: domain},
		DNSNames: []string{domain},
	}, domKey)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	var finResp struct {
		Status      string `json:"status"`
		Certificate string `json:"certificate"`
	}
	if _, ferr := c.signedPost(ctx, order.Finalize, map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	}, &finResp); ferr != nil {
		return nil, nil, time.Time{}, fmt.Errorf("finalize order: %w", ferr)
	}

	certURL := finResp.Certificate
	if certURL == "" {
		deadline := time.Now().Add(c.PollTimeout)
		for time.Now().Before(deadline) {
			if _, perr := c.signedPostAsGet(ctx, orderURL, &order); perr != nil {
				return nil, nil, time.Time{}, fmt.Errorf("poll order: %w", perr)
			}
			if order.Status == "valid" && order.Certificate != "" {
				certURL = order.Certificate
				break
			}
			if order.Status == "invalid" {
				return nil, nil, time.Time{}, errors.New("ACME order transitioned to invalid")
			}
			select {
			case <-ctx.Done():
				return nil, nil, time.Time{}, ctx.Err()
			case <-time.After(c.PollInterval):
			}
		}
	}
	if certURL == "" {
		return nil, nil, time.Time{}, errors.New("timed out waiting for certificate URL")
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

	pair, err := tls.X509KeyPair(rawCert, keyPEM)
	if err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("issued certificate failed keypair verification: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, nil, time.Time{}, errors.New("issued certificate failed keypair verification: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return nil, nil, time.Time{}, fmt.Errorf("issued certificate does not match %s: %w", domain, err)
	}
	return rawCert, keyPEM, leaf.NotAfter, nil
}

func (c *Client) writeChallengeFile(token, keyAuth string) (func(), error) {
	if !tokenRE.MatchString(token) {
		return nil, ErrInvalidToken
	}
	if err := os.MkdirAll(c.ChallengeDir, 0o755); err != nil { //nolint:gosec // G301: ACME challenge dir must be traversable by OLS worker
		return nil, err
	}
	if err := os.Chmod(c.ChallengeDir, 0o755); err != nil { //nolint:gosec // G302: ensure 0755 under UMask=0077
		return nil, err
	}
	root, err := os.OpenRoot(c.ChallengeDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	var randBytes [8]byte
	if _, rerr := rand.Read(randBytes[:]); rerr != nil {
		return nil, fmt.Errorf("generate challenge temp suffix: %w", rerr)
	}
	tmpName := "." + token + ".tmp-" + hex.EncodeToString(randBytes[:])
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		}
	}()
	if _, err := f.WriteString(keyAuth); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return nil, err
	}
	if err := f.Chmod(0o644); err != nil { //nolint:gosec // G302: HTTP-01 challenge token must be readable by OLS worker
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := root.Rename(tmpName, token); err != nil {
		return nil, err
	}
	cleanupTmp = false

	cleanup := func() {
		if r, rerr := os.OpenRoot(c.ChallengeDir); rerr == nil {
			_ = r.Remove(token) //nolint:errcheck // best-effort challenge cleanup
			_ = r.Close()       //nolint:errcheck // best-effort dir handle close
		}
	}
	return cleanup, nil
}

func (c *Client) pollStatus(ctx context.Context, url, want, fail string) error {
	deadline := time.Now().Add(c.PollTimeout)
	for time.Now().Before(deadline) {
		var resp struct {
			Status string `json:"status"`
		}
		if _, err := c.signedPostAsGet(ctx, url, &resp); err != nil {
			return err
		}
		if resp.Status == want {
			return nil
		}
		if resp.Status == fail {
			return fmt.Errorf("resource status became %s", fail)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.PollInterval):
		}
	}
	return errors.New("timed out polling ACME resource")
}

func (c *Client) ensureDirectory(ctx context.Context) error {
	c.mu.Lock()
	if c.directory != nil {
		c.mu.Unlock()
		return nil
	}
	dirURL := c.DirectoryURL
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch ACME directory HTTP %d", resp.StatusCode)
	}
	var dir directoryResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxACMERespBytes)).Decode(&dir); err != nil {
		return err
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return errors.New("incomplete ACME directory response")
	}
	c.mu.Lock()
	if c.DirectoryURL == dirURL {
		c.directory = &dir
	}
	c.mu.Unlock()
	return nil
}

func (c *Client) ensureAccount(ctx context.Context) error {
	c.acctMu.Lock()
	defer c.acctMu.Unlock()

	c.mu.Lock()
	hasKey := c.accountKey != nil
	hasURL := c.accountURL != ""
	dirURL := c.DirectoryURL
	email := c.Email
	var newAccountURL string
	if c.directory != nil {
		newAccountURL = c.directory.NewAccount
	}
	c.mu.Unlock()

	if hasKey && hasURL {
		return nil
	}

	if !hasKey {
		keyPath := filepath.Join(c.Store.Dir(), "acme", c.accountKeyFilename(dirURL))
		var key *ecdsa.PrivateKey
		raw, _, rerr := store.ReadRegularBounded(keyPath, 64*1024)
		switch {
		case rerr == nil:
			block, _ := pem.Decode(raw)
			if block == nil {
				return fmt.Errorf("corrupt ACME account key %s: missing PEM block", keyPath)
			}
			parsed, perr := x509.ParseECPrivateKey(block.Bytes)
			if perr != nil {
				return fmt.Errorf("corrupt ACME account key %s: %w", keyPath, perr)
			}
			key = parsed
		case !errors.Is(rerr, os.ErrNotExist):
			return fmt.Errorf("read ACME account key %s: %w", keyPath, rerr)
		default:
			var err error
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return err
			}
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
				return err
			}
			if err := store.AtomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
				return err
			}
		}
		c.mu.Lock()
		c.accountKey = key
		c.mu.Unlock()
	}

	if hasURL {
		return nil
	}
	if newAccountURL == "" {
		return errors.New("ACME directory metadata missing newAccount URL")
	}

	payload := map[string]any{
		"termsOfServiceAgreed": true,
	}
	if email != "" {
		payload["contact"] = []string{"mailto:" + email}
	}
	loc, err := c.signedPostWithJWK(ctx, newAccountURL, payload, nil)
	if err != nil {
		return fmt.Errorf("newAccount: %w", err)
	}
	if loc == "" {
		return errors.New("ACME newAccount did not return Location header")
	}
	c.mu.Lock()
	if c.DirectoryURL == dirURL {
		c.accountURL = loc
	}
	c.mu.Unlock()
	return nil
}

func (c *Client) jwkCanonical() (jwk map[string]string, canonical []byte, err error) {
	c.mu.Lock()
	pub := c.accountKey.PublicKey
	c.mu.Unlock()
	raw, err := pub.Bytes()
	if err != nil {
		return nil, nil, fmt.Errorf("encode P-256 public key: %w", err)
	}
	if len(raw) != 65 || raw[0] != 0x04 {
		return nil, nil, errors.New("encode P-256 public key: unexpected uncompressed point format")
	}
	x := base64.RawURLEncoding.EncodeToString(raw[1:33])
	y := base64.RawURLEncoding.EncodeToString(raw[33:65])
	// RFC 7638 canonical lexicographical JSON (no whitespace).
	canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, x, y)
	return map[string]string{"crv": "P-256", "kty": "EC", "x": x, "y": y}, []byte(canon), nil
}

func (c *Client) keyAuthorization(token string) (string, error) {
	_, canon, err := c.jwkCanonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return token + "." + base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func (c *Client) getNonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	if n := len(c.nonces); n > 0 {
		nonce := c.nonces[n-1]
		c.nonces = c.nonces[:n-1]
		c.mu.Unlock()
		return nonce, nil
	}
	var newNonceURL string
	if c.directory != nil {
		newNonceURL = c.directory.NewNonce
	}
	c.mu.Unlock()
	if newNonceURL == "" {
		return "", errors.New("ACME directory metadata missing newNonce URL")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, newNonceURL, http.NoBody)
	if err != nil {
		return "", err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close() //nolint:errcheck // best-effort response body close
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errors.New("ACME newNonce returned empty Replay-Nonce")
	}
	return nonce, nil
}

func (c *Client) saveNonce(resp *http.Response) {
	if nonce := resp.Header.Get("Replay-Nonce"); nonce != "" {
		c.mu.Lock()
		if len(c.nonces) < 8 {
			c.nonces = append(c.nonces, nonce)
		}
		c.mu.Unlock()
	}
}

func (c *Client) signedPost(ctx context.Context, url string, payload, out any) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return c.doJWS(ctx, url, body, false, out)
}

func (c *Client) signedPostWithJWK(ctx context.Context, url string, payload, out any) (string, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return c.doJWS(ctx, url, body, true, out)
}

func (c *Client) signedPostAsGet(ctx context.Context, url string, out any) (string, error) {
	loc, _, err := c.doJWSMeta(ctx, url, nil, false, out)
	return loc, err
}

func (c *Client) signedPostAsGetMeta(ctx context.Context, url string, out any) (loc string, retryAfter time.Duration, err error) {
	return c.doJWSMeta(ctx, url, nil, false, out)
}

func (c *Client) downloadCert(ctx context.Context, url string) ([]byte, error) {
	for attempt := 0; attempt <= maxBadNonceRetries; attempt++ {
		nonce, err := c.getNonce(ctx)
		if err != nil {
			return nil, err
		}
		jwsBytes, err := c.signJWS(url, nil, nonce, false)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jwsBytes))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		req.Header.Set("Accept", "application/pem-certificate-chain")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		c.saveNonce(resp)
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxACMERespBytes))
		_ = resp.Body.Close() //nolint:errcheck // best-effort response body close
		if rerr != nil {
			return nil, rerr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return data, nil
		}
		var ae acmeError
		if json.Unmarshal(data, &ae) == nil && strings.Contains(ae.Type, "badNonce") && attempt < maxBadNonceRetries {
			continue
		}
		return nil, fmt.Errorf("download certificate HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	return nil, errors.New("exceeded badNonce retries downloading certificate")
}

func (c *Client) doJWS(ctx context.Context, url string, payload []byte, useJWK bool, out any) (string, error) {
	loc, _, err := c.doJWSMeta(ctx, url, payload, useJWK, out)
	return loc, err
}

func (c *Client) doJWSMeta(ctx context.Context, url string, payload []byte, useJWK bool, out any) (loc string, retryAfter time.Duration, err error) {
	for attempt := 0; attempt <= maxBadNonceRetries; attempt++ {
		nonce, err := c.getNonce(ctx)
		if err != nil {
			return "", 0, err
		}
		jwsBytes, err := c.signJWS(url, payload, nonce, useJWK)
		if err != nil {
			return "", 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(jwsBytes))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return "", 0, err
		}
		c.saveNonce(resp)
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxACMERespBytes))
		loc = resp.Header.Get("Location")
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		status := resp.StatusCode
		_ = resp.Body.Close() //nolint:errcheck // best-effort response body close
		if rerr != nil {
			return "", 0, rerr
		}
		if status >= 200 && status < 300 {
			if out != nil && len(bytes.TrimSpace(data)) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return "", 0, err
				}
			}
			return loc, retryAfter, nil
		}
		var ae acmeError
		if json.Unmarshal(data, &ae) == nil {
			ae.Status = status
			if strings.Contains(ae.Type, "badNonce") && attempt < maxBadNonceRetries {
				continue
			}
			return "", 0, &ae
		}
		return "", 0, fmt.Errorf("ACME HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	return "", 0, errors.New("exceeded ACME badNonce retry limit")
}

func (c *Client) signJWS(url string, payload []byte, nonce string, useJWK bool) ([]byte, error) {
	prot := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   url,
	}
	if useJWK {
		jwk, _, err := c.jwkCanonical()
		if err != nil {
			return nil, err
		}
		prot["jwk"] = jwk
	} else {
		c.mu.Lock()
		kid := c.accountURL
		c.mu.Unlock()
		prot["kid"] = kid
	}
	protJSON, err := json.Marshal(prot)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
	payloadB64 := ""
	if payload != nil {
		payloadB64 = base64.RawURLEncoding.EncodeToString(payload)
	}
	signingInput := protB64 + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))

	c.mu.Lock()
	key := c.accountKey
	c.mu.Unlock()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var sig [64]byte
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])

	envelope := map[string]string{
		"protected": protB64,
		"payload":   payloadB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig[:]),
	}
	return json.Marshal(envelope)
}

var _ crypto.Signer = (*ecdsa.PrivateKey)(nil)
