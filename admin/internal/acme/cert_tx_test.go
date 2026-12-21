package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func makeTestSelfSignedPair(t *testing.T, sans []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sans[0]},
		DNSNames:     sans,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestVersionedCertTxRollbackSecondaryReloadAndRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(st, filepath.Join(dir, "ch"), "", "")
	domains := []string{"*.example.com", "example.com"}
	certID, norm, err := CanonicalCertID(domains)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	v1Cert, v1Key := makeTestSelfSignedPair(t, norm, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	v2Cert, v2Key := makeTestSelfSignedPair(t, norm, now.Add(-time.Hour), now.Add(120*24*time.Hour))
	badCert, badKey := makeTestSelfSignedPair(t, []string{"other.example.net"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	// Pre-commit validation rejects mismatched domain and mismatched keypair.
	if _, verr := c.installVersionedCertTx(certID, norm, badCert, badKey, nil, nil); verr == nil {
		t.Fatal("expected rejection for certificate missing requested SANs")
	}
	if _, verr := c.installVersionedCertTx(certID, norm, v1Cert, v2Key, nil, nil); verr == nil {
		t.Fatal("expected rejection for mismatched cert/key pair")
	}

	// Install v1 cleanly with metadata persisted inside the transaction.
	metaV1 := CertMeta{
		CertID:    certID,
		Domains:   norm,
		Challenge: ChallengeDNS01,
		CertPath:  filepath.Join(st.Dir(), "acme", "certs", certID, "fullchain.pem"),
		KeyPath:   filepath.Join(st.Dir(), "acme", "certs", certID, "privkey.pem"),
	}
	var metaObservedDuringReload bool
	ver1, err := c.installVersionedCertTx(certID, norm, v1Cert, v1Key, &metaV1, func() error {
		_, jstat := os.Stat(st.Path(txJournalFile))
		metaObservedDuringReload = jstat == nil
		return nil
	})
	if err != nil || ver1 == "" {
		t.Fatalf("install v1 failed: ver=%q err=%v", ver1, err)
	}
	if !metaObservedDuringReload {
		t.Fatal("expected tx_journal.json present during reload callback")
	}
	gotMeta, merr := c.GetCertMeta(certID)
	if merr != nil || gotMeta.ActiveVersion != ver1 {
		t.Fatalf("expected cert_meta.json updated with ActiveVersion=%q, got %+v err=%v", ver1, gotMeta, merr)
	}

	// Poison meta.ActiveVersion to stale value; backup snapshot must still capture ACTUAL on-disk v1 bytes!
	gotMeta.ActiveVersion = "stale-nonexistent-ver"
	if rerr := c.recordCertMeta(gotMeta); rerr != nil {
		t.Fatal(rerr)
	}

	// Reload failure rolls back files AND invokes reload a second time.
	// When secondary reload fails, tx_journal.json MUST be retained with stage="rollback_reload_pending".
	var calls atomic.Int32
	_, err = c.installVersionedCertTx(certID, norm, v2Cert, v2Key, nil, func() error {
		n := calls.Add(1)
		if n == 1 {
			return errors.New("primary ols reload failed")
		}
		return errors.New("secondary ols restore reload failed")
	})
	if err == nil {
		t.Fatal("expected reload failure error")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 reload calls (initial + rollback restore), got %d", calls.Load())
	}
	if !strings.Contains(err.Error(), "primary ols reload failed") || !strings.Contains(err.Error(), "secondary ols restore reload failed") {
		t.Fatalf("expected both primary and secondary reload errors in message, got: %v", err)
	}
	var retained txJournal
	if jerr := st.ReadJSON(txJournalFile, &retained); jerr != nil {
		t.Fatalf("expected tx_journal.json retained after secondary reload failure, got %v", jerr)
	}
	if retained.Stage != txStageRollbackReloadPending || !strings.HasPrefix(retained.PrevVer, "backup-") {
		t.Fatalf("unexpected retained journal: %+v", retained)
	}
	certPath, keyPath := c.CertPathsForID(certID)
	afterCert, _ := os.ReadFile(certPath)
	afterKey, _ := os.ReadFile(keyPath)
	if !bytes.Equal(afterCert, v1Cert) || !bytes.Equal(afterKey, v1Key) {
		t.Fatal("expected active files rolled back to v1")
	}

	// RecoverPendingTransactions retries reload for rollback_reload_pending:
	// failing callback must KEEP journal; succeeding callback must CLEAR it.
	var panelDomains []string
	var panelMu sync.Mutex
	var failRecovery atomic.Bool
	failRecovery.Store(true)
	c.OnCertUpdated = func(dom, _, _ string) error {
		panelMu.Lock()
		panelDomains = append(panelDomains, dom)
		panelMu.Unlock()
		if failRecovery.Load() {
			return errors.New("still down")
		}
		return nil
	}
	if rerr := c.RecoverPendingTransactions(); rerr == nil {
		t.Fatal("expected RecoverPendingTransactions error while reload still fails")
	}
	if _, serr := os.Stat(st.Path(txJournalFile)); serr != nil {
		t.Fatal("expected tx_journal.json kept until recovery reload succeeds")
	}
	failRecovery.Store(false)
	panelMu.Lock()
	panelDomains = nil
	panelMu.Unlock()
	if rerr := c.RecoverPendingTransactions(); rerr != nil {
		t.Fatalf("expected RecoverPendingTransactions to succeed once reload works: %v", rerr)
	}
	if _, serr := os.Stat(st.Path(txJournalFile)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected tx_journal.json removed after recovery reload succeeds")
	}
	panelMu.Lock()
	gotPanelDomains := strings.Join(panelDomains, ",")
	panelMu.Unlock()
	if gotPanelDomains != strings.Join(norm, ",") {
		t.Fatalf("expected OnCertUpdated invoked for EVERY SAN (%v), got %q", norm, gotPanelDomains)
	}
	c.OnCertUpdated = nil

	// Simulate crash mid-transaction (tx_journal.json at stage="switching" with corrupted active cert).
	if err := store.AtomicWrite(certPath, v2Cert, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.writeTxJournal(txJournal{
		CertID:    certID,
		Domains:   norm,
		Stage:     txStageSwitching,
		PrevVer:   retained.PrevVer,
		NextVer:   "interrupted",
		CertPath:  certPath,
		KeyPath:   keyPath,
		CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	var recoveredReload atomic.Int32
	c.OnSiteCertUpdated = func(gotID string, _ []string, _, _ string) error {
		if gotID == certID {
			recoveredReload.Add(1)
		}
		return nil
	}
	if err := c.RecoverPendingTransactions(); err != nil {
		t.Fatalf("RecoverPendingTransactions failed: %v", err)
	}
	afterRecCert, _ := os.ReadFile(certPath)
	if !bytes.Equal(afterRecCert, v1Cert) {
		t.Fatal("expected RecoverPendingTransactions to restore v1")
	}
	if recoveredReload.Load() != 1 {
		t.Fatalf("expected recovery reload callback once, got %d", recoveredReload.Load())
	}
	if _, serr := os.Stat(st.Path(txJournalFile)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected tx_journal.json removed after recovery")
	}

	// Concurrent cert installs must be globally serialized under txMu + txJournalLock.
	var inReload atomic.Int32
	var maxConcurrent atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			dom := []string{"site" + string(rune('a'+idx)) + ".example.test"}
			cid, n, _ := CanonicalCertID(dom)
			cp, kp := makeTestSelfSignedPair(t, n, now.Add(-time.Hour), now.Add(90*24*time.Hour))
			_, txErr := c.installVersionedCertTx(cid, n, cp, kp, &CertMeta{CertID: cid, Domains: n, Challenge: ChallengeHTTP01}, func() error {
				cur := inReload.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				inReload.Add(-1)
				return nil
			})
			if txErr != nil {
				errs <- txErr
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for txErr := range errs {
		t.Fatalf("concurrent installVersionedCertTx failed: %v", txErr)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("expected global serialization (maxConcurrent=1), got %d", maxConcurrent.Load())
	}
}

func TestRenewManagedCertsDNS01HTTP01AndSkipsCustomCerts(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)
	fakeDNS := newFakeDNSProvider()
	var whCalls atomic.Int32
	whMux := http.NewServeMux()
	whMux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		var p webhookPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		switch p.Action {
		case "present":
			whCalls.Add(1)
			recID, _ := fakeDNS.Present(r.Context(), p.FQDN, p.Value)
			_, _ = w.Write([]byte(`{"record_id":"` + recID + `"}`))
			return
		case "cleanup":
			_ = fakeDNS.Cleanup(r.Context(), p.FQDN, p.Value, p.RecordID)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	whSrv := httptest.NewServer(whMux)
	defer whSrv.Close()

	provView, err := v.Create(DNSProviderInput{
		Name:    "wh-renew",
		Type:    ProviderTypeWebhook,
		Webhook: &WebhookCredentials{EndpointURL: whSrv.URL + "/hook", AllowLoopback: boolPtr(true)},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, _ := newMockDNS01ACMEServer(t, fakeDNS, false)
	c := NewClient(st, filepath.Join(dir, "ch"), srv.URL+"/directory", "ops@example.com")
	c.HTTPClient = srv.Client()
	c.PollInterval = 5 * time.Millisecond
	c.DNSPollInterval = 5 * time.Millisecond
	c.DNSPollTimeout = 30 * time.Millisecond
	c.TXTResolver = fakeDNS
	c.Vault = v

	certID, norm, _ := CanonicalCertID([]string{"example.com", "*.example.com"})
	certPath, keyPath := c.CertPathsForID(certID)
	// Seed expiring DNS-01 cert (10 days left < 30 days RenewBefore).
	now := time.Now().UTC()
	expCert, expKey := makeTestSelfSignedPair(t, norm, now.Add(-60*24*time.Hour), now.Add(10*24*time.Hour))
	_ = os.MkdirAll(filepath.Dir(certPath), 0o700)
	_ = store.AtomicWrite(certPath, expCert, 0o644)
	_ = store.AtomicWrite(keyPath, expKey, 0o600)

	// Custom cert outside state_dir/acme/ must be untouched!
	customPath := filepath.Join(dir, "custom", "site.crt")
	_ = os.MkdirAll(filepath.Dir(customPath), 0o700)
	_ = store.AtomicWrite(customPath, []byte("custom-cert-untouched"), 0o644)

	if err := st.WriteJSON(certMetaFilePath, certMetaFile{
		Certs: []CertMeta{
			{
				CertID:        certID,
				Domains:       norm,
				DirectoryURL:  srv.URL + "/directory",
				Challenge:     ChallengeDNS01,
				DNSProviderID: provView.ID,
				CertPath:      certPath,
				KeyPath:       keyPath,
			},
			{
				CertID:    "custom.example.org",
				Domains:   []string{"custom.example.org"},
				Challenge: ChallengeHTTP01,
				CertPath:  customPath,
				KeyPath:   filepath.Join(dir, "custom", "site.key"),
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	c.RenewManagedCerts(context.Background(), v, []string{"custom.example.org"})
	if whCalls.Load() < 1 {
		t.Fatalf("expected DNS-01 renewal to invoke webhook provider, got %d", whCalls.Load())
	}
	if err := CertMatchesAllDomains(certPath, norm); err != nil {
		t.Fatalf("renewed cert failed SAN check: %v", err)
	}
	needs, _ := c.NeedsRenewalDomains(certID, norm, time.Now().UTC())
	if needs {
		t.Fatal("expected renewed DNS-01 cert to be valid > 30 days")
	}
	customAfter, _ := os.ReadFile(customPath)
	if string(customAfter) != "custom-cert-untouched" {
		t.Fatal("custom cert outside state_dir/acme/ must never be modified")
	}
}
