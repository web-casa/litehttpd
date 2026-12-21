package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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

func TestFullHTTP01FlowBadNonceRetryAndHotReload(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	chDir := filepath.Join(dir, "acme-webroot", ".well-known", "acme-challenge")

	// Self-signed test CA.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test ACME CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	const testToken = "valid_token_0123456789abcdef"
	var issuedCertPEM []byte
	var badNonceSent atomic.Bool
	var authzValid atomic.Bool
	var challengeContentSeen atomic.Value
	var acctPub *ecdsa.PublicKey

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	verifyJWS := func(r *http.Request) ([]byte, map[string]any, error) {
		var env struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		if derr := json.NewDecoder(r.Body).Decode(&env); derr != nil {
			return nil, nil, derr
		}
		protBytes, _ := base64.RawURLEncoding.DecodeString(env.Protected)
		var prot map[string]any
		_ = json.Unmarshal(protBytes, &prot)
		if jwkRaw, ok := prot["jwk"].(map[string]any); ok {
			xb, _ := base64.RawURLEncoding.DecodeString(jwkRaw["x"].(string))
			yb, _ := base64.RawURLEncoding.DecodeString(jwkRaw["y"].(string))
			var uncompressed [65]byte
			uncompressed[0] = 0x04
			copy(uncompressed[1:33], xb)
			copy(uncompressed[33:65], yb)
			var perr error
			acctPub, perr = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
			if perr != nil {
				return nil, nil, perr
			}
		}
		sigBytes, _ := base64.RawURLEncoding.DecodeString(env.Signature)
		if len(sigBytes) != 64 {
			return nil, nil, errors.New("bad ES256 sig len")
		}
		digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
		rv := new(big.Int).SetBytes(sigBytes[:32])
		sv := new(big.Int).SetBytes(sigBytes[32:])
		if !ecdsa.Verify(acctPub, digest[:], rv, sv) {
			return nil, nil, errors.New("JWS signature verification failed")
		}
		payBytes, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		return payBytes, prot, nil
	}

	mux.HandleFunc("GET /directory", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srv.URL + "/new-nonce",
			"newAccount": srv.URL + "/new-acct",
			"newOrder":   srv.URL + "/new-order",
		})
	})
	mux.HandleFunc("HEAD /new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "nonce-1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /new-acct", func(w http.ResponseWriter, r *http.Request) {
		if _, _, jerr := verifyJWS(r); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Replay-Nonce", "nonce-2")
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("POST /new-order", func(w http.ResponseWriter, r *http.Request) {
		if _, _, jerr := verifyJWS(r); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		if !badNonceSent.Swap(true) {
			w.Header().Set("Replay-Nonce", "nonce-retry")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:badNonce","detail":"retry"}`))
			return
		}
		w.Header().Set("Replay-Nonce", "nonce-3")
		w.Header().Set("Location", srv.URL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"authorizations": []string{srv.URL + "/authz/1"},
			"finalize":       srv.URL + "/order/1/finalize",
		})
	})
	mux.HandleFunc("POST /authz/1", func(w http.ResponseWriter, r *http.Request) {
		if _, _, jerr := verifyJWS(r); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Replay-Nonce", "nonce-4")
		status := "pending"
		if authzValid.Load() {
			status = "valid"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": status,
			"challenges": []map[string]string{{
				"type":   "http-01",
				"url":    srv.URL + "/chall/1",
				"token":  testToken,
				"status": status,
			}},
		})
	})
	mux.HandleFunc("POST /chall/1", func(w http.ResponseWriter, r *http.Request) {
		if _, _, jerr := verifyJWS(r); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		// Verify token file is present on disk with key authorization.
		raw, rerr := os.ReadFile(filepath.Join(chDir, testToken))
		if rerr != nil {
			http.Error(w, "missing challenge file", http.StatusInternalServerError)
			return
		}
		challengeContentSeen.Store(string(raw))
		authzValid.Store(true)
		w.Header().Set("Replay-Nonce", "nonce-5")
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("POST /order/1/finalize", func(w http.ResponseWriter, r *http.Request) {
		pay, _, jerr := verifyJWS(r)
		if jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(pay, &req)
		csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, perr := x509.ParseCertificateRequest(csrDER)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusBadRequest)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		issuedCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		w.Header().Set("Replay-Nonce", "nonce-6")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":      "valid",
			"certificate": srv.URL + "/cert/1",
		})
	})
	mux.HandleFunc("POST /cert/1", func(w http.ResponseWriter, r *http.Request) {
		if _, _, jerr := verifyJWS(r); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(issuedCertPEM)
	})

	cm, err := NewCertManager(filepath.Join(dir, "tls"), "panel.example.test")
	if err != nil {
		t.Fatal(err)
	}
	oldFP := cm.Fingerprint()

	client := NewClient(st, chDir, srv.URL+"/directory", "ops@example.test")
	client.HTTPClient = srv.Client()
	client.PollInterval = 10 * time.Millisecond
	client.OnCertUpdated = func(_, certPath, keyPath string) error {
		cp, _ := os.ReadFile(certPath)
		kp, _ := os.ReadFile(keyPath)
		return cm.InstallAndReload(cp, kp)
	}

	issued, err := client.EnsureCertificate(context.Background(), "panel.example.test", false)
	if err != nil {
		t.Fatalf("EnsureCertificate failed: %v", err)
	}
	if issued.Reused {
		t.Fatal("expected fresh issuance")
	}
	if !strings.HasPrefix(challengeContentSeen.Load().(string), testToken+".") {
		t.Fatalf("unexpected key authorization: %v", challengeContentSeen.Load())
	}
	// Challenge file must be cleaned up immediately after issuance.
	if _, serr := os.Stat(filepath.Join(chDir, testToken)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("expected HTTP-01 challenge file to be removed")
	}
	// Panel CertManager must have hot-reloaded to the new cert fingerprint.
	if cm.Fingerprint() == oldFP {
		t.Fatal("expected panel TLS fingerprint to change after hot-reload")
	}
	// Second call reuses valid cert without re-issuing.
	reused, err := client.EnsureCertificate(context.Background(), "panel.example.test", false)
	if err != nil || !reused.Reused {
		t.Fatalf("expected reused cert, got %+v %v", reused, err)
	}
	// Failure on forced renewal must NOT overwrite existing valid cert!
	if err := client.SetConfig("bad email", "not-an-email"); err == nil {
		t.Fatal("expected invalid email rejection from SetConfig")
	}
	if err := client.SetConfig(srv.URL+"/broken", "ops@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.EnsureCertificate(context.Background(), "panel.example.test", true); err == nil {
		t.Fatal("expected error with broken directory")
	}
	afterFail, _ := os.ReadFile(issued.CertPath)
	if !bytes.Equal(afterFail, issuedCertPEM) {
		t.Fatal("existing valid certificate was corrupted on failed renewal")
	}
	// Reload callback failure must restore the previous cert+key pair atomically.
	oldCertPEM, _ := os.ReadFile(issued.CertPath)
	oldKeyPEM, _ := os.ReadFile(issued.KeyPath)
	if err := client.SetConfig(srv.URL+"/directory", "ops@example.test"); err != nil {
		t.Fatal(err)
	}
	client.OnCertUpdated = func(_, _, _ string) error {
		return errors.New("reload failed")
	}
	if _, err := client.EnsureCertificate(context.Background(), "panel.example.test", true); err == nil {
		t.Fatal("expected error when reload callback fails")
	}
	afterCBFailCert, _ := os.ReadFile(issued.CertPath)
	afterCBFailKey, _ := os.ReadFile(issued.KeyPath)
	if !bytes.Equal(afterCBFailCert, oldCertPEM) || !bytes.Equal(afterCBFailKey, oldKeyPEM) {
		t.Fatal("cert+key pair was not rolled back after reload callback failure")
	}
	// NewCertManager must refuse to clobber existing unreadable panel.crt/panel.key.
	badTLSDir := filepath.Join(dir, "bad-tls")
	_ = os.MkdirAll(badTLSDir, 0o700)
	_ = os.WriteFile(filepath.Join(badTLSDir, "panel.crt"), []byte("corrupt"), 0o644)
	_ = os.WriteFile(filepath.Join(badTLSDir, "panel.key"), []byte("corrupt"), 0o600)
	if _, err := NewCertManager(badTLSDir, "panel.example.test"); err == nil {
		t.Fatal("expected NewCertManager to fail on existing corrupt cert/key instead of clobbering")
	}
	corruptAfter, _ := os.ReadFile(filepath.Join(badTLSDir, "panel.crt"))
	if string(corruptAfter) != "corrupt" {
		t.Fatal("NewCertManager clobbered existing panel.crt")
	}
	// Account key filenames differ across staging vs production.
	if client.accountKeyFilename(StagingDirectoryURL) == client.accountKeyFilename(ProductionDirectoryURL) {
		t.Fatal("staging and production must use distinct account key filenames")
	}
	// StartRenewalLoop performs an immediate initial check.
	checked := make(chan struct{}, 1)
	ctxLoop, cancelLoop := context.WithCancel(context.Background())
	renewalDone := client.StartRenewalLoop(ctxLoop, 24*time.Hour, func() []string {
		select {
		case checked <- struct{}{}:
		default:
		}
		return nil
	})
	defer func() {
		cancelLoop()
		<-renewalDone
	}()
	select {
	case <-checked:
	case <-time.After(2 * time.Second):
		t.Fatal("StartRenewalLoop did not perform immediate initial renewal pass")
	}
	// Path traversal token rejected.
	if _, err := client.writeChallengeFile("../../evil", "x"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken, got %v", err)
	}
	// Cover CertManager getters and Error type.
	if _, gerr := cm.GetCertificate(nil); gerr != nil {
		t.Fatalf("GetCertificate failed: %v", gerr)
	}
	if cm.NotAfter().IsZero() || cm.CertPath() == "" || cm.KeyPath() == "" {
		t.Fatalf("unexpected CertManager metadata: notAfter=%v cert=%q key=%q", cm.NotAfter(), cm.CertPath(), cm.KeyPath())
	}
	ae := &acmeError{Type: "urn:ietf:params:acme:error:rateLimited", Detail: "slow down", Status: 429}
	if !strings.Contains(ae.Error(), "rateLimited") {
		t.Fatalf("unexpected ACMEError.Error(): %q", ae.Error())
	}
}

func TestClientSetConfigAndEnsureAccountConcurrencyAndCorruptKey(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	var accts atomic.Int32
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("GET /dir1", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srv.URL + "/nonce",
			"newAccount": srv.URL + "/acct",
			"newOrder":   srv.URL + "/order",
		})
	})
	mux.HandleFunc("GET /dir2", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srv.URL + "/nonce",
			"newAccount": srv.URL + "/acct",
			"newOrder":   srv.URL + "/order",
		})
	})
	mux.HandleFunc("HEAD /nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /acct", func(w http.ResponseWriter, _ *http.Request) {
		accts.Add(1)
		w.Header().Set("Replay-Nonce", "n2")
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})

	c := NewClient(st, filepath.Join(dir, "ch"), srv.URL+"/dir1", "a@example.test")
	c.HTTPClient = srv.Client()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				c.cfgMu.RLock()
				if derr := c.ensureDirectory(context.Background()); derr == nil {
					_ = c.ensureAccount(context.Background())
				}
				c.cfgMu.RUnlock()
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				target := srv.URL + "/dir1"
				if (j+id)%2 == 0 {
					target = srv.URL + "/dir2"
				}
				_ = c.SetConfig(target, "a@example.test")
			}
		}(i)
	}
	wg.Wait()

	// Corrupt existing account key MUST return an explicit error without overwriting it.
	corruptDir := t.TempDir()
	cst, err := store.New(corruptDir)
	if err != nil {
		t.Fatal(err)
	}
	cc := NewClient(cst, filepath.Join(corruptDir, "ch"), srv.URL+"/dir1", "a@example.test")
	cc.HTTPClient = srv.Client()
	keyPath := filepath.Join(cst.Dir(), "acme", cc.accountKeyFilename(srv.URL+"/dir1"))
	if werr := store.AtomicWrite(keyPath, []byte("not-a-valid-pem-key"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if derr := cc.ensureDirectory(context.Background()); derr != nil {
		t.Fatal(derr)
	}
	if aerr := cc.ensureAccount(context.Background()); aerr == nil || !strings.Contains(aerr.Error(), "corrupt ACME account key") {
		t.Fatalf("expected corrupt account key error, got %v", aerr)
	}
	after, _ := os.ReadFile(keyPath)
	if string(after) != "not-a-valid-pem-key" {
		t.Fatal("ensureAccount must not overwrite existing corrupt key file")
	}
}
