package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestCanonicalCertIDAndSafeDirName(t *testing.T) {
	if got := SafeCertDirName("*.Example.COM."); got != "_wildcard.example.com" {
		t.Fatalf("unexpected SafeCertDirName: %q", got)
	}
	id1, norm1, err := CanonicalCertID([]string{"*.example.com", "example.com", "Example.COM"})
	if err != nil {
		t.Fatal(err)
	}
	id2, norm2, err := CanonicalCertID([]string{"example.com", "*.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 || strings.Contains(id1, "*") {
		t.Fatalf("expected stable wildcard-safe certID, got id1=%q id2=%q", id1, id2)
	}
	if len(norm1) != 2 || len(norm2) != 2 || norm1[0] != "*.example.com" || norm1[1] != "example.com" {
		t.Fatalf("unexpected normalized SANs: %v / %v", norm1, norm2)
	}
	single, _, err := CanonicalCertID([]string{"site.example.com"})
	if err != nil || single != "site.example.com" {
		t.Fatalf("expected single-domain backward-compat certID, got %q err=%v", single, err)
	}
	if _, _, merr := CanonicalCertID([]string{"*.*.example.com"}); merr == nil {
		t.Fatal("expected multi-wildcard rejection")
	}
	longDomain := strings.Repeat("a", 50) + "." + strings.Repeat("b", 50) + "." + strings.Repeat("c", 50) + "." + strings.Repeat("d", 50) + ".example.com"
	longID1, _, err := CanonicalCertID([]string{longDomain})
	if err != nil {
		t.Fatalf("expected long legal domain accepted, got %v", err)
	}
	longID2, _, err := CanonicalCertID([]string{longDomain})
	if err != nil || longID1 != longID2 || len(longID1) > maxCertIDBytes {
		t.Fatalf("expected deterministic certID <= %d bytes, got len=%d id1=%q id2=%q err=%v", maxCertIDBytes, len(longID1), longID1, longID2, err)
	}
}

func TestCloudflareProviderMockAPI(t *testing.T) {
	const testToken = "cf_tok_secret_abc"
	var mu sync.Mutex
	type rec struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	records := map[string]rec{
		"keep-1": {ID: "keep-1", Type: "TXT", Name: "_acme-challenge.example.com", Content: "keep-other-txt"},
	}
	nextID := 1
	var sawZoneDNSCheck bool

	mux := http.NewServeMux()
	mux.HandleFunc("GET /user/tokens/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":1000,"message":"bad token"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
	})
	mux.HandleFunc("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		if name == "sub.example.com" {
			_, _ = w.Write([]byte(`{"success":true,"result":[],"result_info":{"page":1,"per_page":50,"total_pages":1}}`))
			return
		}
		if name == "example.com" {
			if page == 1 {
				_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z-other","name":"other.org"}],"result_info":{"page":1,"per_page":50,"total_pages":2}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z-example","name":"example.com"}],"result_info":{"page":2,"per_page":50,"total_pages":2}}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":[{"id":"z-example","name":"example.com"}],"result_info":{"page":1,"per_page":50,"total_pages":1}}`))
	})
	mux.HandleFunc("GET /zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("per_page") == "1" {
			mu.Lock()
			sawZoneDNSCheck = true
			mu.Unlock()
		}
		mu.Lock()
		var list []rec
		for _, v := range records {
			list = append(list, v)
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":     true,
			"result":      list,
			"result_info": map[string]int{"page": 1, "per_page": 100, "total_pages": 1},
		})
	})
	mux.HandleFunc("POST /zones/{zone}/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var in rec
		_ = json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		in.ID = "rec-" + strconv.Itoa(nextID)
		nextID++
		records[in.ID] = in
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": in})
	})
	mux.HandleFunc("DELETE /zones/{zone}/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		mu.Lock()
		_, ok := records[id]
		delete(records, id)
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":81044,"message":"Record does not exist"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"success":true,"result":{"id":"` + id + `"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Explicit zone_id TestCredentials verifies zone DNS permission.
	pExplicit := NewCloudflareProvider(testToken, "z-example")
	pExplicit.BaseURL = srv.URL
	pExplicit.HTTPClient = srv.Client()
	if err := pExplicit.TestCredentials(context.Background()); err != nil {
		t.Fatalf("explicit TestCredentials failed: %v", err)
	}
	if !sawZoneDNSCheck {
		t.Fatal("expected TestCredentials to check zone DNS records endpoint")
	}

	// Auto-discovery with longest-suffix + pagination.
	pAuto := NewCloudflareProvider(testToken, "")
	pAuto.BaseURL = srv.URL
	pAuto.HTTPClient = srv.Client()
	id1, err := pAuto.Present(context.Background(), "_acme-challenge.sub.example.com.", "val-1")
	if err != nil || id1 == "" {
		t.Fatalf("Present failed: id=%q err=%v", id1, err)
	}
	id2, err := pAuto.Present(context.Background(), "_acme-challenge.example.com", "val-2")
	if err != nil || id2 == "" {
		t.Fatalf("Present #2 failed: id=%q err=%v", id2, err)
	}
	// Cleanup by exact recordID.
	if err := pAuto.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "val-1", id1); err != nil {
		t.Fatalf("Cleanup by ID failed: %v", err)
	}
	// Cleanup by empty recordID matches exact content only (leaves keep-1 intact!).
	if err := pAuto.Cleanup(context.Background(), "_acme-challenge.example.com", "val-2", ""); err != nil {
		t.Fatalf("Cleanup by value failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(records) != 1 || records["keep-1"].Content != "keep-other-txt" {
		t.Fatalf("expected only unrelated keep-1 TXT record to remain, got %+v", records)
	}
}

func TestAliyunACS3SignatureDeterministicVectorAndMockAPI(t *testing.T) {
	// Verify deterministic ACS3-HMAC-SHA256 vector independently.
	query := url.Values{}
	query.Set("DomainName", "example.com")
	query.Set("Note", "a b~c")
	headers := http.Header{}
	headers.Set("host", "alidns.aliyuncs.com")
	headers.Set("x-acs-action", "DescribeDomainRecords")
	headers.Set("x-acs-version", "2015-01-09")
	headers.Set("x-acs-date", "2026-01-02T03:04:05Z")
	headers.Set("x-acs-signature-nonce", "00112233445566778899aabbccddeeff")

	gotAuth, gotSigned, gotHash := buildACS3Signature("POST", "/", query, headers, nil, "LTAI_TEST_ID", "TEST_ACCESS_KEY_VAL")
	emptyHash := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if gotHash != emptyHash {
		t.Fatalf("unexpected empty payload sha256: %s", gotHash)
	}
	wantSigned := "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version"
	if gotSigned != wantSigned {
		t.Fatalf("got signedHeaders=%q want=%q", gotSigned, wantSigned)
	}
	wantCanonReq := "POST\n/\n" +
		"DomainName=example.com&Note=a%20b~c\n" +
		"host:alidns.aliyuncs.com\n" +
		"x-acs-action:DescribeDomainRecords\n" +
		"x-acs-content-sha256:" + emptyHash + "\n" +
		"x-acs-date:2026-01-02T03:04:05Z\n" +
		"x-acs-signature-nonce:00112233445566778899aabbccddeeff\n" +
		"x-acs-version:2015-01-09\n\n" +
		wantSigned + "\n" +
		emptyHash
	reqSum := sha256.Sum256([]byte(wantCanonReq))
	strToSign := "ACS3-HMAC-SHA256\n" + hex.EncodeToString(reqSum[:])
	mac := hmac.New(sha256.New, []byte("TEST_ACCESS_KEY_VAL"))
	_, _ = mac.Write([]byte(strToSign))
	wantAuth := "ACS3-HMAC-SHA256 Credential=LTAI_TEST_ID,SignedHeaders=" + wantSigned + ",Signature=" + hex.EncodeToString(mac.Sum(nil))
	if gotAuth != wantAuth {
		t.Fatalf("ACS3 signature mismatch:\ngot:  %s\nwant: %s", gotAuth, wantAuth)
	}

	// Mock Aliyun API with paginated DescribeDomains + longest-suffix + Add/Delete.
	var mu sync.Mutex
	recs := map[string]struct{ RR, Val string }{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "ACS3-HMAC-SHA256 Credential=LTAI_TEST_ID,") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"Code":"InvalidAccessKeyId","Message":"bad key"}`))
			return
		}
		action := r.Header.Get("x-acs-action")
		q := r.URL.Query()
		switch action {
		case "DescribeDomains":
			page, _ := strconv.Atoi(q.Get("PageNumber"))
			if page == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"TotalCount": 101,
					"Domains":    map[string]any{"Domain": []map[string]string{{"DomainName": "example.com"}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"TotalCount": 101,
				"Domains":    map[string]any{"Domain": []map[string]string{{"DomainName": "sub.example.com"}}},
			})
		case "AddDomainRecord":
			if q.Get("DomainName") != "sub.example.com" || q.Get("RR") != "_acme-challenge" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"Code":"WrongZone","Message":"expected longest suffix"}`))
				return
			}
			mu.Lock()
			recs["ali-1"] = struct{ RR, Val string }{RR: q.Get("RR"), Val: q.Get("Value")}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"RecordId":"ali-1"}`))
		case "DeleteDomainRecord":
			mu.Lock()
			delete(recs, q.Get("RecordId"))
			mu.Unlock()
			_, _ = w.Write([]byte(`{"RecordId":"` + q.Get("RecordId") + `"}`))
		case "DescribeDomainRecords":
			_, _ = w.Write([]byte(`{"TotalCount":0,"DomainRecords":{"Record":[]}}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewAliyunProvider("LTAI_TEST_ID", "TEST_ACCESS_KEY_VAL", "")
	p.BaseURL = srv.URL + "/"
	p.HTTPClient = srv.Client()
	recID, err := p.Present(context.Background(), "_acme-challenge.sub.example.com.", "txt-val-1")
	if err != nil || recID != "ali-1" {
		t.Fatalf("Aliyun Present failed: recID=%q err=%v", recID, err)
	}
	if err := p.Cleanup(context.Background(), "_acme-challenge.sub.example.com", "txt-val-1", recID); err != nil {
		t.Fatalf("Aliyun Cleanup failed: %v", err)
	}
	if err := p.TestCredentials(context.Background()); err != nil {
		t.Fatalf("Aliyun TestCredentials failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(recs) != 0 {
		t.Fatalf("expected all Aliyun TXT records deleted, got %+v", recs)
	}
}

func TestWebhookProviderHMACAndSSRF(t *testing.T) {
	const hmacKey = "wh_hmac_test_key"
	const bearer = "wh_bearer_test_tok"
	var sawActions []string
	var redirectHits atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bearer {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-LiteHTTPD-Timestamp")
		nonce := r.Header.Get("X-LiteHTTPD-Nonce")
		sig := r.Header.Get("X-LiteHTTPD-Signature")
		wantSig := signWebhookPayload(hmacKey, ts, nonce, raw)
		if ts == "" || len(nonce) != 16 || sig != wantSig {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var pay webhookPayload
		_ = json.Unmarshal(raw, &pay)
		sawActions = append(sawActions, pay.Action)
		if pay.Action == "present" {
			_, _ = w.Write([]byte(`{"record_id":"wh-rec-1"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /redir", func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		http.Redirect(w, r, "/hook", http.StatusTemporaryRedirect)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Loopback webhook uses real netguard client (no test override needed!).
	wp := NewWebhookProvider(srv.URL+"/hook", true, bearer, hmacKey)
	if err := wp.TestCredentials(context.Background()); err != nil {
		t.Fatalf("webhook ping failed: %v", err)
	}
	recID, err := wp.Present(context.Background(), "_acme-challenge.example.com.", "txt1")
	if err != nil || recID != "wh-rec-1" {
		t.Fatalf("webhook present failed: id=%q err=%v", recID, err)
	}
	if err := wp.Cleanup(context.Background(), "_acme-challenge.example.com", "txt1", recID); err != nil {
		t.Fatalf("webhook cleanup failed: %v", err)
	}
	if strings.Join(sawActions, ",") != "ping,present,cleanup" {
		t.Fatalf("unexpected webhook actions: %v", sawActions)
	}

	// Redirect MUST be rejected (not followed).
	wpRedir := NewWebhookProvider(srv.URL+"/redir", true, bearer, hmacKey)
	if _, err := wpRedir.Present(context.Background(), "_acme-challenge.example.com", "x"); err == nil || redirectHits.Load() != 1 {
		t.Fatalf("expected 307 redirect rejection without following, err=%v hits=%d", err, redirectHits.Load())
	}

	// Non-loopback HTTP and loopback when allowLoopback=false must fail.
	if err := NewWebhookProvider(srv.URL+"/hook", false, bearer, hmacKey).TestCredentials(context.Background()); err == nil {
		t.Fatal("expected loopback webhook rejection when allowLoopback=false")
	}
	if err := NewWebhookProvider("http://dns-hook.example.com/hook", true, bearer, hmacKey).TestCredentials(context.Background()); err == nil {
		t.Fatal("expected non-loopback HTTP webhook rejection")
	}
	// Failed request must NOT leak secret path or query parameters in url.Error.
	wpLeak := NewWebhookProvider("http://127.0.0.1:1/secret-path?token=supersecret", true, "tok_sec", "hmac_sec")
	if _, err := wpLeak.Present(context.Background(), "_acme-challenge.example.com", "txt"); err == nil {
		t.Fatal("expected connection failure")
	} else {
		for _, needle := range []string{"supersecret", "secret-path", "tok_sec", "hmac_sec"} {
			if strings.Contains(err.Error(), needle) {
				t.Fatalf("webhook error leaked %q: %v", needle, err)
			}
		}
	}
}

type fakeDNSProvider struct {
	mu           sync.Mutex
	txtByFQDN    map[string]map[string]string // fqdn -> recordID -> value
	nextID       int
	presentCalls int
	cleanupCalls int
	cleanupErr   error
	onPresent    func(call int, fqdn, val string)
	presentSeq   []string
	cleanedIDs   []string
}

func newFakeDNSProvider() *fakeDNSProvider {
	return &fakeDNSProvider{txtByFQDN: make(map[string]map[string]string)}
}

func (f *fakeDNSProvider) Type() string { return "fake" }

func (f *fakeDNSProvider) Present(_ context.Context, fqdn, value string) (string, error) {
	f.mu.Lock()
	f.nextID++
	f.presentCalls++
	call := f.presentCalls
	id := "fake-" + strconv.Itoa(f.nextID)
	clean := trimTrailingDot(strings.ToLower(fqdn))
	if f.txtByFQDN[clean] == nil {
		f.txtByFQDN[clean] = make(map[string]string)
	}
	f.txtByFQDN[clean][id] = value
	f.presentSeq = append(f.presentSeq, clean+"="+value)
	hook := f.onPresent
	f.mu.Unlock()
	if hook != nil {
		hook(call, clean, value)
	}
	return id, nil
}

func (f *fakeDNSProvider) Cleanup(_ context.Context, fqdn, _, recordID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanupCalls++
	if f.cleanupErr != nil {
		return f.cleanupErr
	}
	clean := trimTrailingDot(strings.ToLower(fqdn))
	delete(f.txtByFQDN[clean], recordID)
	f.cleanedIDs = append(f.cleanedIDs, recordID)
	return nil
}

func (f *fakeDNSProvider) TestCredentials(context.Context) error { return nil }

func (f *fakeDNSProvider) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clean := trimTrailingDot(strings.ToLower(name))
	var out []string
	for _, v := range f.txtByFQDN[clean] {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeDNSProvider) LookupCNAME(_ context.Context, name string) (string, error) {
	return name, nil
}

type cnameStubResolver struct {
	cname string
	err   error
}

func (c cnameStubResolver) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }
func (c cnameStubResolver) LookupCNAME(context.Context, string) (string, error) {
	return c.cname, c.err
}

func newMockDNS01ACMEServer(t *testing.T, dnsProv *fakeDNSProvider, reusedSecond bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test DNS01 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	var issuedPEM []byte
	var authz1Valid, authz2Valid atomic.Bool
	var pollCount atomic.Int32
	if reusedSecond {
		authz2Valid.Store(true)
	}
	var acctPub *ecdsa.PublicKey
	var mu sync.Mutex

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	verifyJWS := func(r *http.Request) ([]byte, error) {
		var env struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			return nil, err
		}
		protBytes, _ := base64.RawURLEncoding.DecodeString(env.Protected)
		var prot map[string]any
		_ = json.Unmarshal(protBytes, &prot)
		mu.Lock()
		if jwkRaw, ok := prot["jwk"].(map[string]any); ok {
			xb, _ := base64.RawURLEncoding.DecodeString(jwkRaw["x"].(string))
			yb, _ := base64.RawURLEncoding.DecodeString(jwkRaw["y"].(string))
			var unc [65]byte
			unc[0] = 0x04
			copy(unc[1:33], xb)
			copy(unc[33:65], yb)
			acctPub, _ = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), unc[:])
		}
		pub := acctPub
		mu.Unlock()
		sig, _ := base64.RawURLEncoding.DecodeString(env.Signature)
		dig := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
		if !ecdsa.Verify(pub, dig[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return nil, errors.New("bad JWS sig")
		}
		pay, _ := base64.RawURLEncoding.DecodeString(env.Payload)
		return pay, nil
	}

	mux.HandleFunc("GET /directory", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   srv.URL + "/new-nonce",
			"newAccount": srv.URL + "/new-acct",
			"newOrder":   srv.URL + "/new-order",
		})
	})
	mux.HandleFunc("HEAD /new-nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n1")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /new-acct", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Replay-Nonce", "n2")
		w.Header().Set("Location", srv.URL+"/acct/1")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("POST /new-order", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("Replay-Nonce", "n3")
		w.Header().Set("Location", srv.URL+"/order/1")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":         "pending",
			"authorizations": []string{srv.URL + "/authz/1", srv.URL + "/authz/2"},
			"finalize":       srv.URL + "/order/1/finalize",
		})
	})
	mux.HandleFunc("POST /authz/1", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		st := "pending"
		if authz1Valid.Load() {
			st = "valid"
		}
		w.Header().Set("Replay-Nonce", "n4")
		w.Header().Set("Retry-After", "0")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     st,
			"wildcard":   true,
			"identifier": map[string]string{"type": "dns", "value": "example.com"},
			"challenges": []map[string]string{{"type": "dns-01", "url": srv.URL + "/chall/1", "token": "dns_token_wildcard_01234567", "status": st}},
		})
	})
	mux.HandleFunc("POST /authz/2", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		st := "pending"
		if authz2Valid.Load() {
			st = "valid"
		}
		w.Header().Set("Replay-Nonce", "n5")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     st,
			"identifier": map[string]string{"type": "dns", "value": "example.com"},
			"challenges": []map[string]string{{"type": "dns-01", "url": srv.URL + "/chall/2", "token": "dns_token_apex_0123456789ab", "status": st}},
		})
	})
	mux.HandleFunc("POST /chall/1", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		txts, _ := dnsProv.LookupTXT(r.Context(), "_acme-challenge.example.com")
		want := 2
		if reusedSecond {
			want = 1
		}
		if len(txts) < want {
			http.Error(w, "expected dual TXT records simultaneously", 500)
			return
		}
		authz1Valid.Store(true)
		pollCount.Add(1)
		w.Header().Set("Replay-Nonce", "n6")
		_, _ = w.Write([]byte(`{"status":"processing"}`))
	})
	mux.HandleFunc("POST /chall/2", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		txts, _ := dnsProv.LookupTXT(r.Context(), "_acme-challenge.example.com")
		if len(txts) < 2 {
			http.Error(w, "expected dual TXT records simultaneously", 500)
			return
		}
		authz2Valid.Store(true)
		pollCount.Add(1)
		w.Header().Set("Replay-Nonce", "n7")
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})
	mux.HandleFunc("POST /order/1/finalize", func(w http.ResponseWriter, r *http.Request) {
		pay, err := verifyJWS(r)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(pay, &req)
		csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      csr.Subject,
			DNSNames:     csr.DNSNames,
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
		mu.Lock()
		issuedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		mu.Unlock()
		w.Header().Set("Replay-Nonce", "n8")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "valid", "certificate": srv.URL + "/cert/1"})
	})
	mux.HandleFunc("POST /cert/1", func(w http.ResponseWriter, r *http.Request) {
		if _, err := verifyJWS(r); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		out := issuedPEM
		mu.Unlock()
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(out)
	})
	return srv, &pollCount
}

func TestIssueDNS01WildcardDualTXTReusedAuthzAndCleanupRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	fakeDNS := newFakeDNSProvider()
	srv, _ := newMockDNS01ACMEServer(t, fakeDNS, false)

	client := NewClient(st, filepath.Join(dir, "ch"), srv.URL+"/directory", "ops@example.com")
	client.HTTPClient = srv.Client()
	client.PollInterval = 5 * time.Millisecond
	client.DNSPollInterval = 5 * time.Millisecond
	client.DNSPollTimeout = 200 * time.Millisecond
	client.TXTResolver = fakeDNS

	// 1. Full dual-TXT wildcard + apex flow, verifying cleanup intent persisted BEFORE Present.
	var sawIntentBeforePresent atomic.Bool
	fakeDNS.onPresent = func(call int, fqdn, val string) {
		if call != 1 {
			return
		}
		var cjCheck dnsCleanupFile
		if rerr := st.ReadJSON(dnsCleanupFilePath, &cjCheck); rerr == nil {
			for _, e := range cjCheck.Entries {
				if e.FQDN == fqdn && e.Value == val && e.OwnerID != "" && e.PID == os.Getpid() && e.RecordID == "" {
					sawIntentBeforePresent.Store(true)
				}
			}
		}
	}
	issued, err := client.IssueDNS01(context.Background(), []string{"example.com", "*.example.com"}, "dp_0123456789abcdef", fakeDNS, false)
	if err != nil {
		t.Fatalf("IssueDNS01 failed: %v", err)
	}
	if !sawIntentBeforePresent.Load() {
		t.Fatal("expected DNS-01 cleanup intent persisted before provider.Present")
	}
	if issued.Reused || issued.Challenge != ChallengeDNS01 || strings.Contains(issued.CertPath, "*") {
		t.Fatalf("unexpected issued cert: %+v", issued)
	}
	if fakeDNS.presentCalls != 2 || fakeDNS.cleanupCalls != 2 {
		t.Fatalf("expected 2 presents and 2 cleanups, got present=%d cleanup=%d", fakeDNS.presentCalls, fakeDNS.cleanupCalls)
	}
	if merr := CertMatchesAllDomains(issued.CertPath, []string{"example.com", "*.example.com"}); merr != nil {
		t.Fatalf("CertMatchesAllDomains failed: %v", merr)
	}
	// Cleanup journal must be empty after success.
	var cj dnsCleanupFile
	if rerr := st.ReadJSON(dnsCleanupFilePath, &cj); rerr == nil && len(cj.Entries) != 0 {
		t.Fatalf("expected empty cleanup journal, got %+v", cj.Entries)
	}
	// Second call reuses existing valid wildcard cert.
	reused, err := client.IssueDNS01(context.Background(), []string{"*.example.com", "example.com"}, "dp_0123456789abcdef", fakeDNS, false)
	if err != nil || !reused.Reused {
		t.Fatalf("expected reused wildcard cert, got %+v err=%v", reused, err)
	}

	// 2. Reused valid authz skips presenting second TXT record.
	dir2 := t.TempDir()
	st2, _ := store.New(dir2)
	fakeDNS2 := newFakeDNSProvider()
	srv2, _ := newMockDNS01ACMEServer(t, fakeDNS2, true)
	c2 := NewClient(st2, filepath.Join(dir2, "ch"), srv2.URL+"/directory", "ops@example.com")
	c2.HTTPClient = srv2.Client()
	c2.PollInterval = 5 * time.Millisecond
	c2.DNSPollInterval = 5 * time.Millisecond
	c2.TXTResolver = fakeDNS2
	if _, ierr := c2.IssueDNS01(context.Background(), []string{"example.com", "*.example.com"}, "dp_1111111111111111", fakeDNS2, false); ierr != nil {
		t.Fatalf("IssueDNS01 with reused authz failed: %v", ierr)
	}
	if fakeDNS2.presentCalls != 1 || fakeDNS2.cleanupCalls != 1 {
		t.Fatalf("expected 1 present/cleanup when 2nd authz already valid, got %d/%d", fakeDNS2.presentCalls, fakeDNS2.cleanupCalls)
	}

	// 3. CNAME delegation fails cleanly before presenting any TXT record.
	dir3 := t.TempDir()
	st3, _ := store.New(dir3)
	fakeDNS3 := newFakeDNSProvider()
	srv3, _ := newMockDNS01ACMEServer(t, fakeDNS3, false)
	c3 := NewClient(st3, filepath.Join(dir3, "ch"), srv3.URL+"/directory", "ops@example.com")
	c3.HTTPClient = srv3.Client()
	c3.TXTResolver = cnameStubResolver{cname: "delegated.auth.other.net."}
	if _, cerr := c3.IssueDNS01(context.Background(), []string{"example.com", "*.example.com"}, "dp_2222222222222222", fakeDNS3, false); !errors.Is(cerr, ErrCNAMEDelegation) {
		t.Fatalf("expected ErrCNAMEDelegation, got %v", cerr)
	}
	if fakeDNS3.presentCalls != 0 {
		t.Fatal("must not call Present when CNAME delegation is detected")
	}
	// Transient DNS error during CNAME lookup must fail closed before Present.
	c3.TXTResolver = cnameStubResolver{err: &net.DNSError{Err: "i/o timeout", IsTimeout: true}}
	if _, cerr := c3.IssueDNS01(context.Background(), []string{"example.com", "*.example.com"}, "dp_2222222222222222", fakeDNS3, false); cerr == nil || errors.Is(cerr, ErrCNAMEDelegation) {
		t.Fatalf("expected transient CNAME lookup error to fail closed, got %v", cerr)
	}
	if fakeDNS3.presentCalls != 0 {
		t.Fatal("must not call Present when CNAME lookup suffers a transient DNS error")
	}
	// Confirmed NXDOMAIN (IsNotFound) is treated as "no delegation".
	c3.TXTResolver = cnameStubResolver{err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	if nerr := c3.validateNoCNAMEDelegation(context.Background(), []pendingDNSChallenge{{fqdn: "_acme-challenge.example.com"}}); nerr != nil {
		t.Fatalf("expected NXDOMAIN treated as no CNAME delegation, got %v", nerr)
	}

	// 4. Caller context cancellation STILL cleans up already presented TXT record via background timeout.
	dir4 := t.TempDir()
	st4, _ := store.New(dir4)
	fakeDNS4 := newFakeDNSProvider()
	ctxCancel, cancel := context.WithCancel(context.Background())
	fakeDNS4.onPresent = func(call int, _, _ string) {
		if call == 1 {
			cancel()
		}
	}
	srv4, _ := newMockDNS01ACMEServer(t, fakeDNS4, false)
	c4 := NewClient(st4, filepath.Join(dir4, "ch"), srv4.URL+"/directory", "ops@example.com")
	c4.HTTPClient = srv4.Client()
	c4.DNSPollInterval = 5 * time.Millisecond
	c4.DNSPollTimeout = 100 * time.Millisecond
	c4.TXTResolver = fakeDNS4
	if _, cerr := c4.IssueDNS01(ctxCancel, []string{"example.com", "*.example.com"}, "dp_3333333333333333", fakeDNS4, false); cerr == nil {
		t.Fatal("expected error after caller context cancellation")
	}
	if fakeDNS4.presentCalls == 0 || fakeDNS4.cleanupCalls != fakeDNS4.presentCalls {
		t.Fatalf("expected cleanup after cancel: present=%d cleanup=%d", fakeDNS4.presentCalls, fakeDNS4.cleanupCalls)
	}

	// 5. Persisted cleanup journal crash recovery via RecoverPendingDNSCleanups.
	dir5 := t.TempDir()
	st5, _ := store.New(dir5)
	v5 := NewVault(st5)
	whMux := http.NewServeMux()
	var cleaned atomic.Int32
	whMux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		var p webhookPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		if p.Action == "cleanup" && p.RecordID == "stale-rec-99" {
			cleaned.Add(1)
		}
		_, _ = w.Write([]byte(`{}`))
	})
	whSrv := httptest.NewServer(whMux)
	defer whSrv.Close()
	provView, err := v5.Create(DNSProviderInput{
		Name:    "wh-rec",
		Type:    ProviderTypeWebhook,
		Webhook: &WebhookCredentials{EndpointURL: whSrv.URL + "/hook", AllowLoopback: boolPtr(true)},
	})
	if err != nil {
		t.Fatal(err)
	}
	c5 := NewClient(st5, filepath.Join(dir5, "ch"), "", "")
	c5.mu.Lock()
	c5.activeDNSOwners = map[string]bool{"iss_active12345678": true}
	c5.mu.Unlock()
	nowRFC3339 := time.Now().UTC().Format(time.RFC3339)
	for _, entry := range []dnsCleanupEntry{
		{
			ID:         "dc_active_owner",
			OwnerID:    "iss_active12345678",
			PID:        0,
			ProviderID: provView.ID,
			FQDN:       "_acme-challenge.active.example.com",
			Value:      "active-val",
			RecordID:   "active-rec-1",
			CreatedAt:  nowRFC3339,
		},
		{
			ID:         "dc_active_pid",
			OwnerID:    "iss_other_proc",
			PID:        os.Getpid(),
			ProviderID: provView.ID,
			FQDN:       "_acme-challenge.pid.example.com",
			Value:      "pid-val",
			RecordID:   "active-rec-2",
			CreatedAt:  nowRFC3339,
		},
		{
			ID:         "dc_max_attempts",
			ProviderID: provView.ID,
			FQDN:       "_acme-challenge.dead.example.com",
			Value:      "dead-val",
			RecordID:   "dead-rec-3",
			CreatedAt:  nowRFC3339,
			Attempts:   maxCleanupRecoveryAttempts,
		},
		{
			ID:         "dc_stale1",
			ProviderID: provView.ID,
			FQDN:       "_acme-challenge.example.com",
			Value:      "stale-val",
			RecordID:   "stale-rec-99",
			CreatedAt:  nowRFC3339,
		},
	} {
		if err := c5.addDNSCleanupEntry(entry); err != nil {
			t.Fatal(err)
		}
	}
	if got := c5.RecoverPendingDNSCleanups(context.Background(), v5); got != 1 || cleaned.Load() != 1 {
		t.Fatalf("expected only 1 stale entry recovered (active owner/PID & maxed entries skipped), got %d cleaned=%d", got, cleaned.Load())
	}
	if err := st5.ReadJSON(dnsCleanupFilePath, &cj); err != nil || len(cj.Entries) != 3 {
		t.Fatalf("expected 3 protected/maxed entries retained, got %+v err=%v", cj.Entries, err)
	}
	// Ensure no leftover files in dir5 temp path.
	if _, serr := os.Stat(st5.Path(dnsCleanupFilePath)); serr != nil {
		t.Fatalf("expected cleanup journal file to exist: %v", serr)
	}
}
