package diag

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: RFC 6960 test fixture
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type ocspTestSpec struct {
	status         int // 0=good, 1=revoked, 2=unknown
	revokedAt      time.Time
	revokedReason  *int
	thisUpdate     time.Time
	nextUpdate     *time.Time
	producedAt     time.Time
	useByKey       bool
	embedCert      *x509.Certificate
	signer         crypto.Signer
	signerCert     *x509.Certificate
	sigAlgOID      asn1.ObjectIdentifier
	overrideSerial *big.Int
	respExts       []pkix.Extension
	singleExts     []pkix.Extension
	tamperSig      bool
	outerStatus    int
	includeNullRSA bool
}

func buildTestOCSPResponse(t *testing.T, leaf, issuer *x509.Certificate, spec ocspTestSpec) []byte {
	t.Helper()
	if spec.outerStatus != 0 {
		der, err := asn1.Marshal(ocspResponseASN1{ResponseStatus: asn1.Enumerated(spec.outerStatus)})
		if err != nil {
			t.Fatalf("marshal error ocsp response: %v", err)
		}
		return der
	}
	serial := leaf.SerialNumber
	if spec.overrideSerial != nil {
		serial = spec.overrideSerial
	}
	nameHash := sha1.Sum(issuer.RawSubject)
	keyHash, err := spkiKeyHashSHA1(issuer)
	if err != nil {
		t.Fatalf("issuer key hash: %v", err)
	}
	var responderID asn1.RawValue
	if spec.useByKey {
		rkh, kerr := spkiKeyHashSHA1(spec.signerCert)
		if kerr != nil {
			t.Fatalf("responder key hash: %v", kerr)
		}
		oct, merr := asn1.Marshal(rkh[:])
		if merr != nil {
			t.Fatalf("marshal keyhash: %v", merr)
		}
		responderID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: oct}
	} else {
		responderID = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: spec.signerCert.RawSubject}
	}

	var certStatus asn1.RawValue
	switch spec.status {
	case 0:
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: nil}
	case 1:
		type revokedSeq struct {
			RevTime time.Time     `asn1:"generalized"`
			Reason  asn1.RawValue `asn1:"optional,explicit,tag:0"`
		}
		rs := revokedSeq{RevTime: spec.revokedAt.UTC()}
		if spec.revokedReason != nil {
			enumDER, _ := asn1.Marshal(asn1.Enumerated(*spec.revokedReason))
			rs.Reason = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: enumDER}
		}
		seqDER, merr := asn1.Marshal(rs)
		if merr != nil {
			t.Fatalf("marshal revoked info: %v", merr)
		}
		var seqRaw asn1.RawValue
		if _, uerr := asn1.Unmarshal(seqDER, &seqRaw); uerr != nil {
			t.Fatalf("unwrap revoked seq: %v", uerr)
		}
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: seqRaw.Bytes}
	case 2:
		certStatus = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: false, Bytes: nil}
	}

	var rawNext asn1.RawValue
	if spec.nextUpdate != nil {
		genDER, merr := asn1.MarshalWithParams(spec.nextUpdate.UTC(), "generalized")
		if merr != nil {
			t.Fatalf("marshal nextUpdate: %v", merr)
		}
		rawNext = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: genDER}
	}

	sr := ocspSingleRespASN1{
		CertID: ocspCertIDASN1{
			HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidHashSHA1, Parameters: asn1.RawValue{FullBytes: asn1NullDER}},
			IssuerNameHash: nameHash[:],
			IssuerKeyHash:  keyHash[:],
			SerialNumber:   serial,
		},
		CertStatus:       certStatus,
		ThisUpdate:       spec.thisUpdate.UTC(),
		RawNextUpdate:    rawNext,
		SingleExtensions: spec.singleExts,
	}
	producedAt := spec.producedAt
	if producedAt.IsZero() {
		producedAt = spec.thisUpdate
	}
	rd := ocspResponseDataASN1{
		ResponderID:        responderID,
		ProducedAt:         producedAt.UTC(),
		Responses:          []ocspSingleRespASN1{sr},
		ResponseExtensions: spec.respExts,
	}
	tbsDER, err := asn1.Marshal(rd)
	if err != nil {
		t.Fatalf("marshal ResponseData: %v", err)
	}

	sigAlg := pkix.AlgorithmIdentifier{Algorithm: spec.sigAlgOID}
	var sig []byte
	switch {
	case spec.sigAlgOID.Equal(oidECDSASHA256):
		sum := sha256.Sum256(tbsDER)
		sig, err = spec.signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	case spec.sigAlgOID.Equal(oidECDSASHA384):
		sum := sha512.Sum384(tbsDER)
		sig, err = spec.signer.Sign(rand.Reader, sum[:], crypto.SHA384)
	case spec.sigAlgOID.Equal(oidSHA256RSA):
		if spec.includeNullRSA {
			sigAlg.Parameters = asn1.RawValue{FullBytes: asn1NullDER}
		}
		sum := sha256.Sum256(tbsDER)
		sig, err = rsa.SignPKCS1v15(rand.Reader, spec.signer.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	case spec.sigAlgOID.Equal(oidSHA1WithRSA):
		sigAlg.Parameters = asn1.RawValue{FullBytes: asn1NullDER}
		sum := sha1.Sum(tbsDER)
		sig, err = rsa.SignPKCS1v15(rand.Reader, spec.signer.(*rsa.PrivateKey), crypto.SHA1, sum[:])
	default:
		// Fake signature for unsupported algorithm test.
		sig = []byte{1, 2, 3, 4}
	}
	if err != nil {
		t.Fatalf("sign OCSP TBS: %v", err)
	}
	if spec.tamperSig && len(sig) > 0 {
		sig[len(sig)-1] ^= 0xff
	}

	var certs []asn1.RawValue
	if spec.embedCert != nil {
		var rv asn1.RawValue
		if _, uerr := asn1.Unmarshal(spec.embedCert.Raw, &rv); uerr != nil {
			t.Fatalf("wrap responder cert: %v", uerr)
		}
		certs = []asn1.RawValue{rv}
	}
	basicDER, err := asn1.Marshal(basicOCSPResponseASN1{
		TBSResponseData:    asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: sigAlg,
		Signature:          asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
		Certs:              certs,
	})
	if err != nil {
		t.Fatalf("marshal BasicOCSPResponse: %v", err)
	}
	respDER, err := asn1.Marshal(ocspResponseASN1{
		ResponseStatus: 0,
		ResponseBytes: ocspResponseBytesASN1{
			ResponseType: oidOCSPBasic,
			Response:     basicDER,
		},
	})
	if err != nil {
		t.Fatalf("marshal OCSPResponse: %v", err)
	}
	return respDER
}

func makeDelegateResponder(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, ekus []x509.ExtKeyUsage, notBefore, notAfter time.Time, criticalUnknown bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate delegate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(500),
		Subject:      pkix.Name{CommonName: "Test OCSP Responder"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  ekus,
	}
	if criticalUnknown {
		tmpl.ExtraExtensions = []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7}, Critical: true, Value: []byte{0x05, 0x00}},
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create delegate cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse delegate cert: %v", err)
	}
	return cert, key
}

func makeRSACAAndLeaf(t *testing.T, now time.Time) (ca *x509.Certificate, caKey *rsa.PrivateKey, leaf *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "RSA Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("rsa ca: %v", err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "rsa-leaf.example.com"},
		DNSNames:     []string{"rsa-leaf.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key, leaf
}

func TestVerifyOCSPResponseAllCases(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey, caPool := makeTestCA(t, "OCSP Test CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour))
	leafBundle := makeTestLeaf(t, ca, caKey, caPool, []string{"ocsp.example.com"}, now.Add(-24*time.Hour), now.Add(30*24*time.Hour), 42, false)
	leaf := leafBundle.leaf

	delegate, delKey := makeDelegateResponder(t, ca, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(24*time.Hour), false)
	badEKU, badEKUKey := makeDelegateResponder(t, ca, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, now.Add(-time.Hour), now.Add(24*time.Hour), false)
	critExtDel, critExtKey := makeDelegateResponder(t, ca, caKey, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(24*time.Hour), true)

	otherCA, otherCAKey, _ := makeTestCA(t, "Unrelated CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour))
	untrustedDel, untrustedKey := makeDelegateResponder(t, otherCA, otherCAKey, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, now.Add(-time.Hour), now.Add(24*time.Hour), false)

	futureNext := now.Add(24 * time.Hour)
	expiredNext := now.Add(-10 * time.Minute)
	keyCompromise := 1

	tests := []struct {
		name       string
		spec       ocspTestSpec
		wantStat   string
		wantErrSub string
	}{
		{
			name:     "issuer_direct_good_byName",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusGood,
		},
		{
			name:     "issuer_direct_revoked_byKey",
			spec:     ocspTestSpec{status: 1, revokedAt: now.Add(-time.Hour), revokedReason: &keyCompromise, useByKey: true, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA384},
			wantStat: OCSPStatusRevoked,
		},
		{
			name:     "delegated_responder_good",
			spec:     ocspTestSpec{status: 0, useByKey: true, embedCert: delegate, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: delKey, signerCert: delegate, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusGood,
		},
		{
			name:     "tampered_signature_rejected",
			spec:     ocspTestSpec{status: 0, tamperSig: true, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "signature",
		},
		{
			name:     "expired_nextUpdate_rejected",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-2 * time.Hour), nextUpdate: &expiredNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "expired",
		},
		{
			name:     "missing_nextUpdate_over_7d_rejected",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-8 * 24 * time.Hour), signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "7-day",
		},
		{
			name:     "missing_nextUpdate_within_7d_accepted",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-2 * 24 * time.Hour), signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusGood,
		},
		{
			name:     "delegate_missing_eku_rejected",
			spec:     ocspTestSpec{status: 0, embedCert: badEKU, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: badEKUKey, signerCert: badEKU, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "EKU",
		},
		{
			name:     "delegate_unknown_critical_ext_rejected",
			spec:     ocspTestSpec{status: 0, embedCert: critExtDel, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: critExtKey, signerCert: critExtDel, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "critical",
		},
		{
			name:     "delegate_wrong_issuer_rejected",
			spec:     ocspTestSpec{status: 0, embedCert: untrustedDel, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: untrustedKey, signerCert: untrustedDel, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "not directly issued",
		},
		{
			name:     "wrong_certid_serial_rejected",
			spec:     ocspTestSpec{status: 0, overrideSerial: big.NewInt(9999), thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256},
			wantStat: OCSPStatusUnknown, wantErrSub: "CertID",
		},
		{
			name:     "unknown_sig_alg_rejected",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: asn1.ObjectIdentifier{1, 2, 3, 99}},
			wantStat: OCSPStatusUnknown, wantErrSub: "unsupported OCSP signature",
		},
		{
			name:     "unknown_critical_response_ext_rejected",
			spec:     ocspTestSpec{status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext, signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256, respExts: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}},
			wantStat: OCSPStatusUnknown, wantErrSub: "critical",
		},
		{
			name:     "outer_trylater_status",
			spec:     ocspTestSpec{outerStatus: 3},
			wantStat: OCSPStatusUnknown, wantErrSub: "tryLater",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			der := buildTestOCSPResponse(t, leaf, ca, tc.spec)
			res := VerifyOCSPResponse(der, leaf, ca, now, OCSPSourceStapled)
			if res.Status != tc.wantStat {
				t.Fatalf("status=%q want=%q (err=%q)", res.Status, tc.wantStat, res.Error)
			}
			if tc.wantErrSub != "" && !strings.Contains(res.Error, tc.wantErrSub) {
				t.Fatalf("error=%q does not contain %q", res.Error, tc.wantErrSub)
			}
			if tc.wantStat == OCSPStatusRevoked && res.Reason != "keyCompromise" {
				t.Fatalf("expected reason keyCompromise, got %q", res.Reason)
			}
		})
	}

	// RSA PKCS1v15 SHA-256 and SHA-1 verification.
	rsaCA, rsaKey, rsaLeaf := makeRSACAAndLeaf(t, now)
	rsaDER256 := buildTestOCSPResponse(t, rsaLeaf, rsaCA, ocspTestSpec{
		status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext,
		signer: rsaKey, signerCert: rsaCA, sigAlgOID: oidSHA256RSA, includeNullRSA: true,
	})
	if r := VerifyOCSPResponse(rsaDER256, rsaLeaf, rsaCA, now, OCSPSourceOnline); r.Status != OCSPStatusGood {
		t.Fatalf("RSA SHA-256 failed: %+v", r)
	}
	rsaDER1 := buildTestOCSPResponse(t, rsaLeaf, rsaCA, ocspTestSpec{
		status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext,
		signer: rsaKey, signerCert: rsaCA, sigAlgOID: oidSHA1WithRSA, includeNullRSA: true,
	})
	if r := VerifyOCSPResponse(rsaDER1, rsaLeaf, rsaCA, now, OCSPSourceOnline); r.Status != OCSPStatusUnknown || !strings.Contains(r.Error, "RSA-SHA1") {
		t.Fatalf("expected RSA SHA-1 rejected, got %+v", r)
	}

	// nextUpdate - thisUpdate > 30 days must be rejected.
	tooFarNext := now.Add(35 * 24 * time.Hour)
	tooFarDER := buildTestOCSPResponse(t, leaf, ca, ocspTestSpec{
		status: 0, thisUpdate: now.Add(-time.Minute), nextUpdate: &tooFarNext,
		signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256,
	})
	if r := VerifyOCSPResponse(tooFarDER, leaf, ca, now, OCSPSourceStapled); r.Status != OCSPStatusUnknown || !strings.Contains(r.Error, "30-day") {
		t.Fatalf("expected >30d nextUpdate span rejected, got %+v", r)
	}

	// RevocationTime in the future (> now + skew) must be rejected.
	futRevDER := buildTestOCSPResponse(t, leaf, ca, ocspTestSpec{
		status: 1, revokedAt: now.Add(2 * time.Hour), revokedReason: &keyCompromise,
		thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext,
		signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256,
	})
	if r := VerifyOCSPResponse(futRevDER, leaf, ca, now, OCSPSourceStapled); r.Status != OCSPStatusUnknown || !strings.Contains(r.Error, "future") {
		t.Fatalf("expected future revocationTime rejected, got %+v", r)
	}

	// Non-empty unknown [2] IMPLICIT UnknownInfo must be rejected as malformed.
	badUnknown := decodeCertStatus(&OCSPAuditResult{Status: OCSPStatusUnknown}, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte{0x01}}, now)
	if !strings.Contains(badUnknown.Error, "malformed") {
		t.Fatalf("expected malformed unknown status error, got %+v", badUnknown)
	}
}

func TestOCSPURLBlockingAndTLSAuditIntegration(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey, caPool := makeTestCA(t, "OCSP Integration CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour))

	// Private OCSP URL must be blocked by netguard.ValidateOCSPURL even with nil override.
	privKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	privTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(88),
		Subject:      pkix.Name{CommonName: "priv.example.com"},
		DNSNames:     []string{"priv.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		OCSPServer:   []string{"http://127.0.0.1:8080/ocsp"},
	}
	privDER, err := x509.CreateCertificate(rand.Reader, privTmpl, ca, &privKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	privLeaf, _ := x509.ParseCertificate(privDER)
	blocked := CheckOCSPOnline(context.Background(), privLeaf, ca, now)
	if blocked.Status != OCSPStatusUnknown || !strings.Contains(blocked.Error, "blocked") {
		t.Fatalf("expected private OCSP URL blocked, got %+v", blocked)
	}
	missingIssuer := CheckOCSPOnline(context.Background(), privLeaf, nil, now)
	if missingIssuer.Status != OCSPStatusUnknown || !strings.Contains(missingIssuer.Error, "issuer") {
		t.Fatalf("expected OCSPStatusUnknown when issuer missing and OCSPServer set, got %+v", missingIssuer)
	}

	// Online check against mock server via unexported ocspClientHook (public URL passes ValidateOCSPURL).
	futureNext := now.Add(24 * time.Hour)
	revReason := 1
	revTmpl := *privTmpl
	revTmpl.SerialNumber = big.NewInt(89)
	revTmpl.OCSPServer = []string{"http://ocsp.example.com/status"}
	revDER, err := x509.CreateCertificate(rand.Reader, &revTmpl, ca, &privKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	revLeaf, _ := x509.ParseCertificate(revDER)
	revResp := buildTestOCSPResponse(t, revLeaf, ca, ocspTestSpec{
		status: 1, revokedAt: now.Add(-time.Hour), revokedReason: &revReason,
		thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext,
		signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256,
	})
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/ocsp-request" {
			t.Errorf("unexpected Content-Type: %s", r.Header.Get("Content-Type"))
		}
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(revResp)
	}))
	defer mockSrv.Close()

	// Rewrite request destination host to mockSrv using custom RoundTripper.
	origHook := ocspClientHook
	ocspClientHook = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			cloned := req.Clone(req.Context())
			cloned.URL.Scheme = "http"
			cloned.URL.Host = strings.TrimPrefix(mockSrv.URL, "http://")
			return mockSrv.Client().Transport.RoundTrip(cloned)
		}),
	}
	defer func() { ocspClientHook = origHook }()

	revRes := CheckOCSPOnline(context.Background(), revLeaf, ca, now)
	if revRes.Status != OCSPStatusRevoked || revRes.Source != OCSPSourceOnline {
		t.Fatalf("expected online revoked result, got %+v", revRes)
	}

	// Stapled revoked response in AuditTLS must upgrade overall status to "error".
	leafBundle := makeTestLeaf(t, ca, caKey, caPool, []string{"stapled.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour), 90, false)
	stapledCert := leafBundle.tlsCert
	stapledCert.OCSPStaple = buildTestOCSPResponse(t, leafBundle.leaf, ca, ocspTestSpec{
		status: 1, revokedAt: now.Add(-time.Hour), revokedReason: &revReason,
		thisUpdate: now.Add(-time.Minute), nextUpdate: &futureNext,
		signer: caKey, signerCert: ca, sigAlgOID: oidECDSASHA256,
	})
	addr, stop := startLocalTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{stapledCert},
		MinVersion:   tls.VersionTLS13,
	})
	defer stop()

	report := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:     "stapled.example.com",
		LocalAddr:  addr,
		SkipPublic: true,
	}, caPool, now)
	if report.Local.OCSP == nil || report.Local.OCSP.Status != OCSPStatusRevoked || report.Local.OCSP.Source != OCSPSourceStapled {
		t.Fatalf("expected stapled revoked OCSP result, got %+v", report.Local.OCSP)
	}
	if report.Status != auditStatusError || !strings.Contains(report.DiagnosisEN, "revoked") {
		t.Fatalf("expected error status on revoked stapled cert, got status=%q en=%q", report.Status, report.DiagnosisEN)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
