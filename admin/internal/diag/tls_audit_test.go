package diag

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type testCertBundle struct {
	tlsCert tls.Certificate
	certPEM []byte
	caPool  *x509.CertPool
	leaf    *x509.Certificate
}

func makeTestCA(t *testing.T, cn string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return caCert, key, pool
}

func makeTestLeaf(
	t *testing.T,
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	caPool *x509.CertPool,
	dnsNames []string,
	notBefore, notAfter time.Time,
	serial int64,
	selfSigned bool,
) testCertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	cn := "leaf"
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parentCert := caCert
	parentKey := caKey
	if selfSigned {
		parentCert = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("build tls keypair: %v", err)
	}
	return testCertBundle{
		tlsCert: tlsCert,
		certPEM: certPEM,
		caPool:  caPool,
		leaf:    leaf,
	}
}

func startLocalTLSServer(t *testing.T, cfg *tls.Config) (addr string, closeFn func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen tls: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }() //nolint:errcheck // test server cleanup
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.SetDeadline(time.Now().Add(2 * time.Second)) //nolint:errcheck // test deadline
					_ = tc.Handshake()                                  //nolint:errcheck // handshake failure is expected in negative tests
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close() //nolint:errcheck // test listener cleanup
		<-done
	}
}

func writeTempPEM(t *testing.T, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fullchain.pem")
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatalf("write temp pem: %v", err)
	}
	return p
}

func TestAuditTLSDiskLocalMatchAndPQC(t *testing.T) {
	now := time.Now().UTC()
	ca, caKey, caPool := makeTestCA(t, "Test Root CA", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	bundle := makeTestLeaf(t, ca, caKey, caPool, []string{"app.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour), 10, false)
	certPath := writeTempPEM(t, append([]byte("-----BEGIN NOTE-----\nignored\n-----END NOTE-----\n"), bundle.certPEM...))

	addr, stop := startLocalTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{bundle.tlsCert},
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"h2", "http/1.1"},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stop()

	report := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:     "app.example.com",
		CertPath:   certPath,
		LocalAddr:  addr,
		SkipPublic: true,
		ProbePQC:   true,
	}, caPool, now)

	if report.Status != auditStatusOK {
		t.Fatalf("expected status ok, got %q (zh=%q en=%q)", report.Status, report.DiagnosisZH, report.DiagnosisEN)
	}
	if report.DiskLocalMatch == nil || !*report.DiskLocalMatch {
		t.Fatalf("expected disk_local_match=true, got %+v", report.DiskLocalMatch)
	}
	if !report.Local.Reachable || !report.Local.HandshakeOK || !report.Local.HostnameOK || !report.Local.ChainTrusted || report.Local.Expired || report.Local.SelfSigned {
		t.Fatalf("unexpected local endpoint state: %+v", report.Local)
	}
	if !report.Local.PQCNegotiated || report.Local.PQCSupport != pqcSupportNegotiated || report.Local.CurveName != "X25519MLKEM768" {
		t.Fatalf("expected X25519MLKEM768 negotiated, got curve=%q id=%d pqc=%v support=%q",
			report.Local.CurveName, report.Local.CurveID, report.Local.PQCNegotiated, report.Local.PQCSupport)
	}
	if !strings.Contains(report.VerifyNoteEN, "OCSP/CRL") || !strings.Contains(report.VerifyNoteZH, "OCSP/CRL") {
		t.Fatalf("missing OCSP/CRL caveat in verify notes")
	}
	if report.Local.ALPN != "h2" {
		t.Fatalf("expected ALPN h2, got %q", report.Local.ALPN)
	}
}

func TestAuditTLSDiskLocalMismatchAndPublicDiff(t *testing.T) {
	now := time.Now().UTC()
	ca, caKey, caPool := makeTestCA(t, "Test Root CA", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	diskLeaf := makeTestLeaf(t, ca, caKey, caPool, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour), 11, false)
	localLeaf := makeTestLeaf(t, ca, caKey, caPool, []string{"*.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour), 12, false)
	publicLeaf := makeTestLeaf(t, ca, caKey, caPool, []string{"www.example.com"}, now.Add(-time.Hour), now.Add(30*24*time.Hour), 13, false)

	certPath := writeTempPEM(t, diskLeaf.certPEM)
	localAddr, stopLocal := startLocalTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{localLeaf.tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	defer stopLocal()

	pubAddr, stopPub := startLocalTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{publicLeaf.tlsCert},
		MinVersion:   tls.VersionTLS13,
	})
	defer stopPub()

	origOverride := publicDialOverride
	publicDialOverride = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pubAddr)
	}
	defer func() { publicDialOverride = origOverride }()

	// Wildcard domain auto-derives SNI "www.example.com".
	report := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:    "*.example.com",
		CertPath:  certPath,
		LocalAddr: localAddr,
	}, caPool, now)

	if report.SNI != "www.example.com" {
		t.Fatalf("expected auto-derived wildcard SNI www.example.com, got %q", report.SNI)
	}
	if report.DiskLocalMatch == nil || *report.DiskLocalMatch {
		t.Fatalf("expected disk_local_match=false, got %v", report.DiskLocalMatch)
	}
	if report.LocalPublicMatch == nil || *report.LocalPublicMatch {
		t.Fatalf("expected local_public_match=false, got %v", report.LocalPublicMatch)
	}
	if report.Status != auditStatusError {
		t.Fatalf("expected error status on disk/local mismatch, got %q", report.Status)
	}
	if !strings.Contains(report.DiagnosisZH, "不一致") || !strings.Contains(report.DiagnosisEN, "different backend node") {
		t.Fatalf("unexpected diagnosis: zh=%q en=%q", report.DiagnosisZH, report.DiagnosisEN)
	}

	// Matching disk & local while public differs yields "warn" (edge proxy / CDN).
	matchingPath := writeTempPEM(t, localLeaf.certPEM)
	warnReport := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:    "*.example.com",
		CertPath:  matchingPath,
		LocalAddr: localAddr,
	}, caPool, now)
	if warnReport.Status != auditStatusWarn {
		t.Fatalf("expected warn status for valid local!=public, got %q (zh=%q)", warnReport.Status, warnReport.DiagnosisZH)
	}
}

func TestAuditTLSInvalidCertStates(t *testing.T) {
	now := time.Now().UTC()
	ca, caKey, caPool := makeTestCA(t, "Test Root CA", now.Add(-48*time.Hour), now.Add(365*24*time.Hour))

	tests := []struct {
		name           string
		leaf           testCertBundle
		sni            string
		wantHostnameOK bool
		wantTrusted    bool
		wantExpired    bool
		wantSelfSigned bool
	}{
		{
			name:           "expired",
			leaf:           makeTestLeaf(t, ca, caKey, caPool, []string{"expired.example.com"}, now.Add(-48*time.Hour), now.Add(-time.Hour), 21, false),
			sni:            "expired.example.com",
			wantHostnameOK: true,
			wantTrusted:    false,
			wantExpired:    true,
			wantSelfSigned: false,
		},
		{
			name:           "wrong_hostname",
			leaf:           makeTestLeaf(t, ca, caKey, caPool, []string{"other.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour), 22, false),
			sni:            "want.example.com",
			wantHostnameOK: false,
			wantTrusted:    false,
			wantExpired:    false,
			wantSelfSigned: false,
		},
		{
			name:           "self_signed",
			leaf:           makeTestLeaf(t, ca, caKey, caPool, []string{"self.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour), 23, true),
			sni:            "self.example.com",
			wantHostnameOK: true,
			wantTrusted:    false,
			wantExpired:    false,
			wantSelfSigned: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, stop := startLocalTLSServer(t, &tls.Config{
				Certificates: []tls.Certificate{tc.leaf.tlsCert},
				MinVersion:   tls.VersionTLS12,
			})
			defer stop()

			report := auditTLSWithRoots(context.Background(), AuditTLSRequest{
				Domain:     tc.sni,
				LocalAddr:  addr,
				SkipPublic: true,
			}, caPool, now)

			if report.Status != auditStatusError {
				t.Fatalf("expected error status, got %q", report.Status)
			}
			ep := report.Local
			if ep.HostnameOK != tc.wantHostnameOK || ep.ChainTrusted != tc.wantTrusted ||
				ep.Expired != tc.wantExpired || ep.SelfSigned != tc.wantSelfSigned {
				t.Fatalf("got hostname=%v trusted=%v expired=%v selfSigned=%v err=%q; want %v/%v/%v/%v",
					ep.HostnameOK, ep.ChainTrusted, ep.Expired, ep.SelfSigned, ep.VerifyError,
					tc.wantHostnameOK, tc.wantTrusted, tc.wantExpired, tc.wantSelfSigned)
			}
		})
	}
}

func TestAuditTLSPQCFollowUpProbe(t *testing.T) {
	now := time.Now().UTC()
	ca, caKey, caPool := makeTestCA(t, "Test Root CA", now.Add(-time.Hour), now.Add(365*24*time.Hour))
	leaf := makeTestLeaf(t, ca, caKey, caPool, []string{"pqc.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour), 30, false)

	// Server supporting only classic X25519 -> ProbePQC must report "unsupported".
	noPQCAddr, stopNoPQC := startLocalTLSServer(t, &tls.Config{
		Certificates:     []tls.Certificate{leaf.tlsCert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	defer stopNoPQC()

	reportNoPQC := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:     "pqc.example.com",
		LocalAddr:  noPQCAddr,
		SkipPublic: true,
		ProbePQC:   true,
	}, caPool, now)
	if reportNoPQC.Local.PQCNegotiated || reportNoPQC.Local.PQCSupport != pqcSupportUnsupported {
		t.Fatalf("expected pqc unsupported, got negotiated=%v support=%q", reportNoPQC.Local.PQCNegotiated, reportNoPQC.Local.PQCSupport)
	}

	// Server that picks X25519 when offered, but accepts X25519MLKEM768 when client offers only PQC.
	suppAddr, stopSupp := startLocalTLSServer(t, &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			offersClassic := false
			for _, c := range chi.SupportedCurves {
				if c == tls.X25519 || c == tls.CurveP256 {
					offersClassic = true
					break
				}
			}
			curves := []tls.CurveID{tls.X25519MLKEM768}
			if offersClassic {
				curves = []tls.CurveID{tls.X25519}
			}
			return &tls.Config{
				Certificates:     []tls.Certificate{leaf.tlsCert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: curves,
			}, nil
		},
	})
	defer stopSupp()

	reportSupp := auditTLSWithRoots(context.Background(), AuditTLSRequest{
		Domain:     "pqc.example.com",
		LocalAddr:  suppAddr,
		SkipPublic: true,
		ProbePQC:   true,
	}, caPool, now)
	if reportSupp.Local.PQCNegotiated || reportSupp.Local.PQCSupport != pqcSupportSupported {
		t.Fatalf("expected pqc supported via follow-up probe, got curve=%q negotiated=%v support=%q",
			reportSupp.Local.CurveName, reportSupp.Local.PQCNegotiated, reportSupp.Local.PQCSupport)
	}
}

func TestAuditTLSPublicRejectsNonPublicTargets(t *testing.T) {
	// Ensure no override is active so netguard.PolicyPublicOnly is enforced.
	publicDialOverride = nil
	for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254"} {
		t.Run(blocked, func(t *testing.T) {
			report := AuditTLS(context.Background(), AuditTLSRequest{
				Domain:    "example.com",
				SNI:       blocked,
				LocalAddr: "127.0.0.1:1",
			})
			if report.Public.Reachable || report.Public.HandshakeOK {
				t.Fatalf("expected public probe to block %s, got %+v", blocked, report.Public)
			}
			if !strings.Contains(report.Public.Error, "blocked") {
				t.Fatalf("expected explicit netguard blocked error for %s, got %q", blocked, report.Public.Error)
			}
		})
	}
}

func TestAuditTLSInvalidInputs(t *testing.T) {
	if r := AuditTLS(context.Background(), AuditTLSRequest{Domain: ""}); r.Status != auditStatusError {
		t.Fatalf("expected error for empty domain, got %+v", r)
	}
	if r := AuditTLS(context.Background(), AuditTLSRequest{Domain: "*.example.com", SNI: "*.example.com"}); r.Status != auditStatusError {
		t.Fatalf("expected error for wildcard SNI override, got %+v", r)
	}
	if r := AuditTLS(context.Background(), AuditTLSRequest{Domain: "example.com", CertPath: "relative.pem", LocalAddr: "127.0.0.1:1", SkipPublic: true}); r.DiskError == "" {
		t.Fatalf("expected disk error for relative cert path")
	}
	if r := AuditTLS(context.Background(), AuditTLSRequest{Domain: "example.com", LocalAddr: "127.0.0.1:99999", SkipPublic: true}); r.Local.Error == "" {
		t.Fatalf("expected local error for invalid port")
	}
	if r := AuditTLS(context.Background(), AuditTLSRequest{Domain: "example.com", LocalAddr: "127.0.0.1:1", PublicPort: 70000}); r.Public.Error == "" {
		t.Fatalf("expected public error for invalid public_port")
	}
}

func TestCurveInfoAllGo127Groups(t *testing.T) {
	pqc := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	}
	for _, id := range pqc {
		name, isPQC := curveInfo(id)
		if name == "" || !isPQC {
			t.Fatalf("expected PQC group for %d, got name=%q isPQC=%v", id, name, isPQC)
		}
	}
	classic := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	for _, id := range classic {
		name, isPQC := curveInfo(id)
		if name == "" || isPQC {
			t.Fatalf("expected classic group for %d, got name=%q isPQC=%v", id, name, isPQC)
		}
	}
}

func TestReadDiskCertSnapshotRejectsFIFOAndSymlink(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	fifoPath := filepath.Join(dir, "cert.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	start := time.Now()
	snap, errMsg := readDiskCertSnapshot(fifoPath, now)
	elapsed := time.Since(start)
	if snap != nil || !strings.Contains(errMsg, "not a regular file") {
		t.Fatalf("expected FIFO rejection, got snap=%+v err=%q", snap, errMsg)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("FIFO check took too long (%v)", elapsed)
	}

	ca, caKey, caPool := makeTestCA(t, "Test CA", now.Add(-time.Hour), now.Add(24*time.Hour))
	leaf := makeTestLeaf(t, ca, caKey, caPool, []string{"sym.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour), 99, false)
	realCert := writeTempPEM(t, leaf.certPEM)
	symPath := filepath.Join(dir, "link.pem")
	if err := os.Symlink(realCert, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if s, em := readDiskCertSnapshot(symPath, now); s != nil || !strings.Contains(em, "not a regular file") {
		t.Fatalf("expected symlink rejection, got snap=%+v err=%q", s, em)
	}

	// Disk cert must be read BEFORE acquiring probeSem slot.
	for i := 0; i < cap(probeSem); i++ {
		probeSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(probeSem); i++ {
			<-probeSem
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	rep := AuditTLS(ctx, AuditTLSRequest{
		Domain:     "sym.example.com",
		CertPath:   realCert,
		SkipPublic: true,
	})
	if rep.Disk == nil {
		t.Fatalf("expected disk snapshot populated even when probeSem is exhausted, got diskErr=%q", rep.DiskError)
	}
}
