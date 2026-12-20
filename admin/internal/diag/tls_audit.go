package diag

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	defaultLocalOLSAddr        = "127.0.0.1:443"
	defaultTLSPort             = 443
	defaultTLSAuditWindow      = 5 * time.Second
	defaultPQCProbeWindow      = 3 * time.Second
	defaultHSTSTimeout         = 3 * time.Second
	defaultTotalTLSAuditWindow = 15 * time.Second
	maxCertPEMBytes            = 1 << 20

	pqcSupportNegotiated  = "negotiated"
	pqcSupportSupported   = "supported"
	pqcSupportUnsupported = "unsupported"
	pqcSupportUnknown     = "unknown"

	auditStatusOK    = "ok"
	auditStatusWarn  = "warn"
	auditStatusError = "error"

	verifyNoteZH = "说明：证书校验基于 Go x509.Certificate.Verify（检查主机名、有效期与信任链，ExtKeyUsageServerAuth）；若服务器返回 OCSP Stapling 会自动本地校验，仅在勾选 check_ocsp 时执行在线 RFC 6960 OCSP/CRL 吊销检查（目前仅实现 OCSP）。"
	verifyNoteEN = "Note: verification uses Go x509.Certificate.Verify (hostname, validity window, and trust chain with ExtKeyUsageServerAuth); stapled OCSP responses are verified locally when present, and live online OCSP/CRL revocation checks (OCSP only) run only when check_ocsp is enabled."
)

var (
	pqcCurvePreferences = []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.MLKEM1024,
	}

	// publicDialOverride is an unexported test hook used strictly by unit tests
	// to redirect the public TLS probe to a local mock TLS server. It is always
	// nil in production builds.
	publicDialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
)

// AuditTLSRequest configures a 3-way (disk, local OLS, public DNS) TLS and PQC audit.
type AuditTLSRequest struct {
	Domain     string `json:"domain"`
	SNI        string `json:"sni,omitempty"`
	CertPath   string `json:"cert_path,omitempty"`
	LocalAddr  string `json:"local_addr,omitempty"`
	PublicPort int    `json:"public_port,omitempty"`
	SkipPublic bool   `json:"skip_public,omitempty"`
	CheckHSTS  bool   `json:"check_hsts,omitempty"`
	CheckOCSP  bool   `json:"check_ocsp,omitempty"`
	ProbePQC   bool   `json:"probe_pqc,omitempty"`
}

// TLSCertSnapshot summarizes key X.509 leaf certificate properties.
type TLSCertSnapshot struct {
	Subject    string   `json:"subject"`
	Issuer     string   `json:"issuer"`
	SANs       []string `json:"sans"`
	NotBefore  string   `json:"not_before"`
	NotAfter   string   `json:"not_after"`
	DaysLeft   int      `json:"days_left"`
	SHA256     string   `json:"sha256"`
	SelfSigned bool     `json:"self_signed"`
	Serial     string   `json:"serial"`
}

// TLSProbeEndpoint reports handshake, verification, and PQC results for a single endpoint.
type TLSProbeEndpoint struct {
	Checked       bool             `json:"checked"`
	Address       string           `json:"address,omitempty"`
	SNI           string           `json:"sni,omitempty"`
	Reachable     bool             `json:"reachable"`
	HandshakeOK   bool             `json:"handshake_ok"`
	HostnameOK    bool             `json:"hostname_ok"`
	ChainTrusted  bool             `json:"chain_trusted"`
	Expired       bool             `json:"expired"`
	SelfSigned    bool             `json:"self_signed"`
	VerifyError   string           `json:"verify_error,omitempty"`
	TLSVersion    string           `json:"tls_version,omitempty"`
	ALPN          string           `json:"alpn,omitempty"`
	CipherSuite   string           `json:"cipher_suite,omitempty"`
	CurveID       uint16           `json:"curve_id,omitempty"`
	CurveName     string           `json:"curve_name,omitempty"`
	PQCNegotiated bool             `json:"pqc_negotiated"`
	PQCSupport    string           `json:"pqc_support"`
	HSTS          string           `json:"hsts,omitempty"`
	OCSP          *OCSPAuditResult `json:"ocsp,omitempty"`
	DialMs        int64            `json:"dial_ms"`
	Error         string           `json:"error,omitempty"`
	Cert          *TLSCertSnapshot `json:"cert,omitempty"`
}

// TLSAuditReport aggregates disk, local OLS, and public DNS TLS inspection results.
type TLSAuditReport struct {
	Domain           string           `json:"domain"`
	SNI              string           `json:"sni"`
	Status           string           `json:"status"`
	DiskLocalMatch   *bool            `json:"disk_local_match,omitempty"`
	LocalPublicMatch *bool            `json:"local_public_match,omitempty"`
	Disk             *TLSCertSnapshot `json:"disk,omitempty"`
	DiskError        string           `json:"disk_error,omitempty"`
	Local            TLSProbeEndpoint `json:"local"`
	Public           TLSProbeEndpoint `json:"public"`
	DiagnosisZH      string           `json:"diagnosis_zh"`
	DiagnosisEN      string           `json:"diagnosis_en"`
	VerifyNoteZH     string           `json:"verify_note_zh"`
	VerifyNoteEN     string           `json:"verify_note_en"`
}

// AuditTLS inspects a domain's certificate across disk, local OLS, and public DNS.
func AuditTLS(ctx context.Context, req AuditTLSRequest) TLSAuditReport {
	return auditTLSWithRoots(ctx, req, nil, time.Now())
}

func auditTLSWithRoots(ctx context.Context, req AuditTLSRequest, roots *x509.CertPool, now time.Time) TLSAuditReport {
	report := TLSAuditReport{
		Domain:       strings.TrimSpace(req.Domain),
		Status:       auditStatusError,
		VerifyNoteZH: verifyNoteZH,
		VerifyNoteEN: verifyNoteEN,
		Local:        TLSProbeEndpoint{PQCSupport: pqcSupportUnknown},
		Public:       TLSProbeEndpoint{PQCSupport: pqcSupportUnknown},
	}

	domain, sni, err := deriveAuditSNI(req.Domain, req.SNI)
	if err != nil {
		report.DiagnosisZH = fmt.Sprintf("域名或 SNI 参数无效：%s", err.Error())
		report.DiagnosisEN = fmt.Sprintf("Invalid domain or SNI: %s", err.Error())
		return report
	}
	report.Domain = domain
	report.SNI = sni

	if certPath := strings.TrimSpace(req.CertPath); certPath != "" {
		report.Disk, report.DiskError = readDiskCertSnapshot(certPath, now)
	}

	auditCtx, auditCancel := context.WithTimeout(ctx, defaultTotalTLSAuditWindow)
	defer auditCancel()
	release, serr := acquireProbeSlot(auditCtx)
	if serr != nil {
		report.DiagnosisZH, report.DiagnosisEN = explainConnError(serr)
		return report
	}
	defer release()

	localAddr, lerr := normalizeTLSEndpoint(req.LocalAddr, defaultLocalOLSAddr, defaultTLSPort)
	if lerr != nil {
		report.Local.Checked = true
		report.Local.SNI = sni
		report.Local.Error = lerr.Error()
	} else {
		localDialer := &net.Dialer{Timeout: defaultTLSAuditWindow}
		localDial := netguard.SafeDialContext(localDialer, netguard.PolicyUpstreamProbe)
		report.Local = probeTLSEndpoint(auditCtx, localDial, localAddr, sni, req.ProbePQC, req.CheckOCSP, roots, now)
	}

	if !req.SkipPublic {
		pubPort := req.PublicPort
		if pubPort == 0 {
			pubPort = defaultTLSPort
		}
		if pubPort < 1 || pubPort > 65535 {
			report.Public.Checked = true
			report.Public.SNI = sni
			report.Public.Error = fmt.Sprintf("invalid public_port %d", pubPort)
		} else {
			pubAddr := net.JoinHostPort(sni, strconv.Itoa(pubPort))
			pubDial := publicDialOverride
			if pubDial == nil {
				pubDialer := &net.Dialer{Timeout: defaultTLSAuditWindow}
				pubDial = netguard.SafeDialContext(pubDialer, netguard.PolicyPublicOnly)
			}
			report.Public = probeTLSEndpoint(auditCtx, pubDial, pubAddr, sni, req.ProbePQC, req.CheckOCSP, roots, now)
			if req.CheckHSTS && report.Public.ChainTrusted && report.Public.HostnameOK && !report.Public.Expired {
				report.Public.HSTS = fetchPublicHSTS(auditCtx, sni, pubPort, roots)
			}
		}
	}

	if report.Disk != nil && report.Local.Cert != nil {
		m := strings.EqualFold(report.Disk.SHA256, report.Local.Cert.SHA256)
		report.DiskLocalMatch = &m
	}
	if report.Local.Cert != nil && report.Public.Cert != nil {
		m := strings.EqualFold(report.Local.Cert.SHA256, report.Public.Cert.SHA256)
		report.LocalPublicMatch = &m
	}

	report.Status, report.DiagnosisZH, report.DiagnosisEN = evaluateTLSAudit(&report)
	return report
}

func deriveAuditSNI(rawDomain, rawSNI string) (domain, sni string, err error) {
	domain = strings.ToLower(strings.TrimSpace(rawDomain))
	if domain == "" {
		return "", "", errors.New("domain must not be empty")
	}
	if verr := config.ValidateWildcardOrDomain(domain); verr != nil {
		return "", "", verr
	}
	override := strings.ToLower(strings.TrimSpace(rawSNI))
	if override != "" {
		if verr := config.ValidateDomain(override); verr != nil {
			return "", "", fmt.Errorf("sni: %w", verr)
		}
		return domain, override, nil
	}
	if strings.HasPrefix(domain, "*.") {
		return domain, "www." + strings.TrimPrefix(domain, "*."), nil
	}
	return domain, domain, nil
}

func normalizeTLSEndpoint(raw, fallback string, defaultPort int) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return fallback, nil
	}
	if host, portStr, err := net.SplitHostPort(val); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", fmt.Errorf("empty host in %q", val)
		}
		p, perr := strconv.Atoi(portStr)
		if perr != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port in %q", val)
		}
		return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(p)), nil
	}
	host := strings.Trim(val, "[]")
	if host == "" {
		return "", fmt.Errorf("invalid local_addr %q", val)
	}
	return net.JoinHostPort(host, strconv.Itoa(defaultPort)), nil
}

func readDiskCertSnapshot(rawPath string, now time.Time) (snap *TLSCertSnapshot, errMsg string) {
	clean := strings.TrimSpace(rawPath)
	if !filepath.IsAbs(clean) || strings.ContainsRune(clean, 0) {
		return nil, "cert_path must be an absolute path"
	}
	f, err := openRegularCertFile(filepath.Clean(clean))
	if err != nil {
		return nil, err.Error()
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort cert file close
	data, err := io.ReadAll(io.LimitReader(f, maxCertPEMBytes+1))
	if err != nil {
		return nil, err.Error()
	}
	if len(data) > maxCertPEMBytes {
		return nil, "certificate file exceeds 1 MiB limit"
	}
	var block *pem.Block
	rest := data
	for {
		block, rest = pem.Decode(rest)
		if block == nil || block.Type == "CERTIFICATE" {
			break
		}
	}
	if block == nil {
		return nil, "no CERTIFICATE PEM block found"
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err.Error()
	}
	return buildCertSnapshot(leaf, now), ""
}

func buildCertSnapshot(leaf *x509.Certificate, now time.Time) *TLSCertSnapshot {
	sum := sha256.Sum256(leaf.Raw)
	sans := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	sans = append(sans, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	serial := ""
	if leaf.SerialNumber != nil {
		serial = strings.ToUpper(leaf.SerialNumber.Text(16))
	}
	return &TLSCertSnapshot{
		Subject:    leaf.Subject.String(),
		Issuer:     leaf.Issuer.String(),
		SANs:       sans,
		NotBefore:  leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:   leaf.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:   int(leaf.NotAfter.Sub(now).Hours() / 24),
		SHA256:     formatColonHex(sum[:]),
		SelfSigned: isCertSelfSigned(leaf),
		Serial:     serial,
	}
}

func formatColonHex(b []byte) string {
	enc := strings.ToUpper(hex.EncodeToString(b))
	if len(enc) <= 2 {
		return enc
	}
	var sb strings.Builder
	sb.Grow(len(enc) + len(b) - 1)
	for i := 0; i < len(enc); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(enc[i : i+2])
	}
	return sb.String()
}

func isCertSelfSigned(leaf *x509.Certificate) bool {
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return false
	}
	return leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

// dialTLSInspect performs a read-only TLS handshake strictly to collect peer
// certificates and negotiated parameters. No application bytes or credentials
// are ever sent on this connection.
func dialTLSInspect(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	addr, sni string,
	curves []tls.CurveID,
) (state tls.ConnectionState, reachable bool, dialMs int64, err error) {
	t0 := time.Now()
	rawConn, derr := dialFn(ctx, "tcp", addr)
	dialMs = time.Since(t0).Milliseconds()
	if derr != nil {
		return tls.ConnectionState{}, false, dialMs, derr
	}
	reachable = true
	tlsCfg := &tls.Config{
		ServerName:         sni,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, //nolint:gosec // G402: read-only TLS inspection dialer; performs explicit x509.Certificate.Verify manually below
	}
	if len(curves) > 0 {
		tlsCfg.CurvePreferences = curves
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer func() { _ = tlsConn.Close() }() //nolint:errcheck // best-effort close after read-only handshake

	if herr := tlsConn.HandshakeContext(ctx); herr != nil {
		return tls.ConnectionState{}, reachable, dialMs, herr
	}
	return tlsConn.ConnectionState(), reachable, dialMs, nil
}

func probeTLSEndpoint(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	addr, sni string,
	probePQC bool,
	checkOCSP bool,
	roots *x509.CertPool,
	now time.Time,
) TLSProbeEndpoint {
	ep := TLSProbeEndpoint{
		Checked:    true,
		Address:    addr,
		SNI:        sni,
		PQCSupport: pqcSupportUnknown,
	}

	probeCtx, cancel := context.WithTimeout(ctx, defaultTLSAuditWindow)
	defer cancel()

	state, reachable, dialMs, err := dialTLSInspect(probeCtx, dialFn, addr, sni, nil)
	ep.Reachable = reachable
	ep.DialMs = dialMs
	if err != nil {
		ep.Error = err.Error()
		return ep
	}
	ep.HandshakeOK = true
	ep.TLSVersion = tlsVersionString(state.Version)
	ep.ALPN = state.NegotiatedProtocol
	ep.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	ep.CurveID = uint16(state.CurveID)
	ep.CurveName, ep.PQCNegotiated = curveInfo(state.CurveID)

	if len(state.PeerCertificates) > 0 {
		ep.Cert = buildCertSnapshot(state.PeerCertificates[0], now)
	}
	vr := verifyLeafCertificate(state, sni, now, roots)
	ep.HostnameOK, ep.ChainTrusted, ep.Expired, ep.SelfSigned, ep.VerifyError =
		vr.hostnameOK, vr.chainTrusted, vr.expired, vr.selfSigned, vr.verifyErr
	chains := vr.chains

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		issuer := findTrustedIssuer(chains)
		if len(state.OCSPResponse) > 0 {
			if issuer != nil {
				ep.OCSP = VerifyOCSPResponse(state.OCSPResponse, leaf, issuer, now, OCSPSourceStapled)
			} else {
				ep.OCSP = &OCSPAuditResult{
					Status: OCSPStatusUnknown,
					Source: OCSPSourceStapled,
					Error:  "trusted issuer certificate unavailable to verify stapled OCSP response",
				}
			}
		}
		if checkOCSP && (ep.OCSP == nil || (ep.OCSP.Status != OCSPStatusGood && ep.OCSP.Status != OCSPStatusRevoked)) {
			switch {
			case issuer != nil && len(leaf.OCSPServer) > 0:
				ep.OCSP = CheckOCSPOnline(ctx, leaf, issuer, now)
			case len(leaf.OCSPServer) > 0 && ep.OCSP == nil:
				ep.OCSP = &OCSPAuditResult{
					Status: OCSPStatusUnknown,
					Source: OCSPSourceOnline,
					Error:  "trusted issuer certificate unavailable to perform OCSP verification",
				}
			case ep.OCSP == nil:
				ep.OCSP = &OCSPAuditResult{
					Status: OCSPStatusNotApplicable,
					Source: OCSPSourceNone,
				}
			}
		}
	}

	if ep.PQCNegotiated {
		ep.PQCSupport = pqcSupportNegotiated
	} else if probePQC {
		ep.PQCSupport = probeEndpointPQC(ctx, dialFn, addr, sni)
	}
	return ep
}

func probeEndpointPQC(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	addr, sni string,
) string {
	pqcCtx, cancel := context.WithTimeout(ctx, defaultPQCProbeWindow)
	defer cancel()

	state, reachable, _, err := dialTLSInspect(pqcCtx, dialFn, addr, sni, pqcCurvePreferences)
	if err != nil {
		if !reachable {
			return pqcSupportUnknown
		}
		if isPQCHandshakeRejection(err) {
			return pqcSupportUnsupported
		}
		return pqcSupportUnknown
	}
	if _, isPQC := curveInfo(state.CurveID); isPQC {
		return pqcSupportSupported
	}
	return pqcSupportUnsupported
}

func isPQCHandshakeRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, tok := range []string{
		"handshake failure",
		"no curve",
		"missing extension",
		"protocol version",
		"illegal parameter",
		"internal error",
		"unexpected message",
		"remote error: tls:",
	} {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}

func findTrustedIssuer(chains [][]*x509.Certificate) *x509.Certificate {
	for _, chain := range chains {
		if len(chain) >= 2 && chain[1] != nil {
			return chain[1]
		}
	}
	return nil
}

type leafVerifyResult struct {
	hostnameOK   bool
	chainTrusted bool
	expired      bool
	selfSigned   bool
	chains       [][]*x509.Certificate
	verifyErr    string
}

func verifyLeafCertificate(
	state tls.ConnectionState,
	sni string,
	now time.Time,
	roots *x509.CertPool,
) leafVerifyResult {
	if len(state.PeerCertificates) == 0 {
		return leafVerifyResult{verifyErr: "server presented no peer certificates"}
	}
	leaf := state.PeerCertificates[0]
	res := leafVerifyResult{
		expired:    now.Before(leaf.NotBefore) || now.After(leaf.NotAfter),
		selfSigned: isCertSelfSigned(leaf),
	}

	hErr := leaf.VerifyHostname(sni)
	res.hostnameOK = hErr == nil

	interPool := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		interPool.AddCert(ic)
	}
	opts := x509.VerifyOptions{
		DNSName:       sni,
		Intermediates: interPool,
		Roots:         roots,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	verifiedChains, err := leaf.Verify(opts)
	if err != nil {
		res.chainTrusted = false
		res.verifyErr = err.Error()
	} else {
		res.chainTrusted = true
		res.chains = verifiedChains
	}
	if !res.hostnameOK && res.verifyErr == "" {
		res.verifyErr = hErr.Error()
	}
	return res
}

func fetchPublicHSTS(ctx context.Context, sni string, port int, roots *x509.CertPool) string {
	hostPort := sni
	if port != defaultTLSPort {
		hostPort = net.JoinHostPort(sni, strconv.Itoa(port))
	}
	var tlsCfg *tls.Config
	if roots != nil {
		tlsCfg = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	client := netguard.NewHTTPClient(netguard.PolicyPublicOnly, defaultHSTSTimeout, tlsCfg)
	reqCtx, cancel := context.WithTimeout(ctx, defaultHSTSTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, "https://"+hostPort+"/", http.NoBody)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort close after reading HSTS header
	return strings.TrimSpace(resp.Header.Get("Strict-Transport-Security"))
}

func curveInfo(id tls.CurveID) (name string, isPQC bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true
	case tls.MLKEM1024:
		return "MLKEM1024", true
	case tls.X25519:
		return "X25519", false
	case tls.CurveP256:
		return "P-256", false
	case tls.CurveP384:
		return "P-384", false
	case tls.CurveP521:
		return "P-521", false
	case 0:
		return "", false
	default:
		return id.String(), false
	}
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}

func endpointCertValid(ep TLSProbeEndpoint) bool {
	return ep.HandshakeOK && ep.ChainTrusted && ep.HostnameOK && !ep.Expired
}

func evaluateTLSAudit(r *TLSAuditReport) (status, zh, en string) {
	var errsZH, errsEN []string
	var warnsZH, warnsEN []string

	if r.DiskError != "" {
		errsZH = append(errsZH, "磁盘证书读取失败："+r.DiskError)
		errsEN = append(errsEN, "failed to read disk certificate: "+r.DiskError)
	}
	if r.DiskLocalMatch != nil && !*r.DiskLocalMatch {
		errsZH = append(errsZH, "观察到本机 OLS 返回的证书与磁盘文件不一致（可能尚未重载或 SNI/监听器匹配了其他站点）")
		errsEN = append(errsEN, "observed local OLS certificate does not match the disk file (reload may be pending or SNI/listener matched another site)")
	}
	appendEndpointFindings("本机 OLS", "local OLS", r.Local, &errsZH, &errsEN, &warnsZH, &warnsEN)
	appendEndpointFindings("公网端点", "public endpoint", r.Public, &errsZH, &errsEN, &warnsZH, &warnsEN)

	if r.LocalPublicMatch != nil && !*r.LocalPublicMatch && endpointCertValid(r.Local) && endpointCertValid(r.Public) {
		warnsZH = append(warnsZH, "公网与本机源站证书不一致（可能经过 CDN/边缘代理终止或指向不同节点）")
		warnsEN = append(warnsEN, "public and local origin certificates differ (possible CDN/edge TLS termination or different backend node)")
	}

	switch {
	case len(errsZH) > 0:
		return auditStatusError, strings.Join(append(errsZH, warnsZH...), "；"), strings.Join(append(errsEN, warnsEN...), "; ")
	case len(warnsZH) > 0:
		return auditStatusWarn, strings.Join(warnsZH, "；"), strings.Join(warnsEN, "; ")
	default:
		return auditStatusOK, "已检查的 TLS 端点证书校验通过且指纹一致。", "All inspected TLS endpoints passed verification with consistent certificate fingerprints."
	}
}

func appendEndpointFindings(
	labelZH, labelEN string,
	ep TLSProbeEndpoint,
	errsZH, errsEN, warnsZH, warnsEN *[]string,
) {
	if !ep.Checked {
		return
	}
	if !ep.Reachable {
		*warnsZH = append(*warnsZH, fmt.Sprintf("%s不可达：%s", labelZH, ep.Error))
		*warnsEN = append(*warnsEN, fmt.Sprintf("%s unreachable: %s", labelEN, ep.Error))
		return
	}
	if !ep.HandshakeOK {
		*errsZH = append(*errsZH, fmt.Sprintf("%s TLS 握手失败：%s", labelZH, ep.Error))
		*errsEN = append(*errsEN, fmt.Sprintf("%s TLS handshake failed: %s", labelEN, ep.Error))
		return
	}
	if ep.Expired {
		*errsZH = append(*errsZH, fmt.Sprintf("%s证书已过期或尚未生效", labelZH))
		*errsEN = append(*errsEN, fmt.Sprintf("%s certificate is expired or not yet valid", labelEN))
	}
	if !ep.HostnameOK {
		*errsZH = append(*errsZH, fmt.Sprintf("%s证书主机名与 SNI (%s) 不匹配", labelZH, ep.SNI))
		*errsEN = append(*errsEN, fmt.Sprintf("%s certificate hostname does not match SNI (%s)", labelEN, ep.SNI))
	}
	if !ep.ChainTrusted {
		if ep.SelfSigned {
			*errsZH = append(*errsZH, fmt.Sprintf("%s 返回自签名证书，信任链校验未通过", labelZH))
			*errsEN = append(*errsEN, fmt.Sprintf("%s presented a self-signed certificate that failed trust verification", labelEN))
		} else {
			*errsZH = append(*errsZH, fmt.Sprintf("%s证书链校验失败：%s", labelZH, ep.VerifyError))
			*errsEN = append(*errsEN, fmt.Sprintf("%s certificate chain verification failed: %s", labelEN, ep.VerifyError))
		}
	}
	if ep.OCSP != nil && ep.OCSP.Status == OCSPStatusRevoked {
		*errsZH = append(*errsZH, fmt.Sprintf("%s证书已被 OCSP 吊销", labelZH))
		*errsEN = append(*errsEN, fmt.Sprintf("%s certificate is revoked according to OCSP", labelEN))
	}
}
