package diag

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: SHA-1 is required by RFC 6960 CertID / ResponderID KeyHash
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	// OCSPStatusGood indicates a verified RFC 6960 good status.
	OCSPStatusGood = "good"
	// OCSPStatusRevoked indicates a verified RFC 6960 revoked status.
	OCSPStatusRevoked = "revoked"
	// OCSPStatusUnknown indicates unknown status or verification/network failure.
	OCSPStatusUnknown = "unknown"
	// OCSPStatusNotApplicable indicates neither stapling nor OCSP responder URL was present.
	OCSPStatusNotApplicable = "not_applicable"

	// OCSPSourceStapled indicates the response arrived via TLS OCSP stapling.
	OCSPSourceStapled = "stapled"
	// OCSPSourceOnline indicates the response was fetched from an AIA OCSP responder URL.
	OCSPSourceOnline = "online"
	// OCSPSourceNone indicates no OCSP response was inspected.
	OCSPSourceNone = "none"

	maxOCSPResponseBytes  = 256 * 1024
	defaultOCSPTimeout    = 3 * time.Second
	ocspClockSkew         = 5 * time.Minute
	ocspMaxNoNextAge      = 7 * 24 * time.Hour
	ocspMaxNextUpdateSpan = 30 * 24 * time.Hour
	maxOCSPURLAttempts    = 2
)

var (
	oidHashSHA1    = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidHashSHA256  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidOCSPBasic   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidSHA1WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA256RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512RSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	asn1NullDER    = []byte{0x05, 0x00}
	ocspClientHook *http.Client // unexported test hook; always nil in production

	crlReasonNames = map[int]string{
		0:  "unspecified",
		1:  "keyCompromise",
		2:  "cACompromise",
		3:  "affiliationChanged",
		4:  "superseded",
		5:  "cessationOfOperation",
		6:  "certificateHold",
		8:  "removeFromCRL",
		9:  "privilegeWithdrawn",
		10: "aACompromise",
	}
)

// OCSPAuditResult summarizes a pure-stdlib RFC 6960 OCSP verification outcome.
type OCSPAuditResult struct {
	Status     string `json:"status"`
	Source     string `json:"source"`
	Responder  string `json:"responder,omitempty"`
	ThisUpdate string `json:"this_update,omitempty"`
	NextUpdate string `json:"next_update,omitempty"`
	ProducedAt string `json:"produced_at,omitempty"`
	RevokedAt  string `json:"revoked_at,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Error      string `json:"error,omitempty"`
}

type ocspRequestASN1 struct {
	TBSRequest ocspTBSRequestASN1
}

type ocspTBSRequestASN1 struct {
	RequestList []ocspSingleRequestASN1
}

type ocspSingleRequestASN1 struct {
	ReqCert ocspCertIDASN1
}

type ocspCertIDASN1 struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type ocspResponseASN1 struct {
	ResponseStatus asn1.Enumerated
	ResponseBytes  ocspResponseBytesASN1 `asn1:"optional,explicit,tag:0"`
}

type ocspResponseBytesASN1 struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type basicOCSPResponseASN1 struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

type ocspResponseDataASN1 struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	ResponderID        asn1.RawValue
	ProducedAt         time.Time `asn1:"generalized"`
	Responses          []ocspSingleRespASN1
	ResponseExtensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type ocspSingleRespASN1 struct {
	CertID           ocspCertIDASN1
	CertStatus       asn1.RawValue
	ThisUpdate       time.Time        `asn1:"generalized"`
	RawNextUpdate    asn1.RawValue    `asn1:"optional,explicit,tag:0"`
	SingleExtensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type ocspRevokedInfoASN1 struct {
	RevocationTime time.Time     `asn1:"generalized"`
	RawReason      asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

func spkiKeyHashSHA1(cert *x509.Certificate) ([20]byte, error) {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 {
		return [20]byte{}, errors.New("invalid SubjectPublicKeyInfo")
	}
	return sha1.Sum(spki.SubjectPublicKey.Bytes), nil //nolint:gosec // G401: SHA-1 mandated by RFC 6960 CertID / ResponderID KeyHash
}

func spkiKeyHashSHA256(cert *x509.Certificate) ([32]byte, error) {
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 {
		return [32]byte{}, errors.New("invalid SubjectPublicKeyInfo")
	}
	return sha256.Sum256(spki.SubjectPublicKey.Bytes), nil
}

func buildOCSPRequestDER(leaf, issuer *x509.Certificate) ([]byte, error) {
	if leaf == nil || issuer == nil || leaf.SerialNumber == nil {
		return nil, errors.New("leaf and issuer certificates with serial number are required")
	}
	keyHash, err := spkiKeyHashSHA1(issuer)
	if err != nil {
		return nil, err
	}
	nameHash := sha1.Sum(issuer.RawSubject) //nolint:gosec // G401: SHA-1 mandated by RFC 6960 CertID
	req := ocspRequestASN1{
		TBSRequest: ocspTBSRequestASN1{
			RequestList: []ocspSingleRequestASN1{
				{
					ReqCert: ocspCertIDASN1{
						HashAlgorithm: pkix.AlgorithmIdentifier{
							Algorithm:  oidHashSHA1,
							Parameters: asn1.RawValue{FullBytes: asn1NullDER},
						},
						IssuerNameHash: nameHash[:],
						IssuerKeyHash:  keyHash[:],
						SerialNumber:   leaf.SerialNumber,
					},
				},
			},
		},
	}
	return asn1.Marshal(req)
}

// VerifyOCSPResponse parses and cryptographically verifies a DER-encoded RFC 6960
// OCSPResponse for leaf issued by issuer at timestamp now.
// Only fully verified responses produce OCSPStatusGood or OCSPStatusRevoked;
// all parse, identity, delegate, signature, extension, or freshness failures
// return OCSPStatusUnknown with a descriptive Error.
func VerifyOCSPResponse(der []byte, leaf, issuer *x509.Certificate, now time.Time, source string) *OCSPAuditResult {
	res := &OCSPAuditResult{
		Status: OCSPStatusUnknown,
		Source: source,
	}
	if len(der) == 0 {
		res.Error = "empty OCSP response"
		return res
	}
	if len(der) > maxOCSPResponseBytes {
		res.Error = "OCSP response exceeds maximum size"
		return res
	}
	if leaf == nil || issuer == nil || leaf.SerialNumber == nil {
		res.Error = "missing leaf or issuer certificate"
		return res
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var outer ocspResponseASN1
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 {
		res.Error = "invalid OCSPResponse ASN.1 structure"
		return res
	}
	if outer.ResponseStatus != 0 {
		res.Error = fmt.Sprintf("OCSP response status %d (%s)", outer.ResponseStatus, ocspResponseStatusName(int(outer.ResponseStatus)))
		return res
	}
	if !outer.ResponseBytes.ResponseType.Equal(oidOCSPBasic) || len(outer.ResponseBytes.Response) == 0 {
		res.Error = "unsupported OCSP response type (expected id-pkix-ocsp-basic)"
		return res
	}

	var basic basicOCSPResponseASN1
	rest, err = asn1.Unmarshal(outer.ResponseBytes.Response, &basic)
	if err != nil || len(rest) != 0 {
		res.Error = "invalid BasicOCSPResponse ASN.1 structure"
		return res
	}
	var rd ocspResponseDataASN1
	rest, err = asn1.Unmarshal(basic.TBSResponseData.FullBytes, &rd)
	if err != nil || len(rest) != 0 {
		res.Error = "invalid OCSP ResponseData ASN.1 structure"
		return res
	}
	if rd.Version != 0 {
		res.Error = fmt.Sprintf("unsupported OCSP ResponseData version %d", rd.Version)
		return res
	}
	if err := rejectCriticalExtensions(rd.ResponseExtensions); err != nil {
		res.Error = "response extension rejected: " + err.Error()
		return res
	}

	// Authenticate responder identity and verify cryptographic signature.
	responderName, verr := verifyResponderAndSignature(issuer, basic, rd, now)
	if verr != nil {
		res.Error = verr.Error()
		return res
	}
	res.Responder = responderName
	res.ProducedAt = rd.ProducedAt.UTC().Format(time.RFC3339)

	// Locate the unique SingleResponse matching leaf's CertID.
	sr, merr := findMatchingSingleResponse(rd.Responses, leaf, issuer)
	if merr != nil {
		res.Error = merr.Error()
		return res
	}
	if err := rejectCriticalExtensions(sr.SingleExtensions); err != nil {
		res.Error = "single response extension rejected: " + err.Error()
		return res
	}

	// Enforce RFC 6960 freshness and clock-skew windows.
	thisUpdate := sr.ThisUpdate.UTC()
	res.ThisUpdate = thisUpdate.Format(time.RFC3339)
	if rd.ProducedAt.UTC().After(now.Add(ocspClockSkew)) {
		res.Error = "OCSP producedAt is in the future"
		return res
	}
	if thisUpdate.After(now.Add(ocspClockSkew)) {
		res.Error = "OCSP thisUpdate is in the future"
		return res
	}
	if len(sr.RawNextUpdate.FullBytes) > 0 {
		var nextUpdate time.Time
		nRest, nErr := asn1.UnmarshalWithParams(sr.RawNextUpdate.Bytes, &nextUpdate, "generalized")
		if nErr != nil || len(nRest) != 0 {
			res.Error = "invalid OCSP nextUpdate timestamp"
			return res
		}
		nextUpdate = nextUpdate.UTC()
		res.NextUpdate = nextUpdate.Format(time.RFC3339)
		if nextUpdate.Before(thisUpdate) {
			res.Error = "OCSP nextUpdate precedes thisUpdate"
			return res
		}
		if nextUpdate.Sub(thisUpdate) > ocspMaxNextUpdateSpan {
			res.Error = "OCSP validity span (nextUpdate - thisUpdate) exceeds 30-day maximum"
			return res
		}
		if now.Add(-ocspClockSkew).After(nextUpdate) {
			res.Error = "OCSP response expired (past nextUpdate)"
			return res
		}
	} else if now.Sub(thisUpdate) > ocspMaxNoNextAge {
		res.Error = "OCSP response without nextUpdate exceeds 7-day maximum age"
		return res
	}

	return decodeCertStatus(res, sr.CertStatus, now)
}

func verifyResponderAndSignature(issuer *x509.Certificate, basic basicOCSPResponseASN1, rd ocspResponseDataASN1, now time.Time) (string, error) {
	if rd.ResponderID.Class != asn1.ClassContextSpecific {
		return "", errors.New("invalid ResponderID ASN.1 class")
	}
	var wantNameDER []byte
	var wantKeyHash []byte
	switch rd.ResponderID.Tag {
	case 1: // byName [1] EXPLICIT Name
		wantNameDER = rd.ResponderID.Bytes
	case 2: // byKey [2] EXPLICIT KeyHash (OCTET STRING)
		rest, err := asn1.Unmarshal(rd.ResponderID.Bytes, &wantKeyHash)
		if err != nil || len(rest) != 0 || len(wantKeyHash) != sha1.Size {
			return "", errors.New("invalid ResponderID byKey hash")
		}
	default:
		return "", fmt.Errorf("unsupported ResponderID choice tag %d", rd.ResponderID.Tag)
	}

	sigBytes := basic.Signature.RightAlign()
	tbsBytes := basic.TBSResponseData.FullBytes

	// Case 1: Responder is the issuer certificate directly.
	if matchesResponderID(issuer, wantNameDER, wantKeyHash) {
		if err := verifyOCSPSignature(issuer, basic.SignatureAlgorithm, tbsBytes, sigBytes); err != nil {
			return "", fmt.Errorf("OCSP signature verification failed against issuer: %w", err)
		}
		return issuer.Subject.String(), nil
	}

	// Case 2: Delegated responder certificate directly issued by issuer.
	var lastErr error
	for _, rawCert := range basic.Certs {
		cand, err := x509.ParseCertificate(rawCert.FullBytes)
		if err != nil {
			lastErr = errors.New("unparseable embedded responder certificate")
			continue
		}
		if !matchesResponderID(cand, wantNameDER, wantKeyHash) {
			continue
		}
		if err := validateDelegatedResponder(cand, issuer, now); err != nil {
			lastErr = err
			continue
		}
		if err := verifyOCSPSignature(cand, basic.SignatureAlgorithm, tbsBytes, sigBytes); err != nil {
			lastErr = err
			continue
		}
		return cand.Subject.String(), nil
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("no matching issuer or valid delegated OCSP responder certificate found")
}

func matchesResponderID(cert *x509.Certificate, wantNameDER, wantKeyHash []byte) bool {
	if len(wantNameDER) > 0 {
		return bytes.Equal(cert.RawSubject, wantNameDER)
	}
	kh, err := spkiKeyHashSHA1(cert)
	if err != nil {
		return false
	}
	return bytes.Equal(kh[:], wantKeyHash)
}

func validateDelegatedResponder(cand, issuer *x509.Certificate, now time.Time) error {
	if !bytes.Equal(cand.RawIssuer, issuer.RawSubject) || cand.CheckSignatureFrom(issuer) != nil {
		return errors.New("delegated OCSP responder is not directly issued by the certificate issuer")
	}
	if now.Before(cand.NotBefore) || now.After(cand.NotAfter) {
		return errors.New("delegated OCSP responder certificate is expired or not yet valid")
	}
	if len(cand.UnhandledCriticalExtensions) > 0 {
		return errors.New("delegated OCSP responder certificate contains unknown critical extensions")
	}
	hasOCSPEKU := false
	for _, eku := range cand.ExtKeyUsage {
		if eku == x509.ExtKeyUsageOCSPSigning {
			hasOCSPEKU = true
			break
		}
	}
	if !hasOCSPEKU {
		return errors.New("delegated OCSP responder certificate lacks id-kp-OCSPSigning EKU")
	}
	return nil
}

func verifyOCSPSignature(signer *x509.Certificate, alg pkix.AlgorithmIdentifier, tbs, sig []byte) error {
	if len(sig) == 0 {
		return errors.New("empty OCSP signature")
	}
	oid := alg.Algorithm
	switch {
	case oid.Equal(oidSHA1WithRSA):
		return errors.New("weak OCSP signature algorithm RSA-SHA1 is rejected")
	case oid.Equal(oidSHA256RSA):
		return verifyRSAPKCS1(signer, alg, crypto.SHA256, tbs, sig)
	case oid.Equal(oidSHA384RSA):
		return verifyRSAPKCS1(signer, alg, crypto.SHA384, tbs, sig)
	case oid.Equal(oidSHA512RSA):
		return verifyRSAPKCS1(signer, alg, crypto.SHA512, tbs, sig)
	case oid.Equal(oidECDSASHA256):
		return verifyECDSASig(signer, alg, crypto.SHA256, tbs, sig)
	case oid.Equal(oidECDSASHA384):
		return verifyECDSASig(signer, alg, crypto.SHA384, tbs, sig)
	case oid.Equal(oidECDSASHA512):
		return verifyECDSASig(signer, alg, crypto.SHA512, tbs, sig)
	default:
		return fmt.Errorf("unsupported OCSP signature algorithm OID %s", oid.String())
	}
}

func isAbsentOrNullParam(p asn1.RawValue) bool {
	return len(p.FullBytes) == 0 || bytes.Equal(p.FullBytes, asn1NullDER)
}

func verifyRSAPKCS1(signer *x509.Certificate, alg pkix.AlgorithmIdentifier, h crypto.Hash, tbs, sig []byte) error {
	if !isAbsentOrNullParam(alg.Parameters) {
		return errors.New("invalid RSA signature parameters")
	}
	rsaPub, ok := signer.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("OCSP signature algorithm expects RSA public key")
	}
	digest := computeDigest(h, tbs)
	return rsa.VerifyPKCS1v15(rsaPub, h, digest, sig)
}

func verifyECDSASig(signer *x509.Certificate, alg pkix.AlgorithmIdentifier, h crypto.Hash, tbs, sig []byte) error {
	if len(alg.Parameters.FullBytes) != 0 {
		return errors.New("unexpected ECDSA signature parameters")
	}
	ecPub, ok := signer.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("OCSP signature algorithm expects ECDSA public key")
	}
	digest := computeDigest(h, tbs)
	if !ecdsa.VerifyASN1(ecPub, digest, sig) {
		return errors.New("ECDSA OCSP signature verification failed")
	}
	return nil
}

func computeDigest(h crypto.Hash, data []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(data)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(data)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(data)
		return s[:]
	default:
		return nil
	}
}

func findMatchingSingleResponse(list []ocspSingleRespASN1, leaf, issuer *x509.Certificate) (ocspSingleRespASN1, error) {
	nameSHA1 := sha1.Sum(issuer.RawSubject) //nolint:gosec // G401: SHA-1 mandated by RFC 6960 CertID
	keySHA1, err := spkiKeyHashSHA1(issuer)
	if err != nil {
		return ocspSingleRespASN1{}, err
	}
	nameSHA256 := sha256.Sum256(issuer.RawSubject)
	keySHA256, err := spkiKeyHashSHA256(issuer)
	if err != nil {
		return ocspSingleRespASN1{}, err
	}

	var matched []ocspSingleRespASN1
	for _, sr := range list {
		if sr.CertID.SerialNumber == nil || sr.CertID.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
			continue
		}
		algOID := sr.CertID.HashAlgorithm.Algorithm
		switch {
		case algOID.Equal(oidHashSHA1):
			if bytes.Equal(sr.CertID.IssuerNameHash, nameSHA1[:]) && bytes.Equal(sr.CertID.IssuerKeyHash, keySHA1[:]) {
				matched = append(matched, sr)
			}
		case algOID.Equal(oidHashSHA256):
			if bytes.Equal(sr.CertID.IssuerNameHash, nameSHA256[:]) && bytes.Equal(sr.CertID.IssuerKeyHash, keySHA256[:]) {
				matched = append(matched, sr)
			}
		}
	}
	if len(matched) == 0 {
		return ocspSingleRespASN1{}, errors.New("no matching SingleResponse CertID in OCSP response")
	}
	if len(matched) > 1 {
		return ocspSingleRespASN1{}, errors.New("multiple matching SingleResponse entries in OCSP response")
	}
	return matched[0], nil
}

func rejectCriticalExtensions(exts []pkix.Extension) error {
	for _, ext := range exts {
		if ext.Critical {
			return fmt.Errorf("unknown critical extension OID %s", ext.Id.String())
		}
	}
	return nil
}

func decodeCertStatus(res *OCSPAuditResult, raw asn1.RawValue, now time.Time) *OCSPAuditResult {
	if raw.Class != asn1.ClassContextSpecific {
		res.Error = "invalid CertStatus ASN.1 class"
		return res
	}
	switch raw.Tag {
	case 0: // good [0] IMPLICIT NULL
		if len(raw.Bytes) != 0 {
			res.Error = "malformed OCSP good status"
			return res
		}
		res.Status = OCSPStatusGood
		return res
	case 1: // revoked [1] IMPLICIT RevokedInfo
		seqDER, err := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      raw.Bytes,
		})
		if err != nil {
			res.Error = "failed to decode RevokedInfo sequence"
			return res
		}
		var info ocspRevokedInfoASN1
		rest, uerr := asn1.Unmarshal(seqDER, &info)
		if uerr != nil || len(rest) != 0 {
			res.Error = "invalid OCSP RevokedInfo structure"
			return res
		}
		revAt := info.RevocationTime.UTC()
		if revAt.After(now.Add(ocspClockSkew)) {
			res.Error = "OCSP revocationTime is in the future"
			return res
		}
		res.Status = OCSPStatusRevoked
		res.RevokedAt = revAt.Format(time.RFC3339)
		if len(info.RawReason.FullBytes) > 0 {
			var reasonEnum asn1.Enumerated
			if rRest, rErr := asn1.Unmarshal(info.RawReason.Bytes, &reasonEnum); rErr == nil && len(rRest) == 0 {
				if name, ok := crlReasonNames[int(reasonEnum)]; ok {
					res.Reason = name
				} else {
					res.Reason = fmt.Sprintf("code_%d", int(reasonEnum))
				}
			}
		}
		return res
	case 2: // unknown [2] IMPLICIT UnknownInfo (NULL)
		if len(raw.Bytes) != 0 {
			res.Error = "malformed OCSP unknown status"
			return res
		}
		res.Status = OCSPStatusUnknown
		return res
	default:
		res.Error = fmt.Sprintf("unsupported CertStatus choice tag %d", raw.Tag)
		return res
	}
}

func ocspResponseStatusName(code int) string {
	switch code {
	case 1:
		return "malformedRequest"
	case 2:
		return "internalError"
	case 3:
		return "tryLater"
	case 5:
		return "sigRequired"
	case 6:
		return "unauthorized"
	default:
		return "unknown"
	}
}

// CheckOCSPOnline queries the leaf certificate's AIA OCSP responder URLs over
// netguard.PolicyPublicOnly (HTTP or HTTPS, DNS-pinned, no proxies, no redirects,
// 3s timeout, 256 KiB cap) and cryptographically verifies the response.
func CheckOCSPOnline(ctx context.Context, leaf, issuer *x509.Certificate, now time.Time) *OCSPAuditResult {
	return checkOCSPOnlineWithClient(ctx, leaf, issuer, now, ocspClientHook)
}

func checkOCSPOnlineWithClient(ctx context.Context, leaf, issuer *x509.Certificate, now time.Time, client *http.Client) *OCSPAuditResult {
	if leaf == nil || len(leaf.OCSPServer) == 0 {
		return &OCSPAuditResult{
			Status: OCSPStatusNotApplicable,
			Source: OCSPSourceNone,
		}
	}
	if issuer == nil {
		return &OCSPAuditResult{
			Status: OCSPStatusUnknown,
			Source: OCSPSourceOnline,
			Error:  "trusted issuer certificate unavailable to perform OCSP verification",
		}
	}
	reqDER, err := buildOCSPRequestDER(leaf, issuer)
	if err != nil {
		return &OCSPAuditResult{
			Status: OCSPStatusUnknown,
			Source: OCSPSourceOnline,
			Error:  err.Error(),
		}
	}
	if client == nil {
		client = netguard.NewHTTPClient(netguard.PolicyPublicOnly, defaultOCSPTimeout, nil)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var lastErr string
	attempts := min(len(leaf.OCSPServer), maxOCSPURLAttempts)
	for i := 0; i < attempts; i++ {
		rawURL := leaf.OCSPServer[i]
		u, uerr := netguard.ValidateOCSPURL(rawURL)
		if uerr != nil {
			lastErr = "OCSP URL blocked: " + uerr.Error()
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, defaultOCSPTimeout)
		req, rerr := http.NewRequestWithContext(reqCtx, http.MethodPost, u.String(), bytes.NewReader(reqDER))
		if rerr != nil {
			cancel()
			lastErr = rerr.Error()
			continue
		}
		req.Header.Set("Content-Type", "application/ocsp-request")
		req.Header.Set("Accept", "application/ocsp-response")

		resp, derr := client.Do(req)
		if derr != nil {
			cancel()
			lastErr = "OCSP request failed: " + derr.Error()
			continue
		}
		body, berr := io.ReadAll(io.LimitReader(resp.Body, maxOCSPResponseBytes+1))
		_ = resp.Body.Close() //nolint:errcheck // best-effort response close
		cancel()
		if berr != nil {
			lastErr = "OCSP read failed: " + berr.Error()
			continue
		}
		if len(body) > maxOCSPResponseBytes {
			lastErr = "OCSP response exceeded 256 KiB limit"
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Sprintf("OCSP responder returned HTTP %d", resp.StatusCode)
			continue
		}
		parsed := VerifyOCSPResponse(body, leaf, issuer, now, OCSPSourceOnline)
		if parsed.Status == OCSPStatusGood || parsed.Status == OCSPStatusRevoked {
			return parsed
		}
		lastErr = parsed.Error
	}
	if lastErr == "" {
		lastErr = "OCSP check returned unknown status"
	}
	return &OCSPAuditResult{
		Status: OCSPStatusUnknown,
		Source: OCSPSourceOnline,
		Error:  lastErr,
	}
}
