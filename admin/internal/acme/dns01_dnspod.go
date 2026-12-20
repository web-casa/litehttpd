package acme

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	// DNSPodRegionCN selects Tencent Cloud China DNSPod API endpoint and default line.
	DNSPodRegionCN = "cn"
	// DNSPodRegionIntl selects Tencent Cloud International DNSPod API endpoint and default line.
	DNSPodRegionIntl = "intl"

	dnspodBaseURLCN    = "https://dnspod.tencentcloudapi.com/"
	dnspodBaseURLIntl  = "https://dnspod.intl.tencentcloudapi.com/"
	dnspodDefaultLineC = "默认"
	dnspodDefaultLineI = "Default"

	dnspodService      = "dnspod"
	dnspodAPIVersion   = "2021-03-23"
	dnspodContentType  = "application/json; charset=utf-8"
	dnspodMaxPages     = 20
	dnspodMaxRespBytes = 1 * 1024 * 1024
)

// DNSPodProvider implements DNS-01 for Tencent Cloud DNSPod using pure-stdlib
// TC3-HMAC-SHA256 signing across China ("cn") and International ("intl") regions.
type DNSPodProvider struct {
	secretID     string
	secretKey    string
	region       string // "cn" (default) | "intl"
	domainName   string
	recordLine   string
	recordLineID string
	BaseURL      string       // optional override for tests
	HTTPClient   *http.Client // optional override for tests; nil uses netguard.PolicyPublicOnly
	Now          func() time.Time

	mu          sync.Mutex
	domainCache map[string]string
}

// NewDNSPodProvider constructs a Tencent Cloud DNSPod DNS-01 provider.
func NewDNSPodProvider(secretID, secretKey, region, domainName, recordLine, recordLineID string) *DNSPodProvider {
	return &DNSPodProvider{
		secretID:     strings.TrimSpace(secretID),
		secretKey:    strings.TrimSpace(secretKey),
		region:       normalizeDNSPodRegion(region),
		domainName:   strings.ToLower(trimTrailingDot(domainName)),
		recordLine:   strings.TrimSpace(recordLine),
		recordLineID: strings.TrimSpace(recordLineID),
	}
}

func normalizeDNSPodRegion(region string) string {
	switch strings.ToLower(strings.TrimSpace(region)) {
	case DNSPodRegionIntl:
		return DNSPodRegionIntl
	default:
		return DNSPodRegionCN
	}
}

// Type returns ProviderTypeDNSPod.
func (p *DNSPodProvider) Type() string { return ProviderTypeDNSPod }

func (p *DNSPodProvider) baseURL() string {
	if strings.TrimSpace(p.BaseURL) != "" {
		return strings.TrimSpace(p.BaseURL)
	}
	if normalizeDNSPodRegion(p.region) == DNSPodRegionIntl {
		return dnspodBaseURLIntl
	}
	return dnspodBaseURLCN
}

func (p *DNSPodProvider) effectiveRecordLine() string {
	if p.recordLine != "" {
		return p.recordLine
	}
	if normalizeDNSPodRegion(p.region) == DNSPodRegionIntl {
		return dnspodDefaultLineI
	}
	return dnspodDefaultLineC
}

func (p *DNSPodProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *DNSPodProvider) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func hmacSHA256Bytes(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write(msg) //nolint:errcheck // hash.Write never errors
	return mac.Sum(nil)
}

// buildTC3Authorization computes the Tencent Cloud API v3 TC3-HMAC-SHA256
// Authorization header per the official Signature v3 specification.
func buildTC3Authorization(secretID, secretKey, service, host, action string, timestamp int64, payload []byte) (authorization, dateStr string) {
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	lowerAction := strings.ToLower(strings.TrimSpace(action))
	payloadSum := sha256.Sum256(payload)
	hashedPayload := hex.EncodeToString(payloadSum[:])

	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n", dnspodContentType, lowerHost, lowerAction)
	const signedHeaders = "content-type;host;x-tc-action"
	canonicalRequest := strings.Join([]string{
		http.MethodPost,
		"/",
		"",
		canonicalHeaders,
		signedHeaders,
		hashedPayload,
	}, "\n")

	dateStr = time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	credentialScope := fmt.Sprintf("%s/%s/tc3_request", dateStr, service)
	canonSum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"TC3-HMAC-SHA256",
		strconv.FormatInt(timestamp, 10),
		credentialScope,
		hex.EncodeToString(canonSum[:]),
	}, "\n")

	secretDate := hmacSHA256Bytes([]byte("TC3"+secretKey), []byte(dateStr))
	secretService := hmacSHA256Bytes(secretDate, []byte(service))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))

	authorization = fmt.Sprintf(
		"TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		secretID, credentialScope, signedHeaders, signature,
	)
	return authorization, dateStr
}

type dnspodErrObj struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func (p *DNSPodProvider) scrubMessage(msg string) string {
	clean := strings.TrimSpace(msg)
	if p.secretKey != "" {
		clean = strings.ReplaceAll(clean, p.secretKey, "[REDACTED]")
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func (p *DNSPodProvider) doAction(ctx context.Context, action string, reqBody, out any) (errCode string, err error) {
	u, perr := url.Parse(p.baseURL())
	if perr != nil {
		return "", fmt.Errorf("invalid dnspod endpoint: %w", perr)
	}
	payload, merr := json.Marshal(reqBody)
	if merr != nil {
		return "", merr
	}
	ts := p.now().Unix()
	authHeader, _ := buildTC3Authorization(p.secretID, p.secretKey, dnspodService, u.Host, action, ts, payload)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Host = u.Host
	req.Header.Set("Content-Type", dnspodContentType)
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", dnspodAPIVersion)
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(ts, 10))

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("dnspod %s request failed: %s", action, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, dnspodMaxRespBytes+1))
	if rerr != nil {
		return "", fmt.Errorf("dnspod %s read response: %w", action, rerr)
	}
	if len(raw) > dnspodMaxRespBytes {
		return "", fmt.Errorf("dnspod %s response exceeded %d bytes", action, dnspodMaxRespBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("dnspod %s HTTP %d", action, resp.StatusCode)
	}

	var envelope struct {
		Response json.RawMessage `json:"Response"`
	}
	if uerr := json.Unmarshal(raw, &envelope); uerr != nil {
		return "", fmt.Errorf("dnspod decode %s envelope: %w", action, uerr)
	}
	var errProbe struct {
		Error *dnspodErrObj `json:"Error"`
	}
	if uerr := json.Unmarshal(envelope.Response, &errProbe); uerr == nil && errProbe.Error != nil && errProbe.Error.Code != "" {
		return errProbe.Error.Code, fmt.Errorf("dnspod %s failed (%s): %s", action, p.scrubMessage(errProbe.Error.Code), p.scrubMessage(errProbe.Error.Message))
	}
	if out != nil && len(envelope.Response) > 0 {
		if uerr := json.Unmarshal(envelope.Response, out); uerr != nil {
			return "", fmt.Errorf("dnspod decode %s response: %w", action, uerr)
		}
	}
	return "", nil
}

func (p *DNSPodProvider) resolveDomain(ctx context.Context, fqdn string) (string, error) {
	if p.domainName != "" {
		return p.domainName, nil
	}
	clean := trimTrailingDot(strings.ToLower(fqdn))
	p.mu.Lock()
	if cached := p.domainCache[clean]; cached != "" {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	var best string
	for page := 0; page < dnspodMaxPages; page++ {
		var resp struct {
			DomainCountInfo struct {
				DomainTotal int `json:"DomainTotal"`
			} `json:"DomainCountInfo"`
			DomainList []struct {
				Name string `json:"Name"`
			} `json:"DomainList"`
		}
		_, err := p.doAction(ctx, "DescribeDomainList", map[string]any{
			"Offset": page * 100,
			"Limit":  100,
		}, &resp)
		if err != nil {
			return "", err
		}
		for _, d := range resp.DomainList {
			cand := trimTrailingDot(strings.ToLower(d.Name))
			if cand == "" {
				continue
			}
			if (clean == cand || strings.HasSuffix(clean, "."+cand)) && len(cand) > len(best) {
				best = cand
			}
		}
		if len(resp.DomainList) == 0 || (page+1)*100 >= resp.DomainCountInfo.DomainTotal {
			break
		}
		if page == dnspodMaxPages-1 {
			return "", fmt.Errorf("dnspod DescribeDomainList exceeded maximum pagination limit (%d pages, total=%d)", dnspodMaxPages, resp.DomainCountInfo.DomainTotal)
		}
	}
	if best == "" {
		return "", fmt.Errorf("dnspod: no managed domain matched %s", clean)
	}
	p.mu.Lock()
	if p.domainCache == nil {
		p.domainCache = make(map[string]string)
	}
	p.domainCache[clean] = best
	p.mu.Unlock()
	return best, nil
}

func subDomainForFQDN(fqdn, domain string) (string, error) {
	cleanFQDN := trimTrailingDot(strings.ToLower(fqdn))
	cleanDomain := trimTrailingDot(strings.ToLower(domain))
	if cleanFQDN == cleanDomain {
		return "@", nil
	}
	suffix := "." + cleanDomain
	if !strings.HasSuffix(cleanFQDN, suffix) {
		return "", fmt.Errorf("dnspod: fqdn %q is not within domain %q", cleanFQDN, cleanDomain)
	}
	return strings.TrimSuffix(cleanFQDN, suffix), nil
}

// Present creates a TXT record via DNSPod CreateRecord (TTL 600) and returns its RecordId.
func (p *DNSPodProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return "", err
	}
	sub, err := subDomainForFQDN(fqdn, domain)
	if err != nil {
		return "", err
	}
	reqBody := map[string]any{
		"Domain":     domain,
		"SubDomain":  sub,
		"RecordType": "TXT",
		"RecordLine": p.effectiveRecordLine(),
		"Value":      value,
		"TTL":        600,
	}
	if p.recordLineID != "" {
		reqBody["RecordLineId"] = p.recordLineID
	}
	var resp struct {
		RecordId int64 `json:"RecordId"`
	}
	if _, err := p.doAction(ctx, "CreateRecord", reqBody, &resp); err != nil {
		return "", err
	}
	if resp.RecordId <= 0 {
		return "", errors.New("dnspod CreateRecord returned empty RecordId")
	}
	return strconv.FormatInt(resp.RecordId, 10), nil
}

// Cleanup deletes the exact TXT RecordId returned by Present (supporting multiple
// coexisting TXT records for wildcard + apex orders), or falls back to exact
// (SubDomain, Type=TXT, Value) lookup when recordID is empty.
func (p *DNSPodProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return err
	}
	if strings.TrimSpace(recordID) != "" {
		id, perr := strconv.ParseInt(strings.TrimSpace(recordID), 10, 64)
		if perr != nil || id <= 0 {
			return fmt.Errorf("dnspod: invalid record id %q", recordID)
		}
		return p.deleteRecordID(ctx, domain, id)
	}
	sub, err := subDomainForFQDN(fqdn, domain)
	if err != nil {
		return err
	}
	ids, err := p.findExactTXTRecordIDs(ctx, domain, sub, value)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if derr := p.deleteRecordID(ctx, domain, id); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (p *DNSPodProvider) deleteRecordID(ctx context.Context, domain string, recordID int64) error {
	errCode, err := p.doAction(ctx, "DeleteRecord", map[string]any{
		"Domain":   domain,
		"RecordId": recordID,
	}, nil)
	if err == nil {
		return nil
	}
	if errCode == "ResourceNotFound.NoDataOfRecord" || errCode == "InvalidParameter.RecordIdInvalid" {
		return nil
	}
	return err
}

func (p *DNSPodProvider) findExactTXTRecordIDs(ctx context.Context, domain, sub, value string) ([]int64, error) {
	var ids []int64
	for page := 0; page < dnspodMaxPages; page++ {
		var resp struct {
			RecordCountInfo struct {
				TotalCount int `json:"TotalCount"`
			} `json:"RecordCountInfo"`
			RecordList []struct {
				RecordId int64  `json:"RecordId"`
				Name     string `json:"Name"`
				Type     string `json:"Type"`
				Value    string `json:"Value"`
			} `json:"RecordList"`
		}
		errCode, err := p.doAction(ctx, "DescribeRecordList", map[string]any{
			"Domain":     domain,
			"Subdomain":  sub,
			"RecordType": "TXT",
			"Offset":     page * 100,
			"Limit":      100,
		}, &resp)
		if err != nil {
			if errCode == "ResourceNotFound.NoDataOfRecord" {
				return ids, nil
			}
			return nil, err
		}
		for _, r := range resp.RecordList {
			if strings.EqualFold(r.Type, "TXT") && strings.EqualFold(r.Name, sub) && r.Value == value && r.RecordId > 0 {
				ids = append(ids, r.RecordId)
			}
		}
		if len(resp.RecordList) == 0 || (page+1)*100 >= resp.RecordCountInfo.TotalCount {
			break
		}
		if page == dnspodMaxPages-1 {
			return nil, fmt.Errorf("dnspod DescribeRecordList exceeded maximum pagination limit (%d pages, total=%d)", dnspodMaxPages, resp.RecordCountInfo.TotalCount)
		}
	}
	return ids, nil
}

// TestCredentials performs a read-only authentication check against DNSPod
// (DescribeRecordList when domain_name is set, otherwise DescribeDomainList).
// Passing this check confirms credential validity and read access only; it does
// NOT verify write permissions for CreateRecord/DeleteRecord.
func (p *DNSPodProvider) TestCredentials(ctx context.Context) error {
	if p.domainName != "" {
		errCode, err := p.doAction(ctx, "DescribeRecordList", map[string]any{
			"Domain":     p.domainName,
			"RecordType": "TXT",
			"Limit":      1,
		}, nil)
		if err != nil && errCode == "ResourceNotFound.NoDataOfRecord" {
			return nil
		}
		return err
	}
	_, err := p.doAction(ctx, "DescribeDomainList", map[string]any{
		"Limit": 1,
	}, nil)
	return err
}
