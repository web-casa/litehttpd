package acme

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	defaultAliyunBaseURL = "https://alidns.aliyuncs.com/"
	aliyunAPIVersion     = "2015-01-09"
	aliyunMaxPages       = 20
	aliyunMaxRespBytes   = 1 * 1024 * 1024
)

// AliyunProvider implements DNS-01 using pure-stdlib Aliyun ACS3-HMAC-SHA256 signing.
type AliyunProvider struct {
	accessKeyID     string
	accessKeySecret string
	domainName      string
	BaseURL         string       // defaults to https://alidns.aliyuncs.com/
	HTTPClient      *http.Client // optional override for tests; nil uses netguard.PolicyPublicOnly
	Now             func() time.Time
	NonceFn         func() string

	mu          sync.Mutex
	domainCache map[string]string
}

// NewAliyunProvider constructs an Aliyun DNS-01 provider using ACS3-HMAC-SHA256.
func NewAliyunProvider(accessKeyID, accessKeySecret, domainName string) *AliyunProvider {
	return &AliyunProvider{
		accessKeyID:     strings.TrimSpace(accessKeyID),
		accessKeySecret: strings.TrimSpace(accessKeySecret),
		domainName:      strings.ToLower(trimTrailingDot(domainName)),
	}
}

// Type returns ProviderTypeAliyun.
func (p *AliyunProvider) Type() string { return ProviderTypeAliyun }

func (p *AliyunProvider) baseURL() string {
	if strings.TrimSpace(p.BaseURL) != "" {
		return strings.TrimSpace(p.BaseURL)
	}
	return defaultAliyunBaseURL
}

func (p *AliyunProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *AliyunProvider) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *AliyunProvider) nonce() string {
	if p.NonceFn != nil {
		return p.NonceFn()
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// acsPercentEncode encodes s according to RFC 3986 (spaces become %20, '~' stays unescaped).
func acsPercentEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			const hexDigits = "0123456789ABCDEF"
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for rawK, vals := range q {
		ek := acsPercentEncode(rawK)
		if len(vals) == 0 {
			pairs = append(pairs, kv{k: ek, v: ""})
			continue
		}
		for _, rv := range vals {
			pairs = append(pairs, kv{k: ek, v: acsPercentEncode(rv)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// buildACS3Signature computes the official Aliyun ACS3-HMAC-SHA256 Authorization header.
func buildACS3Signature(method, canonicalURI string, query url.Values, headers http.Header, payload []byte, accessKeyID, accessKeySecret string) (authorization, signedHeaders, hashedPayload string) {
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	sum := sha256.Sum256(payload)
	hashedPayload = hex.EncodeToString(sum[:])

	headerMap := make(map[string]string)
	for k, vals := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "host" || lk == "content-type" || strings.HasPrefix(lk, "x-acs-") {
			if len(vals) > 0 {
				headerMap[lk] = strings.TrimSpace(vals[0])
			}
		}
	}
	headerMap["x-acs-content-sha256"] = hashedPayload

	names := make([]string, 0, len(headerMap))
	for k := range headerMap {
		names = append(names, k)
	}
	sort.Strings(names)

	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders = strings.Join(names, ";")
	canonQuery := canonicalQueryString(query)

	canonReq := strings.Join([]string{
		strings.ToUpper(method),
		canonicalURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		hashedPayload,
	}, "\n")

	reqSum := sha256.Sum256([]byte(canonReq))
	stringToSign := "ACS3-HMAC-SHA256\n" + hex.EncodeToString(reqSum[:])

	mac := hmac.New(sha256.New, []byte(accessKeySecret))
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte(stringToSign)) //nolint:errcheck // hash.Write never errors
	sig := hex.EncodeToString(mac.Sum(nil))
	authorization = fmt.Sprintf("ACS3-HMAC-SHA256 Credential=%s,SignedHeaders=%s,Signature=%s", accessKeyID, signedHeaders, sig)
	return authorization, signedHeaders, hashedPayload
}

type aliyunErrResp struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func (p *AliyunProvider) scrubMessage(msg string) string {
	clean := strings.TrimSpace(msg)
	if p.accessKeySecret != "" {
		clean = strings.ReplaceAll(clean, p.accessKeySecret, "[REDACTED]")
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func (p *AliyunProvider) doAction(ctx context.Context, action string, params url.Values) (raw []byte, errCode string, status int, err error) {
	u, perr := url.Parse(p.baseURL())
	if perr != nil {
		return nil, "", 0, fmt.Errorf("invalid aliyun endpoint: %w", perr)
	}
	canonicalURI := u.Path
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	u.RawQuery = canonicalQueryString(params)

	var body []byte
	headers := make(http.Header)
	headers.Set("host", u.Host)
	headers.Set("x-acs-action", action)
	headers.Set("x-acs-version", aliyunAPIVersion)
	headers.Set("x-acs-date", p.now().Format("2006-01-02T15:04:05Z"))
	headers.Set("x-acs-signature-nonce", p.nonce())

	authHeader, _, hashedPayload := buildACS3Signature(http.MethodPost, canonicalURI, params, headers, body, p.accessKeyID, p.accessKeySecret)
	headers.Set("x-acs-content-sha256", hashedPayload)
	headers.Set("Authorization", authHeader)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, "", 0, err
	}
	req.Host = u.Host
	for k, vals := range headers {
		if strings.EqualFold(k, "host") {
			continue
		}
		for _, val := range vals {
			req.Header.Add(k, val)
		}
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return nil, "", 0, fmt.Errorf("aliyun %s request failed: %s", action, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, aliyunMaxRespBytes))
	if rerr != nil {
		return nil, "", resp.StatusCode, fmt.Errorf("aliyun %s read response: %w", action, rerr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, "", resp.StatusCode, nil
	}
	var ae aliyunErrResp
	if json.Unmarshal(raw, &ae) == nil && ae.Code != "" {
		return raw, ae.Code, resp.StatusCode, fmt.Errorf("aliyun %s HTTP %d (%s): %s", action, resp.StatusCode, p.scrubMessage(ae.Code), p.scrubMessage(ae.Message))
	}
	return raw, "", resp.StatusCode, fmt.Errorf("aliyun %s HTTP %d", action, resp.StatusCode)
}

func (p *AliyunProvider) resolveDomain(ctx context.Context, fqdn string) (string, error) {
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
	for page := 1; page <= aliyunMaxPages; page++ {
		q := url.Values{}
		q.Set("PageNumber", strconv.Itoa(page))
		q.Set("PageSize", "100")
		raw, _, _, err := p.doAction(ctx, "DescribeDomains", q)
		if err != nil {
			return "", err
		}
		var resp struct {
			TotalCount int `json:"TotalCount"`
			Domains    struct {
				Domain []struct {
					DomainName string `json:"DomainName"`
				} `json:"Domain"`
			} `json:"Domains"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return "", fmt.Errorf("aliyun decode DescribeDomains: %w", err)
		}
		list := resp.Domains.Domain
		for _, d := range list {
			cand := trimTrailingDot(strings.ToLower(d.DomainName))
			if cand == "" {
				continue
			}
			if (clean == cand || strings.HasSuffix(clean, "."+cand)) && len(cand) > len(best) {
				best = cand
			}
		}
		if len(list) == 0 || page*100 >= resp.TotalCount {
			break
		}
	}
	if best == "" {
		return "", fmt.Errorf("aliyun: no managed domain matched %s", clean)
	}
	p.mu.Lock()
	if p.domainCache == nil {
		p.domainCache = make(map[string]string)
	}
	p.domainCache[clean] = best
	p.mu.Unlock()
	return best, nil
}

func rrForFQDN(fqdn, domain string) (string, error) {
	cleanFQDN := trimTrailingDot(strings.ToLower(fqdn))
	cleanDomain := trimTrailingDot(strings.ToLower(domain))
	if cleanFQDN == cleanDomain {
		return "@", nil
	}
	suffix := "." + cleanDomain
	if !strings.HasSuffix(cleanFQDN, suffix) {
		return "", fmt.Errorf("aliyun: fqdn %q is not within domain %q", cleanFQDN, cleanDomain)
	}
	return strings.TrimSuffix(cleanFQDN, suffix), nil
}

// Present adds a TXT record via AddDomainRecord and returns its RecordId.
func (p *AliyunProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return "", err
	}
	rr, err := rrForFQDN(fqdn, domain)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	q.Set("DomainName", domain)
	q.Set("RR", rr)
	q.Set("Type", "TXT")
	q.Set("Value", value)
	q.Set("TTL", "600")
	raw, _, _, err := p.doAction(ctx, "AddDomainRecord", q)
	if err != nil {
		return "", err
	}
	var resp struct {
		RecordId string `json:"RecordId"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", fmt.Errorf("aliyun decode AddDomainRecord: %w", err)
	}
	if resp.RecordId == "" {
		return "", errors.New("aliyun AddDomainRecord returned empty RecordId")
	}
	return resp.RecordId, nil
}

// Cleanup removes only the specific TXT record by RecordId, or searches exact
// (Type=TXT, RR, Value) matches when recordID is empty.
func (p *AliyunProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	if recordID != "" {
		return p.deleteRecordID(ctx, recordID)
	}
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return err
	}
	rr, err := rrForFQDN(fqdn, domain)
	if err != nil {
		return err
	}
	ids, err := p.findExactTXTRecordIDs(ctx, domain, rr, value)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if derr := p.deleteRecordID(ctx, id); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (p *AliyunProvider) deleteRecordID(ctx context.Context, recordID string) error {
	q := url.Values{}
	q.Set("RecordId", recordID)
	_, errCode, status, err := p.doAction(ctx, "DeleteDomainRecord", q)
	if err == nil {
		return nil
	}
	if status == http.StatusNotFound || errCode == "DomainRecordNotExist" {
		return nil
	}
	return err
}

func (p *AliyunProvider) findExactTXTRecordIDs(ctx context.Context, domain, rr, value string) ([]string, error) {
	var ids []string
	for page := 1; page <= aliyunMaxPages; page++ {
		q := url.Values{}
		q.Set("DomainName", domain)
		q.Set("RRKeyWord", rr)
		q.Set("Type", "TXT")
		q.Set("PageNumber", strconv.Itoa(page))
		q.Set("PageSize", "100")
		raw, _, _, err := p.doAction(ctx, "DescribeDomainRecords", q)
		if err != nil {
			return nil, err
		}
		var resp struct {
			TotalCount    int `json:"TotalCount"`
			DomainRecords struct {
				Record []struct {
					RecordId string `json:"RecordId"`
					RR       string `json:"RR"`
					Type     string `json:"Type"`
					Value    string `json:"Value"`
				} `json:"Record"`
			} `json:"DomainRecords"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("aliyun decode DescribeDomainRecords: %w", err)
		}
		list := resp.DomainRecords.Record
		for _, r := range list {
			if strings.EqualFold(r.Type, "TXT") && strings.EqualFold(r.RR, rr) && r.Value == value && r.RecordId != "" {
				ids = append(ids, r.RecordId)
			}
		}
		if len(list) == 0 || page*100 >= resp.TotalCount {
			break
		}
	}
	return ids, nil
}

// TestCredentials checks access to the configured domainName (or DescribeDomains otherwise).
func (p *AliyunProvider) TestCredentials(ctx context.Context) error {
	if p.domainName != "" {
		q := url.Values{}
		q.Set("DomainName", p.domainName)
		q.Set("Type", "TXT")
		q.Set("PageSize", "1")
		_, _, _, err := p.doAction(ctx, "DescribeDomainRecords", q)
		return err
	}
	q := url.Values{}
	q.Set("PageSize", "1")
	_, _, _, err := p.doAction(ctx, "DescribeDomains", q)
	return err
}
