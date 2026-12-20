package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	route53DefaultBaseURL = "https://route53.amazonaws.com"
	route53Region         = "us-east-1"
	route53Service        = "route53"
	route53APIPrefix      = "/2013-04-01"
	route53LockFile       = "route53_rrset.lock"
	route53DefaultTTL     = 60
	route53MaxPages       = 50
	route53MaxRespBytes   = 2 * 1024 * 1024
)

var route53ZoneIDRE = regexp.MustCompile(`^[A-Z0-9]{1,32}$`)

// Route53Provider implements DNS-01 for AWS Route53 using pure-stdlib AWS SigV4.
//
// Concurrency note: when Store is configured, Present and Cleanup acquire the
// cross-process lock file route53_rrset.lock to serialize RRset read-modify-write
// cycles on this host. This does NOT coordinate external concurrent writers
// modifying the same Route53 RRset outside this machine.
type Route53Provider struct {
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	hostedZoneID    string
	Store           *store.Store
	BaseURL         string       // defaults to https://route53.amazonaws.com
	HTTPClient      *http.Client // optional override for tests; nil uses netguard.PolicyPublicOnly
	Now             func() time.Time

	mu        sync.Mutex
	zoneCache map[string]string
}

// NewRoute53Provider constructs an AWS Route53 DNS-01 provider using SigV4.
func NewRoute53Provider(accessKeyID, secretAccessKey, sessionToken, hostedZoneID string, st *store.Store) *Route53Provider {
	return &Route53Provider{
		accessKeyID:     strings.TrimSpace(accessKeyID),
		secretAccessKey: strings.TrimSpace(secretAccessKey),
		sessionToken:    strings.TrimSpace(sessionToken),
		hostedZoneID:    normalizeRoute53ZoneID(hostedZoneID),
		Store:           st,
	}
}

func normalizeRoute53ZoneID(raw string) string {
	z := strings.TrimSpace(raw)
	z = strings.TrimPrefix(z, "/hostedzone/")
	return strings.ToUpper(strings.TrimSpace(z))
}

// Type returns ProviderTypeRoute53.
func (p *Route53Provider) Type() string { return ProviderTypeRoute53 }

func (p *Route53Provider) baseURL() string {
	if strings.TrimSpace(p.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	}
	return route53DefaultBaseURL
}

func (p *Route53Provider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *Route53Provider) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *Route53Provider) withRRSetLock(ctx context.Context, fn func() error) error {
	if p.Store == nil {
		return fn()
	}
	return p.Store.LockFileWithContext(ctx, route53LockFile, fn)
}

func (p *Route53Provider) scrubMessage(msg string) string {
	clean := strings.TrimSpace(msg)
	if p.secretAccessKey != "" {
		clean = strings.ReplaceAll(clean, p.secretAccessKey, "[REDACTED]")
	}
	if p.sessionToken != "" {
		clean = strings.ReplaceAll(clean, p.sessionToken, "[REDACTED]")
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func sigV4EscapePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = acsPercentEncode(seg)
	}
	return strings.Join(parts, "/")
}

func collapseSpaces(s string) string {
	fields := strings.Fields(strings.TrimSpace(s))
	return strings.Join(fields, " ")
}

// buildAWSSigV4Authorization computes an AWS Signature Version 4 Authorization header.
func buildAWSSigV4Authorization(
	method, canonicalURI string,
	query url.Values,
	headers http.Header,
	payload []byte,
	accessKeyID, secretAccessKey, region, service string,
	ts time.Time,
) (authorization, amzDate, hashedPayload string) {
	amzDate = ts.UTC().Format("20060102T150405Z")
	dateStamp := ts.UTC().Format("20060102")

	sum := sha256.Sum256(payload)
	hashedPayload = hex.EncodeToString(sum[:])

	headerMap := make(map[string]string, len(headers)+1)
	for k, vals := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || len(vals) == 0 {
			continue
		}
		collapsed := make([]string, len(vals))
		for i, v := range vals {
			collapsed[i] = collapseSpaces(v)
		}
		headerMap[lk] = strings.Join(collapsed, ",")
	}
	headerMap["x-amz-date"] = amzDate

	keys := make([]string, 0, len(headerMap))
	for k := range headerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonRequest := strings.Join([]string{
		strings.ToUpper(method),
		sigV4EscapePath(canonicalURI),
		canonicalQueryString(query),
		canonHeaders.String(),
		signedHeaders,
		hashedPayload,
	}, "\n")

	credScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	reqSum := sha256.Sum256([]byte(canonRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		hex.EncodeToString(reqSum[:]),
	}, "\n")

	kDate := hmacSHA256Bytes([]byte("AWS4"+secretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	kService := hmacSHA256Bytes(kRegion, []byte(service))
	kSigning := hmacSHA256Bytes(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256Bytes(kSigning, []byte(stringToSign)))

	authorization = fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKeyID, credScope, signedHeaders, signature,
	)
	return authorization, amzDate, hashedPayload
}

type route53ErrResp struct {
	Error struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

func (p *Route53Provider) doXML(ctx context.Context, method, path string, query url.Values, body []byte, out any) error {
	base, err := url.Parse(p.baseURL())
	if err != nil {
		return fmt.Errorf("invalid route53 endpoint: %w", err)
	}
	fullPath := strings.TrimRight(base.Path, "/") + path
	reqURL := *base
	reqURL.Path = fullPath
	reqURL.RawQuery = canonicalQueryString(query)

	var reader io.Reader = http.NoBody
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL.String(), reader)
	if err != nil {
		return err
	}
	req.Host = base.Host

	payloadSum := sha256.Sum256(body)
	bodySHA256 := hex.EncodeToString(payloadSum[:])

	signHeaders := make(http.Header)
	signHeaders.Set("host", base.Host)
	signHeaders.Set("x-amz-content-sha256", bodySHA256)
	if len(body) > 0 {
		signHeaders.Set("content-type", "application/xml; charset=utf-8")
		req.Header.Set("Content-Type", "application/xml; charset=utf-8")
	}
	if p.sessionToken != "" {
		signHeaders.Set("x-amz-security-token", p.sessionToken)
		req.Header.Set("X-Amz-Security-Token", p.sessionToken)
	}

	authHeader, amzDate, hashedPayload := buildAWSSigV4Authorization(
		method, fullPath, query, signHeaders, body,
		p.accessKeyID, p.secretAccessKey, route53Region, route53Service, p.now(),
	)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", hashedPayload)
	req.Header.Set("Authorization", authHeader)

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("route53 %s %s failed: %s", method, path, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, route53MaxRespBytes+1))
	if rerr != nil {
		return fmt.Errorf("route53 %s %s read response: %w", method, path, rerr)
	}
	if len(raw) > route53MaxRespBytes {
		return fmt.Errorf("route53 %s %s response exceeded %d bytes", method, path, route53MaxRespBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var re route53ErrResp
		if xml.Unmarshal(raw, &re) == nil && re.Error.Code != "" {
			return fmt.Errorf("route53 %s %s HTTP %d (%s): %s", method, path, resp.StatusCode, p.scrubMessage(re.Error.Code), p.scrubMessage(re.Error.Message))
		}
		return fmt.Errorf("route53 %s %s HTTP %d", method, path, resp.StatusCode)
	}
	if out != nil && len(raw) > 0 {
		if uerr := xml.Unmarshal(raw, out); uerr != nil {
			return fmt.Errorf("route53 decode %s %s XML: %w", method, path, uerr)
		}
	}
	return nil
}

func parentDomainCandidates(clean string) []string {
	base := trimTrailingDot(strings.ToLower(baseDomainFromChallengeFQDN(clean)))
	var cands []string
	cur := base
	for strings.Contains(cur, ".") {
		cands = append(cands, cur)
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx+1 >= len(cur) {
			break
		}
		cur = cur[idx+1:]
	}
	return cands
}

func (p *Route53Provider) resolveZoneID(ctx context.Context, fqdn string) (string, error) {
	if p.hostedZoneID != "" {
		return p.hostedZoneID, nil
	}
	clean := trimTrailingDot(strings.ToLower(fqdn))
	p.mu.Lock()
	if cached := p.zoneCache[clean]; cached != "" {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	var bestID string
	for _, cand := range parentDomainCandidates(clean) {
		nextDNS := cand + "."
		nextZoneID := ""
		for page := 0; page < route53MaxPages; page++ {
			q := url.Values{}
			q.Set("dnsname", nextDNS)
			q.Set("maxitems", "5")
			if nextZoneID != "" {
				q.Set("hostedzoneid", nextZoneID)
			}
			var resp struct {
				HostedZones []struct {
					ID     string `xml:"Id"`
					Name   string `xml:"Name"`
					Config struct {
						PrivateZone bool `xml:"PrivateZone"`
					} `xml:"Config"`
				} `xml:"HostedZones>HostedZone"`
				IsTruncated      bool   `xml:"IsTruncated"`
				NextDNSName      string `xml:"NextDNSName"`
				NextHostedZoneID string `xml:"NextHostedZoneId"`
			}
			if err := p.doXML(ctx, http.MethodGet, route53APIPrefix+"/hostedzonesbyname", q, nil, &resp); err != nil {
				return "", err
			}
			for _, z := range resp.HostedZones {
				if z.Config.PrivateZone {
					continue
				}
				zName := trimTrailingDot(strings.ToLower(z.Name))
				zid := normalizeRoute53ZoneID(z.ID)
				if zName == cand && zid != "" {
					bestID = zid
					break
				}
			}
			if bestID != "" || !resp.IsTruncated || len(resp.HostedZones) == 0 {
				break
			}
			if resp.NextDNSName == "" || resp.NextHostedZoneID == "" {
				return "", errors.New("route53 hostedzonesbyname truncated without pagination cursor")
			}
			if trimTrailingDot(strings.ToLower(resp.NextDNSName)) != cand {
				// Route53 has moved past this exact candidate name; try shorter parent suffix.
				break
			}
			if page == route53MaxPages-1 {
				return "", errors.New("route53 hostedzonesbyname exceeded maximum pagination limit")
			}
			nextDNS = resp.NextDNSName
			nextZoneID = resp.NextHostedZoneID
		}
		if bestID != "" {
			break
		}
	}

	if bestID == "" {
		return "", fmt.Errorf("route53: no public hosted zone matched %s", clean)
	}
	p.mu.Lock()
	if p.zoneCache == nil {
		p.zoneCache = make(map[string]string)
	}
	p.zoneCache[clean] = bestID
	p.mu.Unlock()
	return bestID, nil
}

type route53ResourceRecord struct {
	Value string `xml:"Value"`
}

type route53RRSet struct {
	Name                    string                  `xml:"Name"`
	Type                    string                  `xml:"Type"`
	TTL                     *int64                  `xml:"TTL"`
	SetIdentifier           string                  `xml:"SetIdentifier"`
	Weight                  *int64                  `xml:"Weight"`
	Region                  string                  `xml:"Region"`
	Failover                string                  `xml:"Failover"`
	MultiValueAnswer        *bool                   `xml:"MultiValueAnswer"`
	GeoLocation             *struct{}               `xml:"GeoLocation"`
	GeoProximityLocation    *struct{}               `xml:"GeoProximityLocation"`
	CidrRoutingConfig       *struct{}               `xml:"CidrRoutingConfig"`
	AliasTarget             *struct{}               `xml:"AliasTarget"`
	TrafficPolicyInstanceId string                  `xml:"TrafficPolicyInstanceId"`
	ResourceRecords         []route53ResourceRecord `xml:"ResourceRecords>ResourceRecord"`
}

func (rs route53RRSet) isSimpleRouting() bool {
	return rs.SetIdentifier == "" &&
		rs.Weight == nil &&
		rs.Region == "" &&
		rs.Failover == "" &&
		rs.MultiValueAnswer == nil &&
		rs.GeoLocation == nil &&
		rs.GeoProximityLocation == nil &&
		rs.CidrRoutingConfig == nil &&
		rs.AliasTarget == nil &&
		rs.TrafficPolicyInstanceId == ""
}

func normalizeRoute53Name(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, `\052`, "*")
	return trimTrailingDot(s)
}

func (p *Route53Provider) findTXTRRSet(ctx context.Context, zoneID, fqdn string) (*route53RRSet, error) {
	targetName := normalizeRoute53Name(fqdn)
	startName := targetName + "."
	startType := "TXT"
	startID := ""

	var matched []route53RRSet
	for page := 0; page < route53MaxPages; page++ {
		q := url.Values{}
		q.Set("name", startName)
		q.Set("type", startType)
		q.Set("maxitems", "100")
		if startID != "" {
			q.Set("identifier", startID)
		}
		var resp struct {
			ResourceRecordSets   []route53RRSet `xml:"ResourceRecordSets>ResourceRecordSet"`
			IsTruncated          bool           `xml:"IsTruncated"`
			NextRecordName       string         `xml:"NextRecordName"`
			NextRecordType       string         `xml:"NextRecordType"`
			NextRecordIdentifier string         `xml:"NextRecordIdentifier"`
		}
		path := route53APIPrefix + "/hostedzone/" + url.PathEscape(zoneID) + "/rrset"
		if err := p.doXML(ctx, http.MethodGet, path, q, nil, &resp); err != nil {
			return nil, err
		}
		for _, rs := range resp.ResourceRecordSets {
			if normalizeRoute53Name(rs.Name) == targetName && strings.EqualFold(rs.Type, "TXT") {
				if !rs.isSimpleRouting() {
					return nil, fmt.Errorf("route53: TXT record %s uses non-simple routing policy; refusing to modify", targetName)
				}
				matched = append(matched, rs)
			}
		}
		if !resp.IsTruncated {
			break
		}
		if resp.NextRecordName == "" || resp.NextRecordType == "" {
			return nil, errors.New("route53 ListResourceRecordSets truncated without pagination cursor")
		}
		// Route53 returns records sorted starting at (startName, startType).
		// Once the pagination cursor moves past (targetName, "TXT"), no further
		// matching TXT RRset can exist on subsequent pages.
		if normalizeRoute53Name(resp.NextRecordName) != targetName || !strings.EqualFold(resp.NextRecordType, "TXT") {
			break
		}
		if page == route53MaxPages-1 {
			return nil, errors.New("route53 ListResourceRecordSets exceeded maximum pagination limit")
		}
		startName = resp.NextRecordName
		startType = resp.NextRecordType
		startID = resp.NextRecordIdentifier
	}
	if len(matched) == 0 {
		return nil, nil
	}
	if len(matched) > 1 {
		return nil, fmt.Errorf("route53: multiple TXT RRsets matched %s; refusing to modify", targetName)
	}
	return &matched[0], nil
}

type route53ChangeBatchReq struct {
	XMLName xml.Name             `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
	Changes []route53ChangeEntry `xml:"ChangeBatch>Changes>Change"`
}

type route53ChangeEntry struct {
	Action string             `xml:"Action"`
	RRSet  route53ChangeRRSet `xml:"ResourceRecordSet"`
}

type route53ChangeRRSet struct {
	Name            string                  `xml:"Name"`
	Type            string                  `xml:"Type"`
	TTL             int64                   `xml:"TTL"`
	ResourceRecords []route53ResourceRecord `xml:"ResourceRecords>ResourceRecord"`
}

func (p *Route53Provider) submitRRSetChange(ctx context.Context, zoneID, action, fqdn string, ttl int64, records []route53ResourceRecord) error {
	reqPayload := route53ChangeBatchReq{
		Changes: []route53ChangeEntry{
			{
				Action: action,
				RRSet: route53ChangeRRSet{
					Name:            trimTrailingDot(strings.ToLower(fqdn)) + ".",
					Type:            "TXT",
					TTL:             ttl,
					ResourceRecords: records,
				},
			},
		},
	}
	body, err := xml.Marshal(reqPayload)
	if err != nil {
		return err
	}
	body = append([]byte(xml.Header), body...)
	path := route53APIPrefix + "/hostedzone/" + url.PathEscape(zoneID) + "/rrset"
	return p.doXML(ctx, http.MethodPost, path, nil, body, nil)
}

// formatRoute53TXT quotes and splits value into <=255-byte AWS Route53 TXT character-strings,
// escaping backslashes, double quotes, and non-printable bytes as 3-digit octal sequences.
func formatRoute53TXT(value string) string {
	if value == "" {
		return `""`
	}
	var chunks []string
	var cur strings.Builder
	curBytes := 0
	for i := 0; i < len(value); i++ {
		c := value[i]
		var esc string
		switch {
		case c == '\\':
			esc = `\\`
		case c == '"':
			esc = `\"`
		case c < 0x20 || c >= 0x7f:
			esc = fmt.Sprintf(`\%03o`, c)
		default:
			esc = string(c)
		}
		if curBytes+len(esc) > 255 && curBytes > 0 {
			chunks = append(chunks, `"`+cur.String()+`"`)
			cur.Reset()
			curBytes = 0
		}
		cur.WriteString(esc)
		curBytes += len(esc)
	}
	if curBytes > 0 {
		chunks = append(chunks, `"`+cur.String()+`"`)
	}
	return strings.Join(chunks, " ")
}

// parseRoute53TXT parses one or more quoted AWS Route53 TXT character-strings into
// the logical TXT value.
func parseRoute53TXT(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var out strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !inQuote {
			if c == '"' {
				inQuote = true
			}
			continue
		}
		if c == '"' {
			inQuote = false
			continue
		}
		if c == '\\' && i+1 < len(s) {
			if i+3 < len(s) && isOctalDigit(s[i+1]) && isOctalDigit(s[i+2]) && isOctalDigit(s[i+3]) {
				val := (int(s[i+1]-'0') << 6) | (int(s[i+2]-'0') << 3) | int(s[i+3]-'0')
				if val >= 0 && val <= 255 {
					out.WriteByte(byte(val))
				}
				i += 3
				continue
			}
			i++
			out.WriteByte(s[i])
			continue
		}
		out.WriteByte(c)
	}
	if !strings.ContainsRune(s, '"') {
		return s
	}
	return out.String()
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

// Present merges value into the Simple Routing TXT RRset while preserving existing
// TTL and unrelated TXT values. Returns "r53:<zoneID>" for Cleanup reuse.
func (p *Route53Provider) Present(ctx context.Context, fqdn, value string) (string, error) {
	zoneID, err := p.resolveZoneID(ctx, fqdn)
	if err != nil {
		return "", err
	}
	err = p.withRRSetLock(ctx, func() error {
		existing, ferr := p.findTXTRRSet(ctx, zoneID, fqdn)
		if ferr != nil {
			return ferr
		}
		ttl := int64(route53DefaultTTL)
		var records []route53ResourceRecord
		alreadyPresent := false
		if existing != nil {
			if existing.TTL != nil && *existing.TTL > 0 {
				ttl = *existing.TTL
			}
			records = make([]route53ResourceRecord, 0, len(existing.ResourceRecords)+1)
			for _, rr := range existing.ResourceRecords {
				records = append(records, rr)
				if parseRoute53TXT(rr.Value) == value {
					alreadyPresent = true
				}
			}
		}
		if alreadyPresent {
			return nil
		}
		records = append(records, route53ResourceRecord{Value: formatRoute53TXT(value)})
		return p.submitRRSetChange(ctx, zoneID, "UPSERT", fqdn, ttl, records)
	})
	if err != nil {
		return "", err
	}
	return "r53:" + zoneID, nil
}

// Cleanup removes only value from the Simple Routing TXT RRset, issuing UPSERT if
// unrelated TXT values remain or DELETE if no values remain.
func (p *Route53Provider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	zoneID := ""
	if strings.HasPrefix(recordID, "r53:") {
		cand := normalizeRoute53ZoneID(strings.TrimPrefix(recordID, "r53:"))
		if route53ZoneIDRE.MatchString(cand) {
			zoneID = cand
		}
	}
	if zoneID == "" {
		var err error
		zoneID, err = p.resolveZoneID(ctx, fqdn)
		if err != nil {
			return err
		}
	}
	return p.withRRSetLock(ctx, func() error {
		existing, ferr := p.findTXTRRSet(ctx, zoneID, fqdn)
		if ferr != nil {
			return ferr
		}
		if existing == nil || len(existing.ResourceRecords) == 0 {
			return nil
		}
		ttl := int64(route53DefaultTTL)
		if existing.TTL != nil && *existing.TTL > 0 {
			ttl = *existing.TTL
		}
		remaining := make([]route53ResourceRecord, 0, len(existing.ResourceRecords))
		removed := false
		for _, rr := range existing.ResourceRecords {
			if parseRoute53TXT(rr.Value) == value {
				removed = true
				continue
			}
			remaining = append(remaining, rr)
		}
		if !removed {
			return nil
		}
		if len(remaining) == 0 {
			return p.submitRRSetChange(ctx, zoneID, "DELETE", fqdn, ttl, existing.ResourceRecords)
		}
		return p.submitRRSetChange(ctx, zoneID, "UPSERT", fqdn, ttl, remaining)
	})
}

// TestCredentials performs a read-only authentication check against Route53.
// Passing this check confirms credential validity and read access only; it does
// NOT verify write permissions for ChangeResourceRecordSets.
func (p *Route53Provider) TestCredentials(ctx context.Context) error {
	if p.hostedZoneID != "" {
		path := route53APIPrefix + "/hostedzone/" + url.PathEscape(p.hostedZoneID)
		return p.doXML(ctx, http.MethodGet, path, nil, nil, nil)
	}
	q := url.Values{}
	q.Set("maxitems", "1")
	return p.doXML(ctx, http.MethodGet, route53APIPrefix+"/hostedzones", q, nil, nil)
}
