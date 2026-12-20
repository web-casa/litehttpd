package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	defaultHetznerBaseURL = "https://api.hetzner.cloud/v1"
	hetznerMaxRespBytes   = 1 * 1024 * 1024
)

var digitsOnlyRE = regexp.MustCompile(`^\d+$`)

// HetznerProvider implements non-destructive DNS-01 using the modern unified
// Hetzner Cloud DNS API (https://api.hetzner.cloud/v1) RRSet actions.
// Legacy dns.hetzner.com/api/v1 is intentionally not used.
type HetznerProvider struct {
	apiToken   string
	zone       string       // optional zone name or numeric zone ID hint
	BaseURL    string       // optional override; defaults to https://api.hetzner.cloud/v1
	HTTPClient *http.Client // optional override for tests; nil enforces netguard.PolicyPublicOnly

	mu        sync.Mutex
	zoneCache map[string]hetznerResolvedZone
}

type hetznerResolvedZone struct {
	ref  string // identifier used in URL path (configured zone ID/name or discovered zone name)
	name string // authoritative lowercase zone name without trailing dot
}

// NewHetznerProvider constructs a Hetzner Cloud DNS-01 provider.
func NewHetznerProvider(apiToken, zone string) *HetznerProvider {
	return &HetznerProvider{
		apiToken: strings.TrimSpace(apiToken),
		zone:     strings.ToLower(trimTrailingDot(zone)),
	}
}

// Type returns ProviderTypeHetzner.
func (p *HetznerProvider) Type() string { return ProviderTypeHetzner }

func (p *HetznerProvider) effectiveBaseURL() (string, error) {
	return resolveProviderBaseURL(p.BaseURL, defaultHetznerBaseURL, p.HTTPClient != nil)
}

func (p *HetznerProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *HetznerProvider) scrubMessage(msg string) string {
	return scrubSecrets(msg, p.apiToken)
}

type hetznerZone struct {
	ID   json.RawMessage `json:"id"`
	Name string          `json:"name"`
}

type hetznerErrorBody struct {
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Action *struct {
		Status string `json:"status"`
		Error  *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	} `json:"action"`
}

func parseHetznerZoneID(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err == nil {
		return strings.TrimSpace(n.String())
	}
	return ""
}

func (p *HetznerProvider) doJSON(ctx context.Context, method, pathAndQuery string, body, out any) (int, error) {
	base, err := p.effectiveBaseURL()
	if err != nil {
		return 0, fmt.Errorf("hetzner endpoint rejected: %s", p.scrubMessage(err.Error()))
	}
	var reqBody io.Reader = http.NoBody
	if body != nil {
		raw, merr := json.Marshal(body)
		if merr != nil {
			return 0, merr
		}
		reqBody = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+pathAndQuery, reqBody)
	if err != nil {
		return 0, fmt.Errorf("hetzner build %s request: %s", method, p.scrubMessage(err.Error()))
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("hetzner %s request failed: %s", method, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, hetznerMaxRespBytes+1))
	if rerr != nil {
		return resp.StatusCode, fmt.Errorf("hetzner read response: %s", p.scrubMessage(rerr.Error()))
	}
	if len(raw) > hetznerMaxRespBytes {
		return resp.StatusCode, fmt.Errorf("hetzner response exceeded %d bytes", hetznerMaxRespBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv hetznerErrorBody
		if json.Unmarshal(raw, &errEnv) == nil && errEnv.Error != nil && (errEnv.Error.Code != "" || errEnv.Error.Message != "") {
			return resp.StatusCode, fmt.Errorf("hetzner HTTP %d (%s): %s", resp.StatusCode, p.scrubMessage(errEnv.Error.Code), p.scrubMessage(errEnv.Error.Message))
		}
		snippet := p.scrubMessage(string(raw))
		if snippet != "" {
			return resp.StatusCode, fmt.Errorf("hetzner HTTP %d: %s", resp.StatusCode, snippet)
		}
		return resp.StatusCode, fmt.Errorf("hetzner HTTP %d", resp.StatusCode)
	}

	var actionProbe hetznerErrorBody
	if json.Unmarshal(raw, &actionProbe) == nil && actionProbe.Action != nil && strings.EqualFold(actionProbe.Action.Status, "error") {
		if actionProbe.Action.Error != nil {
			return resp.StatusCode, fmt.Errorf("hetzner action error (%s): %s", p.scrubMessage(actionProbe.Action.Error.Code), p.scrubMessage(actionProbe.Action.Error.Message))
		}
		return resp.StatusCode, errors.New("hetzner action failed")
	}

	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if uerr := json.Unmarshal(raw, out); uerr != nil {
			return resp.StatusCode, fmt.Errorf("hetzner decode JSON response (HTTP %d)", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

func (p *HetznerProvider) resolveZone(ctx context.Context, fqdn string) (hetznerResolvedZone, error) {
	clean := trimTrailingDot(strings.ToLower(fqdn))
	p.mu.Lock()
	if cached, ok := p.zoneCache[clean]; ok && cached.ref != "" && cached.name != "" {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	if p.zone != "" {
		res := hetznerResolvedZone{ref: p.zone, name: p.zone}
		if digitsOnlyRE.MatchString(p.zone) {
			var resp struct {
				Zone hetznerZone `json:"zone"`
			}
			if _, err := p.doJSON(ctx, http.MethodGet, "/zones/"+url.PathEscape(p.zone), nil, &resp); err != nil {
				return hetznerResolvedZone{}, err
			}
			zName := trimTrailingDot(strings.ToLower(resp.Zone.Name))
			if zName == "" {
				return hetznerResolvedZone{}, fmt.Errorf("hetzner: zone %s returned empty name", p.zone)
			}
			res.name = zName
		}
		p.storeCachedZone(clean, res)
		return res, nil
	}

	for _, cand := range candidateZoneNames(clean) {
		q := url.Values{}
		q.Set("name", cand)
		var resp struct {
			Zones []hetznerZone `json:"zones"`
		}
		status, err := p.doJSON(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &resp)
		if err != nil {
			if status == http.StatusNotFound {
				continue
			}
			return hetznerResolvedZone{}, err
		}
		for _, z := range resp.Zones {
			zName := trimTrailingDot(strings.ToLower(z.Name))
			if strings.EqualFold(zName, cand) && zName != "" {
				res := hetznerResolvedZone{ref: zName, name: zName}
				p.storeCachedZone(clean, res)
				return res, nil
			}
			if zName == "" && len(resp.Zones) == 1 {
				if zid := parseHetznerZoneID(z.ID); zid != "" {
					res := hetznerResolvedZone{ref: zid, name: cand}
					p.storeCachedZone(clean, res)
					return res, nil
				}
			}
		}
	}
	return hetznerResolvedZone{}, fmt.Errorf("hetzner: no managed zone found for %s", clean)
}

func (p *HetznerProvider) storeCachedZone(fqdn string, z hetznerResolvedZone) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.zoneCache == nil {
		p.zoneCache = make(map[string]hetznerResolvedZone)
	}
	p.zoneCache[fqdn] = z
}

func validateHetznerRRSegment(seg string) error {
	if seg == "" || seg == ".." || strings.ContainsAny(seg, "/|\\ \t\r\n") {
		return fmt.Errorf("hetzner: invalid zone or record segment %q", seg)
	}
	return nil
}

// Present adds a quoted TXT record value to the Hetzner Cloud DNS RRSet using
// add_records so concurrent apex + wildcard TXT records never overwrite each other.
func (p *HetznerProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	zone, err := p.resolveZone(ctx, fqdn)
	if err != nil {
		return "", err
	}
	rrName, err := relativeRecordName("hetzner", fqdn, zone.name, "@")
	if err != nil {
		return "", err
	}
	if err := validateHetznerRRSegment(zone.ref); err != nil {
		return "", err
	}
	if err := validateHetznerRRSegment(rrName); err != nil {
		return "", err
	}

	quoted := fmt.Sprintf("%q", value)
	path := "/zones/" + url.PathEscape(zone.ref) + "/rrsets/" + url.PathEscape(rrName) + "/TXT/actions/add_records"
	payload := map[string]any{
		"ttl": 60,
		"records": []map[string]string{
			{
				"value":   quoted,
				"comment": "litehttpd-acme",
			},
		},
	}
	if _, err := p.doJSON(ctx, http.MethodPost, path, payload, nil); err != nil {
		return "", err
	}
	return "hc:" + zone.ref + "|" + rrName, nil
}

// Cleanup removes only the exact quoted TXT value owned by this challenge via remove_records.
// HTTP 404 is treated as already cleaned.
func (p *HetznerProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	var zoneRef, rrName string
	if recordID != "" {
		var err error
		zoneRef, rrName, err = parseOwnedRecordID("hc:", recordID)
		if err != nil {
			return fmt.Errorf("hetzner: %w", err)
		}
	} else {
		zone, err := p.resolveZone(ctx, fqdn)
		if err != nil {
			return err
		}
		rrName, err = relativeRecordName("hetzner", fqdn, zone.name, "@")
		if err != nil {
			return err
		}
		zoneRef = zone.ref
	}
	if err := validateHetznerRRSegment(zoneRef); err != nil {
		return err
	}
	if err := validateHetznerRRSegment(rrName); err != nil {
		return err
	}

	quoted := fmt.Sprintf("%q", value)
	path := "/zones/" + url.PathEscape(zoneRef) + "/rrsets/" + url.PathEscape(rrName) + "/TXT/actions/remove_records"
	payload := map[string]any{
		"records": []map[string]string{
			{"value": quoted},
		},
	}
	status, err := p.doJSON(ctx, http.MethodPost, path, payload, nil)
	if err != nil {
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	return nil
}

// TestCredentials validates the Hetzner Cloud API token and zone visibility.
func (p *HetznerProvider) TestCredentials(ctx context.Context) error {
	if p.zone != "" {
		_, err := p.doJSON(ctx, http.MethodGet, "/zones/"+url.PathEscape(p.zone), nil, nil)
		return err
	}
	_, err := p.doJSON(ctx, http.MethodGet, "/zones?per_page=1", nil, nil)
	return err
}

// --- Shared internal helpers for v3.4.0 DNS-01 providers ---

func resolveProviderBaseURL(override, defaultURL string, hasTestClient bool) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(override), "/")
	if trimmed == "" {
		return defaultURL, nil
	}
	if hasTestClient {
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", errors.New("invalid provider endpoint URL")
		}
		if u.User != nil || u.Fragment != "" {
			return "", errors.New("provider endpoint URL must not include userinfo or fragment")
		}
		return trimmed, nil
	}
	u, err := netguard.ValidateHTTPURL(trimmed, netguard.PolicyPublicOnly, false)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func scrubSecrets(msg string, secrets ...string) string {
	clean := strings.TrimSpace(msg)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		clean = strings.ReplaceAll(clean, s, "[REDACTED]")
		if qe := url.QueryEscape(s); qe != s {
			clean = strings.ReplaceAll(clean, qe, "[REDACTED]")
		}
		if pe := url.PathEscape(s); pe != s {
			clean = strings.ReplaceAll(clean, pe, "[REDACTED]")
		}
	}
	return truncateUTF8(clean, 200)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func relativeRecordName(provider, fqdn, zone, apex string) (string, error) {
	cleanFQDN := trimTrailingDot(strings.ToLower(fqdn))
	cleanZone := trimTrailingDot(strings.ToLower(zone))
	if cleanFQDN == cleanZone {
		return apex, nil
	}
	suffix := "." + cleanZone
	if !strings.HasSuffix(cleanFQDN, suffix) {
		return "", fmt.Errorf("%s: fqdn %q is not within zone %q", provider, cleanFQDN, cleanZone)
	}
	return strings.TrimSuffix(cleanFQDN, suffix), nil
}

func parseOwnedRecordID(prefix, recordID string) (zone, id string, err error) {
	if !strings.HasPrefix(recordID, prefix) {
		return "", "", fmt.Errorf("invalid record ID format")
	}
	rest := strings.TrimPrefix(recordID, prefix)
	zone, id, ok := strings.Cut(rest, "|")
	if !ok || zone == "" || id == "" || strings.Contains(id, "|") || strings.ContainsAny(zone, "/\\") || strings.ContainsAny(id, "/\\") {
		return "", "", fmt.Errorf("invalid record ID format")
	}
	return zone, id, nil
}

func parseNumericOrStringID(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil && n > 0 {
		return strconv.FormatInt(n, 10)
	}
	return ""
}
