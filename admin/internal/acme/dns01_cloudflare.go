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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"
	cfMaxPages               = 20
	cfMaxRespBytes           = 1 * 1024 * 1024
)

// CloudflareProvider implements DNS-01 using Cloudflare API v4 and pure stdlib.
type CloudflareProvider struct {
	apiToken   string
	zoneID     string
	BaseURL    string       // defaults to https://api.cloudflare.com/client/v4
	HTTPClient *http.Client // optional override for tests; nil uses netguard.PolicyPublicOnly

	mu        sync.Mutex
	zoneCache map[string]string
}

// NewCloudflareProvider constructs a Cloudflare DNS-01 provider.
func NewCloudflareProvider(apiToken, zoneID string) *CloudflareProvider {
	return &CloudflareProvider{
		apiToken: strings.TrimSpace(apiToken),
		zoneID:   strings.TrimSpace(zoneID),
	}
}

// Type returns ProviderTypeCloudflare.
func (p *CloudflareProvider) Type() string { return ProviderTypeCloudflare }

func (p *CloudflareProvider) baseURL() string {
	if strings.TrimSpace(p.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	}
	return defaultCloudflareBaseURL
}

func (p *CloudflareProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

type cfEnvelope struct {
	Success    bool            `json:"success"`
	Errors     []cfAPIError    `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo cfResultInfo    `json:"result_info"`
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cfResultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalPages int `json:"total_pages"`
}

type cfZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
}

func (p *CloudflareProvider) scrubMessage(msg string) string {
	clean := strings.TrimSpace(msg)
	if p.apiToken != "" {
		clean = strings.ReplaceAll(clean, p.apiToken, "[REDACTED]")
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func (p *CloudflareProvider) doJSON(ctx context.Context, method, pathAndQuery string, body any) (cfEnvelope, int, error) {
	var reqBody io.Reader = http.NoBody
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return cfEnvelope{}, 0, err
		}
		reqBody = bytes.NewReader(raw)
	}
	fullURL := p.baseURL() + pathAndQuery
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reqBody)
	if err != nil {
		return cfEnvelope{}, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.httpClient().Do(req)
	if err != nil {
		return cfEnvelope{}, 0, fmt.Errorf("cloudflare %s request failed: %s", method, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, cfMaxRespBytes))
	if rerr != nil {
		return cfEnvelope{}, resp.StatusCode, fmt.Errorf("cloudflare read response: %w", rerr)
	}
	var env cfEnvelope
	if derr := json.Unmarshal(raw, &env); derr != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return cfEnvelope{}, resp.StatusCode, fmt.Errorf("cloudflare invalid JSON response (HTTP %d)", resp.StatusCode)
		}
		return cfEnvelope{}, resp.StatusCode, fmt.Errorf("cloudflare HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && env.Success {
		return env, resp.StatusCode, nil
	}
	if len(env.Errors) > 0 {
		e := env.Errors[0]
		return env, resp.StatusCode, fmt.Errorf("cloudflare HTTP %d (code %d): %s", resp.StatusCode, e.Code, p.scrubMessage(e.Message))
	}
	return env, resp.StatusCode, fmt.Errorf("cloudflare HTTP %d: request unsuccessful", resp.StatusCode)
}

func candidateZoneNames(fqdn string) []string {
	clean := trimTrailingDot(strings.ToLower(fqdn))
	labels := strings.Split(clean, ".")
	if len(labels) < 2 {
		return nil
	}
	out := make([]string, 0, len(labels)-1)
	for i := 0; i <= len(labels)-2; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

func (p *CloudflareProvider) resolveZoneID(ctx context.Context, fqdn string) (string, error) {
	if p.zoneID != "" {
		return p.zoneID, nil
	}
	clean := trimTrailingDot(strings.ToLower(fqdn))
	p.mu.Lock()
	if cached := p.zoneCache[clean]; cached != "" {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	for _, cand := range candidateZoneNames(clean) {
		zoneID, err := p.findZoneByName(ctx, cand)
		if err != nil {
			return "", err
		}
		if zoneID != "" {
			p.mu.Lock()
			if p.zoneCache == nil {
				p.zoneCache = make(map[string]string)
			}
			p.zoneCache[clean] = zoneID
			p.mu.Unlock()
			return zoneID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: no active zone found for %s", clean)
}

func (p *CloudflareProvider) findZoneByName(ctx context.Context, name string) (string, error) {
	for page := 1; page <= cfMaxPages; page++ {
		q := url.Values{}
		q.Set("name", name)
		q.Set("status", "active")
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "50")
		env, _, err := p.doJSON(ctx, http.MethodGet, "/zones?"+q.Encode(), nil)
		if err != nil {
			return "", err
		}
		var zones []cfZone
		if err := json.Unmarshal(env.Result, &zones); err != nil {
			return "", fmt.Errorf("cloudflare decode zones: %w", err)
		}
		for _, z := range zones {
			if strings.EqualFold(trimTrailingDot(z.Name), name) && z.ID != "" {
				return z.ID, nil
			}
		}
		if len(zones) == 0 || env.ResultInfo.TotalPages <= page {
			break
		}
	}
	return "", nil
}

// Present creates a single TXT record for fqdn and returns Cloudflare's record ID.
func (p *CloudflareProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	name := trimTrailingDot(strings.ToLower(fqdn))
	zoneID, err := p.resolveZoneID(ctx, name)
	if err != nil {
		return "", err
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": value,
		"ttl":     120,
	}
	env, _, err := p.doJSON(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", payload)
	if err != nil {
		return "", err
	}
	var rec cfDNSRecord
	if err := json.Unmarshal(env.Result, &rec); err != nil {
		return "", fmt.Errorf("cloudflare decode created TXT record: %w", err)
	}
	if rec.ID == "" {
		return "", errors.New("cloudflare create TXT record returned empty record ID")
	}
	return rec.ID, nil
}

// Cleanup deletes only the specific TXT record identified by recordID, or if empty,
// searches for exact (type=TXT, name, content) matches and deletes only those IDs.
func (p *CloudflareProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	name := trimTrailingDot(strings.ToLower(fqdn))
	zoneID, err := p.resolveZoneID(ctx, name)
	if err != nil {
		return err
	}
	if recordID != "" {
		return p.deleteRecordID(ctx, zoneID, recordID)
	}
	ids, err := p.findExactTXTRecordIDs(ctx, zoneID, name, value)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if derr := p.deleteRecordID(ctx, zoneID, id); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (p *CloudflareProvider) deleteRecordID(ctx context.Context, zoneID, recordID string) error {
	path := "/zones/" + url.PathEscape(zoneID) + "/dns_records/" + url.PathEscape(recordID)
	env, status, err := p.doJSON(ctx, http.MethodDelete, path, nil)
	if err == nil {
		return nil
	}
	if status == http.StatusNotFound {
		return nil
	}
	for _, e := range env.Errors {
		if e.Code == 81044 {
			return nil
		}
	}
	return err
}

func (p *CloudflareProvider) findExactTXTRecordIDs(ctx context.Context, zoneID, name, value string) ([]string, error) {
	var ids []string
	for page := 1; page <= cfMaxPages; page++ {
		q := url.Values{}
		q.Set("type", "TXT")
		q.Set("name", name)
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "100")
		path := "/zones/" + url.PathEscape(zoneID) + "/dns_records?" + q.Encode()
		env, _, err := p.doJSON(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		var recs []cfDNSRecord
		if err := json.Unmarshal(env.Result, &recs); err != nil {
			return nil, fmt.Errorf("cloudflare decode DNS records: %w", err)
		}
		for _, r := range recs {
			if strings.EqualFold(r.Type, "TXT") && strings.EqualFold(trimTrailingDot(r.Name), name) && r.Content == value && r.ID != "" {
				ids = append(ids, r.ID)
			}
		}
		if len(recs) == 0 || env.ResultInfo.TotalPages <= page {
			break
		}
	}
	return ids, nil
}

// TestCredentials verifies the API token and confirms DNS record access on zone_id
// (when configured) or zone listing access otherwise.
func (p *CloudflareProvider) TestCredentials(ctx context.Context) error {
	env, _, err := p.doJSON(ctx, http.MethodGet, "/user/tokens/verify", nil)
	if err != nil {
		return err
	}
	var verifyRes struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(env.Result, &verifyRes); err != nil {
		return fmt.Errorf("cloudflare decode token verify result: %w", err)
	}
	if verifyRes.Status != "" && !strings.EqualFold(verifyRes.Status, "active") {
		return fmt.Errorf("cloudflare API token status is %q", p.scrubMessage(verifyRes.Status))
	}
	if p.zoneID != "" {
		_, _, zerr := p.doJSON(ctx, http.MethodGet, "/zones/"+url.PathEscape(p.zoneID)+"/dns_records?per_page=1", nil)
		if zerr != nil {
			return fmt.Errorf("cloudflare zone DNS check failed: %w", zerr)
		}
		return nil
	}
	_, _, lerr := p.doJSON(ctx, http.MethodGet, "/zones?per_page=1", nil)
	if lerr != nil {
		return fmt.Errorf("cloudflare zone list check failed: %w", lerr)
	}
	return nil
}
