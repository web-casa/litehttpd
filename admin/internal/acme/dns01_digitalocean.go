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
	defaultDigitalOceanBaseURL = "https://api.digitalocean.com/v2"
	doMaxPages                 = 20
	doMaxRespBytes             = 1 * 1024 * 1024
)

// DigitalOceanProvider implements non-destructive single-record DNS-01 using
// the DigitalOcean DNS v2 API.
type DigitalOceanProvider struct {
	apiToken   string
	domain     string       // optional domain hint
	BaseURL    string       // optional override; defaults to https://api.digitalocean.com/v2
	HTTPClient *http.Client // optional override for tests; nil enforces netguard.PolicyPublicOnly

	mu          sync.Mutex
	domainCache map[string]string
}

// NewDigitalOceanProvider constructs a DigitalOcean DNS v2 provider.
func NewDigitalOceanProvider(apiToken, domain string) *DigitalOceanProvider {
	return &DigitalOceanProvider{
		apiToken: strings.TrimSpace(apiToken),
		domain:   strings.ToLower(trimTrailingDot(domain)),
	}
}

// Type returns ProviderTypeDigitalOcean.
func (p *DigitalOceanProvider) Type() string { return ProviderTypeDigitalOcean }

func (p *DigitalOceanProvider) effectiveBaseURL() (string, error) {
	return resolveProviderBaseURL(p.BaseURL, defaultDigitalOceanBaseURL, p.HTTPClient != nil)
}

func (p *DigitalOceanProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *DigitalOceanProvider) scrubMessage(msg string) string {
	return scrubSecrets(msg, p.apiToken)
}

type doErrorBody struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}

type doDomainRecord struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
	Name string `json:"name"`
	Data string `json:"data"`
}

func (p *DigitalOceanProvider) doJSON(ctx context.Context, method, pathAndQuery string, body, out any) (int, error) {
	base, err := p.effectiveBaseURL()
	if err != nil {
		return 0, fmt.Errorf("digitalocean endpoint rejected: %s", p.scrubMessage(err.Error()))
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
		return 0, fmt.Errorf("digitalocean build %s request: %s", method, p.scrubMessage(err.Error()))
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("digitalocean %s request failed: %s", method, p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, doMaxRespBytes+1))
	if rerr != nil {
		return resp.StatusCode, fmt.Errorf("digitalocean read response: %s", p.scrubMessage(rerr.Error()))
	}
	if len(raw) > doMaxRespBytes {
		return resp.StatusCode, fmt.Errorf("digitalocean response exceeded %d bytes", doMaxRespBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errEnv doErrorBody
		if json.Unmarshal(raw, &errEnv) == nil && (errEnv.ID != "" || errEnv.Message != "") {
			return resp.StatusCode, fmt.Errorf("digitalocean HTTP %d (%s): %s", resp.StatusCode, p.scrubMessage(errEnv.ID), p.scrubMessage(errEnv.Message))
		}
		snippet := p.scrubMessage(string(raw))
		if snippet != "" {
			return resp.StatusCode, fmt.Errorf("digitalocean HTTP %d: %s", resp.StatusCode, snippet)
		}
		return resp.StatusCode, fmt.Errorf("digitalocean HTTP %d", resp.StatusCode)
	}

	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if uerr := json.Unmarshal(raw, out); uerr != nil {
			return resp.StatusCode, fmt.Errorf("digitalocean decode JSON response (HTTP %d)", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

func (p *DigitalOceanProvider) resolveDomain(ctx context.Context, fqdn string) (string, error) {
	if p.domain != "" {
		return p.domain, nil
	}
	clean := trimTrailingDot(strings.ToLower(fqdn))
	p.mu.Lock()
	if cached := p.domainCache[clean]; cached != "" {
		p.mu.Unlock()
		return cached, nil
	}
	p.mu.Unlock()

	for _, cand := range candidateZoneNames(clean) {
		var resp struct {
			Domain struct {
				Name string `json:"name"`
			} `json:"domain"`
		}
		status, err := p.doJSON(ctx, http.MethodGet, "/domains/"+url.PathEscape(cand), nil, &resp)
		if err != nil {
			if status == http.StatusNotFound {
				continue
			}
			return "", err
		}
		resolved := cand
		if d := trimTrailingDot(strings.ToLower(resp.Domain.Name)); d != "" {
			if !strings.EqualFold(d, cand) {
				continue
			}
			resolved = d
		}
		p.mu.Lock()
		if p.domainCache == nil {
			p.domainCache = make(map[string]string)
		}
		p.domainCache[clean] = resolved
		p.mu.Unlock()
		return resolved, nil
	}
	return "", fmt.Errorf("digitalocean: no managed domain found for %s", clean)
}

// Present creates a single TXT record with TTL 60 and returns "do:<domain>|<id>".
func (p *DigitalOceanProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return "", err
	}
	sub, err := relativeRecordName("digitalocean", fqdn, domain, "@")
	if err != nil {
		return "", err
	}
	var resp struct {
		DomainRecord doDomainRecord `json:"domain_record"`
	}
	_, err = p.doJSON(ctx, http.MethodPost, "/domains/"+url.PathEscape(domain)+"/records", map[string]any{
		"type": "TXT",
		"name": sub,
		"data": value,
		"ttl":  60,
	}, &resp)
	if err != nil {
		return "", err
	}
	if resp.DomainRecord.ID <= 0 {
		return "", errors.New("digitalocean create TXT record returned empty or invalid record ID")
	}
	return "do:" + domain + "|" + strconv.FormatInt(resp.DomainRecord.ID, 10), nil
}

// Cleanup deletes only the specific record identified by recordID ("do:<domain>|<id>").
// When recordID is empty (crash recovery), it lists TXT records and deletes only exact
// (type=TXT, name, data) matches. HTTP 404 is treated as already cleaned.
func (p *DigitalOceanProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	if recordID != "" {
		domain, id, err := parseOwnedRecordID("do:", recordID)
		if err != nil {
			return fmt.Errorf("digitalocean: %w", err)
		}
		return p.deleteRecord(ctx, domain, id)
	}

	cleanFQDN := trimTrailingDot(strings.ToLower(fqdn))
	domain, err := p.resolveDomain(ctx, cleanFQDN)
	if err != nil {
		return err
	}
	sub, err := relativeRecordName("digitalocean", cleanFQDN, domain, "@")
	if err != nil {
		return err
	}
	ids, err := p.findExactTXTRecordIDs(ctx, domain, sub, cleanFQDN, value)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if derr := p.deleteRecord(ctx, domain, id); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (p *DigitalOceanProvider) deleteRecord(ctx context.Context, domain, id string) error {
	status, err := p.doJSON(ctx, http.MethodDelete, "/domains/"+url.PathEscape(domain)+"/records/"+url.PathEscape(id), nil, nil)
	if err != nil {
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	return nil
}

func (p *DigitalOceanProvider) findExactTXTRecordIDs(ctx context.Context, domain, sub, cleanFQDN, value string) ([]string, error) {
	var ids []string
	for page := 1; page <= doMaxPages; page++ {
		q := url.Values{}
		q.Set("type", "TXT")
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", "200")
		var resp struct {
			DomainRecords []doDomainRecord `json:"domain_records"`
			Links         struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
			Meta struct {
				Total int `json:"total"`
			} `json:"meta"`
		}
		if _, err := p.doJSON(ctx, http.MethodGet, "/domains/"+url.PathEscape(domain)+"/records?"+q.Encode(), nil, &resp); err != nil {
			return nil, err
		}
		for _, r := range resp.DomainRecords {
			if !strings.EqualFold(r.Type, "TXT") || r.Data != value || r.ID <= 0 {
				continue
			}
			rName := trimTrailingDot(strings.ToLower(r.Name))
			if strings.EqualFold(rName, sub) || rName == cleanFQDN {
				ids = append(ids, strconv.FormatInt(r.ID, 10))
			}
		}
		hasMore := resp.Links.Pages.Next != "" || (resp.Meta.Total > 0 && page*200 < resp.Meta.Total)
		if len(resp.DomainRecords) == 0 || !hasMore {
			break
		}
		if page == doMaxPages {
			return nil, fmt.Errorf("digitalocean list domain records exceeded pagination limit (%d pages)", doMaxPages)
		}
	}
	return ids, nil
}

// TestCredentials validates the DigitalOcean API token and domain access.
func (p *DigitalOceanProvider) TestCredentials(ctx context.Context) error {
	if p.domain != "" {
		_, err := p.doJSON(ctx, http.MethodGet, "/domains/"+url.PathEscape(p.domain), nil, nil)
		return err
	}
	_, err := p.doJSON(ctx, http.MethodGet, "/domains?per_page=1", nil, nil)
	return err
}
