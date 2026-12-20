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
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	defaultPorkbunBaseURL = "https://api.porkbun.com/api/json/v3"
	porkbunMaxRespBytes   = 1 * 1024 * 1024
)

// PorkbunProvider implements non-destructive single-record DNS-01 using the
// Porkbun JSON v3 API. Both api_key and secret_api_key are scrubbed from every error.
type PorkbunProvider struct {
	apiKey       string
	secretAPIKey string
	domain       string       // optional domain hint
	BaseURL      string       // optional override; defaults to https://api.porkbun.com/api/json/v3
	HTTPClient   *http.Client // optional override for tests; nil enforces netguard.PolicyPublicOnly

	mu          sync.Mutex
	domainCache map[string]string
}

// NewPorkbunProvider constructs a Porkbun DNS v3 provider.
func NewPorkbunProvider(apiKey, secretAPIKey, domain string) *PorkbunProvider {
	return &PorkbunProvider{
		apiKey:       strings.TrimSpace(apiKey),
		secretAPIKey: strings.TrimSpace(secretAPIKey),
		domain:       strings.ToLower(trimTrailingDot(domain)),
	}
}

// Type returns ProviderTypePorkbun.
func (p *PorkbunProvider) Type() string { return ProviderTypePorkbun }

func (p *PorkbunProvider) effectiveBaseURL() (string, error) {
	return resolveProviderBaseURL(p.BaseURL, defaultPorkbunBaseURL, p.HTTPClient != nil)
}

func (p *PorkbunProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(netguard.PolicyPublicOnly, 15*time.Second, nil)
}

func (p *PorkbunProvider) scrubMessage(msg string) string {
	return scrubSecrets(msg, p.apiKey, p.secretAPIKey)
}

type porkbunRecord struct {
	ID      json.RawMessage `json:"id"`
	Name    string          `json:"name"`
	Type    string          `json:"type"`
	Content string          `json:"content"`
}

type porkbunEnvelope struct {
	Status  string          `json:"status"`
	Message string          `json:"message"`
	ID      json.RawMessage `json:"id"`
	Records []porkbunRecord `json:"records"`
}

func (p *PorkbunProvider) authBody(extra map[string]string) map[string]string {
	body := make(map[string]string, len(extra)+2)
	for k, v := range extra {
		body[k] = v
	}
	body["apikey"] = p.apiKey
	body["secretapikey"] = p.secretAPIKey
	return body
}

func (p *PorkbunProvider) doPost(ctx context.Context, path string, extra map[string]string) (porkbunEnvelope, int, error) {
	base, err := p.effectiveBaseURL()
	if err != nil {
		return porkbunEnvelope{}, 0, fmt.Errorf("porkbun endpoint rejected: %s", p.scrubMessage(err.Error()))
	}
	rawReq, merr := json.Marshal(p.authBody(extra))
	if merr != nil {
		return porkbunEnvelope{}, 0, merr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(rawReq))
	if err != nil {
		return porkbunEnvelope{}, 0, fmt.Errorf("porkbun build request: %s", p.scrubMessage(err.Error()))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return porkbunEnvelope{}, 0, fmt.Errorf("porkbun request failed: %s", p.scrubMessage(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, porkbunMaxRespBytes+1))
	if rerr != nil {
		return porkbunEnvelope{}, resp.StatusCode, fmt.Errorf("porkbun read response: %s", p.scrubMessage(rerr.Error()))
	}
	if len(raw) > porkbunMaxRespBytes {
		return porkbunEnvelope{}, resp.StatusCode, fmt.Errorf("porkbun response exceeded %d bytes", porkbunMaxRespBytes)
	}

	var env porkbunEnvelope
	if derr := json.Unmarshal(raw, &env); derr != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return porkbunEnvelope{}, resp.StatusCode, fmt.Errorf("porkbun invalid JSON response (HTTP %d)", resp.StatusCode)
		}
		snippet := p.scrubMessage(string(raw))
		if snippet != "" {
			return porkbunEnvelope{}, resp.StatusCode, fmt.Errorf("porkbun HTTP %d: %s", resp.StatusCode, snippet)
		}
		return porkbunEnvelope{}, resp.StatusCode, fmt.Errorf("porkbun HTTP %d", resp.StatusCode)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := p.scrubMessage(env.Message)
		if msg != "" {
			return env, resp.StatusCode, fmt.Errorf("porkbun HTTP %d: %s", resp.StatusCode, msg)
		}
		return env, resp.StatusCode, fmt.Errorf("porkbun HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(env.Status, "SUCCESS") {
		msg := p.scrubMessage(env.Message)
		if msg != "" {
			return env, resp.StatusCode, fmt.Errorf("porkbun API error (%s): %s", p.scrubMessage(env.Status), msg)
		}
		return env, resp.StatusCode, fmt.Errorf("porkbun API unsuccessful status %q", p.scrubMessage(env.Status))
	}
	return env, resp.StatusCode, nil
}

func isPorkbunAuthFailure(status int, env porkbunEnvelope) bool {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return true
	}
	msg := strings.ToLower(env.Message)
	return strings.Contains(msg, "invalid api key") ||
		strings.Contains(msg, "invalid secret") ||
		strings.Contains(msg, "unauthorized") ||
		strings.Contains(msg, "authentication")
}

func (p *PorkbunProvider) resolveDomain(ctx context.Context, fqdn string) (string, error) {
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
		env, status, err := p.doPost(ctx, "/dns/retrieve/"+url.PathEscape(cand), nil)
		if err == nil {
			p.mu.Lock()
			if p.domainCache == nil {
				p.domainCache = make(map[string]string)
			}
			p.domainCache[clean] = cand
			p.mu.Unlock()
			return cand, nil
		}
		if isPorkbunAuthFailure(status, env) {
			return "", err
		}
		if status == http.StatusNotFound || status == http.StatusBadRequest || (status >= 200 && status < 300 && strings.EqualFold(env.Status, "ERROR")) {
			continue
		}
		return "", err
	}
	return "", fmt.Errorf("porkbun: no managed domain found for %s", clean)
}

// Present creates a single TXT record with Porkbun's minimum 600s TTL and returns
// only the ID created by this call ("pb:<domain>|<id>").
func (p *PorkbunProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	domain, err := p.resolveDomain(ctx, fqdn)
	if err != nil {
		return "", err
	}
	sub, err := relativeRecordName("porkbun", fqdn, domain, "")
	if err != nil {
		return "", err
	}
	env, _, err := p.doPost(ctx, "/dns/create/"+url.PathEscape(domain), map[string]string{
		"name":    sub,
		"type":    "TXT",
		"content": value,
		"ttl":     "600",
	})
	if err != nil {
		return "", err
	}
	id := parseNumericOrStringID(env.ID)
	if id == "" || strings.ContainsAny(id, "|/\\") {
		return "", errors.New("porkbun create TXT record returned empty or invalid record ID")
	}
	return "pb:" + domain + "|" + id, nil
}

// Cleanup deletes only the specific record identified by recordID ("pb:<domain>|<id>").
// When recordID is empty (crash recovery), it retrieves records and deletes only exact
// TXT name+content matches. HTTP 404 is treated as already cleaned.
func (p *PorkbunProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	if recordID != "" {
		domain, id, err := parseOwnedRecordID("pb:", recordID)
		if err != nil {
			return fmt.Errorf("porkbun: %w", err)
		}
		return p.deleteRecord(ctx, domain, id)
	}

	cleanFQDN := trimTrailingDot(strings.ToLower(fqdn))
	domain, err := p.resolveDomain(ctx, cleanFQDN)
	if err != nil {
		return err
	}
	sub, err := relativeRecordName("porkbun", cleanFQDN, domain, "")
	if err != nil {
		return err
	}
	env, _, err := p.doPost(ctx, "/dns/retrieve/"+url.PathEscape(domain), nil)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range env.Records {
		if !strings.EqualFold(r.Type, "TXT") || r.Content != value {
			continue
		}
		rName := trimTrailingDot(strings.ToLower(r.Name))
		matches := rName == cleanFQDN || (sub != "" && rName == sub) || (sub == "" && (rName == domain || rName == ""))
		if !matches {
			continue
		}
		id := parseNumericOrStringID(r.ID)
		if id == "" || strings.ContainsAny(id, "|/\\") {
			continue
		}
		if derr := p.deleteRecord(ctx, domain, id); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (p *PorkbunProvider) deleteRecord(ctx context.Context, domain, id string) error {
	_, status, err := p.doPost(ctx, "/dns/delete/"+url.PathEscape(domain)+"/"+url.PathEscape(id), nil)
	if err != nil {
		if status == http.StatusNotFound {
			return nil
		}
		return err
	}
	return nil
}

// TestCredentials verifies both Porkbun API key and secret key via POST /ping.
func (p *PorkbunProvider) TestCredentials(ctx context.Context) error {
	_, _, err := p.doPost(ctx, "/ping", nil)
	return err
}
