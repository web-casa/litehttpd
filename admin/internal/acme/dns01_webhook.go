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
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const webhookMaxRespBytes = 64 * 1024

// WebhookProvider implements DNS-01 using a signed JSON POST webhook.
//
// Signing protocol when HMAC key is configured:
//   - X-LiteHTTPD-Timestamp: <unix_seconds>
//   - X-LiteHTTPD-Nonce: <16 lowercase hex>
//   - X-LiteHTTPD-Signature: v1=<hex(hmac_sha256(key, ts + "." + nonce + "." + raw_body))>
type WebhookProvider struct {
	endpointURL   string
	allowLoopback bool
	bearerToken   string
	hmacKey       string
	HTTPClient    *http.Client // optional override for tests; nil uses netguard policy client
	Now           func() time.Time
	NonceFn       func() string
}

// NewWebhookProvider constructs a generic DNS-01 webhook provider.
func NewWebhookProvider(endpointURL string, allowLoopback bool, bearerToken, hmacKey string) *WebhookProvider {
	return &WebhookProvider{
		endpointURL:   strings.TrimSpace(endpointURL),
		allowLoopback: allowLoopback,
		bearerToken:   strings.TrimSpace(bearerToken),
		hmacKey:       strings.TrimSpace(hmacKey),
	}
}

// Type returns ProviderTypeWebhook.
func (p *WebhookProvider) Type() string { return ProviderTypeWebhook }

func (p *WebhookProvider) policy() netguard.Policy {
	if p.allowLoopback {
		return netguard.PolicyPublicOrLoopback
	}
	return netguard.PolicyPublicOnly
}

func (p *WebhookProvider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return netguard.NewHTTPClient(p.policy(), 15*time.Second, nil)
}

func (p *WebhookProvider) now() time.Time {
	if p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *WebhookProvider) nonce() string {
	if p.NonceFn != nil {
		return p.NonceFn()
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

type webhookPayload struct {
	Action   string `json:"action"`
	FQDN     string `json:"fqdn,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Value    string `json:"value,omitempty"`
	RecordID string `json:"record_id,omitempty"`
}

type webhookResponse struct {
	RecordID string `json:"record_id,omitempty"`
}

func signWebhookPayload(key, timestamp, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte(timestamp)) //nolint:errcheck // hash.Write never errors
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte{'.'}) //nolint:errcheck // hash.Write never errors
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte(nonce)) //nolint:errcheck // hash.Write never errors
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte{'.'}) //nolint:errcheck // hash.Write never errors
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write(body) //nolint:errcheck // hash.Write never errors
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func (p *WebhookProvider) scrubMessage(msg string) string {
	clean := strings.TrimSpace(msg)
	if p.bearerToken != "" {
		clean = strings.ReplaceAll(clean, p.bearerToken, "[REDACTED]")
	}
	if p.hmacKey != "" {
		clean = strings.ReplaceAll(clean, p.hmacKey, "[REDACTED]")
	}
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

func (p *WebhookProvider) sanitizeNetErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		redactedURL := redactWebhookURL(ue.URL)
		inner := ue.Err
		innerMsg := inner.Error()
		if parsed, perr := url.Parse(strings.TrimSpace(ue.URL)); perr == nil {
			if parsed.User != nil {
				if u := parsed.User.String(); u != "" {
					innerMsg = strings.ReplaceAll(innerMsg, u, "[REDACTED]")
				}
			}
			if parsed.RawQuery != "" {
				innerMsg = strings.ReplaceAll(innerMsg, parsed.RawQuery, "[REDACTED]")
			}
			if parsed.Path != "" && parsed.Path != "/" {
				innerMsg = strings.ReplaceAll(innerMsg, parsed.Path, "/•••")
			}
		}
		innerMsg = p.scrubMessage(innerMsg)
		if innerMsg != inner.Error() {
			return &url.Error{Op: ue.Op, URL: redactedURL, Err: errors.New(innerMsg)}
		}
		return &url.Error{Op: ue.Op, URL: redactedURL, Err: inner}
	}
	return errors.New(p.scrubMessage(err.Error()))
}

func (p *WebhookProvider) doPost(ctx context.Context, payload webhookPayload) (webhookResponse, error) {
	if _, err := netguard.ValidateHTTPURL(p.endpointURL, p.policy(), p.allowLoopback); err != nil {
		return webhookResponse{}, fmt.Errorf("webhook URL rejected: %w", err)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return webhookResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpointURL, bytes.NewReader(body))
	if err != nil {
		return webhookResponse{}, fmt.Errorf("webhook %s request failed: %w", payload.Action, p.sanitizeNetErr(err))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if p.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.bearerToken)
	}
	if p.hmacKey != "" {
		ts := strconv.FormatInt(p.now().Unix(), 10)
		nonce := p.nonce()
		req.Header.Set("X-LiteHTTPD-Timestamp", ts)
		req.Header.Set("X-LiteHTTPD-Nonce", nonce)
		req.Header.Set("X-LiteHTTPD-Signature", signWebhookPayload(p.hmacKey, ts, nonce, body))
	}

	resp, err := p.httpClient().Do(req)
	if err != nil {
		return webhookResponse{}, fmt.Errorf("webhook %s request failed: %w", payload.Action, p.sanitizeNetErr(err))
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort response body close

	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, webhookMaxRespBytes))
	if rerr != nil {
		return webhookResponse{}, fmt.Errorf("webhook read response: %w", rerr)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return webhookResponse{}, fmt.Errorf("webhook %s rejected redirect HTTP %d", payload.Action, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return webhookResponse{}, fmt.Errorf("webhook %s returned HTTP %d", payload.Action, resp.StatusCode)
	}
	var out webhookResponse
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &out) //nolint:errcheck // optional record_id response envelope
	}
	return out, nil
}

// Present invokes the webhook with action "present" and returns any optional record_id.
func (p *WebhookProvider) Present(ctx context.Context, fqdn, value string) (string, error) {
	clean := trimTrailingDot(strings.ToLower(fqdn))
	res, err := p.doPost(ctx, webhookPayload{
		Action: "present",
		FQDN:   clean,
		Domain: baseDomainFromChallengeFQDN(clean),
		Value:  value,
	})
	if err != nil {
		return "", err
	}
	return res.RecordID, nil
}

// Cleanup invokes the webhook with action "cleanup".
func (p *WebhookProvider) Cleanup(ctx context.Context, fqdn, value, recordID string) error {
	clean := trimTrailingDot(strings.ToLower(fqdn))
	_, err := p.doPost(ctx, webhookPayload{
		Action:   "cleanup",
		FQDN:     clean,
		Domain:   baseDomainFromChallengeFQDN(clean),
		Value:    value,
		RecordID: recordID,
	})
	return err
}

// TestCredentials invokes the webhook with action "ping".
func (p *WebhookProvider) TestCredentials(ctx context.Context) error {
	_, err := p.doPost(ctx, webhookPayload{Action: "ping"})
	return err
}
