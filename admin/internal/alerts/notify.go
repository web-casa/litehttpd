package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
)

const (
	// DeliveryTimeout bounds every outbound alert delivery attempt.
	DeliveryTimeout    = 8 * time.Second
	maxNotifyRespBytes = 64 * 1024
	maxDiscordChars    = 1900
	defaultTelegramAPI = "https://api.telegram.org"
)

// AlertMessage is the structured notification payload delivered to channels.
type AlertMessage struct {
	EventID   string `json:"event_id"`
	Rule      string `json:"rule"`
	Severity  string `json:"severity"` // "info" | "warning" | "critical"
	Status    string `json:"status"`   // "firing" | "resolved" | "test"
	Target    string `json:"target,omitempty"`
	Summary   string `json:"summary"`
	Timestamp string `json:"timestamp"`
}

// Sender dispatches AlertMessage values across webhook, telegram, slack, discord,
// and TLS-enforced SMTP channels using pure stdlib transports and netguard policies.
type Sender struct {
	HTTPClient      *http.Client // optional test override; nil uses netguard.NewHTTPClient
	SMTPDialFn      func(ctx context.Context, network, addr string) (net.Conn, error)
	SMTPTLSConfig   *tls.Config // optional test override (never weakens ServerName/MinVersion when nil)
	Now             func() time.Time
	NonceFn         func() string
	telegramBaseURL string // empty -> fixed https://api.telegram.org
}

func (s *Sender) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Sender) nonce() string {
	if s != nil && s.NonceFn != nil {
		return s.NonceFn()
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", s.now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (s *Sender) httpClient(policy netguard.Policy) *http.Client {
	if s != nil && s.HTTPClient != nil {
		return s.HTTPClient
	}
	return netguard.NewHTTPClient(policy, DeliveryTimeout, nil)
}

func (s *Sender) send(ctx context.Context, ch resolvedChannel, msg AlertMessage) error {
	ctx, cancel := context.WithTimeout(ctx, DeliveryTimeout)
	defer cancel()

	switch ch.Type {
	case ChannelTypeWebhook:
		if ch.Payload.Webhook == nil {
			return errors.New("webhook config missing")
		}
		return s.sendWebhook(ctx, *ch.Payload.Webhook, msg)
	case ChannelTypeTelegram:
		if ch.Payload.Telegram == nil {
			return errors.New("telegram config missing")
		}
		return s.sendTelegram(ctx, *ch.Payload.Telegram, msg)
	case ChannelTypeSlack:
		if ch.Payload.Slack == nil {
			return errors.New("slack config missing")
		}
		return s.sendSimpleWebhook(ctx, ChannelTypeSlack, ch.Payload.Slack.WebhookURL, map[string]string{
			"text": formatPlainAlertText(msg),
		})
	case ChannelTypeDiscord:
		if ch.Payload.Discord == nil {
			return errors.New("discord config missing")
		}
		text := formatPlainAlertText(msg)
		if len(text) > maxDiscordChars {
			text = text[:maxDiscordChars]
		}
		return s.sendSimpleWebhook(ctx, ChannelTypeDiscord, ch.Payload.Discord.WebhookURL, map[string]string{
			"content": text,
		})
	case ChannelTypeSMTP:
		if ch.Payload.SMTP == nil {
			return errors.New("smtp config missing")
		}
		return s.sendSMTP(ctx, *ch.Payload.SMTP, msg)
	default:
		return fmt.Errorf("unsupported channel type %q", ch.Type)
	}
}

func signAlertWebhook(key, ts, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(key))
	//archcheck:ignore-err hash.Hash.Write never returns an error
	_, _ = mac.Write([]byte(ts)) //nolint:errcheck // hash.Write never errors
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

func (s *Sender) sendWebhook(ctx context.Context, cfg WebhookConfig, msg AlertMessage) error {
	allowLoopback := boolVal(cfg.AllowLoopback)
	policy := netguard.PolicyPublicOnly
	if allowLoopback {
		policy = netguard.PolicyPublicOrLoopback
	}
	if _, err := netguard.ValidateHTTPURL(cfg.URL, policy, allowLoopback); err != nil {
		return errors.New("webhook delivery failed: target URL rejected by policy")
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return errors.New("webhook delivery failed: marshal error")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("webhook delivery failed: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if cfg.HMACSecret != "" {
		ts := strconv.FormatInt(s.now().Unix(), 10)
		nonce := s.nonce()
		req.Header.Set("X-LiteHTTPD-Timestamp", ts)
		req.Header.Set("X-LiteHTTPD-Nonce", nonce)
		req.Header.Set("X-LiteHTTPD-Signature", signAlertWebhook(cfg.HMACSecret, ts, nonce, body))
	}
	return doRedactedJSONPost(s.httpClient(policy), req, "webhook")
}

func (s *Sender) sendSimpleWebhook(ctx context.Context, label, endpoint string, payload any) error {
	if _, err := netguard.ValidateHTTPURL(endpoint, netguard.PolicyPublicOnly, false); err != nil {
		return fmt.Errorf("%s delivery failed: target URL rejected by policy", label)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%s delivery failed: marshal error", label)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s delivery failed: invalid request", label)
	}
	req.Header.Set("Content-Type", "application/json")
	return doRedactedJSONPost(s.httpClient(netguard.PolicyPublicOnly), req, label)
}

func doRedactedJSONPost(client *http.Client, req *http.Request, label string) error {
	resp, err := client.Do(req)
	if err != nil {
		return fixedHTTPError(label, err)
	}
	defer func() { _ = resp.Body.Close() }()                                  //nolint:errcheck // best-effort close
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxNotifyRespBytes)) //nolint:errcheck // best-effort response drain
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%s delivery failed: redirect rejected", label)
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return fmt.Errorf("%s delivery failed: http 4xx", label)
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("%s delivery failed: http 5xx", label)
	}
	if resp.StatusCode < 200 {
		return fmt.Errorf("%s delivery failed: unexpected status", label)
	}
	return nil
}

// sendTelegram always targets https://api.telegram.org and maps EVERY error into
// a fixed redacted category with no URL, path, token, or wrapped underlying error.
func (s *Sender) sendTelegram(ctx context.Context, cfg TelegramConfig, msg AlertMessage) error {
	base := defaultTelegramAPI
	if s != nil && s.telegramBaseURL != "" {
		base = strings.TrimRight(s.telegramBaseURL, "/")
	}
	endpoint := base + "/bot" + cfg.BotToken + "/sendMessage"
	payload := map[string]string{
		"chat_id": cfg.ChatID,
		"text":    formatPlainAlertText(msg),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("telegram delivery failed: marshal error")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("telegram delivery failed: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.httpClient(netguard.PolicyPublicOnly).Do(req)
	if err != nil {
		return fixedHTTPError("telegram", err)
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort close

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxNotifyRespBytes))
	if err != nil {
		return errors.New("telegram delivery failed: read error")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return errors.New("telegram delivery failed: redirect rejected")
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return errors.New("telegram delivery failed: http 4xx")
	}
	if resp.StatusCode >= 500 {
		return errors.New("telegram delivery failed: http 5xx")
	}
	if resp.StatusCode < 200 {
		return errors.New("telegram delivery failed: unexpected status")
	}
	var tgResp struct {
		OK bool `json:"ok"`
	}
	if uerr := json.Unmarshal(raw, &tgResp); uerr != nil {
		return errors.New("telegram delivery failed: invalid response")
	}
	if !tgResp.OK {
		return errors.New("telegram delivery failed: api rejected")
	}
	return nil
}

// fixedHTTPError intentionally drops the original error (and any *url.Error path/query)
// so secrets in URL paths (e.g. Telegram bot tokens, Slack/Discord webhook URLs) can
// never leak into logs, API responses, or delivery history.
func fixedHTTPError(label string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s delivery failed: timeout", label)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("%s delivery failed: timeout", label)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		msg := strings.ToLower(ue.Err.Error())
		switch {
		case strings.Contains(msg, "blocked"):
			return fmt.Errorf("%s delivery failed: destination blocked by policy", label)
		case strings.Contains(msg, "tls") || strings.Contains(msg, "x509") || strings.Contains(msg, "certificate"):
			return fmt.Errorf("%s delivery failed: tls error", label)
		}
	}
	return fmt.Errorf("%s delivery failed: network error", label)
}

func (s *Sender) sendSMTP(ctx context.Context, cfg SMTPConfig, msg AlertMessage) error {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(DeliveryTimeout)
	}
	dialFn := netguard.SafeDialContext(&net.Dialer{Timeout: DeliveryTimeout}, netguard.PolicyPublicOnly)
	if s != nil && s.SMTPDialFn != nil {
		dialFn = s.SMTPDialFn
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return sanitizeSMTPErr("connect", err, cfg.Password)
	}
	if derr := rawConn.SetDeadline(deadline); derr != nil {
		_ = rawConn.Close() //nolint:errcheck // best-effort close
		return errors.New("smtp delivery failed: deadline error")
	}

	tlsCfg := &tls.Config{
		ServerName: cfg.Host,
		MinVersion: tls.VersionTLS12,
	}
	if s != nil && s.SMTPTLSConfig != nil {
		tlsCfg = s.SMTPTLSConfig.Clone()
		tlsCfg.ServerName = cfg.Host
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		// Never allow InsecureSkipVerify even if passed by caller.
		tlsCfg.InsecureSkipVerify = false
	}

	client, tlsVerified, err := establishSMTPClient(ctx, rawConn, cfg, tlsCfg)
	if err != nil {
		_ = rawConn.Close() //nolint:errcheck // best-effort close
		return sanitizeSMTPErr("tls", err, cfg.Password)
	}
	defer func() { _ = client.Close() }() //nolint:errcheck // best-effort close

	if cfg.Username != "" {
		if !tlsVerified {
			return errors.New("smtp delivery failed: refusing authentication without verified TLS")
		}
		state, ok := client.TLSConnectionState()
		if !ok || !state.HandshakeComplete {
			return errors.New("smtp delivery failed: TLS handshake incomplete before authentication")
		}
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return sanitizeSMTPErr("auth", err, cfg.Password)
		}
	}

	return transmitSMTPMessage(client, cfg, msg, s.now())
}

func establishSMTPClient(ctx context.Context, rawConn net.Conn, cfg SMTPConfig, tlsCfg *tls.Config) (client *smtp.Client, tlsVerified bool, err error) {
	if cfg.TLSMode == "implicit" || cfg.Port == smtpImplicitTLS {
		tlsConn := tls.Client(rawConn, tlsCfg)
		if herr := tlsConn.HandshakeContext(ctx); herr != nil {
			return nil, false, herr
		}
		if !tlsConn.ConnectionState().HandshakeComplete {
			return nil, false, errors.New("implicit TLS handshake incomplete")
		}
		c, cerr := smtp.NewClient(tlsConn, cfg.Host)
		if cerr != nil {
			return nil, false, cerr
		}
		if herr := c.Hello("litehttpd.local"); herr != nil {
			_ = c.Close() //nolint:errcheck // best-effort close
			return nil, false, herr
		}
		return c, true, nil
	}

	c, err := smtp.NewClient(rawConn, cfg.Host)
	if err != nil {
		return nil, false, err
	}
	if herr := c.Hello("litehttpd.local"); herr != nil {
		_ = c.Close() //nolint:errcheck // best-effort close
		return nil, false, herr
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		_ = c.Close() //nolint:errcheck // best-effort close
		return nil, false, errors.New("server does not advertise STARTTLS; refusing plaintext downgrade")
	}
	// net/smtp.Client.StartTLS upgrades the socket and automatically re-sends EHLO over TLS.
	if serr := c.StartTLS(tlsCfg); serr != nil {
		_ = c.Close() //nolint:errcheck // best-effort close
		return nil, false, serr
	}
	state, ok := c.TLSConnectionState()
	if !ok || !state.HandshakeComplete {
		_ = c.Close() //nolint:errcheck // best-effort close
		return nil, false, errors.New("STARTTLS handshake incomplete")
	}
	return c, true, nil
}

func transmitSMTPMessage(client *smtp.Client, cfg SMTPConfig, msg AlertMessage, now time.Time) error {
	if err := client.Mail(cfg.From); err != nil {
		return sanitizeSMTPErr("mail-from", err, cfg.Password)
	}
	for _, rcpt := range cfg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return sanitizeSMTPErr("rcpt-to", err, cfg.Password)
		}
	}
	wc, err := client.Data()
	if err != nil {
		return sanitizeSMTPErr("data", err, cfg.Password)
	}
	rawMsg := formatSMTPMessage(cfg.From, cfg.To, msg, now)
	if _, err := io.WriteString(wc, rawMsg); err != nil {
		_ = wc.Close() //nolint:errcheck // best-effort close
		return sanitizeSMTPErr("write", err, cfg.Password)
	}
	if err := wc.Close(); err != nil {
		return sanitizeSMTPErr("commit", err, cfg.Password)
	}
	_ = client.Quit() //nolint:errcheck // message already accepted
	return nil
}

func sanitizeSMTPErr(stage string, err error, pass string) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("smtp %s failed: timeout", stage)
	}
	msg := err.Error()
	if pass != "" {
		msg = strings.ReplaceAll(msg, pass, "[REDACTED]")
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return fmt.Errorf("smtp %s failed: %s", stage, msg)
}

func formatPlainAlertText(msg AlertMessage) string {
	var b strings.Builder
	b.WriteString("[LiteHTTPD] ")
	b.WriteString(strings.ToUpper(msg.Severity))
	b.WriteString(" (")
	b.WriteString(msg.Status)
	b.WriteString(") ")
	b.WriteString(msg.Rule)
	if msg.Target != "" {
		b.WriteString(" · ")
		b.WriteString(msg.Target)
	}
	b.WriteByte('\n')
	b.WriteString(msg.Summary)
	if msg.Timestamp != "" {
		b.WriteByte('\n')
		b.WriteString(msg.Timestamp)
	}
	return b.String()
}

func stripCRLF(s string) string {
	r := strings.NewReplacer("\r", " ", "\n", " ", "\x00", "")
	return r.Replace(s)
}

func formatSMTPMessage(from string, to []string, msg AlertMessage, now time.Time) string {
	subj := stripCRLF(fmt.Sprintf("[LiteHTTPD][%s][%s] %s", strings.ToUpper(msg.Severity), msg.Status, msg.Rule))
	if msg.Target != "" {
		subj += " (" + stripCRLF(msg.Target) + ")"
	}
	body := formatPlainAlertText(msg)
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(stripCRLF(from))
	b.WriteString("\r\nTo: ")
	b.WriteString(stripCRLF(strings.Join(to, ", ")))
	b.WriteString("\r\nSubject: ")
	b.WriteString(subj)
	b.WriteString("\r\nDate: ")
	b.WriteString(now.UTC().Format(time.RFC1123Z))
	b.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.String()
}
