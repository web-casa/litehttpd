package alerts

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

func TestVaultIsolationAndRedaction(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	v := NewVault(st)
	botToken := "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcd"

	ch, err := v.Create(ChannelInput{
		Name: "Ops Telegram",
		Type: ChannelTypeTelegram,
		Telegram: &TelegramConfig{
			BotToken: botToken,
			ChatID:   "-100999888",
		},
	})
	if err != nil {
		t.Fatalf("Create telegram failed: %v", err)
	}
	if strings.Contains(ch.MaskedSummary, botToken) {
		t.Fatalf("bot token leaked in view: %+v", ch)
	}

	// Verify independent alerts.key exists and secrets.key does NOT exist.
	if _, serr := os.Stat(st.Path(alertsKeyFile)); serr != nil {
		t.Fatalf("expected isolated %s: %v", alertsKeyFile, serr)
	}
	if _, serr := os.Stat(st.Path("secrets.key")); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("alerts vault must not touch secrets.key, got err=%v", serr)
	}

	// Rotate alerts.key independently and verify decryption still works.
	if rerr := v.RotateKey(); rerr != nil {
		t.Fatalf("RotateKey failed: %v", rerr)
	}
	list, err := v.List()
	if err != nil || len(list) != 1 || list[0].ID != ch.ID {
		t.Fatalf("List after rotate failed: %+v err=%v", list, err)
	}

	// Missing alerts.key while alerts.enc.json exists must fail closed (never regenerate!).
	if rerr := os.Remove(st.Path(alertsKeyFile)); rerr != nil {
		t.Fatal(rerr)
	}
	if _, lerr := v.List(); !errors.Is(lerr, ErrVaultKeyMissing) {
		t.Fatalf("expected ErrVaultKeyMissing on List, got %v", lerr)
	}
	if _, cerr := v.Create(ChannelInput{Name: "x", Type: ChannelTypeSlack, Slack: &SlackConfig{WebhookURL: "https://hooks.slack.com/services/T0/B0/XYZ"}}); !errors.Is(cerr, ErrVaultKeyMissing) {
		t.Fatalf("expected ErrVaultKeyMissing on Create, got %v", cerr)
	}
	if _, serr := os.Stat(st.Path(alertsKeyFile)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("fail-closed must not recreate alerts.key")
	}

	// Slack/Discord must reject plaintext http and loopback URLs.
	v2 := NewVault(mustNewStore(t))
	if _, serr := v2.Create(ChannelInput{Name: "s", Type: ChannelTypeSlack, Slack: &SlackConfig{WebhookURL: "http://hooks.slack.com/a"}}); serr == nil {
		t.Fatal("expected http slack URL rejected")
	}
	if _, derr := v2.Create(ChannelInput{Name: "d", Type: ChannelTypeDiscord, Discord: &DiscordConfig{WebhookURL: "https://127.0.0.1/api/webhooks/1/2"}}); derr == nil {
		t.Fatal("expected loopback discord URL rejected")
	}
	if _, werr := v2.Create(ChannelInput{Name: "w", Type: ChannelTypeWebhook, Webhook: &WebhookConfig{URL: "http://127.0.0.1:9999/hook?token=secret"}}); werr == nil {
		t.Fatal("expected loopback webhook without allow_loopback rejected")
	}
	allow := true
	wv, err := v2.Create(ChannelInput{
		Name: "local",
		Type: ChannelTypeWebhook,
		Webhook: &WebhookConfig{
			URL:           "http://127.0.0.1:9999/hook?token=topsecret",
			AllowLoopback: &allow,
			HMACSecret:    "my-hmac-key",
		},
	})
	if err != nil {
		t.Fatalf("expected allow_loopback webhook accepted: %v", err)
	}
	if strings.Contains(wv.MaskedSummary, "topsecret") || strings.Contains(wv.MaskedSummary, "hook") || strings.Contains(wv.MaskedSummary, "my-hmac-key") {
		t.Fatalf("webhook secret/query/path leaked in view: %+v", wv)
	}
}

func mustNewStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestWebhookHMACAndTelegramZeroTokenLeak(t *testing.T) {
	// Webhook HMAC-SHA256 verification.
	var gotBody []byte
	var gotTS, gotNonce, gotSig string
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTS = r.Header.Get("X-LiteHTTPD-Timestamp")
		gotNonce = r.Header.Get("X-LiteHTTPD-Nonce")
		gotSig = r.Header.Get("X-LiteHTTPD-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	allow := true
	secretKey := "super-secret-hmac-key"
	sender := &Sender{
		Now:     func() time.Time { return time.Unix(1700000000, 0).UTC() },
		NonceFn: func() string { return "0123456789abcdef" },
	}
	msg := AlertMessage{EventID: "evt_1", Rule: RuleUpstreamDown, Severity: "critical", Status: "firing", Target: "app/b1", Summary: "down", Timestamp: "2026-12-20T00:00:00Z"}
	if err := sender.sendWebhook(context.Background(), WebhookConfig{URL: hookSrv.URL + "/notify", AllowLoopback: &allow, HMACSecret: secretKey}, msg); err != nil {
		t.Fatalf("sendWebhook failed: %v", err)
	}
	mac := hmac.New(sha256.New, []byte(secretKey))
	_, _ = mac.Write([]byte(gotTS + "." + gotNonce + "." + string(gotBody)))
	wantSig := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if gotTS != "1700000000" || gotNonce != "0123456789abcdef" || gotSig != wantSig {
		t.Fatalf("signature mismatch: ts=%q nonce=%q sig=%q want=%q", gotTS, gotNonce, gotSig, wantSig)
	}

	// Telegram MUST NEVER leak bot token in ANY failure mode.
	tok := "987654321:SECRET_BOT_TOKEN_DO_NOT_LEAK_12345"
	modes := []struct {
		name    string
		handler http.HandlerFunc
		client  *http.Client
	}{
		{"http-401", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(tok))
		}, nil},
		{"http-500", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, nil},
		{"redirect", func(w http.ResponseWriter, _ *http.Request) {
			http.Redirect(w, &http.Request{}, "https://evil.example/"+tok, http.StatusFound)
		}, nil},
		{"bad-json", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("not-json-" + tok))
		}, nil},
		{"ok-false", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"ok":false,"description":"%s"}`, tok)
		}, nil},
		{"net-error", nil, &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("dial failed for %s", r.URL.String())
		})}},
	}
	for _, tc := range modes {
		var srv *httptest.Server
		base := "https://api.telegram.org"
		cli := tc.client
		if tc.handler != nil {
			srv = httptest.NewServer(tc.handler)
			base = srv.URL
			cli = srv.Client()
		}
		s := &Sender{HTTPClient: cli, telegramBaseURL: base}
		err := s.sendTelegram(context.Background(), TelegramConfig{BotToken: tok, ChatID: "123"}, msg)
		if srv != nil {
			srv.Close()
		}
		if err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
		if strings.Contains(err.Error(), tok) || strings.Contains(err.Error(), "/bot") || errors.Unwrap(err) != nil {
			t.Fatalf("%s: telegram error leaked details or wrapped raw error: %q unwrap=%v", tc.name, err.Error(), errors.Unwrap(err))
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func makeTestSMTPCert(t *testing.T, dnsName string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pool
}

func startFakeSMTP(t *testing.T, mode string, serverCert tls.Certificate) (addr string, authSawPlain *atomic.Bool, sniGot *atomic.Value, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	authSawPlain = &atomic.Bool{}
	sniGot = &atomic.Value{}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniGot.Store(hello.ServerName)
			return nil, nil
		},
	}
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		isTLS := false
		if mode == "implicit" {
			tConn := tls.Server(conn, tlsCfg)
			if herr := tConn.Handshake(); herr != nil {
				return
			}
			conn = tConn
			isTLS = true
		}
		br := bufio.NewReader(conn)
		writeLine := func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }
		writeLine("220 smtp.test ESMTP")
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			upper := strings.ToUpper(cmd)
			switch {
			case strings.HasPrefix(upper, "EHLO "):
				writeLine("250-smtp.test")
				if mode == "starttls" && !isTLS {
					writeLine("250-STARTTLS")
				}
				if isTLS || mode == "no-starttls" {
					writeLine("250-AUTH PLAIN")
				}
				writeLine("250 OK")
			case upper == "STARTTLS" && mode == "starttls":
				writeLine("220 Ready to start TLS")
				tConn := tls.Server(conn, tlsCfg)
				if herr := tConn.Handshake(); herr != nil {
					return
				}
				conn = tConn
				br = bufio.NewReader(conn)
				isTLS = true
			case strings.HasPrefix(upper, "AUTH "):
				if !isTLS {
					authSawPlain.Store(true)
				}
				writeLine("235 2.7.0 Authentication successful")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				writeLine("250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				writeLine("250 OK")
			case upper == "DATA":
				writeLine("354 End data with <CR><LF>.<CR><LF>")
				for {
					dl, derr := br.ReadString('\n')
					if derr != nil || strings.TrimRight(dl, "\r\n") == "." {
						break
					}
				}
				writeLine("250 Queued")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("502 Unsupported")
			}
		}
	}()
	return ln.Addr().String(), authSawPlain, sniGot, func() { _ = ln.Close() }
}

func TestSMTPTLSEnforcementAndDowngradeRefusal(t *testing.T) {
	const host = "smtp.example.test"
	cert, pool := makeTestSMTPCert(t, host)
	msg := AlertMessage{EventID: "e1", Rule: RuleOLSUnhealthy, Severity: "critical", Status: "firing", Target: "ols", Summary: "down", Timestamp: "2026-12-20T00:00:00Z"}

	// 1. Implicit TLS (465) verifies ServerName == host and completes Auth over TLS.
	addr1, plain1, sni1, done1 := startFakeSMTP(t, "implicit", cert)
	defer done1()
	s1 := &Sender{
		SMTPDialFn: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr1)
		},
		SMTPTLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	if err := s1.sendSMTP(context.Background(), SMTPConfig{
		Host: host, Port: 465, TLSMode: "implicit", Username: "u", Password: "p", From: "a@example.test", To: []string{"b@example.test"},
	}, msg); err != nil {
		t.Fatalf("implicit TLS SMTP failed: %v", err)
	}
	if plain1.Load() {
		t.Fatal("AUTH sent in plaintext on implicit TLS")
	}
	if got, _ := sni1.Load().(string); got != host {
		t.Fatalf("expected TLS SNI %q, got %q", host, got)
	}

	// 2. STARTTLS (587) upgrades, re-sends EHLO, verifies SNI, then sends AUTH.
	addr2, plain2, sni2, done2 := startFakeSMTP(t, "starttls", cert)
	defer done2()
	s2 := &Sender{
		SMTPDialFn: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr2)
		},
		SMTPTLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	if err := s2.sendSMTP(context.Background(), SMTPConfig{
		Host: host, Port: 587, TLSMode: "starttls", Username: "u", Password: "p", From: "a@example.test", To: []string{"b@example.test"},
	}, msg); err != nil {
		t.Fatalf("STARTTLS SMTP failed: %v", err)
	}
	if plain2.Load() {
		t.Fatal("AUTH sent in plaintext on STARTTLS")
	}
	if got, _ := sni2.Load().(string); got != host {
		t.Fatalf("expected TLS SNI %q, got %q", host, got)
	}

	// 3. Server without STARTTLS must refuse plaintext downgrade and NEVER send AUTH!
	addr3, plain3, _, done3 := startFakeSMTP(t, "no-starttls", cert)
	defer done3()
	s3 := &Sender{
		SMTPDialFn: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr3)
		},
		SMTPTLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
	}
	err := s3.sendSMTP(context.Background(), SMTPConfig{
		Host: host, Port: 587, TLSMode: "starttls", Username: "u", Password: "secret-smtp-password", From: "a@example.test", To: []string{"b@example.test"},
	}, msg)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "starttls") {
		t.Fatalf("expected STARTTLS refusal error, got %v", err)
	}
	if plain3.Load() {
		t.Fatal("AUTH must never be sent without verified TLS")
	}
}

func TestEngineRulesCooldownRecoveryQueueCapAndHistory(t *testing.T) {
	st := mustNewStore(t)
	vault := NewVault(st)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	allow := true
	ch, err := vault.Create(ChannelInput{
		Name:    "Primary Webhook",
		Type:    ChannelTypeWebhook,
		Webhook: &WebhookConfig{URL: srv.URL, AllowLoopback: &allow},
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Unix(1700000000, 0).UTC()
	engine := NewEngine(st, vault, nil)
	engine.nowFn = func() time.Time { return now }

	// ExtApp WaitQ requires >= 3 consecutive samples above threshold (5).
	if engine.EvaluateExtAppWaitQ("lsphp82", 8) {
		t.Fatal("sample 1 must not fire extapp_waitq")
	}
	if engine.EvaluateExtAppWaitQ("lsphp82", 9) {
		t.Fatal("sample 2 must not fire extapp_waitq")
	}
	if !engine.EvaluateExtAppWaitQ("lsphp82", 10) {
		t.Fatal("sample 3 must fire extapp_waitq")
	}
	// Cooldown suppresses duplicate firing.
	if engine.EvaluateExtAppWaitQ("lsphp82", 12) {
		t.Fatal("cooldown should suppress duplicate extapp_waitq")
	}
	// Recovery emits resolved.
	if !engine.EvaluateExtAppWaitQ("lsphp82", 1) {
		t.Fatal("expected resolved notification on recovery")
	}
	// Subsequent resolved is ignored.
	if engine.EvaluateExtAppWaitQ("lsphp82", 0) {
		t.Fatal("duplicate resolved should be suppressed")
	}

	// Start async delivery loop and wait for those 2 events.
	ctx, cancel := context.WithCancel(context.Background())
	done := engine.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 webhook deliveries (firing + resolved), got %d", hits.Load())
	}

	// Synchronous test channel.
	if err := engine.TestChannel(ctx, ch.ID); err != nil {
		t.Fatalf("TestChannel failed: %v", err)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Engine.Start did not exit after cancel")
	}

	// Queue overflow drops without blocking when worker is stopped.
	for i := 0; i < QueueCapacity+5; i++ {
		engine.Trigger(AlertEvent{
			Rule:     RuleUpstreamDown,
			Severity: "critical",
			Status:   "firing",
			Target:   fmt.Sprintf("site-%d/b1", i),
			Summary:  "down",
		})
	}
	stats := engine.Stats()
	if stats.DroppedTotal != 5 || stats.SentTotal != 3 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// History cap at 200 entries.
	for i := 0; i < 210; i++ {
		engine.appendHistory(HistoryEntry{ID: fmt.Sprintf("ah_%d", i), Rule: RuleCertExpiring})
	}
	if len(engine.History(0)) != MaxHistoryEntries {
		t.Fatalf("expected history capped at %d, got %d", MaxHistoryEntries, len(engine.History(0)))
	}

	// Persist and reload rules.
	rules := engine.Rules()
	rules[0].Threshold = 21
	if err := engine.UpdateRules(rules); err != nil {
		t.Fatalf("UpdateRules failed: %v", err)
	}
	reloaded := NewEngine(st, vault, nil)
	if reloaded.Rules()[0].Threshold != 21 {
		t.Fatalf("expected persisted threshold 21, got %v", reloaded.Rules()[0].Threshold)
	}
}

func TestEngineQueueFullPreservesRetryAndRecovery(t *testing.T) {
	st := mustNewStore(t)
	now := time.Unix(1700000000, 0).UTC()
	engine := NewEngine(st, nil, nil)
	engine.nowFn = func() time.Time { return now }

	// Fire target-a once while queue has room -> enters firing state.
	if !engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "critical", Status: "firing", Target: "a/1", Summary: "down"}) {
		t.Fatal("expected initial firing event enqueued")
	}

	// Fill the rest of the queue completely.
	for i := 0; i < QueueCapacity-1; i++ {
		if !engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "critical", Status: "firing", Target: fmt.Sprintf("fill/%d", i), Summary: "down"}) {
			t.Fatalf("expected fill event %d enqueued", i)
		}
	}

	// Firing a new target while queue is full must fail without entering cooldown.
	if engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "critical", Status: "firing", Target: "b/1", Summary: "down"}) {
		t.Fatal("expected firing event dropped when queue full")
	}
	// Resolving target-a while queue is full must fail without clearing firing state.
	if engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "info", Status: "resolved", Target: "a/1", Summary: "ok"}) {
		t.Fatal("expected resolved event dropped when queue full")
	}

	// Drain queue; both b/1 firing retry AND a/1 recovery MUST succeed immediately (even inside cooldown).
	for i := 0; i < QueueCapacity; i++ {
		<-engine.queue
	}
	if !engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "critical", Status: "firing", Target: "b/1", Summary: "retry"}) {
		t.Fatal("expected b/1 retry after queue drain (no cooldown suppression)")
	}
	if !engine.Trigger(AlertEvent{Rule: RuleUpstreamDown, Severity: "info", Status: "resolved", Target: "a/1", Summary: "recovered"}) {
		t.Fatal("expected a/1 resolved notification after queue drain")
	}
}
