package netguard

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckIP(t *testing.T) {
	if err := CheckIP(netip.Addr{}, PolicyPublicOnly); err == nil {
		t.Fatal("expected invalid addr rejected")
	}
	if err := CheckIP(netip.MustParseAddr("93.184.216.34"), Policy(99)); err == nil {
		t.Fatal("expected unknown policy rejected")
	}

	publicBlocked := []string{
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.10",
		"::ffff:10.0.0.1",
		"fc00::1",
		"fd12:3456::1",
		"100.64.0.1",
		"100.127.255.254",
		"::ffff:100.64.0.1",
		"169.254.169.254",
		"169.254.0.1",
		"::ffff:169.254.169.254",
		"fe80::1",
		"fe80::1%eth0",
		"224.0.0.1",
		"239.255.255.250",
		"ff02::1",
		"ff0e::1",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"255.255.255.255",
		"192.0.2.1",
		"198.18.0.1",
		"198.19.255.254",
		"198.51.100.10",
		"203.0.113.5",
		"240.0.0.1",
		"2001:db8::1",
		"2001:db8::1%eth0",
	}
	for _, raw := range publicBlocked {
		ip := netip.MustParseAddr(raw)
		if err := CheckIP(ip, PolicyPublicOnly); err == nil {
			t.Errorf("PolicyPublicOnly: expected %s blocked", raw)
		}
	}

	publicAllowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
		"::ffff:93.184.216.34",
	}
	for _, raw := range publicAllowed {
		ip := netip.MustParseAddr(raw)
		if err := CheckIP(ip, PolicyPublicOnly); err != nil {
			t.Errorf("PolicyPublicOnly: expected %s allowed, got %v", raw, err)
		}
		if err := CheckIP(ip, PolicyPublicOrLoopback); err != nil {
			t.Errorf("PolicyPublicOrLoopback: expected %s allowed, got %v", raw, err)
		}
		if err := CheckIP(ip, PolicyUpstreamProbe); err != nil {
			t.Errorf("PolicyUpstreamProbe: expected %s allowed, got %v", raw, err)
		}
	}

	// Scoped zone on an otherwise global IP must be rejected for public policies.
	if err := CheckIP(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946%eth0"), PolicyPublicOnly); err == nil {
		t.Error("expected scoped public IPv6 blocked for PolicyPublicOnly")
	}

	// PolicyPublicOrLoopback allows loopback (incl. IPv4-mapped) but rejects private/metadata.
	for _, raw := range []string{"127.0.0.1", "127.0.0.42", "::1", "::ffff:127.0.0.1"} {
		if err := CheckIP(netip.MustParseAddr(raw), PolicyPublicOrLoopback); err != nil {
			t.Errorf("PolicyPublicOrLoopback: expected loopback %s allowed, got %v", raw, err)
		}
	}
	for _, raw := range []string{"10.0.0.5", "192.168.1.1", "169.254.169.254", "::ffff:169.254.169.254", "fd00:ec2::254", "100.64.0.1"} {
		if err := CheckIP(netip.MustParseAddr(raw), PolicyPublicOrLoopback); err == nil {
			t.Errorf("PolicyPublicOrLoopback: expected %s blocked", raw)
		}
	}

	// PolicyUpstreamProbe allows loopback and private, blocks unspecified/multicast/link-local/CGNAT/IMDS/special ranges.
	for _, raw := range []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.5.4", "192.168.1.10", "fc00::1", "fd12::1"} {
		if err := CheckIP(netip.MustParseAddr(raw), PolicyUpstreamProbe); err != nil {
			t.Errorf("PolicyUpstreamProbe: expected %s allowed, got %v", raw, err)
		}
	}
	for _, raw := range []string{
		"0.0.0.0",
		"0.0.0.1",
		"::",
		"100.64.0.1",
		"100.100.100.200",
		"::ffff:100.100.100.200",
		"168.63.129.16",
		"::ffff:168.63.129.16",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"192.0.0.1",
		"192.88.99.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"fe80::1",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"224.0.0.1",
		"ff02::1",
	} {
		if err := CheckIP(netip.MustParseAddr(raw), PolicyUpstreamProbe); err == nil {
			t.Errorf("PolicyUpstreamProbe: expected %s blocked", raw)
		}
	}
}

func TestValidateHTTPURL(t *testing.T) {
	if _, err := ValidateHTTPURL("https://example.com/hook", PolicyPublicOnly, false); err != nil {
		t.Fatalf("expected valid https URL, got %v", err)
	}
	if _, err := ValidateHTTPURL("https://93.184.216.34:8443/path", PolicyPublicOnly, false); err != nil {
		t.Fatalf("expected valid public IP https URL, got %v", err)
	}

	badCases := []struct {
		name              string
		raw               string
		policy            Policy
		allowLoopbackHTTP bool
	}{
		{"empty", "   ", PolicyPublicOnly, false},
		{"ftp scheme", "ftp://example.com/file", PolicyPublicOnly, false},
		{"file scheme", "file:///etc/passwd", PolicyPublicOrLoopback, true},
		{"userinfo", "https://user:pass@example.com/", PolicyPublicOnly, false},
		{"fragment", "https://example.com/path#frag", PolicyPublicOnly, false},
		{"empty fragment", "https://example.com/path#", PolicyPublicOnly, false},
		{"missing host", "https:///path", PolicyPublicOnly, false},
		{"port only host", "https://:8080/path", PolicyPublicOnly, false},
		{"parse error", "http://[::1", PolicyPublicOrLoopback, true},
		{"http public only", "http://example.com/", PolicyPublicOnly, false},
		{"http public only even with flag", "http://127.0.0.1:8080/", PolicyPublicOnly, true},
		{"http loopback disabled", "http://127.0.0.1:8080/", PolicyPublicOrLoopback, false},
		{"http non-loopback host", "http://example.com/", PolicyPublicOrLoopback, true},
		{"http non-exact loopback 127.0.0.2", "http://127.0.0.2:8080/", PolicyPublicOrLoopback, true},
		{"http localhost trailing dot", "http://localhost.:8080/", PolicyPublicOrLoopback, true},
		{"http upstream probe disallowed", "http://127.0.0.1:8080/", PolicyUpstreamProbe, true},
		{"https blocked ip", "https://169.254.169.254/latest/meta-data/", PolicyPublicOrLoopback, true},
		{"https private under public only", "https://10.0.0.1/", PolicyPublicOnly, false},
		{"https mapped loopback under public only", "https://[::ffff:127.0.0.1]/", PolicyPublicOnly, false},
	}
	for _, tc := range badCases {
		if _, err := ValidateHTTPURL(tc.raw, tc.policy, tc.allowLoopbackHTTP); err == nil {
			t.Errorf("%s: expected error for %q", tc.name, tc.raw)
		}
	}

	// url.Parse failure must return generic error without echoing raw URL credentials.
	if _, err := ValidateHTTPURL("https://user:secretpass@example.com/%zz?token=supersecret", PolicyPublicOnly, false); err == nil {
		t.Fatal("expected parse error for malformed URL")
	} else if err.Error() != "invalid URL syntax" || strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("expected sanitized parse error, got %q", err.Error())
	}

	// Exact loopback HTTP literals allowed only with PolicyPublicOrLoopback + allowLoopbackHTTP.
	for _, okURL := range []string{"http://127.0.0.1:8080/a", "http://[::1]:8080/a", "http://localhost:8080/a"} {
		u, err := ValidateHTTPURL(okURL, PolicyPublicOrLoopback, true)
		if err != nil || u.Scheme != "http" {
			t.Errorf("expected loopback HTTP URL %q allowed, got u=%v err=%v", okURL, u, err)
		}
	}
}

func TestSafeDialContextAndHTTPClient(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	var redirectHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, target.URL, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	client := NewHTTPClient(PolicyPublicOrLoopback, 2*time.Second, tlsCfg)
	// Mutating caller's tlsCfg must not affect the client's transport config.
	tlsCfg.MinVersion = tls.VersionTLS10

	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected Transport.Proxy == nil")
	}
	if tr.DisableKeepAlives {
		t.Fatal("expected DisableKeepAlives == false")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected cloned TLS 1.3 config, got %+v", tr.TLSClientConfig)
	}

	// Loopback request works even with broken HTTP_PROXY env set.
	resp, err := client.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("expected loopback GET to succeed, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Redirects must NOT be followed.
	rResp, err := client.Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("expected 302 returned without following redirect, got %v", err)
	}
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusFound || redirectHit.Load() {
		t.Fatalf("redirect was followed: status=%d hit=%v", rResp.StatusCode, redirectHit.Load())
	}

	// PolicyPublicOnly must block dialing loopback server.
	pubClient := NewHTTPClient(PolicyPublicOnly, 2*time.Second, nil)
	if pubResp, perr := pubClient.Get(srv.URL + "/ok"); perr == nil || !strings.Contains(perr.Error(), "blocked") {
		if pubResp != nil {
			_ = pubResp.Body.Close()
		}
		t.Fatalf("expected PolicyPublicOnly to block loopback dial, got %v", perr)
	}

	// SafeDialContext handles nil dialer, invalid addr, and DNS resolution path ("localhost").
	dialFn := SafeDialContext(nil, PolicyPublicOrLoopback)
	if _, derr := dialFn(context.Background(), "tcp", "no-port"); derr == nil {
		t.Fatal("expected split host/port error")
	}
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := net.SplitHostPort(hostPort)
	conn, err := dialFn(context.Background(), "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		t.Fatalf("expected SafeDialContext localhost dial success, got %v", err)
	}
	_ = conn.Close()

	// PolicyPublicOnly must reject hostname "localhost" via DNS resolution check.
	pubDial := SafeDialContext(&net.Dialer{Timeout: time.Second}, PolicyPublicOnly)
	if _, err := pubDial(context.Background(), "tcp", net.JoinHostPort("localhost", port)); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected PolicyPublicOnly to block localhost DNS resolution, got %v", err)
	}

	// Invalid IPv4-mapped metadata endpoint blocked.
	probeDial := SafeDialContext(&net.Dialer{Timeout: time.Second}, PolicyUpstreamProbe)
	if _, err := probeDial(context.Background(), "tcp", "[::ffff:169.254.169.254]:80"); err == nil {
		t.Fatal("expected IPv4-mapped metadata blocked")
	}
}

func TestValidateOCSPURL(t *testing.T) {
	okCases := []string{
		"http://ocsp.digicert.com",
		"http://ocsp.example.com/status",
		"https://ocsp.example.com/status",
		"http://93.184.216.34:80/ocsp",
		"https://93.184.216.34:443/ocsp",
		"http://ocsp.example.com:8080/ocsp",
		"http://[2606:2800:220:1:248:1893:25c8:1946]/ocsp",
	}
	for _, raw := range okCases {
		if u, err := ValidateOCSPURL(raw); err != nil || u == nil {
			t.Errorf("expected OCSP URL %q allowed, got u=%v err=%v", raw, u, err)
		}
	}

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"ftp scheme", "ftp://ocsp.example.com/"},
		{"file scheme", "file:///etc/passwd"},
		{"userinfo", "http://user:pass@ocsp.example.com/"},
		{"fragment", "http://ocsp.example.com/#frag"},
		{"empty fragment", "http://ocsp.example.com/#"},
		{"missing host", "http:///ocsp"},
		{"port only", "http://:80/ocsp"},
		{"empty port", "http://ocsp.example.com:/ocsp"},
		{"port zero", "http://ocsp.example.com:0/ocsp"},
		{"port overflow", "http://ocsp.example.com:65536/ocsp"},
		{"port alpha", "http://ocsp.example.com:abc/ocsp"},
		{"loopback v4", "http://127.0.0.1/ocsp"},
		{"loopback v6", "http://[::1]/ocsp"},
		{"mapped loopback", "http://[::ffff:127.0.0.1]/ocsp"},
		{"private rfc1918", "http://10.0.0.1/ocsp"},
		{"private 192.168", "https://192.168.1.1/ocsp"},
		{"link-local imds", "http://169.254.169.254/latest/meta-data/"},
		{"aws ipv6 imds", "http://[fd00:ec2::254]/ocsp"},
		{"test-net", "http://192.0.2.1/ocsp"},
		{"parse error", "http://[::1"},
	}
	for _, tc := range badCases {
		if _, err := ValidateOCSPURL(tc.raw); err == nil {
			t.Errorf("%s: expected error for %q", tc.name, tc.raw)
		}
	}

	if _, err := ValidateOCSPURL("http://user:secretpass@ocsp.example.com/%zz"); err == nil {
		t.Fatal("expected parse error")
	} else if err.Error() != "invalid URL syntax" || strings.Contains(err.Error(), "secretpass") {
		t.Fatalf("expected sanitized parse error, got %q", err.Error())
	}
}
