// Package netguard enforces centralized SSRF and outbound destination policies,
// strict HTTP URL validation, DNS-pinned dialing, and hardened HTTP clients.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Policy selects which destination IP classes are allowed for outbound dials.
type Policy int

const (
	// PolicyPublicOnly allows only globally routable unicast IP addresses.
	PolicyPublicOnly Policy = iota
	// PolicyPublicOrLoopback allows globally routable unicast IPs or exact loopback.
	PolicyPublicOrLoopback
	// PolicyUpstreamProbe allows loopback and private RFC1918/ULA networks for
	// local backend probing while blocking unspecified, multicast, link-local,
	// and cloud metadata endpoints.
	PolicyUpstreamProbe
)

var (
	awsIPv6IMDS       = netip.MustParseAddr("fd00:ec2::254")
	alibabaMetadataIP = netip.MustParseAddr("100.100.100.200")
	linkLocalIPv4     = netip.MustParsePrefix("169.254.0.0/16")

	alwaysBlockedPrefixes = []struct {
		prefix netip.Prefix
		label  string
	}{
		{netip.MustParsePrefix("0.0.0.0/8"), "this-network"},
		{netip.MustParsePrefix("100.64.0.0/10"), "CGNAT / cloud metadata"},
		{netip.MustParsePrefix("168.63.129.16/32"), "cloud metadata endpoint"},
		{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
		{netip.MustParsePrefix("192.88.99.0/24"), "6to4 relay"},
		{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
		{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
		{netip.MustParsePrefix("255.255.255.255/32"), "broadcast"},
		{netip.MustParsePrefix("64:ff9b::/96"), "NAT64 well-known prefix"},
		{netip.MustParsePrefix("64:ff9b:1::/48"), "NAT64 local-use prefix"},
		{netip.MustParsePrefix("2002::/16"), "6to4"},
		{netip.MustParsePrefix("2001::/32"), "Teredo"},
	}

	cloudMetadataHostnames = map[string]bool{
		"metadata.google.internal":   true,
		"metadata.goog":              true,
		"metadata":                   true,
		"instance-data":              true,
		"instance-data.ec2.internal": true,
	}

	nonPublicPrefixes = []struct {
		prefix netip.Prefix
		label  string
	}{
		{netip.MustParsePrefix("192.0.2.0/24"), "TEST-NET-1"},
		{netip.MustParsePrefix("198.51.100.0/24"), "TEST-NET-2"},
		{netip.MustParsePrefix("203.0.113.0/24"), "TEST-NET-3"},
		{netip.MustParsePrefix("2001:db8::/32"), "documentation"},
	}
)

// CheckIP validates ip against policy, unmapping IPv4-mapped IPv6 addresses first.
func CheckIP(ip netip.Addr, policy Policy) error {
	if !ip.IsValid() {
		return errors.New("destination IP is invalid")
	}
	ip = ip.Unmap()
	bare := ip.WithZone("")

	if err := checkAlwaysBlocked(ip, bare); err != nil {
		return err
	}

	switch policy {
	case PolicyUpstreamProbe:
		return nil
	case PolicyPublicOrLoopback:
		if bare.IsLoopback() && ip.Zone() == "" {
			return nil
		}
		return checkPublicOnly(ip, bare)
	case PolicyPublicOnly:
		return checkPublicOnly(ip, bare)
	default:
		return fmt.Errorf("unknown netguard policy %d", policy)
	}
}

func checkAlwaysBlocked(ip, bare netip.Addr) error {
	switch {
	case bare.IsUnspecified():
		return fmt.Errorf("destination IP %s is blocked (unspecified)", ip)
	case bare.IsMulticast(), bare.IsLinkLocalMulticast():
		return fmt.Errorf("destination IP %s is blocked (multicast)", ip)
	case bare.IsLinkLocalUnicast():
		return fmt.Errorf("destination IP %s is blocked (link-local / metadata range)", ip)
	case bare == awsIPv6IMDS:
		return fmt.Errorf("destination IP %s is blocked (cloud metadata endpoint)", ip)
	}
	for _, entry := range alwaysBlockedPrefixes {
		if entry.prefix.Contains(bare) {
			return fmt.Errorf("destination IP %s is blocked (%s)", ip, entry.label)
		}
	}
	return nil
}

func checkPublicOnly(ip, bare netip.Addr) error {
	switch {
	case ip.Zone() != "":
		return fmt.Errorf("destination IP %s is blocked (scoped zone address)", ip)
	case bare.IsLoopback():
		return fmt.Errorf("destination IP %s is blocked (loopback)", ip)
	case bare.IsPrivate():
		return fmt.Errorf("destination IP %s is blocked (private network)", ip)
	}
	for _, entry := range nonPublicPrefixes {
		if entry.prefix.Contains(bare) {
			return fmt.Errorf("destination IP %s is blocked (%s)", ip, entry.label)
		}
	}
	return nil
}

func isExactLoopbackHostname(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// IsObfuscatedNumericHost reports whether host uses a non-canonical numeric IPv4
// representation such as pure decimal integers ("2852039166"), hex integers
// ("0xa9fea9fe"), octal-prefixed dotted labels ("0251.0376.0251.0376"), or
// shorthand dotted numeric forms ("169.254.43518", "127.1").
// Valid canonical IP literals accepted by netip.ParseAddr return false.
func IsObfuscatedNumericHost(host string) bool {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if trimmed == "" {
		return false
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return false
	}
	labels := strings.Split(trimmed, ".")
	for _, label := range labels {
		if !isNumericHostLabel(label) {
			return false
		}
	}
	return true
}

func isNumericHostLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") {
		if len(label) <= 2 {
			return false
		}
		for i := 2; i < len(label); i++ {
			c := label[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// IsCloudMetadataHost reports whether host refers to a well-known cloud instance
// metadata endpoint (link-local IPv4 range 169.254.0.0/16, Alibaba 100.100.100.200,
// IPv4-mapped IPv6 equivalents, AWS IPv6 IMDS fd00:ec2::254, known metadata hostnames)
// or an obfuscated numeric/hex/octal IPv4 hostname.
func IsCloudMetadataHost(host string) bool {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if trimmed == "" {
		return false
	}
	if cloudMetadataHostnames[trimmed] {
		return true
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		bare := ip.Unmap().WithZone("")
		if bare.Is4() && linkLocalIPv4.Contains(bare) {
			return true
		}
		return bare == alibabaMetadataIP || bare == awsIPv6IMDS
	}
	return IsObfuscatedNumericHost(trimmed)
}

func parseAndCheckBaseHTTPURL(rawURL string) (u *url.URL, scheme, host string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, "", "", errors.New("URL must not be empty")
	}
	if strings.ContainsRune(trimmed, '#') {
		return nil, "", "", errors.New("URL fragment is not allowed")
	}
	u, err = url.Parse(trimmed)
	if err != nil {
		return nil, "", "", errors.New("invalid URL syntax")
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, "", "", fmt.Errorf("unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	if u.User != nil {
		return nil, "", "", errors.New("URL userinfo is not allowed")
	}
	if u.Fragment != "" {
		return nil, "", "", errors.New("URL fragment is not allowed")
	}
	host = u.Hostname()
	if u.Host == "" || host == "" {
		return nil, "", "", errors.New("URL host is required")
	}
	return u, scheme, host, nil
}

// ValidateHTTPURL validates rawURL for safe outbound HTTP/HTTPS use under policy.
// It rejects empty URLs, non-http/https schemes, userinfo, fragments, and missing hosts.
// HTTPS is mandatory unless allowLoopbackHTTP is true, policy is PolicyPublicOrLoopback,
// and the hostname is the exact literal "127.0.0.1", "::1", or "localhost".
func ValidateHTTPURL(rawURL string, policy Policy, allowLoopbackHTTP bool) (*url.URL, error) {
	u, scheme, host, err := parseAndCheckBaseHTTPURL(rawURL)
	if err != nil {
		return nil, err
	}
	if scheme == "http" {
		if !allowLoopbackHTTP || policy != PolicyPublicOrLoopback || !isExactLoopbackHostname(host) {
			return nil, fmt.Errorf("plaintext http URL %q is not allowed under policy", u.Host)
		}
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		if cerr := CheckIP(ip, policy); cerr != nil {
			return nil, cerr
		}
	}
	return u, nil
}

// ValidateOCSPURL validates an OCSP responder URL per RFC 6960 outbound rules.
// Only public http/https URLs without userinfo or fragments are permitted;
// non-public IP literals are rejected via CheckIP(PolicyPublicOnly), and any
// explicit port must be a valid decimal TCP port in 1..65535 (80/443 or explicit).
// Callers must pair this with NewHTTPClient(PolicyPublicOnly, ...).
func ValidateOCSPURL(rawURL string) (*url.URL, error) {
	u, _, host, err := parseAndCheckBaseHTTPURL(rawURL)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("URL port must not be empty")
	}
	if portStr := u.Port(); portStr != "" {
		for i := 0; i < len(portStr); i++ {
			if portStr[i] < '0' || portStr[i] > '9' {
				return nil, fmt.Errorf("invalid OCSP URL port %q", portStr)
			}
		}
		port, perr := strconv.Atoi(portStr)
		if perr != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid OCSP URL port %q", portStr)
		}
	}
	if ip, perr := netip.ParseAddr(host); perr == nil {
		if cerr := CheckIP(ip, PolicyPublicOnly); cerr != nil {
			return nil, cerr
		}
	}
	return u, nil
}

// SafeDialContext returns a DialContext function that resolves hosts, checks every
// resolved IP against policy (rejecting mixed safe/unsafe answers), and dials the
// validated IP literal directly to prevent DNS rebinding.
func SafeDialContext(dialer *net.Dialer, policy Policy) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		hostTrim := strings.Trim(host, "[]")
		if ip, perr := netip.ParseAddr(hostTrim); perr == nil {
			if cerr := CheckIP(ip, policy); cerr != nil {
				return nil, cerr
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
		}
		ips, rerr := net.DefaultResolver.LookupNetIP(ctx, "ip", hostTrim)
		if rerr != nil {
			return nil, rerr
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for %q", hostTrim)
		}
		for _, ip := range ips {
			if cerr := CheckIP(ip, policy); cerr != nil {
				return nil, fmt.Errorf("host %q resolved to blocked address: %w", hostTrim, cerr)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().WithZone("").String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// NewHTTPClient builds an http.Client with Proxy explicitly disabled, DNS-pinned
// SafeDialContext enforcing policy, and automatic redirects blocked.
func NewHTTPClient(policy Policy, timeout time.Duration, tlsCfg *tls.Config) *http.Client {
	dialTimeout := timeout
	if dialTimeout <= 0 {
		dialTimeout = 30 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout}
	tr := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   false,
		DialContext:         SafeDialContext(dialer, policy),
		MaxIdleConns:        100,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if tlsCfg != nil {
		tr.TLSClientConfig = tlsCfg.Clone()
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
