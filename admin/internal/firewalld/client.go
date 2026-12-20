// Package firewalld implements a strict, bounded UDS client speaking the exact
// wire protocol of litehttpd-firewalld (firewalld/src/protocol.rs).
package firewalld

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	MaxCommandBytes       = 512
	MaxResponseBytes      = 4 * 1024 * 1024 // accommodates large `sj` / `wlj` tables
	MaxWhitelistNoteBytes = 128
	DefaultTimeout        = 3 * time.Second
)

var (
	ErrBadArgument = errors.New("invalid firewalld argument")
	ErrRemote      = errors.New("firewalld rejected command")
	sourceRE       = regexp.MustCompile(`^(bot-challenge|brute-force|manual|rate-limit)$`)
	safeTargetRE   = regexp.MustCompile(`^[0-9A-Fa-f:./]{1,64}$`)
)

// BanEntry matches a single element of `sj` entries[].
type BanEntry struct {
	IP            string  `json:"ip"`
	Source        string  `json:"source"`
	BlockedAt     uint64  `json:"blocked_at"`
	TTL           *uint64 `json:"ttl"`
	RemainingSecs *uint64 `json:"remaining_secs"`
}

// Totals matches the `totals` map returned by `sj` / `sa`.
type Totals struct {
	BotChallenge uint64 `json:"bot-challenge"`
	BruteForce   uint64 `json:"brute-force"`
	Manual       uint64 `json:"manual"`
	RateLimit    uint64 `json:"rate-limit"`
}

// StatusResponse matches the JSON returned by `sj` (and `sa` with empty Entries).
type StatusResponse struct {
	Backend         string     `json:"backend"`
	UptimeSecs      uint64     `json:"uptime_secs"`
	ActiveCount     uint64     `json:"active_count"`
	ActiveCIDRCount uint64     `json:"active_cidr_count"`
	Totals          Totals     `json:"totals"`
	Entries         []BanEntry `json:"entries,omitempty"`
}

// WhitelistEntry matches a single element of `wlj` entries[].
type WhitelistEntry struct {
	Target  string `json:"target"`
	Origin  string `json:"origin"`
	AddedAt uint64 `json:"added_at"`
	Note    string `json:"note"`
}

// WhitelistStatus matches the JSON returned by `wlj`.
type WhitelistStatus struct {
	Entries      []WhitelistEntry `json:"entries"`
	DynamicCount int              `json:"dynamic_count"`
	StaticCount  int              `json:"static_count"`
}

func validateWhitelistNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if len(note) > MaxWhitelistNoteBytes {
		return "", fmt.Errorf("%w: whitelist note exceeds %d bytes", ErrBadArgument, MaxWhitelistNoteBytes)
	}
	if strings.ContainsRune(note, ',') {
		return "", fmt.Errorf("%w: whitelist note must not contain ','", ErrBadArgument)
	}
	for _, r := range note {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: whitelist note must not contain control characters", ErrBadArgument)
		}
	}
	return note, nil
}

// Client talks to litehttpd-firewalld over a Unix domain socket.
type Client struct {
	sockPath string
	timeout  time.Duration
}

// NewClient constructs a Client for the given UDS socket path.
func NewClient(sockPath string) *Client {
	return &Client{
		sockPath: sockPath,
		timeout:  DefaultTimeout,
	}
}

func (c *Client) send(ctx context.Context, cmd string) (string, error) {
	if strings.ContainsAny(cmd, "\r\n\x00") {
		return "", ErrBadArgument
	}
	frame := cmd + "\n"
	if len(frame) > MaxCommandBytes {
		return "", fmt.Errorf("%w: command exceeds %d bytes", ErrBadArgument, MaxCommandBytes)
	}
	d := net.Dialer{Timeout: c.timeout}
	conn, err := d.DialContext(ctx, "unix", c.sockPath)
	if err != nil {
		return "", fmt.Errorf("dial firewalld %s: %w", c.sockPath, err)
	}
	defer func() { _ = conn.Close() }() //nolint:errcheck // best-effort socket close

	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if serr := conn.SetDeadline(deadline); serr != nil {
		return "", fmt.Errorf("set firewalld deadline: %w", serr)
	}

	if _, werr := io.WriteString(conn, frame); werr != nil {
		return "", fmt.Errorf("write firewalld: %w", werr)
	}

	reader := bufio.NewReader(io.LimitReader(conn, MaxResponseBytes+1))
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read firewalld: %w", err)
	}
	if len(line) > MaxResponseBytes {
		return "", errors.New("firewalld response exceeded size limit")
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", errors.New("empty response from firewalld")
	}
	if strings.HasPrefix(line, "err ") {
		return "", fmt.Errorf("%w: %s", ErrRemote, strings.TrimPrefix(line, "err "))
	}
	// Best-effort polite close.
	_, _ = io.WriteString(conn, "q\n") //nolint:errcheck // best-effort polite disconnect
	return line, nil
}

// Aggregate executes `sa` and decodes aggregate counts without enumerating IPs.
func (c *Client) Aggregate(ctx context.Context) (StatusResponse, error) {
	raw, err := c.send(ctx, "sa")
	if err != nil {
		return StatusResponse{}, err
	}
	var st StatusResponse
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return StatusResponse{}, fmt.Errorf("decode firewalld sa: %w", err)
	}
	return st, nil
}

// Status executes `sj` and decodes the full active ban table.
func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	raw, err := c.send(ctx, "sj")
	if err != nil {
		return StatusResponse{}, err
	}
	var st StatusResponse
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return StatusResponse{}, fmt.Errorf("decode firewalld sj: %w", err)
	}
	if st.Entries == nil {
		st.Entries = []BanEntry{}
	}
	return st, nil
}

// Ban executes `b,<target>,<ttl|perm>,<source>`.
// ttlSecs == 0 means permanent ban ("perm").
func (c *Client) Ban(ctx context.Context, target string, ttlSecs uint64, source string) (string, error) {
	target = strings.TrimSpace(target)
	if !safeTargetRE.MatchString(target) {
		return "", fmt.Errorf("%w: invalid IP/CIDR %q", ErrBadArgument, target)
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "manual"
	}
	if !sourceRE.MatchString(source) {
		return "", fmt.Errorf("%w: unknown source %q", ErrBadArgument, source)
	}
	ttlArg := "perm"
	if ttlSecs > 0 {
		ttlArg = strconv.FormatUint(ttlSecs, 10)
	}
	resp, err := c.send(ctx, fmt.Sprintf("b,%s,%s,%s", target, ttlArg, source))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "ok b ") {
		return "", fmt.Errorf("%w: unexpected response %q", ErrRemote, resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "ok b ")), nil
}

// Unban executes `u,<target>`.
func (c *Client) Unban(ctx context.Context, target string) (string, error) {
	target = strings.TrimSpace(target)
	if !safeTargetRE.MatchString(target) {
		return "", fmt.Errorf("%w: invalid IP/CIDR %q", ErrBadArgument, target)
	}
	resp, err := c.send(ctx, "u,"+target)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "ok u ") {
		return "", fmt.Errorf("%w: unexpected response %q", ErrRemote, resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "ok u ")), nil
}

// Flush executes `f,all` or `f,source:<src>`.
func (c *Client) Flush(ctx context.Context, scope string) (string, error) {
	scope = strings.TrimSpace(scope)
	if scope != "all" {
		if !strings.HasPrefix(scope, "source:") || !sourceRE.MatchString(strings.TrimPrefix(scope, "source:")) {
			return "", fmt.Errorf("%w: invalid flush target %q", ErrBadArgument, scope)
		}
	}
	resp, err := c.send(ctx, "f,"+scope)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "ok f ") {
		return "", fmt.Errorf("%w: unexpected response %q", ErrRemote, resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "ok f ")), nil
}

// WhitelistList executes `wlj` and decodes static and dynamic whitelist entries.
func (c *Client) WhitelistList(ctx context.Context) (WhitelistStatus, error) {
	raw, err := c.send(ctx, "wlj")
	if err != nil {
		return WhitelistStatus{}, err
	}
	var wl WhitelistStatus
	if err := json.Unmarshal([]byte(raw), &wl); err != nil {
		return WhitelistStatus{}, fmt.Errorf("decode firewalld wlj: %w", err)
	}
	if wl.Entries == nil {
		wl.Entries = []WhitelistEntry{}
	}
	return wl, nil
}

// WhitelistAdd executes `wa,<target>[,<note>][,force]` (admin-only on daemon).
func (c *Client) WhitelistAdd(ctx context.Context, target, note string, force bool) (string, error) {
	target = strings.TrimSpace(target)
	if !safeTargetRE.MatchString(target) {
		return "", fmt.Errorf("%w: invalid IP/CIDR %q", ErrBadArgument, target)
	}
	cleanNote, err := validateWhitelistNote(note)
	if err != nil {
		return "", err
	}
	var cmd string
	switch {
	case force:
		cmd = fmt.Sprintf("wa,%s,%s,force", target, cleanNote)
	case cleanNote == "force":
		// Trailing empty 4th field disambiguates literal note "force" from force flag.
		cmd = fmt.Sprintf("wa,%s,%s,", target, cleanNote)
	case cleanNote != "":
		cmd = fmt.Sprintf("wa,%s,%s", target, cleanNote)
	default:
		cmd = "wa," + target
	}
	resp, err := c.send(ctx, cmd)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "ok wa ") {
		return "", fmt.Errorf("%w: unexpected response %q", ErrRemote, resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "ok wa ")), nil
}

// WhitelistDelete executes `wd,<target>` (admin-only on daemon).
func (c *Client) WhitelistDelete(ctx context.Context, target string) (string, error) {
	target = strings.TrimSpace(target)
	if !safeTargetRE.MatchString(target) {
		return "", fmt.Errorf("%w: invalid IP/CIDR %q", ErrBadArgument, target)
	}
	resp, err := c.send(ctx, "wd,"+target)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp, "ok wd ") {
		return "", fmt.Errorf("%w: unexpected response %q", ErrRemote, resp)
	}
	return strings.TrimSpace(strings.TrimPrefix(resp, "ok wd ")), nil
}
