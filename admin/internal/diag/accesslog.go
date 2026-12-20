package diag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

const (
	// MaxAccessLogStreams caps total concurrent live access log streams.
	MaxAccessLogStreams = 8
	// MaxAccessLogStreamsPerPrincipal caps concurrent streams per authenticated principal.
	MaxAccessLogStreamsPerPrincipal = 2
	// DefaultAccessLogRatePerSec caps emitted lines per second per stream.
	DefaultAccessLogRatePerSec = 50
	// MaxAccessLogLineBytes caps the maximum line length read and emitted (4 KiB).
	MaxAccessLogLineBytes = 4096
	// DefaultAccessLogBuffer is the bounded channel size per subscriber.
	DefaultAccessLogBuffer = 64
	// MaxTopIPKeys caps distinct IP keys retained in the sliding window aggregator.
	MaxTopIPKeys = 256
	// DefaultAccessLogWindow is the default sliding window for status buckets and top IPs.
	DefaultAccessLogWindow = 5 * time.Minute

	otherIPKey = "_other"

	defaultAccessLogPoll  = 150 * time.Millisecond
	accessLogBucketSecs   = 5
	maxAccessLogConfRead  = 8 * 1024 * 1024
	maxAccessLogScanBytes = 16 * 1024
	maxAccessLogDrainStep = 64
)

var (
	// ErrTooManyStreams indicates global or per-principal stream concurrency limits were hit.
	ErrTooManyStreams = errors.New("too many active access log streams")
	// ErrSlowClient indicates the subscriber buffer filled and the stream was disconnected.
	ErrSlowClient = errors.New("access log stream disconnected: slow client")
	// ErrPipedLogRejected indicates a piped accesslog directive (|...) was refused.
	ErrPipedLogRejected = errors.New("piped access log directives are not supported")
	// ErrAccessLogOutsideRoot indicates a resolved access log path escaped allowed log directories.
	ErrAccessLogOutsideRoot = errors.New("access log path is outside allowed log roots")

	// Combined/Common access log parser:
	// <ip> <ident> <user> [<time>] "<method> <target> [<proto>]" <status> <bytes> ["<ref>" "<ua>"]
	accessLogLineRE = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d{3})\s+(\S+)(?:\s+"([^"]*)"\s+"([^"]*)")?`)
	urlQueryRE      = regexp.MustCompile(`(https?://[^\s"?]+)\?[^\s"]*`)
)

// AccessLogEvent represents a parsed, sanitized access log record.
type AccessLogEvent struct {
	Timestamp string `json:"ts,omitempty"`
	ClientIP  string `json:"client_ip"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	Status    int    `json:"status"`
	Bytes     int64  `json:"bytes"`
	UserAgent string `json:"ua,omitempty"`
	Raw       string `json:"raw"`
}

// StatusBuckets aggregates HTTP response status classes over the sliding window.
type StatusBuckets struct {
	S2xx uint64 `json:"2xx"`
	S3xx uint64 `json:"3xx"`
	S4xx uint64 `json:"4xx"`
	S5xx uint64 `json:"5xx"`
}

// IPCount pairs a client IP (or "_other") with its hit count in the sliding window.
type IPCount struct {
	IP    string `json:"ip"`
	Count uint64 `json:"count"`
}

// AccessLogStats summarizes active streams and sliding-window traffic counters.
type AccessLogStats struct {
	ActiveStreams int           `json:"active_streams"`
	DroppedLines  uint64        `json:"dropped_lines"`
	StatusBuckets StatusBuckets `json:"status_buckets"`
	TopIPs        []IPCount     `json:"top_ips"`
}

// StreamOptions configures one live access log subscription.
type StreamOptions struct {
	BaseRoot     string
	RelPath      string
	PrincipalKey string
	RatePerSec   int
	BufferSize   int
	PollInterval time.Duration
	StartFromEnd *bool
	IncludeQuery bool
	Ready        chan<- struct{}
}

// ResolveAccessLogPath resolves the effective accesslog file for either the server
// (siteName == "") or a specific virtualhost from httpd_config.conf / vhconf.conf.
// It expands $SERVER_ROOT, $VH_ROOT, and $VH_NAME, refuses piped logs (|...),
// rejects symlinks, and confines results to <olsRoot>/logs or <vhRoot>/logs.
func ResolveAccessLogPath(olsRoot, siteName string) (baseRoot, relPath string, err error) {
	olsRoot = filepath.Clean(strings.TrimSpace(olsRoot))
	if !filepath.IsAbs(olsRoot) {
		return "", "", fmt.Errorf("olsRoot must be absolute: %q", olsRoot)
	}
	rootInfo, err := os.Lstat(olsRoot)
	if err != nil {
		return "", "", fmt.Errorf("stat olsRoot: %w", err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", "", fmt.Errorf("olsRoot %q is not a real directory", olsRoot)
	}

	httpdData, err := readConfViaRoot(olsRoot, "conf/httpd_config.conf")
	if err != nil {
		return "", "", fmt.Errorf("read httpd_config.conf: %w", err)
	}
	httpdDoc, err := olsconf.Parse(string(httpdData))
	if err != nil {
		return "", "", fmt.Errorf("parse httpd_config.conf: %w", err)
	}

	siteName = strings.TrimSpace(siteName)
	var rawLog string
	allowedRoots := []string{filepath.Join(olsRoot, "logs")}

	if siteName == "" {
		rawLog = extractAccessLogDirective(httpdDoc)
		if rawLog == "" {
			rawLog = filepath.Join(olsRoot, "logs", "access.log")
		}
		return confineAccessLog(rawLog, olsRoot, "", "", allowedRoots)
	}

	if !isSafeSiteName(siteName) {
		return "", "", fmt.Errorf("invalid site name %q", siteName)
	}
	vhInfo, found := findVHostInfo(httpdDoc, siteName)
	if !found {
		return "", "", fmt.Errorf("virtualhost %q not found", siteName)
	}
	vhRoot := expandOLSVars(vhInfo.VHRoot, olsRoot, "", siteName)
	confPath := expandOLSVars(vhInfo.Config, olsRoot, vhRoot, siteName)
	if strings.Contains(vhRoot, "$") || strings.Contains(confPath, "$") {
		return "", "", errors.New("access log resolution encountered unexpanded OLS variable")
	}

	vhData, err := readVHostConfSafe(olsRoot, vhRoot, confPath)
	if err != nil {
		return "", "", fmt.Errorf("read vhconf for %q: %w", siteName, err)
	}
	vhDoc, err := olsconf.Parse(string(vhData))
	if err != nil {
		return "", "", fmt.Errorf("parse vhconf for %q: %w", siteName, err)
	}

	rawLog = extractAccessLogDirective(vhDoc)
	if rawLog == "" {
		rawLog = extractAccessLogDirective(httpdDoc)
	}
	if rawLog == "" {
		rawLog = filepath.Join(olsRoot, "logs", "access.log")
	}

	if vhRoot != "" && filepath.IsAbs(vhRoot) && !hasTraversalSegment(vhRoot) {
		cleanVHRoot := filepath.Clean(vhRoot)
		if info, lerr := os.Lstat(cleanVHRoot); lerr == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			allowedRoots = append(allowedRoots, filepath.Join(cleanVHRoot, "logs"))
		}
	}
	return confineAccessLog(rawLog, olsRoot, vhRoot, siteName, allowedRoots)
}

func extractAccessLogDirective(doc *olsconf.Document) string {
	if doc == nil {
		return ""
	}
	if blk := doc.FindBlock("accesslog", ""); blk != nil {
		return strings.TrimSpace(blk.Value)
	}
	if val, ok := olsconf.GetDirective(doc.Nodes, "accesslog"); ok {
		return strings.TrimSpace(val)
	}
	return ""
}

func findVHostInfo(doc *olsconf.Document, siteName string) (olsconf.VHostInfo, bool) {
	for _, vh := range doc.ListVHosts() {
		if vh.Name == siteName {
			return vh, true
		}
	}
	return olsconf.VHostInfo{}, false
}

func expandOLSVars(raw, olsRoot, vhRoot, vhName string) string {
	out := strings.TrimSpace(raw)
	out = strings.Trim(out, `"'`)
	out = strings.ReplaceAll(out, "$SERVER_ROOT", olsRoot)
	if vhName != "" {
		out = strings.ReplaceAll(out, "$VH_NAME", vhName)
	}
	if vhRoot != "" {
		out = strings.ReplaceAll(out, "$VH_ROOT", vhRoot)
	}
	return out
}

func readConfViaRoot(baseDir, relPath string) ([]byte, error) {
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	f, err := root.OpenFile(relPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort close

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxAccessLogConfRead {
		return nil, fmt.Errorf("%s is not a bounded regular file", relPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxAccessLogConfRead+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxAccessLogConfRead {
		return nil, fmt.Errorf("%s exceeded max size", relPath)
	}
	return data, nil
}

func readVHostConfSafe(olsRoot, vhRoot, confPath string) ([]byte, error) {
	confPath = strings.TrimSpace(confPath)
	if confPath == "" {
		return nil, errors.New("vhost configFile is empty")
	}
	if strings.ContainsRune(confPath, 0) || hasTraversalSegment(confPath) {
		return nil, fmt.Errorf("unsafe vhost configFile %q", confPath)
	}
	if !filepath.IsAbs(confPath) {
		confPath = filepath.Join(olsRoot, confPath)
	}
	cleanConf := filepath.Clean(confPath)

	for _, base := range []string{olsRoot, vhRoot} {
		if base == "" || !filepath.IsAbs(base) {
			continue
		}
		cleanBase := filepath.Clean(base)
		rel, err := filepath.Rel(cleanBase, cleanConf)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			if info, lerr := os.Lstat(cleanBase); lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				continue
			}
			return readConfViaRoot(cleanBase, rel)
		}
	}
	return nil, fmt.Errorf("vhost configFile %q is outside trusted roots", cleanConf)
}

func confineAccessLog(rawLog, olsRoot, vhRoot, siteName string, allowedRoots []string) (baseRoot, relPath string, err error) {
	trimmed := strings.TrimSpace(rawLog)
	trimmed = strings.Trim(trimmed, `"'`)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", errors.New("access log path is empty or invalid")
	}
	if strings.HasPrefix(trimmed, "|") {
		return "", "", ErrPipedLogRejected
	}
	expanded := expandOLSVars(trimmed, olsRoot, vhRoot, siteName)
	if strings.Contains(expanded, "$") {
		return "", "", errors.New("access log path contains unexpanded variable")
	}
	if strings.HasPrefix(expanded, "|") {
		return "", "", ErrPipedLogRejected
	}
	if hasTraversalSegment(expanded) {
		return "", "", fmt.Errorf("%w: path traversal rejected", ErrAccessLogOutsideRoot)
	}
	if !filepath.IsAbs(expanded) {
		expanded = filepath.Join(olsRoot, expanded)
	}
	cleanTarget := filepath.Clean(expanded)

	for _, r := range allowedRoots {
		cr := filepath.Clean(r)
		rel, rerr := filepath.Rel(cr, cleanTarget)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			continue
		}
		if err := verifyLogRootAndTarget(cr, rel); err != nil {
			return "", "", err
		}
		return cr, rel, nil
	}
	return "", "", fmt.Errorf("%w: %s", ErrAccessLogOutsideRoot, cleanTarget)
}

func verifyLogRootAndTarget(baseRoot, relPath string) error {
	baseInfo, err := os.Lstat(baseRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 || !baseInfo.IsDir() {
		return fmt.Errorf("%w: log root %s is not a real directory", ErrAccessLogOutsideRoot, baseRoot)
	}
	root, err := os.OpenRoot(baseRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	info, err := root.Lstat(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is a symlink or non-regular file", ErrAccessLogOutsideRoot, relPath)
	}
	return nil
}

func hasTraversalSegment(p string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(p, `\`, "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSafeSiteName(name string) bool {
	if name == "" || len(name) > 128 || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, `/\`) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ParseAccessLogLine parses a Combined or Common access log line, stripping URL
// query strings by default and running existing diag secret redaction BEFORE
// truncating emitted fields to MaxAccessLogLineBytes.
func ParseAccessLogLine(raw string, stripQuery bool) AccessLogEvent {
	if len(raw) > maxAccessLogScanBytes {
		raw = truncateUTF8Bytes(raw, maxAccessLogScanBytes)
	}
	raw = strings.TrimRight(raw, "\r\n")
	ev := AccessLogEvent{}

	m := accessLogLineRE.FindStringSubmatch(raw)
	if m != nil {
		ev.ClientIP = m[1]
		ev.Timestamp = m[2]
		method, target := splitRequestLine(m[3])
		ev.Method = method
		if stripQuery {
			target, _, _ = strings.Cut(target, "?")
			target, _, _ = strings.Cut(target, "#")
		}
		ev.Path = truncateUTF8Bytes(redactLine(target), MaxAccessLogLineBytes)
		if code, err := strconv.Atoi(m[4]); err == nil {
			ev.Status = code
		}
		if m[5] != "-" {
			if n, err := strconv.ParseInt(m[5], 10, 64); err == nil && n >= 0 {
				ev.Bytes = n
			}
		}
		if len(m) >= 8 && m[7] != "" && m[7] != "-" {
			ev.UserAgent = truncateUTF8Bytes(redactLine(m[7]), MaxAccessLogLineBytes)
		}
		if stripQuery {
			ev.Raw = stripQueryFromRaw(raw)
		} else {
			ev.Raw = raw
		}
		ev.Raw = truncateUTF8Bytes(redactLine(ev.Raw), MaxAccessLogLineBytes)
		return ev
	}

	cleaned := raw
	if stripQuery {
		cleaned = stripQueryFromRaw(cleaned)
	}
	ev.Raw = truncateUTF8Bytes(redactLine(cleaned), MaxAccessLogLineBytes)
	return ev
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	limit := maxBytes
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

func splitRequestLine(req string) (method, target string) {
	parts := strings.Fields(req)
	if len(parts) == 0 {
		return "", ""
	}
	if len(parts) == 1 {
		return "", parts[0]
	}
	return parts[0], parts[1]
}

func stripQueryFromRaw(raw string) string {
	out := urlQueryRE.ReplaceAllString(raw, "$1")
	firstQ := strings.IndexByte(out, '"')
	if firstQ < 0 {
		return out
	}
	secondQ := strings.IndexByte(out[firstQ+1:], '"')
	if secondQ < 0 {
		// Handle truncated request lines with an unclosed quote.
		return out[:firstQ+1] + stripQueryFromRequestPart(out[firstQ+1:])
	}
	reqEnd := firstQ + 1 + secondQ
	reqLine := stripQueryFromRequestPart(out[firstQ+1 : reqEnd])
	return out[:firstQ+1] + reqLine + out[reqEnd:]
}

func stripQueryFromRequestPart(reqLine string) string {
	parts := strings.Fields(reqLine)
	if len(parts) >= 2 {
		if q := strings.IndexAny(parts[1], "?#"); q >= 0 {
			parts[1] = parts[1][:q]
			return strings.Join(parts, " ")
		}
		return reqLine
	}
	if len(parts) == 1 {
		if q := strings.IndexAny(parts[0], "?#"); q >= 0 {
			return parts[0][:q]
		}
	}
	return reqLine
}

type slidingStats struct {
	mu           sync.Mutex
	droppedLines uint64
	window       time.Duration
	nowFn        func() time.Time
	buckets      map[int64]*statusBucketEntry
	ipBuckets    map[int64]map[string]uint64
	ipRefCount   map[string]int
}

func newSlidingStats(window time.Duration, nowFn func() time.Time) *slidingStats {
	if window <= 0 {
		window = DefaultAccessLogWindow
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &slidingStats{
		window:     window,
		nowFn:      nowFn,
		buckets:    make(map[int64]*statusBucketEntry),
		ipBuckets:  make(map[int64]map[string]uint64),
		ipRefCount: make(map[string]int),
	}
}

func (st *slidingStats) record(ev AccessLogEvent) {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.nowFn().UTC().Unix()
	st.pruneLocked(now)
	bKey := now - (now % accessLogBucketSecs)

	sb := st.buckets[bKey]
	if sb == nil {
		sb = &statusBucketEntry{}
		st.buckets[bKey] = sb
	}
	switch {
	case ev.Status >= 200 && ev.Status < 300:
		sb.s.S2xx++
	case ev.Status >= 300 && ev.Status < 400:
		sb.s.S3xx++
	case ev.Status >= 400 && ev.Status < 500:
		sb.s.S4xx++
	case ev.Status >= 500 && ev.Status < 600:
		sb.s.S5xx++
	}

	if ev.ClientIP == "" {
		return
	}
	ipKey := ev.ClientIP
	if _, exists := st.ipRefCount[ipKey]; !exists && ipKey != otherIPKey {
		distinct := len(st.ipRefCount)
		if _, hasOther := st.ipRefCount[otherIPKey]; hasOther {
			distinct--
		}
		if distinct >= MaxTopIPKeys {
			ipKey = otherIPKey
		}
	}
	m := st.ipBuckets[bKey]
	if m == nil {
		m = make(map[string]uint64)
		st.ipBuckets[bKey] = m
	}
	if _, existed := m[ipKey]; !existed {
		st.ipRefCount[ipKey]++
	}
	m[ipKey]++
}

func (st *slidingStats) addDropped() {
	st.mu.Lock()
	st.droppedLines++
	st.mu.Unlock()
}

func (st *slidingStats) pruneLocked(now int64) {
	cutoff := now - int64(st.window.Seconds())
	for k := range st.buckets {
		if k < cutoff {
			delete(st.buckets, k)
		}
	}
	for k, ips := range st.ipBuckets {
		if k < cutoff {
			for ip := range ips {
				if c := st.ipRefCount[ip]; c <= 1 {
					delete(st.ipRefCount, ip)
				} else {
					st.ipRefCount[ip] = c - 1
				}
			}
			delete(st.ipBuckets, k)
		}
	}
}

func (st *slidingStats) snapshot(activeStreams int) AccessLogStats {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.nowFn().UTC().Unix()
	st.pruneLocked(now)

	var totals StatusBuckets
	for _, sb := range st.buckets {
		totals.S2xx += sb.s.S2xx
		totals.S3xx += sb.s.S3xx
		totals.S4xx += sb.s.S4xx
		totals.S5xx += sb.s.S5xx
	}

	ipTotals := make(map[string]uint64)
	for _, m := range st.ipBuckets {
		for ip, cnt := range m {
			ipTotals[ip] += cnt
		}
	}
	top := make([]IPCount, 0, len(ipTotals))
	for ip, cnt := range ipTotals {
		top = append(top, IPCount{IP: ip, Count: cnt})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].IP < top[j].IP
	})
	return AccessLogStats{
		ActiveStreams: activeStreams,
		DroppedLines:  st.droppedLines,
		StatusBuckets: totals,
		TopIPs:        top,
	}
}

// AccessLogStreamer tails OLS access logs with concurrency caps, rate limits,
// logrotate detection, secret redaction, and bounded sliding-window analytics.
type AccessLogStreamer struct {
	mu           sync.Mutex
	activeTotal  int
	perPrincipal map[string]int
	window       time.Duration
	nowFn        func() time.Time
	stats        *slidingStats
}

type statusBucketEntry struct {
	s StatusBuckets
}

// NewAccessLogStreamer constructs a thread-safe AccessLogStreamer.
func NewAccessLogStreamer(window time.Duration) *AccessLogStreamer {
	if window <= 0 {
		window = DefaultAccessLogWindow
	}
	nowFn := time.Now
	return &AccessLogStreamer{
		perPrincipal: make(map[string]int),
		window:       window,
		nowFn:        nowFn,
		stats:        newSlidingStats(window, nowFn),
	}
}

// Acquire checks and reserves global (<= 8) and per-principal (<= 2) stream slots.
func (s *AccessLogStreamer) acquire(principal string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTotal >= MaxAccessLogStreams {
		return ErrTooManyStreams
	}
	if s.perPrincipal[principal] >= MaxAccessLogStreamsPerPrincipal {
		return ErrTooManyStreams
	}
	s.activeTotal++
	s.perPrincipal[principal]++
	return nil
}

func (s *AccessLogStreamer) release(principal string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeTotal > 0 {
		s.activeTotal--
	}
	if n := s.perPrincipal[principal]; n <= 1 {
		delete(s.perPrincipal, principal)
	} else {
		s.perPrincipal[principal] = n - 1
	}
}

func (s *AccessLogStreamer) activeStreamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeTotal
}

// RecordEvent updates the streamer-level sliding-window status buckets and bounded TopIPs map.
func (s *AccessLogStreamer) RecordEvent(ev AccessLogEvent) {
	s.stats.record(ev)
}

// Stats returns active stream counts and streamer-level counters (updated via RecordEvent).
// Per-subscription counters are isolated and returned via SubscribeWithStats.
func (s *AccessLogStreamer) Stats() AccessLogStats {
	return s.stats.snapshot(s.activeStreamCount())
}

// Subscribe opens a confined live tail stream for BaseRoot/RelPath. Each stream
// maintains isolated sliding-window stats so multiple subscribers do not double-count.
//
// Deprecated: use SubscribeWithStats so callers explicitly release concurrency slots
// via cleanup() and receive per-stream analytics.
func (s *AccessLogStreamer) Subscribe(ctx context.Context, opts StreamOptions) (events <-chan AccessLogEvent, errs <-chan error, err error) {
	evCh, errCh, _, cleanup, err := s.startSubscription(ctx, opts, true)
	if err != nil {
		return nil, nil, err
	}
	_ = cleanup // auto-released by tail goroutine when autoRelease=true
	return evCh, errCh, nil
}

// SubscribeWithStats opens a confined live tail stream with isolated per-stream
// statistics and an explicit idempotent cleanup function. The concurrency slot
// remains reserved until cleanup() is invoked (e.g. via defer cleanup() in an
// HTTP handler), preventing premature slot release when the tail goroutine exits early.
func (s *AccessLogStreamer) SubscribeWithStats(ctx context.Context, opts StreamOptions) (events <-chan AccessLogEvent, errs <-chan error, statsFn func() AccessLogStats, cleanup func(), err error) {
	return s.startSubscription(ctx, opts, false)
}

func (s *AccessLogStreamer) startSubscription(ctx context.Context, opts StreamOptions, autoRelease bool) (events <-chan AccessLogEvent, errs <-chan error, statsFn func() AccessLogStats, cleanup func(), err error) {
	if opts.BaseRoot == "" || opts.RelPath == "" {
		return nil, nil, nil, nil, errors.New("base root and relative path are required")
	}
	if err := verifyLogRootAndTarget(opts.BaseRoot, opts.RelPath); err != nil {
		return nil, nil, nil, nil, err
	}
	principal := strings.TrimSpace(opts.PrincipalKey)
	if principal == "" {
		principal = "anonymous"
	}
	if err := s.acquire(principal); err != nil {
		return nil, nil, nil, nil, err
	}

	rate := opts.RatePerSec
	if rate <= 0 || rate > DefaultAccessLogRatePerSec {
		rate = DefaultAccessLogRatePerSec
	}
	bufSize := opts.BufferSize
	if bufSize <= 0 {
		bufSize = DefaultAccessLogBuffer
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultAccessLogPoll
	}
	startEnd := true
	if opts.StartFromEnd != nil {
		startEnd = *opts.StartFromEnd
	}

	streamCtx, cancel := context.WithCancel(ctx)
	streamStats := newSlidingStats(s.window, s.nowFn)
	evCh := make(chan AccessLogEvent, bufSize)
	errCh := make(chan error, 1)

	var once sync.Once
	cleanup = func() {
		once.Do(func() {
			cancel()
			s.release(principal)
		})
	}
	statsFn = func() AccessLogStats {
		return streamStats.snapshot(s.activeStreamCount())
	}

	go func() {
		if autoRelease {
			defer cleanup()
		} else {
			defer cancel()
		}
		defer close(evCh)
		defer close(errCh)

		rerr := s.runTailLoop(streamCtx, opts, rate, poll, startEnd, evCh, streamStats)
		if rerr != nil && !errors.Is(rerr, context.Canceled) {
			errCh <- rerr
		}
	}()
	return evCh, errCh, statsFn, cleanup, nil
}

type tailState struct {
	root        *os.Root
	file        *os.File
	ino         uint64
	offset      int64
	pending     []byte
	discardRest bool
	secWindow   int64
	secCount    int
}

func (s *AccessLogStreamer) runTailLoop(ctx context.Context, opts StreamOptions, rate int, poll time.Duration, startEnd bool, evCh chan<- AccessLogEvent, streamStats *slidingStats) error {
	root, err := os.OpenRoot(opts.BaseRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	ts := &tailState{root: root}
	defer ts.closeFile()

	if err := ts.openInitial(opts.RelPath, startEnd); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if opts.Ready != nil {
		close(opts.Ready)
	}

	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := s.pollOnce(ts, opts, rate, evCh, streamStats); err != nil {
				return err
			}
		}
	}
}

func (ts *tailState) closeFile() {
	if ts.file != nil {
		_ = ts.file.Close() //nolint:errcheck // best-effort close
		ts.file = nil
	}
	ts.ino = 0
	ts.offset = 0
	ts.pending = nil
	ts.discardRest = false
}

func (ts *tailState) openInitial(relPath string, seekEnd bool) error {
	f, err := ts.root.OpenFile(relPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close() //nolint:errcheck // best-effort close
		return fmt.Errorf("%s is not a regular file", relPath)
	}
	var ino uint64
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	var off int64
	if seekEnd {
		off, err = f.Seek(0, io.SeekEnd)
		if err != nil {
			_ = f.Close() //nolint:errcheck // best-effort close
			return err
		}
	}
	ts.file = f
	ts.ino = ino
	ts.offset = off
	ts.pending = nil
	ts.discardRest = false
	return nil
}

func (s *AccessLogStreamer) pollOnce(ts *tailState, opts StreamOptions, rate int, evCh chan<- AccessLogEvent, streamStats *slidingStats) error {
	stInfo, err := ts.root.Lstat(opts.RelPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Drain any remaining bytes from the rotated/unlinked old FD before waiting for recreation.
			if ts.file != nil {
				return s.drainFile(ts, opts, rate, evCh, streamStats)
			}
			return nil
		}
		return err
	}
	if stInfo.Mode()&os.ModeSymlink != 0 || !stInfo.Mode().IsRegular() {
		return fmt.Errorf("%w: %s became non-regular or symlink", ErrAccessLogOutsideRoot, opts.RelPath)
	}
	var diskIno uint64
	if st, ok := stInfo.Sys().(*syscall.Stat_t); ok {
		diskIno = st.Ino
	}

	if ts.file == nil || diskIno != ts.ino {
		if ts.file != nil {
			// Drain remaining unread lines from the old inode before switching to the new file.
			if derr := s.drainFile(ts, opts, rate, evCh, streamStats); derr != nil {
				return derr
			}
		}
		ts.closeFile()
		if err := ts.openInitial(opts.RelPath, false); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
	} else if stInfo.Size() < ts.offset {
		// Copytruncate rotation detected.
		if _, serr := ts.file.Seek(0, io.SeekStart); serr != nil {
			return serr
		}
		ts.offset = 0
		ts.pending = nil
		ts.discardRest = false
	}

	return s.drainFile(ts, opts, rate, evCh, streamStats)
}

func (s *AccessLogStreamer) drainFile(ts *tailState, opts StreamOptions, rate int, evCh chan<- AccessLogEvent, streamStats *slidingStats) error {
	buf := make([]byte, 4096)
	for step := 0; step < maxAccessLogDrainStep; step++ {
		n, rerr := ts.file.Read(buf)
		if n > 0 {
			ts.offset += int64(n)
			if err := s.consumeBytes(ts, buf[:n], opts, rate, evCh, streamStats); err != nil {
				return err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, syscall.EAGAIN) {
				return nil
			}
			return rerr
		}
	}
	return nil
}

func (s *AccessLogStreamer) consumeBytes(ts *tailState, chunk []byte, opts StreamOptions, rate int, evCh chan<- AccessLogEvent, streamStats *slidingStats) error {
	data := chunk
	for len(data) > 0 {
		if ts.discardRest {
			nl := bytes.IndexByte(data, '\n')
			if nl < 0 {
				return nil
			}
			ts.discardRest = false
			data = data[nl+1:]
			continue
		}
		nl := bytes.IndexByte(data, '\n')
		if nl < 0 {
			remain := maxAccessLogScanBytes - len(ts.pending)
			if len(data) >= remain {
				ts.pending = append(ts.pending, data[:remain]...)
				if err := s.emitLine(ts, string(ts.pending), opts, rate, evCh, streamStats); err != nil {
					return err
				}
				ts.pending = nil
				ts.discardRest = true
				return nil
			}
			ts.pending = append(ts.pending, data...)
			return nil
		}
		linePart := data[:nl]
		data = data[nl+1:]
		if len(ts.pending)+len(linePart) > maxAccessLogScanBytes {
			remain := maxAccessLogScanBytes - len(ts.pending)
			if remain > 0 {
				ts.pending = append(ts.pending, linePart[:remain]...)
			}
			if err := s.emitLine(ts, string(ts.pending), opts, rate, evCh, streamStats); err != nil {
				return err
			}
			ts.pending = nil
			continue
		}
		fullLine := linePart
		if len(ts.pending) > 0 {
			combined := make([]byte, len(ts.pending)+len(linePart))
			copy(combined, ts.pending)
			copy(combined[len(ts.pending):], linePart)
			fullLine = combined
			ts.pending = nil
		}
		if err := s.emitLine(ts, string(fullLine), opts, rate, evCh, streamStats); err != nil {
			return err
		}
	}
	return nil
}

func (s *AccessLogStreamer) emitLine(ts *tailState, rawLine string, opts StreamOptions, rate int, evCh chan<- AccessLogEvent, streamStats *slidingStats) error {
	if strings.TrimSpace(rawLine) == "" {
		return nil
	}
	ev := ParseAccessLogLine(rawLine, !opts.IncludeQuery)
	streamStats.record(ev)

	nowSec := s.nowFn().Unix()
	if nowSec != ts.secWindow {
		ts.secWindow = nowSec
		ts.secCount = 0
	}
	if ts.secCount >= rate {
		streamStats.addDropped()
		return nil
	}
	ts.secCount++

	select {
	case evCh <- ev:
		return nil
	default:
		return ErrSlowClient
	}
}
