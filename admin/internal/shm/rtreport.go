package shm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultRTReportDir is the standard OpenLiteSpeed runtime report directory.
	DefaultRTReportDir = "/tmp/lshttpd"
	// MaxRTReportFiles caps how many .rtreport* files are inspected per snapshot.
	MaxRTReportFiles = 64
	// MaxRTReportBytes caps the maximum size accepted for a single .rtreport* file (1 MiB).
	MaxRTReportBytes int64 = 1 << 20
	// RTReportStaleAge is the maximum age before a worker report is skipped as stale.
	RTReportStaleAge = 30 * time.Second
)

// defaultSHMRTReportDirs lists the standard OpenLiteSpeed SHM status directories
// where real regular .rtreport* files reside when /tmp/lshttpd/.rtreport* are symlinks.
var defaultSHMRTReportDirs = []string{
	"/dev/shm/ols/status",
	"/dev/shm/lsws/status",
}

var (
	// ErrRTReportUnavailable indicates the runtime report directory cannot be opened or is unsafe.
	ErrRTReportUnavailable = errors.New("rtreport directory unavailable")
)

// RTReqRate holds request rate and cache-hit metrics from a REQ_RATE line.
// For the global summary (REQ_RATE []), VHost is empty.
type RTReqRate struct {
	VHost                  string  `json:"vhost,omitempty"`
	ReqProcessing          uint64  `json:"req_processing"`
	ReqPerSec              float64 `json:"req_per_sec"`
	TotReqs                uint64  `json:"tot_reqs"`
	PubCacheHitsPerSec     float64 `json:"pub_cache_hits_per_sec"`
	TotalPubCacheHits      uint64  `json:"total_pub_cache_hits"`
	PrivateCacheHitsPerSec float64 `json:"private_cache_hits_per_sec"`
	TotalPrivateCacheHits  uint64  `json:"total_private_cache_hits"`
	StaticHitsPerSec       float64 `json:"static_hits_per_sec"`
	TotalStaticHits        uint64  `json:"total_static_hits"`
}

// RTExtApp holds external application pool metrics from an EXTAPP line.
type RTExtApp struct {
	Type       string  `json:"type"`
	VHost      string  `json:"vhost,omitempty"`
	Name       string  `json:"name"`
	CMaxConn   uint64  `json:"cmax_conn"`
	EMaxConn   uint64  `json:"emax_conn"`
	PoolSize   uint64  `json:"pool_size"`
	InUseConn  uint64  `json:"inuse_conn"`
	IdleConn   uint64  `json:"idle_conn"`
	WaitQDepth uint64  `json:"waitq_depth"`
	ReqPerSec  float64 `json:"req_per_sec"`
	TotReqs    uint64  `json:"tot_reqs"`
}

// RTReportSnapshot represents an aggregated, sampled view across all valid OLS
// worker .rtreport* files. Values are explicitly sampled and must not drive
// automated backend ejection directly.
type RTReportSnapshot struct {
	Sampled         bool        `json:"sampled"`
	WorkerFiles     int         `json:"worker_files"`
	StaleFiles      int         `json:"stale_files"`
	IncompleteFiles int         `json:"incomplete_files"`
	TruncatedFiles  bool        `json:"truncated_files,omitempty"`
	CollectedAt     time.Time   `json:"collected_at"`
	Version         string      `json:"version,omitempty"`
	Uptime          string      `json:"uptime,omitempty"`
	BPSIn           uint64      `json:"bps_in"`
	BPSOut          uint64      `json:"bps_out"`
	SSLBPSIn        uint64      `json:"ssl_bps_in"`
	SSLBPSOut       uint64      `json:"ssl_bps_out"`
	MaxConn         uint64      `json:"max_conn"`
	MaxSSLConn      uint64      `json:"max_ssl_conn"`
	PlainConn       uint64      `json:"plain_conn"`
	AvailConn       uint64      `json:"avail_conn"`
	IdleConn        uint64      `json:"idle_conn"`
	SSLConn         uint64      `json:"ssl_conn"`
	AvailSSL        uint64      `json:"avail_ssl"`
	GlobalReqRate   RTReqRate   `json:"global_req_rate"`
	VHostRates      []RTReqRate `json:"vhost_rates"`
	ExtApps         []RTExtApp  `json:"ext_apps"`
}

type fileIdentity struct {
	ino   uint64
	size  int64
	mtime time.Time
}

type rtFileResult int

const (
	rtFileOK rtFileResult = iota
	rtFileStale
	rtFileIncomplete
	rtFileRejected
)

type rtReportParsed struct {
	version    string
	uptime     string
	bpsIn      uint64
	bpsOut     uint64
	sslBPSIn   uint64
	sslBPSOut  uint64
	maxConn    uint64
	maxSSLConn uint64
	plainConn  uint64
	availConn  uint64
	idleConn   uint64
	sslConn    uint64
	availSSL   uint64
	globalRate RTReqRate
	hasGlobal  bool
	vhostRates []RTReqRate
	extApps    []RTExtApp
}

type extAppKey struct {
	typ   string
	vhost string
	name  string
}

// ReadRTReport safely reads and aggregates .rtreport and .rtreport.<digits> files
// from dir (defaulting to /tmp/lshttpd, falling back to OLS SHM status directories
// when /tmp/lshttpd/.rtreport* are symlinks) using os.OpenRoot confinement.
func ReadRTReport(dir string) (RTReportSnapshot, error) {
	return readRTReportWithFallback(dir, defaultSHMRTReportDirs, time.Now, nil)
}

func readRTReportWithHooks(dir string, nowFn func() time.Time, afterRead func(name string, attempt int)) (RTReportSnapshot, error) {
	return readRTReportWithFallback(dir, nil, nowFn, afterRead)
}

func readRTReportWithFallback(dir string, fallbackDirs []string, nowFn func() time.Time, afterRead func(name string, attempt int)) (RTReportSnapshot, error) {
	trimmed := strings.TrimSpace(dir)
	useFallback := trimmed == "" || trimmed == DefaultRTReportDir
	if trimmed == "" {
		trimmed = DefaultRTReportDir
	}
	snap, err := readRTReportFromDir(trimmed, nowFn, afterRead)
	if !useFallback || len(fallbackDirs) == 0 {
		return snap, err
	}
	if err == nil && (snap.WorkerFiles > 0 || snap.StaleFiles > 0 || snap.IncompleteFiles > 0) {
		return snap, nil
	}
	for _, cand := range fallbackDirs {
		fbSnap, fbErr := readRTReportFromDir(cand, nowFn, afterRead)
		if fbErr == nil && (fbSnap.WorkerFiles > 0 || fbSnap.StaleFiles > 0 || fbSnap.IncompleteFiles > 0) {
			return fbSnap, nil
		}
	}
	return snap, err
}

func readRTReportFromDir(dir string, nowFn func() time.Time, afterRead func(name string, attempt int)) (RTReportSnapshot, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultRTReportDir
	}
	now := nowFn().UTC()
	snap := RTReportSnapshot{
		Sampled:     true,
		CollectedAt: now,
		VHostRates:  []RTReqRate{},
		ExtApps:     []RTExtApp{},
	}

	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return snap, fmt.Errorf("%w: %s is not a real directory", ErrRTReportUnavailable, dir)
	}
	if dirInfo.Mode().Perm()&0o002 != 0 {
		return snap, fmt.Errorf("%w: %s must not be world-writable", ErrRTReportUnavailable, dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	candidates, truncated, err := listRTReportCandidates(dir)
	if err != nil {
		return snap, fmt.Errorf("%w: %w", ErrRTReportUnavailable, err)
	}
	snap.TruncatedFiles = truncated

	vhostAgg := make(map[string]RTReqRate)
	extAgg := make(map[extAppKey]RTExtApp)
	var bestUptimeSecs int64 = -1

	for _, name := range candidates {
		data, status := readConsistentRTFile(root, name, now, afterRead)
		switch status {
		case rtFileStale:
			snap.StaleFiles++
			continue
		case rtFileIncomplete:
			snap.IncompleteFiles++
			continue
		case rtFileRejected:
			continue
		}
		if !hasEOFSentinel(data) {
			snap.IncompleteFiles++
			continue
		}
		parsed := parseRTReport(data)
		snap.WorkerFiles++
		mergeParsedReport(&snap, parsed, vhostAgg, extAgg, &bestUptimeSecs)
	}

	finalizeAggregates(&snap, vhostAgg, extAgg)
	return snap, nil
}

func listRTReportCandidates(dir string) (files []string, truncated bool, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false, err
	}
	for _, ent := range entries {
		name := ent.Name()
		if isRTReportName(name) {
			files = append(files, name)
		}
	}
	sort.Slice(files, func(i, j int) bool {
		return compareRTNames(files[i], files[j])
	})
	if len(files) > MaxRTReportFiles {
		return files[:MaxRTReportFiles], true, nil
	}
	return files, false, nil
}

func isRTReportName(name string) bool {
	if name == ".rtreport" {
		return true
	}
	if !strings.HasPrefix(name, ".rtreport.") {
		return false
	}
	suffix := strings.TrimPrefix(name, ".rtreport.")
	if suffix == "" {
		return false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return false
		}
	}
	return true
}

func compareRTNames(a, b string) bool {
	if a == ".rtreport" {
		return b != ".rtreport"
	}
	if b == ".rtreport" {
		return false
	}
	na, erra := strconv.ParseUint(strings.TrimPrefix(a, ".rtreport."), 10, 64)
	nb, errb := strconv.ParseUint(strings.TrimPrefix(b, ".rtreport."), 10, 64)
	if erra == nil && errb == nil && na != nb {
		return na < nb
	}
	return a < b
}

func readConsistentRTFile(root *os.Root, name string, now time.Time, afterRead func(name string, attempt int)) ([]byte, rtFileResult) {
	for attempt := 0; attempt < 2; attempt++ {
		data, status, retry := readRTFileAttempt(root, name, now, attempt, afterRead)
		if !retry {
			return data, status
		}
	}
	return nil, rtFileStale
}

func readRTFileAttempt(root *os.Root, name string, now time.Time, attempt int, afterRead func(name string, attempt int)) (data []byte, status rtFileResult, retry bool) {
	f, err := root.OpenFile(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, rtFileRejected, false
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort close

	info1, err := f.Stat()
	if err != nil {
		return nil, rtFileRejected, false
	}
	id1, ok := regularFileIdentity(info1)
	if !ok {
		return nil, rtFileRejected, false
	}
	if info1.Size() > MaxRTReportBytes {
		return nil, rtFileRejected, false
	}
	if now.Sub(info1.ModTime()) > RTReportStaleAge {
		return nil, rtFileStale, false
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxRTReportBytes+1))
	if err != nil {
		return nil, rtFileRejected, false
	}
	if int64(len(raw)) > MaxRTReportBytes {
		return nil, rtFileRejected, false
	}
	if afterRead != nil {
		afterRead(name, attempt)
	}

	info2, err := root.Lstat(name)
	if err != nil {
		return nil, rtFileStale, true
	}
	id2, ok := regularFileIdentity(info2)
	if !ok {
		return nil, rtFileRejected, false
	}
	fInfo2, err := f.Stat()
	if err != nil {
		return nil, rtFileStale, true
	}
	idF2, ok := regularFileIdentity(fInfo2)
	if !ok {
		return nil, rtFileRejected, false
	}
	if id1 != id2 || id1 != idF2 {
		return nil, rtFileStale, true
	}
	return raw, rtFileOK, false
}

func regularFileIdentity(info os.FileInfo) (fileIdentity, bool) {
	if !info.Mode().IsRegular() {
		return fileIdentity{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return fileIdentity{}, false
	}
	return fileIdentity{
		ino:   st.Ino,
		size:  info.Size(),
		mtime: info.ModTime(),
	}, true
}

func hasEOFSentinel(data []byte) bool {
	trimmed := bytes.TrimRight(data, " \t\r\n")
	if len(trimmed) == 0 {
		return false
	}
	lastNL := bytes.LastIndexByte(trimmed, '\n')
	lastLine := trimmed
	if lastNL >= 0 {
		lastLine = trimmed[lastNL+1:]
	}
	return string(bytes.TrimSpace(lastLine)) == "EOF"
}

func parseRTReport(data []byte) rtReportParsed {
	var out rtReportParsed
	lines := strings.Split(string(data), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || line == "EOF" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "VERSION:"):
			out.version = strings.TrimSpace(strings.TrimPrefix(line, "VERSION:"))
		case strings.HasPrefix(line, "UPTIME:"):
			out.uptime = strings.TrimSpace(strings.TrimPrefix(line, "UPTIME:"))
		case strings.HasPrefix(line, "BPS_IN:"):
			parseBPSLine(line, &out)
		case strings.HasPrefix(line, "MAXCONN:"):
			parseConnLine(line, &out)
		case strings.HasPrefix(line, "REQ_RATE "):
			parseReqRateLine(line, &out)
		case strings.HasPrefix(line, "EXTAPP "):
			if app, ok := parseExtAppLine(line); ok {
				out.extApps = append(out.extApps, app)
			}
		}
	}
	return out
}

func parseBPSLine(line string, out *rtReportParsed) {
	for _, item := range strings.Split(line, ",") {
		k, v, ok := splitRTField(item)
		if !ok {
			continue
		}
		val, err := parseRTUint(v)
		if err != nil {
			continue
		}
		switch k {
		case "BPS_IN":
			out.bpsIn = val
		case "BPS_OUT":
			out.bpsOut = val
		case "SSL_BPS_IN":
			out.sslBPSIn = val
		case "SSL_BPS_OUT":
			out.sslBPSOut = val
		}
	}
}

func parseConnLine(line string, out *rtReportParsed) {
	for _, item := range strings.Split(line, ",") {
		k, v, ok := splitRTField(item)
		if !ok {
			continue
		}
		val, err := parseRTUint(v)
		if err != nil {
			continue
		}
		switch k {
		case "MAXCONN":
			out.maxConn = val
		case "MAXSSL_CONN":
			out.maxSSLConn = val
		case "PLAINCONN":
			out.plainConn = val
		case "AVAILCONN":
			out.availConn = val
		case "IDLECONN":
			out.idleConn = val
		case "SSLCONN":
			out.sslConn = val
		case "AVAILSSL":
			out.availSSL = val
		}
	}
}

func parseReqRateLine(line string, out *rtReportParsed) {
	rest := strings.TrimPrefix(line, "REQ_RATE ")
	vhost, fields, ok := consumeBracketToken(rest)
	if !ok {
		return
	}
	fields = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(fields), ":"))
	rate := RTReqRate{VHost: vhost}
	for _, item := range strings.Split(fields, ",") {
		k, v, fok := splitRTField(item)
		if !fok {
			continue
		}
		applyReqRateField(&rate, k, v)
	}
	if vhost == "" {
		// Global summary row (REQ_RATE []) is strictly kept separate from per-VHost rows.
		out.globalRate = rate
		out.hasGlobal = true
		return
	}
	out.vhostRates = append(out.vhostRates, rate)
}

func applyReqRateField(rate *RTReqRate, k, v string) {
	switch k {
	case "REQ_PROCESSING":
		if n, err := parseRTUint(v); err == nil {
			rate.ReqProcessing = n
		}
	case "REQ_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.ReqPerSec = f
		}
	case "TOT_REQS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotReqs = n
		}
	case "PUB_CACHE_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.PubCacheHitsPerSec = f
		}
	case "TOTAL_PUB_CACHE_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalPubCacheHits = n
		}
	case "PRIVATE_CACHE_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.PrivateCacheHitsPerSec = f
		}
	case "TOTAL_PRIVATE_CACHE_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalPrivateCacheHits = n
		}
	case "STATIC_HITS_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			rate.StaticHitsPerSec = f
		}
	case "TOTAL_STATIC_HITS":
		if n, err := parseRTUint(v); err == nil {
			rate.TotalStaticHits = n
		}
	}
}

func parseExtAppLine(line string) (RTExtApp, bool) {
	rest := strings.TrimPrefix(line, "EXTAPP ")
	typ, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	vhost, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	name, rest, ok := consumeBracketToken(rest)
	if !ok {
		return RTExtApp{}, false
	}
	fields := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), ":"))
	app := RTExtApp{Type: typ, VHost: vhost, Name: name}
	for _, item := range strings.Split(fields, ",") {
		k, v, fok := splitRTField(item)
		if !fok {
			continue
		}
		applyExtAppField(&app, k, v)
	}
	return app, true
}

func applyExtAppField(app *RTExtApp, k, v string) {
	switch k {
	case "CMAXCONN":
		if n, err := parseRTUint(v); err == nil {
			app.CMaxConn = n
		}
	case "EMAXCONN":
		if n, err := parseRTUint(v); err == nil {
			app.EMaxConn = n
		}
	case "POOL_SIZE":
		if n, err := parseRTUint(v); err == nil {
			app.PoolSize = n
		}
	case "INUSE_CONN":
		if n, err := parseRTUint(v); err == nil {
			app.InUseConn = n
		}
	case "IDLE_CONN":
		if n, err := parseRTUint(v); err == nil {
			app.IdleConn = n
		}
	case "WAITQUE_DEPTH", "WAITQ":
		if n, err := parseRTUint(v); err == nil {
			app.WaitQDepth = n
		}
	case "REQ_PER_SEC":
		if f, err := parseRTFloat(v); err == nil {
			app.ReqPerSec = f
		}
	case "TOT_REQS":
		if n, err := parseRTUint(v); err == nil {
			app.TotReqs = n
		}
	}
}

func consumeBracketToken(s string) (token, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if !strings.HasPrefix(s, "[") {
		return "", "", false
	}
	closeIdx := strings.IndexByte(s, ']')
	if closeIdx < 0 {
		return "", "", false
	}
	return strings.TrimSpace(s[1:closeIdx]), s[closeIdx+1:], true
}

func splitRTField(item string) (key, val string, ok bool) {
	idx := strings.IndexByte(item, ':')
	if idx < 0 {
		return "", "", false
	}
	key = strings.ToUpper(strings.TrimSpace(item[:idx]))
	val = strings.TrimSpace(item[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func parseRTUint(s string) (uint64, error) {
	return strconv.ParseUint(strings.TrimSpace(s), 10, 64)
}

const maxRTFloat = 1e12

func parseRTFloat(s string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxRTFloat {
		return 0, errors.New("invalid float metric")
	}
	return v, nil
}

func mergeParsedReport(snap *RTReportSnapshot, p rtReportParsed, vhostAgg map[string]RTReqRate, extAgg map[extAppKey]RTExtApp, bestUptimeSecs *int64) {
	if snap.Version == "" && p.version != "" {
		snap.Version = p.version
	}
	if p.uptime != "" {
		secs := parseUptimeSecs(p.uptime)
		if snap.Uptime == "" || (secs >= 0 && secs > *bestUptimeSecs) {
			snap.Uptime = p.uptime
			*bestUptimeSecs = secs
		}
	}
	snap.BPSIn += p.bpsIn
	snap.BPSOut += p.bpsOut
	snap.SSLBPSIn += p.sslBPSIn
	snap.SSLBPSOut += p.sslBPSOut
	snap.MaxConn += p.maxConn
	snap.MaxSSLConn += p.maxSSLConn
	snap.PlainConn += p.plainConn
	snap.AvailConn += p.availConn
	snap.IdleConn += p.idleConn
	snap.SSLConn += p.sslConn
	snap.AvailSSL += p.availSSL

	if p.hasGlobal {
		addReqRate(&snap.GlobalReqRate, p.globalRate)
	}
	for _, vr := range p.vhostRates {
		cur := vhostAgg[vr.VHost]
		cur.VHost = vr.VHost
		addReqRate(&cur, vr)
		vhostAgg[vr.VHost] = cur
	}
	for _, app := range p.extApps {
		key := extAppKey{typ: app.Type, vhost: app.VHost, name: app.Name}
		cur := extAgg[key]
		cur.Type = app.Type
		cur.VHost = app.VHost
		cur.Name = app.Name
		cur.CMaxConn += app.CMaxConn
		cur.EMaxConn += app.EMaxConn
		cur.PoolSize += app.PoolSize
		cur.InUseConn += app.InUseConn
		cur.IdleConn += app.IdleConn
		cur.WaitQDepth += app.WaitQDepth
		cur.ReqPerSec += app.ReqPerSec
		cur.TotReqs += app.TotReqs
		extAgg[key] = cur
	}
}

func addReqRate(dst *RTReqRate, src RTReqRate) {
	dst.ReqProcessing += src.ReqProcessing
	dst.ReqPerSec += src.ReqPerSec
	dst.TotReqs += src.TotReqs
	dst.PubCacheHitsPerSec += src.PubCacheHitsPerSec
	dst.TotalPubCacheHits += src.TotalPubCacheHits
	dst.PrivateCacheHitsPerSec += src.PrivateCacheHitsPerSec
	dst.TotalPrivateCacheHits += src.TotalPrivateCacheHits
	dst.StaticHitsPerSec += src.StaticHitsPerSec
	dst.TotalStaticHits += src.TotalStaticHits
}

func finalizeAggregates(snap *RTReportSnapshot, vhostAgg map[string]RTReqRate, extAgg map[extAppKey]RTExtApp) {
	if len(vhostAgg) > 0 {
		snap.VHostRates = make([]RTReqRate, 0, len(vhostAgg))
		for _, vr := range vhostAgg {
			snap.VHostRates = append(snap.VHostRates, vr)
		}
		sort.Slice(snap.VHostRates, func(i, j int) bool {
			return snap.VHostRates[i].VHost < snap.VHostRates[j].VHost
		})
	}
	if len(extAgg) > 0 {
		snap.ExtApps = make([]RTExtApp, 0, len(extAgg))
		for _, app := range extAgg {
			snap.ExtApps = append(snap.ExtApps, app)
		}
		sort.Slice(snap.ExtApps, func(i, j int) bool {
			if snap.ExtApps[i].VHost != snap.ExtApps[j].VHost {
				return snap.ExtApps[i].VHost < snap.ExtApps[j].VHost
			}
			if snap.ExtApps[i].Type != snap.ExtApps[j].Type {
				return snap.ExtApps[i].Type < snap.ExtApps[j].Type
			}
			return snap.ExtApps[i].Name < snap.ExtApps[j].Name
		})
	}
}

func parseUptimeSecs(raw string) int64 {
	s := strings.TrimSpace(raw)
	var days int64
	if idx := strings.Index(strings.ToLower(s), "day"); idx >= 0 {
		dStr := strings.TrimSpace(s[:idx])
		if d, err := strconv.ParseInt(dStr, 10, 64); err == nil && d >= 0 {
			days = d
		}
		if comma := strings.IndexByte(s[idx:], ','); comma >= 0 {
			s = strings.TrimSpace(s[idx+comma+1:])
		} else {
			return days * 86400
		}
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return -1
	}
	h, errh := strconv.ParseInt(strings.TrimSpace(parts[0]), 10, 64)
	m, errm := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	sec, errs := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
	if errh != nil || errm != nil || errs != nil || h < 0 || m < 0 || sec < 0 {
		return -1
	}
	return days*86400 + h*3600 + m*60 + sec
}
