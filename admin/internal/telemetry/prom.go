package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/web-casa/litehttpd/admin/internal/shm"
)

const (
	// MaxPromVHosts caps distinct vhost label sets exported to Prometheus.
	MaxPromVHosts = 128
	// MaxPromExtApps caps distinct extapp label sets exported to Prometheus.
	MaxPromExtApps = 128
	// MaxPromBackends caps distinct upstream backend label sets exported to Prometheus.
	MaxPromBackends = 256
	// MaxPromCerts caps distinct certificate domain label sets exported to Prometheus.
	MaxPromCerts = 256
	// MaxPromLabelBytes caps every escaped Prometheus label value length in bytes.
	MaxPromLabelBytes = 128
	// MaxPromOutputBytes caps total Prometheus text response size at 1 MiB.
	MaxPromOutputBytes = 1 << 20

	promTruncatedMarker = "# HELP litehttpd_metrics_truncated Whether output was truncated by cardinality or byte limits.\n# TYPE litehttpd_metrics_truncated gauge\nlitehttpd_metrics_truncated 1\n"
	promHashSuffixLen   = 9 // "~" + 8 hex chars of SHA-256
)

// PromCert summarizes a managed TLS certificate expiry for Prometheus export.
type PromCert struct {
	Domain        string
	DaysRemaining float64
}

// PromUpstream summarizes one upstream backend health probe for Prometheus export.
type PromUpstream struct {
	Site      string
	Backend   string
	Healthy   bool
	LatencyMs float64
}

// PromAlerts holds aggregate alert delivery counters.
type PromAlerts struct {
	SentTotal    uint64
	DroppedTotal uint64
}

// PromInput aggregates all low-cardinality inputs rendered by RenderPrometheus.
type PromInput struct {
	SHM       *shm.Metrics
	RTReport  *shm.RTReportSnapshot
	System    *shm.SystemStats
	Certs     []PromCert
	Upstreams []PromUpstream
	Alerts    PromAlerts
}

type promWriter struct {
	buf      bytes.Buffer
	limit    int
	capped   bool
	byteFull bool
}

func newPromWriter() *promWriter {
	return &promWriter{
		limit: MaxPromOutputBytes - len(promTruncatedMarker),
	}
}

func (w *promWriter) writeHeader(name, mtype, help string) {
	var tmp strings.Builder
	tmp.WriteString("# HELP ")
	tmp.WriteString(name)
	tmp.WriteByte(' ')
	tmp.WriteString(help)
	tmp.WriteByte('\n')
	tmp.WriteString("# TYPE ")
	tmp.WriteString(name)
	tmp.WriteByte(' ')
	tmp.WriteString(mtype)
	tmp.WriteByte('\n')
	w.writeRaw(tmp.String())
}

func (w *promWriter) writeRaw(s string) {
	if w.byteFull {
		return
	}
	if w.buf.Len()+len(s) > w.limit {
		w.byteFull = true
		return
	}
	w.buf.WriteString(s)
}

func (w *promWriter) writeUint(name, labels string, val uint64) {
	w.writeRaw(formatSampleLine(name, labels, strconv.FormatUint(val, 10)))
}

func (w *promWriter) writeFloat(name, labels string, val float64) {
	if math.IsNaN(val) || math.IsInf(val, 0) {
		val = 0
	}
	w.writeRaw(formatSampleLine(name, labels, strconv.FormatFloat(val, 'g', -1, 64)))
}

func formatSampleLine(name, labels, value string) string {
	if labels == "" {
		return name + " " + value + "\n"
	}
	return name + "{" + labels + "} " + value + "\n"
}

// EscapePromLabel escapes a Prometheus label value per 0.0.4 rules (\, ", \n),
// replaces all other ASCII control bytes (< 0x20 and 0x7f) with a space,
// and truncates UTF-8-safely so the escaped result is strictly <= MaxPromLabelBytes.
// When truncation occurs, a stable "~<sha256[:8]>" suffix is appended and truncated is true.
func EscapePromLabel(raw string) (val string, truncated bool) {
	var full strings.Builder
	var prefix strings.Builder
	prefixLimit := MaxPromLabelBytes - promHashSuffixLen
	exceeded := false
	prefixClosed := false

	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRuneInString(raw[i:])
		if r == utf8.RuneError && size == 1 {
			i++
			continue
		}
		var enc string
		switch {
		case r == '\\':
			enc = `\\`
		case r == '"':
			enc = `\"`
		case r == '\n':
			enc = `\n`
		case r < 0x20 || r == 0x7f:
			enc = " "
		default:
			enc = raw[i : i+size]
		}
		if !exceeded {
			if full.Len()+len(enc) > MaxPromLabelBytes {
				exceeded = true
			} else {
				full.WriteString(enc)
			}
		}
		if !prefixClosed {
			if prefix.Len()+len(enc) > prefixLimit {
				prefixClosed = true
			} else {
				prefix.WriteString(enc)
			}
		}
		if exceeded && prefixClosed {
			break
		}
		i += size
	}
	if !exceeded {
		return full.String(), false
	}
	sum := sha256.Sum256([]byte(raw))
	return prefix.String() + "~" + hex.EncodeToString(sum[:])[:8], true
}

func escapeLabelForWriter(w *promWriter, raw string) string {
	val, trunc := EscapePromLabel(raw)
	if trunc {
		w.capped = true
	}
	return val
}

// RenderPrometheus renders standard Prometheus 0.0.4 exposition text with strict
// cardinality caps and a hard 1 MiB output budget. No URI/client-IP labels exist.
func RenderPrometheus(in PromInput) []byte {
	w := newPromWriter()
	writeSHMMetrics(w, in.SHM)
	writeOLSMetrics(w, in.System, in.RTReport)
	writeVHostMetrics(w, in.RTReport)
	writeExtAppMetrics(w, in.RTReport)
	writeCertMetrics(w, in.Certs)
	writeUpstreamMetrics(w, in.Upstreams)
	writeAlertMetrics(w, in.Alerts)

	if w.capped || w.byteFull {
		w.buf.WriteString(promTruncatedMarker)
	}
	return w.buf.Bytes()
}

func writeSHMMetrics(w *promWriter, m *shm.Metrics) {
	if m == nil || !m.Available {
		return
	}
	counters := []struct {
		name string
		help string
		val  uint64
	}{
		{"litehttpd_shm_requests_total", "Total requests observed by LiteHTTPD SHM.", m.RequestsTotal},
		{"litehttpd_shm_htaccess_evals_total", "Total .htaccess evaluations.", m.HtaccessEvalsTotal},
		{"litehttpd_shm_htaccess_cache_hits_total", "Total .htaccess cache hits.", m.HtaccessCacheHitsTotal},
		{"litehttpd_shm_htaccess_cache_misses_total", "Total .htaccess cache misses.", m.HtaccessCacheMissesTotal},
		{"litehttpd_shm_bc_triggered_total", "Total bot challenges triggered.", m.BCTriggeredTotal},
		{"litehttpd_shm_bc_denied_total", "Total requests denied by bot challenge.", m.BCDeniedTotal},
		{"litehttpd_shm_bc_fail_closed_total", "Total bot challenge fail-closed denials.", m.BCFailClosedTotal},
		{"litehttpd_shm_ratelimit_allowed_total", "Total requests allowed by rate limiting.", m.RateLimitAllowedTotal},
		{"litehttpd_shm_ratelimit_blocked_total", "Total requests blocked by rate limiting.", m.RateLimitBlockedTotal},
		{"litehttpd_shm_bruteforce_blocked_total", "Total requests blocked by brute-force protection.", m.BruteForceBlockedTotal},
		{"litehttpd_shm_auth_passed_total", "Total authenticated requests passed.", m.AuthPassedTotal},
		{"litehttpd_shm_auth_denied_total", "Total authentication failures denied.", m.AuthDeniedTotal},
	}
	w.writeHeader("litehttpd_shm_up", "gauge", "Whether LiteHTTPD metrics SHM is readable.")
	w.writeUint("litehttpd_shm_up", "", 1)
	for _, c := range counters {
		w.writeHeader(c.name, "counter", c.help)
		w.writeUint(c.name, "", c.val)
	}
	if m.HasCL6 {
		w.writeHeader("litehttpd_shm_firewalld_notify_errors_total", "counter", "Total firewalld escalation notify errors.")
		w.writeUint("litehttpd_shm_firewalld_notify_errors_total", "", m.FirewalldNotifyErrorsTotal)
	}
	if m.HasCL7 {
		w.writeHeader("litehttpd_shm_ai_policy_denied_total", "counter", "Total requests denied by AI policy.")
		w.writeUint("litehttpd_shm_ai_policy_denied_total", "", m.AIPolicyDeniedTotal)
	}
	if m.HasCL8 {
		w.writeHeader("litehttpd_shm_verified_bot_spoofed_total", "counter", "Total spoofed bot detections.")
		w.writeUint("litehttpd_shm_verified_bot_spoofed_total", "", m.VerifiedBotSpoofedTotal)
	}
	if m.HasCL9 {
		w.writeHeader("litehttpd_shm_policy_epoch", "gauge", "Current CL9 policy epoch counter.")
		w.writeUint("litehttpd_shm_policy_epoch", "", m.PolicyEpoch)
	}
	if m.HasCL10 {
		w.writeHeader("litehttpd_edge_auth_pass_total", "counter", "Total requests passed by native Edge Auth.")
		w.writeUint("litehttpd_edge_auth_pass_total", "", m.EdgeAuthPass)
		w.writeHeader("litehttpd_edge_auth_deny_total", "counter", "Total requests denied by native Edge Auth.")
		w.writeUint("litehttpd_edge_auth_deny_total", "", m.EdgeAuthDeny)
		w.writeHeader("litehttpd_edge_auth_ratelimit_total", "counter", "Total requests rate-limited by native Edge Auth.")
		w.writeUint("litehttpd_edge_auth_ratelimit_total", "", m.EdgeAuthRateLimit)
	}
}

func writeOLSMetrics(w *promWriter, sys *shm.SystemStats, rt *shm.RTReportSnapshot) {
	if sys != nil {
		running := uint64(0)
		if sys.OLSRunning {
			running = 1
		}
		w.writeHeader("litehttpd_ols_running", "gauge", "Whether OpenLiteSpeed master process is running.")
		w.writeUint("litehttpd_ols_running", "", running)
		w.writeHeader("litehttpd_ols_workers", "gauge", "Detected OpenLiteSpeed worker process count.")
		if sys.OLSWorkers > 0 {
			w.writeUint("litehttpd_ols_workers", "", uint64(sys.OLSWorkers))
		} else {
			w.writeUint("litehttpd_ols_workers", "", 0)
		}
	}
	if rt == nil {
		return
	}
	w.writeHeader("litehttpd_ols_worker_files", "gauge", "Number of valid RTReport worker files aggregated.")
	w.writeUint("litehttpd_ols_worker_files", "", uint64(max(0, rt.WorkerFiles)))
	w.writeHeader("litehttpd_ols_stale_files", "gauge", "Number of stale RTReport files skipped.")
	w.writeUint("litehttpd_ols_stale_files", "", uint64(max(0, rt.StaleFiles)))

	gauges := []struct {
		name string
		help string
		val  uint64
	}{
		{"litehttpd_ols_bps_in", "Aggregated plaintext bytes per second in.", rt.BPSIn},
		{"litehttpd_ols_bps_out", "Aggregated plaintext bytes per second out.", rt.BPSOut},
		{"litehttpd_ols_ssl_bps_in", "Aggregated TLS bytes per second in.", rt.SSLBPSIn},
		{"litehttpd_ols_ssl_bps_out", "Aggregated TLS bytes per second out.", rt.SSLBPSOut},
		{"litehttpd_ols_max_conn", "Aggregated max plaintext connections.", rt.MaxConn},
		{"litehttpd_ols_max_ssl_conn", "Aggregated max TLS connections.", rt.MaxSSLConn},
		{"litehttpd_ols_plain_conn", "Aggregated active plaintext connections.", rt.PlainConn},
		{"litehttpd_ols_avail_conn", "Aggregated available plaintext connections.", rt.AvailConn},
		{"litehttpd_ols_idle_conn", "Aggregated idle connections.", rt.IdleConn},
		{"litehttpd_ols_ssl_conn", "Aggregated active TLS connections.", rt.SSLConn},
		{"litehttpd_ols_avail_ssl", "Aggregated available TLS connections.", rt.AvailSSL},
		{"litehttpd_ols_req_processing", "Global requests currently processing.", rt.GlobalReqRate.ReqProcessing},
	}
	for _, g := range gauges {
		w.writeHeader(g.name, "gauge", g.help)
		w.writeUint(g.name, "", g.val)
	}
	w.writeHeader("litehttpd_ols_req_per_sec", "gauge", "Global sampled requests per second.")
	w.writeFloat("litehttpd_ols_req_per_sec", "", rt.GlobalReqRate.ReqPerSec)
	w.writeHeader("litehttpd_ols_tot_reqs_total", "counter", "Global cumulative requests sampled from RTReport.")
	w.writeUint("litehttpd_ols_tot_reqs_total", "", rt.GlobalReqRate.TotReqs)
	w.writeHeader("litehttpd_ols_pub_cache_hits_per_sec", "gauge", "Global public cache hits per second.")
	w.writeFloat("litehttpd_ols_pub_cache_hits_per_sec", "", rt.GlobalReqRate.PubCacheHitsPerSec)
	w.writeHeader("litehttpd_ols_private_cache_hits_per_sec", "gauge", "Global private cache hits per second.")
	w.writeFloat("litehttpd_ols_private_cache_hits_per_sec", "", rt.GlobalReqRate.PrivateCacheHitsPerSec)
	w.writeHeader("litehttpd_ols_static_hits_per_sec", "gauge", "Global static hits per second.")
	w.writeFloat("litehttpd_ols_static_hits_per_sec", "", rt.GlobalReqRate.StaticHitsPerSec)
}

func writeVHostMetrics(w *promWriter, rt *shm.RTReportSnapshot) {
	if rt == nil || len(rt.VHostRates) == 0 {
		return
	}
	type item struct {
		labels string
		vr     shm.RTReqRate
	}
	seen := make(map[string]bool, min(len(rt.VHostRates), MaxPromVHosts))
	items := make([]item, 0, min(len(rt.VHostRates), MaxPromVHosts))
	for _, vr := range rt.VHostRates {
		labels := `vhost="` + escapeLabelForWriter(w, vr.VHost) + `"`
		if seen[labels] {
			w.capped = true
			continue
		}
		if len(items) >= MaxPromVHosts {
			w.capped = true
			break
		}
		seen[labels] = true
		items = append(items, item{labels: labels, vr: vr})
	}
	if len(items) == 0 {
		return
	}

	w.writeHeader("litehttpd_vhost_req_per_sec", "gauge", "Sampled requests per second per virtual host.")
	for _, it := range items {
		w.writeFloat("litehttpd_vhost_req_per_sec", it.labels, it.vr.ReqPerSec)
	}
	w.writeHeader("litehttpd_vhost_req_processing", "gauge", "Requests currently processing per virtual host.")
	for _, it := range items {
		w.writeUint("litehttpd_vhost_req_processing", it.labels, it.vr.ReqProcessing)
	}
	w.writeHeader("litehttpd_vhost_tot_reqs_total", "counter", "Cumulative sampled requests per virtual host.")
	for _, it := range items {
		w.writeUint("litehttpd_vhost_tot_reqs_total", it.labels, it.vr.TotReqs)
	}
	w.writeHeader("litehttpd_vhost_pub_cache_hits_per_sec", "gauge", "Sampled public cache hits per second per virtual host.")
	for _, it := range items {
		w.writeFloat("litehttpd_vhost_pub_cache_hits_per_sec", it.labels, it.vr.PubCacheHitsPerSec)
	}
	w.writeHeader("litehttpd_vhost_static_hits_per_sec", "gauge", "Sampled static hits per second per virtual host.")
	for _, it := range items {
		w.writeFloat("litehttpd_vhost_static_hits_per_sec", it.labels, it.vr.StaticHitsPerSec)
	}
}

func writeExtAppMetrics(w *promWriter, rt *shm.RTReportSnapshot) {
	if rt == nil || len(rt.ExtApps) == 0 {
		return
	}
	type item struct {
		labels string
		app    shm.RTExtApp
	}
	seen := make(map[string]bool, min(len(rt.ExtApps), MaxPromExtApps))
	items := make([]item, 0, min(len(rt.ExtApps), MaxPromExtApps))
	for _, a := range rt.ExtApps {
		name := escapeLabelForWriter(w, a.Name)
		typ := escapeLabelForWriter(w, a.Type)
		vhost := escapeLabelForWriter(w, a.VHost)
		// Sorted label key order: name, type, vhost.
		labels := `name="` + name + `",type="` + typ + `",vhost="` + vhost + `"`
		if seen[labels] {
			w.capped = true
			continue
		}
		if len(items) >= MaxPromExtApps {
			w.capped = true
			break
		}
		seen[labels] = true
		items = append(items, item{labels: labels, app: a})
	}
	if len(items) == 0 {
		return
	}

	w.writeHeader("litehttpd_extapp_cmax_conn", "gauge", "ExtApp configured max connections.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_cmax_conn", it.labels, it.app.CMaxConn)
	}
	w.writeHeader("litehttpd_extapp_emax_conn", "gauge", "ExtApp effective max connections.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_emax_conn", it.labels, it.app.EMaxConn)
	}
	w.writeHeader("litehttpd_extapp_pool_size", "gauge", "ExtApp pool size.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_pool_size", it.labels, it.app.PoolSize)
	}
	w.writeHeader("litehttpd_extapp_inuse_conn", "gauge", "ExtApp in-use connections.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_inuse_conn", it.labels, it.app.InUseConn)
	}
	w.writeHeader("litehttpd_extapp_idle_conn", "gauge", "ExtApp idle connections.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_idle_conn", it.labels, it.app.IdleConn)
	}
	w.writeHeader("litehttpd_extapp_waitq_depth", "gauge", "ExtApp wait queue depth.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_waitq_depth", it.labels, it.app.WaitQDepth)
	}
	w.writeHeader("litehttpd_extapp_req_per_sec", "gauge", "ExtApp sampled requests per second.")
	for _, it := range items {
		w.writeFloat("litehttpd_extapp_req_per_sec", it.labels, it.app.ReqPerSec)
	}
	w.writeHeader("litehttpd_extapp_tot_reqs_total", "counter", "ExtApp cumulative sampled requests.")
	for _, it := range items {
		w.writeUint("litehttpd_extapp_tot_reqs_total", it.labels, it.app.TotReqs)
	}
}

func writeCertMetrics(w *promWriter, certs []PromCert) {
	if len(certs) == 0 {
		return
	}
	type item struct {
		labels string
		cert   PromCert
	}
	seen := make(map[string]bool, min(len(certs), MaxPromCerts))
	items := make([]item, 0, min(len(certs), MaxPromCerts))
	for _, c := range certs {
		labels := `domain="` + escapeLabelForWriter(w, c.Domain) + `"`
		if seen[labels] {
			w.capped = true
			continue
		}
		if len(items) >= MaxPromCerts {
			w.capped = true
			break
		}
		seen[labels] = true
		items = append(items, item{labels: labels, cert: c})
	}
	if len(items) == 0 {
		return
	}

	w.writeHeader("litehttpd_cert_days_remaining", "gauge", "Days remaining until managed TLS certificate expiry.")
	for _, it := range items {
		w.writeFloat("litehttpd_cert_days_remaining", it.labels, it.cert.DaysRemaining)
	}
}

func writeUpstreamMetrics(w *promWriter, upstreams []PromUpstream) {
	if len(upstreams) == 0 {
		return
	}
	type item struct {
		labels string
		up     PromUpstream
	}
	seen := make(map[string]bool, min(len(upstreams), MaxPromBackends))
	items := make([]item, 0, min(len(upstreams), MaxPromBackends))
	for _, u := range upstreams {
		backend := escapeLabelForWriter(w, u.Backend)
		site := escapeLabelForWriter(w, u.Site)
		// Sorted label key order: backend, site.
		labels := `backend="` + backend + `",site="` + site + `"`
		if seen[labels] {
			w.capped = true
			continue
		}
		if len(items) >= MaxPromBackends {
			w.capped = true
			break
		}
		seen[labels] = true
		items = append(items, item{labels: labels, up: u})
	}
	if len(items) == 0 {
		return
	}

	w.writeHeader("litehttpd_upstream_healthy", "gauge", "Whether an upstream backend is healthy (1=up, 0=down).")
	for _, it := range items {
		val := uint64(0)
		if it.up.Healthy {
			val = 1
		}
		w.writeUint("litehttpd_upstream_healthy", it.labels, val)
	}
	w.writeHeader("litehttpd_upstream_latency_ms", "gauge", "Latest upstream probe latency in milliseconds.")
	for _, it := range items {
		w.writeFloat("litehttpd_upstream_latency_ms", it.labels, it.up.LatencyMs)
	}
}

func writeAlertMetrics(w *promWriter, a PromAlerts) {
	w.writeHeader("litehttpd_alerts_sent_total", "counter", "Total alert notifications delivered.")
	w.writeUint("litehttpd_alerts_sent_total", "", a.SentTotal)
	w.writeHeader("litehttpd_alerts_dropped_total", "counter", "Total alert notifications dropped due to full queue.")
	w.writeUint("litehttpd_alerts_dropped_total", "", a.DroppedTotal)
}
