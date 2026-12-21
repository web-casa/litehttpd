// Package healthmon runs active upstream health probes, maintains true 24-hour
// (288 x 5m) availability buckets, and provides opt-in per-site auto-ejection
// with conflict checking, cooldowns, startup reconciliation, and graceful shutdown.
package healthmon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/netguard"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// ConfigFile persists per-site health monitor configuration in state_dir.
	ConfigFile = "healthmon_config.json"
	// StateFile persists runtime-ejected backend state in state_dir.
	StateFile = "healthmon_state.json"

	// BucketCount and BucketDuration define a true 24-hour window (288 x 5m = 1440m).
	BucketCount    = 288
	BucketDuration = 5 * time.Minute

	DefaultIntervalSec      = 30
	MinIntervalSec          = 10
	MaxIntervalSec          = 300
	DefaultExpectedMin      = 200
	DefaultExpectedMax      = 399
	DefaultFailThreshold    = 3
	DefaultRecoverThreshold = 2
	DefaultCooldownSec      = 120
	MinCooldownSec          = 120
	DefaultGlobalCooldown   = 30 * time.Second
	DefaultProbeTimeout     = 3 * time.Second
	MaxConcurrentProbes     = 8
	defaultTickInterval     = 5 * time.Second
	maxStatusLineBytes      = 1024
)

// ErrValidation indicates malformed healthmon configuration input.
var ErrValidation = errors.New("validation error")

// ErrUDSPolicyRejected indicates a uds:// backend probe was blocked by netguard policy.
// Policy-blocked backends are surfaced distinctly and are never auto-ejected.
var ErrUDSPolicyRejected = errors.New("UDS probe rejected by netguard policy")

// SiteProvider decouples healthmon from concrete site.Manager implementations.
type SiteProvider interface {
	ListSites() ([]site.Site, error)
	GetVHConfETag(siteName string) (string, error)
	ApplyEjectedBackends(ctx context.Context, siteName string, expectedGen uint64, expectedVHETag string, ejectedIDs map[string]bool) error
}

// SiteConfig stores health monitoring and opt-in auto-ejection settings for a site.
type SiteConfig struct {
	Enabled          bool   `json:"enabled"`
	IntervalSec      int    `json:"interval_sec"`
	HealthPath       string `json:"health_path"`
	ExpectedMin      int    `json:"expected_min"`
	ExpectedMax      int    `json:"expected_max"`
	AutoEject        bool   `json:"auto_eject"`
	FailThreshold    int    `json:"fail_threshold"`
	RecoverThreshold int    `json:"recover_threshold"`
	CooldownSec      int    `json:"cooldown_sec"`
}

// DefaultSiteConfig returns safe read-only defaults for a proxy site.
func DefaultSiteConfig() SiteConfig {
	return SiteConfig{
		Enabled:          true,
		IntervalSec:      DefaultIntervalSec,
		HealthPath:       "/",
		ExpectedMin:      DefaultExpectedMin,
		ExpectedMax:      DefaultExpectedMax,
		AutoEject:        false,
		FailThreshold:    DefaultFailThreshold,
		RecoverThreshold: DefaultRecoverThreshold,
		CooldownSec:      DefaultCooldownSec,
	}
}

// Validate checks bounds and path safety on SiteConfig.
func (c SiteConfig) Validate() error {
	if c.IntervalSec < MinIntervalSec || c.IntervalSec > MaxIntervalSec {
		return fmt.Errorf("%w: interval_sec must be between %d and %d", ErrValidation, MinIntervalSec, MaxIntervalSec)
	}
	if !strings.HasPrefix(c.HealthPath, "/") || strings.ContainsAny(c.HealthPath, "\r\n\x00 \t") {
		return fmt.Errorf("%w: health_path must start with '/' and contain no whitespace or control characters", ErrValidation)
	}
	if c.ExpectedMin < 100 || c.ExpectedMax > 599 || c.ExpectedMin > c.ExpectedMax {
		return fmt.Errorf("%w: expected status range must be 100..599 with expected_min <= expected_max", ErrValidation)
	}
	if c.FailThreshold < 1 || c.FailThreshold > 100 {
		return fmt.Errorf("%w: fail_threshold must be between 1 and 100", ErrValidation)
	}
	if c.RecoverThreshold < 1 || c.RecoverThreshold > 100 {
		return fmt.Errorf("%w: recover_threshold must be between 1 and 100", ErrValidation)
	}
	if c.CooldownSec < MinCooldownSec || c.CooldownSec > 3600 {
		return fmt.Errorf("%w: cooldown_sec must be between %d and 3600", ErrValidation, MinCooldownSec)
	}
	return nil
}

// EjectedBackend records a backend currently excluded from vhconf.conf at runtime.
type EjectedBackend struct {
	BackendID      string `json:"backend_id"`
	SiteGeneration uint64 `json:"site_generation"`
	VHConfETag     string `json:"vhconf_etag"`
	EjectedAt      string `json:"ejected_at"`
	LastReloadAt   string `json:"last_reload_at"`
}

// SiteRuntimeState persists runtime ejection records per site.
type SiteRuntimeState struct {
	EjectedBackends []EjectedBackend `json:"ejected_backends,omitempty"`
	LastReloadAt    string           `json:"last_reload_at,omitempty"`
}

type configStore struct {
	Sites map[string]SiteConfig `json:"sites"`
}

type stateStore struct {
	Sites        map[string]SiteRuntimeState `json:"sites"`
	LastReloadAt string                      `json:"last_reload_at,omitempty"`
}

// Bucket captures aggregated probe results for one 5-minute time bucket.
type Bucket struct {
	Timestamp int64 `json:"ts"`
	Total     int   `json:"total"`
	OK        int   `json:"ok"`
	SumRTMs   int64 `json:"sum_rt_ms"`
	MaxRTMs   int64 `json:"max_rt_ms"`
}

// ProbeResult describes a single probe outcome for one backend.
type ProbeResult struct {
	Healthy       bool   `json:"healthy"`
	StatusCode    int    `json:"status_code,omitempty"`
	RTMs          int64  `json:"rt_ms"`
	Error         string `json:"error,omitempty"`
	CheckedAt     string `json:"checked_at"`
	PolicyBlocked bool   `json:"policy_blocked,omitempty"`
}

// BackendStatus summarizes current health and 24-hour availability for a backend.
type BackendStatus struct {
	BackendID       string   `json:"backend_id"`
	URL             string   `json:"url"`
	Enabled         bool     `json:"enabled"`
	Ejected         bool     `json:"ejected"`
	Healthy         *bool    `json:"healthy,omitempty"`
	LastStatusCode  int      `json:"last_status_code,omitempty"`
	LastRTMs        int64    `json:"last_rt_ms"`
	LastError       string   `json:"last_error,omitempty"`
	LastCheckedAt   string   `json:"last_checked_at,omitempty"`
	ConsecutiveFail int      `json:"consecutive_fail"`
	ConsecutiveOK   int      `json:"consecutive_ok"`
	Availability24h *float64 `json:"availability_24h,omitempty"`
	Samples24h      int      `json:"samples_24h"`
	MissingBuckets  int      `json:"missing_buckets"`
}

// SiteStatus aggregates health status and effective configuration for one proxy site.
type SiteStatus struct {
	SiteName     string          `json:"site_name"`
	Config       SiteConfig      `json:"config"`
	LastReloadAt string          `json:"last_reload_at,omitempty"`
	Backends     []BackendStatus `json:"backends"`
}

// BackendHistory holds the chronological 288 x 5m time buckets for a backend.
type BackendHistory struct {
	BackendID       string   `json:"backend_id"`
	URL             string   `json:"url"`
	Availability24h *float64 `json:"availability_24h,omitempty"`
	Samples24h      int      `json:"samples_24h"`
	MissingBuckets  int      `json:"missing_buckets"`
	Buckets         []Bucket `json:"buckets"`
}

// AlertEvent is emitted through Manager.OnAlert on state transitions and guardrails.
type AlertEvent struct {
	Kind     string `json:"kind"`
	Site     string `json:"site"`
	Backend  string `json:"backend,omitempty"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	At       string `json:"at"`
}

type backendMem struct {
	url             string
	enabled         bool
	hasProbe        bool
	policyBlocked   bool
	last            ProbeResult
	consecutiveFail int
	consecutiveOK   int
	buckets         [BucketCount]Bucket
}

// Manager coordinates active probing, 24h time-bucket history, and opt-in auto-ejection.
type Manager struct {
	Store           *store.Store
	Sites           SiteProvider
	OnAlert         func(AlertEvent)
	ProbeFunc       func(ctx context.Context, be site.Backend, cfg SiteConfig) ProbeResult
	Clock           func() time.Time
	GlobalCooldown  time.Duration
	TickInterval    time.Duration
	AllowedUDSRoots []string

	mu           sync.Mutex
	loaded       bool
	configs      map[string]SiteConfig
	runtime      map[string]SiteRuntimeState
	globalReload time.Time
	lastProbeAt  map[string]time.Time
	backends     map[string]map[string]*backendMem
	restoring    map[string]bool
	conflictETag map[string]string
	httpClient   *http.Client
	sem          chan struct{}
}

func (m *Manager) now() time.Time {
	if m.Clock != nil {
		return m.Clock().UTC()
	}
	return time.Now().UTC()
}

func (m *Manager) globalCooldown() time.Duration {
	if m.GlobalCooldown > 0 {
		return m.GlobalCooldown
	}
	return DefaultGlobalCooldown
}

func (m *Manager) tickInterval() time.Duration {
	if m.TickInterval > 0 {
		return m.TickInterval
	}
	return defaultTickInterval
}

func (m *Manager) ensureInitLocked() {
	if m.configs == nil {
		m.configs = make(map[string]SiteConfig)
	}
	if m.runtime == nil {
		m.runtime = make(map[string]SiteRuntimeState)
	}
	if m.lastProbeAt == nil {
		m.lastProbeAt = make(map[string]time.Time)
	}
	if m.backends == nil {
		m.backends = make(map[string]map[string]*backendMem)
	}
	if m.restoring == nil {
		m.restoring = make(map[string]bool)
	}
	if m.conflictETag == nil {
		m.conflictETag = make(map[string]string)
	}
	if m.sem == nil {
		m.sem = make(chan struct{}, MaxConcurrentProbes)
	}
	if m.httpClient == nil {
		m.httpClient = netguard.NewHTTPClient(netguard.PolicyUpstreamProbe, DefaultProbeTimeout, nil)
	}
	if !m.loaded && m.Store != nil {
		var cs configStore
		if err := m.Store.ReadJSON(ConfigFile, &cs); err == nil && cs.Sites != nil {
			for k, v := range cs.Sites {
				m.configs[k] = v
			}
		}
		var ss stateStore
		if err := m.Store.ReadJSON(StateFile, &ss); err == nil {
			if ss.Sites != nil {
				for k, v := range ss.Sites {
					m.runtime[k] = v
				}
			}
			if ss.LastReloadAt != "" {
				if t, perr := time.Parse(time.RFC3339, ss.LastReloadAt); perr == nil {
					m.globalReload = t
				}
			}
		}
		m.loaded = true
	}
}

func (m *Manager) saveConfigsLocked() error {
	if m.Store == nil {
		return nil
	}
	return m.Store.WriteJSON(ConfigFile, configStore{Sites: m.configs})
}

func (m *Manager) saveStateLocked() error {
	if m.Store == nil {
		return nil
	}
	ss := stateStore{Sites: m.runtime}
	if !m.globalReload.IsZero() {
		ss.LastReloadAt = m.globalReload.UTC().Format(time.RFC3339)
	}
	return m.Store.WriteJSON(StateFile, ss)
}

func (m *Manager) getSiteConfigLocked(siteName string) SiteConfig {
	if cfg, ok := m.configs[siteName]; ok {
		return cfg
	}
	return DefaultSiteConfig()
}

// GetConfig returns the effective health monitor configuration for siteName.
func (m *Manager) GetConfig(siteName string) SiteConfig {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()
	return m.getSiteConfigLocked(siteName)
}

// SetConfig validates and persists a site's health monitor configuration.
// Disabling auto_eject while backends are ejected automatically reconciles them back.
func (m *Manager) SetConfig(ctx context.Context, siteName string, cfg SiteConfig) (SiteConfig, error) {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	if siteName == "" {
		return SiteConfig{}, fmt.Errorf("%w: site name is required", ErrValidation)
	}
	if err := cfg.Validate(); err != nil {
		return SiteConfig{}, err
	}

	var needRestore bool
	m.mu.Lock()
	m.ensureInitLocked()
	prev := m.getSiteConfigLocked(siteName)
	m.configs[siteName] = cfg
	if err := m.saveConfigsLocked(); err != nil {
		m.configs[siteName] = prev
		m.mu.Unlock()
		return SiteConfig{}, err
	}
	if prev.AutoEject && !cfg.AutoEject && len(m.runtime[siteName].EjectedBackends) > 0 {
		needRestore = true
	}
	m.mu.Unlock()

	if needRestore {
		if err := m.reconcileRestoreSite(ctx, siteName); err != nil {
			return cfg, fmt.Errorf("config saved, but restore of ejected backends failed: %w", err)
		}
	}
	return cfg, nil
}

// Start launches the background health probe loop after reconciling any persisted
// runtime ejections back to admin-desired backends. Returns a channel closed once
// the loop and all in-flight probes have exited cleanly.
func (m *Manager) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	m.mu.Lock()
	m.ensureInitLocked()
	m.mu.Unlock()

	go func() {
		defer close(done)
		m.reconcileAllOnStart(ctx)

		ticker := time.NewTicker(m.tickInterval())
		defer ticker.Stop()

		var wg sync.WaitGroup
		defer wg.Wait()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.runDueSites(ctx, &wg)
			}
		}
	}()
	return done
}

func (m *Manager) reconcileAllOnStart(ctx context.Context) {
	if ctx.Err() != nil || m.Sites == nil {
		return
	}
	m.mu.Lock()
	m.ensureInitLocked()
	var siteNames []string
	for name, rt := range m.runtime {
		if len(rt.EjectedBackends) > 0 {
			siteNames = append(siteNames, name)
		}
	}
	m.mu.Unlock()

	for _, name := range siteNames {
		if ctx.Err() != nil {
			return
		}
		if err := m.reconcileRestoreSite(ctx, name); err != nil && !errors.Is(err, site.ErrConflict) {
			m.emitAlert(AlertEvent{
				Kind:     "reconcile_failed",
				Site:     name,
				Severity: "warning",
				Message:  fmt.Sprintf("startup restore of ejected backends failed (will retry): %v", err),
				At:       m.now().Format(time.RFC3339),
			})
		}
	}
}

func (m *Manager) reconcileRestoreSite(ctx context.Context, siteName string) error {
	if m.Sites == nil {
		return nil
	}
	m.mu.Lock()
	m.ensureInitLocked()
	if m.restoring[siteName] {
		m.mu.Unlock()
		return nil
	}
	rt := m.runtime[siteName]
	ejected := append([]EjectedBackend(nil), rt.EjectedBackends...)
	if len(ejected) == 0 {
		m.mu.Unlock()
		return nil
	}
	m.restoring[siteName] = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.restoring, siteName)
		m.mu.Unlock()
	}()

	sites, err := m.Sites.ListSites()
	if err != nil {
		return err
	}
	var target *site.Site
	for i := range sites {
		if sites[i].Name == siteName {
			target = &sites[i]
			break
		}
	}
	if target == nil {
		return m.clearSiteEjectedState(siteName)
	}

	// Only restore if the persisted site generation still matches; otherwise admin already updated it.
	genMatches := true
	for _, ej := range ejected {
		if ej.SiteGeneration != 0 && ej.SiteGeneration != target.Generation {
			genMatches = false
			break
		}
	}
	if !genMatches {
		m.emitAlert(AlertEvent{
			Kind:     "restore_conflict",
			Site:     siteName,
			Severity: "warning",
			Message:  fmt.Sprintf("site generation changed to %d while restoring ejected backends; dropping stale ejection records without overwriting vhconf.conf", target.Generation),
			At:       m.now().Format(time.RFC3339),
		})
		return m.clearSiteEjectedState(siteName)
	}

	// Strictly enforce the persisted VHConfETag from when the ejection occurred so
	// manual edits to vhconf.conf are never silently overwritten.
	expectedETag := ""
	etagMismatch := false
	for _, ej := range ejected {
		if ej.VHConfETag == "" {
			continue
		}
		if expectedETag == "" {
			expectedETag = ej.VHConfETag
		} else if expectedETag != ej.VHConfETag {
			etagMismatch = true
			break
		}
	}
	if etagMismatch {
		return m.handleRestoreConflict(siteName, expectedETag, errors.New("persisted ejection records disagree on vhconf ETag"))
	}
	if err := m.Sites.ApplyEjectedBackends(ctx, siteName, target.Generation, expectedETag, nil); err != nil {
		if errors.Is(err, site.ErrConflict) {
			return m.handleRestoreConflict(siteName, expectedETag, err)
		}
		return err
	}
	now := m.now()
	nowStr := now.Format(time.RFC3339)

	m.mu.Lock()
	nextRT := m.runtime[siteName]
	nextRT.EjectedBackends = nil
	nextRT.LastReloadAt = nowStr
	m.runtime[siteName] = nextRT
	m.globalReload = now
	delete(m.conflictETag, siteName)
	serr := m.saveStateLocked()
	m.mu.Unlock()

	m.emitAlert(AlertEvent{
		Kind:     "backend_restored",
		Site:     siteName,
		Severity: "info",
		Message:  "restored previously ejected backends during reconciliation",
		At:       nowStr,
	})
	return serr
}

func (m *Manager) handleRestoreConflict(siteName, expectedETag string, cause error) error {
	curETag, _ := m.Sites.GetVHConfETag(siteName) //nolint:errcheck // advisory only for alert deduplication
	conflictKey := expectedETag + "->" + curETag
	shouldAlert := false
	m.mu.Lock()
	m.ensureInitLocked()
	if m.conflictETag[siteName] != conflictKey {
		m.conflictETag[siteName] = conflictKey
		shouldAlert = true
	}
	m.mu.Unlock()
	if shouldAlert {
		m.emitAlert(AlertEvent{
			Kind:     "restore_conflict",
			Site:     siteName,
			Severity: "warning",
			Message:  fmt.Sprintf("vhconf.conf changed since ejection (expected ETag %q, current %q); leaving manual config untouched: %v", expectedETag, curETag, cause),
			At:       m.now().Format(time.RFC3339),
		})
	}
	return fmt.Errorf("%w: %w", site.ErrConflict, cause)
}

func (m *Manager) clearSiteEjectedState(siteName string) error {
	m.mu.Lock()
	rt := m.runtime[siteName]
	rt.EjectedBackends = nil
	m.runtime[siteName] = rt
	delete(m.conflictETag, siteName)
	serr := m.saveStateLocked()
	m.mu.Unlock()
	return serr
}

func (m *Manager) runDueSites(ctx context.Context, wg *sync.WaitGroup) {
	if m.Sites == nil {
		return
	}
	sites, err := m.Sites.ListSites()
	if err != nil {
		return
	}
	now := m.now()
	for _, s := range sites {
		if ctx.Err() != nil {
			return
		}
		if s.Template != site.TemplateProxy || !s.Enabled || len(s.Upstreams) == 0 {
			continue
		}
		m.mu.Lock()
		m.ensureInitLocked()
		cfg := m.getSiteConfigLocked(s.Name)
		hasEjected := len(m.runtime[s.Name].EjectedBackends) > 0
		needRetryRestore := !cfg.AutoEject && hasEjected && !m.restoring[s.Name]
		last := m.lastProbeAt[s.Name]
		due := cfg.Enabled && (last.IsZero() || now.Sub(last) >= time.Duration(cfg.IntervalSec)*time.Second)
		if due {
			m.lastProbeAt[s.Name] = now
		}
		m.mu.Unlock()

		if needRetryRestore {
			siteName := s.Name
			wg.Add(1)
			go func() {
				defer wg.Done()
				if rerr := m.reconcileRestoreSite(ctx, siteName); rerr != nil && !errors.Is(rerr, site.ErrConflict) {
					m.emitAlert(AlertEvent{
						Kind:     "reconcile_failed",
						Site:     siteName,
						Severity: "warning",
						Message:  fmt.Sprintf("retry restore of ejected backends failed: %v", rerr),
						At:       m.now().Format(time.RFC3339),
					})
				}
			}()
		}
		if !due {
			continue
		}

		siteCopy := s
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = m.probeSiteSnapshot(ctx, siteCopy, cfg) //nolint:errcheck // background probe errors recorded in status
		}()
	}
}

// ProbeSite runs an immediate active probe cycle for siteName and returns its updated status.
func (m *Manager) ProbeSite(ctx context.Context, siteName string) (SiteStatus, error) {
	if m.Sites == nil {
		return SiteStatus{}, errors.New("site provider is not configured")
	}
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	sites, err := m.Sites.ListSites()
	if err != nil {
		return SiteStatus{}, err
	}
	var target *site.Site
	for i := range sites {
		if sites[i].Name == siteName {
			target = &sites[i]
			break
		}
	}
	if target == nil {
		return SiteStatus{}, site.ErrSiteNotFound
	}
	m.mu.Lock()
	m.ensureInitLocked()
	cfg := m.getSiteConfigLocked(siteName)
	m.lastProbeAt[siteName] = m.now()
	m.mu.Unlock()

	return m.probeSiteSnapshot(ctx, *target, cfg)
}

func backendKey(be site.Backend) string {
	if id := strings.TrimSpace(be.ID); id != "" {
		return id
	}
	return site.FormatBackendURL(be)
}

func (m *Manager) probeSiteSnapshot(ctx context.Context, s site.Site, cfg SiteConfig) (SiteStatus, error) {
	snapGen := s.Generation
	snapETag := ""
	if cfg.AutoEject && m.Sites != nil {
		snapETag, _ = m.Sites.GetVHConfETag(s.Name) //nolint:errcheck // empty etag still guarded by site generation
	}

	type probeOutcome struct {
		be  site.Backend
		res ProbeResult
	}
	var outcomes []probeOutcome
	for _, up := range s.Upstreams {
		for _, be := range up.Backends {
			if !be.Enabled {
				continue
			}
			if ctx.Err() != nil {
				return SiteStatus{}, ctx.Err()
			}
			res := m.runSingleProbe(ctx, be, cfg)
			outcomes = append(outcomes, probeOutcome{be: be, res: res})
		}
	}

	now := m.now()
	var alerts []AlertEvent
	var pendingEject *reconcileAction
	var reserved *actionReservation
	var intentErr error

	m.mu.Lock()
	m.ensureInitLocked()
	liveCfg := m.getSiteConfigLocked(s.Name)
	if m.backends[s.Name] == nil {
		m.backends[s.Name] = make(map[string]*backendMem)
	}
	bm := m.backends[s.Name]

	activeIDs := make(map[string]bool)
	for _, up := range s.Upstreams {
		for _, be := range up.Backends {
			activeIDs[backendKey(be)] = true
		}
	}
	for id := range bm {
		if id == "" || !activeIDs[id] {
			delete(bm, id)
		}
	}

	for _, oc := range outcomes {
		key := backendKey(oc.be)
		if key == "" {
			continue
		}
		mem := bm[key]
		if mem == nil {
			mem = &backendMem{url: site.FormatBackendURL(oc.be), enabled: oc.be.Enabled}
			bm[key] = mem
		}
		mem.url = site.FormatBackendURL(oc.be)
		mem.enabled = oc.be.Enabled
		prevHealthy := mem.last.Healthy
		hadPrev := mem.hasProbe
		mem.hasProbe = true
		mem.policyBlocked = oc.res.PolicyBlocked
		mem.last = oc.res
		recordBucket(&mem.buckets, now, oc.res)

		if oc.res.PolicyBlocked {
			// Policy rejection is a configuration/allowlist refusal, not backend downtime;
			// do not accumulate consecutive failures or trigger auto-ejection.
			mem.consecutiveOK = 0
			alerts = append(alerts, AlertEvent{
				Kind:     "upstream_policy_blocked",
				Site:     s.Name,
				Backend:  key,
				Severity: "warning",
				Message:  fmt.Sprintf("backend %s probe rejected by UDS policy (skipping auto-eject): %s", mem.url, oc.res.Error),
				At:       now.Format(time.RFC3339),
			})
			continue
		}

		if oc.res.Healthy {
			mem.consecutiveOK++
			mem.consecutiveFail = 0
			if hadPrev && !prevHealthy && mem.consecutiveOK == 1 {
				alerts = append(alerts, AlertEvent{
					Kind:     "upstream_recovered",
					Site:     s.Name,
					Backend:  key,
					Severity: "info",
					Message:  fmt.Sprintf("backend %s recovered (%d)", mem.url, oc.res.StatusCode),
					At:       now.Format(time.RFC3339),
				})
			}
		} else {
			mem.consecutiveFail++
			mem.consecutiveOK = 0
			if mem.consecutiveFail == liveCfg.FailThreshold {
				alerts = append(alerts, AlertEvent{
					Kind:     "upstream_down",
					Site:     s.Name,
					Backend:  key,
					Severity: "warning",
					Message:  fmt.Sprintf("backend %s failed %d consecutive probes: %s", mem.url, mem.consecutiveFail, oc.res.Error),
					At:       now.Format(time.RFC3339),
				})
			}
		}
	}

	if cfg.AutoEject && liveCfg.AutoEject && len(s.Upstreams) > 0 {
		var guardAlerts []AlertEvent
		pendingEject, guardAlerts = m.evaluateAutoEjectLocked(s, liveCfg, bm, now, snapGen, snapETag)
		alerts = append(alerts, guardAlerts...)
		if pendingEject != nil {
			var res actionReservation
			res, intentErr = m.reserveAndPersistActionLocked(*pendingEject)
			if intentErr == nil {
				reserved = &res
			}
		}
	}
	status := m.buildSiteStatusLocked(s, now)
	m.mu.Unlock()

	var reconcileErr error
	if intentErr != nil {
		reconcileErr = fmt.Errorf("persist ejection intent for %s: %w", s.Name, intentErr)
		alerts = append(alerts, AlertEvent{
			Kind:     "reconcile_failed",
			Site:     s.Name,
			Severity: "warning",
			Message:  reconcileErr.Error(),
			At:       m.now().Format(time.RFC3339),
		})
	} else if pendingEject != nil && reserved != nil {
		if aerr := m.applyReconcileAction(ctx, *pendingEject, *reserved, &alerts); aerr != nil {
			reconcileErr = aerr
			alerts = append(alerts, AlertEvent{
				Kind:     "reconcile_failed",
				Site:     s.Name,
				Severity: "warning",
				Message:  fmt.Sprintf("failed to reconcile ejected backends: %v", aerr),
				At:       m.now().Format(time.RFC3339),
			})
		} else {
			m.mu.Lock()
			status = m.buildSiteStatusLocked(s, m.now())
			m.mu.Unlock()
		}
	}
	for _, ev := range alerts {
		m.emitAlert(ev)
	}
	return status, reconcileErr
}

type actionReservation struct {
	prevRT           SiteRuntimeState
	prevHasRT        bool
	prevGlobalReload time.Time
}

type reconcileAction struct {
	siteName   string
	snapGen    uint64
	snapETag   string
	nextSet    map[string]bool
	ejected    []string
	restored   []string
	at         time.Time
	hasChanges bool
}

func (m *Manager) evaluateAutoEjectLocked(s site.Site, cfg SiteConfig, bm map[string]*backendMem, now time.Time, snapGen uint64, snapETag string) (*reconcileAction, []AlertEvent) {
	var alerts []AlertEvent
	rt := m.runtime[s.Name]
	ejectedMap := make(map[string]bool, len(rt.EjectedBackends))
	for _, ej := range rt.EjectedBackends {
		ejectedMap[ej.BackendID] = true
	}

	primary := s.Upstreams[0]
	var enabledIDs []string
	enabledSet := make(map[string]bool, len(primary.Backends))
	for _, be := range primary.Backends {
		if be.Enabled && be.ID != "" {
			enabledIDs = append(enabledIDs, be.ID)
			enabledSet[be.ID] = true
		}
	}

	nextSet := make(map[string]bool, len(ejectedMap))
	surviving := 0
	for _, id := range enabledIDs {
		if ejectedMap[id] {
			nextSet[id] = true
		} else {
			surviving++
		}
	}

	action := &reconcileAction{
		siteName: s.Name,
		snapGen:  snapGen,
		snapETag: snapETag,
		nextSet:  nextSet,
		at:       now,
	}

	// Clean up stale ejected IDs that were removed or disabled by the admin.
	for id := range ejectedMap {
		if !enabledSet[id] {
			action.restored = append(action.restored, id)
			action.hasChanges = true
		}
	}

	// Single enabled backend can never be ejected; alert when unhealthy,
	// while still allowing cleanup of stale removed ejected IDs.
	if len(enabledIDs) < 2 {
		for _, id := range enabledIDs {
			if mem := bm[id]; mem != nil && mem.consecutiveFail == cfg.FailThreshold {
				alerts = append(alerts, AlertEvent{
					Kind:     "all_backends_unhealthy",
					Site:     s.Name,
					Backend:  id,
					Severity: "critical",
					Message:  "all enabled backends are unhealthy; refusing to eject last backend",
					At:       now.Format(time.RFC3339),
				})
			}
		}
		if !action.hasChanges {
			return nil, alerts
		}
	} else {
		// First consider restoring any ejected backends that recovered.
		for _, id := range enabledIDs {
			if !nextSet[id] {
				continue
			}
			if mem := bm[id]; mem != nil && mem.consecutiveOK >= cfg.RecoverThreshold {
				delete(nextSet, id)
				surviving++
				action.restored = append(action.restored, id)
				action.hasChanges = true
			}
		}

		// Then consider ejecting unhealthy surviving backends, ALWAYS preserving >= 1 survivor.
		for _, id := range enabledIDs {
			if nextSet[id] {
				continue
			}
			mem := bm[id]
			if mem == nil || mem.policyBlocked || mem.consecutiveFail < cfg.FailThreshold {
				continue
			}
			if surviving <= 1 {
				alerts = append(alerts, AlertEvent{
					Kind:     "all_backends_unhealthy",
					Site:     s.Name,
					Backend:  id,
					Severity: "critical",
					Message:  "refusing to eject last surviving enabled backend",
					At:       now.Format(time.RFC3339),
				})
				break
			}
			nextSet[id] = true
			surviving--
			action.ejected = append(action.ejected, id)
			action.hasChanges = true
		}
	}

	if !action.hasChanges {
		return nil, alerts
	}

	// Enforce per-site cooldown (>= 120s) and global cooldown (>= 30s).
	siteCooldown := time.Duration(cfg.CooldownSec) * time.Second
	if siteCooldown < MinCooldownSec*time.Second {
		siteCooldown = MinCooldownSec * time.Second
	}
	if rt.LastReloadAt != "" {
		if lastSiteReload, err := time.Parse(time.RFC3339, rt.LastReloadAt); err == nil && now.Sub(lastSiteReload) < siteCooldown {
			return nil, alerts
		}
	}
	if !m.globalReload.IsZero() && now.Sub(m.globalReload) < m.globalCooldown() {
		return nil, alerts
	}

	return action, alerts
}

func (m *Manager) reserveAndPersistActionLocked(act reconcileAction) (actionReservation, error) {
	prevRT, prevHasRT := m.runtime[act.siteName]
	prevCopy := SiteRuntimeState{
		LastReloadAt:    prevRT.LastReloadAt,
		EjectedBackends: append([]EjectedBackend(nil), prevRT.EjectedBackends...),
	}
	res := actionReservation{
		prevRT:           prevCopy,
		prevHasRT:        prevHasRT,
		prevGlobalReload: m.globalReload,
	}

	nowStr := act.at.UTC().Format(time.RFC3339)
	seen := make(map[string]bool, len(prevCopy.EjectedBackends)+len(act.ejected))
	intentList := make([]EjectedBackend, 0, len(prevCopy.EjectedBackends)+len(act.ejected))
	// Retain all previously ejected entries until OLS confirms restoration, and
	// persist newly ejected entries BEFORE rewriting OLS so any crash is recoverable.
	for _, ej := range prevCopy.EjectedBackends {
		seen[ej.BackendID] = true
		intentList = append(intentList, ej)
	}
	for _, id := range act.ejected {
		if seen[id] {
			continue
		}
		seen[id] = true
		intentList = append(intentList, EjectedBackend{
			BackendID:      id,
			SiteGeneration: act.snapGen,
			VHConfETag:     act.snapETag,
			EjectedAt:      nowStr,
			LastReloadAt:   nowStr,
		})
	}
	rt := prevCopy
	rt.EjectedBackends = intentList
	rt.LastReloadAt = nowStr
	m.runtime[act.siteName] = rt
	m.globalReload = act.at.UTC()

	if serr := m.saveStateLocked(); serr != nil {
		if prevHasRT {
			m.runtime[act.siteName] = prevCopy
		} else {
			delete(m.runtime, act.siteName)
		}
		m.globalReload = res.prevGlobalReload
		return actionReservation{}, serr
	}
	return res, nil
}

func (m *Manager) rollbackReservation(siteName string, res actionReservation) error {
	m.mu.Lock()
	if res.prevHasRT {
		m.runtime[siteName] = res.prevRT
	} else {
		delete(m.runtime, siteName)
	}
	m.globalReload = res.prevGlobalReload
	serr := m.saveStateLocked()
	m.mu.Unlock()
	return serr
}

func (m *Manager) applyReconcileAction(ctx context.Context, act reconcileAction, res actionReservation, alerts *[]AlertEvent) error {
	if m.Sites == nil {
		return nil
	}
	// Re-verify AutoEject right before mutating OLS in case it was disabled in flight.
	m.mu.Lock()
	stillEnabled := m.getSiteConfigLocked(act.siteName).AutoEject
	m.mu.Unlock()
	if !stillEnabled {
		if rbErr := m.rollbackReservation(act.siteName, res); rbErr != nil {
			return fmt.Errorf("rollback aborted ejection reservation for %s: %w", act.siteName, rbErr)
		}
		return nil
	}

	err := m.Sites.ApplyEjectedBackends(ctx, act.siteName, act.snapGen, act.snapETag, act.nextSet)
	if err != nil {
		if rbErr := m.rollbackReservation(act.siteName, res); rbErr != nil {
			return fmt.Errorf("%w (also failed to roll back state: %w)", err, rbErr)
		}
		return err
	}
	newETag, etagErr := m.Sites.GetVHConfETag(act.siteName)
	if etagErr != nil || newETag == "" {
		newETag = act.snapETag
	}
	nowStr := act.at.UTC().Format(time.RFC3339)

	m.mu.Lock()
	rt := m.runtime[act.siteName]
	prevByID := make(map[string]EjectedBackend, len(res.prevRT.EjectedBackends))
	for _, ej := range res.prevRT.EjectedBackends {
		prevByID[ej.BackendID] = ej
	}
	nextList := make([]EjectedBackend, 0, len(act.nextSet))
	for id := range act.nextSet {
		if prev, ok := prevByID[id]; ok {
			prev.VHConfETag = newETag
			prev.LastReloadAt = nowStr
			nextList = append(nextList, prev)
			continue
		}
		nextList = append(nextList, EjectedBackend{
			BackendID:      id,
			SiteGeneration: act.snapGen,
			VHConfETag:     newETag,
			EjectedAt:      nowStr,
			LastReloadAt:   nowStr,
		})
	}
	rt.EjectedBackends = nextList
	rt.LastReloadAt = nowStr
	m.runtime[act.siteName] = rt
	m.globalReload = act.at.UTC()
	delete(m.conflictETag, act.siteName)
	serr := m.saveStateLocked()
	m.mu.Unlock()

	for _, id := range act.ejected {
		*alerts = append(*alerts, AlertEvent{
			Kind:     "backend_ejected",
			Site:     act.siteName,
			Backend:  id,
			Severity: "warning",
			Message:  fmt.Sprintf("auto-ejected unhealthy backend %s (reload cooldown %s)", id, nowStr),
			At:       nowStr,
		})
	}
	for _, id := range act.restored {
		*alerts = append(*alerts, AlertEvent{
			Kind:     "backend_restored",
			Site:     act.siteName,
			Backend:  id,
			Severity: "info",
			Message:  fmt.Sprintf("auto-restored recovered backend %s", id),
			At:       nowStr,
		})
	}
	return serr
}

func (m *Manager) runSingleProbe(ctx context.Context, be site.Backend, cfg SiteConfig) ProbeResult {
	m.mu.Lock()
	m.ensureInitLocked()
	sem := m.sem
	m.mu.Unlock()

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return ProbeResult{Healthy: false, Error: ctx.Err().Error(), CheckedAt: m.now().Format(time.RFC3339)}
	}

	if m.ProbeFunc != nil {
		res := m.ProbeFunc(ctx, be, cfg)
		if res.CheckedAt == "" {
			res.CheckedAt = m.now().Format(time.RFC3339)
		}
		return res
	}
	return m.probeBackend(ctx, be, cfg)
}

func (m *Manager) probeBackend(ctx context.Context, be site.Backend, cfg SiteConfig) ProbeResult {
	start := time.Now()
	nowStr := m.now().Format(time.RFC3339)
	pctx, cancel := context.WithTimeout(ctx, DefaultProbeTimeout)
	defer cancel()

	var code int
	var err error
	if strings.EqualFold(be.Scheme, "uds") {
		code, err = probeUDS(pctx, be.Address, cfg.HealthPath, m.AllowedUDSRoots)
	} else {
		m.mu.Lock()
		m.ensureInitLocked()
		client := m.httpClient
		m.mu.Unlock()
		code, err = probeHTTP(pctx, client, be, cfg.HealthPath)
	}
	rtMs := time.Since(start).Milliseconds()
	if err != nil {
		if errors.Is(err, ErrUDSPolicyRejected) || errors.Is(err, netguard.ErrUDSNotAllowed) {
			return ProbeResult{Healthy: false, RTMs: rtMs, Error: err.Error(), CheckedAt: nowStr, PolicyBlocked: true}
		}
		return ProbeResult{Healthy: false, RTMs: rtMs, Error: err.Error(), CheckedAt: nowStr}
	}
	ok := code >= cfg.ExpectedMin && code <= cfg.ExpectedMax
	msg := ""
	if !ok {
		msg = fmt.Sprintf("unexpected status %d (expected %d..%d)", code, cfg.ExpectedMin, cfg.ExpectedMax)
	}
	return ProbeResult{Healthy: ok, StatusCode: code, RTMs: rtMs, Error: msg, CheckedAt: nowStr}
}

func probeHTTP(ctx context.Context, client *http.Client, be site.Backend, healthPath string) (int, error) {
	scheme := strings.ToLower(be.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	host := net.JoinHostPort(strings.Trim(be.Address, "[]"), strconv.Itoa(be.Port))
	u := &url.URL{Scheme: scheme, Host: host, Path: healthPath}

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), http.NoBody)
		if err != nil {
			return 0, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		// Never buffer response body during active health probes.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 0)) //nolint:errcheck // zero-byte drain before close
		_ = resp.Body.Close()                                    //nolint:errcheck // best-effort close
		if method == http.MethodHead && (resp.StatusCode == http.StatusNotImplemented || resp.StatusCode == http.StatusMethodNotAllowed) {
			continue
		}
		return resp.StatusCode, nil
	}
	return 0, errors.New("probe exhausted methods")
}

func probeUDS(ctx context.Context, sockPath, healthPath string, allowedRoots []string) (int, error) {
	resolvedSock, err := netguard.ValidateUDSTarget(sockPath, allowedRoots)
	if err != nil {
		if errors.Is(err, netguard.ErrUDSNotAllowed) {
			return 0, fmt.Errorf("%w: %w", ErrUDSPolicyRejected, err)
		}
		return 0, err
	}
	dialer := &net.Dialer{Timeout: DefaultProbeTimeout}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		conn, derr := dialer.DialContext(ctx, "unix", resolvedSock)
		if derr != nil {
			return 0, derr
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl) //nolint:errcheck // best-effort socket deadline
		}
		reqLine := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", method, healthPath)
		_, werr := io.WriteString(conn, reqLine)
		if werr != nil {
			_ = conn.Close() //nolint:errcheck // best-effort close
			return 0, werr
		}
		br := bufio.NewReader(io.LimitReader(conn, maxStatusLineBytes))
		line, rerr := br.ReadString('\n')
		_ = conn.Close() //nolint:errcheck // best-effort close
		if rerr != nil && line == "" {
			return 0, rerr
		}
		code, perr := parseHTTPStatusCode(line)
		if perr != nil {
			return 0, perr
		}
		if method == http.MethodHead && (code == http.StatusNotImplemented || code == http.StatusMethodNotAllowed) {
			continue
		}
		return code, nil
	}
	return 0, errors.New("uds probe exhausted methods")
}

func parseHTTPStatusCode(line string) (int, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return 0, fmt.Errorf("invalid HTTP status line %q", strings.TrimSpace(line))
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 100 || code > 599 {
		return 0, fmt.Errorf("invalid HTTP status code %q", fields[1])
	}
	return code, nil
}

func recordBucket(ring *[BucketCount]Bucket, now time.Time, res ProbeResult) {
	step := int64(BucketDuration.Seconds())
	aligned := (now.Unix() / step) * step
	idx := int((aligned / step) % BucketCount)
	if idx < 0 {
		idx += BucketCount
	}
	b := &ring[idx]
	if b.Timestamp != aligned {
		*b = Bucket{Timestamp: aligned}
	}
	b.Total++
	if res.Healthy {
		b.OK++
	}
	b.SumRTMs += res.RTMs
	if res.RTMs > b.MaxRTMs {
		b.MaxRTMs = res.RTMs
	}
}

func summarizeBuckets(ring *[BucketCount]Bucket, now time.Time) (avail *float64, samples, missing int, ordered []Bucket) {
	step := int64(BucketDuration.Seconds())
	aligned := (now.Unix() / step) * step
	cutoff := aligned - int64(BucketCount-1)*step
	byTS := make(map[int64]Bucket, BucketCount)
	for _, b := range ring {
		if b.Timestamp >= cutoff && b.Timestamp <= aligned && b.Total > 0 {
			byTS[b.Timestamp] = b
		}
	}
	ordered = make([]Bucket, 0, BucketCount)
	totalOK := 0
	for i := BucketCount - 1; i >= 0; i-- {
		ts := aligned - int64(i)*step
		if b, ok := byTS[ts]; ok {
			ordered = append(ordered, b)
			samples += b.Total
			totalOK += b.OK
		} else {
			ordered = append(ordered, Bucket{Timestamp: ts})
			missing++
		}
	}
	if samples > 0 {
		pct := (float64(totalOK) / float64(samples)) * 100.0
		avail = &pct
	}
	return avail, samples, missing, ordered
}

// Status returns current health and 24-hour availability summaries across proxy sites.
func (m *Manager) Status() ([]SiteStatus, error) {
	if m.Sites == nil {
		return []SiteStatus{}, nil
	}
	sites, err := m.Sites.ListSites()
	if err != nil {
		return nil, err
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()
	out := make([]SiteStatus, 0, len(sites))
	for _, s := range sites {
		if s.Template != site.TemplateProxy {
			continue
		}
		out = append(out, m.buildSiteStatusLocked(s, now))
	}
	return out, nil
}

func (m *Manager) buildSiteStatusLocked(s site.Site, now time.Time) SiteStatus {
	rt := m.runtime[s.Name]
	ejected := make(map[string]bool, len(rt.EjectedBackends))
	for _, ej := range rt.EjectedBackends {
		ejected[ej.BackendID] = true
	}
	bm := m.backends[s.Name]
	bsList := make([]BackendStatus, 0)
	for _, up := range s.Upstreams {
		for _, be := range up.Backends {
			st := BackendStatus{
				BackendID:      be.ID,
				URL:            site.FormatBackendURL(be),
				Enabled:        be.Enabled,
				Ejected:        ejected[be.ID],
				MissingBuckets: BucketCount,
			}
			if mem := bm[be.ID]; mem != nil {
				st.ConsecutiveFail = mem.consecutiveFail
				st.ConsecutiveOK = mem.consecutiveOK
				if mem.hasProbe {
					h := mem.last.Healthy
					st.Healthy = &h
					st.LastStatusCode = mem.last.StatusCode
					st.LastRTMs = mem.last.RTMs
					st.LastError = mem.last.Error
					st.LastCheckedAt = mem.last.CheckedAt
				}
				avail, samples, missing, _ := summarizeBuckets(&mem.buckets, now)
				st.Availability24h = avail
				st.Samples24h = samples
				st.MissingBuckets = missing
			}
			bsList = append(bsList, st)
		}
	}
	return SiteStatus{
		SiteName:     s.Name,
		Config:       m.getSiteConfigLocked(s.Name),
		LastReloadAt: rt.LastReloadAt,
		Backends:     bsList,
	}
}

// History returns the 288 x 5-minute time buckets covering the trailing 24 hours for siteName.
func (m *Manager) History(siteName string) ([]BackendHistory, error) {
	siteName = strings.ToLower(strings.TrimSpace(siteName))
	var activeIDs map[string]bool
	if m.Sites != nil {
		if sites, err := m.Sites.ListSites(); err == nil {
			for _, s := range sites {
				if s.Name == siteName {
					activeIDs = make(map[string]bool)
					for _, up := range s.Upstreams {
						for _, be := range up.Backends {
							activeIDs[backendKey(be)] = true
						}
					}
					break
				}
			}
		}
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureInitLocked()
	bm := m.backends[siteName]
	out := make([]BackendHistory, 0, len(bm))
	for id, mem := range bm {
		if id == "" {
			continue
		}
		if activeIDs != nil && !activeIDs[id] {
			continue
		}
		avail, samples, missing, buckets := summarizeBuckets(&mem.buckets, now)
		out = append(out, BackendHistory{
			BackendID:       id,
			URL:             mem.url,
			Availability24h: avail,
			Samples24h:      samples,
			MissingBuckets:  missing,
			Buckets:         buckets,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].BackendID < out[j].BackendID
	})
	return out, nil
}

func (m *Manager) emitAlert(ev AlertEvent) {
	if m.OnAlert != nil {
		m.OnAlert(ev)
	}
}
