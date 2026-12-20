package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	// RuleCertExpiring fires when a managed certificate is below warning (14d) or critical (7d).
	RuleCertExpiring = "cert_expiring"
	// RuleUpstreamDown fires when an upstream backend fails health checks.
	RuleUpstreamDown = "upstream_down"
	// RuleOLSUnhealthy fires when OpenLiteSpeed master process or runtime is unhealthy.
	RuleOLSUnhealthy = "ols_unhealthy"
	// RuleDefenseSpike fires when blocked defense events spike beyond threshold.
	RuleDefenseSpike = "defense_spike"
	// RuleExtAppWaitQ fires when an ExtApp wait queue exceeds threshold for >= 3 samples.
	RuleExtAppWaitQ = "extapp_waitq" //nolint:gosec // G101: alert rule identifier constant, not a credential

	// QueueCapacity is the bounded async delivery queue depth.
	QueueCapacity = 64
	// MaxHistoryEntries is the maximum number of redacted delivery history entries retained.
	MaxHistoryEntries = 200
	// DefaultCooldownMinutes is the default deduplication window per (rule, target).
	DefaultCooldownMinutes = 15

	rulesFileName   = "alert_rules.json"
	historyFileName = "alerts_history.json"
)

// Rule defines thresholds, cooldown, and routing for one built-in alert rule.
type Rule struct {
	ID              string   `json:"id"`
	Enabled         bool     `json:"enabled"`
	Severity        string   `json:"severity"`
	Threshold       float64  `json:"threshold"`
	CriticalBelow   float64  `json:"critical_below,omitempty"`
	ConsecutiveReq  int      `json:"consecutive_required,omitempty"`
	CooldownMinutes int      `json:"cooldown_minutes"`
	Channels        []string `json:"channels,omitempty"`
}

// AlertEvent describes a firing or resolved condition evaluated by Engine.
type AlertEvent struct {
	Rule     string
	Severity string
	Status   string // "firing" | "resolved"
	Target   string
	Summary  string
}

// HistoryEntry stores one sanitized delivery attempt in alerts_history.json.
type HistoryEntry struct {
	ID          string `json:"id"`
	EventID     string `json:"event_id"`
	Rule        string `json:"rule"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Target      string `json:"target,omitempty"`
	Summary     string `json:"summary"`
	ChannelID   string `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	ChannelType string `json:"channel_type"`
	Delivered   bool   `json:"delivered"`
	Error       string `json:"error,omitempty"`
	Timestamp   string `json:"timestamp"`
}

// EngineStats exposes aggregate delivery metrics for Prometheus and API status.
type EngineStats struct {
	SentTotal    uint64 `json:"sent_total"`
	FailedTotal  uint64 `json:"failed_total"`
	DroppedTotal uint64 `json:"dropped_total"`
	QueueLen     int    `json:"queue_len"`
}

type ruleTargetKey struct {
	rule   string
	target string
}

type ruleTargetState struct {
	firing       bool
	lastSentAt   time.Time
	lastSeverity string
	consecutive  int
}

type queuedAlert struct {
	msg        AlertMessage
	channelIDs []string
}

// Engine evaluates built-in alert rules, deduplicates with cooldowns, emits recovery
// notifications, and delivers alerts asynchronously via a bounded queue.
type Engine struct {
	store  *store.Store
	vault  *Vault
	sender *Sender
	nowFn  func() time.Time

	queue        chan queuedAlert
	sentTotal    atomic.Uint64
	failedTotal  atomic.Uint64
	droppedTotal atomic.Uint64

	mu      sync.Mutex
	rules   map[string]Rule
	states  map[ruleTargetKey]*ruleTargetState
	history []HistoryEntry // newest first, capped at MaxHistoryEntries
}

// DefaultRules returns the 5 built-in alert rules with production-safe defaults.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:              RuleCertExpiring,
			Enabled:         true,
			Severity:        "warning",
			Threshold:       14,
			CriticalBelow:   7,
			CooldownMinutes: DefaultCooldownMinutes,
		},
		{
			ID:              RuleUpstreamDown,
			Enabled:         true,
			Severity:        "critical",
			Threshold:       1,
			CooldownMinutes: DefaultCooldownMinutes,
		},
		{
			ID:              RuleOLSUnhealthy,
			Enabled:         true,
			Severity:        "critical",
			Threshold:       1,
			CooldownMinutes: DefaultCooldownMinutes,
		},
		{
			ID:              RuleDefenseSpike,
			Enabled:         true,
			Severity:        "warning",
			Threshold:       100,
			CooldownMinutes: DefaultCooldownMinutes,
		},
		{
			ID:              RuleExtAppWaitQ,
			Enabled:         true,
			Severity:        "warning",
			Threshold:       5,
			ConsecutiveReq:  3,
			CooldownMinutes: DefaultCooldownMinutes,
		},
	}
}

// NewEngine constructs an alerts Engine loading persisted rules and history if present.
func NewEngine(st *store.Store, vault *Vault, sender *Sender) *Engine {
	if sender == nil {
		sender = &Sender{}
	}
	e := &Engine{
		store:  st,
		vault:  vault,
		sender: sender,
		nowFn:  time.Now,
		queue:  make(chan queuedAlert, QueueCapacity),
		rules:  make(map[string]Rule, 5),
		states: make(map[ruleTargetKey]*ruleTargetState),
	}
	for _, r := range DefaultRules() {
		e.rules[r.ID] = r
	}
	e.loadRulesBestEffort()
	e.loadHistoryBestEffort()
	return e
}

// Start runs the asynchronous alert delivery worker until ctx is canceled, flushing
// history before closing the returned done channel.
func (e *Engine) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if ctx.Err() != nil {
			e.saveHistoryBestEffort()
			return
		}
		for {
			select {
			case <-ctx.Done():
				e.saveHistoryBestEffort()
				return
			case item := <-e.queue:
				e.deliverQueued(ctx, item)
			}
		}
	}()
	return done
}

// Rules returns all 5 built-in rules in canonical order.
func (e *Engine) Rules() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	order := []string{RuleCertExpiring, RuleUpstreamDown, RuleOLSUnhealthy, RuleDefenseSpike, RuleExtAppWaitQ}
	out := make([]Rule, 0, len(order))
	for _, id := range order {
		r := e.rules[id]
		if len(r.Channels) > 0 {
			cp := make([]string, len(r.Channels))
			copy(cp, r.Channels)
			r.Channels = cp
		}
		out = append(out, r)
	}
	return out
}

// UpdateRules validates and atomically persists updates for built-in alert rules.
func (e *Engine) UpdateRules(incoming []Rule) error {
	defaults := make(map[string]Rule, 5)
	for _, d := range DefaultRules() {
		defaults[d.ID] = d
	}
	next := make(map[string]Rule, 5)
	for k, v := range defaults {
		next[k] = v
	}
	for _, r := range incoming {
		if _, ok := defaults[r.ID]; !ok {
			return fmt.Errorf("unknown alert rule %q", r.ID)
		}
		if r.Threshold < 0 || r.CriticalBelow < 0 {
			return fmt.Errorf("rule %q thresholds must be non-negative", r.ID)
		}
		if r.CooldownMinutes < 0 {
			return fmt.Errorf("rule %q cooldown_minutes must be non-negative", r.ID)
		}
		if r.ID == RuleExtAppWaitQ && r.ConsecutiveReq <= 0 {
			r.ConsecutiveReq = 3
		}
		if r.Severity == "" {
			r.Severity = defaults[r.ID].Severity
		}
		if r.CooldownMinutes == 0 {
			r.CooldownMinutes = DefaultCooldownMinutes
		}
		next[r.ID] = r
	}
	list := rulesInOrder(next)
	if e.store != nil {
		err := e.store.LockFile(alertsLockFile, func() error {
			if werr := e.store.WriteJSON(rulesFileName, list); werr != nil {
				return werr
			}
			e.mu.Lock()
			e.rules = next
			e.mu.Unlock()
			return nil
		})
		if err != nil {
			return err
		}
		return nil
	}
	e.mu.Lock()
	e.rules = next
	e.mu.Unlock()
	return nil
}

// History returns up to limit most recent sanitized delivery entries (newest first).
func (e *Engine) History(limit int) []HistoryEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	if limit <= 0 || limit > MaxHistoryEntries {
		limit = MaxHistoryEntries
	}
	n := min(limit, len(e.history))
	out := make([]HistoryEntry, n)
	copy(out, e.history[:n])
	return out
}

// Stats returns aggregate sent, failed, dropped, and queued alert counters.
func (e *Engine) Stats() EngineStats {
	return EngineStats{
		SentTotal:    e.sentTotal.Load(),
		FailedTotal:  e.failedTotal.Load(),
		DroppedTotal: e.droppedTotal.Load(),
		QueueLen:     len(e.queue),
	}
}

// Trigger applies cooldown deduplication and recovery rules before enqueueing an
// event asynchronously without blocking the caller. Returns true if enqueued.
func (e *Engine) Trigger(ev AlertEvent) bool {
	if ev.Status == "" {
		ev.Status = "firing"
	}
	now := e.nowFn().UTC()
	eventID := newShortID("evt_")

	e.mu.Lock()
	defer e.mu.Unlock()
	rule, ok := e.rules[ev.Rule]
	if !ok || !rule.Enabled {
		return false
	}
	key := ruleTargetKey{rule: ev.Rule, target: ev.Target}
	st := e.states[key]
	if st == nil {
		st = &ruleTargetState{}
		e.states[key] = st
	}
	severity := ev.Severity
	if severity == "" {
		severity = rule.Severity
	}
	cooldown := time.Duration(rule.CooldownMinutes) * time.Minute
	if cooldown <= 0 {
		cooldown = DefaultCooldownMinutes * time.Minute
	}

	nextState := *st
	if ev.Status == "resolved" {
		if !st.firing {
			st.consecutive = 0
			return false
		}
		nextState.firing = false
		nextState.consecutive = 0
		nextState.lastSeverity = ""
		nextState.lastSentAt = now
	} else {
		escalated := st.firing && severityRank(severity) > severityRank(st.lastSeverity)
		if st.firing && !escalated && !st.lastSentAt.IsZero() && now.Sub(st.lastSentAt) < cooldown {
			return false
		}
		nextState.firing = true
		nextState.lastSeverity = severity
		nextState.lastSentAt = now
	}
	channels := append([]string(nil), rule.Channels...)

	msg := AlertMessage{
		EventID:   eventID,
		Rule:      ev.Rule,
		Severity:  severity,
		Status:    ev.Status,
		Target:    ev.Target,
		Summary:   ev.Summary,
		Timestamp: now.Format(time.RFC3339),
	}
	// Only commit state transition after enqueue succeeds, so a full queue
	// neither suppresses retries via cooldown nor drops recovery notifications.
	if !e.enqueue(queuedAlert{msg: msg, channelIDs: channels}) {
		return false
	}
	*st = nextState
	return true
}

// EvaluateCert checks certificate remaining days against cert_expiring thresholds.
func (e *Engine) EvaluateCert(domain string, daysRemaining float64) bool {
	e.mu.Lock()
	rule := e.rules[RuleCertExpiring]
	e.mu.Unlock()
	if !rule.Enabled {
		return false
	}
	crit := rule.CriticalBelow
	if crit <= 0 {
		crit = 7
	}
	switch {
	case daysRemaining < crit:
		return e.Trigger(AlertEvent{
			Rule:     RuleCertExpiring,
			Severity: "critical",
			Status:   "firing",
			Target:   domain,
			Summary:  fmt.Sprintf("Certificate %s expires in %.1f days (< %.0fd critical threshold).", domain, daysRemaining, crit),
		})
	case daysRemaining < rule.Threshold:
		return e.Trigger(AlertEvent{
			Rule:     RuleCertExpiring,
			Severity: "warning",
			Status:   "firing",
			Target:   domain,
			Summary:  fmt.Sprintf("Certificate %s expires in %.1f days (< %.0fd warning threshold).", domain, daysRemaining, rule.Threshold),
		})
	default:
		return e.Trigger(AlertEvent{
			Rule:     RuleCertExpiring,
			Severity: "info",
			Status:   "resolved",
			Target:   domain,
			Summary:  fmt.Sprintf("Certificate %s renewed (%.1f days remaining).", domain, daysRemaining),
		})
	}
}

// EvaluateUpstream emits upstream_down on failure and resolved on recovery.
func (e *Engine) EvaluateUpstream(site, backend string, healthy bool) bool {
	target := site + "/" + backend
	if !healthy {
		return e.Trigger(AlertEvent{
			Rule:     RuleUpstreamDown,
			Severity: "critical",
			Status:   "firing",
			Target:   target,
			Summary:  fmt.Sprintf("Upstream backend %s is unhealthy.", target),
		})
	}
	return e.Trigger(AlertEvent{
		Rule:     RuleUpstreamDown,
		Severity: "info",
		Status:   "resolved",
		Target:   target,
		Summary:  fmt.Sprintf("Upstream backend %s recovered.", target),
	})
}

// EvaluateOLS emits ols_unhealthy when OpenLiteSpeed is unhealthy and resolved on recovery.
func (e *Engine) EvaluateOLS(healthy bool, detail string) bool {
	if !healthy {
		if detail == "" {
			detail = "OpenLiteSpeed health check failed."
		}
		return e.Trigger(AlertEvent{
			Rule:     RuleOLSUnhealthy,
			Severity: "critical",
			Status:   "firing",
			Target:   "openlitespeed",
			Summary:  detail,
		})
	}
	return e.Trigger(AlertEvent{
		Rule:     RuleOLSUnhealthy,
		Severity: "info",
		Status:   "resolved",
		Target:   "openlitespeed",
		Summary:  "OpenLiteSpeed recovered to healthy state.",
	})
}

// EvaluateDefenseSpike emits defense_spike when blockedDelta exceeds threshold.
func (e *Engine) EvaluateDefenseSpike(blockedDelta uint64) bool {
	e.mu.Lock()
	rule := e.rules[RuleDefenseSpike]
	e.mu.Unlock()
	if !rule.Enabled {
		return false
	}
	if float64(blockedDelta) >= rule.Threshold && rule.Threshold > 0 {
		return e.Trigger(AlertEvent{
			Rule:     RuleDefenseSpike,
			Severity: rule.Severity,
			Status:   "firing",
			Target:   "defense",
			Summary:  fmt.Sprintf("Defense blocked %d requests in the latest interval (threshold %.0f).", blockedDelta, rule.Threshold),
		})
	}
	return e.Trigger(AlertEvent{
		Rule:     RuleDefenseSpike,
		Severity: "info",
		Status:   "resolved",
		Target:   "defense",
		Summary:  fmt.Sprintf("Defense block rate returned to normal (%d).", blockedDelta),
	})
}

// EvaluateExtAppWaitQ requires consecutive samples above threshold (default >= 3)
// before firing extapp_waitq, and resolves once depth drops back to <= threshold.
func (e *Engine) EvaluateExtAppWaitQ(target string, depth uint64) bool {
	e.mu.Lock()
	rule := e.rules[RuleExtAppWaitQ]
	if !rule.Enabled {
		e.mu.Unlock()
		return false
	}
	req := rule.ConsecutiveReq
	if req <= 0 {
		req = 3
	}
	key := ruleTargetKey{rule: RuleExtAppWaitQ, target: target}
	st := e.states[key]
	if st == nil {
		st = &ruleTargetState{}
		e.states[key] = st
	}
	if float64(depth) > rule.Threshold {
		st.consecutive++
		count := st.consecutive
		e.mu.Unlock()
		if count < req {
			return false
		}
		return e.Trigger(AlertEvent{
			Rule:     RuleExtAppWaitQ,
			Severity: rule.Severity,
			Status:   "firing",
			Target:   target,
			Summary:  fmt.Sprintf("ExtApp %s wait queue depth %d exceeded %.0f for %d consecutive samples.", target, depth, rule.Threshold, count),
		})
	}
	st.consecutive = 0
	e.mu.Unlock()
	return e.Trigger(AlertEvent{
		Rule:     RuleExtAppWaitQ,
		Severity: "info",
		Status:   "resolved",
		Target:   target,
		Summary:  fmt.Sprintf("ExtApp %s wait queue depth recovered (%d).", target, depth),
	})
}

// TestChannel synchronously delivers a test alert to one channel by ID and records
// the sanitized outcome in delivery history.
func (e *Engine) TestChannel(ctx context.Context, id string) error {
	if e.vault == nil {
		return errors.New("alert vault unavailable")
	}
	ch, err := e.vault.resolveChannel(id)
	if err != nil {
		return err
	}
	msg := AlertMessage{
		EventID:   newShortID("test_"),
		Rule:      "test_notification",
		Severity:  "info",
		Status:    "test",
		Target:    ch.Name,
		Summary:   "Test notification from LiteHTTPD admin alerts engine.",
		Timestamp: e.nowFn().UTC().Format(time.RFC3339),
	}
	sendErr := e.sender.send(ctx, ch, msg)
	e.recordDelivery(msg, ch, sendErr)
	return sendErr
}

func (e *Engine) enqueue(item queuedAlert) bool {
	select {
	case e.queue <- item:
		return true
	default:
		e.droppedTotal.Add(1)
		return false
	}
}

func (e *Engine) deliverQueued(ctx context.Context, item queuedAlert) {
	if e.vault == nil {
		return
	}
	channels, err := e.vault.listResolvedEnabled(item.channelIDs)
	if err != nil {
		e.failedTotal.Add(1)
		e.appendHistory(HistoryEntry{
			ID:          newShortID("ah_"),
			EventID:     item.msg.EventID,
			Rule:        item.msg.Rule,
			Severity:    item.msg.Severity,
			Status:      item.msg.Status,
			Target:      item.msg.Target,
			Summary:     item.msg.Summary,
			ChannelType: "vault",
			Delivered:   false,
			Error:       "alert vault unavailable",
			Timestamp:   item.msg.Timestamp,
		})
		return
	}
	for _, ch := range channels {
		sendErr := e.sender.send(ctx, ch, item.msg)
		e.recordDelivery(item.msg, ch, sendErr)
	}
}

func (e *Engine) recordDelivery(msg AlertMessage, ch resolvedChannel, sendErr error) {
	entry := HistoryEntry{
		ID:          newShortID("ah_"),
		EventID:     msg.EventID,
		Rule:        msg.Rule,
		Severity:    msg.Severity,
		Status:      msg.Status,
		Target:      msg.Target,
		Summary:     msg.Summary,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		ChannelType: ch.Type,
		Delivered:   sendErr == nil,
		Timestamp:   msg.Timestamp,
	}
	if sendErr != nil {
		e.failedTotal.Add(1)
		entry.Error = sendErr.Error()
	} else {
		e.sentTotal.Add(1)
	}
	e.appendHistory(entry)
}

func (e *Engine) appendHistory(entry HistoryEntry) {
	e.mu.Lock()
	next := make([]HistoryEntry, 0, min(len(e.history)+1, MaxHistoryEntries))
	next = append(next, entry)
	remain := MaxHistoryEntries - 1
	if len(e.history) < remain {
		remain = len(e.history)
	}
	next = append(next, e.history[:remain]...)
	e.history = next
	e.mu.Unlock()
	e.saveHistoryBestEffort()
}

func (e *Engine) loadRulesBestEffort() {
	if e.store == nil {
		return
	}
	var list []Rule
	if err := e.store.ReadJSON(rulesFileName, &list); err != nil {
		return
	}
	defaults := make(map[string]Rule, 5)
	for _, d := range DefaultRules() {
		defaults[d.ID] = d
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range list {
		if _, ok := defaults[r.ID]; ok {
			if r.CooldownMinutes <= 0 {
				r.CooldownMinutes = DefaultCooldownMinutes
			}
			if r.ID == RuleExtAppWaitQ && r.ConsecutiveReq <= 0 {
				r.ConsecutiveReq = 3
			}
			e.rules[r.ID] = r
		}
	}
}

func (e *Engine) loadHistoryBestEffort() {
	if e.store == nil {
		return
	}
	var list []HistoryEntry
	if err := e.store.ReadJSON(historyFileName, &list); err != nil {
		return
	}
	if len(list) > MaxHistoryEntries {
		list = list[:MaxHistoryEntries]
	}
	e.mu.Lock()
	e.history = list
	e.mu.Unlock()
}

func (e *Engine) saveHistoryBestEffort() {
	if e.store == nil {
		return
	}
	e.mu.Lock()
	snapshot := make([]HistoryEntry, len(e.history))
	copy(snapshot, e.history)
	e.mu.Unlock()
	// Best-effort ring persistence under alerts.lock (outer lock order).
	_ = e.store.LockFile(alertsLockFile, func() error { //nolint:errcheck // best-effort history flush
		return e.store.WriteJSON(historyFileName, snapshot)
	})
}

func rulesInOrder(m map[string]Rule) []Rule {
	order := []string{RuleCertExpiring, RuleUpstreamDown, RuleOLSUnhealthy, RuleDefenseSpike, RuleExtAppWaitQ}
	out := make([]Rule, 0, len(order))
	for _, id := range order {
		if r, ok := m[id]; ok {
			out = append(out, r)
		}
	}
	return out
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func newShortID(prefix string) string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b[:])
}
