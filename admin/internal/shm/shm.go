// Package shm reads the locked LHTM v1 shared-memory metrics page (CL0..CL10)
// without unsafe code, and exposes BumpPolicyEpoch for CL9 atomic invalidation.
package shm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const (
	MetricsMagic      uint32 = 0x4C48544D // "LHTM"
	MetricsVersion    uint32 = 1
	MetricsStructSize        = 4096

	FeatCL6  uint32 = 1 << 0
	FeatCL7  uint32 = 1 << 1
	FeatCL8  uint32 = 1 << 2
	FeatCL9  uint32 = 1 << 3
	FeatCL10 uint32 = 1 << 4

	OffsetCL9PolicyEpoch               = 576
	OffsetCL9DirPlanHits               = 584
	OffsetCL9StatCacheHits             = 592
	OffsetCL9StatCacheNeg              = 600
	OffsetCL10EdgeAuthPass             = 640
	OffsetCL10EdgeAuthDeny             = 648
	OffsetCL10EdgeAuthRateLimit        = 656
	tornReadMaxDelta            uint64 = 1 << 32
)

var (
	ErrShmUnavailable = errors.New("metrics shm unavailable")
	ErrShmInvalid     = errors.New("metrics shm invalid header or size")
	ErrShmTornRead    = errors.New("metrics shm torn read detected")
	ErrCL9Unsupported = errors.New("metrics shm does not advertise LHT_METRICS_FEAT_CL9")
)

// Metrics holds a consistent decoded snapshot of LHTM v1 CL0..CL10.
type Metrics struct {
	Available    bool   `json:"available"`
	Generation   uint32 `json:"generation"`
	StartedAt    uint64 `json:"started_at"`
	FeatureFlags uint32 `json:"feature_flags"`

	// Cacheline 1 (64..128)
	RequestsTotal            uint64 `json:"requests_total"`
	HtaccessEvalsTotal       uint64 `json:"htaccess_evals_total"`
	HtaccessCacheHitsTotal   uint64 `json:"htaccess_cache_hits_total"`
	HtaccessCacheMissesTotal uint64 `json:"htaccess_cache_misses_total"`

	// Cacheline 2 (128..192)
	BCTriggeredTotal         uint64 `json:"bc_triggered_total"`
	BCTriggerRateTotal       uint64 `json:"bc_trigger_rate_total"`
	BCTriggerBruteForceTotal uint64 `json:"bc_trigger_bruteforce_total"`
	BCTriggerConnTotal       uint64 `json:"bc_trigger_conn_total"`
	BCTriggerErrorTotal      uint64 `json:"bc_trigger_error_total"`
	BCTriggerPresetTotal     uint64 `json:"bc_trigger_preset_total"`
	BCDeniedTotal            uint64 `json:"bc_denied_total"`
	BCFWEscalationsTotal     uint64 `json:"bc_fw_escalations_total"`

	// Cacheline 3 (192..256)
	PowIssuedTotal    uint64 `json:"pow_issued_total"`
	PowPassedTotal    uint64 `json:"pow_passed_total"`
	PowFailedTotal    uint64 `json:"pow_failed_total"`
	AltchaIssuedTotal uint64 `json:"altcha_issued_total"`
	AltchaPassedTotal uint64 `json:"altcha_passed_total"`
	AltchaFailedTotal uint64 `json:"altcha_failed_total"`
	AltchaReplayTotal uint64 `json:"altcha_replay_total"`
	BCFailClosedTotal uint64 `json:"bc_fail_closed_total"`

	// Cacheline 4 (256..320)
	RateLimitAllowedTotal       uint64 `json:"ratelimit_allowed_total"`
	RateLimitBlockedTotal       uint64 `json:"ratelimit_blocked_total"`
	RateLimitFWEscalationsTotal uint64 `json:"ratelimit_fw_escalations_total"`
	BruteForceFailuresTotal     uint64 `json:"bruteforce_failures_total"`
	BruteForceBlockedTotal      uint64 `json:"bruteforce_blocked_total"`
	BruteForceFWEscalations     uint64 `json:"bruteforce_fw_escalations_total"`

	// Cacheline 5 (320..384)
	AuthPassedTotal         uint64 `json:"auth_passed_total"`
	AuthDeniedTotal         uint64 `json:"auth_denied_total"`
	ESIResponsesTotal       uint64 `json:"esi_responses_total"`
	ESIIncludesStaticTotal  uint64 `json:"esi_includes_static_total"`
	ESIIncludesDynamicTotal uint64 `json:"esi_includes_dynamic_total"`
	ESIIncludesFailedTotal  uint64 `json:"esi_includes_failed_total"`

	// Cacheline 6 (384..448, feature_flags & FeatCL6)
	HasCL6                     bool   `json:"has_cl6"`
	AuthCacheHitsTotal         uint64 `json:"auth_cache_hits_total"`
	AuthCacheMissesTotal       uint64 `json:"auth_cache_misses_total"`
	FirewalldNotifyErrorsTotal uint64 `json:"firewalld_notify_errors_total"`
	AltchaTableSaturatedTotal  uint64 `json:"altcha_table_saturated_total"`
	ESIIncludesChunkedTotal    uint64 `json:"esi_includes_chunked_total"`

	// Cacheline 7 (448..512, feature_flags & FeatCL7)
	HasCL7                  bool   `json:"has_cl7"`
	PolicySigVerifiedTotal  uint64 `json:"policy_sig_verified_total"`
	PolicySigFailedTotal    uint64 `json:"policy_sig_failed_total"`
	PolicyParseErrorsTotal  uint64 `json:"policy_parse_errors_total"`
	PolicyLKGFallbackTotal  uint64 `json:"policy_lkg_fallback_total"`
	AIPolicyAllowedTotal    uint64 `json:"ai_policy_allowed_total"`
	AIPolicyDeniedTotal     uint64 `json:"ai_policy_denied_total"`
	AIPolicyPaymentTotal    uint64 `json:"ai_policy_payment_total"`
	AIPolicyChallengedTotal uint64 `json:"ai_policy_challenged_total"`

	// Cacheline 8 (512..576, feature_flags & FeatCL8)
	HasCL8                        bool   `json:"has_cl8"`
	VerifiedBotRFC9421Total       uint64 `json:"verified_bot_rfc9421_total"`
	VerifiedBotCIDRTotal          uint64 `json:"verified_bot_cidr_total"`
	VerifiedBotSpoofedTotal       uint64 `json:"verified_bot_spoofed_total"`
	VerifiedBotSigFailedTotal     uint64 `json:"verified_bot_sig_failed_total"`
	VerifiedBotReplayBlockedTotal uint64 `json:"verified_bot_replay_blocked_total"`
	BotScoreHighTotal             uint64 `json:"bot_score_high_total"`

	// Cacheline 9 (576..640, feature_flags & FeatCL9)
	HasCL9                bool   `json:"has_cl9"`
	PolicyEpoch           uint64 `json:"policy_epoch"`
	DirPlanHitsTotal      uint64 `json:"dir_plan_hits_total"`
	StatCacheHitsTotal    uint64 `json:"stat_cache_hits_total"`
	StatCacheNegHitsTotal uint64 `json:"stat_cache_neg_hits_total"`

	// Cacheline 10 (640..704, feature_flags & FeatCL10)
	HasCL10           bool   `json:"has_cl10"`
	EdgeAuthPass      uint64 `json:"edge_auth_pass_total"`
	EdgeAuthDeny      uint64 `json:"edge_auth_deny_total"`
	EdgeAuthRateLimit uint64 `json:"edge_auth_ratelimit_total"`
}

// ReadMetrics safely reads LHTM v1 using O_RDONLY|O_NOFOLLOW|O_NONBLOCK and
// double-read torn-read verification (zero unsafe).
func ReadMetrics(path string) (Metrics, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Metrics{}, ErrShmUnavailable
		}
		return Metrics{}, fmt.Errorf("%w: %w", ErrShmUnavailable, err)
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close

	info, err := f.Stat()
	if err != nil {
		return Metrics{}, fmt.Errorf("%w: %w", ErrShmUnavailable, err)
	}
	if !info.Mode().IsRegular() || info.Size() != MetricsStructSize {
		return Metrics{}, ErrShmInvalid
	}

	var buf1, buf2 [MetricsStructSize]byte
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return Metrics{}, err
		}
		if _, err := io.ReadFull(f, buf1[:]); err != nil {
			return Metrics{}, err
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return Metrics{}, err
		}
		if _, err := io.ReadFull(f, buf2[:]); err != nil {
			return Metrics{}, err
		}
		m1, err := decodePage(buf1[:])
		if err != nil {
			return Metrics{}, err
		}
		m2, err := decodePage(buf2[:])
		if err != nil {
			return Metrics{}, err
		}
		if consistentSnapshot(m1, m2) {
			return m2, nil
		}
	}
	return Metrics{}, ErrShmTornRead
}

func decodePage(b []byte) (Metrics, error) {
	if len(b) != MetricsStructSize {
		return Metrics{}, ErrShmInvalid
	}
	magic := binary.LittleEndian.Uint32(b[0:4])
	version := binary.LittleEndian.Uint32(b[4:8])
	structSize := binary.LittleEndian.Uint32(b[8:12])
	if magic != MetricsMagic || version != MetricsVersion || structSize != MetricsStructSize {
		return Metrics{}, ErrShmInvalid
	}
	flags := binary.LittleEndian.Uint32(b[24:28])
	u64 := func(off int) uint64 { return binary.LittleEndian.Uint64(b[off : off+8]) }

	m := Metrics{
		Available:    true,
		Generation:   binary.LittleEndian.Uint32(b[12:16]),
		StartedAt:    u64(16),
		FeatureFlags: flags,

		RequestsTotal:            u64(64),
		HtaccessEvalsTotal:       u64(72),
		HtaccessCacheHitsTotal:   u64(80),
		HtaccessCacheMissesTotal: u64(88),

		BCTriggeredTotal:         u64(128),
		BCTriggerRateTotal:       u64(136),
		BCTriggerBruteForceTotal: u64(144),
		BCTriggerConnTotal:       u64(152),
		BCTriggerErrorTotal:      u64(160),
		BCTriggerPresetTotal:     u64(168),
		BCDeniedTotal:            u64(176),
		BCFWEscalationsTotal:     u64(184),

		PowIssuedTotal:    u64(192),
		PowPassedTotal:    u64(200),
		PowFailedTotal:    u64(208),
		AltchaIssuedTotal: u64(216),
		AltchaPassedTotal: u64(224),
		AltchaFailedTotal: u64(232),
		AltchaReplayTotal: u64(240),
		BCFailClosedTotal: u64(248),

		RateLimitAllowedTotal:       u64(256),
		RateLimitBlockedTotal:       u64(264),
		RateLimitFWEscalationsTotal: u64(272),
		BruteForceFailuresTotal:     u64(280),
		BruteForceBlockedTotal:      u64(288),
		BruteForceFWEscalations:     u64(296),

		AuthPassedTotal:         u64(320),
		AuthDeniedTotal:         u64(328),
		ESIResponsesTotal:       u64(336),
		ESIIncludesStaticTotal:  u64(344),
		ESIIncludesDynamicTotal: u64(352),
		ESIIncludesFailedTotal:  u64(360),
	}

	if flags&FeatCL6 != 0 {
		m.HasCL6 = true
		m.AuthCacheHitsTotal = u64(384)
		m.AuthCacheMissesTotal = u64(392)
		m.FirewalldNotifyErrorsTotal = u64(400)
		m.AltchaTableSaturatedTotal = u64(408)
		m.ESIIncludesChunkedTotal = u64(416)
	}
	if flags&FeatCL7 != 0 {
		m.HasCL7 = true
		m.PolicySigVerifiedTotal = u64(448)
		m.PolicySigFailedTotal = u64(456)
		m.PolicyParseErrorsTotal = u64(464)
		m.PolicyLKGFallbackTotal = u64(472)
		m.AIPolicyAllowedTotal = u64(480)
		m.AIPolicyDeniedTotal = u64(488)
		m.AIPolicyPaymentTotal = u64(496)
		m.AIPolicyChallengedTotal = u64(504)
	}
	if flags&FeatCL8 != 0 {
		m.HasCL8 = true
		m.VerifiedBotRFC9421Total = u64(512)
		m.VerifiedBotCIDRTotal = u64(520)
		m.VerifiedBotSpoofedTotal = u64(528)
		m.VerifiedBotSigFailedTotal = u64(536)
		m.VerifiedBotReplayBlockedTotal = u64(544)
		m.BotScoreHighTotal = u64(552)
	}
	if flags&FeatCL9 != 0 {
		m.HasCL9 = true
		m.PolicyEpoch = u64(OffsetCL9PolicyEpoch)
		m.DirPlanHitsTotal = u64(OffsetCL9DirPlanHits)
		m.StatCacheHitsTotal = u64(OffsetCL9StatCacheHits)
		m.StatCacheNegHitsTotal = u64(OffsetCL9StatCacheNeg)
	}
	if flags&FeatCL10 != 0 {
		m.HasCL10 = true
		m.EdgeAuthPass = u64(OffsetCL10EdgeAuthPass)
		m.EdgeAuthDeny = u64(OffsetCL10EdgeAuthDeny)
		m.EdgeAuthRateLimit = u64(OffsetCL10EdgeAuthRateLimit)
	}
	return m, nil
}

func monotonicOK(a, b uint64) bool {
	return b >= a && (b-a) < tornReadMaxDelta
}

func consistentSnapshot(a, b Metrics) bool {
	if a.Generation != b.Generation || a.StartedAt != b.StartedAt || a.FeatureFlags != b.FeatureFlags {
		return false
	}
	pairs := [][2]uint64{
		// CL1
		{a.RequestsTotal, b.RequestsTotal},
		{a.HtaccessEvalsTotal, b.HtaccessEvalsTotal},
		{a.HtaccessCacheHitsTotal, b.HtaccessCacheHitsTotal},
		{a.HtaccessCacheMissesTotal, b.HtaccessCacheMissesTotal},
		// CL2
		{a.BCTriggeredTotal, b.BCTriggeredTotal},
		{a.BCTriggerRateTotal, b.BCTriggerRateTotal},
		{a.BCTriggerBruteForceTotal, b.BCTriggerBruteForceTotal},
		{a.BCTriggerConnTotal, b.BCTriggerConnTotal},
		{a.BCTriggerErrorTotal, b.BCTriggerErrorTotal},
		{a.BCTriggerPresetTotal, b.BCTriggerPresetTotal},
		{a.BCDeniedTotal, b.BCDeniedTotal},
		{a.BCFWEscalationsTotal, b.BCFWEscalationsTotal},
		// CL3
		{a.PowIssuedTotal, b.PowIssuedTotal},
		{a.PowPassedTotal, b.PowPassedTotal},
		{a.PowFailedTotal, b.PowFailedTotal},
		{a.AltchaIssuedTotal, b.AltchaIssuedTotal},
		{a.AltchaPassedTotal, b.AltchaPassedTotal},
		{a.AltchaFailedTotal, b.AltchaFailedTotal},
		{a.AltchaReplayTotal, b.AltchaReplayTotal},
		{a.BCFailClosedTotal, b.BCFailClosedTotal},
		// CL4
		{a.RateLimitAllowedTotal, b.RateLimitAllowedTotal},
		{a.RateLimitBlockedTotal, b.RateLimitBlockedTotal},
		{a.RateLimitFWEscalationsTotal, b.RateLimitFWEscalationsTotal},
		{a.BruteForceFailuresTotal, b.BruteForceFailuresTotal},
		{a.BruteForceBlockedTotal, b.BruteForceBlockedTotal},
		{a.BruteForceFWEscalations, b.BruteForceFWEscalations},
		// CL5
		{a.AuthPassedTotal, b.AuthPassedTotal},
		{a.AuthDeniedTotal, b.AuthDeniedTotal},
		{a.ESIResponsesTotal, b.ESIResponsesTotal},
		{a.ESIIncludesStaticTotal, b.ESIIncludesStaticTotal},
		{a.ESIIncludesDynamicTotal, b.ESIIncludesDynamicTotal},
		{a.ESIIncludesFailedTotal, b.ESIIncludesFailedTotal},
		// CL6
		{a.AuthCacheHitsTotal, b.AuthCacheHitsTotal},
		{a.AuthCacheMissesTotal, b.AuthCacheMissesTotal},
		{a.FirewalldNotifyErrorsTotal, b.FirewalldNotifyErrorsTotal},
		{a.AltchaTableSaturatedTotal, b.AltchaTableSaturatedTotal},
		{a.ESIIncludesChunkedTotal, b.ESIIncludesChunkedTotal},
		// CL7
		{a.PolicySigVerifiedTotal, b.PolicySigVerifiedTotal},
		{a.PolicySigFailedTotal, b.PolicySigFailedTotal},
		{a.PolicyParseErrorsTotal, b.PolicyParseErrorsTotal},
		{a.PolicyLKGFallbackTotal, b.PolicyLKGFallbackTotal},
		{a.AIPolicyAllowedTotal, b.AIPolicyAllowedTotal},
		{a.AIPolicyDeniedTotal, b.AIPolicyDeniedTotal},
		{a.AIPolicyPaymentTotal, b.AIPolicyPaymentTotal},
		{a.AIPolicyChallengedTotal, b.AIPolicyChallengedTotal},
		// CL8
		{a.VerifiedBotRFC9421Total, b.VerifiedBotRFC9421Total},
		{a.VerifiedBotCIDRTotal, b.VerifiedBotCIDRTotal},
		{a.VerifiedBotSpoofedTotal, b.VerifiedBotSpoofedTotal},
		{a.VerifiedBotSigFailedTotal, b.VerifiedBotSigFailedTotal},
		{a.VerifiedBotReplayBlockedTotal, b.VerifiedBotReplayBlockedTotal},
		{a.BotScoreHighTotal, b.BotScoreHighTotal},
		// CL9
		{a.PolicyEpoch, b.PolicyEpoch},
		{a.DirPlanHitsTotal, b.DirPlanHitsTotal},
		{a.StatCacheHitsTotal, b.StatCacheHitsTotal},
		{a.StatCacheNegHitsTotal, b.StatCacheNegHitsTotal},
		// CL10
		{a.EdgeAuthPass, b.EdgeAuthPass},
		{a.EdgeAuthDeny, b.EdgeAuthDeny},
		{a.EdgeAuthRateLimit, b.EdgeAuthRateLimit},
	}
	for _, p := range pairs {
		if !monotonicOK(p[0], p[1]) {
			return false
		}
	}
	return true
}
