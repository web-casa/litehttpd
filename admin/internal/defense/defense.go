// Package defense parses, merges, and renders LiteHTTPD's managed 5D Defense
// block in site .htaccess files, provides security presets, and exposes a
// categorized snippet library covering LiteHTTPD's 132 supported directives.
package defense

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// BlockBegin marks the start of the admin-managed 5D Defense block.
	BlockBegin = "# BEGIN LiteHTTPD 5D Defense"
	// BlockEnd marks the end of the admin-managed 5D Defense block.
	BlockEnd = "# END LiteHTTPD 5D Defense"
)

// ErrMalformedManagedBlock indicates unclosed, nested, stray, or duplicate 5D Defense markers.
var ErrMalformedManagedBlock = errors.New("malformed LiteHTTPD 5D Defense managed block")

// SitePolicy captures the declarative 5D Defense settings for a single site.
type SitePolicy struct {
	BotEnabled           bool     `json:"bot_enabled"`
	BotMode              string   `json:"bot_mode"`     // "on-demand" | "always"
	BotProvider          string   `json:"bot_provider"` // "builtin" | "altcha"
	BotDifficulty        int      `json:"bot_difficulty"`
	BotTTL               int      `json:"bot_ttl"`
	BotAction            string   `json:"bot_action"`   // "challenge" | "deny"
	BotEscalate          string   `json:"bot_escalate"` // "none" | "firewall"
	BotPreset            string   `json:"bot_preset"`   // "" | "wp-login" | "ai-bots"
	AltchaMaxNumber      int      `json:"altcha_max_number"`
	AltchaInvisible      bool     `json:"altcha_invisible"`
	RateLimitEnabled     bool     `json:"rate_limit_enabled"`
	RateLimitCount       int      `json:"rate_limit_count"`
	RateLimitWindow      int      `json:"rate_limit_window"`
	RateLimitBurst       int      `json:"rate_limit_burst,omitempty"`
	RateLimitAction      string   `json:"rate_limit_action,omitempty"`
	RateLimitExtra       []string `json:"rate_limit_extra,omitempty"`
	BruteForceEnabled    bool     `json:"brute_force_enabled"`
	BruteForceAttempts   int      `json:"brute_force_attempts"`
	BruteForceWindow     int      `json:"brute_force_window"`
	BruteForceAction     string   `json:"brute_force_action"` // "block" | "throttle" | "log" | "challenge" | "challenge-drop"
	BruteForceProtectURL string   `json:"brute_force_protect_path"`
	AIPolicyEnabled      bool     `json:"ai_policy_enabled"`
	AISearch             string   `json:"ai_search"` // "yes" | "no" (also accepts "allow"/"deny"/"payment"/"challenge")
	AITrain              string   `json:"ai_train"`  // "yes" | "no"
	AIInput              string   `json:"ai_input"`  // "yes" | "no"
	AISignal             bool     `json:"ai_signal"`
	AILicense            string   `json:"ai_license"`
	AIVerify             string   `json:"ai_verify"` // "Off" | "spoof-deny" | "spoof-challenge" | "require-verified"
	VerifiedBotEnabled   bool     `json:"verified_bot_enabled"`
	VerifiedBotSigPolicy string   `json:"verified_bot_sig_policy"` // "strict" | "compat"
	SecRuleEngine        string   `json:"sec_rule_engine"`         // "" | "On" | "Off" | "DetectionOnly"
	PreservedLines       []string `json:"preserved_lines,omitempty"`
}

// Preset returns one of the 5 opinionated LiteHTTPD defense presets.
func Preset(name string) (SitePolicy, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "monitor":
		return SitePolicy{
			BotEnabled:           false,
			BotMode:              "on-demand",
			BotProvider:          "builtin",
			BotDifficulty:        14,
			BotTTL:               3600,
			BotAction:            "challenge",
			BotEscalate:          "none",
			BruteForceEnabled:    true,
			BruteForceAttempts:   10,
			BruteForceWindow:     300,
			BruteForceAction:     "log",
			AIPolicyEnabled:      true,
			AISearch:             "yes",
			AITrain:              "yes",
			AIInput:              "yes",
			AISignal:             true,
			AIVerify:             "Off",
			VerifiedBotEnabled:   true,
			VerifiedBotSigPolicy: "compat",
			SecRuleEngine:        "DetectionOnly",
		}, true
	case "wp-login":
		return SitePolicy{
			BotEnabled:           true,
			BotMode:              "on-demand",
			BotProvider:          "builtin",
			BotDifficulty:        16,
			BotTTL:               3600,
			BotAction:            "challenge",
			BotEscalate:          "none",
			BotPreset:            "wp-login",
			BruteForceEnabled:    true,
			BruteForceAttempts:   5,
			BruteForceWindow:     300,
			BruteForceAction:     "challenge",
			BruteForceProtectURL: "/wp-login.php",
			RateLimitEnabled:     true,
			RateLimitCount:       120,
			RateLimitWindow:      60,
			AIPolicyEnabled:      true,
			AISearch:             "yes",
			AITrain:              "no",
			AIInput:              "no",
			AISignal:             true,
			AIVerify:             "spoof-challenge",
			VerifiedBotEnabled:   true,
			VerifiedBotSigPolicy: "compat",
			SecRuleEngine:        "On",
		}, true
	case "ai-strict":
		return SitePolicy{
			BotEnabled:           true,
			BotMode:              "on-demand",
			BotProvider:          "altcha",
			BotDifficulty:        16,
			BotTTL:               3600,
			BotAction:            "challenge",
			BotEscalate:          "none",
			BotPreset:            "ai-bots",
			AltchaMaxNumber:      50000,
			AltchaInvisible:      true,
			AIPolicyEnabled:      true,
			AISearch:             "yes",
			AITrain:              "no",
			AIInput:              "no",
			AISignal:             true,
			AIVerify:             "spoof-deny",
			VerifiedBotEnabled:   true,
			VerifiedBotSigPolicy: "strict",
			SecRuleEngine:        "On",
		}, true
	case "high-defense":
		return SitePolicy{
			BotEnabled:           true,
			BotMode:              "always",
			BotProvider:          "builtin",
			BotDifficulty:        20,
			BotTTL:               1800,
			BotAction:            "challenge",
			BotEscalate:          "firewall",
			RateLimitEnabled:     true,
			RateLimitCount:       60,
			RateLimitWindow:      60,
			BruteForceEnabled:    true,
			BruteForceAttempts:   5,
			BruteForceWindow:     300,
			BruteForceAction:     "challenge-drop",
			AIPolicyEnabled:      true,
			AISearch:             "yes",
			AITrain:              "no",
			AIInput:              "no",
			AISignal:             true,
			AIVerify:             "spoof-deny",
			VerifiedBotEnabled:   true,
			VerifiedBotSigPolicy: "strict",
			SecRuleEngine:        "On",
		}, true
	case "api-protect":
		return SitePolicy{
			BotEnabled:           false,
			BotMode:              "on-demand",
			BotProvider:          "builtin",
			BotDifficulty:        16,
			BotTTL:               3600,
			BotAction:            "deny",
			BotEscalate:          "none",
			RateLimitEnabled:     true,
			RateLimitCount:       120,
			RateLimitWindow:      60,
			BruteForceEnabled:    true,
			BruteForceAttempts:   10,
			BruteForceWindow:     120,
			BruteForceAction:     "throttle",
			AIPolicyEnabled:      true,
			AISearch:             "no",
			AITrain:              "no",
			AIInput:              "no",
			AISignal:             true,
			AIVerify:             "require-verified",
			VerifiedBotEnabled:   true,
			VerifiedBotSigPolicy: "strict",
			SecRuleEngine:        "On",
		}, true
	default:
		return SitePolicy{}, false
	}
}

// isEmpty returns true when every defense subsystem in policy is disabled and
// no preserved lines remain.
func (p SitePolicy) isEmpty() bool {
	return !p.BotEnabled &&
		!p.RateLimitEnabled &&
		!p.BruteForceEnabled &&
		!p.AIPolicyEnabled &&
		!p.VerifiedBotEnabled &&
		strings.TrimSpace(p.SecRuleEngine) == "" &&
		len(p.PreservedLines) == 0
}

func isSafeDirectiveArg(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '#' || r == '{' || r == '}' {
			return false
		}
	}
	return true
}

func isSafePreservedLine(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f {
			return false
		}
	}
	if matchMarkerLine(s, BlockBegin) || matchMarkerLine(s, BlockEnd) {
		return false
	}
	return true
}

func validatePolicyForRender(p SitePolicy) error {
	if path := strings.TrimSpace(p.BruteForceProtectURL); path != "" && !isSafeDirectiveArg(path) {
		return fmt.Errorf("invalid BruteForceProtectPath %q: forbidden control or delimiter character", path)
	}
	if lic := strings.TrimSpace(p.AILicense); lic != "" && !isSafeDirectiveArg(lic) {
		return fmt.Errorf("invalid AIPolicyLicense %q: forbidden control or delimiter character", lic)
	}
	if act := strings.TrimSpace(p.RateLimitAction); act != "" && (!isSafeDirectiveArg(act) || strings.ContainsAny(act, " \t")) {
		return fmt.Errorf("invalid RateLimit action %q", act)
	}
	for _, opt := range p.RateLimitExtra {
		trimmed := strings.TrimSpace(opt)
		if trimmed != "" && (!isSafeDirectiveArg(trimmed) || strings.ContainsAny(trimmed, " \t")) {
			return fmt.Errorf("invalid RateLimit option %q", opt)
		}
	}
	for _, line := range p.PreservedLines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !isSafePreservedLine(line) {
			return fmt.Errorf("invalid preserved line %q: forbidden control character or marker", line)
		}
	}
	return nil
}

// RenderManagedBlock renders valid LiteHTTPD .htaccess directives wrapped in
// the managed block markers. Returns an empty string if all features are off.
func RenderManagedBlock(policy SitePolicy) string {
	if policy.isEmpty() {
		return ""
	}
	lines := []string{BlockBegin}
	lines = appendBotLines(lines, policy)
	lines = appendRateLimitLines(lines, policy)
	lines = appendBruteForceLines(lines, policy)
	lines = appendAIPolicyLines(lines, policy)
	lines = appendVerifiedBotLines(lines, policy)
	if mode := normalizeSecRuleEngine(policy.SecRuleEngine); mode != "" {
		lines = append(lines, "SecRuleEngine "+mode)
	}
	for _, raw := range policy.PreservedLines {
		if isSafePreservedLine(raw) {
			lines = append(lines, strings.TrimSpace(raw))
		}
	}
	if len(lines) == 1 {
		return ""
	}
	lines = append(lines, BlockEnd)
	return strings.Join(lines, "\n") + "\n"
}

func appendBotLines(lines []string, p SitePolicy) []string {
	if !p.BotEnabled {
		return lines
	}
	lines = append(lines, "BotChallenge On")
	if mode := strings.ToLower(strings.TrimSpace(p.BotMode)); mode == "always" || mode == "on-demand" {
		lines = append(lines, "BotChallengeMode "+mode)
	}
	prov := strings.ToLower(strings.TrimSpace(p.BotProvider))
	if prov == "builtin" || prov == "altcha" {
		lines = append(lines, "BotChallengeProvider "+prov)
	}
	if p.BotDifficulty >= 8 && p.BotDifficulty <= 24 {
		lines = append(lines, fmt.Sprintf("BotChallengeDifficulty %d", p.BotDifficulty))
	}
	if p.BotTTL > 0 && p.BotTTL <= 2592000 {
		lines = append(lines, fmt.Sprintf("BotChallengeTTL %d", p.BotTTL))
	}
	if act := strings.ToLower(strings.TrimSpace(p.BotAction)); act == "challenge" || act == "deny" {
		lines = append(lines, "BotChallengeAction "+act)
	}
	if esc := strings.ToLower(strings.TrimSpace(p.BotEscalate)); esc == "none" || esc == "firewall" {
		lines = append(lines, "BotChallengeEscalate "+esc)
	}
	if preset := strings.ToLower(strings.TrimSpace(p.BotPreset)); preset == "wp-login" || preset == "ai-bots" {
		lines = append(lines, "BotChallengePreset "+preset)
	}
	if prov == "altcha" {
		if p.AltchaMaxNumber >= 1000 && p.AltchaMaxNumber <= 10000000 {
			lines = append(lines, fmt.Sprintf("AltchaMaxNumber %d", p.AltchaMaxNumber))
		}
		if p.AltchaInvisible {
			lines = append(lines, "AltchaInvisible On")
		} else {
			lines = append(lines, "AltchaInvisible Off")
		}
	}
	return lines
}

func appendRateLimitLines(lines []string, p SitePolicy) []string {
	if !p.RateLimitEnabled || p.RateLimitCount <= 0 || p.RateLimitWindow <= 0 {
		return lines
	}
	line := fmt.Sprintf("RateLimit %d/%d", p.RateLimitCount, p.RateLimitWindow)
	if p.RateLimitBurst > 0 {
		line += fmt.Sprintf(" burst=%d", p.RateLimitBurst)
	}
	if act := strings.ToLower(strings.TrimSpace(p.RateLimitAction)); act != "" && isSafeDirectiveArg(act) && !strings.ContainsAny(act, " \t") {
		line += " action=" + act
	}
	for _, opt := range p.RateLimitExtra {
		trimmed := strings.TrimSpace(opt)
		if trimmed != "" && isSafeDirectiveArg(trimmed) && !strings.ContainsAny(trimmed, " \t") {
			line += " " + trimmed
		}
	}
	return append(lines, line)
}

func appendBruteForceLines(lines []string, p SitePolicy) []string {
	if !p.BruteForceEnabled {
		return lines
	}
	lines = append(lines, "BruteForceProtection On")
	if p.BruteForceAttempts > 0 {
		lines = append(lines, fmt.Sprintf("BruteForceAllowedAttempts %d", p.BruteForceAttempts))
	}
	if p.BruteForceWindow > 0 {
		lines = append(lines, fmt.Sprintf("BruteForceWindow %d", p.BruteForceWindow))
	}
	switch act := strings.ToLower(strings.TrimSpace(p.BruteForceAction)); act {
	case "block", "throttle", "log", "challenge", "challenge-drop":
		lines = append(lines, "BruteForceAction "+act)
	}
	if path := strings.TrimSpace(p.BruteForceProtectURL); path != "" && isSafeDirectiveArg(path) {
		lines = append(lines, "BruteForceProtectPath "+path)
	}
	return lines
}

func appendAIPolicyLines(lines []string, p SitePolicy) []string {
	if !p.AIPolicyEnabled {
		return lines
	}
	parts := make([]string, 0, 3)
	if v := aiActionToDirective(p.AISearch); v != "" {
		parts = append(parts, "search="+v)
	}
	if v := aiActionToDirective(p.AITrain); v != "" {
		parts = append(parts, "ai-train="+v)
	}
	if v := aiActionToDirective(p.AIInput); v != "" {
		parts = append(parts, "ai-input="+v)
	}
	if len(parts) > 0 {
		lines = append(lines, "AIPolicy "+strings.Join(parts, " "))
	}
	if p.AISignal {
		lines = append(lines, "AIPolicySignal On")
	} else {
		lines = append(lines, "AIPolicySignal Off")
	}
	if lic := strings.TrimSpace(p.AILicense); lic != "" && isSafeDirectiveArg(lic) {
		lines = append(lines, "AIPolicyLicense "+lic)
	}
	if ver := normalizeAIVerify(p.AIVerify); ver != "" {
		lines = append(lines, "AIPolicyVerify "+ver)
	}
	return lines
}

func appendVerifiedBotLines(lines []string, p SitePolicy) []string {
	if !p.VerifiedBotEnabled {
		return lines
	}
	lines = append(lines, "VerifiedBot On")
	switch pol := strings.ToLower(strings.TrimSpace(p.VerifiedBotSigPolicy)); pol {
	case "strict", "compat":
		lines = append(lines, "VerifiedBotSigPolicy "+pol)
	}
	return lines
}

func aiActionToDirective(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "allow":
		return "allow"
	case "no", "deny":
		return "deny"
	case "payment":
		return "payment"
	case "challenge":
		return "challenge"
	default:
		return ""
	}
}

func directiveToAIAction(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "allow", "yes":
		return "yes"
	case "deny", "no":
		return "no"
	case "payment":
		return "payment"
	case "challenge":
		return "challenge"
	default:
		return ""
	}
}

func normalizeAIVerify(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off":
		return "Off"
	case "spoof-deny":
		return "spoof-deny"
	case "spoof-challenge":
		return "spoof-challenge"
	case "require-verified":
		return "require-verified"
	default:
		return ""
	}
}

func normalizeSecRuleEngine(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on":
		return "On"
	case "off":
		return "Off"
	case "detectiononly":
		return "DetectionOnly"
	default:
		return ""
	}
}

// ParseManagedBlock extracts and parses the managed 5D Defense block from an
// .htaccess file. Returns hasBlock=false if markers are missing or malformed.
func ParseManagedBlock(htaccess string) (SitePolicy, bool) {
	body, _, _, ok, err := scanManagedMarkers(htaccess)
	if !ok || err != nil {
		return SitePolicy{}, false
	}
	var p SitePolicy
	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			p.PreservedLines = append(p.PreservedLines, line)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			p.PreservedLines = append(p.PreservedLines, line)
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")
		if !applyDirective(&p, key, val) {
			p.PreservedLines = append(p.PreservedLines, line)
		}
	}
	return p, true
}

func applyDirective(p *SitePolicy, key, val string) bool {
	if applyBotDirective(p, key, val) {
		return true
	}
	if applyRateOrBruteDirective(p, key, val) {
		return true
	}
	return applyAIOrWAFDirective(p, key, val)
}

func applyBotDirective(p *SitePolicy, key, val string) bool {
	switch key {
	case "botchallenge":
		p.BotEnabled = strings.EqualFold(val, "on")
	case "botchallengemode":
		p.BotMode = strings.ToLower(val)
	case "botchallengeprovider":
		p.BotProvider = strings.ToLower(val)
	case "botchallengedifficulty":
		if n, err := strconv.Atoi(val); err == nil {
			p.BotDifficulty = n
		}
	case "botchallengettl":
		if n, err := strconv.Atoi(val); err == nil {
			p.BotTTL = n
		}
	case "botchallengeaction":
		p.BotAction = strings.ToLower(val)
	case "botchallengeescalate":
		p.BotEscalate = strings.ToLower(val)
	case "botchallengepreset":
		p.BotPreset = strings.ToLower(val)
	case "altchamaxnumber":
		if n, err := strconv.Atoi(val); err == nil {
			p.AltchaMaxNumber = n
		}
	case "altchainvisible":
		p.AltchaInvisible = strings.EqualFold(val, "on")
	default:
		return false
	}
	return true
}

func applyRateOrBruteDirective(p *SitePolicy, key, val string) bool {
	switch key {
	case "ratelimit":
		if cnt, win, ok := parseRateLimitSpec(val); ok {
			p.RateLimitEnabled = true
			p.RateLimitCount = cnt
			p.RateLimitWindow = win
			p.RateLimitBurst = 0
			p.RateLimitAction = ""
			p.RateLimitExtra = nil
			for _, tok := range strings.Fields(val)[1:] {
				k, v, hasEq := strings.Cut(tok, "=")
				if !hasEq {
					p.RateLimitExtra = append(p.RateLimitExtra, tok)
					continue
				}
				switch strings.ToLower(k) {
				case "burst":
					if n, err := strconv.Atoi(v); err == nil && n > 0 {
						p.RateLimitBurst = n
					} else {
						p.RateLimitExtra = append(p.RateLimitExtra, tok)
					}
				case "action":
					p.RateLimitAction = strings.ToLower(v)
				default:
					p.RateLimitExtra = append(p.RateLimitExtra, tok)
				}
			}
		}
	case "bruteforceprotection":
		p.BruteForceEnabled = strings.EqualFold(val, "on")
	case "bruteforceallowedattempts":
		if n, err := strconv.Atoi(val); err == nil {
			p.BruteForceAttempts = n
		}
	case "bruteforcewindow":
		if n, err := strconv.Atoi(val); err == nil {
			p.BruteForceWindow = n
		}
	case "bruteforceaction":
		p.BruteForceAction = strings.ToLower(val)
	case "bruteforceprotectpath":
		p.BruteForceProtectURL = val
	default:
		return false
	}
	return true
}

func applyAIOrWAFDirective(p *SitePolicy, key, val string) bool {
	switch key {
	case "aipolicy":
		if strings.EqualFold(val, "off") {
			p.AIPolicyEnabled = false
			return true
		}
		p.AIPolicyEnabled = true
		for _, tok := range strings.Fields(val) {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				continue
			}
			mapped := directiveToAIAction(v)
			switch strings.ToLower(k) {
			case "search":
				p.AISearch = mapped
			case "ai-train":
				p.AITrain = mapped
			case "ai-input":
				p.AIInput = mapped
			}
		}
	case "aipolicysignal":
		p.AISignal = strings.EqualFold(val, "on")
	case "aipolicylicense":
		p.AILicense = val
	case "aipolicyverify":
		p.AIVerify = normalizeAIVerify(val)
	case "verifiedbot":
		p.VerifiedBotEnabled = strings.EqualFold(val, "on")
	case "verifiedbotsigpolicy":
		p.VerifiedBotSigPolicy = strings.ToLower(val)
	case "secruleengine":
		p.SecRuleEngine = normalizeSecRuleEngine(val)
	default:
		return false
	}
	return true
}

func parseRateLimitSpec(val string) (count, window int, ok bool) {
	fields := strings.Fields(val)
	if len(fields) == 0 {
		return 0, 0, false
	}
	first := fields[0]
	lhs, rhs, found := strings.Cut(first, "/")
	if !found {
		return 0, 0, false
	}
	cnt, err := strconv.Atoi(lhs)
	if err != nil || cnt <= 0 {
		return 0, 0, false
	}
	winStr := strings.ToLower(strings.TrimSpace(rhs))
	mult := 1
	switch {
	case strings.HasSuffix(winStr, "s"):
		winStr = strings.TrimSuffix(winStr, "s")
	case strings.HasSuffix(winStr, "m"):
		winStr = strings.TrimSuffix(winStr, "m")
		mult = 60
	case strings.HasSuffix(winStr, "h"):
		winStr = strings.TrimSuffix(winStr, "h")
		mult = 3600
	}
	w, err := strconv.Atoi(winStr)
	if err != nil || w <= 0 || w > math.MaxInt/mult {
		return 0, 0, false
	}
	return cnt, w * mult, true
}

// MergeManagedBlock updates ONLY the managed 5D Defense block inside an
// existing .htaccess string while preserving all user-authored rules verbatim.
// If markers are malformed or policy contains invalid directive values, the
// original string is returned unchanged rather than appending a conflicting block.
func MergeManagedBlock(existingHtaccess string, policy SitePolicy) string {
	merged, err := MergeManagedBlockStrict(existingHtaccess, policy)
	if err != nil {
		return existingHtaccess
	}
	return merged
}

// MergeManagedBlockStrict is like MergeManagedBlock, but rejects unclosed,
// nested, stray, or duplicate markers as well as invalid directive values.
func MergeManagedBlockStrict(existingHtaccess string, policy SitePolicy) (string, error) {
	if err := validatePolicyForRender(policy); err != nil {
		return "", err
	}
	_, before, after, hasBlock, err := scanManagedMarkers(existingHtaccess)
	if err != nil {
		return "", err
	}
	rendered := RenderManagedBlock(policy)
	if !hasBlock {
		if rendered == "" {
			return existingHtaccess, nil
		}
		if existingHtaccess == "" {
			return rendered, nil
		}
		if strings.HasPrefix(existingHtaccess, "\n") || strings.HasPrefix(existingHtaccess, "\r\n") {
			return rendered + existingHtaccess, nil
		}
		return rendered + "\n" + existingHtaccess, nil
	}

	if rendered == "" {
		// Remove only the managed block and at most one separating newline.
		switch {
		case before == "" && after == "":
			return "", nil
		case before == "":
			return stripOneLeadingNL(after), nil
		case after == "":
			if strings.HasSuffix(before, "\r\n\r\n") {
				return strings.TrimSuffix(before, "\r\n"), nil
			}
			if strings.HasSuffix(before, "\n\n") {
				return strings.TrimSuffix(before, "\n"), nil
			}
			return before, nil
		default:
			return before + stripOneLeadingNL(after), nil
		}
	}

	var b strings.Builder
	b.WriteString(before)
	b.WriteString(rendered)
	b.WriteString(after)
	return b.String(), nil
}

func stripOneLeadingNL(s string) string {
	if strings.HasPrefix(s, "\r\n") {
		return s[2:]
	}
	if strings.HasPrefix(s, "\n") {
		return s[1:]
	}
	return s
}

func scanManagedMarkers(src string) (body, before, after string, found bool, err error) {
	inBlock := false
	blockStart := -1
	bodyStart := -1
	offset := 0
	for offset < len(src) {
		nlRel := strings.IndexByte(src[offset:], '\n')
		lineEnd := len(src)
		nextOffset := len(src)
		if nlRel >= 0 {
			lineEnd = offset + nlRel
			nextOffset = lineEnd + 1
		}
		line := strings.TrimSuffix(src[offset:lineEnd], "\r")
		switch {
		case matchMarkerLine(line, BlockBegin):
			if inBlock {
				return "", "", "", false, fmt.Errorf("%w: nested begin marker", ErrMalformedManagedBlock)
			}
			if found {
				return "", "", "", false, fmt.Errorf("%w: duplicate managed block", ErrMalformedManagedBlock)
			}
			if nlRel < 0 {
				return "", "", "", false, fmt.Errorf("%w: unclosed begin marker", ErrMalformedManagedBlock)
			}
			inBlock = true
			blockStart = offset
			bodyStart = nextOffset
		case matchMarkerLine(line, BlockEnd):
			if !inBlock {
				return "", "", "", false, fmt.Errorf("%w: stray end marker", ErrMalformedManagedBlock)
			}
			inBlock = false
			found = true
			body = src[bodyStart:offset]
			before = src[:blockStart]
			after = src[nextOffset:]
		}
		offset = nextOffset
	}
	if inBlock {
		return "", "", "", false, fmt.Errorf("%w: unclosed begin marker", ErrMalformedManagedBlock)
	}
	return body, before, after, found, nil
}

func matchMarkerLine(line, marker string) bool {
	if !strings.HasPrefix(line, marker) {
		return false
	}
	rest := line[len(marker):]
	return strings.TrimRight(rest, " \t") == ""
}
