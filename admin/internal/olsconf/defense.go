package olsconf

import (
	"fmt"
	"sort"
	"strings"
)

// DefenseConfig represents editable `module litehttpd_htaccess` 5D defense parameters.
type DefenseConfig struct {
	Enabled                   string            `json:"enabled"`
	StatCacheTTLMS            string            `json:"stat_cache_ttl_ms"`
	BotChallenge              string            `json:"bot_challenge"`
	ALTCHA                    string            `json:"altcha"`
	RateLimit                 string            `json:"rate_limit"`
	AIPolicy                  string            `json:"ai_policy"`
	VerifiedBot               string            `json:"verified_bot"`
	PolicySignMode            string            `json:"policy_sign_mode"`
	BotChallengeMode          string            `json:"bot_challenge_mode,omitempty"`
	BotChallengeProvider      string            `json:"bot_challenge_provider,omitempty"`
	BotChallengeDifficulty    string            `json:"bot_challenge_difficulty,omitempty"`
	BotChallengeTTL           string            `json:"bot_challenge_ttl,omitempty"`
	BotChallengeAction        string            `json:"bot_challenge_action,omitempty"`
	BotChallengeEscalate      string            `json:"bot_challenge_escalate,omitempty"`
	BotChallengePreset        string            `json:"bot_challenge_preset,omitempty"`
	ALTCHAMaxNumber           string            `json:"altcha_max_number,omitempty"`
	ALTCHAInvisible           string            `json:"altcha_invisible,omitempty"`
	BruteForceProtection      string            `json:"brute_force_protection,omitempty"`
	BruteForceAllowedAttempts string            `json:"brute_force_allowed_attempts,omitempty"`
	BruteForceWindow          string            `json:"brute_force_window,omitempty"`
	BruteForceAction          string            `json:"brute_force_action,omitempty"`
	AIPolicySignal            string            `json:"ai_policy_signal,omitempty"`
	AIPolicyVerify            string            `json:"ai_policy_verify,omitempty"`
	VerifiedBotSigPolicy      string            `json:"verified_bot_sig_policy,omitempty"`
	ClearKeys                 []string          `json:"clear_keys,omitempty"`
	ExtraParams               map[string]string `json:"extra_params,omitempty"`
}

// GetDefenseConfig extracts litehttpd_htaccess module settings including inline and heredoc params.
func (d *Document) GetDefenseConfig() DefenseConfig {
	cfg := DefenseConfig{Enabled: "0", ExtraParams: map[string]string{}}
	mod := d.FindBlock("module", "litehttpd_htaccess")
	if mod == nil {
		return cfg
	}
	if v, ok := GetDirective(mod.Children, "ls_enabled"); ok {
		cfg.Enabled = v
	}
	for _, ch := range mod.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
			continue
		}
		readModuleParamEntries(ch.Value, func(k, v string) {
			assignDefenseParam(&cfg, k, v)
		})
	}
	return cfg
}

func readModuleParamEntries(rawVal string, fn func(k, v string)) {
	if _, body, ok := parseHeredoc(rawVal); ok {
		for _, line := range strings.Split(body, "\n") {
			trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			k, v := splitKV(trimmed)
			if k != "" {
				fn(k, v)
			}
		}
		return
	}
	k, v := splitKV(rawVal)
	if k != "" {
		fn(k, v)
	}
}

func assignDefenseParam(cfg *DefenseConfig, k, v string) {
	switch k {
	case "HTAccessStatCacheTTL", "HTACCESS_STAT_CACHE_TTL_MS":
		cfg.StatCacheTTLMS = v
	case "BotChallenge":
		cfg.BotChallenge = v
	case "BotChallengeMode":
		cfg.BotChallengeMode = v
	case "BotChallengeProvider":
		cfg.BotChallengeProvider = v
	case "BotChallengeDifficulty":
		cfg.BotChallengeDifficulty = v
	case "BotChallengeTTL":
		cfg.BotChallengeTTL = v
	case "BotChallengeAction":
		cfg.BotChallengeAction = v
	case "BotChallengeEscalate":
		cfg.BotChallengeEscalate = v
	case "BotChallengePreset":
		cfg.BotChallengePreset = v
	case "ALTCHA":
		cfg.ALTCHA = v
	case "ALTCHAMaxNumber":
		cfg.ALTCHAMaxNumber = v
	case "ALTCHAInvisible":
		cfg.ALTCHAInvisible = v
	case "RateLimit":
		cfg.RateLimit = v
	case "BruteForceProtection":
		cfg.BruteForceProtection = v
	case "BruteForceAllowedAttempts":
		cfg.BruteForceAllowedAttempts = v
	case "BruteForceWindow":
		cfg.BruteForceWindow = v
	case "BruteForceAction":
		cfg.BruteForceAction = v
	case "AIPolicy":
		cfg.AIPolicy = v
	case "AIPolicySignal":
		cfg.AIPolicySignal = v
	case "AIPolicyVerify":
		cfg.AIPolicyVerify = v
	case "VerifiedBot":
		cfg.VerifiedBot = v
	case "VerifiedBotSigPolicy":
		cfg.VerifiedBotSigPolicy = v
	case "PolicySignMode":
		cfg.PolicySignMode = v
	default:
		cfg.ExtraParams[k] = v
	}
}

// SetDefenseConfig updates or creates `module litehttpd_htaccess` preserving unknown params.
// Keys listed in ClearKeys are removed from both inline and heredoc param lines.
func (d *Document) SetDefenseConfig(cfg DefenseConfig) error {
	mod := ensureTopBlock(d, "module", "litehttpd_htaccess")
	if cfg.Enabled != "" {
		if err := setBlockDirective(mod, "ls_enabled", cfg.Enabled); err != nil {
			return err
		}
	}
	cleared := make(map[string]bool, len(cfg.ClearKeys))
	for _, key := range cfg.ClearKeys {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		if err := ValidateDirectiveValue(k); err != nil {
			return err
		}
		cleared[k] = true
		removeModuleParam(mod, k)
	}

	if cfg.StatCacheTTLMS != "" && !cleared["HTAccessStatCacheTTL"] && !cleared["HTACCESS_STAT_CACHE_TTL_MS"] {
		if err := setStatCacheTTLParam(mod, cfg.StatCacheTTLMS); err != nil {
			return err
		}
	}

	updates := []struct{ k, v string }{
		{"BotChallenge", cfg.BotChallenge},
		{"BotChallengeMode", cfg.BotChallengeMode},
		{"BotChallengeProvider", cfg.BotChallengeProvider},
		{"BotChallengeDifficulty", cfg.BotChallengeDifficulty},
		{"BotChallengeTTL", cfg.BotChallengeTTL},
		{"BotChallengeAction", cfg.BotChallengeAction},
		{"BotChallengeEscalate", cfg.BotChallengeEscalate},
		{"BotChallengePreset", cfg.BotChallengePreset},
		{"ALTCHA", cfg.ALTCHA},
		{"ALTCHAMaxNumber", cfg.ALTCHAMaxNumber},
		{"ALTCHAInvisible", cfg.ALTCHAInvisible},
		{"RateLimit", cfg.RateLimit},
		{"BruteForceProtection", cfg.BruteForceProtection},
		{"BruteForceAllowedAttempts", cfg.BruteForceAllowedAttempts},
		{"BruteForceWindow", cfg.BruteForceWindow},
		{"BruteForceAction", cfg.BruteForceAction},
		{"AIPolicy", cfg.AIPolicy},
		{"AIPolicySignal", cfg.AIPolicySignal},
		{"AIPolicyVerify", cfg.AIPolicyVerify},
		{"VerifiedBot", cfg.VerifiedBot},
		{"VerifiedBotSigPolicy", cfg.VerifiedBotSigPolicy},
		{"PolicySignMode", cfg.PolicySignMode},
	}
	for _, u := range updates {
		if u.v == "" || cleared[u.k] {
			continue
		}
		if err := setModuleParam(mod, u.k, u.v); err != nil {
			return err
		}
	}
	if len(cfg.ExtraParams) > 0 {
		keys := make([]string, 0, len(cfg.ExtraParams))
		for k := range cfg.ExtraParams {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := cfg.ExtraParams[k]
			if v == "" || cleared[k] {
				continue
			}
			if err := setModuleParam(mod, k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func setStatCacheTTLParam(mod *Node, val string) error {
	hasCanonical := moduleHasParam(mod, "HTAccessStatCacheTTL")
	hasEnvStyle := moduleHasParam(mod, "HTACCESS_STAT_CACHE_TTL_MS")
	if hasEnvStyle && !hasCanonical {
		return setModuleParam(mod, "HTACCESS_STAT_CACHE_TTL_MS", val)
	}
	if err := setModuleParam(mod, "HTAccessStatCacheTTL", val); err != nil {
		return err
	}
	if hasEnvStyle {
		return setModuleParam(mod, "HTACCESS_STAT_CACHE_TTL_MS", val)
	}
	return nil
}

func moduleHasParam(mod *Node, paramKey string) bool {
	found := false
	for _, ch := range mod.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
			continue
		}
		readModuleParamEntries(ch.Value, func(k, _ string) {
			if k == paramKey {
				found = true
			}
		})
	}
	return found
}

func setModuleParam(mod *Node, paramKey, paramVal string) error {
	if err := ValidateDirectiveValue(paramKey); err != nil {
		return err
	}
	if err := ValidateDirectiveValue(paramVal); err != nil {
		return err
	}
	for _, ch := range mod.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
			continue
		}
		if marker, body, ok := parseHeredoc(ch.Value); ok {
			updatedBody, replaced := replaceHeredocParam(body, paramKey, paramVal)
			if replaced {
				val, raw, err := formatHeredocDirective(ch.Indent, ch.Key, marker, updatedBody, ch.Newline)
				if err != nil {
					return err
				}
				ch.Value = val
				ch.Raw = raw
				mod.Dirty = true
				return nil
			}
			continue
		}
		k, _ := splitKV(ch.Value)
		if k == paramKey {
			nl := ch.Newline
			if nl == "" {
				nl = "\n"
			}
			ch.Value = paramKey + " " + paramVal
			ch.Raw = ch.Indent + ch.Key + computePadding(ch.Key, ch.Indent, ch.Raw) + ch.Value + nl
			mod.Dirty = true
			return nil
		}
	}
	if strings.ContainsAny(paramKey, " \t") {
		return fmt.Errorf("invalid module param key %q", paramKey)
	}
	ensureLastNodeNewline(mod.Children)
	mod.Children = append(mod.Children, &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     "param",
		Value:   paramKey + " " + paramVal,
		Raw:     "  param " + paramKey + " " + paramVal + "\n",
		Newline: "\n",
	})
	mod.Dirty = true
	return nil
}

func removeModuleParam(mod *Node, paramKey string) {
	kept := make([]*Node, 0, len(mod.Children))
	removed := false
	for _, ch := range mod.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
			kept = append(kept, ch)
			continue
		}
		if marker, body, ok := parseHeredoc(ch.Value); ok {
			updatedBody, dropped := dropHeredocParam(body, paramKey)
			if !dropped {
				kept = append(kept, ch)
				continue
			}
			removed = true
			if strings.TrimSpace(updatedBody) == "" {
				continue
			}
			val, raw, err := formatHeredocDirective(ch.Indent, ch.Key, marker, updatedBody, ch.Newline)
			if err != nil {
				kept = append(kept, ch)
				continue
			}
			ch.Value = val
			ch.Raw = raw
			kept = append(kept, ch)
			continue
		}
		k, _ := splitKV(ch.Value)
		if k == paramKey {
			removed = true
			continue
		}
		kept = append(kept, ch)
	}
	if removed {
		mod.Children = kept
		mod.Dirty = true
	}
}

func replaceHeredocParam(body, paramKey, paramVal string) (string, bool) {
	lines := strings.Split(body, "\n")
	replaced := false
	for i, line := range lines {
		noCR := strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(noCR)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, _ := splitKV(trimmed)
		if k == paramKey {
			indent := noCR[:len(noCR)-len(strings.TrimLeft(noCR, " \t"))]
			lines[i] = indent + paramKey + " " + paramVal
			replaced = true
		}
	}
	return strings.Join(lines, "\n"), replaced
}

func dropHeredocParam(body, paramKey string) (string, bool) {
	lines := strings.Split(body, "\n")
	kept := make([]string, 0, len(lines))
	dropped := false
	for _, line := range lines {
		noCR := strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(noCR)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			k, _ := splitKV(trimmed)
			if k == paramKey {
				dropped = true
				continue
			}
		}
		kept = append(kept, noCR)
	}
	return strings.Join(kept, "\n"), dropped
}
