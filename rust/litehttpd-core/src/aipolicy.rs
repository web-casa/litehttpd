//! Pure-std deterministic AI crawler classifier, tri-state `Content-Signal`
//! formatter, strict RSL `Link` header validator/formatter, and safe JSON
//! response body renderer for LiteHTTPD `AIPolicy`.
//!
//! Honest scope note: UA-based classification is deterministic O(N) heuristic
//! matching (zero ReDoS, cooperative crawler identification). Cryptographic bot
//! identity (RFC 9421 Web Bot Auth) is scheduled for a subsequent milestone.

pub const LHT_AI_CAT_NONE: u8 = 0;
pub const LHT_AI_CAT_SEARCH: u8 = 1;
pub const LHT_AI_CAT_AI_TRAIN: u8 = 2;
pub const LHT_AI_CAT_AI_INPUT: u8 = 3;

pub const LHT_AI_ACT_UNSET: u8 = 0;
pub const LHT_AI_ACT_ALLOW: u8 = 1;
pub const LHT_AI_ACT_DENY: u8 = 2;
pub const LHT_AI_ACT_PAYMENT: u8 = 3;
pub const LHT_AI_ACT_CHALLENGE: u8 = 4;

pub const LHT_AI_MAX_UA_SCAN: usize = 1024;
pub const LHT_AI_MAX_LICENSE_URL: usize = 512;
pub const LHT_AI_BOT_NAME_CAP: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtAiCustomRule {
    pub category: u8,
    pub _pad: [u8; 7],
    pub token_ptr: *const u8,
    pub token_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LhtAiClassifyOut {
    pub category: u8,
    pub matched_custom: u8,
    pub _pad: [u8; 6],
    pub bot_name: [u8; LHT_AI_BOT_NAME_CAP], /* NUL-terminated */
}

impl LhtAiClassifyOut {
    pub const ZERO: Self = Self {
        category: LHT_AI_CAT_NONE,
        matched_custom: 0,
        _pad: [0u8; 6],
        bot_name: [0u8; LHT_AI_BOT_NAME_CAP],
    };
}

struct BuiltinBotRule {
    needle_lower: &'static [u8],
    canonical_name: &'static str,
    category: u8,
}

/// Ordered from most-specific to least-specific so compound tokens like
/// `Applebot-Extended` and `Google-Extended` match `ai-train` before generic
/// search prefixes (`Applebot`, `Googlebot`).
const BUILTIN_BOTS: &[BuiltinBotRule] = &[
    // --- Specific AI training crawlers ---
    BuiltinBotRule {
        needle_lower: b"applebot-extended",
        canonical_name: "Applebot-Extended",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"google-extended",
        canonical_name: "Google-Extended",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"cohere-training-data-crawler",
        canonical_name: "cohere-training-data-crawler",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"meta-externalagent",
        canonical_name: "Meta-ExternalAgent",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"gptbot",
        canonical_name: "GPTBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"claudebot",
        canonical_name: "ClaudeBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"anthropic-ai",
        canonical_name: "anthropic-ai",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"ccbot",
        canonical_name: "CCBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"bytespider",
        canonical_name: "Bytespider",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"facebookbot",
        canonical_name: "FacebookBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"amazonbot",
        canonical_name: "Amazonbot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"diffbot",
        canonical_name: "Diffbot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"omgilibot",
        canonical_name: "Omgilibot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"imagesiftbot",
        canonical_name: "ImagesiftBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"timpibot",
        canonical_name: "Timpibot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"pangubot",
        canonical_name: "PanguBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"ai2bot",
        canonical_name: "AI2Bot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"webz.io",
        canonical_name: "Webz.io",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    BuiltinBotRule {
        needle_lower: b"petalbot",
        canonical_name: "PetalBot",
        category: LHT_AI_CAT_AI_TRAIN,
    },
    // --- Real-time AI retrieval / agent input fetchers ---
    BuiltinBotRule {
        needle_lower: b"chatgpt-user",
        canonical_name: "ChatGPT-User",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"oai-searchbot",
        canonical_name: "OAI-SearchBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"claude-user",
        canonical_name: "Claude-User",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"claude-searchbot",
        canonical_name: "Claude-SearchBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"perplexity-user",
        canonical_name: "Perplexity-User",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"perplexitybot",
        canonical_name: "PerplexityBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"meta-externalfetcher",
        canonical_name: "Meta-ExternalFetcher",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"duckassistbot",
        canonical_name: "DuckAssistBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"mistralai-user",
        canonical_name: "MistralAI-User",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"cohere-ai",
        canonical_name: "cohere-ai",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"youbot",
        canonical_name: "YouBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    BuiltinBotRule {
        needle_lower: b"phindbot",
        canonical_name: "PhindBot",
        category: LHT_AI_CAT_AI_INPUT,
    },
    // --- Search engine indexers ---
    BuiltinBotRule {
        needle_lower: b"googlebot",
        canonical_name: "Googlebot",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"bingbot",
        canonical_name: "Bingbot",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"duckduckbot",
        canonical_name: "DuckDuckBot",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"applebot",
        canonical_name: "Applebot",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"baiduspider",
        canonical_name: "Baiduspider",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"yandexbot",
        canonical_name: "YandexBot",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"slurp",
        canonical_name: "Slurp",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"sogou",
        canonical_name: "Sogou",
        category: LHT_AI_CAT_SEARCH,
    },
    BuiltinBotRule {
        needle_lower: b"qwantify",
        canonical_name: "Qwantify",
        category: LHT_AI_CAT_SEARCH,
    },
];

fn contains_ascii_icase(haystack_lower: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack_lower.len() {
        return false;
    }
    let last = haystack_lower.len() - needle.len();
    for i in 0..=last {
        let mut matched = true;
        for j in 0..needle.len() {
            if haystack_lower[i + j] != needle[j].to_ascii_lowercase() {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
    }
    false
}

fn write_bot_name(dst: &mut [u8; LHT_AI_BOT_NAME_CAP], name: &[u8]) {
    let n = name.len().min(LHT_AI_BOT_NAME_CAP - 1);
    let mut out_len = 0usize;
    for &b in &name[..n] {
        // Sanitize any control chars just in case custom tokens have unexpected bytes.
        if (0x20..0x7f).contains(&b) {
            dst[out_len] = b;
            out_len += 1;
        }
    }
    dst[out_len] = 0;
}

/// Deterministic O(N) classification of `ua`.
/// `custom_rules` are evaluated in reverse order (last / child directive wins).
pub fn classify_ua(ua: &[u8], custom_rules: &[(u8, &[u8])]) -> LhtAiClassifyOut {
    let mut out = LhtAiClassifyOut::ZERO;
    if ua.is_empty() {
        return out;
    }
    let scan_len = ua.len().min(LHT_AI_MAX_UA_SCAN);
    let mut lower_buf = [0u8; LHT_AI_MAX_UA_SCAN];
    for i in 0..scan_len {
        lower_buf[i] = ua[i].to_ascii_lowercase();
    }
    let haystack = &lower_buf[..scan_len];

    // 1. Directory-level custom overrides (child/last wins).
    for &(cat, tok) in custom_rules.iter().rev() {
        if cat > LHT_AI_CAT_AI_INPUT || tok.is_empty() {
            continue;
        }
        if contains_ascii_icase(haystack, tok) {
            out.category = cat;
            out.matched_custom = 1;
            write_bot_name(&mut out.bot_name, tok);
            return out;
        }
    }

    // 2. Built-in specificity-ordered table.
    for rule in BUILTIN_BOTS {
        if contains_ascii_icase(haystack, rule.needle_lower) {
            out.category = rule.category;
            out.matched_custom = 0;
            write_bot_name(&mut out.bot_name, rule.canonical_name.as_bytes());
            return out;
        }
    }
    out
}

/// Format tri-state `Content-Signal` header value.
/// Only explicitly configured categories (`!= LHT_AI_ACT_UNSET`) are emitted so
/// unset categories are NEVER fabricated into affirmative permissions.
/// Returns `Ok(String)` (empty string when all 3 are `UNSET`) or `Err` on invalid action.
pub fn format_content_signal(
    search_act: u8,
    train_act: u8,
    input_act: u8,
) -> Result<String, &'static str> {
    let items: [(&str, u8); 3] = [
        ("search", search_act),
        ("ai-train", train_act),
        ("ai-input", input_act),
    ];
    let mut parts: Vec<String> = Vec::new();
    for (name, act) in items {
        match act {
            LHT_AI_ACT_UNSET => {}
            LHT_AI_ACT_ALLOW => parts.push(format!("{name}=yes")),
            LHT_AI_ACT_DENY | LHT_AI_ACT_PAYMENT | LHT_AI_ACT_CHALLENGE => {
                parts.push(format!("{name}=no"))
            }
            _ => return Err("invalid AIPolicy action"),
        }
    }
    Ok(parts.join(", "))
}

/// Strictly validate an `AIPolicyLicense` URL (relative `/...` or `http(s)://...`).
pub fn validate_license_url(url: &str) -> bool {
    let b = url.as_bytes();
    if b.is_empty() || b.len() > LHT_AI_MAX_LICENSE_URL {
        return false;
    }
    for &c in b {
        if c <= 0x20 || c >= 0x7f || matches!(c, b'<' | b'>' | b';' | b'"' | b'\'' | b'\\') {
            return false;
        }
    }
    if url.starts_with('/') {
        if url.starts_with("//") {
            return false;
        }
        // Reject parent traversal segments in relative path (before ? or #)
        let path_part = url.split(['?', '#']).next().unwrap_or(url);
        for seg in path_part[1..].split('/') {
            if seg == ".." {
                return false;
            }
        }
        return true;
    }
    if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        return !host.is_empty() && !host.contains('@');
    }
    false
}

/// Format an RFC 8288 + RSL `Link` header value:
/// `<<url>>; rel="license"; type="application/rsl+xml"`
pub fn format_rsl_link(url: &str) -> Result<String, &'static str> {
    if !validate_license_url(url) {
        return Err("invalid AIPolicyLicense URL");
    }
    Ok(format!(
        "<{url}>; rel=\"license\"; type=\"application/rsl+xml\""
    ))
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = core::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn category_name(cat: u8) -> &'static str {
    match cat {
        LHT_AI_CAT_SEARCH => "search",
        LHT_AI_CAT_AI_TRAIN => "ai-train",
        LHT_AI_CAT_AI_INPUT => "ai-input",
        _ => "none",
    }
}

/// Render a safe, RFC 8259 escaped JSON body for `AIPolicy` 402/403 responses.
pub fn format_json_response(
    status_code: u16,
    category: u8,
    bot_name: &str,
    license_url: Option<&str>,
) -> String {
    let err_code = if status_code == 402 {
        "payment_required"
    } else {
        "forbidden"
    };
    let mut out = String::with_capacity(192);
    out.push_str("{\"error\":");
    push_json_escaped(&mut out, err_code);
    out.push_str(",\"policy\":\"ai-policy\",\"category\":");
    push_json_escaped(&mut out, category_name(category));
    out.push_str(",\"bot\":");
    push_json_escaped(&mut out, bot_name);
    out.push_str(",\"identity\":\"ua-heuristic\"");
    if let Some(url) = license_url {
        if !url.is_empty() && validate_license_url(url) {
            out.push_str(",\"license\":");
            push_json_escaped(&mut out, url);
        }
    }
    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bot_str(o: &LhtAiClassifyOut) -> &str {
        let len = o.bot_name.iter().position(|&b| b == 0).unwrap_or(0);
        core::str::from_utf8(&o.bot_name[..len]).unwrap()
    }

    #[test]
    fn classifies_specificity_correctly() {
        // Applebot-Extended -> ai-train, NOT search
        let r1 = classify_ua(b"Mozilla/5.0 Applebot-Extended/0.1", &[]);
        assert_eq!(r1.category, LHT_AI_CAT_AI_TRAIN);
        assert_eq!(bot_str(&r1), "Applebot-Extended");

        // Plain Applebot -> search
        let r2 = classify_ua(b"Mozilla/5.0 Applebot/0.1", &[]);
        assert_eq!(r2.category, LHT_AI_CAT_SEARCH);
        assert_eq!(bot_str(&r2), "Applebot");

        // Google-Extended -> ai-train; Googlebot -> search
        let r3 = classify_ua(b"Google-Extended", &[]);
        assert_eq!(r3.category, LHT_AI_CAT_AI_TRAIN);
        let r4 = classify_ua(b"Mozilla/5.0 (compatible; Googlebot/2.1)", &[]);
        assert_eq!(r4.category, LHT_AI_CAT_SEARCH);

        // ChatGPT-User & PerplexityBot -> ai-input
        let r5 = classify_ua(b"ChatGPT-User/1.0", &[]);
        assert_eq!(r5.category, LHT_AI_CAT_AI_INPUT);
        let r6 = classify_ua(b"PerplexityBot/1.0", &[]);
        assert_eq!(r6.category, LHT_AI_CAT_AI_INPUT);

        // Regular browser -> none
        let r7 = classify_ua(b"Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0", &[]);
        assert_eq!(r7.category, LHT_AI_CAT_NONE);
        assert_eq!(bot_str(&r7), "");
    }

    #[test]
    fn custom_rules_override_builtin_last_wins() {
        let rules: &[(u8, &[u8])] = &[
            (LHT_AI_CAT_AI_TRAIN, b"MyScraper"),
            (LHT_AI_CAT_NONE, b"GPTBot"),
        ];
        let r1 = classify_ua(b"MyScraper/2.0", rules);
        assert_eq!(r1.category, LHT_AI_CAT_AI_TRAIN);
        assert_eq!(r1.matched_custom, 1);

        let r2 = classify_ua(b"GPTBot/1.0", rules);
        assert_eq!(r2.category, LHT_AI_CAT_NONE);
        assert_eq!(r2.matched_custom, 1);
    }

    #[test]
    fn tri_state_content_signal_never_fabricates_unset() {
        assert_eq!(
            format_content_signal(LHT_AI_ACT_UNSET, LHT_AI_ACT_DENY, LHT_AI_ACT_UNSET).unwrap(),
            "ai-train=no"
        );
        assert_eq!(
            format_content_signal(LHT_AI_ACT_ALLOW, LHT_AI_ACT_PAYMENT, LHT_AI_ACT_CHALLENGE)
                .unwrap(),
            "search=yes, ai-train=no, ai-input=no"
        );
        assert_eq!(
            format_content_signal(LHT_AI_ACT_UNSET, LHT_AI_ACT_UNSET, LHT_AI_ACT_UNSET).unwrap(),
            ""
        );
        assert!(format_content_signal(99, 0, 0).is_err());
    }

    #[test]
    fn rsl_link_and_json_escape_safety() {
        assert_eq!(
            format_rsl_link("/licenses/rsl.xml").unwrap(),
            "</licenses/rsl.xml>; rel=\"license\"; type=\"application/rsl+xml\""
        );
        assert_eq!(
            format_rsl_link("https://example.com/rsl.xml").unwrap(),
            "<https://example.com/rsl.xml>; rel=\"license\"; type=\"application/rsl+xml\""
        );
        assert!(format_rsl_link("javascript:alert(1)").is_err());
        assert!(format_rsl_link("/a\r\nX-Injected: 1").is_err());
        assert!(format_rsl_link("//evil.example/rsl.xml").is_err());
        assert!(format_rsl_link("/../etc/passwd").is_err());
        assert!(format_rsl_link("https://user@example.com/rsl.xml").is_err());

        let js = format_json_response(
            402,
            LHT_AI_CAT_AI_TRAIN,
            "GPT\"Bot\\1",
            Some("/licenses/rsl.xml"),
        );
        assert!(js.contains("\"error\":\"payment_required\""));
        assert!(js.contains("\"bot\":\"GPT\\\"Bot\\\\1\""));
        assert!(js.contains("\"license\":\"/licenses/rsl.xml\""));
    }
}
