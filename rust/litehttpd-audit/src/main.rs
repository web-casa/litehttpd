//! Read-only `.htaccess` compatibility auditor CLI for LiteHTTPD (pure std).
//!
//! Usage:
//!   litehttpd-audit [--format text|json|sarif] [--json] [--strict] <file-or-dir>...
//!
//! Exit codes:
//!   0  - Completed (and zero unsupported directives when --strict is set)
//!   1  - CLI usage or I/O error
//!   2  - --strict specified and at least one unsupported directive was found

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FindingStatus {
    Partial,
    Unsupported,
}

impl FindingStatus {
    fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Partial => "partial",
            FindingStatus::Unsupported => "unsupported",
        }
    }

    fn sarif_level(self) -> &'static str {
        match self {
            FindingStatus::Partial => "warning",
            FindingStatus::Unsupported => "error",
        }
    }
}

fn rule_short_description(rule_id: &str) -> &'static str {
    match rule_id {
        "LHT-EXPR-001" => "Invalid Apache ap_expr syntax in conditional directive",
        "LHT-STRUCT-001" => "Unbalanced, mismatched, or orphaned Apache container block",
        "LHT-CFG-001" => "Invalid or runtime-clamped LiteHTTPD configuration directive value",
        "LHT-SEC-001" => "Security hardening advisory in .htaccess configuration",
        "LHT-CONT-001" => "Server/vhost-scope container not allowed in .htaccess",
        "LHT-CONT-002" => "Unsupported or unknown Apache container in .htaccess",
        "LHT-MODSEC-001" => "SecRuleEngine caveat or invalid mode",
        "LHT-MODSEC-002" => "ModSecurity rule mutation not supported in .htaccess",
        "LHT-AUTH-001" => "Unsupported authentication or authorization provider",
        "LHT-REWRITE-001" => "RewriteRule flag caveat or unsupported flag",
        "LHT-REWRITE-002" => "RewriteMap pass-through caveat in .htaccess",
        "LHT-HDR-001" => "Unsupported Header condition modifier",
        "LHT-COMP-001" => "Compression directive managed at OLS server/vhost layer",
        "LHT-BC-001" => "Unsupported BotChallengeSensitivity directive",
        "LHT-CACHE-001" => "Unsupported LSWS-specific cache directive",
        "LHT-PROXY-001" => "Reverse proxy directive not supported in .htaccess",
        "LHT-SCOPE-001" => "Server-scope directive not executed in .htaccess",
        _ => "Unsupported or unknown .htaccess directive",
    }
}

#[derive(Debug, Clone)]
struct Finding {
    line: usize,
    status: FindingStatus,
    rule_id: &'static str,
    directive: String,
    raw: String,
    message: String,
    suggestion: String,
}

#[derive(Debug, Clone)]
struct FileReport {
    path: String,
    supported: usize,
    partial: usize,
    unsupported: usize,
    findings: Vec<Finding>,
}

/// Logical line joined across trailing backslash continuations.
#[derive(Debug)]
struct LogicalLine {
    line_no: usize,
    text: String,
}

fn split_logical_lines(content: &str) -> Vec<LogicalLine> {
    let mut out = Vec::new();
    let mut acc = String::new();
    let mut start_line = 0usize;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if acc.is_empty() {
            start_line = line_no;
        }
        if let Some(stripped) = line.strip_suffix('\\') {
            acc.push_str(stripped);
            acc.push(' ');
        } else {
            acc.push_str(line);
            out.push(LogicalLine {
                line_no: start_line,
                text: std::mem::take(&mut acc),
            });
        }
    }
    if !acc.is_empty() {
        out.push(LogicalLine {
            line_no: start_line,
            text: acc,
        });
    }
    out
}

/// Tokenize a single Apache directive line respecting `"..."` and `'...'` quotes.
fn tokenize_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' {
                if let Some(next_c) = chars.next() {
                    cur.push(next_c);
                }
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Exact Rust mirror of `rest_of_line_expr()` in `src/htaccess_parser.c`.
/// Unwraps an outer `"..."` pair ONLY when there are no unescaped inner `"`
/// bytes, preserving `"%{REQUEST_URI}" == "/admin"` while unwrapping
/// `"%{REQUEST_URI} =~ /admin/"`.
fn extract_rest_of_line_expr(args: &str) -> Option<&str> {
    let p = args.trim_matches(|c: char| c.is_ascii_whitespace());
    if p.is_empty() {
        return None;
    }
    let b = p.as_bytes();
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        let mut inner_quote = false;
        let mut i = 1usize;
        while i + 1 < b.len() {
            if b[i] == b'\\' && i + 2 < b.len() {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                inner_quote = true;
                break;
            }
            i += 1;
        }
        if !inner_quote {
            let inner = &p[1..p.len() - 1];
            return if inner.is_empty() { None } else { Some(inner) };
        }
    }
    Some(p)
}

/// Exact Rust mirror of `is_if_open()` / `is_elseif_open()` in
/// `src/htaccess_parser.c` (requires whitespace after keyword, locates last
/// `>`, trims trailing whitespace, strips outer `"..."` pair when present).
fn extract_if_tag_expr<'a>(trimmed: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = trimmed.strip_prefix('<')?;
    let kw_len = keyword.len();
    if rest.len() < kw_len || !rest[..kw_len].eq_ignore_ascii_case(keyword) {
        return None;
    }
    let after = &rest[kw_len..];
    if let Some(first_byte) = after.as_bytes().first() {
        if !first_byte.is_ascii_whitespace() {
            return None;
        }
    }
    let p = after.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let end = p.rfind('>')?;
    if end == 0 {
        return None;
    }
    let expr = p[..end].trim_end_matches(|c: char| c.is_ascii_whitespace());
    let b = expr.as_bytes();
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        Some(&expr[1..expr.len() - 1])
    } else {
        Some(expr)
    }
}

fn validate_ap_expr_finding(
    line_no: usize,
    directive: String,
    raw: &str,
    expr_opt: Option<&str>,
    is_if_tag: bool,
) -> Option<Finding> {
    let expr = match expr_opt {
        Some(e) if !e.trim_matches(|c: char| c.is_ascii_whitespace()).is_empty() => e,
        _ => {
            return Some(Finding {
                line: line_no,
                status: FindingStatus::Unsupported,
                rule_id: "LHT-EXPR-001",
                directive: directive.clone(),
                raw: raw.to_string(),
                message: format!("Missing or empty ap_expr condition in {}", directive),
                suggestion: if is_if_tag {
                    "Provide a valid expression, e.g. <If \"%{REQUEST_URI} == '/admin'\">."
                        .to_string()
                } else {
                    "Provide a valid ap_expr condition, e.g. \"%{REQUEST_URI} =~ m#^/login#\"."
                        .to_string()
                },
            });
        }
    };

    match litehttpd_core::validate_expr(expr.as_bytes()) {
        Ok(()) => None,
        Err(code) => {
            let reason = if code == litehttpd_core::LHT_RS_ERR_BUF {
                "exceeds LiteHTTPD ap_expr parser limits (max 256 AST nodes / 8192 B string pool)"
            } else {
                "failed LiteHTTPD ap_expr syntax validation"
            };
            let suggestion = if is_if_tag && expr.contains('"') {
                "In <If>/<ElseIf>, wrap the entire expression in outer double quotes and use single quotes inside (e.g. <If \"%{REQUEST_URI} == '/admin'\">), or omit outer quotes."
                    .to_string()
            } else {
                "Check Apache ap_expr syntax (supported operators: ==, !=, <, >, <=, >=, =~, !~, -eq/-ne/-lt/-le/-gt/-ge, &&, ||, !, -f/-d/-s/-l/-e, -ipmatch/-R, tolower/toupper)."
                    .to_string()
            };
            Some(Finding {
                line: line_no,
                status: FindingStatus::Unsupported,
                rule_id: "LHT-EXPR-001",
                directive,
                raw: raw.to_string(),
                message: format!("Invalid ap_expr condition ({})", reason),
                suggestion,
            })
        }
    }
}

fn is_supported_container(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "ifmodule"
            | "files"
            | "filesmatch"
            | "requireany"
            | "requireall"
            | "requirenone"
            | "limit"
            | "limitexcept"
            | "if"
            | "elseif"
            | "else"
    )
}

/// Extract the raw expression argument after `Require [not] expr`.
fn extract_require_expr_raw(trimmed: &str, negated: bool) -> Option<&str> {
    let mut s = trimmed.trim_start_matches(|c: char| c.is_ascii_whitespace());
    // Skip "Require"
    let idx = s.find(|c: char| c.is_ascii_whitespace())?;
    s = s[idx..].trim_start_matches(|c: char| c.is_ascii_whitespace());
    if negated {
        let idx2 = s.find(|c: char| c.is_ascii_whitespace())?;
        s = s[idx2..].trim_start_matches(|c: char| c.is_ascii_whitespace());
    }
    // Skip "expr"
    let idx3 = s.find(|c: char| c.is_ascii_whitespace())?;
    extract_rest_of_line_expr(&s[idx3..])
}

fn is_supported_simple_directive(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "header"
            | "requestheader"
            | "php_value"
            | "php_flag"
            | "php_admin_value"
            | "php_admin_flag"
            | "order"
            | "allow"
            | "deny"
            | "redirect"
            | "redirectmatch"
            | "redirectpermanent"
            | "redirecttemp"
            | "errordocument"
            | "expiresactive"
            | "expiresbytype"
            | "expiresdefault"
            | "setenv"
            | "setenvif"
            | "setenvifnocase"
            | "browsermatch"
            | "browsermatchnocase"
            | "bruteforceprotection"
            | "bruteforceallowedattempts"
            | "bruteforcewindow"
            | "bruteforceaction"
            | "bruteforcethrottleduration"
            | "bruteforcexforwardedfor"
            | "bruteforcewhitelist"
            | "bruteforceprotectpath"
            | "bruteforcetrustedproxy"
            | "authname"
            | "addhandler"
            | "sethandler"
            | "addtype"
            | "directoryindex"
            | "forcetype"
            | "addencoding"
            | "addcharset"
            | "adddefaultcharset"
            | "defaulttype"
            | "satisfy"
            | "rewriteengine"
            | "rewritebase"
            | "rewritecond"
            | "rewriteoptions"
            | "removetype"
            | "removehandler"
            | "action"
            | "fallbackresource"
            | "cacheenable"
            | "cachedisable"
            | "cachemaxexpire"
            | "cachedefaultexpire"
            | "esienable"
            | "botchallenge"
            | "botchallengeexempt"
            | "botchallengetrustedproxy"
            | "botchallengepage"
            | "botchallengemode"
            | "botchallengeconnlimit"
            | "botchallengemaxtries"
            | "botchallengeblockttl"
            | "botchallengefaillimit"
            | "botchallengefailwindow"
            | "botchallengerobotlist"
            | "botchallengerobothits"
            | "botchallengeverifycaptcha"
            | "botchallengeaction"
            | "botchallengeescalate"
            | "botchallengepreset"
            | "botchallengedebugheader"
            | "botchallengeprovider"
            | "altchamaxnumber"
            | "altchattl"
            | "altchainvisible"
    )
}

fn extract_bracket_flags(raw: &str) -> Option<&str> {
    let end = raw.rfind(']')?;
    let start = raw[..end].rfind('[')?;
    Some(&raw[start + 1..end])
}

const MAX_CONTAINER_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiblingKind {
    Other,
    If,
    ElseIf,
    Else,
}

struct ContainerFrame {
    tag_lower: String,
    tag_display: String,
    open_line: usize,
    last_sibling: SiblingKind,
    orphaned: bool,
    had_error: bool,
    skipped: bool,
}

fn is_if_family_tag(tag_lower: &str) -> bool {
    matches!(tag_lower, "if" | "elseif" | "else")
}

fn current_last_sibling(stack: &[ContainerFrame], top_last_sibling: SiblingKind) -> SiblingKind {
    stack
        .last()
        .map(|f| f.last_sibling)
        .unwrap_or(top_last_sibling)
}

fn set_current_last_sibling(
    stack: &mut [ContainerFrame],
    top_last_sibling: &mut SiblingKind,
    kind: SiblingKind,
) {
    if let Some(top) = stack.last_mut() {
        top.last_sibling = kind;
    } else {
        *top_last_sibling = kind;
    }
}

/// Strict non-negative integer parser matching C `parse_bot_challenge_int` (ASCII digits only, 0..=i32::MAX).
fn parse_c_nonneg_i32(raw: &str) -> Option<i32> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<i32>().ok()
}

fn normalize_posix_abs_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn is_webroot_auth_path(path: &str) -> bool {
    if !path.starts_with('/') {
        return true;
    }
    let norm = normalize_posix_abs_path(path).to_ascii_lowercase();
    let webroot_prefixes = [
        "/var/www",
        "/srv/www",
        "/srv/http",
        "/usr/local/lsws/example/html",
        "/usr/share/nginx/html",
    ];
    if webroot_prefixes
        .iter()
        .any(|p| norm == *p || norm.starts_with(&format!("{}/", p)))
    {
        return true;
    }
    let webroot_segments = ["/public_html/", "/htdocs/", "/wwwroot/", "/www/", "/html/"];
    webroot_segments.iter().any(|seg| norm.contains(seg))
}

fn audit_ratelimit_directive(line_no: usize, trimmed: &str, tokens: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let spec = match tokens.get(1).map(String::as_str) {
        Some(s) if !s.starts_with('#') => s,
        _ => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Unsupported,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: "RateLimit is missing required '<requests>/<window>' specification (silent no-op at runtime)."
                    .to_string(),
                suggestion: "Use 'RateLimit 60/60s [burst=10] [action=deny|throttle|log|challenge|ban]'."
                    .to_string(),
            });
            return findings;
        }
    };

    let (req_str, win_raw) = match spec.split_once('/') {
        Some(pair) => pair,
        None => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Unsupported,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "RateLimit '{}' lacks '/' separator (runtime ignores rule as silent no-op).",
                    spec
                ),
                suggestion: "Specify '<requests>/<window>', e.g. 'RateLimit 60/60s action=deny'."
                    .to_string(),
            });
            return findings;
        }
    };

    // Mirrors ratelimit_parse() / parse_clamped_pos() in src/htaccess_exec_ratelimit.c:
    // invalid or <=0 requests/window silently fall back to 100 / 60; values above caps clamp.
    match req_str.parse::<i64>() {
        Ok(v) if (1..=1_000_000).contains(&v) => {}
        Ok(v) if v > 1_000_000 => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "RateLimit requests {} exceeds maximum 1000000; runtime clamps it to 1000000.",
                    v
                ),
                suggestion: "Set RateLimit requests within 1..=1000000.".to_string(),
            });
        }
        _ => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "RateLimit requests '{}' is invalid or non-positive; runtime silently falls back to default 100.",
                    req_str
                ),
                suggestion: "Use a positive integer (1..=1000000) before '/'.".to_string(),
            });
        }
    }

    let win_num_str = win_raw
        .strip_suffix('s')
        .or_else(|| win_raw.strip_suffix('S'))
        .unwrap_or(win_raw);
    match win_num_str.parse::<i64>() {
        Ok(v) if (1..=86_400).contains(&v) => {}
        Ok(v) if v > 86_400 => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "RateLimit window {}s exceeds maximum 86400s; runtime clamps it to 86400s.",
                    v
                ),
                suggestion: "Set RateLimit window within 1..=86400 seconds.".to_string(),
            });
        }
        _ => {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "RateLimit window '{}' is invalid, non-positive, or uses an unsupported unit suffix (runtime parses seconds only or falls back to 60s).",
                    win_raw
                ),
                suggestion: "Use a positive duration in seconds (1..=86400, optional 's' suffix) after '/'."
                    .to_string(),
            });
        }
    }

    for tok in tokens.iter().skip(2) {
        if tok.starts_with('#') {
            break;
        }
        if let Some(b_raw) = tok.strip_prefix("burst=") {
            match b_raw.parse::<i64>() {
                Ok(b) if (0..=1_000_000).contains(&b) => {}
                Ok(b) if b > 1_000_000 => {
                    findings.push(Finding {
                        line: line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-CFG-001",
                        directive: "RateLimit".to_string(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "RateLimit burst={} exceeds maximum 1000000; runtime clamps it to 1000000.",
                            b
                        ),
                        suggestion: "Set burst= within 0..=1000000.".to_string(),
                    });
                }
                _ => {
                    findings.push(Finding {
                        line: line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-CFG-001",
                        directive: "RateLimit".to_string(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "Invalid RateLimit option '{}'; runtime silently resets burst to 0.",
                            tok
                        ),
                        suggestion: "Use a non-negative integer for burst= (0..=1000000)."
                            .to_string(),
                    });
                }
            }
        } else if let Some(act) = tok.strip_prefix("action=") {
            if !matches!(act, "deny" | "throttle" | "log" | "challenge" | "ban") {
                findings.push(Finding {
                    line: line_no,
                    status: FindingStatus::Partial,
                    rule_id: "LHT-CFG-001",
                    directive: "RateLimit".to_string(),
                    raw: trimmed.to_string(),
                    message: format!(
                        "Unknown RateLimit action '{}'; runtime silently falls back to action=deny.",
                        act
                    ),
                    suggestion:
                        "Valid actions (lowercase): deny, throttle, log, challenge, ban."
                            .to_string(),
                });
            }
        } else {
            findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-CFG-001",
                directive: "RateLimit".to_string(),
                raw: trimmed.to_string(),
                message: format!(
                    "Unrecognized RateLimit parameter '{}' is silently ignored at runtime.",
                    tok
                ),
                suggestion: "Supported RateLimit parameters are burst=<N> and action=<deny|throttle|log|challenge|ban>."
                    .to_string(),
            });
        }
    }

    findings
}

fn audit_content(path_display: &str, content: &str) -> FileReport {
    let mut report = FileReport {
        path: path_display.to_string(),
        supported: 0,
        partial: 0,
        unsupported: 0,
        findings: Vec::new(),
    };

    let logical_lines = split_logical_lines(content);
    let mut has_bot_challenge_on = false;
    let mut verifycaptcha_lines: Vec<(usize, String)> = Vec::new();
    let mut container_stack: Vec<ContainerFrame> = Vec::new();
    let mut top_last_sibling = SiblingKind::Other;

    for l in &logical_lines {
        let trimmed = l.text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = tokenize_line(trimmed);
        if tokens.len() >= 2
            && tokens[0].eq_ignore_ascii_case("BotChallenge")
            && tokens[1].eq_ignore_ascii_case("On")
        {
            has_bot_challenge_on = true;
        }
    }

    for l in logical_lines {
        let trimmed = l.text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Container tags: <Tag ...> or </Tag>
        if trimmed.starts_with('<') {
            let inner = trimmed.trim_start_matches('<').trim_end_matches('>').trim();
            let is_close = inner.starts_with('/');
            let tag_body = inner.trim_start_matches('/').trim();
            let tag_name = tag_body.split_whitespace().next().unwrap_or("").to_string();
            let tag_lower = tag_name.to_ascii_lowercase();

            if is_supported_container(&tag_lower) {
                if is_close {
                    // Exact mirror of src/htaccess_parser.c:3623-3666
                    let match_idx = container_stack
                        .iter()
                        .rposition(|f| f.tag_lower == tag_lower);
                    match match_idx {
                        None => {
                            let mismatch_if = container_stack
                                .last()
                                .map(|f| {
                                    is_if_family_tag(&f.tag_lower) && is_if_family_tag(&tag_lower)
                                })
                                .unwrap_or(false);
                            report.unsupported += 1;
                            if mismatch_if {
                                let popped = container_stack.pop().unwrap();
                                set_current_last_sibling(
                                    &mut container_stack,
                                    &mut top_last_sibling,
                                    SiblingKind::Other,
                                );
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-STRUCT-001",
                                    directive: format!("</{}>", tag_name),
                                    raw: trimmed.to_string(),
                                    message: format!(
                                        "Closing tag </{}> does not match open <{}> (opened at L{}); LiteHTTPD discards this block.",
                                        tag_name, popped.tag_display, popped.open_line
                                    ),
                                    suggestion: format!(
                                        "Close <{}> with </{}>.",
                                        popped.tag_display, popped.tag_display
                                    ),
                                });
                            } else {
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-STRUCT-001",
                                    directive: format!("</{}>", tag_name),
                                    raw: trimmed.to_string(),
                                    message: format!(
                                        "Unexpected closing tag </{}> with no matching opening container.",
                                        tag_name
                                    ),
                                    suggestion: format!(
                                        "Remove the stray </{}> or add its matching <{}> opener.",
                                        tag_name, tag_name
                                    ),
                                });
                            }
                        }
                        Some(idx) => {
                            while container_stack.len() - 1 > idx {
                                let unclosed = container_stack.pop().unwrap();
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: unclosed.open_line,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-STRUCT-001",
                                    directive: format!("<{}>", unclosed.tag_display),
                                    raw: format!("<{}>", unclosed.tag_display),
                                    message: format!(
                                        "Unclosed <{}> block inside <{}> (closed at L{}); LiteHTTPD discards the inner block.",
                                        unclosed.tag_display, tag_name, l.line_no
                                    ),
                                    suggestion: format!(
                                        "Add </{}> before </{}>.",
                                        unclosed.tag_display, tag_name
                                    ),
                                });
                            }
                            let matched = container_stack.pop().unwrap();
                            if !matched.orphaned && !matched.skipped {
                                let sib = match matched.tag_lower.as_str() {
                                    "if" => SiblingKind::If,
                                    "elseif" => SiblingKind::ElseIf,
                                    "else" => SiblingKind::Else,
                                    _ => SiblingKind::Other,
                                };
                                set_current_last_sibling(
                                    &mut container_stack,
                                    &mut top_last_sibling,
                                    sib,
                                );
                            }
                            if !matched.orphaned && !matched.had_error && !matched.skipped {
                                report.supported += 1;
                            }
                        }
                    }
                } else {
                    // Opening supported container
                    let parent_skipped = container_stack.last().map(|f| f.skipped).unwrap_or(false);
                    let mut orphaned = false;
                    let mut had_error = false;
                    let mut skipped = parent_skipped;
                    if !parent_skipped && (tag_lower == "elseif" || tag_lower == "else") {
                        let prev = current_last_sibling(&container_stack, top_last_sibling);
                        if prev != SiblingKind::If && prev != SiblingKind::ElseIf {
                            orphaned = true;
                            had_error = true;
                            report.unsupported += 1;
                            report.findings.push(Finding {
                                line: l.line_no,
                                status: FindingStatus::Unsupported,
                                rule_id: "LHT-STRUCT-001",
                                directive: format!("<{}>", tag_name),
                                raw: trimmed.to_string(),
                                message: format!(
                                    "Orphaned <{}> without an immediately preceding <If> or <ElseIf> at the same nesting level; LiteHTTPD skips this block.",
                                    tag_name
                                ),
                                suggestion: format!(
                                    "Place <{}> directly after a closing </If> or </ElseIf> in the same scope.",
                                    tag_name
                                ),
                            });
                        }
                    }

                    if !parent_skipped && (tag_lower == "if" || tag_lower == "elseif") {
                        let expr_opt = extract_if_tag_expr(trimmed, &tag_lower);
                        if let Some(finding) = validate_ap_expr_finding(
                            l.line_no,
                            format!("<{}>", tag_name),
                            trimmed,
                            expr_opt,
                            true,
                        ) {
                            had_error = true;
                            report.unsupported += 1;
                            report.findings.push(finding);
                        }
                    }

                    if !parent_skipped && container_stack.len() >= MAX_CONTAINER_DEPTH {
                        had_error = true;
                        skipped = true;
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-STRUCT-001",
                            directive: format!("<{}>", tag_name),
                            raw: trimmed.to_string(),
                            message: format!(
                                "Container <{}> exceeds maximum nesting depth ({}); LiteHTTPD skips this block.",
                                tag_name, MAX_CONTAINER_DEPTH
                            ),
                            suggestion: format!(
                                "Flatten nested containers to {} levels or fewer.",
                                MAX_CONTAINER_DEPTH
                            ),
                        });
                    }

                    container_stack.push(ContainerFrame {
                        tag_lower,
                        tag_display: tag_name,
                        open_line: l.line_no,
                        last_sibling: SiblingKind::Other,
                        orphaned,
                        had_error,
                        skipped,
                    });

                    if !had_error && !skipped {
                        report.supported += 1;
                    }
                }
            } else if matches!(
                tag_lower.as_str(),
                "directory" | "directorymatch" | "location" | "locationmatch" | "virtualhost"
            ) {
                report.unsupported += 1;
                if !is_close {
                    set_current_last_sibling(
                        &mut container_stack,
                        &mut top_last_sibling,
                        SiblingKind::Other,
                    );
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CONT-001",
                        directive: format!("<{}>", tag_name),
                        raw: trimmed.to_string(),
                        message: format!(
                            "Container <{}> is not allowed inside .htaccess",
                            tag_name
                        ),
                        suggestion:
                            "Move this container to OLS vhost config or use <Files>/<FilesMatch>/<If> inside .htaccess."
                                .to_string(),
                    });
                }
            } else if matches!(tag_lower.as_str(), "litespeed" | "ifdefine" | "ifversion") {
                report.unsupported += 1;
                if !is_close {
                    set_current_last_sibling(
                        &mut container_stack,
                        &mut top_last_sibling,
                        SiblingKind::Other,
                    );
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CONT-002",
                        directive: format!("<{}>", tag_name),
                        raw: trimmed.to_string(),
                        message: format!("Container <{}> is not supported by LiteHTTPD", tag_name),
                        suggestion:
                            "Use <IfModule ...> or <If \"...\"> supported by LiteHTTPD, or move conditional blocks to OLS vhost config."
                                .to_string(),
                    });
                }
            } else {
                report.unsupported += 1;
                if !is_close {
                    set_current_last_sibling(
                        &mut container_stack,
                        &mut top_last_sibling,
                        SiblingKind::Other,
                    );
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CONT-002",
                        directive: format!("<{}>", tag_name),
                        raw: trimmed.to_string(),
                        message: format!("Unknown or unsupported container <{}>", tag_name),
                        suggestion:
                            "Check COMPATIBILITY.md for supported containers (<IfModule>, <Files>, <FilesMatch>, <RequireAny>, <RequireAll>, <RequireNone>, <Limit>, <LimitExcept>, <If>/<ElseIf>/<Else>)."
                                .to_string(),
                    });
                }
            }
            continue;
        }

        let tokens = tokenize_line(trimmed);
        if tokens.is_empty() {
            continue;
        }
        if container_stack.last().map(|f| f.skipped).unwrap_or(false) {
            // LiteHTTPD skips directives inside depth-overflowed blocks; do not count them supported.
            continue;
        }
        let name = &tokens[0];
        let name_lower = name.to_ascii_lowercase();

        // Any directive other than RewriteCond (which attaches to the following RewriteRule)
        // resets the If/ElseIf/Else sibling chain at the current nesting depth.
        if name_lower != "rewritecond" {
            set_current_last_sibling(
                &mut container_stack,
                &mut top_last_sibling,
                SiblingKind::Other,
            );
        }

        // Special-case directives with semantic/partial/ap_expr/config/security checks
        match name_lower.as_str() {
            "botchallengeif" | "altchaif" => {
                let raw_args = trimmed
                    .find(|c: char| c.is_ascii_whitespace())
                    .map(|idx| &trimmed[idx..])
                    .unwrap_or("");
                let expr_opt = extract_rest_of_line_expr(raw_args);
                if let Some(finding) =
                    validate_ap_expr_finding(l.line_no, name.clone(), trimmed, expr_opt, false)
                {
                    report.unsupported += 1;
                    report.findings.push(finding);
                } else {
                    report.supported += 1;
                }
            }
            "botchallengettl" => {
                let raw_val = tokens
                    .get(1)
                    .map(String::as_str)
                    .filter(|s| !s.starts_with('#'))
                    .unwrap_or("");
                match parse_c_nonneg_i32(raw_val) {
                    Some(v) if (60..=2_592_000).contains(&v) => {
                        report.supported += 1;
                    }
                    Some(v) if (0..60).contains(&v) => {
                        report.partial += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Partial,
                            rule_id: "LHT-CFG-001",
                            directive: "BotChallengeTTL".to_string(),
                            raw: trimmed.to_string(),
                            message: format!(
                                "BotChallengeTTL {} is below minimum effective 60s; runtime clamps it up to 60s.",
                                v
                            ),
                            suggestion: "Use a TTL between 60 and 2592000 seconds (30 days)."
                                .to_string(),
                        });
                    }
                    _ => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-CFG-001",
                            directive: "BotChallengeTTL".to_string(),
                            raw: trimmed.to_string(),
                            message: format!(
                                "Invalid BotChallengeTTL '{}' (parser requires integer 0..=2592000, effective 60..=2592000).",
                                raw_val
                            ),
                            suggestion: "Set BotChallengeTTL to an integer in 60..=2592000."
                                .to_string(),
                        });
                    }
                }
            }
            "botchallengedifficulty" => {
                let raw_val = tokens
                    .get(1)
                    .map(String::as_str)
                    .filter(|s| !s.starts_with('#'))
                    .unwrap_or("");
                match parse_c_nonneg_i32(raw_val) {
                    Some(v) if (8..=24).contains(&v) => {
                        report.supported += 1;
                    }
                    Some(v) => {
                        report.partial += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Partial,
                            rule_id: "LHT-CFG-001",
                            directive: "BotChallengeDifficulty".to_string(),
                            raw: trimmed.to_string(),
                            message: format!(
                                "BotChallengeDifficulty {} is outside effective range 8..=24; runtime clamps it to {}.",
                                v,
                                if v < 8 { 8 } else { 24 }
                            ),
                            suggestion: "Set BotChallengeDifficulty within 8..=24 (default 16)."
                                .to_string(),
                        });
                    }
                    None => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-CFG-001",
                            directive: "BotChallengeDifficulty".to_string(),
                            raw: trimmed.to_string(),
                            message: format!(
                                "Invalid BotChallengeDifficulty '{}' (parser rejects non-numeric or negative values).",
                                raw_val
                            ),
                            suggestion: "Set BotChallengeDifficulty to an integer in 8..=24."
                                .to_string(),
                        });
                    }
                }
            }
            "ratelimit" => {
                let rl_findings = audit_ratelimit_directive(l.line_no, trimmed, &tokens);
                if rl_findings.is_empty() {
                    report.supported += 1;
                } else {
                    for f in rl_findings {
                        match f.status {
                            FindingStatus::Partial => report.partial += 1,
                            FindingStatus::Unsupported => report.unsupported += 1,
                        }
                        report.findings.push(f);
                    }
                }
            }
            "options" => {
                let mut enabling_tok: Option<String> = None;
                for tok in tokens.iter().skip(1) {
                    if tok.starts_with('#') {
                        break;
                    }
                    if tok.eq_ignore_ascii_case("+Indexes")
                        || tok.eq_ignore_ascii_case("Indexes")
                        || tok.eq_ignore_ascii_case("All")
                    {
                        enabling_tok = Some(tok.clone());
                    } else if tok.eq_ignore_ascii_case("-Indexes")
                        || tok.eq_ignore_ascii_case("None")
                    {
                        enabling_tok = None;
                    }
                }
                if let Some(tok) = enabling_tok {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-SEC-001",
                        directive: format!("Options {}", tok),
                        raw: trimmed.to_string(),
                        message: "Options enables directory listing (+Indexes), which may expose unintended files."
                            .to_string(),
                        suggestion:
                            "Use 'Options -Indexes' unless public directory browsing is intentionally required."
                                .to_string(),
                    });
                } else {
                    report.supported += 1;
                }
            }
            "authuserfile" | "authgroupfile" => {
                let directive_label = if name_lower == "authgroupfile" {
                    "AuthGroupFile"
                } else {
                    "AuthUserFile"
                };
                let example_file = if name_lower == "authgroupfile" {
                    "/etc/litehttpd/.htgroups"
                } else {
                    "/etc/litehttpd/.htpasswd"
                };
                let path_arg = tokens
                    .get(1)
                    .map(String::as_str)
                    .filter(|s| !s.starts_with('#'))
                    .unwrap_or("");
                if path_arg.is_empty() {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CFG-001",
                        directive: directive_label.to_string(),
                        raw: trimmed.to_string(),
                        message: format!("{} is missing a file path argument.", directive_label),
                        suggestion: format!(
                            "Provide an absolute path outside the web root (under HTACCESS_VHROOT or LITEHTTPD_AUTH_ALLOWED_DIRS), e.g. '{} {}'.",
                            directive_label, example_file
                        ),
                    });
                } else if is_webroot_auth_path(path_arg) {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-SEC-001",
                        directive: directive_label.to_string(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "{} '{}' is relative or appears to reside under a web-accessible document root.",
                            directive_label, path_arg
                        ),
                        suggestion: format!(
                            "Store auth files outside the web root under your vhost root (HTACCESS_VHROOT) or a directory allowed via LITEHTTPD_AUTH_ALLOWED_DIRS (e.g. {}, mode 0640).",
                            example_file
                        ),
                    });
                } else {
                    report.supported += 1;
                }
            }
            "secruleengine" => {
                let mode = tokens.get(1).map(String::as_str).unwrap_or("");
                if mode.eq_ignore_ascii_case("Off") {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-MODSEC-001",
                        directive: "SecRuleEngine Off".to_string(),
                        raw: trimmed.to_string(),
                        message:
                            "SecRuleEngine Off is ignored when OLS server/vhost uses 'modsecurity always' (OLS 1.9.5+)."
                                .to_string(),
                        suggestion:
                            "Ensure OLS httpd_config.conf / vhost uses 'modsecurity on' (not 'modsecurity always') if per-directory SecRuleEngine Off bypass is required."
                                .to_string(),
                    });
                } else if mode.eq_ignore_ascii_case("DetectionOnly") {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-MODSEC-001",
                        directive: "SecRuleEngine DetectionOnly".to_string(),
                        raw: trimmed.to_string(),
                        message:
                            "LiteHTTPD bridges SecRuleEngine DetectionOnly as On in OLS modsecurity-ls."
                                .to_string(),
                        suggestion:
                            "If audit-only mode is strictly required, configure SecRuleEngine DetectionOnly or ctl:ruleEngine=DetectionOnly in OLS server/vhost ModSecurity rules."
                                .to_string(),
                    });
                } else if mode.eq_ignore_ascii_case("On") {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-MODSEC-001",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: format!("Invalid SecRuleEngine value '{}'", mode),
                        suggestion: "Use 'SecRuleEngine On' or 'SecRuleEngine Off'.".to_string(),
                    });
                }
            }
            "authtype" => {
                let kind = tokens.get(1).map(String::as_str).unwrap_or("");
                if kind.eq_ignore_ascii_case("Basic") {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-AUTH-001",
                        directive: format!("AuthType {}", kind),
                        raw: trimmed.to_string(),
                        message: format!(
                            "Only 'AuthType Basic' is supported (found '{}')",
                            kind
                        ),
                        suggestion:
                            "Switch to 'AuthType Basic' over HTTPS with bcrypt (cost <= 12) or $apr1$ hashes."
                                .to_string(),
                    });
                }
            }
            "require" => {
                let sub = tokens.get(1).map(|s| s.to_ascii_lowercase());
                let sub2 = tokens.get(2).map(|s| s.to_ascii_lowercase());
                match (sub.as_deref(), sub2.as_deref()) {
                    (Some("all"), Some("granted" | "denied"))
                    | (Some("ip"), _)
                    | (Some("not"), Some("ip"))
                    | (Some("valid-user"), _)
                    | (Some("user"), _)
                    | (Some("env"), _) => {
                        report.supported += 1;
                    }
                    (Some("group"), Some(_)) => {
                        report.supported += 1;
                    }
                    (Some("group"), None) => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-AUTH-001",
                            directive: "Require group".to_string(),
                            raw: trimmed.to_string(),
                            message: "Require group is missing group name arguments.".to_string(),
                            suggestion:
                                "Specify one or more group names, e.g. 'Require group admins editors'."
                                    .to_string(),
                        });
                    }
                    (Some("expr"), _) => {
                        let expr_opt = extract_require_expr_raw(trimmed, false);
                        if let Some(finding) = validate_ap_expr_finding(
                            l.line_no,
                            "Require expr".to_string(),
                            trimmed,
                            expr_opt,
                            false,
                        ) {
                            report.unsupported += 1;
                            report.findings.push(finding);
                        } else {
                            report.supported += 1;
                        }
                    }
                    (Some("not"), Some("expr")) => {
                        let expr_opt = extract_require_expr_raw(trimmed, true);
                        if let Some(finding) = validate_ap_expr_finding(
                            l.line_no,
                            "Require not expr".to_string(),
                            trimmed,
                            expr_opt,
                            false,
                        ) {
                            report.unsupported += 1;
                            report.findings.push(finding);
                        } else {
                            report.supported += 1;
                        }
                    }
                    _ => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-AUTH-001",
                            directive: format!(
                                "Require {}",
                                tokens.get(1).map(String::as_str).unwrap_or("")
                            ),
                            raw: trimmed.to_string(),
                            message: "Unsupported Require provider".to_string(),
                            suggestion:
                                "Supported Require directives: all granted, all denied, ip, not ip, expr, not expr, valid-user, user, group, env."
                                    .to_string(),
                        });
                    }
                }
            }
            "rewriterule" => {
                if let Some(flags) = extract_bracket_flags(trimmed) {
                    let flags_lower = flags.to_ascii_lowercase();
                    if flags_lower.contains("verifycaptcha:")
                        && (flags_lower.contains("verifycaptcha: ")
                            || flags_lower.contains("verifycaptcha:\t"))
                    {
                        report.partial += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Partial,
                            rule_id: "LHT-REWRITE-001",
                            directive: "RewriteRule [E=verifycaptcha: ...]".to_string(),
                            raw: trimmed.to_string(),
                            message:
                                "Whitespace inside [E=verifycaptcha: deny] breaks Apache/OLS flag tokenization."
                                    .to_string(),
                            suggestion:
                                "Remove spaces inside flags: use [E=verifycaptcha:deny] or [E=verifycaptcha]."
                                    .to_string(),
                        });
                    } else if flags.split(',').any(|f| f.trim().eq_ignore_ascii_case("P")) {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-REWRITE-001",
                            directive: "RewriteRule [P]".to_string(),
                            raw: trimmed.to_string(),
                            message:
                                "Proxy flag [P] in .htaccess RewriteRule is not supported."
                                    .to_string(),
                            suggestion:
                                "Configure an OLS Web Server External App and Proxy Context in vhost config."
                                    .to_string(),
                        });
                    } else if flags_lower.contains("cache-control:") {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-REWRITE-001",
                            directive: "RewriteRule [E=Cache-Control:...]".to_string(),
                            raw: trimmed.to_string(),
                            message:
                                "LSWS-specific Cache-Control rewrite env flag is not executed by LiteHTTPD."
                                    .to_string(),
                            suggestion:
                                "Use LiteHTTPD CacheEnable/CacheDisable/CacheMaxExpire/CacheDefaultExpire or OLS native LSCache config."
                                    .to_string(),
                        });
                    } else {
                        report.supported += 1;
                        if flags_lower.contains("e=verifycaptcha") {
                            verifycaptcha_lines.push((l.line_no, trimmed.to_string()));
                        }
                    }
                } else {
                    report.supported += 1;
                }
            }
            "rewritemap" => {
                report.partial += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Partial,
                    rule_id: "LHT-REWRITE-002",
                    directive: "RewriteMap".to_string(),
                    raw: trimmed.to_string(),
                    message:
                        "RewriteMap cannot be defined in per-directory .htaccess (parsed for pass-through only)."
                            .to_string(),
                    suggestion:
                        "Define RewriteMap in OLS vhost/server rewrite configuration instead."
                            .to_string(),
                });
            }
            "header" => {
                let mut has_early = false;
                for t in tokens.iter().skip(1) {
                    if t.starts_with('#') {
                        break;
                    }
                    if t.eq_ignore_ascii_case("early") {
                        has_early = true;
                        break;
                    }
                }
                if has_early {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-HDR-001",
                        directive: "Header early".to_string(),
                        raw: trimmed.to_string(),
                        message: "'early' condition on Header is not supported by LiteHTTPD."
                            .to_string(),
                        suggestion:
                            "Use 'Header always set ...' or 'Header set ...' without 'early'."
                                .to_string(),
                    });
                } else {
                    report.supported += 1;
                }
            }
            "addoutputfilterbytype"
            | "setoutputfilter"
            | "deflatecompressionlevel"
            | "deflatefilternote"
            | "brotlicompressionquality" => {
                report.partial += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Partial,
                    rule_id: "LHT-COMP-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message:
                        "Per-directory mod_deflate/mod_brotli directives are handled at the OLS server/vhost layer."
                            .to_string(),
                    suggestion:
                        "Configure enableGzipCompress, enableBrCompress, and enableZstdCompress/zstdAutoUpdateStatic in OLS httpd_config.conf."
                            .to_string(),
                });
            }
            "botchallengesensitivity" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-BC-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message:
                        "Black-box BotChallengeSensitivity (0-100) is intentionally not supported in LiteHTTPD."
                            .to_string(),
                    suggestion:
                        "Use 'BotChallengeMode on-demand' with explicit orthogonal triggers: RateLimit action=challenge, BotChallengeFailLimit, BotChallengeConnLimit, BruteForceAction challenge, or RewriteRule [E=verifycaptcha]."
                            .to_string(),
                });
            }
            "secruleremovebyid"
            | "secruleremovebytag"
            | "secruleupdatetargetbyid"
            | "secrule"
            | "secaction"
            | "secdefaultaction" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-MODSEC-002",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message:
                        "ModSecurity rule mutations cannot be executed from per-directory .htaccess."
                            .to_string(),
                    suggestion:
                        "Move to OLS vhost/server ModSecurity rules using ctl:ruleRemoveTargetById=<single-id>;<target> or ctl:ruleRemoveTargetByTag=<tag>;<target> (ModSecurity 3.0.17+)."
                            .to_string(),
                });
            }
            "cachelookup" | "cacheengine" | "lscache" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-CACHE-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!("LSWS-specific cache directive '{}' is not supported", name),
                    suggestion:
                        "Use LiteHTTPD CacheEnable / CacheDisable / CacheMaxExpire / CacheDefaultExpire directives."
                            .to_string(),
                });
            }
            "proxypass" | "proxypassreverse" | "proxypreservehost" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-PROXY-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!(
                        "Reverse proxy directive '{}' is not supported in .htaccess",
                        name
                    ),
                    suggestion:
                        "Configure an OLS External App (Web Server) and Proxy Context in vhost config."
                            .to_string(),
                });
            }
            "authdigestprovider" | "authdigestdomain" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-AUTH-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!("Directive '{}' is not supported by LiteHTTPD", name),
                    suggestion:
                        "Use AuthType Basic with AuthUserFile/AuthGroupFile and Require valid-user / user / group."
                            .to_string(),
                });
            }
            "allowoverride" | "allowoverridelist" | "limitrequestbody" | "suphp_configpath" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-SCOPE-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!(
                        "Server-scope directive '{}' is not executed inside .htaccess",
                        name
                    ),
                    suggestion:
                        "Configure equivalent limits/overrides in OLS server/vhost configuration or php.ini."
                            .to_string(),
                });
            }
            _ if is_supported_simple_directive(&name_lower) => {
                report.supported += 1;
            }
            _ => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-DIR-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!("Directive '{}' is not supported by LiteHTTPD", name),
                    suggestion:
                        "Check COMPATIBILITY.md or move this rule to OLS server/vhost configuration."
                            .to_string(),
                });
            }
        }
    }

    // Discard any unclosed supported containers remaining on stack (mirrors src/htaccess_parser.c:3833)
    while let Some(unclosed) = container_stack.pop() {
        report.unsupported += 1;
        report.findings.push(Finding {
            line: unclosed.open_line,
            status: FindingStatus::Unsupported,
            rule_id: "LHT-STRUCT-001",
            directive: format!("<{}>", unclosed.tag_display),
            raw: format!("<{}>", unclosed.tag_display),
            message: format!(
                "Unclosed <{}> container reaching end of file; LiteHTTPD discards this block.",
                unclosed.tag_display
            ),
            suggestion: format!("Add matching </{}> closing tag.", unclosed.tag_display),
        });
    }

    if !has_bot_challenge_on {
        for (line_no, raw) in verifycaptcha_lines {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-REWRITE-001",
                directive: "RewriteRule [E=verifycaptcha]".to_string(),
                raw,
                message:
                    "Found [E=verifycaptcha] without 'BotChallenge On' in the same .htaccess."
                        .to_string(),
                suggestion:
                    "Ensure 'BotChallenge On' (and 'BotChallengeMode on-demand' if desired) is enabled in this or a parent .htaccess; otherwise LiteHTTPD fails closed with 403."
                        .to_string(),
            });
        }
    }

    report
}

fn collect_targets(inputs: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut files = BTreeSet::new();
    for raw in inputs {
        let p = Path::new(raw);
        let meta = fs::symlink_metadata(p)
            .map_err(|e| format!("cannot access '{}': {}", p.display(), e))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to follow symlink '{}'", raw));
        }
        if meta.is_file() {
            files.insert(p.to_path_buf());
        } else if meta.is_dir() {
            walk_htaccess(p, 0, &mut files)?;
        } else {
            return Err(format!("not a regular file or directory: '{}'", raw));
        }
    }
    Ok(files.into_iter().collect())
}

fn walk_htaccess(dir: &Path, depth: usize, out: &mut BTreeSet<PathBuf>) -> Result<(), String> {
    if depth >= MAX_WALK_DEPTH {
        return Err(format!(
            "directory recursion depth exceeded ({}) at '{}'",
            MAX_WALK_DEPTH,
            dir.display()
        ));
    }
    let rd = fs::read_dir(dir)
        .map_err(|e| format!("cannot read directory '{}': {}", dir.display(), e))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("read_dir error in '{}': {}", dir.display(), e))?;
        entries.push(entry.path());
    }
    entries.sort();

    for path in entries {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_htaccess(&path, depth + 1, out)?;
        } else if meta.is_file() {
            if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                if fname == ".htaccess" {
                    out.insert(path);
                }
            }
        }
    }
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn format_json(reports: &[FileReport], strict: bool) -> String {
    let total_supported: usize = reports.iter().map(|r| r.supported).sum();
    let total_partial: usize = reports.iter().map(|r| r.partial).sum();
    let total_unsupported: usize = reports.iter().map(|r| r.unsupported).sum();
    let strict_failed = strict && total_unsupported > 0;

    let mut out = String::new();
    out.push_str(&format!(
        "{{\"version\":\"{}\",\"summary\":{{\"files_scanned\":{},\"supported\":{},\"partial\":{},\"unsupported\":{},\"strict_failed\":{}}},\"files\":[",
        VERSION,
        reports.len(),
        total_supported,
        total_partial,
        total_unsupported,
        strict_failed
    ));
    for (fi, r) in reports.iter().enumerate() {
        if fi > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"path\":\"{}\",\"supported\":{},\"partial\":{},\"unsupported\":{},\"findings\":[",
            json_escape(&r.path),
            r.supported,
            r.partial,
            r.unsupported
        ));
        for (i, f) in r.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"line\":{},\"status\":\"{}\",\"rule_id\":\"{}\",\"directive\":\"{}\",\"raw\":\"{}\",\"message\":\"{}\",\"suggestion\":\"{}\"}}",
                f.line,
                f.status.as_str(),
                f.rule_id,
                json_escape(&f.directive),
                json_escape(&f.raw),
                json_escape(&f.message),
                json_escape(&f.suggestion)
            ));
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

/// Format audit reports as OASIS SARIF 2.1.0 JSON for GitHub Code Scanning and
/// CI static-analysis ingestion (zero external dependencies).
fn format_sarif(reports: &[FileReport]) -> String {
    let mut rules: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    for r in reports {
        for f in &r.findings {
            let entry = rules.entry(f.rule_id).or_insert(f.status.sarif_level());
            if f.status == FindingStatus::Unsupported {
                *entry = "error";
            }
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"litehttpd-audit\",\"version\":\"{}\",\"informationUri\":\"https://github.com/web-casa/litehttpd\",\"rules\":[",
        json_escape(VERSION)
    ));
    for (idx, (rule_id, default_level)) in rules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
            json_escape(rule_id),
            json_escape(rule_short_description(rule_id)),
            default_level
        ));
    }
    out.push_str("]}},\"results\":[");

    let mut first_result = true;
    for r in reports {
        let uri = r.path.replace('\\', "/");
        for f in &r.findings {
            if !first_result {
                out.push(',');
            }
            first_result = false;
            let start_line = if f.line == 0 { 1 } else { f.line };
            let full_msg = format!("{} — {} Hint: {}", f.directive, f.message, f.suggestion);
            out.push_str(&format!(
                "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                json_escape(f.rule_id),
                f.status.sarif_level(),
                json_escape(&full_msg),
                json_escape(&uri),
                start_line
            ));
        }
    }
    out.push_str("]}]}");
    out
}

fn format_text(reports: &[FileReport]) -> String {
    let mut out = String::new();
    let mut total_supported = 0usize;
    let mut total_partial = 0usize;
    let mut total_unsupported = 0usize;

    for r in reports {
        total_supported += r.supported;
        total_partial += r.partial;
        total_unsupported += r.unsupported;

        out.push_str(&format!(
            "==> {} (supported={}, partial={}, unsupported={})\n",
            r.path, r.supported, r.partial, r.unsupported
        ));
        for f in &r.findings {
            let tag = match f.status {
                FindingStatus::Partial => "WARN",
                FindingStatus::Unsupported => "UNSUPPORTED",
            };
            out.push_str(&format!(
                "  L{}: [{}] {} ({}) — {}\n      hint: {}\n",
                f.line, tag, f.directive, f.rule_id, f.message, f.suggestion
            ));
        }
    }

    let total = total_supported + total_partial + total_unsupported;
    let compat_pct = if total == 0 {
        100.0
    } else {
        ((total_supported + total_partial) as f64 / total as f64) * 100.0
    };
    out.push_str(&format!(
        "\nSummary: files={}, supported={}, partial={}, unsupported={}, compatibility={:.1}%\n",
        reports.len(),
        total_supported,
        total_partial,
        total_unsupported,
        compat_pct
    ));
    out
}

fn print_usage() {
    eprintln!(
        "litehttpd-audit {}\n\nUsage:\n  litehttpd-audit [--format text|json|sarif] [--json] [--strict] <file-or-dir>...\n  litehttpd-audit explain [litehttpd-explain options...]\n\nOptions:\n  --format <FMT>  Output format: text (default), json, or sarif (SARIF 2.1.0)\n  --json          Shorthand for --format json\n  --strict        Exit with status 2 if any unsupported directive or invalid ap_expr is found\n  -V, --version   Print version\n  -h, --help      Show this help message",
        VERSION
    );
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Run {
        format: OutputFormat,
        strict: bool,
        inputs: Vec<String>,
    },
    Explain(Vec<String>),
    Version,
    Help,
}

fn parse_format_value(raw: &str) -> Result<OutputFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        other => Err(format!(
            "unsupported --format '{}' (expected: text, json, sarif)",
            other
        )),
    }
}

fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    if args.first().map(String::as_str) == Some("explain") {
        return Ok(CliAction::Explain(args[1..].to_vec()));
    }

    let mut format = OutputFormat::Text;
    let mut strict = false;
    let mut inputs: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < args.len() {
        match args[i].as_str() {
            "--json" => format = OutputFormat::Json,
            "--format" => {
                i += 1;
                if i >= args.len() {
                    return Err("--format requires a value (text, json, sarif)".to_string());
                }
                format = parse_format_value(&args[i])?;
            }
            s if s.starts_with("--format=") => {
                format = parse_format_value(&s["--format=".len()..])?;
            }
            "--strict" => strict = true,
            "-V" | "--version" => return Ok(CliAction::Version),
            "-h" | "--help" => return Ok(CliAction::Help),
            s if s.starts_with('-') => return Err(format!("unknown option '{}'", s)),
            _ => inputs.push(args[i].clone()),
        }
        i += 1;
    }

    if inputs.is_empty() {
        return Err("at least one file or directory argument is required".to_string());
    }

    Ok(CliAction::Run {
        format,
        strict,
        inputs,
    })
}

fn resolve_explain_binary() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("litehttpd-explain");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from("litehttpd-explain")
}

fn run_explain_passthrough(extra_args: &[String]) -> i32 {
    let bin = resolve_explain_binary();
    match process::Command::new(&bin).args(extra_args).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "error: cannot find 'litehttpd-explain' (looked next to litehttpd-audit and in PATH)"
            );
            1
        }
        Err(e) => {
            eprintln!("error: failed to execute '{}': {}", bin.display(), e);
            1
        }
    }
}

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let (format, strict_mode, inputs) = match parse_cli_args(&raw_args) {
        Ok(CliAction::Version) => {
            println!("litehttpd-audit {}", VERSION);
            return;
        }
        Ok(CliAction::Help) => {
            print_usage();
            return;
        }
        Ok(CliAction::Explain(extra_args)) => {
            let code = run_explain_passthrough(&extra_args);
            process::exit(code);
        }
        Ok(CliAction::Run {
            format,
            strict,
            inputs,
        }) => (format, strict, inputs),
        Err(msg) => {
            eprintln!("error: {}", msg);
            print_usage();
            process::exit(1);
        }
    };

    let files = match collect_targets(&inputs) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {}", e);
            process::exit(1);
        }
    };

    let mut reports = Vec::with_capacity(files.len());
    for file in files {
        let meta = match fs::symlink_metadata(&file) {
            Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
            Ok(_) => {
                eprintln!(
                    "error: refusing non-regular/symlink file '{}'",
                    file.display()
                );
                process::exit(1);
            }
            Err(e) => {
                eprintln!("error: cannot stat '{}': {}", file.display(), e);
                process::exit(1);
            }
        };
        if meta.len() > MAX_FILE_BYTES {
            eprintln!(
                "error: '{}' exceeds maximum supported size ({} bytes)",
                file.display(),
                MAX_FILE_BYTES
            );
            process::exit(1);
        }
        let content = match fs::read_to_string(&file) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: cannot read '{}': {}", file.display(), e);
                process::exit(1);
            }
        };
        reports.push(audit_content(&file.display().to_string(), &content));
    }

    match format {
        OutputFormat::Text => print!("{}", format_text(&reports)),
        OutputFormat::Json => println!("{}", format_json(&reports, strict_mode)),
        OutputFormat::Sarif => println!("{}", format_sarif(&reports)),
    }

    let total_unsupported: usize = reports.iter().map(|r| r.unsupported).sum();
    if strict_mode && total_unsupported > 0 {
        process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_wordpress_and_v260_native_defense_cleanly() {
        let ht = r#"
# WordPress + LiteHTTPD v2.6.0
<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteBase /
  RewriteRule ^index\.php$ - [L]
  RewriteCond %{REQUEST_FILENAME} !-f
  RewriteCond %{REQUEST_FILENAME} !-d
  RewriteRule . /index.php [L]
</IfModule>

BotChallenge On
BotChallengeMode on-demand
BotChallengeProvider altcha
BotChallengePreset wp-login
BotChallengeFailLimit 10
BotChallengeFailWindow 300
BotChallengeConnLimit 50
BotChallengeEscalate firewall
RateLimit 60/60s action=challenge
BruteForceProtection On
BruteForceAction challenge-drop
RewriteRule ^wp-login\.php$ - [E=verifycaptcha]
"#;
        let rep = audit_content("wp/.htaccess", ht);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 0, "findings: {:?}", rep.findings);
        assert!(rep.supported >= 18);
    }

    #[test]
    fn flags_partial_caveats_and_unsupported_directives_with_suggestions() {
        let ht = r#"
SecRuleEngine Off
SecRuleEngine DetectionOnly
SecRuleRemoveById 942100
BotChallengeSensitivity 50
CacheLookup on
AddOutputFilterByType DEFLATE text/html
Require ldap-group admins
RewriteRule ^secret$ - [E=verifycaptcha: deny]
RewriteRule ^api/(.*)$ http://127.0.0.1:8080/$1 [P,L]
<Directory /var/www>
</Directory>
"#;
        let rep = audit_content("mixed/.htaccess", ht);
        assert_eq!(rep.partial, 4, "partial findings: {:?}", rep.findings);
        assert_eq!(
            rep.unsupported, 7,
            "unsupported findings: {:?}",
            rep.findings
        );

        let json = format_json(std::slice::from_ref(&rep), true);
        assert!(json.contains("\"strict_failed\":true"));
        assert!(json.contains("modsecurity always"));
        assert!(json.contains("ctl:ruleRemoveTargetById"));
        assert!(json.contains("BotChallengeMode on-demand"));
        assert!(json.contains("CacheEnable"));

        let sarif = format_sarif(std::slice::from_ref(&rep));
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("sarif-2.1.0.json"));
        assert!(sarif.contains("\"name\":\"litehttpd-audit\""));
        assert!(sarif.contains("\"ruleId\":\"LHT-MODSEC-001\""));
        assert!(sarif.contains("\"ruleId\":\"LHT-CONT-001\""));
        assert!(sarif.contains("\"level\":\"warning\""));
        assert!(sarif.contains("\"level\":\"error\""));
        assert!(sarif.contains("\"uri\":\"mixed/.htaccess\""));

        let text = format_text(&[rep]);
        assert!(text.contains("[WARN]"));
        assert!(text.contains("[UNSUPPORTED]"));
    }

    #[test]
    fn warns_when_verifycaptcha_used_without_botchallenge_on() {
        let ht = "RewriteRule ^login$ - [E=verifycaptcha:deny]\n";
        let rep = audit_content("no-bc/.htaccess", ht);
        assert_eq!(rep.unsupported, 0);
        assert_eq!(rep.partial, 1);
        assert!(rep.findings[0].message.contains("BotChallenge On"));
    }

    #[test]
    fn validates_ap_expr_with_c_parser_parity_for_if_elseif_and_challenge_if() {
        // Valid expressions matching C htaccess_parser.c extraction rules:
        let valid_ht = r#"
<If "%{REQUEST_URI} == '/admin'">
  Header set X-Admin 1
</If>
<ElseIf %{REQUEST_METHOD} == "POST" && !(-f %{REQUEST_FILENAME})>
  Header set X-Post 1
</ElseIf>
<Else>
  Header set X-Other 1
</Else>
BotChallengeIf "%{REQUEST_URI}" == "/admin"
BotChallengeIf "%{REQUEST_URI} =~ /wp-login/"
AltchaIf %{REQUEST_METHOD} == 'POST' && -R '203.0.113.0/24'
"#;
        let ok_rep = audit_content("expr-ok/.htaccess", valid_ht);
        assert_eq!(ok_rep.unsupported, 0, "findings: {:?}", ok_rep.findings);
        assert_eq!(ok_rep.partial, 0, "findings: {:?}", ok_rep.findings);

        // Invalid expressions that C htaccess_parser.c + litehttpd-core reject:
        let invalid_cases = [
            // In <If>, C is_if_open strips first/last '"' unconditionally -> broken syntax
            "<If \"%{REQUEST_URI}\" == \"/admin\">\n</If>\n",
            "<If \"\">\n</If>\n",
            "<If >\n</If>\n",
            "<ElseIf \"%{REQUEST_URI} ==\">\n</ElseIf>\n",
            "BotChallengeIf\n",
            "BotChallengeIf \"%{REQUEST_URI}\" ==\n",
            "AltchaIf ((((%{HTTPS} == 'on')\n",
            // Depth overflow (> 32 nested parentheses)
            &format!(
                "BotChallengeIf {}{}{}\n",
                "(".repeat(35),
                "%{HTTPS} == 'on'",
                ")".repeat(35)
            ),
        ];
        for case in &invalid_cases {
            let rep = audit_content("expr-bad/.htaccess", case);
            assert!(
                rep.unsupported >= 1,
                "expected invalid ap_expr rejection for {:?}, got {:?}",
                case,
                rep
            );
            assert!(
                rep.findings.iter().any(|f| f.rule_id == "LHT-EXPR-001"),
                "expected LHT-EXPR-001 finding for {:?}, got {:?}",
                case,
                rep.findings
            );
        }

        // Verify <If> quote-stripping hint specifically guides users to single quotes inside.
        let quote_err = audit_content("q/.htaccess", "<If \"%{REQUEST_URI}\" == \"/admin\">\n");
        assert!(quote_err.findings[0].suggestion.contains("single quotes"));
    }

    #[test]
    fn cli_format_flag_parsing_supports_text_json_sarif_and_legacy_json() {
        let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_string()).collect() };
        assert_eq!(
            parse_cli_args(&s(&["--format", "sarif", "--strict", ".htaccess"])).unwrap(),
            CliAction::Run {
                format: OutputFormat::Sarif,
                strict: true,
                inputs: s(&[".htaccess"]),
            }
        );
        assert_eq!(
            parse_cli_args(&s(&["--format=json", "a"])).unwrap(),
            CliAction::Run {
                format: OutputFormat::Json,
                strict: false,
                inputs: s(&["a"]),
            }
        );
        assert_eq!(
            parse_cli_args(&s(&["--json", "a"])).unwrap(),
            CliAction::Run {
                format: OutputFormat::Json,
                strict: false,
                inputs: s(&["a"]),
            }
        );
        assert!(parse_cli_args(&s(&["--format", "xml", "a"])).is_err());
        assert!(parse_cli_args(&s(&["--format"])).is_err());
        assert!(parse_cli_args(&s(&[])).is_err());
    }

    #[test]
    fn all_120_c_enum_directives_are_explicitly_classified() {
        // Parse every DIR_* enumerator directly from include/htaccess_directive.h
        // so adding any new directive to C without classifying it in litehttpd-audit
        // immediately fails this test.
        let hdr_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../include/htaccess_directive.h");
        let hdr = fs::read_to_string(&hdr_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", hdr_path.display(), e));

        let mut in_enum = false;
        let mut enum_names: Vec<String> = Vec::new();
        for line in hdr.lines() {
            let t = line.trim();
            if t.starts_with("typedef enum") {
                in_enum = true;
                continue;
            }
            if in_enum {
                if t.contains("} directive_type_t;") {
                    break;
                }
                if t.starts_with("DIR_") {
                    let ident = t
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    if !ident.is_empty() {
                        enum_names.push(ident.to_string());
                    }
                }
            }
        }
        assert_eq!(
            enum_names.len(),
            120,
            "expected 120 DIR_* items in htaccess_directive.h; update classification table if new directives were added"
        );

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Expected {
            Supported,
            Partial,
            Unsupported,
        }

        let classify_sample = |dir_enum: &str| -> (&'static str, Expected) {
            match dir_enum {
                "DIR_HEADER_SET" => ("Header set X-A 1", Expected::Supported),
                "DIR_HEADER_UNSET" => ("Header unset X-A", Expected::Supported),
                "DIR_HEADER_APPEND" => ("Header append X-A 1", Expected::Supported),
                "DIR_HEADER_MERGE" => ("Header merge X-A 1", Expected::Supported),
                "DIR_HEADER_ADD" => ("Header add X-A 1", Expected::Supported),
                "DIR_REQUEST_HEADER_SET" => ("RequestHeader set X-R 1", Expected::Supported),
                "DIR_REQUEST_HEADER_UNSET" => ("RequestHeader unset X-R", Expected::Supported),
                "DIR_PHP_VALUE" => ("php_value memory_limit 256M", Expected::Supported),
                "DIR_PHP_FLAG" => ("php_flag display_errors Off", Expected::Supported),
                "DIR_PHP_ADMIN_VALUE" => {
                    ("php_admin_value open_basedir /var/www", Expected::Supported)
                }
                "DIR_PHP_ADMIN_FLAG" => ("php_admin_flag engine On", Expected::Supported),
                "DIR_ORDER" => ("Order allow,deny", Expected::Supported),
                "DIR_ALLOW_FROM" => ("Allow from all", Expected::Supported),
                "DIR_DENY_FROM" => ("Deny from 203.0.113.1", Expected::Supported),
                "DIR_REDIRECT" => ("Redirect 301 /old /new", Expected::Supported),
                "DIR_REDIRECT_MATCH" => {
                    ("RedirectMatch 301 ^/old/(.*)$ /new/$1", Expected::Supported)
                }
                "DIR_ERROR_DOCUMENT" => ("ErrorDocument 404 /404.html", Expected::Supported),
                "DIR_FILES_MATCH" => (
                    "<FilesMatch \"\\.php$\">\n</FilesMatch>",
                    Expected::Supported,
                ),
                "DIR_EXPIRES_ACTIVE" => ("ExpiresActive On", Expected::Supported),
                "DIR_EXPIRES_BY_TYPE" => (
                    "ExpiresByType text/css \"access plus 1 week\"",
                    Expected::Supported,
                ),
                "DIR_SETENV" => ("SetEnv APP_ENV prod", Expected::Supported),
                "DIR_SETENVIF" => ("SetEnvIf Request_URI ^/api API=1", Expected::Supported),
                "DIR_BROWSER_MATCH" => ("BrowserMatch MSIE old_ie=1", Expected::Supported),
                "DIR_BRUTE_FORCE_PROTECTION" => ("BruteForceProtection On", Expected::Supported),
                "DIR_BRUTE_FORCE_ALLOWED_ATTEMPTS" => {
                    ("BruteForceAllowedAttempts 5", Expected::Supported)
                }
                "DIR_BRUTE_FORCE_WINDOW" => ("BruteForceWindow 300", Expected::Supported),
                "DIR_BRUTE_FORCE_ACTION" => ("BruteForceAction block", Expected::Supported),
                "DIR_BRUTE_FORCE_THROTTLE_DURATION" => {
                    ("BruteForceThrottleDuration 30", Expected::Supported)
                }
                "DIR_IFMODULE" => (
                    "<IfModule mod_rewrite.c>\n</IfModule>",
                    Expected::Supported,
                ),
                "DIR_OPTIONS" => ("Options -Indexes", Expected::Supported),
                "DIR_FILES" => ("<Files wp-config.php>\n</Files>", Expected::Supported),
                "DIR_HEADER_ALWAYS_SET" => ("Header always set X-F DENY", Expected::Supported),
                "DIR_HEADER_ALWAYS_UNSET" => ("Header always unset Server", Expected::Supported),
                "DIR_HEADER_ALWAYS_APPEND" => {
                    ("Header always append Vary Origin", Expected::Supported)
                }
                "DIR_HEADER_ALWAYS_MERGE" => (
                    "Header always merge Vary Accept-Encoding",
                    Expected::Supported,
                ),
                "DIR_HEADER_ALWAYS_ADD" => ("Header always add X-A 1", Expected::Supported),
                "DIR_EXPIRES_DEFAULT" => {
                    ("ExpiresDefault \"access plus 1 day\"", Expected::Supported)
                }
                "DIR_REQUIRE_ALL_GRANTED" => ("Require all granted", Expected::Supported),
                "DIR_REQUIRE_ALL_DENIED" => ("Require all denied", Expected::Supported),
                "DIR_REQUIRE_IP" => ("Require ip 203.0.113.0/24", Expected::Supported),
                "DIR_REQUIRE_NOT_IP" => ("Require not ip 198.51.100.1", Expected::Supported),
                "DIR_REQUIRE_ANY_OPEN" => ("<RequireAny>\n</RequireAny>", Expected::Supported),
                "DIR_REQUIRE_ALL_OPEN" => ("<RequireAll>\n</RequireAll>", Expected::Supported),
                "DIR_LIMIT" => ("<Limit POST PUT>\n</Limit>", Expected::Supported),
                "DIR_LIMIT_EXCEPT" => (
                    "<LimitExcept GET HEAD>\n</LimitExcept>",
                    Expected::Supported,
                ),
                "DIR_AUTH_TYPE" => ("AuthType Basic", Expected::Supported),
                "DIR_AUTH_NAME" => ("AuthName \"Admin\"", Expected::Supported),
                "DIR_AUTH_USER_FILE" => (
                    "AuthUserFile /etc/litehttpd/.htpasswd",
                    Expected::Supported,
                ),
                "DIR_REQUIRE_VALID_USER" => ("Require valid-user", Expected::Supported),
                "DIR_ADD_HANDLER" => (
                    "AddHandler application/x-httpd-php .php",
                    Expected::Supported,
                ),
                "DIR_SET_HANDLER" => ("SetHandler default-handler", Expected::Supported),
                "DIR_ADD_TYPE" => ("AddType image/webp .webp", Expected::Supported),
                "DIR_DIRECTORY_INDEX" => {
                    ("DirectoryIndex index.php index.html", Expected::Supported)
                }
                "DIR_FORCE_TYPE" => ("ForceType text/plain", Expected::Supported),
                "DIR_ADD_ENCODING" => ("AddEncoding gzip .gz", Expected::Supported),
                "DIR_ADD_CHARSET" => ("AddCharset UTF-8 .html", Expected::Supported),
                "DIR_BRUTE_FORCE_X_FORWARDED_FOR" => {
                    ("BruteForceXForwardedFor On", Expected::Supported)
                }
                "DIR_BRUTE_FORCE_WHITELIST" => {
                    ("BruteForceWhitelist 127.0.0.1", Expected::Supported)
                }
                "DIR_BRUTE_FORCE_PROTECT_PATH" => {
                    ("BruteForceProtectPath /wp-login.php", Expected::Supported)
                }
                "DIR_SETENVIF_NOCASE" => (
                    "SetEnvIfNoCase Host example\\.com OK=1",
                    Expected::Supported,
                ),
                "DIR_HEADER_EDIT" => (
                    "Header edit Set-Cookie ^(.*)$ $1;Secure",
                    Expected::Supported,
                ),
                "DIR_HEADER_EDIT_STAR" => ("Header edit* X-A foo bar", Expected::Supported),
                "DIR_HEADER_ALWAYS_EDIT" => (
                    "Header always edit Set-Cookie ^(.*)$ $1;HttpOnly",
                    Expected::Supported,
                ),
                "DIR_HEADER_ALWAYS_EDIT_STAR" => {
                    ("Header always edit* X-A foo bar", Expected::Supported)
                }
                "DIR_REWRITE_ENGINE" => ("RewriteEngine On", Expected::Supported),
                "DIR_REWRITE_BASE" => ("RewriteBase /", Expected::Supported),
                "DIR_REWRITE_COND" => ("RewriteCond %{REQUEST_FILENAME} !-f", Expected::Supported),
                "DIR_REWRITE_RULE" => ("RewriteRule ^index\\.php$ - [L]", Expected::Supported),
                "DIR_ADD_DEFAULT_CHARSET" => ("AddDefaultCharset UTF-8", Expected::Supported),
                "DIR_DEFAULT_TYPE" => ("DefaultType text/plain", Expected::Supported),
                "DIR_SATISFY" => ("Satisfy Any", Expected::Supported),
                "DIR_REWRITE_OPTIONS" => ("RewriteOptions inherit", Expected::Supported),
                "DIR_REWRITE_MAP" => ("RewriteMap lc int:tolower", Expected::Partial),
                "DIR_IF" => ("<If \"%{REQUEST_URI} == '/a'\">\n</If>", Expected::Supported),
                "DIR_ELSEIF" => (
                    "<If \"%{REQUEST_URI} == '/a'\">\n</If>\n<ElseIf \"%{REQUEST_URI} == '/b'\">\n</ElseIf>",
                    Expected::Supported,
                ),
                "DIR_ELSE" => (
                    "<If \"%{REQUEST_URI} == '/a'\">\n</If>\n<Else>\n</Else>",
                    Expected::Supported,
                ),
                "DIR_REQUIRE_ENV" => ("Require env TRUSTED", Expected::Supported),
                "DIR_REMOVE_TYPE" => ("RemoveType .php", Expected::Supported),
                "DIR_REMOVE_HANDLER" => ("RemoveHandler .php", Expected::Supported),
                "DIR_ACTION" => ("Action text/html /cgi-bin/render.cgi", Expected::Supported),
                "DIR_REQUIRE_USER" => ("Require user alice bob", Expected::Supported),
                "DIR_REQUIRE_GROUP" => ("Require group admins", Expected::Supported),
                "DIR_BRUTE_FORCE_TRUSTED_PROXY" => {
                    ("BruteForceTrustedProxy 10.0.0.0/8", Expected::Supported)
                }
                "DIR_FALLBACK_RESOURCE" => ("FallbackResource /index.php", Expected::Supported),
                "DIR_CACHE_ENABLE" => ("CacheEnable public /", Expected::Supported),
                "DIR_CACHE_DISABLE" => ("CacheDisable /admin", Expected::Supported),
                "DIR_CACHE_MAX_EXPIRE" => ("CacheMaxExpire 3600", Expected::Supported),
                "DIR_CACHE_DEFAULT_EXPIRE" => ("CacheDefaultExpire 300", Expected::Supported),
                "DIR_RATE_LIMIT" => ("RateLimit 60/60s", Expected::Supported),
                "DIR_SEC_RULE_ENGINE" => ("SecRuleEngine On", Expected::Supported),
                "DIR_ESI_ENABLE" => ("EsiEnable On", Expected::Supported),
                "DIR_BOT_CHALLENGE" => ("BotChallenge On", Expected::Supported),
                "DIR_BOT_CHALLENGE_TTL" => ("BotChallengeTTL 3600", Expected::Supported),
                "DIR_BOT_CHALLENGE_DIFFICULTY" => {
                    ("BotChallengeDifficulty 16", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_EXEMPT" => ("BotChallengeExempt ^/health$", Expected::Supported),
                "DIR_BOT_CHALLENGE_TRUSTED_PROXY" => {
                    ("BotChallengeTrustedProxy 10.0.0.0/8", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_PAGE" => (
                    "BotChallengePage /var/www/challenge.html",
                    Expected::Supported,
                ),
                "DIR_BOT_CHALLENGE_IF" => (
                    "BotChallengeIf \"%{REQUEST_URI}\" == \"/login\"",
                    Expected::Supported,
                ),
                "DIR_BOT_CHALLENGE_MODE" => ("BotChallengeMode on-demand", Expected::Supported),
                "DIR_BOT_CHALLENGE_CONN_LIMIT" => ("BotChallengeConnLimit 50", Expected::Supported),
                "DIR_BOT_CHALLENGE_MAX_TRIES" => ("BotChallengeMaxTries 5", Expected::Supported),
                "DIR_BOT_CHALLENGE_BLOCK_TTL" => ("BotChallengeBlockTTL 600", Expected::Supported),
                "DIR_BOT_CHALLENGE_FAIL_LIMIT" => ("BotChallengeFailLimit 10", Expected::Supported),
                "DIR_BOT_CHALLENGE_FAIL_WINDOW" => {
                    ("BotChallengeFailWindow 60", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_ROBOT_LIST" => {
                    ("BotChallengeRobotList Googlebot", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_ROBOT_HITS" => ("BotChallengeRobotHits 20", Expected::Supported),
                "DIR_BOT_CHALLENGE_VERIFY_CAPTCHA" => {
                    ("BotChallengeVerifyCaptcha On", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_ACTION" => ("BotChallengeAction challenge", Expected::Supported),
                "DIR_BOT_CHALLENGE_ESCALATE" => {
                    ("BotChallengeEscalate firewall", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_PRESET" => ("BotChallengePreset wp-login", Expected::Supported),
                "DIR_BOT_CHALLENGE_DEBUG_HEADER" => {
                    ("BotChallengeDebugHeader On", Expected::Supported)
                }
                "DIR_BOT_CHALLENGE_PROVIDER" => {
                    ("BotChallengeProvider altcha", Expected::Supported)
                }
                "DIR_ALTCHA_MAX_NUMBER" => ("AltchaMaxNumber 50000", Expected::Supported),
                "DIR_ALTCHA_TTL" => ("AltchaTTL 300", Expected::Supported),
                "DIR_ALTCHA_INVISIBLE" => ("AltchaInvisible On", Expected::Supported),
                "DIR_ALTCHA_IF" => ("AltchaIf %{REQUEST_METHOD} == 'POST'", Expected::Supported),
                "DIR_REQUIRE_EXPR" => (
                    "Require expr %{REQUEST_METHOD} == 'GET'",
                    Expected::Supported,
                ),
                "DIR_REQUIRE_NONE_OPEN" => ("<RequireNone>\n</RequireNone>", Expected::Supported),
                "DIR_AUTH_GROUP_FILE" => (
                    "AuthGroupFile /etc/litehttpd/.htgroups",
                    Expected::Supported,
                ),
                "DIR_REQUIRE_INVALID" => ("Require ldap-group admins", Expected::Unsupported),
                other => panic!("Unclassified C directive enum '{}'", other),
            }
        };

        for name in &enum_names {
            let (sample, expected) = classify_sample(name);
            let rep = audit_content("enum-check/.htaccess", sample);
            match expected {
                Expected::Supported => assert!(
                    rep.supported >= 1 && rep.partial == 0 && rep.unsupported == 0,
                    "{} ({:?}) should be supported, got {:?}",
                    name,
                    sample,
                    rep
                ),
                Expected::Partial => assert!(
                    rep.partial == 1 && rep.unsupported == 0,
                    "{} ({:?}) should be partial, got {:?}",
                    name,
                    sample,
                    rep
                ),
                Expected::Unsupported => assert!(
                    rep.unsupported == 1,
                    "{} ({:?}) should be unsupported, got {:?}",
                    name,
                    sample,
                    rep
                ),
            }
        }
    }

    #[test]
    fn walks_directory_recursively_for_htaccess_files() {
        let root = env::temp_dir().join(format!("litehttpd-audit-walk-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("sub/nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join(".htaccess"), "Header set X-A 1\n").unwrap();
        fs::write(sub.join(".htaccess"), "BotChallenge On\n").unwrap();
        fs::write(sub.join("other.conf"), "NotAudited 1\n").unwrap();

        let files = collect_targets(&[root.display().to_string()]).unwrap();
        assert_eq!(files.len(), 2);
        assert!(files.iter().all(|p| p.file_name().unwrap() == ".htaccess"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_explicit_symlink_and_ignores_early_after_inline_hash() {
        let rep = audit_content("hdr/.htaccess", "Header set X-A 1 # not early\n");
        assert_eq!(rep.supported, 1);
        assert_eq!(rep.partial, 0);
        assert_eq!(rep.unsupported, 0);

        let root = env::temp_dir().join(format!("litehttpd-audit-sym-{}", process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let real = root.join("real.htaccess");
        fs::write(&real, "Header set X-A 1\n").unwrap();
        let link = root.join("link.htaccess");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let err = collect_targets(&[link.display().to_string()]).unwrap_err();
            assert!(err.contains("symlink"));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_structural_container_errors_aligned_with_c_parser() {
        // 1. Unclosed container at EOF
        let rep = audit_content(
            "eof/.htaccess",
            "<IfModule mod_rewrite.c>\nRewriteEngine On\n",
        );
        assert_eq!(rep.unsupported, 1);
        assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
        assert_eq!(rep.findings[0].line, 1);
        assert!(rep.findings[0].message.contains("end of file"));

        // 2. Unexpected stray closing tag
        let rep = audit_content("stray/.htaccess", "Header set X-A 1\n</FilesMatch>\n");
        assert_eq!(rep.unsupported, 1);
        assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
        assert_eq!(rep.findings[0].line, 2);

        // 3. Outer close unwinds unclosed inner block
        let ht = "<IfModule mod_rewrite.c>\n<Files secret.txt>\nRequire all denied\n</IfModule>\n";
        let rep = audit_content("unwind/.htaccess", ht);
        assert_eq!(rep.unsupported, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
        assert_eq!(rep.findings[0].line, 2);
        assert!(rep.findings[0].message.contains("Unclosed <Files>"));

        // 4. Mismatched If-family close (<If> closed with </Else>)
        let ht = "<If \"%{REQUEST_URI} == '/a'\">\nHeader set X-A 1\n</Else>\n";
        let rep = audit_content("mismatch/.htaccess", ht);
        assert_eq!(rep.unsupported, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
        assert!(rep.findings[0].message.contains("does not match open <If>"));

        // 5. Orphaned <Else> / <ElseIf>: top-level, broken by intervening directive, or duplicate after </Else>
        for ht in [
            "<Else>\nHeader set X-A 1\n</Else>\n",
            "<ElseIf \"%{REQUEST_URI} == '/b'\">\n</ElseIf>\n",
            "<If \"%{REQUEST_URI} == '/a'\">\n</If>\nHeader set X-Break 1\n<Else>\n</Else>\n",
            "<If \"%{REQUEST_URI} == '/a'\">\n</If>\n<Else>\n</Else>\n<Else>\n</Else>\n",
        ] {
            let rep = audit_content("orphan/.htaccess", ht);
            assert_eq!(
                rep.unsupported, 1,
                "ht={:?} findings={:?}",
                ht, rep.findings
            );
            assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
            assert!(rep.findings[0].message.contains("Orphaned"));
        }

        // 6. Nested <If> isolation: outer <Else> still matches outer </If>, while inner <Else> stays scoped
        let ht = concat!(
            "<If \"%{REQUEST_URI} == '/outer'\">\n",
            "  <If \"%{REQUEST_METHOD} == 'POST'\">\n",
            "    Header set X-Inner 1\n",
            "  </If>\n",
            "  <Else>\n",
            "    Header set X-Inner 0\n",
            "  </Else>\n",
            "</If>\n",
            "<Else>\n",
            "  Header set X-Outer 0\n",
            "</Else>\n"
        );
        let rep = audit_content("nested-if/.htaccess", ht);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 0, "findings: {:?}", rep.findings);

        // 7. Unsupported container (<Directory>) reports LHT-CONT-001 only, never LHT-STRUCT-001
        let rep = audit_content("cont/.htaccess", "<Directory /var/www>\n</Directory>\n");
        assert!(rep.findings.iter().all(|f| f.rule_id == "LHT-CONT-001"));
        assert!(!rep.findings.iter().any(|f| f.rule_id == "LHT-STRUCT-001"));

        // 8. Depth > MAX_CONTAINER_DEPTH (16) reports LHT-STRUCT-001
        let mut deep = String::new();
        for _ in 0..17 {
            deep.push_str("<IfModule mod_rewrite.c>\n");
        }
        for _ in 0..17 {
            deep.push_str("</IfModule>\n");
        }
        let rep = audit_content("deep/.htaccess", &deep);
        assert_eq!(rep.unsupported, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.findings[0].rule_id, "LHT-STRUCT-001");
        assert!(rep.findings[0].message.contains("nesting depth"));
    }

    #[test]
    fn validates_config_values_aligned_with_c_parser_and_executors() {
        // BotChallengeTTL: 60..=2592000 clean; 0..60 partial (clamped); negative/non-int/>2592000 unsupported
        for ok in ["BotChallengeTTL 60\n", "BotChallengeTTL 2592000\n"] {
            let rep = audit_content("ttl/.htaccess", ok);
            assert_eq!(rep.supported, 1);
            assert_eq!(rep.partial, 0);
            assert_eq!(rep.unsupported, 0);
        }
        for warn in ["BotChallengeTTL 0\n", "BotChallengeTTL 30\n"] {
            let rep = audit_content("ttl/.htaccess", warn);
            assert_eq!(rep.partial, 1);
            assert_eq!(rep.unsupported, 0);
            assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
        }
        for err in [
            "BotChallengeTTL\n",
            "BotChallengeTTL -1\n",
            "BotChallengeTTL abc\n",
            "BotChallengeTTL 2592001\n",
        ] {
            let rep = audit_content("ttl/.htaccess", err);
            assert_eq!(rep.unsupported, 1, "err={:?} rep={:?}", err, rep);
            assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
        }

        // BotChallengeDifficulty: 8..=24 clean; 0..8 or >24 partial (clamped); negative/non-int unsupported
        for ok in ["BotChallengeDifficulty 8\n", "BotChallengeDifficulty 24\n"] {
            let rep = audit_content("diff/.htaccess", ok);
            assert_eq!(rep.supported, 1);
            assert_eq!(rep.partial, 0);
            assert_eq!(rep.unsupported, 0);
        }
        for warn in [
            "BotChallengeDifficulty 0\n",
            "BotChallengeDifficulty 4\n",
            "BotChallengeDifficulty 30\n",
        ] {
            let rep = audit_content("diff/.htaccess", warn);
            assert_eq!(rep.partial, 1);
            assert_eq!(rep.unsupported, 0);
            assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
        }
        for err in [
            "BotChallengeDifficulty\n",
            "BotChallengeDifficulty -3\n",
            "BotChallengeDifficulty hard\n",
        ] {
            let rep = audit_content("diff/.htaccess", err);
            assert_eq!(rep.unsupported, 1);
            assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
        }

        // RateLimit: valid forms (including 's'/'S' suffix and explicit burst=0)
        for ok in [
            "RateLimit 60/60s\n",
            "RateLimit 100/60 burst=0 action=deny\n",
            "RateLimit 100/60 burst=20 action=challenge\n",
            "RateLimit 10/10S action=ban\n",
        ] {
            let rep = audit_content("rl/.htaccess", ok);
            assert_eq!(rep.supported, 1, "ok={:?} rep={:?}", ok, rep);
            assert_eq!(rep.partial, 0);
            assert_eq!(rep.unsupported, 0);
        }
        // RateLimit silent no-op (missing spec or '/') -> Unsupported
        for err in ["RateLimit\n", "RateLimit 60\n"] {
            let rep = audit_content("rl/.htaccess", err);
            assert_eq!(rep.unsupported, 1);
            assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
        }
        // RateLimit fallback/clamped options -> Partial
        for warn in [
            "RateLimit 0/60s\n",
            "RateLimit 60/0s\n",
            "RateLimit 60/60m\n",
            "RateLimit 60/60s burst=-1\n",
            "RateLimit 60/60s action=drop\n",
            "RateLimit 60/60s unknown=1\n",
            "RateLimit 2000000/90000s burst=2000000\n",
        ] {
            let rep = audit_content("rl/.htaccess", warn);
            assert!(rep.partial >= 1, "warn={:?} rep={:?}", warn, rep);
            assert_eq!(rep.unsupported, 0, "warn={:?} rep={:?}", warn, rep);
            assert!(rep.findings.iter().all(|f| f.rule_id == "LHT-CFG-001"));
        }

        // AuthUserFile missing argument -> Unsupported LHT-CFG-001
        let rep = audit_content("auth/.htaccess", "AuthUserFile\n");
        assert_eq!(rep.unsupported, 1);
        assert_eq!(rep.findings[0].rule_id, "LHT-CFG-001");
    }

    #[test]
    fn emits_security_advisories_without_failing_strict_and_populates_sarif() {
        let ht = concat!(
            "Options +Indexes\n",
            "Options All\n",
            "Options All -Indexes\n",
            "Options +Indexes None\n",
            "AuthUserFile .htpasswd\n",
            "AuthUserFile /var/www/html/.htpasswd\n",
            "AuthUserFile /etc/litehttpd/../var/www/.htpasswd\n",
            "AuthUserFile /home/site/public_html/.htpasswd\n",
            "AuthUserFile /etc/litehttpd/.htpasswd\n"
        );
        let rep = audit_content("sec/.htaccess", ht);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 6, "findings: {:?}", rep.findings);
        assert_eq!(rep.supported, 3, "findings: {:?}", rep.findings);
        assert!(rep.findings.iter().all(|f| f.rule_id == "LHT-SEC-001"));

        // LHT-SEC-001 is Partial only -> --strict must NOT fail
        let json = format_json(std::slice::from_ref(&rep), true);
        assert!(json.contains("\"strict_failed\":false"));

        // Combined SARIF check with all 3 v2.9.0 rules
        let combined = audit_content(
            "all/.htaccess",
            "<IfModule mod_rewrite.c>\nBotChallengeTTL 9999999\nOptions +Indexes\n",
        );
        let sarif = format_sarif(&[combined]);
        assert!(sarif.contains("\"id\":\"LHT-STRUCT-001\""));
        assert!(sarif.contains("\"id\":\"LHT-CFG-001\""));
        assert!(sarif.contains("\"id\":\"LHT-SEC-001\""));
        assert!(sarif.contains("Unbalanced, mismatched, or orphaned Apache container block"));
        assert!(
            sarif.contains("Invalid or runtime-clamped LiteHTTPD configuration directive value")
        );
        assert!(sarif.contains("Security hardening advisory in .htaccess configuration"));
    }

    #[test]
    fn supports_v3_apache_conformance_directives_and_explain_subcommand() {
        let ht = concat!(
            "AuthType Basic\n",
            "AuthName \"Staff\"\n",
            "AuthUserFile /etc/litehttpd/.htpasswd\n",
            "AuthGroupFile /etc/litehttpd/.htgroups\n",
            "<RequireAll>\n",
            "  Require group admins editors\n",
            "  Require expr %{REQUEST_METHOD} == 'GET'\n",
            "  Require not expr %{HTTP_USER_AGENT} =~ /BadBot/i\n",
            "  <RequireNone>\n",
            "    Require user banned\n",
            "  </RequireNone>\n",
            "</RequireAll>\n",
            "RedirectPermanent /old /new\n",
            "RedirectTemp /tmp /target\n"
        );
        let rep = audit_content("v3/.htaccess", ht);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 0, "findings: {:?}", rep.findings);
        assert!(rep.supported >= 11);

        // Broken Require expr and missing Require group args fail closed as Unsupported
        let bad = audit_content(
            "v3-bad/.htaccess",
            "Require expr %{REQUEST_METHOD} ==\nRequire not expr\nRequire group\nAuthGroupFile\n",
        );
        assert_eq!(bad.unsupported, 4, "findings: {:?}", bad.findings);
        assert_eq!(bad.findings[0].rule_id, "LHT-EXPR-001");
        assert_eq!(bad.findings[1].rule_id, "LHT-EXPR-001");
        assert_eq!(bad.findings[2].rule_id, "LHT-AUTH-001");
        assert_eq!(bad.findings[3].rule_id, "LHT-CFG-001");

        // AuthGroupFile under webroot triggers LHT-SEC-001 mentioning HTACCESS_VHROOT / LITEHTTPD_AUTH_ALLOWED_DIRS
        let sec = audit_content(
            "v3-sec/.htaccess",
            "AuthGroupFile /var/www/site/.htgroups\n",
        );
        assert_eq!(sec.partial, 1);
        assert_eq!(sec.findings[0].rule_id, "LHT-SEC-001");
        assert!(sec.findings[0]
            .suggestion
            .contains("LITEHTTPD_AUTH_ALLOWED_DIRS"));

        // AllowOverrideList inside .htaccess is server-scope LHT-SCOPE-001
        let aol = audit_content("v3-aol/.htaccess", "AllowOverrideList Header\n");
        assert_eq!(aol.unsupported, 1);
        assert_eq!(aol.findings[0].rule_id, "LHT-SCOPE-001");

        // explain subcommand passthrough preserves arbitrary arguments verbatim
        let args: Vec<String> = vec![
            "explain".to_string(),
            "--root".to_string(),
            "/var/www/site".to_string(),
            "--uri".to_string(),
            "/admin".to_string(),
            "--format".to_string(),
            "json".to_string(),
        ];
        assert_eq!(
            parse_cli_args(&args).unwrap(),
            CliAction::Explain(args[1..].to_vec())
        );
    }
}
