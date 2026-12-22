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
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;

mod ols_config;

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
        "LHT-AI-001" => "Invalid or conflicting AIPolicy configuration in .htaccess",
        "LHT-BOT-001" => {
            "Invalid or incomplete VerifiedBot / AIPolicyVerify configuration in .htaccess"
        }
        "LHT-OLS-001" => "LSAPI persistConn=1 worker starvation risk in multi-worker OLS",
        "LHT-OLS-002" => "External processor backlog exceeds OpenLiteSpeed 100 clamp limit",
        "LHT-OLS-003" => "Missing LiteHTTPD module or virtual host .htaccess override setting",
        "LHT-OLS-004" => "Legacy PHP WebAdmin listening on port 7080 (advisory)",
        "LHT-OLS-005" => {
            "Missing explicit configFile or literal include referenced by OLS configuration"
        }
        "LHT-OLS-006" => "OpenLiteSpeed compression tiering or CPU-cost optimization finding",
        "LHT-WP-001" => "WordPress qsCache=1 enabled without excluding search query (?s=)",
        "LHT-WP-002" => "WordPress wp-content/uploads/ PHP execution guard status",
        "LHT-CACHE-002" => "LiteMage directive caveat or invalid syntax",
        "LHT-DIR-001" => "Unsupported or unknown .htaccess directive",
        "LHT-REWRITE-003" => {
            "RewriteRule [E=Cache-Control:...esi=on...] downgraded to no-cache on open-source OLS"
        }
        "LHT-REWRITE-004" => "Malformed or unclosed RewriteRule [flags] bracket",
        "LHT-EDGE-001" => {
            "Invalid or insecure EdgeApiKey / EdgeApiKeyHeader configuration in .htaccess"
        }
        "LHT-EDGE-002" => "Invalid or insecure EdgeJwtVerify configuration in .htaccess",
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
    let rest = trimmed.strip_prefix('<')?.trim_start();
    let kw_len = keyword.len();
    let prefix = rest.get(..kw_len)?;
    if !prefix.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let after = rest.get(kw_len..)?;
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
    let expr = p
        .get(..end)?
        .trim_end_matches(|c: char| c.is_ascii_whitespace());
    let b = expr.as_bytes();
    if b.len() >= 2 && b[0] == b'"' && b[b.len() - 1] == b'"' {
        expr.get(1..expr.len() - 1)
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
            | "ifversion"
            | "litespeed"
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

fn parse_ifversion_triplet_rs(s: &str) -> Option<(u32, u32, u32)> {
    if s.is_empty() || !s.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let maj = parts[0].parse::<u32>().ok()?;
    let min_v = if parts.len() >= 2 {
        if parts[1].is_empty() || !parts[1].bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts[1].parse::<u32>().ok()?
    } else {
        0
    };
    let pat = if parts.len() == 3 {
        if parts[2].is_empty() || !parts[2].bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts[2].parse::<u32>().ok()?
    } else {
        0
    };
    Some((maj, min_v, pat))
}

/// Evaluate `<IfVersion [[!]op] version>` against emulated Apache 2.4.62.
fn eval_ifversion_tag(trimmed: &str) -> Result<bool, &'static str> {
    let s = trimmed.trim();
    let after_lt = s.strip_prefix('<').ok_or("missing '<'")?.trim_start();
    let prefix = after_lt.get(..9).ok_or("not IfVersion")?;
    if !prefix.eq_ignore_ascii_case("ifversion") {
        return Err("not IfVersion");
    }
    let rest = after_lt.get(9..).ok_or("not IfVersion")?;
    if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() {
        return Err("invalid IfVersion tag");
    }
    let gt_pos = rest.rfind('>').ok_or("missing closing '>'")?;
    let trail = rest[gt_pos + 1..].trim_start();
    if !trail.is_empty() && !trail.starts_with('#') {
        return Err("unexpected tokens after '>'");
    }
    let mut cur = rest[..gt_pos].trim();
    if cur.is_empty() {
        return Err("missing version argument");
    }
    let mut neg = false;
    if let Some(after_bang) = cur.strip_prefix('!') {
        if after_bang.starts_with('=') {
            // handled in operator check below (`!=`)
        } else {
            neg = true;
            cur = after_bang.trim_start();
        }
    }

    #[derive(Clone, Copy)]
    enum Op {
        Eq,
        Lt,
        Le,
        Gt,
        Ge,
        Regex,
    }
    let (mut op, explicit_op, rem) = if let Some(r) = cur.strip_prefix("==") {
        (Op::Eq, true, r)
    } else if let Some(r) = cur.strip_prefix("!=") {
        neg = !neg;
        (Op::Eq, true, r)
    } else if let Some(r) = cur.strip_prefix("<=") {
        (Op::Le, true, r)
    } else if let Some(r) = cur.strip_prefix(">=") {
        (Op::Ge, true, r)
    } else if let Some(r) = cur.strip_prefix('=') {
        (Op::Eq, true, r)
    } else if let Some(r) = cur.strip_prefix('<') {
        (Op::Lt, true, r)
    } else if let Some(r) = cur.strip_prefix('>') {
        (Op::Gt, true, r)
    } else if let Some(r) = cur.strip_prefix('~') {
        (Op::Regex, true, r)
    } else {
        (Op::Eq, false, cur)
    };

    let mut ver = rem.trim();
    if ver.is_empty() {
        return Err("missing version operand");
    }
    if ver.len() >= 2
        && ((ver.starts_with('"') && ver.ends_with('"'))
            || (ver.starts_with('\'') && ver.ends_with('\'')))
    {
        ver = &ver[1..ver.len() - 1];
    }
    if (!explicit_op || matches!(op, Op::Eq))
        && ver.len() >= 2
        && ver.starts_with('/')
        && ver.ends_with('/')
    {
        op = Op::Regex;
    }

    match op {
        Op::Regex => {
            let pat = if ver.len() >= 2 && ver.starts_with('/') && ver.ends_with('/') {
                &ver[1..ver.len() - 1]
            } else {
                ver
            };
            if pat.is_empty() {
                return Err("empty regex in <IfVersion>");
            }
            // Conservative pure-std rule: always audit regex <IfVersion> bodies (including
            // negated regex conditions) so `--strict` never misses unsupported directives.
            Ok(true)
        }
        _ => {
            let target = parse_ifversion_triplet_rs(ver).ok_or("invalid version number")?;
            let srv = (2u32, 4u32, 62u32);
            let active = match op {
                Op::Eq => srv == target,
                Op::Lt => srv < target,
                Op::Le => srv <= target,
                Op::Gt => srv > target,
                Op::Ge => srv >= target,
                Op::Regex => unreachable!(),
            };
            Ok(if neg { !active } else { active })
        }
    }
}

fn is_valid_litespeed_tag_rs(trimmed: &str, expect_close: bool) -> bool {
    let mut s = if expect_close {
        match trimmed.strip_prefix("</") {
            Some(rest) => rest.trim_start(),
            None => return false,
        }
    } else {
        match trimmed.strip_prefix('<') {
            Some(rest) => rest.trim_start(),
            None => return false,
        }
    };
    let prefix = match s.get(..9) {
        Some(p) => p,
        None => return false,
    };
    if !prefix.eq_ignore_ascii_case("litespeed") {
        return false;
    }
    s = match s.get(9..) {
        Some(r) => r.trim_start(),
        None => return false,
    };
    let rest = match s.strip_prefix('>') {
        Some(r) => r.trim_start(),
        None => return false,
    };
    rest.is_empty() || rest.starts_with('#')
}

fn parse_xml_tag_head_rs(trimmed: &str) -> Option<(bool, String)> {
    let after_lt = trimmed.strip_prefix('<')?.trim_start();
    let gt_pos = after_lt.rfind('>')?;
    let inner = after_lt[..gt_pos].trim();
    let is_close = inner.starts_with('/');
    let tag_body = inner.trim_start_matches('/').trim_start();
    let end = tag_body
        .find(|c: char| c.is_ascii_whitespace() || c == '>')
        .unwrap_or(tag_body.len());
    if end == 0 {
        return None;
    }
    Some((is_close, tag_body[..end].to_string()))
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
            | "esirequireresponseheader"
            | "esiincludeallowprefix"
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
            | "botchallengedebugheader"
            | "botchallengeprovider"
            | "altchamaxnumber"
            | "altchattl"
            | "altchainvisible"
    )
}

fn skip_conf_token(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
    if *i >= bytes.len() {
        return;
    }
    if bytes[*i] == b'"' || bytes[*i] == b'\'' {
        let q = bytes[*i];
        *i += 1;
        while *i < bytes.len() {
            if bytes[*i] == b'\\' {
                *i = (*i + 2).min(bytes.len());
                continue;
            }
            if bytes[*i] == q {
                *i += 1;
                break;
            }
            *i += 1;
        }
        return;
    }
    while *i < bytes.len() && !bytes[*i].is_ascii_whitespace() {
        if bytes[*i] == b'\\' {
            *i = (*i + 2).min(bytes.len());
            continue;
        }
        *i += 1;
    }
}

enum RewriteFlags<'a> {
    Absent,
    Valid(&'a str),
    Malformed,
}

fn rw_quote_starts_here(bytes: &[u8], start: usize, pos: usize) -> bool {
    if pos == start {
        return true;
    }
    matches!(bytes[pos - 1], b',' | b' ' | b'\t' | b'=')
}

fn extract_bracket_flags(raw: &str) -> RewriteFlags<'_> {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    skip_conf_token(bytes, &mut i);
    skip_conf_token(bytes, &mut i);
    skip_conf_token(bytes, &mut i);
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return RewriteFlags::Absent;
    }
    if bytes[i] != b'[' {
        return RewriteFlags::Absent;
    }
    let start = i + 1;
    i = start;
    let mut in_q: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if in_q != 0 {
            if b == in_q {
                in_q = 0;
            }
        } else if (b == b'"' || b == b'\'') && rw_quote_starts_here(bytes, start, i) {
            in_q = b;
        } else if b == b']' {
            return RewriteFlags::Valid(&raw[start..i]);
        }
        i += 1;
    }
    RewriteFlags::Malformed
}

fn split_rewrite_flags(flags: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = flags.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_q: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if in_q != 0 {
            if b == in_q {
                in_q = 0;
            }
        } else if (b == b'"' || b == b'\'') && rw_quote_starts_here(bytes, 0, i) {
            in_q = b;
        } else if b == b',' {
            let mut tok = flags[start..i].trim();
            if tok.len() >= 2
                && ((tok.starts_with('"') && tok.ends_with('"'))
                    || (tok.starts_with('\'') && tok.ends_with('\'')))
            {
                tok = &tok[1..tok.len() - 1];
            }
            out.push(tok.to_string());
            start = i + 1;
        }
        i += 1;
    }
    let mut tok = flags[start..].trim();
    if tok.len() >= 2
        && ((tok.starts_with('"') && tok.ends_with('"'))
            || (tok.starts_with('\'') && tok.ends_with('\'')))
    {
        tok = &tok[1..tok.len() - 1];
    }
    if !tok.is_empty() || !out.is_empty() {
        out.push(tok.to_string());
    }
    out
}

fn cache_value_has_esi_on(val: &str) -> bool {
    val.split(',').any(|raw| {
        let token = raw.trim_matches(|c: char| c == ' ' || c == '\t' || c == '"' || c == '\'');
        if let Some((lhs, rhs)) = token.split_once('=') {
            let k = lhs.trim_matches(|c: char| c == ' ' || c == '\t' || c == '"' || c == '\'');
            let v = rhs.trim_matches(|c: char| c == ' ' || c == '\t' || c == '"' || c == '\'');
            k.eq_ignore_ascii_case("esi") && v.eq_ignore_ascii_case("on")
        } else {
            false
        }
    })
}

fn rewrite_flags_has_cache_control_esi_on(flags: &str) -> bool {
    for raw_flag in split_rewrite_flags(flags) {
        let trimmed = raw_flag.trim();
        let spec_raw = if trimmed.len() >= 2 && trimmed.as_bytes()[..2].eq_ignore_ascii_case(b"e=")
        {
            &trimmed[2..]
        } else if trimmed.len() >= 4 && trimmed.as_bytes()[..4].eq_ignore_ascii_case(b"env=") {
            &trimmed[4..]
        } else {
            continue;
        };
        let mut spec = spec_raw.trim();
        if spec.len() >= 2
            && ((spec.starts_with('"') && spec.ends_with('"'))
                || (spec.starts_with('\'') && spec.ends_with('\'')))
        {
            spec = &spec[1..spec.len() - 1];
        }
        if let Some((name, val)) = spec.split_once(':') {
            let name = name.trim();
            if (name.eq_ignore_ascii_case("cache-control")
                || name.eq_ignore_ascii_case("cache-ctrl"))
                && cache_value_has_esi_on(val)
            {
                return true;
            }
        }
    }
    false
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
    inactive_ifver: bool,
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

fn edge_is_valid_header_name(s: &str) -> bool {
    // RFC 9110 §5.6.2 tchar token, bounded to 1..=64 bytes to match C runtime.
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn edge_is_valid_label(s: &str) -> bool {
    // Align with C runtime: 1..=32 printable non-whitespace ASCII, rejecting quotes.
    edge_is_printable_nospace(s, 32) && !s.bytes().any(|b| b == b'"' || b == b'\'')
}

fn edge_is_printable_nospace(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && s.bytes().all(|b| (0x21..0x7f).contains(&b))
}

fn edge_b64url_char_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn edge_path_has_dotdot(p: &str) -> bool {
    p.split('/').any(|seg| seg == "..")
}

fn edge_parse_uint_bound(s: &str, min_v: u64, max_v: u64) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v = s.parse::<u64>().ok()?;
    if (min_v..=max_v).contains(&v) {
        Some(v)
    } else {
        None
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

#[cfg(test)]
fn audit_content(path_display: &str, content: &str) -> FileReport {
    audit_content_with_inherited(path_display, content, 0).0
}

fn audit_content_with_inherited(
    path_display: &str,
    content: &str,
    inherited_ai_bots: usize,
) -> (FileReport, usize) {
    let mut report = FileReport {
        path: path_display.to_string(),
        supported: 0,
        partial: 0,
        unsupported: 0,
        findings: Vec::new(),
    };

    let logical_lines = split_logical_lines(content);
    let mut has_bot_challenge_on = false;
    let mut has_bot_challenge_off = false;
    let mut verifycaptcha_lines: Vec<(usize, String)> = Vec::new();
    let mut ai_cats_set = [false; 3]; // search, ai-train, ai-input
    let mut ai_cat_payment: Option<(usize, String)> = None;
    let mut ai_cat_challenge: Option<(usize, String)> = None;
    let mut ai_signal_on: Option<(usize, String)> = None;
    let mut ai_has_license = false;
    let mut ai_bot_count: usize = 0;
    let mut vb_active = false;
    let mut vb_sub_directives: Vec<(usize, String, String)> = Vec::new();
    let mut container_stack: Vec<ContainerFrame> = Vec::new();
    let mut top_last_sibling = SiblingKind::Other;

    for l in &logical_lines {
        let trimmed = l.text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens = tokenize_line(trimmed);
        if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("BotChallenge") {
            if tokens[1].eq_ignore_ascii_case("On") {
                has_bot_challenge_on = true;
                has_bot_challenge_off = false;
            } else if tokens[1].eq_ignore_ascii_case("Off") {
                has_bot_challenge_off = true;
                has_bot_challenge_on = false;
            }
        }
    }

    for l in logical_lines {
        let trimmed = l.text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if container_stack.iter().any(|f| f.inactive_ifver) {
            if let Some((is_close, tag_name)) = parse_xml_tag_head_rs(trimmed) {
                if tag_name.eq_ignore_ascii_case("ifversion") {
                    if is_close {
                        if let Some(popped) = container_stack.pop() {
                            if !popped.had_error && !popped.skipped {
                                report.supported += 1;
                            }
                        }
                    } else if container_stack.len() < MAX_CONTAINER_DEPTH {
                        container_stack.push(ContainerFrame {
                            tag_lower: "ifversion".to_string(),
                            tag_display: tag_name,
                            open_line: l.line_no,
                            last_sibling: SiblingKind::Other,
                            orphaned: false,
                            had_error: false,
                            skipped: false,
                            inactive_ifver: true,
                        });
                        report.supported += 1;
                    }
                }
            }
            continue;
        }

        // Container tags: <Tag ...> or </Tag>
        if trimmed.starts_with('<') {
            let (is_close, tag_name) = parse_xml_tag_head_rs(trimmed).unwrap_or_else(|| {
                let inner = trimmed.trim_start_matches('<').trim_end_matches('>').trim();
                let ic = inner.starts_with('/');
                let tb = inner.trim_start_matches('/').trim();
                (ic, tb.split_whitespace().next().unwrap_or("").to_string())
            });
            let tag_lower = tag_name.to_ascii_lowercase();

            if is_supported_container(&tag_lower) {
                if is_close {
                    if tag_lower == "litespeed" && !is_valid_litespeed_tag_rs(trimmed, true) {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-CONT-002",
                            directive: format!("</{}>", tag_name),
                            raw: trimmed.to_string(),
                            message: "Malformed closing </LiteSpeed> container tag (runtime skips malformed tag)."
                                .to_string(),
                            suggestion: "Use argument-free </LiteSpeed>."
                                .to_string(),
                        });
                        continue;
                    }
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
                            if !matched.orphaned
                                && !matched.skipped
                                && !matched.inactive_ifver
                                && matched.tag_lower != "ifversion"
                                && matched.tag_lower != "litespeed"
                            {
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
                    let mut inactive_ifver = false;
                    if !parent_skipped
                        && tag_lower == "litespeed"
                        && !is_valid_litespeed_tag_rs(trimmed, false)
                    {
                        had_error = true;
                        skipped = true;
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            rule_id: "LHT-CONT-002",
                            directive: format!("<{}>", tag_name),
                            raw: trimmed.to_string(),
                            message: "Invalid <LiteSpeed> tag arguments; LiteHTTPD only accepts argument-free <LiteSpeed> and skips this block.".to_string(),
                            suggestion: "Use argument-free '<LiteSpeed>' ... '</LiteSpeed>'.".to_string(),
                        });
                    }
                    if !parent_skipped && tag_lower == "ifversion" {
                        match eval_ifversion_tag(trimmed) {
                            Ok(active) => {
                                inactive_ifver = !active;
                            }
                            Err(reason) => {
                                had_error = true;
                                skipped = true;
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-CONT-002",
                                    directive: format!("<{}>", tag_name),
                                    raw: trimmed.to_string(),
                                    message: format!(
                                        "Invalid <{}> condition ({}); LiteHTTPD skips this block.",
                                        tag_name, reason
                                    ),
                                    suggestion:
                                        "Use valid Apache mod_version syntax, e.g. <IfVersion >= 2.4> or <IfVersion < 2.4>."
                                            .to_string(),
                                });
                            }
                        }
                    }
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
                        inactive_ifver,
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
            } else if tag_lower == "ifdefine" {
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
            "rewriterule" => match extract_bracket_flags(trimmed) {
                RewriteFlags::Malformed => {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-REWRITE-004",
                        directive: "RewriteRule [flags]".to_string(),
                        raw: trimmed.to_string(),
                        message: "Malformed or unclosed RewriteRule [flags] bracket (rejected fail-closed at runtime).".to_string(),
                        suggestion: "Close matching quotes and trailing ']' in RewriteRule flags."
                            .to_string(),
                    });
                }
                RewriteFlags::Absent => {
                    report.supported += 1;
                }
                RewriteFlags::Valid(flags) => {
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
                    } else if split_rewrite_flags(flags)
                        .iter()
                        .any(|f| f.eq_ignore_ascii_case("P") || f.eq_ignore_ascii_case("proxy"))
                    {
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
                    } else if rewrite_flags_has_cache_control_esi_on(flags) {
                        report.partial += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Partial,
                            rule_id: "LHT-REWRITE-003",
                            directive: "RewriteRule [E=Cache-Control:...esi=on...]".to_string(),
                            raw: trimmed.to_string(),
                            message:
                                "Open-source OLS mod_cache ignores esi=on; LiteHTTPD downgrades esi=on responses to no-cache to prevent cross-user bleed."
                                    .to_string(),
                            suggestion:
                                "Use EsiEnable On for dynamic fragments without public LSCache, or omit esi=on on public-cached pages."
                                    .to_string(),
                        });
                    } else {
                        report.supported += 1;
                        if flags_lower.contains("e=verifycaptcha") {
                            verifycaptcha_lines.push((l.line_no, trimmed.to_string()));
                        }
                    }
                }
            },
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
            "header" | "requestheader" => {
                let mut has_early = false;
                let mut has_expr = false;
                let mut idx = 1usize;
                if name_lower == "header" {
                    if let Some(tok) = tokens.get(idx) {
                        if tok.eq_ignore_ascii_case("always")
                            || tok.eq_ignore_ascii_case("onsuccess")
                        {
                            idx += 1;
                        }
                    }
                }
                let action_lower = tokens
                    .get(idx)
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                let cond_start = match action_lower.as_str() {
                    "unset" => idx + 2,
                    "edit" | "edit*" => idx + 4,
                    _ => idx + 3,
                };
                for (pos, t) in tokens.iter().enumerate().skip(1) {
                    if t.starts_with('#') {
                        break;
                    }
                    if t.eq_ignore_ascii_case("early") {
                        has_early = true;
                        break;
                    }
                    if pos >= cond_start
                        && t.len() >= 5
                        && t.as_bytes()[..5].eq_ignore_ascii_case(b"expr=")
                    {
                        has_expr = true;
                        break;
                    }
                }
                if has_early {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-HDR-001",
                        directive: format!("{} early", name),
                        raw: trimmed.to_string(),
                        message: format!(
                            "'early' condition on {} is not supported by LiteHTTPD.",
                            name
                        ),
                        suggestion:
                            "Use 'Header always set ...' or 'Header set ...' without 'early'."
                                .to_string(),
                    });
                } else if has_expr {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-HDR-001",
                        directive: format!("{} expr=", name),
                        raw: trimmed.to_string(),
                        message: format!(
                            "'expr=' condition on {} is not supported by LiteHTTPD and is rejected by the runtime parser.",
                            name
                        ),
                        suggestion:
                            "Wrap the directive in '<If \"...\">' or use 'SetEnvIf' with 'env=VAR'."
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
                        "Move to OLS vhost/server ModSecurity rules using ctl:ruleRemoveTargetById=<single-id>;<target> or ctl:ruleRemoveTargetByTag=<tag>;<target> (ModSecurity 3.0.18+)."
                            .to_string(),
                });
            }
            "cachelookup" | "cacheengine" => {
                let eff_args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
                let valid = if name_lower == "cachelookup" {
                    (eff_args.len() == 1
                        && (eff_args[0].eq_ignore_ascii_case("on")
                            || eff_args[0].eq_ignore_ascii_case("off")))
                        || (eff_args.len() == 2
                            && (eff_args[0].eq_ignore_ascii_case("public")
                                || eff_args[0].eq_ignore_ascii_case("private"))
                            && (eff_args[1].eq_ignore_ascii_case("on")
                                || eff_args[1].eq_ignore_ascii_case("off")))
                } else {
                    eff_args.len() == 1
                        && (eff_args[0].eq_ignore_ascii_case("on")
                            || eff_args[0].eq_ignore_ascii_case("off"))
                };
                if valid {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CACHE-001",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: format!("Invalid {} arguments", name),
                        suggestion:
                            "Use 'CacheLookup [public|private] on|off' or 'CacheEngine on|off'."
                                .to_string(),
                    });
                }
            }
            "litemage" => {
                let eff_args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
                if eff_args.len() == 1 && eff_args[0].eq_ignore_ascii_case("off") {
                    report.supported += 1;
                } else if eff_args.len() == 1 && eff_args[0].eq_ignore_ascii_case("on") {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
                        rule_id: "LHT-CACHE-002",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: "LiteMage directive is accepted safely, but server-side LiteMage ESI hole-punching requires LSWS Enterprise.".to_string(),
                        suggestion: "OpenLiteSpeed safely ignores LiteMage on; full LiteMage caching requires LSWS Enterprise.".to_string(),
                    });
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CACHE-002",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: "Invalid LiteMage syntax (expected 'LiteMage on|off')".to_string(),
                        suggestion: "Use 'LiteMage on' or 'LiteMage off'.".to_string(),
                    });
                }
            }
            "cachekeymodify" => {
                let eff_args: Vec<&str> = tokens.iter().skip(1).map(String::as_str).collect();
                let valid = !eff_args.is_empty()
                    && eff_args.iter().all(|tok| {
                        let b = tok.as_bytes();
                        !tok.starts_with('#')
                            && b.len() >= 5
                            && (b[0] == b'-' || b[0] == b'+')
                            && b[1..4].eq_ignore_ascii_case(b"qs:")
                    });
                if valid {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CACHE-001",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message:
                            "Invalid CacheKeyModify syntax (expected -qs:<param> or +qs:<param>)"
                                .to_string(),
                        suggestion: "Use e.g. 'CacheKeyModify -qs:fbclid'.".to_string(),
                    });
                }
            }
            "lscache" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    rule_id: "LHT-CACHE-001",
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!("LSWS-specific cache directive '{}' is not supported", name),
                    suggestion:
                        "Use CacheLookup on|off or CacheEnable / CacheDisable / CacheMaxExpire / CacheDefaultExpire directives."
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
            "aipolicy" | "aipolicysignal" | "aipolicylicense" | "aipolicyexempt"
            | "aipolicybot" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                let in_runtime_container = container_stack.iter().any(|f| {
                    f.tag_lower != "ifmodule"
                        && f.tag_lower != "ifversion"
                        && f.tag_lower != "litespeed"
                });
                if in_runtime_container {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-AI-001",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "'{}' is permitted only at directory top-level (or inside <IfModule>), not inside runtime containers.",
                            name
                        ),
                        suggestion:
                            "Move AIPolicy* directives to the top level of .htaccess (use AI_BOT_CATEGORY / AI_BOT_NAME / AI_POLICY_ACTION inside <If> or Require expr)."
                                .to_string(),
                    });
                } else {
                    match name_lower.as_str() {
                        "aipolicy" => {
                            if eff_tokens.is_empty() {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-AI-001",
                                    directive: "AIPolicy".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "AIPolicy requires 'Off' or one or more '<category>=<action>' pairs.".to_string(),
                                    suggestion: "Use 'AIPolicy search=allow ai-train=payment ai-input=challenge' or 'AIPolicy Off'.".to_string(),
                                });
                            } else if eff_tokens.len() == 1
                                && eff_tokens[0].eq_ignore_ascii_case("Off")
                            {
                                ai_cats_set = [false; 3];
                                ai_cat_payment = None;
                                ai_cat_challenge = None;
                                report.supported += 1;
                            } else {
                                let mut bad = false;
                                let mut local_cats = ai_cats_set;
                                let mut local_pay = ai_cat_payment.clone();
                                let mut local_chal = ai_cat_challenge.clone();
                                for kv in &eff_tokens {
                                    let Some((k, v)) = kv.split_once('=') else {
                                        bad = true;
                                        break;
                                    };
                                    let cat_idx = if k.eq_ignore_ascii_case("search") {
                                        0usize
                                    } else if k.eq_ignore_ascii_case("ai-train") {
                                        1usize
                                    } else if k.eq_ignore_ascii_case("ai-input") {
                                        2usize
                                    } else {
                                        bad = true;
                                        break;
                                    };
                                    let act_lower = v.to_ascii_lowercase();
                                    match act_lower.as_str() {
                                        "allow" | "deny" => {
                                            local_cats[cat_idx] = true;
                                        }
                                        "payment" => {
                                            local_cats[cat_idx] = true;
                                            local_pay = Some((l.line_no, trimmed.to_string()));
                                        }
                                        "challenge" => {
                                            local_cats[cat_idx] = true;
                                            local_chal = Some((l.line_no, trimmed.to_string()));
                                        }
                                        _ => {
                                            bad = true;
                                            break;
                                        }
                                    }
                                }
                                if bad {
                                    report.unsupported += 1;
                                    report.findings.push(Finding {
                                        line: l.line_no,
                                        status: FindingStatus::Unsupported,
                                        rule_id: "LHT-AI-001",
                                        directive: "AIPolicy".to_string(),
                                        raw: trimmed.to_string(),
                                        message: "Invalid AIPolicy token (categories: search, ai-train, ai-input; actions: allow, deny, challenge, payment; or standalone Off).".to_string(),
                                        suggestion: "Example: 'AIPolicy search=allow ai-train=deny ai-input=challenge'.".to_string(),
                                    });
                                } else {
                                    ai_cats_set = local_cats;
                                    ai_cat_payment = local_pay;
                                    ai_cat_challenge = local_chal;
                                    report.supported += 1;
                                }
                            }
                        }
                        "aipolicysignal" => {
                            if eff_tokens.len() == 1
                                && (eff_tokens[0].eq_ignore_ascii_case("On")
                                    || eff_tokens[0].eq_ignore_ascii_case("Off"))
                            {
                                if eff_tokens[0].eq_ignore_ascii_case("On") {
                                    ai_signal_on = Some((l.line_no, trimmed.to_string()));
                                } else {
                                    ai_signal_on = None;
                                }
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-AI-001",
                                    directive: "AIPolicySignal".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "AIPolicySignal requires exactly 'On' or 'Off'."
                                        .to_string(),
                                    suggestion: "Use 'AIPolicySignal On' or 'AIPolicySignal Off'."
                                        .to_string(),
                                });
                            }
                        }
                        "aipolicylicense" => {
                            if eff_tokens.len() == 1 && eff_tokens[0].eq_ignore_ascii_case("Off") {
                                ai_has_license = false;
                                report.supported += 1;
                            } else if eff_tokens.len() == 1
                                && litehttpd_core::aipolicy::validate_license_url(eff_tokens[0])
                            {
                                ai_has_license = true;
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-AI-001",
                                    directive: "AIPolicyLicense".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "Invalid AIPolicyLicense URL (must be 'Off', a safe root-relative '/...' path without '//' or '..', or 'http(s)://<host>...').".to_string(),
                                    suggestion: "Use 'AIPolicyLicense /licenses/rsl.xml' or 'AIPolicyLicense https://example.com/rsl.xml'.".to_string(),
                                });
                            }
                        }
                        "aipolicyexempt" => {
                            if eff_tokens.len() == 1
                                && !eff_tokens[0].is_empty()
                                && eff_tokens[0].len() <= 512
                            {
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-AI-001",
                                    directive: "AIPolicyExempt".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "AIPolicyExempt requires a single PCRE2 regex pattern (1..=512 bytes).".to_string(),
                                    suggestion: "Use e.g. 'AIPolicyExempt \"^PartnerBot/1\\.0\"'.".to_string(),
                                });
                            }
                        }
                        "aipolicybot" => {
                            let valid_cat = eff_tokens.first().map(|c| {
                                c.eq_ignore_ascii_case("none")
                                    || c.eq_ignore_ascii_case("search")
                                    || c.eq_ignore_ascii_case("ai-train")
                                    || c.eq_ignore_ascii_case("ai-input")
                            });
                            let valid_tok = eff_tokens.get(1).map(|t| {
                                !t.is_empty()
                                    && t.len() <= 63
                                    && t.bytes().all(|b| (0x21..0x7f).contains(&b))
                            });
                            if eff_tokens.len() == 2
                                && valid_cat == Some(true)
                                && valid_tok == Some(true)
                            {
                                ai_bot_count += 1;
                                let total_ai_bots = inherited_ai_bots.saturating_add(ai_bot_count);
                                if total_ai_bots > 1024 {
                                    report.unsupported += 1;
                                    report.findings.push(Finding {
                                        line: l.line_no,
                                        status: FindingStatus::Unsupported,
                                        rule_id: "LHT-AI-001",
                                        directive: "AIPolicyBot".to_string(),
                                        raw: trimmed.to_string(),
                                        message: format!(
                                            "Effective AIPolicyBot rule count ({total_ai_bots} = {inherited_ai_bots} inherited + {ai_bot_count} local) exceeds limit (1024); LiteHTTPD fails closed (HTTP 500) rather than silently dropping rules."
                                        ),
                                        suggestion: "Consolidate custom User-Agent rules to <= 1024 entries across the directory chain.".to_string(),
                                    });
                                } else {
                                    report.supported += 1;
                                }
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-AI-001",
                                    directive: "AIPolicyBot".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "AIPolicyBot requires '<none|search|ai-train|ai-input> <ua-substring>'.".to_string(),
                                    suggestion: "Use e.g. 'AIPolicyBot ai-train MyResearchCrawler'.".to_string(),
                                });
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
            "botchallengepreset" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                if eff_tokens.len() == 1
                    && (eff_tokens[0].eq_ignore_ascii_case("wp-login")
                        || eff_tokens[0].eq_ignore_ascii_case("ai-bots")
                        || eff_tokens[0].eq_ignore_ascii_case("wp-dynamic"))
                {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-CFG-001",
                        directive: "BotChallengePreset".to_string(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "Invalid BotChallengePreset '{}'; expected wp-login, ai-bots, or wp-dynamic.",
                            eff_tokens.first().copied().unwrap_or("")
                        ),
                        suggestion:
                            "Use 'BotChallengePreset wp-login', 'ai-bots', or 'wp-dynamic'."
                                .to_string(),
                    });
                }
            }
            "edgeapikey" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                let mut err_msg: Option<String> = None;
                if eff_tokens.is_empty() {
                    err_msg = Some(
                        "EdgeApiKey requires 'Off' or 'sha256:<64hex> [label=<id>] [rate=<N>/<W>s]'."
                            .to_string(),
                    );
                } else if eff_tokens[0].eq_ignore_ascii_case("off") {
                    if eff_tokens.len() != 1 {
                        err_msg =
                            Some("EdgeApiKey Off must not include extra arguments.".to_string());
                    }
                } else {
                    let spec = eff_tokens[0];
                    let hex_ok = spec.is_ascii()
                        && spec.len() == 71
                        && spec.as_bytes()[..7].eq_ignore_ascii_case(b"sha256:")
                        && spec.as_bytes()[7..].iter().all(|b| b.is_ascii_hexdigit());
                    if !hex_ok {
                        err_msg = Some(
                            "EdgeApiKey forbids plaintext keys and requires 'sha256:<64hex>'."
                                .to_string(),
                        );
                    } else {
                        let mut seen_label = false;
                        let mut seen_rate = false;
                        for opt in &eff_tokens[1..] {
                            if let Some(lbl) = opt.strip_prefix("label=") {
                                if seen_label || !edge_is_valid_label(lbl) {
                                    err_msg = Some(format!(
                                        "Invalid or duplicate EdgeApiKey label '{}' (expected 1..=32 printable non-space ASCII without quotes).",
                                        lbl
                                    ));
                                    break;
                                }
                                seen_label = true;
                            } else if let Some(rs) = opt.strip_prefix("rate=") {
                                if seen_rate {
                                    err_msg =
                                        Some("Duplicate EdgeApiKey rate= option.".to_string());
                                    break;
                                }
                                let rate_ok = rs
                                    .strip_suffix('s')
                                    .or_else(|| rs.strip_suffix('S'))
                                    .and_then(|body| body.split_once('/'))
                                    .map(|(n_s, w_s)| {
                                        edge_parse_uint_bound(n_s, 1, 1_000_000).is_some()
                                            && edge_parse_uint_bound(w_s, 1, 86_400).is_some()
                                    })
                                    .unwrap_or(false);
                                if !rate_ok {
                                    err_msg = Some(format!(
                                        "Invalid EdgeApiKey rate='{}' (expected <1..1000000>/<1..86400>s).",
                                        rs
                                    ));
                                    break;
                                }
                                seen_rate = true;
                            } else {
                                err_msg = Some(format!(
                                    "Unrecognized EdgeApiKey option '{}' (allowed: label=, rate=).",
                                    opt
                                ));
                                break;
                            }
                        }
                    }
                }
                if let Some(msg) = err_msg {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-EDGE-001",
                        directive: "EdgeApiKey".to_string(),
                        raw: trimmed.to_string(),
                        message: msg,
                        suggestion:
                            "Use 'EdgeApiKey Off' or 'EdgeApiKey sha256:<64hex> [label=<id>] [rate=<N>/<W>s]' (never commit plaintext keys)."
                                .to_string(),
                    });
                } else {
                    report.supported += 1;
                }
            }
            "edgeapikeyheader" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                let valid = eff_tokens.len() == 1
                    && (eff_tokens[0].eq_ignore_ascii_case("default")
                        || edge_is_valid_header_name(eff_tokens[0]));
                if valid {
                    report.supported += 1;
                } else {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-EDGE-001",
                        directive: "EdgeApiKeyHeader".to_string(),
                        raw: trimmed.to_string(),
                        message: "Invalid EdgeApiKeyHeader value (expected 'default' or RFC 9110 HTTP header token, 1..=64 chars).".to_string(),
                        suggestion: "Use 'EdgeApiKeyHeader X-API-Key' or 'EdgeApiKeyHeader default'.".to_string(),
                    });
                }
            }
            "edgejwtverify" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                let mut err_msg: Option<String> = None;
                if eff_tokens.is_empty() {
                    err_msg = Some(
                        "EdgeJwtVerify requires 'Off', 'eddsa:pub:<43-b64url>', or 'hs256:file:<abs-path>'."
                            .to_string(),
                    );
                } else if eff_tokens[0].eq_ignore_ascii_case("off") {
                    if eff_tokens.len() != 1 {
                        err_msg =
                            Some("EdgeJwtVerify Off must not include extra arguments.".to_string());
                    }
                } else {
                    let spec = eff_tokens[0];
                    if let Some(pk) = spec.strip_prefix("eddsa:pub:") {
                        let bytes = pk.as_bytes();
                        let pk_ok = bytes.len() == 43
                            && bytes.iter().enumerate().all(|(idx, &b)| {
                                edge_b64url_char_val(b)
                                    .map(|v| idx != 42 || (v & 0x03) == 0)
                                    .unwrap_or(false)
                            });
                        if !pk_ok {
                            err_msg = Some(
                                "Invalid EdgeJwtVerify eddsa:pub key (expected 43-char unpadded canonical base64url Ed25519 public key)."
                                    .to_string(),
                            );
                        }
                    } else if let Some(fpath) = spec.strip_prefix("hs256:file:") {
                        if fpath.len() < 2
                            || !fpath.starts_with('/')
                            || !edge_is_printable_nospace(fpath, 511)
                            || edge_path_has_dotdot(fpath)
                            || is_webroot_auth_path(fpath)
                        {
                            err_msg = Some(format!(
                                "Invalid EdgeJwtVerify hs256:file path '{}' (must be an absolute path outside webroot with no '..' segments).",
                                fpath
                            ));
                        }
                    } else {
                        err_msg = Some(
                            "EdgeJwtVerify forbids inline symmetric secrets; use 'eddsa:pub:<43-b64url>' or 'hs256:file:<abs-path>'."
                                .to_string(),
                        );
                    }

                    if err_msg.is_none() {
                        let mut seen_iss = false;
                        let mut seen_aud = false;
                        let mut seen_leeway = false;
                        let mut seen_hdr = false;
                        for opt in &eff_tokens[1..] {
                            if let Some(iss) = opt.strip_prefix("iss=") {
                                if seen_iss || !edge_is_printable_nospace(iss, 256) {
                                    err_msg = Some(
                                        "Invalid or duplicate EdgeJwtVerify iss= option (1..=256 printable non-space ASCII)."
                                            .to_string(),
                                    );
                                    break;
                                }
                                seen_iss = true;
                            } else if let Some(aud) = opt.strip_prefix("aud=") {
                                if seen_aud || !edge_is_printable_nospace(aud, 256) {
                                    err_msg = Some(
                                        "Invalid or duplicate EdgeJwtVerify aud= option (1..=256 printable non-space ASCII)."
                                            .to_string(),
                                    );
                                    break;
                                }
                                seen_aud = true;
                            } else if let Some(lw) = opt.strip_prefix("leeway=") {
                                if seen_leeway || edge_parse_uint_bound(lw, 0, 300).is_none() {
                                    err_msg = Some(
                                        "Invalid or duplicate EdgeJwtVerify leeway= option (expected integer 0..=300)."
                                            .to_string(),
                                    );
                                    break;
                                }
                                seen_leeway = true;
                            } else if let Some(hdr) = opt.strip_prefix("header=") {
                                if seen_hdr || !edge_is_valid_header_name(hdr) {
                                    err_msg = Some(
                                        "Invalid or duplicate EdgeJwtVerify header= option (expected RFC 9110 HTTP header token, 1..=64 chars)."
                                            .to_string(),
                                    );
                                    break;
                                }
                                seen_hdr = true;
                            } else {
                                err_msg = Some(format!(
                                    "Unrecognized EdgeJwtVerify option '{}' (allowed: iss=, aud=, leeway=, header=).",
                                    opt
                                ));
                                break;
                            }
                        }
                    }
                }
                if let Some(msg) = err_msg {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-EDGE-002",
                        directive: "EdgeJwtVerify".to_string(),
                        raw: trimmed.to_string(),
                        message: msg,
                        suggestion:
                            "Use 'EdgeJwtVerify eddsa:pub:<43-b64url>' or 'EdgeJwtVerify hs256:file:/etc/litehttpd/<secret>' (outside webroot, mode 0600/0640)."
                                .to_string(),
                    });
                } else {
                    report.supported += 1;
                }
            }
            "verifiedbot"
            | "verifiedbotnoncereplay"
            | "verifiedbotmaxwindow"
            | "verifiedbotsigpolicy"
            | "aipolicyverify" => {
                let eff_tokens: Vec<&str> = tokens
                    .iter()
                    .skip(1)
                    .map(String::as_str)
                    .take_while(|t| !t.starts_with('#'))
                    .collect();
                let in_runtime_container = container_stack.iter().any(|f| {
                    f.tag_lower != "ifmodule"
                        && f.tag_lower != "ifversion"
                        && f.tag_lower != "litespeed"
                });
                if in_runtime_container {
                    report.unsupported += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        rule_id: "LHT-BOT-001",
                        directive: name.clone(),
                        raw: trimmed.to_string(),
                        message: format!(
                            "'{}' is permitted only at directory top-level (or inside <IfModule>), not inside runtime containers.",
                            name
                        ),
                        suggestion:
                            "Move VerifiedBot* / AIPolicyVerify to the top level of .htaccess (consume VERIFIED_BOT / BOT_SCORE inside <If> or Require expr)."
                                .to_string(),
                    });
                } else {
                    match name_lower.as_str() {
                        "verifiedbot" => {
                            if eff_tokens.len() == 1
                                && (eff_tokens[0].eq_ignore_ascii_case("On")
                                    || eff_tokens[0].eq_ignore_ascii_case("Off"))
                            {
                                vb_active = eff_tokens[0].eq_ignore_ascii_case("On");
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-BOT-001",
                                    directive: "VerifiedBot".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "VerifiedBot requires exactly 'On' or 'Off'."
                                        .to_string(),
                                    suggestion: "Use 'VerifiedBot On' or 'VerifiedBot Off'."
                                        .to_string(),
                                });
                            }
                        }
                        "verifiedbotnoncereplay" => {
                            if eff_tokens.len() == 1
                                && (eff_tokens[0].eq_ignore_ascii_case("On")
                                    || eff_tokens[0].eq_ignore_ascii_case("Off"))
                            {
                                if eff_tokens[0].eq_ignore_ascii_case("On") {
                                    vb_sub_directives.push((
                                        l.line_no,
                                        "VerifiedBotNonceReplay".to_string(),
                                        trimmed.to_string(),
                                    ));
                                }
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-BOT-001",
                                    directive: "VerifiedBotNonceReplay".to_string(),
                                    raw: trimmed.to_string(),
                                    message:
                                        "VerifiedBotNonceReplay requires exactly 'On' or 'Off'."
                                            .to_string(),
                                    suggestion:
                                        "Use 'VerifiedBotNonceReplay On' or 'VerifiedBotNonceReplay Off'."
                                            .to_string(),
                                });
                            }
                        }
                        "verifiedbotmaxwindow" => {
                            let ok_win = if eff_tokens.len() == 1 {
                                parse_c_nonneg_i32(eff_tokens[0])
                                    .filter(|&v| (1..=3600).contains(&v))
                            } else {
                                None
                            };
                            if ok_win.is_some() {
                                vb_sub_directives.push((
                                    l.line_no,
                                    "VerifiedBotMaxWindow".to_string(),
                                    trimmed.to_string(),
                                ));
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-BOT-001",
                                    directive: "VerifiedBotMaxWindow".to_string(),
                                    raw: trimmed.to_string(),
                                    message:
                                        "VerifiedBotMaxWindow requires a single integer in 1..=3600 (seconds)."
                                            .to_string(),
                                    suggestion: "Use e.g. 'VerifiedBotMaxWindow 300'.".to_string(),
                                });
                            }
                        }
                        "verifiedbotsigpolicy" => {
                            if eff_tokens.len() == 1
                                && (eff_tokens[0].eq_ignore_ascii_case("strict")
                                    || eff_tokens[0].eq_ignore_ascii_case("compat"))
                            {
                                vb_sub_directives.push((
                                    l.line_no,
                                    "VerifiedBotSigPolicy".to_string(),
                                    trimmed.to_string(),
                                ));
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-BOT-001",
                                    directive: "VerifiedBotSigPolicy".to_string(),
                                    raw: trimmed.to_string(),
                                    message:
                                        "VerifiedBotSigPolicy requires 'strict' or 'compat'."
                                            .to_string(),
                                    suggestion:
                                        "Use 'VerifiedBotSigPolicy strict' (default) or 'VerifiedBotSigPolicy compat'."
                                            .to_string(),
                                });
                            }
                        }
                        "aipolicyverify" => {
                            if eff_tokens.len() == 1
                                && (eff_tokens[0].eq_ignore_ascii_case("Off")
                                    || eff_tokens[0].eq_ignore_ascii_case("spoof-deny")
                                    || eff_tokens[0].eq_ignore_ascii_case("spoof-challenge")
                                    || eff_tokens[0].eq_ignore_ascii_case("require-verified"))
                            {
                                if !eff_tokens[0].eq_ignore_ascii_case("Off") {
                                    vb_active = true;
                                }
                                report.supported += 1;
                            } else {
                                report.unsupported += 1;
                                report.findings.push(Finding {
                                    line: l.line_no,
                                    status: FindingStatus::Unsupported,
                                    rule_id: "LHT-BOT-001",
                                    directive: "AIPolicyVerify".to_string(),
                                    raw: trimmed.to_string(),
                                    message: "AIPolicyVerify requires 'Off', 'spoof-deny', 'spoof-challenge', or 'require-verified'.".to_string(),
                                    suggestion: "Use e.g. 'AIPolicyVerify spoof-deny'.".to_string(),
                                });
                            }
                        }
                        _ => unreachable!(),
                    }
                }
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

    if let Some((line_no, raw)) = ai_signal_on {
        if !ai_cats_set.iter().any(|&c| c) {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-AI-001",
                directive: "AIPolicySignal On".to_string(),
                raw,
                message:
                    "AIPolicySignal On has no AIPolicy categories declared in this file; Content-Signal header is omitted unless categories are inherited from a parent .htaccess."
                        .to_string(),
                suggestion:
                    "Declare at least one category via 'AIPolicy search=allow ai-train=deny ...'."
                        .to_string(),
            });
        }
    }

    if let Some((line_no, raw)) = ai_cat_payment {
        if !ai_has_license {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-AI-001",
                directive: "AIPolicy payment".to_string(),
                raw,
                message:
                    "AIPolicy uses '=payment' (HTTP 402) without 'AIPolicyLicense <url>' in the same .htaccess."
                        .to_string(),
                suggestion:
                    "Add 'AIPolicyLicense /licenses/rsl.xml' (or ensure a parent .htaccess defines it) so 402 responses advertise an RSL license Link header."
                        .to_string(),
            });
        }
    }

    if let Some((line_no, raw)) = ai_cat_challenge {
        if has_bot_challenge_off {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-AI-001",
                directive: "AIPolicy challenge".to_string(),
                raw,
                message:
                    "AIPolicy '=challenge' conflicts with explicit 'BotChallenge Off' in the same .htaccess; runtime fails closed with HTTP 403."
                        .to_string(),
                suggestion:
                    "Remove 'BotChallenge Off' (AIPolicy challenge auto-arms builtin PoW when BotChallenge is unset) or set 'BotChallenge On'."
                        .to_string(),
            });
        }
    }

    if !vb_active {
        for (line_no, dir_label, raw) in vb_sub_directives {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
                rule_id: "LHT-BOT-001",
                directive: dir_label.clone(),
                raw,
                message: format!(
                    "{dir_label} is configured without 'VerifiedBot On' or active 'AIPolicyVerify' in the same .htaccess (inactive unless inherited from a parent .htaccess)."
                ),
                suggestion: "Add 'VerifiedBot On' (or 'AIPolicyVerify spoof-deny') so Verified Bot Auth runs in this directory."
                    .to_string(),
            });
        }
    }

    (report, ai_bot_count)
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
        "litehttpd-audit {}\n\nUsage:\n  litehttpd-audit [--format text|json|sarif] [--json] [--strict] <file-or-dir>...\n  litehttpd-audit --ols-config <httpd_config.conf> [--server-root <dir>] [--wp-root <dir>]... [--format text|json|sarif] [--json] [--strict]\n  litehttpd-audit explain [litehttpd-explain options...]\n\nOptions:\n  --ols-config <FILE>  Audit OpenLiteSpeed httpd_config.conf and referenced configs\n  --server-root <DIR>  Explicit OLS SERVER_ROOT for staged configs (requires --ols-config)\n  --wp-root <DIR>      Explicit WordPress root directory (repeatable, requires --ols-config)\n  --format <FMT>       Output format: text (default), json, or sarif (SARIF 2.1.0)\n  --json               Shorthand for --format json\n  --strict             Exit with status 2 on unsupported directives (.htaccess) or errors (--ols-config)\n  -V, --version        Print version\n  -h, --help           Show this help message",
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
    OlsConfig {
        format: OutputFormat,
        strict: bool,
        config_path: String,
        server_root: Option<String>,
        wp_roots: Vec<String>,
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
    let mut ols_config: Option<String> = None;
    let mut server_root: Option<String> = None;
    let mut wp_roots: Vec<String> = Vec::new();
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
            "--ols-config" => {
                if ols_config.is_some() {
                    return Err("--ols-config may only be specified once".to_string());
                }
                i += 1;
                if i >= args.len() || args[i].is_empty() {
                    return Err("--ols-config requires a file path".to_string());
                }
                ols_config = Some(args[i].clone());
            }
            s if s.starts_with("--ols-config=") => {
                if ols_config.is_some() {
                    return Err("--ols-config may only be specified once".to_string());
                }
                let val = &s["--ols-config=".len()..];
                if val.is_empty() {
                    return Err("--ols-config requires a file path".to_string());
                }
                ols_config = Some(val.to_string());
            }
            "--server-root" => {
                if server_root.is_some() {
                    return Err("--server-root may only be specified once".to_string());
                }
                i += 1;
                if i >= args.len() || args[i].is_empty() {
                    return Err("--server-root requires a directory path".to_string());
                }
                server_root = Some(args[i].clone());
            }
            s if s.starts_with("--server-root=") => {
                if server_root.is_some() {
                    return Err("--server-root may only be specified once".to_string());
                }
                let val = &s["--server-root=".len()..];
                if val.is_empty() {
                    return Err("--server-root requires a directory path".to_string());
                }
                server_root = Some(val.to_string());
            }
            "--wp-root" => {
                i += 1;
                if i >= args.len() || args[i].is_empty() {
                    return Err("--wp-root requires a directory path".to_string());
                }
                wp_roots.push(args[i].clone());
            }
            s if s.starts_with("--wp-root=") => {
                let val = &s["--wp-root=".len()..];
                if val.is_empty() {
                    return Err("--wp-root requires a directory path".to_string());
                }
                wp_roots.push(val.to_string());
            }
            "--strict" => strict = true,
            "-V" | "--version" => return Ok(CliAction::Version),
            "-h" | "--help" => return Ok(CliAction::Help),
            s if s.starts_with('-') => return Err(format!("unknown option '{}'", s)),
            _ => inputs.push(args[i].clone()),
        }
        i += 1;
    }

    if let Some(config_path) = ols_config {
        if !inputs.is_empty() {
            return Err("cannot combine --ols-config with positional .htaccess inputs".to_string());
        }
        return Ok(CliAction::OlsConfig {
            format,
            strict,
            config_path,
            server_root,
            wp_roots,
        });
    }

    if server_root.is_some() {
        return Err("--server-root requires --ols-config".to_string());
    }

    if !wp_roots.is_empty() {
        return Err("--wp-root requires --ols-config".to_string());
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

fn audit_files(files: &[PathBuf]) -> Result<Vec<FileReport>, String> {
    struct LoadedFile {
        display: String,
        canon_dir: PathBuf,
        is_htaccess: bool,
        content: String,
    }

    let mut loaded = Vec::with_capacity(files.len());
    for file in files {
        let (opened, meta) = match ols_config::open_regular_nofollow(file)? {
            Some(pair) => pair,
            None => {
                return Err(format!("cannot open '{}': not found", file.display()));
            }
        };
        if meta.len() > MAX_FILE_BYTES {
            return Err(format!(
                "'{}' exceeds maximum supported size ({} bytes)",
                file.display(),
                MAX_FILE_BYTES
            ));
        }
        let mut buf = Vec::new();
        opened
            .take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read '{}': {}", file.display(), e))?;
        if (buf.len() as u64) > MAX_FILE_BYTES {
            return Err(format!(
                "'{}' exceeds maximum supported size ({} bytes)",
                file.display(),
                MAX_FILE_BYTES
            ));
        }
        let content = String::from_utf8(buf)
            .map_err(|e| format!("cannot read '{}': {}", file.display(), e))?;
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_dir = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let is_htaccess = file.file_name().and_then(|n| n.to_str()) == Some(".htaccess");
        loaded.push(LoadedFile {
            display: file.display().to_string(),
            canon_dir,
            is_htaccess,
            content,
        });
    }

    // Evaluate shallower directories before deeper subdirectories so ancestor
    // AIPolicyBot rule counts accumulate accurately regardless of directory names.
    let mut order: Vec<usize> = (0..loaded.len()).collect();
    order.sort_by_key(|&idx| loaded[idx].canon_dir.components().count());

    let mut dir_local_bots: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut out: Vec<Option<FileReport>> = vec![None; loaded.len()];

    for idx in order {
        let item = &loaded[idx];
        let mut inherited_ai_bots: usize = 0;
        for anc in item.canon_dir.ancestors().skip(1) {
            if let Some(&cnt) = dir_local_bots.get(anc) {
                inherited_ai_bots = inherited_ai_bots.saturating_add(cnt);
            }
        }
        let (rep, local_bots) =
            audit_content_with_inherited(&item.display, &item.content, inherited_ai_bots);
        // Only accumulate ancestors within the explicitly audited target set (never probe
        // above the user's selected root into unrelated parent directories like /tmp or $HOME),
        // and store idempotently per canonical directory so duplicate relative/absolute CLI
        // path spellings never double-count an ancestor .htaccess.
        if item.is_htaccess {
            dir_local_bots.insert(item.canon_dir.clone(), local_bots);
        }
        out[idx] = Some(rep);
    }

    Ok(out.into_iter().map(|r| r.unwrap()).collect())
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
        Ok(CliAction::OlsConfig {
            format,
            strict,
            config_path,
            server_root,
            wp_roots,
        }) => {
            let sr_path = server_root.as_deref().map(Path::new);
            let report = match ols_config::audit_ols_config_with_server_root(
                &config_path,
                &wp_roots,
                sr_path,
            ) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: {}", e);
                    process::exit(1);
                }
            };
            match format {
                OutputFormat::Text => print!("{}", ols_config::format_ols_text(&report)),
                OutputFormat::Json => println!("{}", ols_config::format_ols_json(&report)),
                OutputFormat::Sarif => println!("{}", ols_config::format_ols_sarif(&report)),
            }
            if strict && report.summary.errors > 0 {
                process::exit(2);
            }
            return;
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

    let reports = match audit_files(&files) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {}", e);
            process::exit(1);
        }
    };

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
LSCache on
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
    fn supports_lscache_plugins_cachelookup_litespeed_block_and_litemage() {
        let lscache_ht = r#"
<IfModule LiteSpeed>
    CacheLookup on
    CacheLookup public on
    CacheKeyModify -qs:fbclid
    CacheKeyModify -qs:utm*
    RewriteEngine On
    RewriteRule .* - [E=Cache-Control:no-autoflush]
    RewriteRule .* - [E=Cache-Control:max-age=360,E="cache-vary:xf_style_id,xf_language_id,P"]
    RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]
</IfModule>
<LiteSpeed>
    CacheEngine on
</LiteSpeed>
"#;
        let rep = audit_content("lscache/.htaccess", lscache_ht);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 0, "findings: {:?}", rep.findings);
        assert!(rep.supported >= 10);

        let bad_ckm = audit_content(
            "bad_ckm/.htaccess",
            "CacheKeyModify\nCacheKeyModify # comment\nCacheKeyModify \"\"\nCacheKeyModify nonsense\nCacheKeyModify -qs:fbclid # trailing\n",
        );
        assert_eq!(bad_ckm.unsupported, 5, "findings: {:?}", bad_ckm.findings);
        assert_eq!(bad_ckm.findings[0].rule_id, "LHT-CACHE-001");

        let litemage_ht = "<IfModule LiteSpeed>\nLiteMage on\n</IfModule>\n";
        let lm_rep = audit_content("litemage/.htaccess", litemage_ht);
        assert_eq!(lm_rep.unsupported, 0, "findings: {:?}", lm_rep.findings);
        assert_eq!(lm_rep.partial, 1, "findings: {:?}", lm_rep.findings);
        assert_eq!(lm_rep.findings[0].rule_id, "LHT-CACHE-002");

        /* Trailing '#' tokens match runtime parser rejection; apostrophe in substitution
         * does not hide trailing [E=...esi=on] warning. */
        let comment_ht = "CacheLookup off # trailing\nLiteMage off # trailing\n";
        let c_rep = audit_content("comment/.htaccess", comment_ht);
        assert_eq!(c_rep.unsupported, 2, "findings: {:?}", c_rep.findings);

        let apos_ht = "RewriteEngine On\n\
            RewriteRule ^page$ /it's-there [E=\"cache-control:public,esi=on\"]\n\
            RewriteRule ^p2$ /b [E=\"cache-control:public, esi = 'on'\"]\n\
            RewriteRule ^p3$ /c [E=cache-ctrl:\"esi = on\"]\n\
            RewriteRule ^p4$ /d [E=\"cache-control:esi=off\"]\n";
        let a_rep = audit_content("apos/.htaccess", apos_ht);
        assert_eq!(a_rep.partial, 3, "findings: {:?}", a_rep.findings);
        assert_eq!(a_rep.supported, 2, "findings: {:?}", a_rep.findings);
        assert_eq!(a_rep.findings[0].rule_id, "LHT-REWRITE-003");
        assert_eq!(a_rep.findings[1].rule_id, "LHT-REWRITE-003");
        assert_eq!(a_rep.findings[2].rule_id, "LHT-REWRITE-003");

        let mal_ht = "RewriteEngine On\n\
            RewriteRule ^ / [E=\"FOO:bar,P]\n\
            RewriteRule ^ / [E=FOO:\"bar,P]\n\
            RewriteRule ^ / [L\n\
            RewriteRule ^item$ - [E=LABEL:it's-ready,L]\n\
            <LiteSpeed bogus>\n\
            CacheEngine on\n\
            </LiteSpeed bogus>\n";
        let m_rep = audit_content("malformed/.htaccess", mal_ht);
        assert_eq!(m_rep.unsupported, 6, "findings: {:?}", m_rep.findings);
        assert_eq!(m_rep.supported, 2, "findings: {:?}", m_rep.findings);
        assert_eq!(m_rep.findings[0].rule_id, "LHT-REWRITE-004");
        assert_eq!(m_rep.findings[1].rule_id, "LHT-REWRITE-001");
        assert_eq!(m_rep.findings[2].rule_id, "LHT-REWRITE-004");
        assert_eq!(m_rep.findings[3].rule_id, "LHT-CONT-002");
        assert_eq!(m_rep.findings[4].rule_id, "LHT-CONT-002");
        assert_eq!(m_rep.findings[5].rule_id, "LHT-STRUCT-001");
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
            137,
            "expected 137 DIR_* items in htaccess_directive.h; update classification table if new directives were added"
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
                "DIR_ESI_REQUIRE_RESPONSE_HEADER" => {
                    ("EsiRequireResponseHeader On", Expected::Supported)
                }
                "DIR_ESI_INCLUDE_ALLOW_PREFIX" => {
                    ("EsiIncludeAllowPrefix /esi/", Expected::Supported)
                }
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
                "DIR_AI_POLICY" => (
                    "AIPolicy search=allow ai-train=deny ai-input=challenge",
                    Expected::Supported,
                ),
                "DIR_AI_POLICY_SIGNAL" => (
                    "AIPolicy search=allow\nAIPolicySignal On",
                    Expected::Supported,
                ),
                "DIR_AI_POLICY_LICENSE" => (
                    "AIPolicyLicense /licenses/rsl.xml",
                    Expected::Supported,
                ),
                "DIR_AI_POLICY_EXEMPT" => (
                    "AIPolicyExempt \"^PartnerBot/1\\.0\"",
                    Expected::Supported,
                ),
                "DIR_AI_POLICY_BOT" => (
                    "AIPolicyBot ai-train MyResearchCrawler",
                    Expected::Supported,
                ),
                "DIR_VERIFIED_BOT" => ("VerifiedBot On", Expected::Supported),
                "DIR_VERIFIED_BOT_NONCE_REPLAY" => (
                    "VerifiedBot On\nVerifiedBotNonceReplay On",
                    Expected::Supported,
                ),
                "DIR_VERIFIED_BOT_MAX_WINDOW" => (
                    "VerifiedBot On\nVerifiedBotMaxWindow 300",
                    Expected::Supported,
                ),
                "DIR_VERIFIED_BOT_SIG_POLICY" => (
                    "VerifiedBot On\nVerifiedBotSigPolicy strict",
                    Expected::Supported,
                ),
                "DIR_AI_POLICY_VERIFY" => (
                    "AIPolicy search=allow\nAIPolicyVerify spoof-deny",
                    Expected::Supported,
                ),
                "DIR_CACHE_LOOKUP" => ("CacheLookup public on", Expected::Supported),
                "DIR_LITEMAGE" => ("LiteMage on", Expected::Partial),
                "DIR_EDGE_API_KEY" => (
                    "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=ci rate=60/60s",
                    Expected::Supported,
                ),
                "DIR_EDGE_API_KEY_HEADER" => (
                    "EdgeApiKeyHeader X-Partner-Key",
                    Expected::Supported,
                ),
                "DIR_EDGE_JWT_VERIFY" => (
                    "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iss=https://auth.example aud=api leeway=30 header=X-JWT",
                    Expected::Supported,
                ),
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
    fn flags_header_and_requestheader_expr_conditions() {
        let rep = audit_content(
            "hdr-expr/.htaccess",
            "Header set X-A \"v\" \"expr=%{REQUEST_STATUS} == 200\"\n\
             Header unset X-B expr=true\n\
             RequestHeader set X-C v expr=true\n\
             Header set X-Literal \"expr=value\"\n\
             RequestHeader set X-Ok \"v\" env=IS_TLS\n",
        );
        assert_eq!(rep.partial, 3);
        assert_eq!(rep.supported, 2);
        assert_eq!(rep.unsupported, 0);
        assert!(rep.findings.iter().all(|f| f.rule_id == "LHT-HDR-001"));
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

    #[test]
    fn audits_aipolicy_directives_and_lht_ai_001_diagnostics() {
        let valid = concat!(
            "<IfModule mod_aipolicy.c>\n",
            "  AIPolicy search=allow ai-train=payment ai-input=challenge\n",
            "  AIPolicySignal On\n",
            "  AIPolicyLicense /licenses/rsl.xml\n",
            "  AIPolicyExempt \"^PartnerBot/1\\.0\"\n",
            "  AIPolicyBot ai-train InternalScraper\n",
            "  AIPolicyBot none GPTBot\n",
            "</IfModule>\n"
        );
        let rep = audit_content("ai-ok/.htaccess", valid);
        assert_eq!(rep.unsupported, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.partial, 0, "findings: {:?}", rep.findings);
        assert!(rep.supported >= 6);

        // Runtime container nesting (<If>, <Files>) is rejected with LHT-AI-001
        let nested = "<If \"%{REQUEST_URI} =~ m#^/api#\">\n  AIPolicy ai-train=deny\n</If>\n";
        let nrep = audit_content("ai-nested/.htaccess", nested);
        assert_eq!(nrep.unsupported, 1, "findings: {:?}", nrep.findings);
        assert_eq!(nrep.findings[0].rule_id, "LHT-AI-001");

        // Invalid syntax / unsafe URLs -> Unsupported LHT-AI-001
        for bad in [
            "AIPolicy\n",
            "AIPolicy unknown=deny\n",
            "AIPolicy search=block\n",
            "AIPolicySignal Maybe\n",
            "AIPolicyLicense //evil.example/rsl.xml\n",
            "AIPolicyLicense javascript:alert(1)\n",
            "AIPolicyLicense /../secret.xml\n",
            "AIPolicyExempt\n",
            "AIPolicyBot OnlyOneArg\n",
            "AIPolicyBot invalid-cat BadBot\n",
        ] {
            let brep = audit_content("ai-bad/.htaccess", bad);
            assert_eq!(
                brep.unsupported, 1,
                "bad={:?} findings={:?}",
                bad, brep.findings
            );
            assert_eq!(brep.findings[0].rule_id, "LHT-AI-001");
        }

        // Semantic advisories (Partial LHT-AI-001): Signal On without categories, payment without License, challenge + BotChallenge Off
        let warn_ht = concat!(
            "BotChallenge Off\n",
            "AIPolicy ai-train=payment ai-input=challenge\n"
        );
        let wrep = audit_content("ai-warn/.htaccess", warn_ht);
        assert_eq!(wrep.unsupported, 0, "findings: {:?}", wrep.findings);
        assert_eq!(wrep.partial, 2, "findings: {:?}", wrep.findings);
        assert!(wrep.findings.iter().all(|f| f.rule_id == "LHT-AI-001"));

        let sig_only = audit_content("ai-sig/.htaccess", "AIPolicySignal On\n");
        assert_eq!(sig_only.partial, 1);
        assert_eq!(sig_only.findings[0].rule_id, "LHT-AI-001");

        // Inherited directory-chain AIPolicyBot rule cap (>1024 across parent + child)
        let dir = env::temp_dir().join(format!("lht_audit_ai_chain_{}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("-child")).unwrap();
        let mut parent_ht = String::from("AIPolicy search=allow ai-train=deny\n");
        for i in 0..600 {
            parent_ht.push_str(&format!("AIPolicyBot search ParentBot{i}\n"));
        }
        let mut child_ht = String::new();
        for i in 0..600 {
            child_ht.push_str(&format!("AIPolicyBot ai-train ChildBot{i}\n"));
        }
        fs::write(dir.join(".htaccess"), parent_ht).unwrap();
        fs::write(dir.join("-child/.htaccess"), child_ht).unwrap();
        let targets = collect_targets(&[dir.to_string_lossy().into()]).unwrap();
        let reps = audit_files(&targets).unwrap();
        let total_unsup: usize = reps.iter().map(|r| r.unsupported).sum();
        assert_eq!(total_unsup, 176); // 600 + 600 - 1024 = 176 overflow rules
        assert!(reps
            .iter()
            .flat_map(|r| r.findings.iter())
            .any(|f| f.rule_id == "LHT-AI-001" && f.message.contains("600 inherited")));

        // Passing duplicate path spellings (e.g. dir + dir/./) MUST NOT double-count parent
        let mut child_ok = String::new();
        for i in 0..400 {
            child_ok.push_str(&format!("AIPolicyBot ai-train ChildOk{i}\n"));
        }
        fs::write(dir.join("-child/.htaccess"), child_ok).unwrap();
        let dup_targets = vec![
            dir.join(".htaccess"),
            dir.join("./.htaccess"),
            dir.join("-child/.htaccess"),
        ];
        let dup_reps = audit_files(&dup_targets).unwrap();
        assert_eq!(dup_reps.iter().map(|r| r.unsupported).sum::<usize>(), 0);
        let _ = fs::remove_dir_all(&dir);

        // VerifiedBot & AIPolicyVerify LHT-BOT-001 diagnostics
        let vb_ok = "VerifiedBot On\nVerifiedBotNonceReplay On\nVerifiedBotMaxWindow 300\nVerifiedBotSigPolicy strict\nAIPolicyVerify spoof-deny\n";
        let vrep = audit_content("vb-ok/.htaccess", vb_ok);
        assert_eq!(vrep.unsupported, 0);
        assert_eq!(vrep.partial, 0);

        let vb_warn = "VerifiedBotNonceReplay On\n";
        let vwrep = audit_content("vb-warn/.htaccess", vb_warn);
        assert_eq!(vwrep.unsupported, 0);
        assert_eq!(vwrep.partial, 1);
        assert_eq!(vwrep.findings[0].rule_id, "LHT-BOT-001");

        for bad_vb in [
            "VerifiedBot Maybe\n",
            "VerifiedBotMaxWindow 0\n",
            "VerifiedBotMaxWindow 3601\n",
            "VerifiedBotSigPolicy loose\n",
            "AIPolicyVerify invalid\n",
            "<Files x.php>\n  VerifiedBot On\n</Files>\n",
        ] {
            let brep = audit_content("vb-bad/.htaccess", bad_vb);
            assert_eq!(brep.unsupported, 1, "bad_vb={bad_vb:?}");
            assert_eq!(brep.findings[0].rule_id, "LHT-BOT-001");
        }
    }

    #[test]
    fn closing_litespeed_tag_rejects_space_before_slash() {
        let rep = audit_content(
            "ls-close/.htaccess",
            "<LiteSpeed>\nCacheEngine off\n< /LiteSpeed>\n",
        );
        assert!(
            rep.unsupported >= 2,
            "expected LHT-CONT-002 + LHT-STRUCT-001, got {:?}",
            rep
        );
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "LHT-CONT-002"),
            "findings: {:?}",
            rep.findings
        );
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "LHT-STRUCT-001"),
            "findings: {:?}",
            rep.findings
        );
    }

    #[test]
    fn rewrite_escaped_spaces_and_quotes_preserve_flag_detection() {
        let lscwp = "<IfModule LiteSpeed>\n\
            CacheLookup on\n\
            RewriteEngine on\n\
            RewriteCond %{HTTP_USER_AGENT} Mobile|Android|Opera\\ Mini|Opera\\ Mobi [NC]\n\
            RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]\n\
            </IfModule>\n";
        let ok_rep = audit_content("lscwp/.htaccess", lscwp);
        assert_eq!(ok_rep.unsupported, 0, "findings: {:?}", ok_rep.findings);

        let esc_proxy = "RewriteEngine On\n\
            RewriteRule ^my\\ page$ /dest\\ path [P]\n\
            RewriteRule \"^a\\\"b c$\" \"/x y\" [P]\n";
        let bad_rep = audit_content("esc-proxy/.htaccess", esc_proxy);
        assert_eq!(bad_rep.unsupported, 2, "findings: {:?}", bad_rep.findings);
        assert!(bad_rep
            .findings
            .iter()
            .all(|f| f.rule_id == "LHT-REWRITE-001"));
    }

    #[test]
    fn cli_parses_ols_config_and_rejects_invalid_combinations() {
        let ok = parse_cli_args(&[
            "--ols-config".to_string(),
            "/usr/local/lsws/conf/httpd_config.conf".to_string(),
            "--server-root".to_string(),
            "/usr/local/lsws".to_string(),
            "--wp-root".to_string(),
            "/var/www/wp1".to_string(),
            "--wp-root=/var/www/wp2".to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--strict".to_string(),
        ])
        .unwrap();
        assert_eq!(
            ok,
            CliAction::OlsConfig {
                format: OutputFormat::Json,
                strict: true,
                config_path: "/usr/local/lsws/conf/httpd_config.conf".to_string(),
                server_root: Some("/usr/local/lsws".to_string()),
                wp_roots: vec!["/var/www/wp1".to_string(), "/var/www/wp2".to_string()],
            }
        );

        let eq = parse_cli_args(&[
            "--ols-config=/tmp/h.conf".to_string(),
            "--server-root=/usr/local/lsws".to_string(),
            "--json".to_string(),
        ])
        .unwrap();
        assert_eq!(
            eq,
            CliAction::OlsConfig {
                format: OutputFormat::Json,
                strict: false,
                config_path: "/tmp/h.conf".to_string(),
                server_root: Some("/usr/local/lsws".to_string()),
                wp_roots: vec![],
            }
        );

        assert!(
            parse_cli_args(&["--server-root".to_string(), "/usr/local/lsws".to_string()]).is_err()
        );
        assert!(parse_cli_args(&[
            "--ols-config".to_string(),
            "/tmp/h.conf".to_string(),
            "--server-root".to_string(),
        ])
        .is_err());
        assert!(parse_cli_args(&[
            "--ols-config".to_string(),
            "/tmp/h.conf".to_string(),
            "--server-root".to_string(),
            "/a".to_string(),
            "--server-root=/b".to_string(),
        ])
        .is_err());
        assert!(parse_cli_args(&["--wp-root".to_string(), "/var/www/wp".to_string()]).is_err());
        assert!(parse_cli_args(&[
            "--ols-config".to_string(),
            "/tmp/h.conf".to_string(),
            "/tmp/.htaccess".to_string(),
        ])
        .is_err());
        assert!(parse_cli_args(&[
            "--ols-config".to_string(),
            "/tmp/a.conf".to_string(),
            "--ols-config".to_string(),
            "/tmp/b.conf".to_string(),
        ])
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn audit_files_rejects_symlink_fifo_and_missing_atomically() {
        let dir = env::temp_dir().join(format!(
            "litehttpd_audit_files_toctou_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let real = dir.join(".htaccess");
        fs::write(&real, "RewriteEngine On\n").unwrap();
        let ok_reps = audit_files(std::slice::from_ref(&real)).unwrap();
        assert_eq!(ok_reps.len(), 1);

        let sym = dir.join("sym.htaccess");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        let sym_err = audit_files(&[sym]).unwrap_err();
        assert!(
            sym_err.contains("symlink"),
            "expected symlink error: {}",
            sym_err
        );

        let fifo = dir.join("pipe.htaccess");
        let status = process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should exist on unix");
        assert!(status.success());
        let fifo_err = audit_files(&[fifo]).unwrap_err();
        assert!(
            fifo_err.contains("not a regular file"),
            "expected FIFO error: {}",
            fifo_err
        );

        let missing = dir.join("does_not_exist.htaccess");
        let miss_err = audit_files(&[missing]).unwrap_err();
        assert!(
            miss_err.contains("not found"),
            "expected not found error: {}",
            miss_err
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audits_edge_auth_wp_dynamic_and_all_rule_descriptions() {
        let ok = concat!(
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=app.1 rate=120/60s\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=team/alpha\n",
            "EdgeApiKeyHeader X-Service-Key\n",
            "EdgeApiKeyHeader X_Partner_Key\n",
            "EdgeApiKeyHeader default\n",
            "EdgeApiKey Off\n",
            "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iss=https://id.example aud=api leeway=60 header=X-Edge-JWT\n",
            "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA header=X_Custom_JWT\n",
            "EdgeJwtVerify hs256:file:/etc/litehttpd/jwt-hs256.key aud=svc\n",
            "EdgeJwtVerify Off\n",
            "BotChallengePreset wp-dynamic\n"
        );
        let ok_rep = audit_content("edge-ok/.htaccess", ok);
        assert_eq!(ok_rep.unsupported, 0, "findings: {:?}", ok_rep.findings);
        assert_eq!(ok_rep.partial, 0, "findings: {:?}", ok_rep.findings);
        assert_eq!(ok_rep.supported, 11);

        let non_ascii_71 = format!("EdgeApiKey aaaaaa\u{00e9}{}\n", "a".repeat(63));
        for bad_key in [
            "EdgeApiKey\n",
            "EdgeApiKey sk_live_plaintext_secret\n",
            "EdgeApiKey sha256:1234\n",
            non_ascii_71.as_str(),
            "EdgeApiKey Off extra\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=\"bad\\\"lbl\"\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=\"bad'lbl\"\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef label=\"bad lbl\"\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef rate=0/60s\n",
            "EdgeApiKey sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef rate=10/99999s\n",
            "EdgeApiKeyHeader Bad Header\n",
            "EdgeApiKeyHeader Bad:Header\n",
        ] {
            let brep = audit_content("edge-bad-ak/.htaccess", bad_key);
            assert_eq!(
                brep.unsupported, 1,
                "bad_key={bad_key:?} findings={:?}",
                brep.findings
            );
            assert_eq!(brep.findings[0].rule_id, "LHT-EDGE-001");
        }

        for bad_jwt in [
            "EdgeJwtVerify\n",
            "EdgeJwtVerify hs256:inline-secret-value\n",
            "EdgeJwtVerify hs256:file:relative/secret.key\n",
            "EdgeJwtVerify hs256:file:/var/www/html/secret.key\n",
            "EdgeJwtVerify hs256:file:/etc/litehttpd/../var/www/secret.key\n",
            "EdgeJwtVerify eddsa:pub:short\n",
            "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB\n",
            "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA leeway=301\n",
            "EdgeJwtVerify eddsa:pub:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA header=Bad:Hdr\n",
        ] {
            let brep = audit_content("edge-bad-jwt/.htaccess", bad_jwt);
            assert_eq!(
                brep.unsupported, 1,
                "bad_jwt={bad_jwt:?} findings={:?}",
                brep.findings
            );
            assert_eq!(brep.findings[0].rule_id, "LHT-EDGE-002");
        }

        let bad_preset = audit_content("preset-bad/.htaccess", "BotChallengePreset bogus\n");
        assert_eq!(bad_preset.unsupported, 1);
        assert_eq!(bad_preset.findings[0].rule_id, "LHT-CFG-001");

        // All newly added / previously missing rule descriptions resolve explicitly.
        assert_ne!(
            rule_short_description("LHT-CACHE-002"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_ne!(
            rule_short_description("LHT-REWRITE-003"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_ne!(
            rule_short_description("LHT-REWRITE-004"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_ne!(
            rule_short_description("LHT-EDGE-001"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_ne!(
            rule_short_description("LHT-EDGE-002"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_ne!(
            rule_short_description("LHT-OLS-006"),
            "Unsupported or unknown .htaccess directive"
        );
        assert_eq!(
            rule_short_description("LHT-DIR-001"),
            "Unsupported or unknown .htaccess directive"
        );
    }

    #[test]
    fn handles_non_ascii_utf8_boundaries_without_panic() {
        // 6 ASCII + 2-byte 'é' + 63 ASCII = 71 bytes total (byte 7 lands inside 'é').
        let ak = format!("EdgeApiKey aaaaaa\u{00e9}{}\n", "a".repeat(63));
        assert_eq!(ak.trim()["EdgeApiKey ".len()..].len(), 71);
        let rep = audit_content("utf8-edge/.htaccess", &ak);
        assert_eq!(rep.unsupported, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.findings[0].rule_id, "LHT-EDGE-001");

        // Unicode whitespace (U+3000) immediately after '<' in <If ...> must not panic.
        let unicode_if = "<\u{3000}If \"%{REQUEST_METHOD} == 'GET'\">\n</If>\n";
        let if_rep = audit_content("utf8-if/.htaccess", unicode_if);
        assert_eq!(if_rep.unsupported, 0, "findings: {:?}", if_rep.findings);

        // Direct guard checks against non-ASCII slicing.
        assert_eq!(extract_if_tag_expr("<\u{3000}a\u{00e9}>", "if"), None);
        assert_eq!(
            extract_if_tag_expr("<\u{3000}If \"%{REQUEST_METHOD} == 'GET'\">", "if"),
            Some("%{REQUEST_METHOD} == 'GET'")
        );
        assert!(eval_ifversion_tag("<a\u{00e9}12345678>").is_err());
        assert!(!is_valid_litespeed_tag_rs("<a\u{00e9}12345678>", false));
    }
}
