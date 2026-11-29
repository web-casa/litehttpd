//! Read-only `.htaccess` compatibility auditor CLI for LiteHTTPD (pure std).
//!
//! Usage:
//!   litehttpd-audit [--json] [--strict] <file-or-dir>...
//!
//! Exit codes:
//!   0  - Completed (and zero unsupported directives when --strict is set)
//!   1  - CLI usage or I/O error
//!   2  - --strict specified and at least one unsupported directive was found

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 64;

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
}

#[derive(Debug, Clone)]
struct Finding {
    line: usize,
    status: FindingStatus,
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

fn is_supported_container(tag_lower: &str) -> bool {
    matches!(
        tag_lower,
        "ifmodule"
            | "files"
            | "filesmatch"
            | "requireany"
            | "requireall"
            | "limit"
            | "limitexcept"
            | "if"
            | "elseif"
            | "else"
    )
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
            | "options"
            | "authname"
            | "authuserfile"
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
            | "ratelimit"
            | "esienable"
            | "botchallenge"
            | "botchallengettl"
            | "botchallengedifficulty"
            | "botchallengeexempt"
            | "botchallengetrustedproxy"
            | "botchallengepage"
            | "botchallengeif"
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
            | "altchaif"
    )
}

fn extract_bracket_flags(raw: &str) -> Option<&str> {
    let end = raw.rfind(']')?;
    let start = raw[..end].rfind('[')?;
    Some(&raw[start + 1..end])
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
                report.supported += 1;
            } else if matches!(
                tag_lower.as_str(),
                "directory" | "directorymatch" | "location" | "locationmatch" | "virtualhost"
            ) {
                report.unsupported += 1;
                if !is_close {
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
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
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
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
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Unsupported,
                        directive: format!("<{}>", tag_name),
                        raw: trimmed.to_string(),
                        message: format!("Unknown or unsupported container <{}>", tag_name),
                        suggestion:
                            "Check COMPATIBILITY.md for supported containers (<IfModule>, <Files>, <FilesMatch>, <RequireAny>, <RequireAll>, <Limit>, <LimitExcept>, <If>/<ElseIf>/<Else>)."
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
        let name = &tokens[0];
        let name_lower = name.to_ascii_lowercase();

        // Special-case directives with semantic/partial checks
        match name_lower.as_str() {
            "secruleengine" => {
                let mode = tokens.get(1).map(String::as_str).unwrap_or("");
                if mode.eq_ignore_ascii_case("Off") {
                    report.partial += 1;
                    report.findings.push(Finding {
                        line: l.line_no,
                        status: FindingStatus::Partial,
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
                    (Some("group"), _) => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            directive: "Require group".to_string(),
                            raw: trimmed.to_string(),
                            message:
                                "Require group is not supported (LiteHTTPD fails closed with 403)."
                                    .to_string(),
                            suggestion:
                                "Replace with 'Require user <u1> <u2>' or 'Require valid-user'."
                                    .to_string(),
                        });
                    }
                    _ => {
                        report.unsupported += 1;
                        report.findings.push(Finding {
                            line: l.line_no,
                            status: FindingStatus::Unsupported,
                            directive: format!(
                                "Require {}",
                                tokens.get(1).map(String::as_str).unwrap_or("")
                            ),
                            raw: trimmed.to_string(),
                            message: "Unsupported Require provider".to_string(),
                            suggestion:
                                "Supported Require directives: all granted, all denied, ip, not ip, valid-user, user, env."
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
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message:
                        "Black-box BotChallengeSensitivity (0-100) is intentionally not supported in LiteHTTPD v2.6.0."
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
            "authgroupfile" | "authdigestprovider" | "authdigestdomain" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
                    directive: name.clone(),
                    raw: trimmed.to_string(),
                    message: format!("Directive '{}' is not supported by LiteHTTPD", name),
                    suggestion:
                        "Use AuthType Basic with AuthUserFile and Require valid-user / Require user."
                            .to_string(),
                });
            }
            "allowoverride" | "limitrequestbody" | "suphp_configpath" => {
                report.unsupported += 1;
                report.findings.push(Finding {
                    line: l.line_no,
                    status: FindingStatus::Unsupported,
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

    if !has_bot_challenge_on {
        for (line_no, raw) in verifycaptcha_lines {
            report.partial += 1;
            report.findings.push(Finding {
                line: line_no,
                status: FindingStatus::Partial,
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
                "{{\"line\":{},\"status\":\"{}\",\"directive\":\"{}\",\"raw\":\"{}\",\"message\":\"{}\",\"suggestion\":\"{}\"}}",
                f.line,
                f.status.as_str(),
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
                "  L{}: [{}] {} — {}\n      hint: {}\n",
                f.line, tag, f.directive, f.message, f.suggestion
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
        "litehttpd-audit {}\n\nUsage:\n  litehttpd-audit [--json] [--strict] <file-or-dir>...\n\nOptions:\n  --json       Emit machine-readable JSON output\n  --strict     Exit with status 2 if any unsupported directive is found\n  -V, --version  Print version\n  -h, --help   Show this help message",
        VERSION
    );
}

fn main() {
    let mut json_mode = false;
    let mut strict_mode = false;
    let mut inputs: Vec<String> = Vec::new();

    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--json" => json_mode = true,
            "--strict" => strict_mode = true,
            "-V" | "--version" => {
                println!("litehttpd-audit {}", VERSION);
                return;
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            s if s.starts_with('-') => {
                eprintln!("error: unknown option '{}'", s);
                print_usage();
                process::exit(1);
            }
            _ => inputs.push(arg),
        }
    }

    if inputs.is_empty() {
        print_usage();
        process::exit(1);
    }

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

    if json_mode {
        println!("{}", format_json(&reports, strict_mode));
    } else {
        print!("{}", format_text(&reports));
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
Require group admins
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
}
