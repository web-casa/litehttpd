//! CLI argument parsers, UDS client helpers, and status/metrics renderers.

use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::protocol::{json_escape, read_bounded_line, CONN_IO_TIMEOUT};
use crate::state::{is_known_source, KNOWN_SOURCES, MAX_TTL_SECS};
use crate::{cidr, metrics, persist};

pub(crate) const DEFAULT_SOCK_PATH: &str = "/run/litehttpd-firewalld/firewall.sock";
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_STATUS_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const CLI_MUTATION_TIMEOUT: Duration = Duration::from_secs(10);
const CLI_FLUSH_TIMEOUT: Duration = Duration::from_secs(60);

/// Minimal parser/formatter to render the `sj` JSON line into a human-readable
/// ops table without pulling in external JSON crates.
fn extract_json_str<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":\"", key);
    let start = s.find(&needle)? + needle.len();
    let rest = &s[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_json_val<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":", key);
    let start = s.find(&needle)? + needle.len();
    let rest = s[start..].trim_start();
    let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

fn render_status_table_filtered(
    json_line: &str,
    source_filter: Option<&str>,
) -> Result<String, String> {
    let trimmed = json_line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(format!("unexpected status payload: {}", trimmed));
    }
    let backend = extract_json_str(trimmed, "backend").unwrap_or("unknown");
    let uptime = extract_json_val(trimmed, "uptime_secs").unwrap_or("0");
    let active = extract_json_val(trimmed, "active_count").unwrap_or("0");
    let active_cidr = extract_json_val(trimmed, "active_cidr_count").filter(|v| *v != "null");

    let totals_slice = trimmed
        .find("\"totals\":{")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"totals\":{".len()..];
            sub.find('}').map(|end| &sub[..end])
        })
        .unwrap_or("");
    let ai = extract_json_val(totals_slice, "ai-policy").unwrap_or("0");
    let bf = extract_json_val(totals_slice, "brute-force").unwrap_or("0");
    let rl = extract_json_val(totals_slice, "rate-limit").unwrap_or("0");
    let bc = extract_json_val(totals_slice, "bot-challenge").unwrap_or("0");
    let man = extract_json_val(totals_slice, "manual").unwrap_or("0");
    let waf = extract_json_val(totals_slice, "waf").unwrap_or("0");
    let wrk = extract_json_val(totals_slice, "worker").unwrap_or("0");

    let mut out = String::new();
    out.push_str("LiteHTTPD Firewalld Status\n");
    out.push_str(&format!("  Backend:      {}\n", backend));
    out.push_str(&format!("  Uptime:       {}s\n", uptime));
    if let Some(cidr_n) = active_cidr {
        out.push_str(&format!("  Active bans:  {} ({} CIDR)\n", active, cidr_n));
    } else {
        out.push_str(&format!("  Active bans:  {}\n", active));
    }
    out.push_str(&format!(
        "  Totals:       ai-policy={}  brute-force={}  rate-limit={}  bot-challenge={}  waf={}  worker={}  manual={}\n",
        ai, bf, rl, bc, waf, wrk, man
    ));

    let entries_slice = trimmed
        .find("\"entries\":[")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"entries\":[".len()..];
            sub.rfind(']').map(|end| &sub[..end])
        })
        .unwrap_or("");

    let mut rows: Vec<(&str, &str, String, String, &str)> = Vec::new();
    let mut cursor = entries_slice;
    while let Some(open) = cursor.find('{') {
        let rest = &cursor[open + 1..];
        let close = match rest.find('}') {
            Some(c) => c,
            None => break,
        };
        let obj = &rest[..close];
        let ip = extract_json_str(obj, "ip").unwrap_or("-");
        let src = extract_json_str(obj, "source").unwrap_or("manual");
        if source_filter.map(|want| want == src).unwrap_or(true) {
            let blocked_at = extract_json_val(obj, "blocked_at").unwrap_or("0");
            let ttl = match extract_json_val(obj, "ttl") {
                Some("null") | None => "perm".to_string(),
                Some(v) => format!("{}s", v),
            };
            let rem = match extract_json_val(obj, "remaining_secs") {
                Some("null") | None => "-".to_string(),
                Some(v) => format!("{}s", v),
            };
            rows.push((ip, src, ttl, rem, blocked_at));
        }
        cursor = &rest[close + 1..];
    }

    if let Some(src) = source_filter {
        let matched_cidr = rows.iter().filter(|r| r.0.contains('/')).count();
        out.push_str(&format!(
            "  Filter:       source={} (matched: {}, {} CIDR)\n",
            src,
            rows.len(),
            matched_cidr
        ));
    }

    if rows.is_empty() {
        if let Some(src) = source_filter {
            out.push_str(&format!("\nNo active bans matching source '{}'.\n", src));
        } else {
            out.push_str("\nNo active bans.\n");
        }
        return Ok(out);
    }

    out.push_str(&format!(
        "\n{:<43} {:<15} {:<10} {:<11} {}\n",
        "TARGET", "SOURCE", "TTL", "REMAINING", "BLOCKED_AT"
    ));
    for (ip, src, ttl, rem, blocked_at) in rows {
        out.push_str(&format!(
            "{:<43} {:<15} {:<10} {:<11} {}\n",
            ip, src, ttl, rem, blocked_at
        ));
    }

    Ok(out)
}

#[cfg(test)]
fn render_status_table(json_line: &str) -> Result<String, String> {
    render_status_table_filtered(json_line, None)
}

fn filter_status_json_by_source(json_line: &str, source_filter: &str) -> Result<String, String> {
    let trimmed = json_line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(format!("unexpected status payload: {}", trimmed));
    }
    let entries_key = "\"entries\":[";
    let entries_pos = trimmed
        .find(entries_key)
        .ok_or_else(|| "missing entries field in status payload".to_string())?;
    let prefix = &trimmed[..entries_pos];
    let rest_after_key = &trimmed[entries_pos + entries_key.len()..];
    let entries_end = rest_after_key
        .rfind(']')
        .ok_or_else(|| "unterminated entries array in status payload".to_string())?;
    let entries_slice = &rest_after_key[..entries_end];

    let mut matched: Vec<&str> = Vec::new();
    let mut matched_cidr = 0usize;
    let mut cursor = entries_slice;
    while let Some(open) = cursor.find('{') {
        let rest = &cursor[open + 1..];
        let close = match rest.find('}') {
            Some(c) => c,
            None => break,
        };
        let obj_inner = &rest[..close];
        let obj_full = &cursor[open..open + 1 + close + 1];
        if extract_json_str(obj_inner, "source") == Some(source_filter) {
            if extract_json_str(obj_inner, "ip")
                .map(|s| s.contains('/'))
                .unwrap_or(false)
            {
                matched_cidr += 1;
            }
            matched.push(obj_full);
        }
        cursor = &rest[close + 1..];
    }

    let mut out = String::with_capacity(trimmed.len() + 96);
    out.push_str(prefix);
    out.push_str(&format!(
        "\"filter_source\":\"{}\",\"filtered_count\":{},\"filtered_cidr_count\":{},\"entries\":[",
        json_escape(source_filter),
        matched.len(),
        matched_cidr
    ));
    for (idx, obj) in matched.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(obj);
    }
    out.push_str("]}\n");
    Ok(out)
}

fn query_uds_line_timeout(
    sock_path: &Path,
    cmd: &[u8],
    read_timeout: Duration,
) -> Result<String, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("cannot connect to {}: {}", sock_path.display(), e))?;
    let _ = stream.set_read_timeout(Some(read_timeout));
    let _ = stream.set_write_timeout(Some(CONN_IO_TIMEOUT));
    stream
        .write_all(cmd)
        .map_err(|e| format!("write error on {}: {}", sock_path.display(), e))?;
    let mut reader = BufReader::new(stream);
    match read_bounded_line(&mut reader, MAX_STATUS_RESPONSE_BYTES) {
        Ok(Some(line)) => {
            if line.starts_with("err ") {
                Err(line.trim().to_string())
            } else {
                Ok(line)
            }
        }
        Ok(None) => Err("daemon closed connection without response".to_string()),
        Err(e) => Err(format!("read error on {}: {}", sock_path.display(), e)),
    }
}

fn query_uds_line(sock_path: &Path, cmd: &[u8]) -> Result<String, String> {
    query_uds_line_timeout(sock_path, cmd, CONN_IO_TIMEOUT)
}

fn query_uds_whitelist_text(sock_path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("cannot connect to {}: {}", sock_path.display(), e))?;
    let _ = stream.set_read_timeout(Some(CONN_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONN_IO_TIMEOUT));
    stream
        .write_all(b"wl\nq\n")
        .map_err(|e| format!("write error on {}: {}", sock_path.display(), e))?;
    let mut buf = Vec::new();
    let n = stream
        .take((MAX_STATUS_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read error on {}: {}", sock_path.display(), e))?;
    if n == 0 {
        return Err("daemon closed connection without response".to_string());
    }
    if n > MAX_STATUS_RESPONSE_BYTES {
        return Err("whitelist response exceeded size limit".to_string());
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let trimmed = text.strip_suffix("ok q\n").unwrap_or(&text);
    if trimmed.starts_with("err ") {
        return Err(trimmed.trim().to_string());
    }
    Ok(trimmed.to_string())
}

fn render_whitelist_table(wl_text: &str) -> Result<String, String> {
    let mut lines = wl_text.lines();
    let header = lines
        .next()
        .ok_or_else(|| "empty whitelist response".to_string())?;
    if !header.starts_with("ok wl ") {
        return Err(format!("unexpected whitelist header: {}", header));
    }
    let mut out = String::new();
    out.push_str("LiteHTTPD Firewalld Whitelist\n");
    out.push_str(&format!("  {}\n", header.trim_start_matches("ok wl ")));
    out.push_str(&format!(
        "\n{:<43} {:<10} {:<12} {}\n",
        "TARGET", "ORIGIN", "ADDED_AT", "NOTE"
    ));
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.splitn(4, '\t');
        let target = cols.next().unwrap_or("-");
        let origin = cols.next().unwrap_or("-");
        let added_at = cols.next().unwrap_or("0");
        let note = cols.next().unwrap_or("");
        out.push_str(&format!(
            "{:<43} {:<10} {:<12} {}\n",
            target, origin, added_at, note
        ));
    }
    Ok(out)
}

fn query_status_json(sock_path: &Path) -> Result<String, String> {
    query_uds_line(sock_path, b"sj\n")
}

pub(crate) fn parse_aggregate_from_json(
    json_line: &str,
) -> Option<metrics::FirewalldAggregateSnapshot> {
    let trimmed = json_line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let backend = extract_json_str(trimmed, "backend")
        .unwrap_or("unknown")
        .to_string();
    let uptime_secs = extract_json_val(trimmed, "uptime_secs")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let active_bans = extract_json_val(trimmed, "active_count")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let active_cidr_bans =
        extract_json_val(trimmed, "active_cidr_count").and_then(|v| v.parse::<u64>().ok());
    let totals_slice = trimmed
        .find("\"totals\":{")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"totals\":{".len()..];
            sub.find('}').map(|end| &sub[..end])
        })
        .unwrap_or("");
    let total_ai_policy = extract_json_val(totals_slice, "ai-policy")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_bot_challenge = extract_json_val(totals_slice, "bot-challenge")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_brute_force = extract_json_val(totals_slice, "brute-force")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_rate_limit = extract_json_val(totals_slice, "rate-limit")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_manual = extract_json_val(totals_slice, "manual")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_waf = extract_json_val(totals_slice, "waf")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_worker = extract_json_val(totals_slice, "worker")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    Some(metrics::FirewalldAggregateSnapshot {
        available: true,
        backend,
        uptime_secs,
        active_bans,
        active_cidr_bans,
        total_ai_policy,
        total_bot_challenge,
        total_brute_force,
        total_rate_limit,
        total_manual,
        total_waf,
        total_worker,
    })
}

fn query_aggregate_snapshot(sock_path: &Path) -> metrics::FirewalldAggregateSnapshot {
    if let Ok(line) = query_uds_line(sock_path, b"sa\n") {
        if let Some(snap) = parse_aggregate_from_json(&line) {
            return snap;
        }
    }
    if let Ok(line) = query_status_json(sock_path) {
        if let Some(snap) = parse_aggregate_from_json(&line) {
            return snap;
        }
    }
    metrics::FirewalldAggregateSnapshot::default()
}

pub(crate) fn print_usage() {
    eprintln!(
        "litehttpd-firewalld {}\n\nUsage:\n  litehttpd-firewalld                                         Run firewall daemon\n  litehttpd-firewalld status [OPTIONS]                        Query active bans and source totals\n  litehttpd-firewalld metrics [OPTIONS]                       Read OLS SHM & firewalld aggregate metrics\n  litehttpd-firewalld ban <IP|CIDR> [TTL] [OPTIONS]           Block an IPv4/IPv6 address or canonical CIDR (CIDR: admin only)\n  litehttpd-firewalld unban <IP|CIDR> [OPTIONS]               Unblock an IPv4/IPv6 address or canonical CIDR (admin only)\n  litehttpd-firewalld allow <IP|CIDR> [OPTIONS]               Add IP/CIDR to dynamic whitelist (admin only)\n  litehttpd-firewalld unallow <IP|CIDR> [OPTIONS]             Remove IP/CIDR from dynamic whitelist (admin only)\n  litehttpd-firewalld whitelist [OPTIONS]                     List static and dynamic whitelist entries (admin only)\n  litehttpd-firewalld flush (--source <SRC> | --all --yes)    Flush bans by source or all (admin only)\n\nStatus options:\n  --source <SRC>          Filter displayed entries by source tag\n  --json                  Emit raw JSON status from daemon (UDS 'sj' command)\n  --sock <PATH>           Override Unix domain socket path (default: $LITEHTTPD_FW_SOCK or {})\n\nMetrics options:\n  --prometheus            Emit Prometheus text format (default)\n  --json                  Emit JSON metrics (no IP lists)\n  --metrics-shm <PATH>    Override OLS SHM metrics path (default: $LITEHTTPD_METRICS_PATH or {})\n  --sock <PATH>           Override Unix domain socket path\n\nBan / Unban / Allow / Unallow / Whitelist / Flush options:\n  --source <SRC>          Source tag: ai-policy, bot-challenge, brute-force, manual, rate-limit, waf, worker\n  --ttl <SECS>            Optional ban duration in seconds (1..={}, omit for permanent)\n  --note <TEXT>           Optional whitelist note (no commas/control chars, max {} bytes)\n  --force                 Allow 'allow' to unban a broader parent CIDR ban\n  --json                  Emit raw JSON whitelist from daemon (UDS 'wlj' command)\n  --all                   Flush all active bans (requires --yes)\n  --yes                   Confirm destructive 'flush --all'\n  --sock <PATH>           Override Unix domain socket path\n\nGeneral options:\n  -V, --version           Print version\n  -h, --help              Show this help message",
        VERSION,
        DEFAULT_SOCK_PATH,
        metrics::DEFAULT_METRICS_SHM_PATH,
        MAX_TTL_SECS,
        persist::MAX_WHITELIST_NOTE_BYTES
    );
}

#[derive(Debug, PartialEq, Eq)]
enum CliParseError {
    Help,
    Error(String),
}

#[derive(Debug, PartialEq, Eq)]
struct BanCliArgs {
    ip: String,
    ttl: Option<u64>,
    source: String,
    sock_override: Option<String>,
}

fn parse_ban_args(args: &[String]) -> Result<BanCliArgs, CliParseError> {
    let mut ip: Option<String> = None;
    let mut ttl: Option<u64> = None;
    let mut source = "manual".to_string();
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--source requires a source name".to_string(),
                    ));
                }
                let s = args[i].trim();
                if !is_known_source(s) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        s,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source = s.to_string();
            }
            s if s.starts_with("--source=") => {
                let v = s["--source=".len()..].trim();
                if !is_known_source(v) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        v,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source = v.to_string();
            }
            "--ttl" => {
                if ttl.is_some() {
                    return Err(CliParseError::Error("duplicate TTL argument".to_string()));
                }
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--ttl requires a duration in seconds".to_string(),
                    ));
                }
                let v = args[i]
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| CliParseError::Error(format!("invalid ttl '{}'", args[i])))?;
                if v == 0 || v > MAX_TTL_SECS {
                    return Err(CliParseError::Error(format!(
                        "ttl {} out of range (1..={})",
                        v, MAX_TTL_SECS
                    )));
                }
                ttl = Some(v);
            }
            s if s.starts_with("--ttl=") => {
                if ttl.is_some() {
                    return Err(CliParseError::Error("duplicate TTL argument".to_string()));
                }
                let raw = s["--ttl=".len()..].trim();
                let v = raw
                    .parse::<u64>()
                    .map_err(|_| CliParseError::Error(format!("invalid ttl '{}'", raw)))?;
                if v == 0 || v > MAX_TTL_SECS {
                    return Err(CliParseError::Error(format!(
                        "ttl {} out of range (1..={})",
                        v, MAX_TTL_SECS
                    )));
                }
                ttl = Some(v);
            }
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other if other.starts_with('-') => {
                return Err(CliParseError::Error(format!(
                    "unknown ban option '{}'",
                    other
                )));
            }
            pos => {
                if ip.is_none() {
                    ip = Some(pos.trim().to_string());
                } else if ttl.is_none() {
                    let v = pos
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| CliParseError::Error(format!("invalid ttl '{}'", pos)))?;
                    if v == 0 || v > MAX_TTL_SECS {
                        return Err(CliParseError::Error(format!(
                            "ttl {} out of range (1..={})",
                            v, MAX_TTL_SECS
                        )));
                    }
                    ttl = Some(v);
                } else {
                    return Err(CliParseError::Error(format!(
                        "unexpected extra argument '{}'",
                        pos
                    )));
                }
            }
        }
        i += 1;
    }

    let raw_ip =
        ip.ok_or_else(|| CliParseError::Error("ban requires an IP or CIDR address".to_string()))?;
    // Validate canonical syntax and absolute prefix floors on the CLI; the daemon
    // enforces its configured LITEHTTPD_FW_MIN_CIDR_V4 / _V6 limits authoritatively.
    let target = cidr::parse_target(
        &raw_ip,
        cidr::ABSOLUTE_MIN_CIDR_V4,
        cidr::ABSOLUTE_MIN_CIDR_V6,
    )
    .map_err(CliParseError::Error)?;
    Ok(BanCliArgs {
        ip: target.to_string(),
        ttl,
        source,
        sock_override,
    })
}

fn format_ban_wire_cmd(args: &BanCliArgs) -> String {
    match args.ttl {
        Some(secs) => format!("b,{},{},{}\n", args.ip, secs, args.source),
        None if args.source == "manual" => format!("b,{}\n", args.ip),
        None => format!("b,{},perm,{}\n", args.ip, args.source),
    }
}

pub(crate) fn run_ban_cli(args: &[String]) -> i32 {
    let parsed = match parse_ban_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    let wire = format_ban_wire_cmd(&parsed);
    match query_uds_line_timeout(
        Path::new(&sock_path_str),
        wire.as_bytes(),
        CLI_MUTATION_TIMEOUT,
    ) {
        Ok(resp) if resp.starts_with("ok b ") => {
            print!("{}", resp);
            0
        }
        Ok(resp) => {
            eprintln!("error: unexpected ban response '{}'", resp.trim());
            1
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct UnbanCliArgs {
    ip: String,
    sock_override: Option<String>,
}

fn parse_unban_args(args: &[String]) -> Result<UnbanCliArgs, CliParseError> {
    let mut ip: Option<String> = None;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other if other.starts_with('-') => {
                return Err(CliParseError::Error(format!(
                    "unknown unban option '{}'",
                    other
                )));
            }
            pos => {
                if ip.is_none() {
                    ip = Some(pos.trim().to_string());
                } else {
                    return Err(CliParseError::Error(format!(
                        "unexpected extra argument '{}'",
                        pos
                    )));
                }
            }
        }
        i += 1;
    }

    let raw_ip =
        ip.ok_or_else(|| CliParseError::Error("unban requires an IP or CIDR address".to_string()))?;
    let target = cidr::parse_target(
        &raw_ip,
        cidr::ABSOLUTE_MIN_CIDR_V4,
        cidr::ABSOLUTE_MIN_CIDR_V6,
    )
    .map_err(CliParseError::Error)?;
    Ok(UnbanCliArgs {
        ip: target.to_string(),
        sock_override,
    })
}

pub(crate) fn run_unban_cli(args: &[String]) -> i32 {
    let parsed = match parse_unban_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    let wire = format!("u,{}\n", parsed.ip);
    match query_uds_line_timeout(
        Path::new(&sock_path_str),
        wire.as_bytes(),
        CLI_MUTATION_TIMEOUT,
    ) {
        Ok(resp) if resp.starts_with("ok u ") => {
            print!("{}", resp);
            0
        }
        Ok(resp) => {
            eprintln!("error: unexpected unban response '{}'", resp.trim());
            1
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct AllowCliArgs {
    target: String,
    note: String,
    force: bool,
    sock_override: Option<String>,
}

fn validate_cli_whitelist_note(raw: &str) -> Result<String, CliParseError> {
    let trimmed = raw.trim();
    if trimmed.len() > persist::MAX_WHITELIST_NOTE_BYTES {
        return Err(CliParseError::Error(format!(
            "whitelist note exceeds {} bytes",
            persist::MAX_WHITELIST_NOTE_BYTES
        )));
    }
    if trimmed.contains(',') {
        return Err(CliParseError::Error(
            "whitelist note must not contain ','".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(CliParseError::Error(
            "whitelist note must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_allow_args(args: &[String]) -> Result<AllowCliArgs, CliParseError> {
    let mut target_raw: Option<String> = None;
    let mut note = String::new();
    let mut force = false;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--note" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--note requires a text argument".to_string(),
                    ));
                }
                note = validate_cli_whitelist_note(&args[i])?;
            }
            s if s.starts_with("--note=") => {
                note = validate_cli_whitelist_note(&s["--note=".len()..])?;
            }
            "--force" => force = true,
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other if other.starts_with('-') => {
                return Err(CliParseError::Error(format!(
                    "unknown allow option '{}'",
                    other
                )));
            }
            pos => {
                if target_raw.is_none() {
                    target_raw = Some(pos.trim().to_string());
                } else {
                    return Err(CliParseError::Error(format!(
                        "unexpected extra argument '{}'",
                        pos
                    )));
                }
            }
        }
        i += 1;
    }

    let raw = target_raw
        .ok_or_else(|| CliParseError::Error("allow requires an IP or CIDR address".to_string()))?;
    let parsed = cidr::parse_target(&raw, 1, 1).map_err(CliParseError::Error)?;
    Ok(AllowCliArgs {
        target: parsed.to_string(),
        note,
        force,
        sock_override,
    })
}

fn format_allow_wire_cmd(args: &AllowCliArgs) -> String {
    if args.force {
        format!("wa,{},{},force\n", args.target, args.note)
    } else if args.note == "force" {
        // Trailing empty 4th field disambiguates literal note "force" from force flag.
        format!("wa,{},{},\n", args.target, args.note)
    } else if !args.note.is_empty() {
        format!("wa,{},{}\n", args.target, args.note)
    } else {
        format!("wa,{}\n", args.target)
    }
}

pub(crate) fn run_allow_cli(args: &[String]) -> i32 {
    let parsed = match parse_allow_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    let wire = format_allow_wire_cmd(&parsed);
    match query_uds_line_timeout(
        Path::new(&sock_path_str),
        wire.as_bytes(),
        CLI_MUTATION_TIMEOUT,
    ) {
        Ok(resp) if resp.starts_with("ok wa ") => {
            print!("{}", resp);
            0
        }
        Ok(resp) => {
            eprintln!("error: unexpected allow response '{}'", resp.trim());
            1
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct UnallowCliArgs {
    target: String,
    sock_override: Option<String>,
}

fn parse_unallow_args(args: &[String]) -> Result<UnallowCliArgs, CliParseError> {
    let mut target_raw: Option<String> = None;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other if other.starts_with('-') => {
                return Err(CliParseError::Error(format!(
                    "unknown unallow option '{}'",
                    other
                )));
            }
            pos => {
                if target_raw.is_none() {
                    target_raw = Some(pos.trim().to_string());
                } else {
                    return Err(CliParseError::Error(format!(
                        "unexpected extra argument '{}'",
                        pos
                    )));
                }
            }
        }
        i += 1;
    }

    let raw = target_raw.ok_or_else(|| {
        CliParseError::Error("unallow requires an IP or CIDR address".to_string())
    })?;
    let parsed = cidr::parse_target(&raw, 1, 1).map_err(CliParseError::Error)?;
    Ok(UnallowCliArgs {
        target: parsed.to_string(),
        sock_override,
    })
}

pub(crate) fn run_unallow_cli(args: &[String]) -> i32 {
    let parsed = match parse_unallow_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    let wire = format!("wd,{}\n", parsed.target);
    match query_uds_line_timeout(
        Path::new(&sock_path_str),
        wire.as_bytes(),
        CLI_MUTATION_TIMEOUT,
    ) {
        Ok(resp) if resp.starts_with("ok wd ") => {
            print!("{}", resp);
            0
        }
        Ok(resp) => {
            eprintln!("error: unexpected unallow response '{}'", resp.trim());
            1
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct WhitelistCliArgs {
    json_mode: bool,
    sock_override: Option<String>,
}

fn parse_whitelist_args(args: &[String]) -> Result<WhitelistCliArgs, CliParseError> {
    let mut json_mode = false;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other => {
                return Err(CliParseError::Error(format!(
                    "unknown whitelist option '{}'",
                    other
                )));
            }
        }
        i += 1;
    }
    Ok(WhitelistCliArgs {
        json_mode,
        sock_override,
    })
}

pub(crate) fn run_whitelist_cli(args: &[String]) -> i32 {
    let parsed = match parse_whitelist_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    if parsed.json_mode {
        match query_uds_line(Path::new(&sock_path_str), b"wlj\n") {
            Ok(line) => {
                print!("{}", line);
                0
            }
            Err(e) => {
                eprintln!("error: {}", e);
                1
            }
        }
    } else {
        match query_uds_whitelist_text(Path::new(&sock_path_str))
            .and_then(|txt| render_whitelist_table(&txt))
        {
            Ok(table) => {
                print!("{}", table);
                0
            }
            Err(e) => {
                eprintln!("error: {}", e);
                1
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum FlushCliTarget {
    All,
    Source(String),
}

#[derive(Debug, PartialEq, Eq)]
struct FlushCliArgs {
    target: FlushCliTarget,
    sock_override: Option<String>,
}

fn parse_flush_args(args: &[String]) -> Result<FlushCliArgs, CliParseError> {
    let mut want_all = false;
    let mut confirmed_yes = false;
    let mut source: Option<String> = None;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--all" => want_all = true,
            "--yes" => confirmed_yes = true,
            "--source" => {
                if source.is_some() {
                    return Err(CliParseError::Error(
                        "duplicate --source option".to_string(),
                    ));
                }
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--source requires a source name".to_string(),
                    ));
                }
                let s = args[i].trim();
                if !is_known_source(s) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        s,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source = Some(s.to_string());
            }
            s if s.starts_with("--source=") => {
                if source.is_some() {
                    return Err(CliParseError::Error(
                        "duplicate --source option".to_string(),
                    ));
                }
                let v = s["--source=".len()..].trim();
                if !is_known_source(v) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        v,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source = Some(v.to_string());
            }
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other => {
                return Err(CliParseError::Error(format!(
                    "unknown flush option '{}'",
                    other
                )));
            }
        }
        i += 1;
    }

    if want_all && source.is_some() {
        return Err(CliParseError::Error(
            "--all and --source cannot be used together".to_string(),
        ));
    }
    let target = if want_all {
        if !confirmed_yes {
            return Err(CliParseError::Error(
                "'flush --all' requires --yes confirmation to clear all bans".to_string(),
            ));
        }
        FlushCliTarget::All
    } else if let Some(src) = source {
        FlushCliTarget::Source(src)
    } else {
        return Err(CliParseError::Error(
            "flush requires either --source <SRC> or --all --yes".to_string(),
        ));
    };

    Ok(FlushCliArgs {
        target,
        sock_override,
    })
}

fn flush_response_failed_count(resp: &str) -> Option<usize> {
    for tok in resp.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("failed=") {
            return rest.parse::<usize>().ok();
        }
    }
    None
}

pub(crate) fn run_flush_cli(args: &[String]) -> i32 {
    let parsed = match parse_flush_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };
    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    let wire = match &parsed.target {
        FlushCliTarget::All => "f,all\n".to_string(),
        FlushCliTarget::Source(src) => format!("f,source:{}\n", src),
    };
    match query_uds_line_timeout(
        Path::new(&sock_path_str),
        wire.as_bytes(),
        CLI_FLUSH_TIMEOUT,
    ) {
        Ok(resp) => {
            print!("{}", resp);
            match flush_response_failed_count(&resp) {
                Some(0) => 0,
                Some(n) => {
                    eprintln!(
                        "error: flush completed with {} failed unblock(s); remaining entries retained",
                        n
                    );
                    1
                }
                None => {
                    eprintln!("error: unexpected flush response '{}'", resp.trim());
                    1
                }
            }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

pub(crate) fn run_metrics_cli(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut sock_override: Option<String> = None;
    let mut shm_override: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--prometheus" => json_mode = false,
            "--json" => json_mode = true,
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --sock requires a path argument");
                    return 1;
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "--metrics-shm" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --metrics-shm requires a path argument");
                    return 1;
                }
                shm_override = Some(PathBuf::from(&args[i]));
            }
            s if s.starts_with("--metrics-shm=") => {
                shm_override = Some(PathBuf::from(&s["--metrics-shm=".len()..]));
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                eprintln!("error: unknown metrics option '{}'", other);
                print_usage();
                return 1;
            }
        }
        i += 1;
    }

    let shm_path = shm_override.unwrap_or_else(metrics::ShmReader::default_path);
    let sock_path_str = sock_override.unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });

    let shm = metrics::ShmReader::read_once(&shm_path);
    let fw = query_aggregate_snapshot(Path::new(&sock_path_str));
    if json_mode {
        print!("{}", metrics::render_json(shm.as_ref(), &fw));
    } else {
        print!("{}", metrics::render_prometheus(shm.as_ref(), &fw));
    }
    0
}

#[derive(Debug, PartialEq, Eq)]
struct StatusCliArgs {
    json_mode: bool,
    source_filter: Option<String>,
    sock_override: Option<String>,
}

fn parse_status_args(args: &[String]) -> Result<StatusCliArgs, CliParseError> {
    let mut json_mode = false;
    let mut source_filter: Option<String> = None;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--source" => {
                if source_filter.is_some() {
                    return Err(CliParseError::Error(
                        "duplicate --source option".to_string(),
                    ));
                }
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--source requires a source name".to_string(),
                    ));
                }
                let s = args[i].trim();
                if !is_known_source(s) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        s,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source_filter = Some(s.to_string());
            }
            s if s.starts_with("--source=") => {
                if source_filter.is_some() {
                    return Err(CliParseError::Error(
                        "duplicate --source option".to_string(),
                    ));
                }
                let v = s["--source=".len()..].trim();
                if !is_known_source(v) {
                    return Err(CliParseError::Error(format!(
                        "unknown source '{}' (valid: {})",
                        v,
                        KNOWN_SOURCES.join(", ")
                    )));
                }
                source_filter = Some(v.to_string());
            }
            "--sock" => {
                i += 1;
                if i >= args.len() {
                    return Err(CliParseError::Error(
                        "--sock requires a path argument".to_string(),
                    ));
                }
                sock_override = Some(args[i].clone());
            }
            s if s.starts_with("--sock=") => {
                sock_override = Some(s["--sock=".len()..].to_string());
            }
            "-h" | "--help" => return Err(CliParseError::Help),
            other => {
                return Err(CliParseError::Error(format!(
                    "unknown status option '{}'",
                    other
                )));
            }
        }
        i += 1;
    }

    Ok(StatusCliArgs {
        json_mode,
        source_filter,
        sock_override,
    })
}

pub(crate) fn run_status_cli(args: &[String]) -> i32 {
    let parsed = match parse_status_args(args) {
        Ok(v) => v,
        Err(CliParseError::Help) => {
            print_usage();
            return 0;
        }
        Err(CliParseError::Error(msg)) => {
            eprintln!("error: {}", msg);
            return 1;
        }
    };

    let sock_path_str = parsed.sock_override.clone().unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    match query_status_json(Path::new(&sock_path_str)) {
        Ok(line) => {
            if parsed.json_mode {
                if let Some(ref src) = parsed.source_filter {
                    match filter_status_json_by_source(&line, src) {
                        Ok(filtered) => {
                            print!("{}", filtered);
                            0
                        }
                        Err(e) => {
                            eprintln!("error: {}", e);
                            1
                        }
                    }
                } else {
                    print!("{}", line);
                    0
                }
            } else {
                match render_status_table_filtered(&line, parsed.source_filter.as_deref()) {
                    Ok(table) => {
                        print!("{}", table);
                        0
                    }
                    Err(e) => {
                        eprintln!("error: {}", e);
                        1
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::auth::bind_secure_socket;
    use crate::protocol::{handle_conn, process_command};
    use crate::state::test_support::{make_test_ctx, MockBackend};

    #[test]
    fn aggregate_command_tracks_totals_without_exposing_ip_list() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        assert_eq!(
            process_command("b,203.0.113.55,120,bot-challenge", &ctx),
            "ok b 203.0.113.55\n"
        );
        let sa = process_command("sa", &ctx);
        assert!(sa.contains("\"active_count\":1"));
        assert!(sa.contains("\"bot-challenge\":1"));
        assert!(!sa.contains("203.0.113.55"));
        assert!(!sa.contains("\"entries\""));

        let snap = parse_aggregate_from_json(&sa).unwrap();
        assert!(snap.available);
        assert_eq!(snap.active_bans, 1);
        assert_eq!(snap.total_bot_challenge, 1);
        assert_eq!(ctx.agg_snapshot.read().unwrap().active_bans, 1);
    }

    #[test]
    fn source_tags_sj_json_and_cli_status_roundtrip() {
        let base = std::env::temp_dir().join(format!("litehttpd-fw-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = base.join("firewall.sock");

        let listener = bind_secure_socket(&sock, None).expect("bind should succeed");
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);

        assert_eq!(
            process_command("b,203.0.113.10,300,rate-limit", &ctx),
            "ok b 203.0.113.10\n"
        );
        assert_eq!(
            process_command("b,203.0.113.11,600,bot-challenge", &ctx),
            "ok b 203.0.113.11\n"
        );
        assert_eq!(
            process_command("b,203.0.113.12,60,brute-force", &ctx),
            "ok b 203.0.113.12\n"
        );
        // Unknown source falls back safely to "manual"
        assert_eq!(
            process_command("b,203.0.113.13,60,bogus-src", &ctx),
            "ok b 203.0.113.13\n"
        );
        assert_eq!(
            ctx.state.lock().unwrap().blocked["203.0.113.13"].source,
            "manual"
        );
        assert!(process_command("sj,extra", &ctx).starts_with("err unknown:"));

        let srv_ctx = ctx.clone();
        let server = std::thread::spawn(move || {
            if let Some(Ok(s)) = listener.incoming().next() {
                handle_conn(s, &srv_ctx);
            }
        });

        let json_line = query_status_json(&sock).expect("sj query should succeed");
        server.join().unwrap();

        assert!(json_line.contains("\"backend\":\"mock\""));
        assert!(json_line.contains("\"active_count\":4"));
        assert!(json_line.contains("\"rate-limit\":1"));
        assert!(json_line.contains("\"bot-challenge\":1"));
        assert!(json_line.contains("\"brute-force\":1"));
        assert!(json_line.contains("\"manual\":1"));
        assert!(json_line.contains("\"ip\":\"203.0.113.10\",\"source\":\"rate-limit\""));

        let table = render_status_table(&json_line).expect("table render should succeed");
        assert!(table.contains("LiteHTTPD Firewalld Status"));
        assert!(table.contains("203.0.113.10"));
        assert!(table.contains("bot-challenge"));
        assert!(table.contains("brute-force=1"));
        assert!(table.contains("ai-policy=0"));
        assert!(table.contains("waf=0"));
        assert!(table.contains("worker=0"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_ops_arg_parsers_and_uds_roundtrip() {
        let s = |vals: &[&str]| -> Vec<String> { vals.iter().map(|x| (*x).to_string()).collect() };

        // ban parsing
        let b1 = parse_ban_args(&s(&["203.0.113.5", "600", "--source", "brute-force"])).unwrap();
        assert_eq!(b1.ip, "203.0.113.5");
        assert_eq!(b1.ttl, Some(600));
        assert_eq!(b1.source, "brute-force");
        assert_eq!(format_ban_wire_cmd(&b1), "b,203.0.113.5,600,brute-force\n");

        let b2 = parse_ban_args(&s(&["::ffff:203.0.113.6"])).unwrap();
        assert_eq!(b2.ip, "203.0.113.6");
        assert_eq!(b2.ttl, None);
        assert_eq!(b2.source, "manual");
        assert_eq!(format_ban_wire_cmd(&b2), "b,203.0.113.6\n");

        let b3 = parse_ban_args(&s(&["203.0.113.7", "--source=rate-limit"])).unwrap();
        assert_eq!(format_ban_wire_cmd(&b3), "b,203.0.113.7,perm,rate-limit\n");

        // Canonical CIDR accepted on CLI; non-canonical, too-broad (< /8), bad source, zero TTL rejected
        let b_cidr = parse_ban_args(&s(&["203.0.113.0/24", "600"])).unwrap();
        assert_eq!(b_cidr.ip, "203.0.113.0/24");
        assert_eq!(b_cidr.ttl, Some(600));
        assert_eq!(
            format_ban_wire_cmd(&b_cidr),
            "b,203.0.113.0/24,600,manual\n"
        );
        let b_cidr_v6 = parse_ban_args(&s(&["2001:0db8::/32"])).unwrap();
        assert_eq!(b_cidr_v6.ip, "2001:db8::/32");
        assert!(matches!(
            parse_ban_args(&s(&["203.0.113.55/24"])),
            Err(CliParseError::Error(ref m)) if m.contains("use 203.0.113.0/24")
        ));
        assert!(matches!(
            parse_ban_args(&s(&["203.0.0.0/7"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_ban_args(&s(&["203.0.113.5", "--source", "bogus"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_ban_args(&s(&["203.0.113.5", "0"])),
            Err(CliParseError::Error(_))
        ));

        // unban parsing (IP & canonical CIDR)
        let u1 = parse_unban_args(&s(&["2001:0db8::0001", "--sock=/tmp/fw.sock"])).unwrap();
        assert_eq!(u1.ip, "2001:db8::1");
        assert_eq!(u1.sock_override.as_deref(), Some("/tmp/fw.sock"));
        let u2 = parse_unban_args(&s(&["203.0.113.0/24"])).unwrap();
        assert_eq!(u2.ip, "203.0.113.0/24");
        assert!(matches!(
            parse_unban_args(&s(&["203.0.113.9/24"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_unban_args(&s(&[])),
            Err(CliParseError::Error(_))
        ));

        // flush parsing: --all without --yes MUST be rejected; --all + --source MUST be rejected
        assert!(matches!(
            parse_flush_args(&s(&["--all"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_flush_args(&s(&["--all", "--yes", "--source", "manual"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_flush_args(&s(&["--source", "invalid-src"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_flush_args(&s(&[])),
            Err(CliParseError::Error(_))
        ));
        let f_all = parse_flush_args(&s(&["--all", "--yes"])).unwrap();
        assert_eq!(f_all.target, FlushCliTarget::All);
        let f_src = parse_flush_args(&s(&["--source=bot-challenge"])).unwrap();
        assert_eq!(
            f_src.target,
            FlushCliTarget::Source("bot-challenge".to_string())
        );

        assert_eq!(
            flush_response_failed_count("ok f removed=3 failed=0\n"),
            Some(0)
        );
        assert_eq!(
            flush_response_failed_count("ok f removed=2 failed=1 persist=deferred\n"),
            Some(1)
        );

        // Live UDS roundtrip for run_ban_cli / run_unban_cli / run_flush_cli
        let base = std::env::temp_dir().join(format!("litehttpd-fw-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = base.join("firewall.sock");
        let sock_str = sock.to_string_lossy().to_string();

        let listener = bind_secure_socket(&sock, None).expect("bind should succeed");
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        let srv_ctx = ctx.clone();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                handle_conn(stream.unwrap(), &srv_ctx);
            }
        });

        assert_eq!(
            run_ban_cli(&s(&[
                "203.0.113.90",
                "300",
                "--source",
                "rate-limit",
                "--sock",
                &sock_str
            ])),
            0
        );
        assert_eq!(
            run_ban_cli(&s(&[
                "203.0.113.91",
                "--source",
                "manual",
                "--sock",
                &sock_str
            ])),
            0
        );
        assert_eq!(run_unban_cli(&s(&["203.0.113.91", "--sock", &sock_str])), 0);
        assert_eq!(
            run_flush_cli(&s(&["--all", "--yes", "--sock", &sock_str])),
            0
        );
        server.join().unwrap();
        assert!(ctx.state.lock().unwrap().blocked.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn status_source_filter_parses_and_filters_table_and_json() {
        let s = |vals: &[&str]| -> Vec<String> { vals.iter().map(|x| (*x).to_string()).collect() };

        let st1 = parse_status_args(&s(&["--source", "manual", "--json"])).unwrap();
        assert!(st1.json_mode);
        assert_eq!(st1.source_filter.as_deref(), Some("manual"));

        let st2 = parse_status_args(&s(&["--source=rate-limit", "--sock=/tmp/x.sock"])).unwrap();
        assert!(!st2.json_mode);
        assert_eq!(st2.source_filter.as_deref(), Some("rate-limit"));
        assert_eq!(st2.sock_override.as_deref(), Some("/tmp/x.sock"));

        // Reject unknown and duplicate --source
        assert!(matches!(
            parse_status_args(&s(&["--source", "bogus"])),
            Err(CliParseError::Error(_))
        ));
        assert!(matches!(
            parse_status_args(&s(&["--source", "manual", "--source=rate-limit"])),
            Err(CliParseError::Error(_))
        ));

        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        assert_eq!(
            process_command("b,203.0.113.0/24,300,manual", &ctx),
            "ok b 203.0.113.0/24\n"
        );
        assert_eq!(
            process_command("b,192.0.2.10,120,rate-limit", &ctx),
            "ok b 192.0.2.10\n"
        );
        let sj = process_command("sj", &ctx);

        // Table filter for manual shows CIDR and omits rate-limit IP
        let tbl_manual = render_status_table_filtered(&sj, Some("manual")).unwrap();
        assert!(tbl_manual.contains("Active bans:  2 (1 CIDR)"));
        assert!(tbl_manual.contains("Filter:       source=manual (matched: 1, 1 CIDR)"));
        assert!(tbl_manual.contains("203.0.113.0/24"));
        assert!(!tbl_manual.contains("192.0.2.10"));

        // Table filter with zero matches displays explicit message
        let tbl_empty = render_status_table_filtered(&sj, Some("brute-force")).unwrap();
        assert!(tbl_empty.contains("No active bans matching source 'brute-force'."));

        // JSON filter preserves global totals & emits filtered entries cleanly
        let json_rl = filter_status_json_by_source(&sj, "rate-limit").unwrap();
        assert!(json_rl.contains("\"active_count\":2"));
        assert!(json_rl.contains("\"active_cidr_count\":1"));
        assert!(json_rl.contains("\"filter_source\":\"rate-limit\""));
        assert!(json_rl.contains("\"filtered_count\":1,\"filtered_cidr_count\":0"));
        assert!(json_rl.contains("192.0.2.10"));
        assert!(!json_rl.contains("203.0.113.0/24"));

        let json_manual = filter_status_json_by_source(&sj, "manual").unwrap();
        assert!(json_manual.contains("\"filtered_count\":1,\"filtered_cidr_count\":1"));

        let json_empty = filter_status_json_by_source(&sj, "bot-challenge").unwrap();
        assert!(
            json_empty.contains("\"filtered_count\":0,\"filtered_cidr_count\":0,\"entries\":[]}")
        );
    }

    #[test]
    fn allow_unallow_whitelist_cli_parsers_and_uds_roundtrip() {
        let s = |vals: &[&str]| -> Vec<String> { vals.iter().map(|x| (*x).to_string()).collect() };

        let a1 = parse_allow_args(&s(&["203.0.113.5"])).unwrap();
        assert_eq!(format_allow_wire_cmd(&a1), "wa,203.0.113.5\n");
        let a2 = parse_allow_args(&s(&["203.0.113.0/24", "--note", "office"])).unwrap();
        assert_eq!(format_allow_wire_cmd(&a2), "wa,203.0.113.0/24,office\n");
        let a3 = parse_allow_args(&s(&["203.0.113.5", "--force"])).unwrap();
        assert_eq!(format_allow_wire_cmd(&a3), "wa,203.0.113.5,,force\n");
        let a4 = parse_allow_args(&s(&["10.0.0.0/8", "--note=rfc1918", "--force"])).unwrap();
        assert_eq!(format_allow_wire_cmd(&a4), "wa,10.0.0.0/8,rfc1918,force\n");

        // Reject comma, control char, oversized note, and non-canonical CIDR
        assert!(parse_allow_args(&s(&["203.0.113.5", "--note", "bad,note"])).is_err());
        assert!(parse_allow_args(&s(&["203.0.113.5", "--note", "bad\nnote"])).is_err());
        let big = "x".repeat(persist::MAX_WHITELIST_NOTE_BYTES + 1);
        assert!(parse_allow_args(&s(&["203.0.113.5", "--note", &big])).is_err());
        assert!(parse_allow_args(&s(&["203.0.113.5/24"])).is_err());

        let ua = parse_unallow_args(&s(&["::ffff:203.0.113.5"])).unwrap();
        assert_eq!(ua.target, "203.0.113.5");
        assert!(parse_unallow_args(&s(&[])).is_err());

        let w1 = parse_whitelist_args(&s(&["--json", "--sock=/tmp/fw.sock"])).unwrap();
        assert!(w1.json_mode);
        assert_eq!(w1.sock_override.as_deref(), Some("/tmp/fw.sock"));

        // Live UDS roundtrip for allow, whitelist, whitelist --json, unallow
        let base = std::env::temp_dir().join(format!("litehttpd-fw-wl-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = base.join("firewall.sock");
        let sock_str = sock.to_string_lossy().to_string();

        let listener = bind_secure_socket(&sock, None).expect("bind should succeed");
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        let srv_ctx = ctx.clone();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                handle_conn(stream.unwrap(), &srv_ctx);
            }
        });

        assert_eq!(
            run_allow_cli(&s(&["203.0.113.40", "--note", "vpn", "--sock", &sock_str])),
            0
        );
        assert_eq!(run_whitelist_cli(&s(&["--sock", &sock_str])), 0);
        assert_eq!(run_whitelist_cli(&s(&["--json", "--sock", &sock_str])), 0);
        assert_eq!(
            run_unallow_cli(&s(&["203.0.113.40", "--sock", &sock_str])),
            0
        );
        server.join().unwrap();
        assert!(ctx.state.lock().unwrap().dynamic_whitelist.is_empty());

        let _ = std::fs::remove_dir_all(&base);
    }
}
