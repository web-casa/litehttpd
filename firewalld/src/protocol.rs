//! UDS line framing, connection handling, command dispatch, and JSON builders.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use crate::auth::peer_auth;
use crate::auth::PeerAuth;
use crate::state::{
    build_aggregate_snapshot, dynamic_whitelist_conflict, is_known_source, lock_op, lock_state,
    parse_ttl, publish_aggregate_snapshot, snapshot_entries, snapshot_whitelist, BlockEntry,
    DaemonCtx, WhitelistEntry, KNOWN_SOURCES, MAX_WA_UNBAN_CONFLICTS, MAX_WHITELIST_ENTRIES,
    NON_ADMIN_MAX_TTL_SECS, WORKER_ALLOWED_SOURCES,
};
use crate::{cidr, persist};

pub(crate) const MAX_LINE_BYTES: usize = 512;
pub(crate) const CONN_IO_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const MAX_CONN_LIFETIME: Duration = Duration::from_secs(30);
pub(crate) const MAX_COMMANDS_PER_CONN_NON_ADMIN: usize = 256;
pub(crate) const MAX_COMMANDS_PER_CONN_ADMIN: usize = 4096;
pub(crate) const MAX_CONSECUTIVE_EMPTY_LINES: usize = 3;

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn build_aggregate_json(ctx: &DaemonCtx, now: SystemTime) -> String {
    let snap = {
        let st = lock_state(&ctx.state);
        build_aggregate_snapshot(&st, ctx.backend.name(), ctx.started_at, now)
    };
    publish_aggregate_snapshot(&ctx.agg_snapshot, snap.clone());
    format!(
        "{{\"backend\":\"{}\",\"uptime_secs\":{},\"active_count\":{},\"active_cidr_count\":{},\"totals\":{{\"ai-policy\":{},\"bot-challenge\":{},\"brute-force\":{},\"manual\":{},\"rate-limit\":{},\"waf\":{},\"worker\":{}}}}}\n",
        json_escape(&snap.backend),
        snap.uptime_secs,
        snap.active_bans,
        snap.active_cidr_bans.unwrap_or(0),
        snap.total_ai_policy,
        snap.total_bot_challenge,
        snap.total_brute_force,
        snap.total_manual,
        snap.total_rate_limit,
        snap.total_waf,
        snap.total_worker
    )
}

pub(crate) fn build_status_json(ctx: &DaemonCtx, now: SystemTime) -> String {
    let st = lock_state(&ctx.state);
    let uptime_secs = now
        .duration_since(ctx.started_at)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut entries: Vec<&BlockEntry> = st.blocked.values().collect();
    entries.sort_by(|a, b| a.ip.cmp(&b.ip));
    let active_cidr_count = entries.iter().filter(|e| e.target.is_cidr()).count();

    let mut out = String::new();
    out.push_str(&format!(
        "{{\"backend\":\"{}\",\"uptime_secs\":{},\"active_count\":{},\"active_cidr_count\":{},\"totals\":{{",
        json_escape(ctx.backend.name()),
        uptime_secs,
        entries.len(),
        active_cidr_count
    ));
    for (idx, src) in KNOWN_SOURCES.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let count = st.totals.get(*src).copied().unwrap_or(0);
        out.push_str(&format!("\"{}\":{}", src, count));
    }
    out.push_str("},\"entries\":[");
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let blocked_at = e
            .blocked_at
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ttl_json = match e.ttl {
            Some(t) => t.to_string(),
            None => "null".to_string(),
        };
        let rem_json = match e.expires_at {
            Some(exp) => exp
                .duration_since(now)
                .map(|d| d.as_secs())
                .unwrap_or(0)
                .to_string(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "{{\"ip\":\"{}\",\"source\":\"{}\",\"blocked_at\":{},\"ttl\":{},\"remaining_secs\":{}}}",
            json_escape(&e.ip),
            json_escape(&e.source),
            blocked_at,
            ttl_json,
            rem_json
        ));
    }
    out.push_str("]}\n");
    out
}

/// Read a single newline-delimited command bounded by `max_len` so a
/// fragmented UDS stream never splits `b,ip,ttl\n` across two commands, an
/// unterminated EOF frame is never executed as a truncated command, and an
/// abusive peer cannot force unbounded memory allocation.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_len + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if !buf.ends_with(b"\n") {
        if buf.len() > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line too long",
            ));
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "unterminated line",
        ));
    }
    if buf.len() > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "line too long",
        ));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// Read a single newline-delimited command bounded by both `max_len` and an
/// absolute wall-clock `deadline`, clamping the underlying read timeout before
/// each underlying fill so a slow-drip peer cannot hold a slot past `deadline`.
pub(crate) fn read_bounded_line_with_deadline<R: Read>(
    reader: &mut BufReader<R>,
    max_len: usize,
    deadline: Instant,
    mut set_timeout: impl FnMut(&R, Duration),
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection timeout",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let timeout = CONN_IO_TIMEOUT.min(remaining);
        if timeout.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connection timeout",
            ));
        }
        if reader.buffer().is_empty() {
            set_timeout(reader.get_ref(), timeout);
        }
        let avail = match reader.fill_buf() {
            Ok(chunk) => chunk,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unterminated line",
            ));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                reader.consume(take);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
        }
        let take = avail.len();
        if buf.len().saturating_add(take) > max_len {
            let remaining_cap = max_len.saturating_add(1).saturating_sub(buf.len());
            reader.consume(take.min(remaining_cap));
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "line too long",
            ));
        }
        buf.extend_from_slice(avail);
        reader.consume(take);
    }
}

#[cfg(test)]
pub(crate) fn handle_conn(stream: UnixStream, ctx: &DaemonCtx) {
    let auth = peer_auth(&stream, ctx);
    handle_conn_with_auth(stream, ctx, auth);
}

pub(crate) fn handle_conn_with_auth(stream: UnixStream, ctx: &DaemonCtx, auth: PeerAuth) {
    handle_conn_with_limits(
        stream,
        ctx,
        auth,
        MAX_CONN_LIFETIME,
        MAX_COMMANDS_PER_CONN_NON_ADMIN,
        MAX_COMMANDS_PER_CONN_ADMIN,
        MAX_CONSECUTIVE_EMPTY_LINES,
    );
}

fn handle_conn_with_limits(
    stream: UnixStream,
    ctx: &DaemonCtx,
    auth: PeerAuth,
    max_lifetime: Duration,
    max_non_admin_cmds: usize,
    max_admin_cmds: usize,
    max_empty_lines: usize,
) {
    let _ = stream.set_read_timeout(Some(CONN_IO_TIMEOUT.min(max_lifetime)));
    let _ = stream.set_write_timeout(Some(CONN_IO_TIMEOUT));

    if !auth.allowed {
        let mut w = stream;
        let _ = w.write_all(b"err unauthorized\n");
        return;
    }

    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let started = Instant::now();
    let deadline = started + max_lifetime;
    let max_cmds = if auth.is_admin {
        max_admin_cmds
    } else {
        max_non_admin_cmds
    };
    let mut commands_handled: usize = 0;
    let mut empty_lines: usize = 0;

    loop {
        if Instant::now() >= deadline {
            let _ = writer.write_all(b"err connection timeout\n");
            break;
        }

        match read_bounded_line_with_deadline(&mut reader, MAX_LINE_BYTES, deadline, |s, d| {
            let _ = s.set_read_timeout(Some(d));
        }) {
            Ok(None) => break,
            Ok(Some(raw_line)) => {
                let line = raw_line.trim();
                if line.is_empty() {
                    empty_lines += 1;
                    if empty_lines >= max_empty_lines {
                        let _ = writer.write_all(b"err too many empty lines\n");
                        break;
                    }
                    continue;
                }
                empty_lines = 0;
                commands_handled += 1;
                if commands_handled > max_cmds {
                    let _ = writer.write_all(b"err command limit exceeded\n");
                    break;
                }
                let response = process_command_with_auth(line, ctx, auth.is_admin);
                if writer.write_all(response.as_bytes()).is_err() {
                    break;
                }
                if line == "q" {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let _ = writer.write_all(b"err line too long\n");
                break;
            }
            Err(e)
                if (e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut)
                    && started.elapsed() >= max_lifetime =>
            {
                let _ = writer.write_all(b"err connection timeout\n");
                break;
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
pub(crate) fn process_command(cmd: &str, ctx: &DaemonCtx) -> String {
    process_command_with_auth(cmd, ctx, true)
}

enum FlushTarget<'a> {
    All,
    Source(&'a str),
}

struct CollectedWhitelistRow {
    target: String,
    origin: &'static str,
    added_at: u64,
    note: String,
}

fn collect_whitelist_rows(ctx: &DaemonCtx) -> (Vec<CollectedWhitelistRow>, usize, usize) {
    let dynamic_snapshot: Vec<(String, u64, String)> = {
        let st = lock_state(&ctx.state);
        st.dynamic_whitelist
            .iter()
            .map(|(k, e)| (k.clone(), e.added_at, e.note.clone()))
            .collect()
    };

    let mut builtins: Vec<String> = cidr::BanTarget::builtin_protected_targets()
        .into_iter()
        .map(|t| t.to_string())
        .collect();
    builtins.sort();

    let mut env_targets: Vec<String> = ctx
        .protected_targets
        .iter()
        .map(|t| t.to_string())
        .collect();
    env_targets.sort();

    let static_count = builtins.len() + env_targets.len();
    let dynamic_count = dynamic_snapshot.len();

    let mut rows = Vec::with_capacity(static_count + dynamic_count);
    for target in builtins {
        rows.push(CollectedWhitelistRow {
            target,
            origin: "builtin",
            added_at: 0,
            note: String::new(),
        });
    }
    for target in env_targets {
        rows.push(CollectedWhitelistRow {
            target,
            origin: "env",
            added_at: 0,
            note: String::new(),
        });
    }
    for (target, added_at, note) in dynamic_snapshot {
        rows.push(CollectedWhitelistRow {
            target,
            origin: "dynamic",
            added_at,
            note,
        });
    }
    (rows, dynamic_count, static_count)
}

pub(crate) fn build_whitelist_text(ctx: &DaemonCtx) -> String {
    let (rows, dynamic_count, static_count) = collect_whitelist_rows(ctx);
    let mut out = format!(
        "ok wl {} entries (dynamic={} static={})\n",
        rows.len(),
        dynamic_count,
        static_count
    );
    for r in rows {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            r.target, r.origin, r.added_at, r.note
        ));
    }
    out
}

pub(crate) fn build_whitelist_json(ctx: &DaemonCtx) -> String {
    let (rows, dynamic_count, static_count) = collect_whitelist_rows(ctx);
    let mut out = String::from("{\"entries\":[");
    for (idx, r) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"target\":\"{}\",\"origin\":\"{}\",\"added_at\":{},\"note\":\"{}\"}}",
            json_escape(&r.target),
            r.origin,
            r.added_at,
            json_escape(&r.note)
        ));
    }
    out.push_str(&format!(
        "],\"dynamic_count\":{},\"static_count\":{}}}\n",
        dynamic_count, static_count
    ));
    out
}

fn parse_wa_args<'a>(parts: &[&'a str]) -> Result<(&'a str, String, bool), &'static str> {
    if parts.len() < 2 || parts.len() > 4 {
        return Err("invalid arguments");
    }
    let raw_target = parts[1].trim();
    match parts.len() {
        2 => Ok((raw_target, String::new(), false)),
        3 => {
            let third = parts[2].trim();
            if third == "force" {
                Ok((raw_target, String::new(), true))
            } else {
                Ok((raw_target, persist::sanitize_note(third), false))
            }
        }
        4 => {
            let note = persist::sanitize_note(parts[2]);
            let flag = parts[3].trim();
            let force = match flag {
                "force" => true,
                "" => false,
                _ => return Err("invalid flag (expected 'force')"),
            };
            Ok((raw_target, note, force))
        }
        _ => unreachable!(),
    }
}

fn resolve_ban_source(raw: Option<&str>, is_admin: bool) -> Result<String, String> {
    if is_admin {
        return Ok(persist::normalize_source(raw).to_string());
    }
    match raw.map(str::trim) {
        None | Some("") => Ok("worker".to_string()),
        Some(s) if WORKER_ALLOWED_SOURCES.contains(&s) => Ok(s.to_string()),
        Some(s) => Err(format!(
            "err forbidden: source '{}' not allowed for non-admin peers\n",
            s
        )),
    }
}

pub(crate) fn process_command_with_auth(cmd: &str, ctx: &DaemonCtx, is_admin: bool) -> String {
    let parts: Vec<&str> = cmd.split(',').collect();
    match parts[0] {
        "b" if parts.len() >= 2 => {
            let ip_str = parts[1].trim();
            // Reject any CIDR notation from non-admin worker peers BEFORE any
            // policy/backend/state interaction so a compromised worker cannot
            // escalate to subnet bans or probe prefix/protected-range policy.
            if !is_admin && ip_str.contains('/') {
                return "err forbidden: admin privileges required for CIDR bans\n".to_string();
            }
            let target = match cidr::parse_target(ip_str, ctx.min_cidr_v4, ctx.min_cidr_v6) {
                Ok(t) => t,
                Err(msg) => return format!("err b {}: {}\n", ip_str, msg),
            };
            if target.is_cidr() && !is_admin {
                return "err forbidden: admin privileges required for CIDR bans\n".to_string();
            }
            if let Some(conflict) = target.protected_conflict(&ctx.protected_targets) {
                if target.is_cidr() {
                    return format!(
                        "err b {}: protected range conflict ({})\n",
                        target, conflict
                    );
                }
                return format!(
                    "err b {}: protected IP address (overlaps {})\n",
                    ip_str, conflict
                );
            }
            if parts.len() > 4 {
                return format!("err b {}: too many arguments\n", ip_str);
            }
            let raw_ttl_field = parts.get(2).map(|s| s.trim());
            if !is_admin {
                match raw_ttl_field {
                    None | Some("perm") | Some("0") => {
                        return "err forbidden: non-admin bans require finite ttl (1..=86400)\n"
                            .to_string();
                    }
                    _ => {}
                }
            }
            let ttl = match parse_ttl(raw_ttl_field) {
                Ok(t) => t,
                Err(msg) => return format!("err b {}: {}\n", ip_str, msg),
            };
            if !is_admin {
                match ttl {
                    Some(t) if (1..=NON_ADMIN_MAX_TTL_SECS).contains(&t) => {}
                    _ => {
                        return "err forbidden: non-admin bans require finite ttl (1..=86400)\n"
                            .to_string();
                    }
                }
            }
            let source = match resolve_ban_source(parts.get(3).copied(), is_admin) {
                Ok(s) => s,
                Err(err_resp) => return err_resp,
            };

            let now = SystemTime::now();
            let expires = match ttl {
                Some(t) => match now.checked_add(Duration::from_secs(t)) {
                    Some(exp) => Some(exp),
                    None => return format!("err b {}: ttl overflow\n", ip_str),
                },
                None => None,
            };

            let canonical = target.to_string();

            // Serialize whitelist conflict check + capacity check + overlap check +
            // kernel mutation + state update against concurrent b/u/f/wa/wd/sweep.
            let _op_guard = lock_op(&ctx.op_lock);
            {
                let st = lock_state(&ctx.state);
                if let Some(conflict) = target.protected_conflict(&ctx.protected_targets) {
                    if target.is_cidr() {
                        return format!(
                            "err b {}: protected range conflict ({})\n",
                            target, conflict
                        );
                    }
                    return format!(
                        "err b {}: protected IP address (overlaps {})\n",
                        ip_str, conflict
                    );
                }
                if let Some(wl) = dynamic_whitelist_conflict(&st.dynamic_whitelist, &target) {
                    return format!(
                        "err b {}: whitelisted target (overlaps {})\n",
                        canonical, wl
                    );
                }
                if !is_admin {
                    if let Some(existing) = st.blocked.get(&canonical) {
                        let shortens_ban = match (existing.expires_at, expires) {
                            (None, Some(_)) => true,
                            (Some(existing_exp), Some(new_exp)) => existing_exp > new_exp,
                            _ => false,
                        };
                        if existing.source == "manual"
                            || existing.ttl.is_none()
                            || shortens_ban
                            || existing.source != source
                        {
                            return "err forbidden: non-admin cannot weaken or overwrite existing ban\n"
                                .to_string();
                        }
                    }
                }
                if !st.blocked.contains_key(&canonical) {
                    if st.blocked.len() >= ctx.max_entries {
                        return format!(
                            "err b {}: ban table full (limit {})\n",
                            canonical, ctx.max_entries
                        );
                    }
                    if !is_admin {
                        let non_admin_limit = ctx.max_entries.saturating_mul(80) / 100;
                        if st.blocked.len() >= non_admin_limit {
                            return format!(
                                "err forbidden: non-admin ban capacity reached (limit {})\n",
                                non_admin_limit
                            );
                        }
                    }
                }
                let mut overlap: Option<&str> = None;
                for entry in st.blocked.values() {
                    if entry.target != target && entry.target.overlaps(&target) {
                        match overlap {
                            Some(prev) if entry.ip.as_str() >= prev => {}
                            _ => overlap = Some(entry.ip.as_str()),
                        }
                    }
                }
                if let Some(existing_ip) = overlap {
                    return format!(
                        "err b {}: overlaps existing ban {} (unban or flush it first)\n",
                        canonical, existing_ip
                    );
                }
            }

            let result = ctx.backend.block(&target, ttl);
            if let Err(e) = result {
                // Re-block delete-then-add may have cleared an old kernel rule;
                // drop any stale tracked entry so state stays truthful.
                let removed_snap = {
                    let mut st = lock_state(&ctx.state);
                    if st.blocked.remove(&canonical).is_some() {
                        st.dirty = true;
                        Some(build_aggregate_snapshot(
                            &st,
                            ctx.backend.name(),
                            ctx.started_at,
                            SystemTime::now(),
                        ))
                    } else {
                        None
                    }
                };
                if let Some(snap) = removed_snap {
                    publish_aggregate_snapshot(&ctx.agg_snapshot, snap);
                }
                return format!("err b {}: {}\n", canonical, e);
            }

            let snap = {
                let mut st = lock_state(&ctx.state);
                *st.totals.entry(source.clone()).or_insert(0) += 1;
                st.blocked.insert(
                    canonical.clone(),
                    BlockEntry {
                        ip: canonical.clone(),
                        target,
                        blocked_at: now,
                        ttl,
                        expires_at: expires,
                        source,
                    },
                );
                st.dirty = true;
                build_aggregate_snapshot(&st, ctx.backend.name(), ctx.started_at, now)
            };
            publish_aggregate_snapshot(&ctx.agg_snapshot, snap);
            format!("ok b {}\n", canonical)
        }
        "u" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "u" if parts.len() == 2 => {
            let ip_str = parts[1].trim();
            let target = match cidr::parse_target(
                ip_str,
                cidr::ABSOLUTE_MIN_CIDR_V4,
                cidr::ABSOLUTE_MIN_CIDR_V6,
            ) {
                Ok(t) => t,
                Err(msg) => return format!("err u {}: {}\n", ip_str, msg),
            };
            if let Some(conflict) = target.protected_conflict(&ctx.protected_targets) {
                if target.is_cidr() {
                    return format!(
                        "err u {}: protected range conflict ({})\n",
                        target, conflict
                    );
                }
                return format!(
                    "err u {}: protected IP address (overlaps {})\n",
                    ip_str, conflict
                );
            }
            let canonical = target.to_string();
            let _op_guard = lock_op(&ctx.op_lock);
            match ctx.backend.unblock(&target) {
                Ok(_) => {
                    let snap = {
                        let mut st = lock_state(&ctx.state);
                        if st.blocked.remove(&canonical).is_some() {
                            st.dirty = true;
                        }
                        build_aggregate_snapshot(
                            &st,
                            ctx.backend.name(),
                            ctx.started_at,
                            SystemTime::now(),
                        )
                    };
                    publish_aggregate_snapshot(&ctx.agg_snapshot, snap);
                    format!("ok u {}\n", canonical)
                }
                Err(e) => format!("err u {}: {}\n", canonical, e),
            }
        }
        "f" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "f" if parts.len() == 2 => {
            let raw_target = parts[1].trim();
            let target = if raw_target == "all" {
                FlushTarget::All
            } else if let Some(src) = raw_target.strip_prefix("source:") {
                if !is_known_source(src) {
                    return format!("err f: unknown source '{}'\n", src);
                }
                FlushTarget::Source(src)
            } else {
                return format!("err f: invalid flush target '{}'\n", raw_target);
            };

            let _op_guard = lock_op(&ctx.op_lock);
            let mut candidates: Vec<(String, cidr::BanTarget)> = {
                let st = lock_state(&ctx.state);
                st.blocked
                    .iter()
                    .filter(|(_, entry)| match target {
                        FlushTarget::All => true,
                        FlushTarget::Source(src) => entry.source == src,
                    })
                    .map(|(ip, entry)| (ip.clone(), entry.target))
                    .collect()
            };
            candidates.sort_by(|a, b| a.0.cmp(&b.0));

            let mut unblocked = Vec::new();
            let mut failed: usize = 0;
            for (ip, ban_target) in candidates {
                match ctx.backend.unblock(&ban_target) {
                    Ok(()) => unblocked.push(ip),
                    Err(e) => {
                        eprintln!("warn: flush unblock {} failed (retained): {}", ip, e);
                        failed += 1;
                    }
                }
            }

            let (removed, snap, to_save) = {
                let mut st = lock_state(&ctx.state);
                let mut removed_count: usize = 0;
                for ip in &unblocked {
                    if st.blocked.remove(ip).is_some() {
                        removed_count += 1;
                    }
                }
                if removed_count > 0 || failed > 0 {
                    st.dirty = true;
                }
                let snap = build_aggregate_snapshot(
                    &st,
                    ctx.backend.name(),
                    ctx.started_at,
                    SystemTime::now(),
                );
                let snapshot = if removed_count > 0 && ctx.db_path.is_some() {
                    Some(snapshot_entries(&st))
                } else {
                    None
                };
                (removed_count, snap, snapshot)
            };
            publish_aggregate_snapshot(&ctx.agg_snapshot, snap);

            let mut persist_deferred = false;
            if let (Some(ref path), Some(ref entries)) = (&ctx.db_path, &to_save) {
                match persist::save_to_path(path, entries) {
                    Ok(()) => {
                        if failed == 0 {
                            lock_state(&ctx.state).dirty = false;
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "warn: failed to persist {} after flush: {}",
                            path.display(),
                            e
                        );
                        lock_state(&ctx.state).dirty = true;
                        persist_deferred = true;
                    }
                }
            }

            if persist_deferred {
                format!(
                    "ok f removed={} failed={} persist=deferred\n",
                    removed, failed
                )
            } else {
                format!("ok f removed={} failed={}\n", removed, failed)
            }
        }
        "wa" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "wa" => {
            let (raw_target, note, force) = match parse_wa_args(&parts) {
                Ok(v) => v,
                Err(msg) => return format!("err wa: {}\n", msg),
            };
            let target = match cidr::parse_target(raw_target, 1, 1) {
                Ok(t) => t,
                Err(msg) => return format!("err wa {}: {}\n", raw_target, msg),
            };
            let canonical = target.to_string();
            if let Some(conflict) = target.protected_conflict(&ctx.protected_targets) {
                return format!(
                    "err wa {}: overlaps static protected target {}\n",
                    canonical, conflict
                );
            }

            let now = SystemTime::now();
            let now_secs = now
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let _op_guard = lock_op(&ctx.op_lock);
            let conflicts: Vec<(String, cidr::BanTarget)> = {
                let st = lock_state(&ctx.state);
                if !st.dynamic_whitelist.contains_key(&canonical) {
                    if let Some(existing_wl) =
                        dynamic_whitelist_conflict(&st.dynamic_whitelist, &target)
                    {
                        return format!(
                            "err wa {}: overlaps existing dynamic whitelist {}\n",
                            canonical, existing_wl
                        );
                    }
                    if st.dynamic_whitelist.len() >= MAX_WHITELIST_ENTRIES {
                        return format!(
                            "err wa {}: whitelist full (limit {})\n",
                            canonical, MAX_WHITELIST_ENTRIES
                        );
                    }
                }

                let mut parent_bans: Vec<(String, cidr::BanTarget)> = Vec::new();
                let mut exact_or_sub: Vec<(String, cidr::BanTarget)> = Vec::new();
                for entry in st.blocked.values() {
                    if !entry.target.overlaps(&target) {
                        continue;
                    }
                    if entry.target.contains(&target) && entry.target != target {
                        parent_bans.push((entry.ip.clone(), entry.target));
                    } else {
                        exact_or_sub.push((entry.ip.clone(), entry.target));
                    }
                }
                parent_bans.sort_by(|a, b| a.0.cmp(&b.0));
                if !parent_bans.is_empty() && !force {
                    return format!("err parent_ban_conflict {}\n", parent_bans[0].0);
                }

                let mut all = exact_or_sub;
                all.extend(parent_bans);
                all.sort_by(|a, b| a.0.cmp(&b.0));
                if all.len() > MAX_WA_UNBAN_CONFLICTS {
                    return format!(
                        "err wa {}: too many overlapping bans ({} > limit {}); unban or flush first\n",
                        canonical,
                        all.len(),
                        MAX_WA_UNBAN_CONFLICTS
                    );
                }
                all
            };

            // Release `state` mutex before invoking kernel backend I/O.
            let mut unblocked: Vec<String> = Vec::new();
            let mut failed: Vec<(String, String)> = Vec::new();
            for (ip, ban_target) in conflicts {
                match ctx.backend.unblock(&ban_target) {
                    Ok(()) => unblocked.push(ip),
                    Err(e) => {
                        eprintln!(
                            "warn: wa {} unblock of conflicting ban {} failed: {}",
                            canonical, ip, e
                        );
                        failed.push((ip, e));
                    }
                }
            }

            if !failed.is_empty() {
                let (snap, fw_to_save) = {
                    let mut st = lock_state(&ctx.state);
                    for ip in &unblocked {
                        if st.blocked.remove(ip).is_some() {
                            st.dirty = true;
                        }
                    }
                    let snap = build_aggregate_snapshot(
                        &st,
                        ctx.backend.name(),
                        ctx.started_at,
                        SystemTime::now(),
                    );
                    let fw_to_save = if !unblocked.is_empty() && ctx.db_path.is_some() {
                        Some(snapshot_entries(&st))
                    } else {
                        None
                    };
                    (snap, fw_to_save)
                };
                publish_aggregate_snapshot(&ctx.agg_snapshot, snap);
                if let (Some(ref path), Some(ref entries)) = (&ctx.db_path, &fw_to_save) {
                    match persist::save_to_path(path, entries) {
                        Ok(()) => lock_state(&ctx.state).dirty = false,
                        Err(e) => {
                            eprintln!(
                                "warn: failed to persist {} after partial wa unblock: {}",
                                path.display(),
                                e
                            );
                            lock_state(&ctx.state).dirty = true;
                        }
                    }
                }
                return format!(
                    "err wa {}: failed to unblock {} conflicting ban(s) (unbanned={}, first_failed={}: {})\n",
                    canonical,
                    failed.len(),
                    unblocked.len(),
                    failed[0].0,
                    failed[0].1
                );
            }

            let (prev_entry, prev_dirty, removed_bans, snap, wl_to_save, fw_to_save) = {
                let mut st = lock_state(&ctx.state);
                let prev_dirty = st.dirty;
                let mut removed_bans: Vec<(String, BlockEntry)> = Vec::new();
                for ip in &unblocked {
                    if let Some(entry) = st.blocked.remove(ip) {
                        removed_bans.push((ip.clone(), entry));
                        st.dirty = true;
                    }
                }
                let prev = st.dynamic_whitelist.get(&canonical).cloned();
                let added_at = prev.as_ref().map(|e| e.added_at).unwrap_or(now_secs);
                st.dynamic_whitelist.insert(
                    canonical.clone(),
                    WhitelistEntry {
                        target,
                        added_at,
                        note,
                    },
                );
                let snap = build_aggregate_snapshot(
                    &st,
                    ctx.backend.name(),
                    ctx.started_at,
                    SystemTime::now(),
                );
                let wl_to_save = if ctx.whitelist_db_path.is_some() {
                    Some(snapshot_whitelist(&st))
                } else {
                    None
                };
                let fw_to_save = if !unblocked.is_empty() && ctx.db_path.is_some() {
                    Some(snapshot_entries(&st))
                } else {
                    None
                };
                (prev, prev_dirty, removed_bans, snap, wl_to_save, fw_to_save)
            };

            // Persist whitelist.db BEFORE overwriting firewall.db or publishing the
            // aggregate snapshot; on failure, compensate by re-blocking removed bans
            // and restoring state.blocked, dynamic_whitelist, firewall.db, and snapshot.
            if let (Some(ref path), Some(ref wl_entries)) = (&ctx.whitelist_db_path, &wl_to_save) {
                if let Err(e) = persist::save_whitelist_to_path(path, wl_entries) {
                    eprintln!(
                        "warn: failed to persist whitelist {}: {}",
                        path.display(),
                        e
                    );
                    let rb_now = SystemTime::now();
                    let mut restored_bans: Vec<(String, BlockEntry)> = Vec::new();
                    let mut reblock_failed = false;
                    for (ip, entry) in removed_bans {
                        let rem_ttl = match entry.expires_at {
                            Some(exp) => match exp.duration_since(rb_now) {
                                Ok(rem) if rem.as_secs() > 0 => Some(rem.as_secs()),
                                Ok(rem) if !rem.is_zero() => Some(1),
                                _ => {
                                    // Expired in flight; do not resurrect.
                                    reblock_failed = true;
                                    continue;
                                }
                            },
                            None => None,
                        };
                        match ctx.backend.block(&entry.target, rem_ttl) {
                            Ok(()) => restored_bans.push((ip, entry)),
                            Err(be_err) => {
                                eprintln!(
                                    "warn: wa {} compensating re-block of {} failed: {}",
                                    canonical, ip, be_err
                                );
                                reblock_failed = true;
                            }
                        }
                    }
                    let (rb_snap, rb_fw_to_save) = {
                        let mut st = lock_state(&ctx.state);
                        match prev_entry {
                            Some(prev) => {
                                st.dynamic_whitelist.insert(canonical.clone(), prev);
                            }
                            None => {
                                st.dynamic_whitelist.remove(&canonical);
                            }
                        }
                        for (ip, entry) in restored_bans {
                            st.blocked.insert(ip, entry);
                        }
                        st.dirty = prev_dirty || reblock_failed;
                        let rb_snap = build_aggregate_snapshot(
                            &st,
                            ctx.backend.name(),
                            ctx.started_at,
                            SystemTime::now(),
                        );
                        let rb_fw_to_save = if reblock_failed && ctx.db_path.is_some() {
                            Some(snapshot_entries(&st))
                        } else {
                            None
                        };
                        (rb_snap, rb_fw_to_save)
                    };
                    publish_aggregate_snapshot(&ctx.agg_snapshot, rb_snap);
                    if let (Some(ref fw_path), Some(ref entries)) = (&ctx.db_path, &rb_fw_to_save) {
                        match persist::save_to_path(fw_path, entries) {
                            Ok(()) => lock_state(&ctx.state).dirty = false,
                            Err(fw_err) => {
                                eprintln!(
                                    "warn: failed to persist {} after wa rollback: {}",
                                    fw_path.display(),
                                    fw_err
                                );
                                lock_state(&ctx.state).dirty = true;
                            }
                        }
                    }
                    return format!("err wa {}: failed to persist whitelist: {}\n", canonical, e);
                }
            }

            publish_aggregate_snapshot(&ctx.agg_snapshot, snap);

            // Persist firewall.db if any conflicting bans were removed from the kernel.
            if let (Some(ref path), Some(ref entries)) = (&ctx.db_path, &fw_to_save) {
                match persist::save_to_path(path, entries) {
                    Ok(()) => lock_state(&ctx.state).dirty = false,
                    Err(e) => {
                        eprintln!("warn: failed to persist {} after wa: {}", path.display(), e);
                        lock_state(&ctx.state).dirty = true;
                    }
                }
            }

            format!("ok wa {} unbanned={}\n", canonical, unblocked.len())
        }
        "wd" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "wd" if parts.len() == 2 => {
            let raw_target = parts[1].trim();
            let target = match cidr::parse_target(raw_target, 1, 1) {
                Ok(t) => t,
                Err(msg) => return format!("err wd {}: {}\n", raw_target, msg),
            };
            if target.protected_conflict(&ctx.protected_targets).is_some() {
                return "err protected\n".to_string();
            }
            let canonical = target.to_string();

            let _op_guard = lock_op(&ctx.op_lock);
            let (removed, wl_to_save) = {
                let mut st = lock_state(&ctx.state);
                let removed = match st.dynamic_whitelist.remove(&canonical) {
                    Some(e) => e,
                    None => return "err not_found\n".to_string(),
                };
                let wl_to_save = if ctx.whitelist_db_path.is_some() {
                    Some(snapshot_whitelist(&st))
                } else {
                    None
                };
                (removed, wl_to_save)
            };

            if let (Some(ref path), Some(ref wl_entries)) = (&ctx.whitelist_db_path, &wl_to_save) {
                if let Err(e) = persist::save_whitelist_to_path(path, wl_entries) {
                    eprintln!(
                        "warn: failed to persist whitelist {}: {}",
                        path.display(),
                        e
                    );
                    let mut st = lock_state(&ctx.state);
                    st.dynamic_whitelist.insert(canonical.clone(), removed);
                    return format!("err wd {}: failed to persist whitelist: {}\n", canonical, e);
                }
            }

            format!("ok wd {}\n", canonical)
        }
        "wl" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "wl" if parts.len() == 1 => build_whitelist_text(ctx),
        "wlj" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "wlj" if parts.len() == 1 => build_whitelist_json(ctx),
        "s" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "s" if parts.len() == 1 => {
            let st = lock_state(&ctx.state);
            let mut lines = Vec::new();
            for e in st.blocked.values() {
                lines.push(format!(
                    "{} {} {:?} {:?}\n",
                    e.ip, e.source, e.blocked_at, e.expires_at
                ));
            }
            format!("ok s {} entries\n{}", st.blocked.len(), lines.join(""))
        }
        "sj" if !is_admin => "err forbidden: admin privileges required\n".to_string(),
        "sj" if parts.len() == 1 => build_status_json(ctx, SystemTime::now()),
        "sa" if parts.len() == 1 => build_aggregate_json(ctx, SystemTime::now()),
        "q" if parts.len() == 1 => "ok q\n".to_string(),
        _ => format!("err unknown: {}\n", cmd),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex, RwLock};

    use super::*;
    use crate::auth::{classify_peer_cred, PeerAuth};
    use crate::cli::parse_aggregate_from_json;
    use crate::state::test_support::{make_test_ctx, FailingBackend, MockBackend};
    use crate::state::{new_totals, restore_entries, restore_whitelist, State};
    #[cfg(unix)]
    use crate::sys;
    use crate::{backend, metrics};

    #[test]
    fn huge_ttl_rejected_without_panic_or_poison() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());
        let resp = process_command(&format!("b,203.0.113.9,{}", u64::MAX), &ctx);
        assert!(resp.starts_with("err b 203.0.113.9:"), "got: {}", resp);
        // Mutex must remain healthy and subsequent commands must work.
        let resp2 = process_command("b,203.0.113.9,60", &ctx);
        assert_eq!(resp2, "ok b 203.0.113.9\n");
    }

    #[test]
    fn malformed_and_zero_ttl_rejected_not_permanent() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        assert!(process_command("b,203.0.113.9,abc", &ctx).starts_with("err "));
        assert!(process_command("b,203.0.113.9,0", &ctx).starts_with("err "));
        assert!(process_command("b,203.0.113.9,999999999", &ctx).starts_with("err "));
        assert!(ctx.state.lock().unwrap().blocked.is_empty());
    }

    #[test]
    fn protected_and_loopback_ips_are_refused() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        for ip in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "169.254.1.1",
            "fe80::1",
            "198.51.100.1",
        ] {
            let resp = process_command(&format!("b,{},60", ip), &ctx);
            assert!(
                resp.contains("protected IP"),
                "expected protected rejection for {}, got: {}",
                ip,
                resp
            );
        }
    }

    #[test]
    fn process_command_full_lifecycle_block_status_unblock_quit_and_errors() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());

        // Permanent block (no TTL) + timed IPv6 block
        assert_eq!(
            process_command("b,203.0.113.20", &ctx),
            "ok b 203.0.113.20\n"
        );
        assert_eq!(
            process_command("b,2001:db8::7,300", &ctx),
            "ok b 2001:db8::7\n"
        );
        // Re-blocking same IP refreshes entry without duplicating map keys
        assert_eq!(
            process_command("b,203.0.113.20,90", &ctx),
            "ok b 203.0.113.20\n"
        );
        assert_eq!(ctx.state.lock().unwrap().blocked.len(), 2);
        assert_eq!(
            ctx.state.lock().unwrap().blocked["203.0.113.20"].ttl,
            Some(90)
        );

        // Status reports exact count and both IPs
        let status = process_command("s", &ctx);
        assert!(status.starts_with("ok s 2 entries\n"), "got: {}", status);
        assert!(status.contains("203.0.113.20"));
        assert!(status.contains("2001:db8::7"));

        // Unblock valid & invalid IPs
        assert_eq!(
            process_command("u,203.0.113.20", &ctx),
            "ok u 203.0.113.20\n"
        );
        assert_eq!(ctx.state.lock().unwrap().blocked.len(), 1);
        assert!(process_command("u,not-an-ip", &ctx).starts_with("err u not-an-ip:"));

        // Too many arguments, unknown command, quit
        assert!(
            process_command("b,203.0.113.21,60,manual,extra", &ctx).contains("too many arguments")
        );
        assert!(process_command("x,anything", &ctx).starts_with("err unknown:"));
        assert_eq!(process_command("q", &ctx), "ok q\n");
    }

    #[test]
    fn backend_error_does_not_insert_into_state_on_block() {
        let ctx = DaemonCtx {
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(State {
                blocked: HashMap::new(),
                dynamic_whitelist: BTreeMap::new(),
                totals: new_totals(),
                dirty: false,
            })),
            agg_snapshot: Arc::new(RwLock::new(metrics::FirewalldAggregateSnapshot::default())),
            backend: Arc::new(FailingBackend),
            allowed_gid: None,
            allowed_uid: None,
            protected_targets: Arc::new(Vec::new()),
            min_cidr_v4: cidr::DEFAULT_MIN_CIDR_V4,
            min_cidr_v6: cidr::DEFAULT_MIN_CIDR_V6,
            db_path: None,
            whitelist_db_path: None,
            max_entries: crate::state::DEFAULT_MAX_BLOCKED_ENTRIES,
            started_at: SystemTime::now(),
        };

        let resp = process_command("b,203.0.113.30,60", &ctx);
        assert!(resp.contains("simulated nft failure"), "got: {}", resp);
        assert!(ctx.state.lock().unwrap().blocked.is_empty());

        // Pre-existing entry must be preserved when unblock fails
        let now = SystemTime::now();
        ctx.state.lock().unwrap().blocked.insert(
            "203.0.113.30".to_string(),
            BlockEntry {
                ip: "203.0.113.30".to_string(),
                target: cidr::parse_target("203.0.113.30", 16, 32).unwrap(),
                blocked_at: now,
                ttl: Some(60),
                expires_at: Some(now + Duration::from_secs(60)),
                source: "manual".to_string(),
            },
        );
        let uresp = process_command("u,203.0.113.30", &ctx);
        assert!(
            uresp.contains("simulated unblock failure"),
            "got: {}",
            uresp
        );
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.30"));

        // Failed re-block clears stale state entry
        let reresp = process_command("b,203.0.113.30,120", &ctx);
        assert!(reresp.contains("simulated nft failure"));
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.30"));

        // restore_entries does not insert when backend.block fails and preserves
        // persisted DB (dirty=false) so transient boot errors do not wipe firewall.db.
        let empty_wl = BTreeMap::new();
        let (restored, dirty) = restore_entries(
            vec![(
                "203.0.113.31".to_string(),
                1_700_000_000,
                None,
                "manual".to_string(),
            )],
            now,
            &FailingBackend,
            &[],
            &empty_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(!dirty);
        assert!(restored.is_empty());

        // Ban table capacity cap enforces fail-closed rejection on new entries
        // while still allowing refresh/re-block of an existing key.
        let cap_be = MockBackend::new();
        let mut cap_ctx = make_test_ctx(cap_be.clone());
        cap_ctx.max_entries = 1;
        assert_eq!(
            process_command("b,203.0.113.40,60", &cap_ctx),
            "ok b 203.0.113.40\n"
        );
        let full_resp = process_command("b,203.0.113.41,60", &cap_ctx);
        assert!(
            full_resp.contains("ban table full"),
            "expected cap error, got: {}",
            full_resp
        );
        // Re-blocking the same IP refreshes its TTL without exceeding cap
        assert_eq!(
            process_command("b,203.0.113.40,120", &cap_ctx),
            "ok b 203.0.113.40\n"
        );
    }

    #[test]
    fn rejects_unterminated_eof_empty_ttl_extra_args_and_canonicalizes_ipv6() {
        let mut cursor = std::io::Cursor::new(b"b,203.0.113.99".to_vec());
        let err = read_bounded_line(&mut cursor, MAX_LINE_BYTES).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        assert!(process_command("b,203.0.113.99,", &ctx).contains("empty ttl"));
        assert!(process_command("q,extra", &ctx).starts_with("err unknown:"));
        assert!(process_command("s,extra", &ctx).starts_with("err unknown:"));

        // Non-canonical IPv6 representations collapse to one canonical key
        assert_eq!(
            process_command("b,2001:0db8:0000::0001,60", &ctx),
            "ok b 2001:db8::1\n"
        );
        assert_eq!(
            process_command("b,2001:db8::1,120", &ctx),
            "ok b 2001:db8::1\n"
        );
        assert_eq!(ctx.state.lock().unwrap().blocked.len(), 1);
        assert_eq!(
            process_command("u,2001:0db8::0001", &ctx),
            "ok u 2001:db8::1\n"
        );
        assert!(ctx.state.lock().unwrap().blocked.is_empty());
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_and_unblock_rejects_protected_ips() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());

        // ::ffff:203.0.113.9 must normalize to native IPv4 "203.0.113.9" in backend & state
        assert_eq!(
            process_command("b,::ffff:203.0.113.9,300,rate-limit", &ctx),
            "ok b 203.0.113.9\n"
        );
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.9"));
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("::ffff:203.0.113.9"));
        assert_eq!(be.calls.lock().unwrap()[0].0, "b:203.0.113.9");

        // Unblocking via ::ffff: form removes the canonical IPv4 entry
        assert_eq!(
            process_command("u,::ffff:203.0.113.9", &ctx),
            "ok u 203.0.113.9\n"
        );
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.9"));

        // Protected IPs (including ::ffff:127.0.0.1) are refused by BOTH b and u
        assert!(process_command("b,::ffff:127.0.0.1,60", &ctx).contains("protected"));
        assert!(process_command("u,127.0.0.1", &ctx).contains("protected"));
        assert!(process_command("u,::ffff:127.0.0.1", &ctx).contains("protected"));

        // restore_entries also canonicalizes persisted ::ffff: entries and marks dirty
        let now = SystemTime::now();
        let now_secs = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
        let be2 = MockBackend::new();
        let empty_wl = BTreeMap::new();
        let (restored, dirty) = restore_entries(
            vec![(
                "::ffff:203.0.113.10".to_string(),
                now_secs,
                Some(300),
                "bot-challenge".to_string(),
            )],
            now,
            be2.as_ref(),
            &[],
            &empty_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(dirty);
        assert!(restored.contains_key("203.0.113.10"));
        assert_eq!(be2.calls.lock().unwrap()[0].0, "b:203.0.113.10");
    }

    struct SelectiveUnblockFailBackend {
        fail_ip: String,
    }

    impl backend::FirewallBackend for SelectiveUnblockFailBackend {
        fn block(&self, _target: &cidr::BanTarget, _ttl_secs: Option<u64>) -> Result<(), String> {
            Ok(())
        }
        fn unblock(&self, target: &cidr::BanTarget) -> Result<(), String> {
            if target.to_string() == self.fail_ip {
                Err("simulated kernel busy".to_string())
            } else {
                Ok(())
            }
        }
        fn name(&self) -> &str {
            "selective"
        }
    }

    #[cfg(unix)]
    #[test]
    fn peer_privilege_tiering_restricts_unban_and_flush_to_admin() {
        let root_auth = classify_peer_cred(
            sys::PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            },
            1000,
            Some(65534),
            Some(65534),
            |_, _, _| false,
        );
        assert_eq!(
            root_auth,
            PeerAuth {
                allowed: true,
                is_admin: true
            }
        );

        let euid_auth = classify_peer_cred(
            sys::PeerCred {
                pid: 2,
                uid: 1000,
                gid: 1000,
            },
            1000,
            Some(65534),
            Some(65534),
            |_, _, _| false,
        );
        assert_eq!(
            euid_auth,
            PeerAuth {
                allowed: true,
                is_admin: true
            }
        );

        let worker_uid_auth = classify_peer_cred(
            sys::PeerCred {
                pid: 3,
                uid: 65534,
                gid: 99,
            },
            0,
            Some(65534),
            None,
            |_, _, _| false,
        );
        assert_eq!(
            worker_uid_auth,
            PeerAuth {
                allowed: true,
                is_admin: false
            }
        );

        let worker_gid_auth = classify_peer_cred(
            sys::PeerCred {
                pid: 4,
                uid: 65534,
                gid: 65534,
            },
            0,
            None,
            Some(65534),
            |_, _, _| false,
        );
        assert_eq!(
            worker_gid_auth,
            PeerAuth {
                allowed: true,
                is_admin: false
            }
        );

        let be = MockBackend::new();
        let ctx = make_test_ctx(be);

        // Non-admin worker may ban (finite TTL, allowed source) & query aggregate/quit,
        // but NOT dump full ban lists (s/sj), unban, or flush.
        assert_eq!(
            process_command_with_auth("b,203.0.113.70,300,rate-limit", &ctx, false),
            "ok b 203.0.113.70\n"
        );
        assert_eq!(
            process_command_with_auth("s", &ctx, false),
            "err forbidden: admin privileges required\n"
        );
        assert_eq!(
            process_command_with_auth("sj", &ctx, false),
            "err forbidden: admin privileges required\n"
        );
        assert!(process_command_with_auth("sa", &ctx, false).contains("\"active_count\":1"));
        assert_eq!(process_command_with_auth("q", &ctx, false), "ok q\n");

        assert_eq!(
            process_command_with_auth("u,203.0.113.70", &ctx, false),
            "err forbidden: admin privileges required\n"
        );
        assert_eq!(
            process_command_with_auth("f,all", &ctx, false),
            "err forbidden: admin privileges required\n"
        );
        assert_eq!(
            process_command_with_auth("f,source:rate-limit", &ctx, false),
            "err forbidden: admin privileges required\n"
        );
        // Entry must remain intact after rejected non-admin u/f attempts.
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.70"));

        // Admin peer can unban & flush.
        assert_eq!(
            process_command_with_auth("u,203.0.113.70", &ctx, true),
            "ok u 203.0.113.70\n"
        );
        assert!(ctx.state.lock().unwrap().blocked.is_empty());
    }

    #[test]
    fn flush_validates_sources_retains_failures_and_handles_persist_errors() {
        let base = std::env::temp_dir().join(format!("litehttpd-fw-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let db_file = base.join("firewall.db");

        let mut ctx = DaemonCtx {
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(State {
                blocked: HashMap::new(),
                dynamic_whitelist: BTreeMap::new(),
                totals: new_totals(),
                dirty: false,
            })),
            agg_snapshot: Arc::new(RwLock::new(metrics::FirewalldAggregateSnapshot::default())),
            backend: Arc::new(SelectiveUnblockFailBackend {
                fail_ip: "203.0.113.82".to_string(),
            }),
            allowed_gid: None,
            allowed_uid: None,
            protected_targets: Arc::new(Vec::new()),
            min_cidr_v4: cidr::DEFAULT_MIN_CIDR_V4,
            min_cidr_v6: cidr::DEFAULT_MIN_CIDR_V6,
            db_path: Some(db_file.clone()),
            whitelist_db_path: None,
            max_entries: crate::state::DEFAULT_MAX_BLOCKED_ENTRIES,
            started_at: SystemTime::now(),
        };

        assert_eq!(
            process_command("b,203.0.113.80,300,rate-limit", &ctx),
            "ok b 203.0.113.80\n"
        );
        assert_eq!(
            process_command("b,203.0.113.81,300,manual", &ctx),
            "ok b 203.0.113.81\n"
        );
        assert_eq!(
            process_command("b,203.0.113.82,300,brute-force", &ctx),
            "ok b 203.0.113.82\n"
        );
        // Permanent ban with explicit non-manual source works via "perm".
        assert_eq!(
            process_command("b,203.0.113.83,perm,rate-limit", &ctx),
            "ok b 203.0.113.83\n"
        );
        assert_eq!(ctx.state.lock().unwrap().blocked["203.0.113.83"].ttl, None);

        // Unknown source & invalid target MUST be rejected (never default to manual).
        assert!(process_command("f,source:typo", &ctx).contains("unknown source"));
        assert!(process_command("f,source:", &ctx).contains("unknown source"));
        assert!(process_command("f,everything", &ctx).contains("invalid flush target"));
        assert_eq!(ctx.state.lock().unwrap().blocked.len(), 4);

        // Flush only rate-limit entries -> removes .80 and .83, persists remaining 2, clears dirty.
        assert_eq!(
            process_command("f,source:rate-limit", &ctx),
            "ok f removed=2 failed=0\n"
        );
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.blocked.len(), 2);
            assert!(!st.blocked.contains_key("203.0.113.80"));
            assert!(!st.blocked.contains_key("203.0.113.83"));
            assert!(st.blocked.contains_key("203.0.113.81"));
            assert!(st.blocked.contains_key("203.0.113.82"));
            assert!(!st.dirty);
        }
        assert_eq!(ctx.agg_snapshot.read().unwrap().active_bans, 2);
        let saved = persist::load_from_path(&db_file);
        assert_eq!(saved.len(), 2);

        // Flush all with selective backend failure on .82 -> .81 removed, .82 retained, dirty=true.
        assert_eq!(process_command("f,all", &ctx), "ok f removed=1 failed=1\n");
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.blocked.len(), 1);
            assert!(st.blocked.contains_key("203.0.113.82"));
            assert!(st.dirty);
        }
        assert_eq!(ctx.agg_snapshot.read().unwrap().active_bans, 1);
        let saved_after_partial = persist::load_from_path(&db_file);
        assert_eq!(saved_after_partial.len(), 1);
        assert_eq!(saved_after_partial[0].0, "203.0.113.82");

        // Unwritable DB path (directory at db_path) -> reports persist=deferred & keeps dirty=true.
        let bad_db_dir = base.join("unwritable_dir");
        std::fs::create_dir(&bad_db_dir).unwrap();
        ctx.db_path = Some(bad_db_dir);
        assert_eq!(
            process_command("b,203.0.113.84,60,bot-challenge", &ctx),
            "ok b 203.0.113.84\n"
        );
        assert_eq!(
            process_command("f,source:bot-challenge", &ctx),
            "ok f removed=1 failed=0 persist=deferred\n"
        );
        assert!(ctx.state.lock().unwrap().dirty);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cidr_lifecycle_non_overlap_and_admin_privilege_guard() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());

        // Non-admin worker MUST be rejected on ANY CIDR ban before touching backend/state
        assert_eq!(
            process_command_with_auth("b,203.0.113.0/24,300,rate-limit", &ctx, false),
            "err forbidden: admin privileges required for CIDR bans\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.5/32,300,rate-limit", &ctx, false),
            "err forbidden: admin privileges required for CIDR bans\n"
        );
        assert!(be.calls.lock().unwrap().is_empty());
        assert!(ctx.state.lock().unwrap().blocked.is_empty());

        // Non-canonical CIDR rejected with canonical hint
        let bad_host = process_command("b,203.0.113.55/24,300", &ctx);
        assert!(bad_host.contains("non-canonical CIDR"), "got: {}", bad_host);
        assert!(bad_host.contains("use 203.0.113.0/24"), "got: {}", bad_host);

        // Overly broad CIDR rejected against default /16 & /32
        assert!(process_command("b,198.51.0.0/15,300", &ctx).contains("too broad"));
        assert!(process_command("b,2001:db8::/31,300", &ctx).contains("too broad"));

        // Protected overlap (ctx has 198.51.100.1 protected, plus built-ins)
        let prot_resp = process_command("b,198.51.100.0/24,300", &ctx);
        assert!(prot_resp.contains("protected"), "got: {}", prot_resp);
        assert!(prot_resp.contains("198.51.100.1"), "got: {}", prot_resp);

        // Admin blocks IPv4 & IPv6 CIDRs + disjoint single IP
        assert_eq!(
            process_command("b,203.0.113.0/24,300,manual", &ctx),
            "ok b 203.0.113.0/24\n"
        );
        assert_eq!(
            process_command("b,2001:0db8::/32,600,manual", &ctx),
            "ok b 2001:db8::/32\n"
        );
        assert_eq!(
            process_command("b,192.0.2.10,120,rate-limit", &ctx),
            "ok b 192.0.2.10\n"
        );

        // Exact same CIDR refreshes TTL in place
        assert_eq!(
            process_command("b,203.0.113.0/24,900,manual", &ctx),
            "ok b 203.0.113.0/24\n"
        );
        assert_eq!(
            ctx.state.lock().unwrap().blocked["203.0.113.0/24"].ttl,
            Some(900)
        );

        // Unified non-overlap: IP inside CIDR, subnet inside CIDR, supernet over CIDR,
        // supernet over existing IP — ALL rejected without backend mutation!
        let call_count_before = be.calls.lock().unwrap().len();
        let ov1 = process_command("b,203.0.113.42,60,rate-limit", &ctx);
        assert!(
            ov1.contains("overlaps existing ban 203.0.113.0/24"),
            "got: {}",
            ov1
        );
        let ov2 = process_command("b,203.0.113.0/25,60,manual", &ctx);
        assert!(
            ov2.contains("overlaps existing ban 203.0.113.0/24"),
            "got: {}",
            ov2
        );
        let ov3 = process_command("b,203.0.0.0/16,60,manual", &ctx);
        assert!(
            ov3.contains("overlaps existing ban 203.0.113.0/24"),
            "got: {}",
            ov3
        );
        let ov4 = process_command("b,192.0.2.0/24,60,manual", &ctx);
        assert!(
            ov4.contains("overlaps existing ban 192.0.2.10"),
            "got: {}",
            ov4
        );
        let ov5 = process_command("b,2001:db8:1::/48,60,manual", &ctx);
        assert!(
            ov5.contains("overlaps existing ban 2001:db8::/32"),
            "got: {}",
            ov5
        );
        assert_eq!(be.calls.lock().unwrap().len(), call_count_before);

        // sa & sj report active_count=3 and active_cidr_count=2
        let sa = process_command("sa", &ctx);
        assert!(sa.contains("\"active_count\":3"), "got: {}", sa);
        assert!(sa.contains("\"active_cidr_count\":2"), "got: {}", sa);
        let snap = parse_aggregate_from_json(&sa).unwrap();
        assert_eq!(snap.active_bans, 3);
        assert_eq!(snap.active_cidr_bans, Some(2));

        // Legacy v2.8 JSON without active_cidr_count leaves active_cidr_bans as None
        let legacy_sa = r#"{"backend":"nftables","uptime_secs":50,"active_count":4,"totals":{"bot-challenge":1,"brute-force":1,"manual":1,"rate-limit":1}}"#;
        let legacy_snap = parse_aggregate_from_json(legacy_sa).unwrap();
        assert_eq!(legacy_snap.active_bans, 4);
        assert_eq!(legacy_snap.active_cidr_bans, None);

        // Unbanning CIDR frees the subnet so a single IP inside can now be banned
        assert_eq!(
            process_command("u,203.0.113.0/24", &ctx),
            "ok u 203.0.113.0/24\n"
        );
        assert_eq!(
            process_command("b,203.0.113.42,60,rate-limit", &ctx),
            "ok b 203.0.113.42\n"
        );
        assert_eq!(ctx.agg_snapshot.read().unwrap().active_cidr_bans, Some(1));
    }

    #[test]
    fn whitelist_auth_parent_conflict_force_and_crud() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fw-wl-crud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fw_db = base.join("firewall.db");
        let wl_db = base.join("whitelist.db");

        let be = MockBackend::new();
        let mut ctx = make_test_ctx(be.clone());
        ctx.db_path = Some(fw_db.clone());
        ctx.whitelist_db_path = Some(wl_db.clone());

        // Non-admin workers are forbidden from all whitelist commands
        for cmd in ["wa,203.0.113.5", "wd,203.0.113.5", "wl", "wlj"] {
            assert_eq!(
                process_command_with_auth(cmd, &ctx, false),
                "err forbidden: admin privileges required\n",
                "expected forbidden for {}",
                cmd
            );
        }

        // Static/builtin protected targets cannot be added or deleted dynamically
        assert!(process_command("wa,127.0.0.1,loopback", &ctx).contains("protected"));
        assert!(process_command("wa,198.51.100.1,env", &ctx).contains("protected"));
        assert_eq!(process_command("wd,127.0.0.1", &ctx), "err protected\n");
        assert_eq!(process_command("wd,198.51.100.1", &ctx), "err protected\n");
        assert_eq!(process_command("wd,203.0.113.99", &ctx), "err not_found\n");

        // Ban a /24 parent network, then attempt to whitelist /32 inside it
        assert_eq!(
            process_command("b,203.0.113.0/24,600,manual", &ctx),
            "ok b 203.0.113.0/24\n"
        );
        // Without force -> refused, ban remains, whitelist unchanged
        assert_eq!(
            process_command("wa,203.0.113.5,office", &ctx),
            "err parent_ban_conflict 203.0.113.0/24\n"
        );
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.0/24"));
        assert!(ctx.state.lock().unwrap().dynamic_whitelist.is_empty());

        // With `,,force` -> unbans parent /24 and adds /32
        assert_eq!(
            process_command("wa,203.0.113.5,,force", &ctx),
            "ok wa 203.0.113.5 unbanned=1\n"
        );
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.0/24"));
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .dynamic_whitelist
            .contains_key("203.0.113.5"));

        // Update note idempotently on existing dynamic entry
        let orig_added_at = ctx.state.lock().unwrap().dynamic_whitelist["203.0.113.5"].added_at;
        assert_eq!(
            process_command("wa,203.0.113.5,hq-vpn", &ctx),
            "ok wa 203.0.113.5 unbanned=0\n"
        );
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.dynamic_whitelist["203.0.113.5"].note, "hq-vpn");
            assert_eq!(st.dynamic_whitelist["203.0.113.5"].added_at, orig_added_at);
        }

        // Exact and subset bans are automatically unbanned WITHOUT force
        assert_eq!(
            process_command("b,192.0.2.10,300,rate-limit", &ctx),
            "ok b 192.0.2.10\n"
        );
        assert_eq!(
            process_command("b,192.0.2.20,300,brute-force", &ctx),
            "ok b 192.0.2.20\n"
        );
        assert_eq!(
            process_command("wa,192.0.2.0/24,partner-net", &ctx),
            "ok wa 192.0.2.0/24 unbanned=2\n"
        );
        assert!(ctx.state.lock().unwrap().blocked.is_empty());

        // `wa,ip,note` with single IP exact ban also unbans without force
        assert_eq!(
            process_command("b,2001:db8::9,300,manual", &ctx),
            "ok b 2001:db8::9\n"
        );
        assert_eq!(
            process_command("wa,2001:0db8::0009,ipv6-allow", &ctx),
            "ok wa 2001:db8::9 unbanned=1\n"
        );

        // `b` command must reject IP overlapping dynamic whitelist (exact & subnet)
        assert!(process_command("b,203.0.113.5,60,manual", &ctx).contains("whitelisted"));
        assert!(process_command("b,192.0.2.55,60,rate-limit", &ctx).contains("whitelisted"));
        assert!(process_command("b,203.0.113.0/24,60,manual", &ctx).contains("whitelisted"));

        // Verify `wl` and `wlj` output
        let wl_txt = process_command("wl", &ctx);
        assert!(
            wl_txt.starts_with("ok wl 15 entries (dynamic=3 static=12)\n"),
            "got: {}",
            wl_txt
        );
        assert!(wl_txt.contains("127.0.0.0/8\tbuiltin\t0\t"));
        assert!(wl_txt.contains("198.51.100.1\tenv\t0\t"));
        assert!(wl_txt.contains("203.0.113.5\tdynamic\t"));
        assert!(wl_txt.contains("hq-vpn"));

        let wl_json = process_command("wlj", &ctx);
        assert!(wl_json.contains("\"dynamic_count\":3"), "got: {}", wl_json);
        assert!(wl_json.contains("\"static_count\":12"), "got: {}", wl_json);
        assert!(wl_json.contains("\"origin\":\"builtin\""));
        assert!(wl_json.contains("\"origin\":\"env\""));
        assert!(wl_json.contains("\"origin\":\"dynamic\""));
        assert!(wl_json.contains("\"target\":\"192.0.2.0/24\""));

        // Simulate restart: load whitelist.db first, then reconcile firewall.db with stale ban
        persist::save_to_path(
            &fw_db,
            &[
                (
                    "192.0.2.77".to_string(),
                    1_700_000_000,
                    None,
                    "manual".to_string(),
                ),
                (
                    "198.51.100.99".to_string(),
                    1_700_000_000,
                    None,
                    "manual".to_string(),
                ),
            ],
        )
        .unwrap();
        let (reloaded_wl, wl_dirty) = restore_whitelist(
            persist::load_whitelist_from_path(&wl_db),
            &ctx.protected_targets,
        );
        assert!(!wl_dirty);
        assert_eq!(reloaded_wl.len(), 3);
        let be_reboot = MockBackend::new();
        let (reloaded_bans, bans_dirty) = restore_entries(
            persist::load_from_path(&fw_db),
            SystemTime::now(),
            be_reboot.as_ref(),
            &ctx.protected_targets,
            &reloaded_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(bans_dirty);
        assert_eq!(reloaded_bans.len(), 1);
        assert!(reloaded_bans.contains_key("198.51.100.99"));
        assert!(!reloaded_bans.contains_key("192.0.2.77"));

        // Delete dynamic whitelist entry -> now banning it is allowed again
        assert_eq!(
            process_command("wd,203.0.113.5", &ctx),
            "ok wd 203.0.113.5\n"
        );
        assert_eq!(process_command("wd,203.0.113.5", &ctx), "err not_found\n");
        assert_eq!(
            process_command("b,203.0.113.5,60,manual", &ctx),
            "ok b 203.0.113.5\n"
        );
        assert_eq!(persist::load_whitelist_from_path(&wl_db).len(), 2);

        // `wa,target,force` 3-part shorthand works cleanly
        assert_eq!(
            process_command("wa,203.0.113.5,force", &ctx),
            "ok wa 203.0.113.5 unbanned=1\n"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn whitelist_handles_backend_and_persist_failures_truthfully() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fw-wl-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fw_db = base.join("firewall.db");
        let wl_db = base.join("whitelist.db");

        // 1. Selective unblock failure on .82 inside /24 whitelist:
        //    .81 is actually unblocked & removed from state/db; .82 remains blocked;
        //    whitelist MUST NOT falsely report success or insert /24.
        let ctx = DaemonCtx {
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(State {
                blocked: HashMap::new(),
                dynamic_whitelist: BTreeMap::new(),
                totals: new_totals(),
                dirty: false,
            })),
            agg_snapshot: Arc::new(RwLock::new(metrics::FirewalldAggregateSnapshot::default())),
            backend: Arc::new(SelectiveUnblockFailBackend {
                fail_ip: "203.0.113.82".to_string(),
            }),
            allowed_gid: None,
            allowed_uid: None,
            protected_targets: Arc::new(Vec::new()),
            min_cidr_v4: cidr::DEFAULT_MIN_CIDR_V4,
            min_cidr_v6: cidr::DEFAULT_MIN_CIDR_V6,
            db_path: Some(fw_db.clone()),
            whitelist_db_path: Some(wl_db.clone()),
            max_entries: crate::state::DEFAULT_MAX_BLOCKED_ENTRIES,
            started_at: SystemTime::now(),
        };
        assert_eq!(
            process_command("b,203.0.113.81,300,manual", &ctx),
            "ok b 203.0.113.81\n"
        );
        assert_eq!(
            process_command("b,203.0.113.82,300,manual", &ctx),
            "ok b 203.0.113.82\n"
        );
        let resp = process_command("wa,203.0.113.0/24,ops", &ctx);
        assert!(
            resp.starts_with("err wa 203.0.113.0/24: failed to unblock 1"),
            "got: {}",
            resp
        );
        {
            let st = ctx.state.lock().unwrap();
            assert!(!st.blocked.contains_key("203.0.113.81"));
            assert!(st.blocked.contains_key("203.0.113.82"));
            assert!(st.dynamic_whitelist.is_empty());
        }
        let saved_fw = persist::load_from_path(&fw_db);
        assert_eq!(saved_fw.len(), 1);
        assert_eq!(saved_fw[0].0, "203.0.113.82");

        // 2. Whitelist persist failure rolls back in-memory mutation for both wa & wd
        let bad_wl_dir = base.join("wl_is_dir");
        std::fs::create_dir(&bad_wl_dir).unwrap();
        let be = MockBackend::new();
        let mut ctx2 = make_test_ctx(be);
        ctx2.whitelist_db_path = Some(bad_wl_dir);
        let wa_err = process_command("wa,192.0.2.50,test", &ctx2);
        assert!(
            wa_err.contains("failed to persist whitelist"),
            "got: {}",
            wa_err
        );
        assert!(ctx2.state.lock().unwrap().dynamic_whitelist.is_empty());

        // Pre-seed a dynamic entry, then fail wd persistence -> entry must be restored
        ctx2.state.lock().unwrap().dynamic_whitelist.insert(
            "192.0.2.50".to_string(),
            WhitelistEntry {
                target: cidr::parse_target("192.0.2.50", 1, 1).unwrap(),
                added_at: 1_700_000_000,
                note: "keep".to_string(),
            },
        );
        let wd_err = process_command("wd,192.0.2.50", &ctx2);
        assert!(
            wd_err.contains("failed to persist whitelist"),
            "got: {}",
            wd_err
        );
        assert!(ctx2
            .state
            .lock()
            .unwrap()
            .dynamic_whitelist
            .contains_key("192.0.2.50"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_ban_and_whitelist_never_violates_invariant() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        let mut handles = Vec::new();

        for i in 0..8 {
            let c1 = ctx.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..20 {
                    let ip = format!("203.0.113.{}", (i * 20 + j) % 250 + 1);
                    let _ = process_command(&format!("b,{},60,rate-limit", ip), &c1);
                }
            }));
            let c2 = ctx.clone();
            handles.push(std::thread::spawn(move || {
                for j in 0..20 {
                    let ip = format!("203.0.113.{}", (i * 20 + j) % 250 + 1);
                    let _ = process_command(&format!("wa,{},race", ip), &c2);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        // Invariant: NO active ban may overlap ANY dynamic whitelist entry.
        let st = ctx.state.lock().unwrap();
        for ban in st.blocked.values() {
            for (wl_key, wl_entry) in &st.dynamic_whitelist {
                assert!(
                    !ban.target.overlaps(&wl_entry.target),
                    "invariant violation: ban {} overlaps whitelist {}",
                    ban.ip,
                    wl_key
                );
            }
        }
    }

    #[test]
    fn wa_rejects_overlapping_whitelist_and_compensates_on_persist_failure() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fw-wl-compensate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let fw_db = base.join("firewall.db");
        let wl_db = base.join("whitelist.db");

        // 1. Overlapping dynamic whitelist entries rejected while exact update stays idempotent.
        let be = MockBackend::new();
        let mut ctx = make_test_ctx(be.clone());
        ctx.db_path = Some(fw_db.clone());
        ctx.whitelist_db_path = Some(wl_db.clone());
        assert_eq!(
            process_command("wa,203.0.113.0/24,office", &ctx),
            "ok wa 203.0.113.0/24 unbanned=0\n"
        );
        let ov_child = process_command("wa,203.0.113.10,dup-child", &ctx);
        assert!(
            ov_child.contains("overlaps existing dynamic whitelist 203.0.113.0/24"),
            "got: {}",
            ov_child
        );
        assert_eq!(
            process_command("wa,203.0.113.0/24,office-updated", &ctx),
            "ok wa 203.0.113.0/24 unbanned=0\n"
        );
        assert_eq!(ctx.state.lock().unwrap().dynamic_whitelist.len(), 1);

        // 2. Persist failure on whitelist.db after unblocking conflicting ban must
        //    compensate with backend.block, restore state.blocked, preserve firewall.db,
        //    and republish the aggregate snapshot.
        let be2 = MockBackend::new();
        let mut ctx2 = make_test_ctx(be2.clone());
        let bad_wl_dir = base.join("wl_dir");
        std::fs::create_dir(&bad_wl_dir).unwrap();
        let fw_db2 = base.join("firewall2.db");
        ctx2.db_path = Some(fw_db2.clone());
        ctx2.whitelist_db_path = Some(bad_wl_dir);
        assert_eq!(
            process_command("b,192.0.2.15,300,manual", &ctx2),
            "ok b 192.0.2.15\n"
        );
        let entries = snapshot_entries(&ctx2.state.lock().unwrap());
        persist::save_to_path(&fw_db2, &entries).unwrap();
        ctx2.state.lock().unwrap().dirty = false;
        be2.calls.lock().unwrap().clear();

        let err_resp = process_command("wa,192.0.2.15,vip", &ctx2);
        assert!(
            err_resp.contains("failed to persist whitelist"),
            "got: {}",
            err_resp
        );
        {
            let calls = be2.calls.lock().unwrap();
            assert_eq!(
                calls.len(),
                2,
                "expected unblock + compensating block: {:?}",
                *calls
            );
            assert_eq!(calls[0].0, "u:192.0.2.15");
            assert_eq!(calls[1].0, "b:192.0.2.15");
            assert!(calls[1].1.is_some());
        }
        {
            let st = ctx2.state.lock().unwrap();
            assert!(st.blocked.contains_key("192.0.2.15"));
            assert!(st.dynamic_whitelist.is_empty());
        }
        assert_eq!(ctx2.agg_snapshot.read().unwrap().active_bans, 1);
        let saved_fw2 = persist::load_from_path(&fw_db2);
        assert_eq!(saved_fw2.len(), 1);
        assert_eq!(saved_fw2[0].0, "192.0.2.15");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn non_admin_ban_enforces_ttl_source_and_capacity_ceiling() {
        let be = MockBackend::new();
        let mut ctx = make_test_ctx(be);
        ctx.max_entries = 5; // 80% non-admin ceiling = 4

        // Non-admin rejects omitted TTL, perm, 0, and > 86400
        for bad_ttl in [
            "b,203.0.113.10",
            "b,203.0.113.10,perm,rate-limit",
            "b,203.0.113.10,0,rate-limit",
            "b,203.0.113.10,86401,rate-limit",
        ] {
            assert_eq!(
                process_command_with_auth(bad_ttl, &ctx, false),
                "err forbidden: non-admin bans require finite ttl (1..=86400)\n",
                "cmd: {}",
                bad_ttl
            );
        }

        // Non-admin rejects manual, explicit worker, and unknown sources
        for bad_src in [
            "b,203.0.113.10,60,manual",
            "b,203.0.113.10,60,worker",
            "b,203.0.113.10,60,bogus",
        ] {
            assert!(
                process_command_with_auth(bad_src, &ctx, false).starts_with("err forbidden:"),
                "cmd: {}",
                bad_src
            );
        }

        // Allowed sources (including empty -> default "worker") fill up to 80% ceiling (4/5)
        assert_eq!(
            process_command_with_auth("b,203.0.113.1,86400,brute-force", &ctx, false),
            "ok b 203.0.113.1\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.2,60,ai-policy", &ctx, false),
            "ok b 203.0.113.2\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.3,60,waf", &ctx, false),
            "ok b 203.0.113.3\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.4,60", &ctx, false),
            "ok b 203.0.113.4\n"
        );
        assert_eq!(
            ctx.state.lock().unwrap().blocked["203.0.113.4"].source,
            "worker"
        );

        // 5th distinct entry rejected for non-admin, extending existing ban with same source succeeds
        assert!(
            process_command_with_auth("b,203.0.113.5,60,rate-limit", &ctx, false)
                .contains("non-admin ban capacity reached (limit 4)")
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.2,120,ai-policy", &ctx, false),
            "ok b 203.0.113.2\n"
        );

        // Admin can still use the reserved 20% slot (5/5)
        assert_eq!(
            process_command_with_auth("b,203.0.113.5,perm,manual", &ctx, true),
            "ok b 203.0.113.5\n"
        );
    }

    #[test]
    fn handle_conn_enforces_empty_lines_command_limit_and_lifetime() {
        use std::os::unix::net::UnixStream;

        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        let non_admin = PeerAuth {
            allowed: true,
            is_admin: false,
        };

        // 1. Three consecutive empty lines disconnect immediately.
        let (srv, mut cli) = UnixStream::pair().unwrap();
        let c1 = ctx.clone();
        let t1 = std::thread::spawn(move || {
            handle_conn_with_limits(srv, &c1, non_admin, Duration::from_secs(5), 10, 20, 3);
        });
        cli.write_all(b"\n\n\n").unwrap();
        let mut out = String::new();
        cli.read_to_string(&mut out).unwrap();
        t1.join().unwrap();
        assert_eq!(out, "err too many empty lines\n");

        // 2. Command limit disconnects after exceeding max_non_admin_cmds.
        let (srv, mut cli) = UnixStream::pair().unwrap();
        let c2 = ctx.clone();
        let t2 = std::thread::spawn(move || {
            handle_conn_with_limits(srv, &c2, non_admin, Duration::from_secs(5), 2, 20, 3);
        });
        cli.write_all(b"sa\nsa\nsa\n").unwrap();
        let mut out2 = String::new();
        cli.read_to_string(&mut out2).unwrap();
        t2.join().unwrap();
        assert!(
            out2.ends_with("err command limit exceeded\n"),
            "got: {}",
            out2
        );

        // 3. Total wall-clock connection lifetime disconnects even with periodic empty lines.
        let (srv, mut cli) = UnixStream::pair().unwrap();
        let c3 = ctx.clone();
        let t3 = std::thread::spawn(move || {
            handle_conn_with_limits(srv, &c3, non_admin, Duration::from_millis(120), 10, 20, 3);
        });
        let mut out3 = String::new();
        let _ = cli.read_to_string(&mut out3);
        t3.join().unwrap();
        assert!(
            out3.contains("err connection timeout"),
            "expected lifetime timeout, got: {}",
            out3
        );
    }

    #[test]
    fn non_admin_cannot_weaken_or_overwrite_existing_ban() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());

        // 1. Admin permanent manual ban cannot be weakened or overwritten by non-admin.
        assert_eq!(
            process_command_with_auth("b,203.0.113.100,perm,manual", &ctx, true),
            "ok b 203.0.113.100\n"
        );
        // 2. Admin permanent non-manual ban cannot be weakened by non-admin.
        assert_eq!(
            process_command_with_auth("b,203.0.113.101,perm,rate-limit", &ctx, true),
            "ok b 203.0.113.101\n"
        );
        // 3. Longer active ban cannot be shortened by non-admin.
        assert_eq!(
            process_command_with_auth("b,203.0.113.102,600,rate-limit", &ctx, true),
            "ok b 203.0.113.102\n"
        );
        // 4. Existing ban from another source cannot be overwritten by non-admin.
        assert_eq!(
            process_command_with_auth("b,203.0.113.103,60,brute-force", &ctx, true),
            "ok b 203.0.113.103\n"
        );
        let calls_before = be.calls.lock().unwrap().len();

        for cmd in [
            "b,203.0.113.100,60,rate-limit",
            "b,203.0.113.101,60,rate-limit",
            "b,203.0.113.102,60,rate-limit",
            "b,203.0.113.103,120,rate-limit",
        ] {
            assert_eq!(
                process_command_with_auth(cmd, &ctx, false),
                "err forbidden: non-admin cannot weaken or overwrite existing ban\n",
                "cmd: {}",
                cmd
            );
        }
        assert_eq!(
            be.calls.lock().unwrap().len(),
            calls_before,
            "rejected non-admin re-bans must not touch backend"
        );
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.blocked["203.0.113.100"].source, "manual");
            assert_eq!(st.blocked["203.0.113.100"].ttl, None);
            assert_eq!(st.blocked["203.0.113.101"].source, "rate-limit");
            assert_eq!(st.blocked["203.0.113.101"].ttl, None);
            assert_eq!(st.blocked["203.0.113.102"].ttl, Some(600));
            assert_eq!(st.blocked["203.0.113.103"].source, "brute-force");
            assert_eq!(st.blocked["203.0.113.103"].ttl, Some(60));
        }

        // Same source extending TTL succeeds.
        assert_eq!(
            process_command_with_auth("b,203.0.113.102,1200,rate-limit", &ctx, false),
            "ok b 203.0.113.102\n"
        );
        assert_eq!(
            ctx.state.lock().unwrap().blocked["203.0.113.102"].ttl,
            Some(1200)
        );
    }

    #[test]
    fn handle_conn_terminates_slow_drip_partial_line_at_deadline() {
        use std::os::unix::net::UnixStream;

        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        let non_admin = PeerAuth {
            allowed: true,
            is_admin: false,
        };

        let (srv, mut cli) = UnixStream::pair().unwrap();
        let mut cli_writer = cli.try_clone().unwrap();
        let c = ctx.clone();
        let start = Instant::now();
        let server = std::thread::spawn(move || {
            handle_conn_with_limits(srv, &c, non_admin, Duration::from_millis(200), 10, 20, 3);
        });
        let dripper = std::thread::spawn(move || {
            for _ in 0..30 {
                if cli_writer.write_all(b"b").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });

        let mut out = String::new();
        let _ = cli.read_to_string(&mut out);
        server.join().unwrap();
        let elapsed = start.elapsed();
        let _ = dripper.join();

        assert!(
            out.contains("err connection timeout"),
            "expected slow-drip deadline timeout, got: {}",
            out
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "slow-drip partial line exceeded deadline: {:?}",
            elapsed
        );
    }

    #[test]
    fn aggregate_json_exposes_all_worker_sources() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be);
        assert_eq!(
            process_command_with_auth("b,203.0.113.110,60,ai-policy", &ctx, false),
            "ok b 203.0.113.110\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.111,60,waf", &ctx, false),
            "ok b 203.0.113.111\n"
        );
        assert_eq!(
            process_command_with_auth("b,203.0.113.112,60", &ctx, false),
            "ok b 203.0.113.112\n"
        );
        let sa = process_command("sa", &ctx);
        assert!(sa.contains("\"ai-policy\":1"), "got: {}", sa);
        assert!(sa.contains("\"waf\":1"), "got: {}", sa);
        assert!(sa.contains("\"worker\":1"), "got: {}", sa);
        let snap = parse_aggregate_from_json(&sa).unwrap();
        assert_eq!(snap.total_ai_policy, 1);
        assert_eq!(snap.total_waf, 1);
        assert_eq!(snap.total_worker, 1);
    }
}
