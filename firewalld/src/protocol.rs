//! UDS line framing, connection handling, command dispatch, and JSON builders.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::auth::peer_auth;
use crate::state::{
    build_aggregate_snapshot, is_known_source, lock_op, lock_state, parse_ttl,
    publish_aggregate_snapshot, snapshot_entries, BlockEntry, DaemonCtx, KNOWN_SOURCES,
};
use crate::{cidr, persist};

pub(crate) const MAX_LINE_BYTES: usize = 512;
pub(crate) const CONN_IO_TIMEOUT: Duration = Duration::from_secs(2);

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
        "{{\"backend\":\"{}\",\"uptime_secs\":{},\"active_count\":{},\"active_cidr_count\":{},\"totals\":{{\"bot-challenge\":{},\"brute-force\":{},\"manual\":{},\"rate-limit\":{}}}}}\n",
        json_escape(&snap.backend),
        snap.uptime_secs,
        snap.active_bans,
        snap.active_cidr_bans.unwrap_or(0),
        snap.total_bot_challenge,
        snap.total_brute_force,
        snap.total_manual,
        snap.total_rate_limit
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

pub(crate) fn handle_conn(stream: UnixStream, ctx: &DaemonCtx) {
    let _ = stream.set_read_timeout(Some(CONN_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONN_IO_TIMEOUT));

    let auth = peer_auth(&stream, ctx);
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

    loop {
        match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
            Ok(None) => break,
            Ok(Some(raw_line)) => {
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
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
            let ttl = match parse_ttl(parts.get(2).map(|s| s.trim())) {
                Ok(t) => t,
                Err(msg) => return format!("err b {}: {}\n", ip_str, msg),
            };
            let source = persist::normalize_source(parts.get(3).copied()).to_string();

            let now = SystemTime::now();
            let expires = match ttl {
                Some(t) => match now.checked_add(Duration::from_secs(t)) {
                    Some(exp) => Some(exp),
                    None => return format!("err b {}: ttl overflow\n", ip_str),
                },
                None => None,
            };

            let canonical = target.to_string();

            // Serialize capacity check + overlap check + kernel mutation + state update against concurrent b/u/f/sweep.
            let _op_guard = lock_op(&ctx.op_lock);
            {
                let st = lock_state(&ctx.state);
                if !st.blocked.contains_key(&canonical) && st.blocked.len() >= ctx.max_entries {
                    return format!(
                        "err b {}: ban table full (limit {})\n",
                        canonical, ctx.max_entries
                    );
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
        "sj" if parts.len() == 1 => build_status_json(ctx, SystemTime::now()),
        "sa" if parts.len() == 1 => build_aggregate_json(ctx, SystemTime::now()),
        "q" if parts.len() == 1 => "ok q\n".to_string(),
        _ => format!("err unknown: {}\n", cmd),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, RwLock};

    use super::*;
    use crate::auth::{classify_peer_cred, PeerAuth};
    use crate::cli::parse_aggregate_from_json;
    use crate::state::test_support::{make_test_ctx, FailingBackend, MockBackend};
    use crate::state::{new_totals, restore_entries, State};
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

        // Non-admin worker may ban & query status/aggregate/quit, but NOT unban or flush.
        assert_eq!(
            process_command_with_auth("b,203.0.113.70,300,rate-limit", &ctx, false),
            "ok b 203.0.113.70\n"
        );
        assert!(process_command_with_auth("s", &ctx, false).starts_with("ok s 1 entries"));
        assert!(process_command_with_auth("sj", &ctx, false).contains("203.0.113.70"));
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
}
