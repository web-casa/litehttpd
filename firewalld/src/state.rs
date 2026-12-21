//! Daemon state, persistence restore, expiration sweep, and lock ordering.
//!
//! # Lock Ordering Invariant
//! Always acquire `DaemonCtx::op_lock` BEFORE `DaemonCtx::state`. Never acquire
//! `op_lock` while holding `state`, and always release the `state` guard before
//! calling `publish_aggregate_snapshot` on `DaemonCtx::agg_snapshot`.

use std::collections::{BTreeMap, HashMap};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{backend, cidr, metrics, persist};

pub(crate) const MAX_TTL_SECS: u64 = 30 * 86_400; // 30 days hard cap (prevents SystemTime overflow)
pub(crate) const NON_ADMIN_MAX_TTL_SECS: u64 = 86_400; // 24h cap for non-admin worker bans
pub(crate) const DEFAULT_MAX_BLOCKED_ENTRIES: usize = 100_000;
pub(crate) const MAX_WHITELIST_ENTRIES: usize = 4096;
pub(crate) const MAX_WA_UNBAN_CONFLICTS: usize = 128;
pub(crate) const KNOWN_SOURCES: [&str; 7] = [
    "ai-policy",
    "bot-challenge",
    "brute-force",
    "manual",
    "rate-limit",
    "waf",
    "worker",
];
pub(crate) const WORKER_ALLOWED_SOURCES: [&str; 5] = [
    "ai-policy",
    "bot-challenge",
    "brute-force",
    "rate-limit",
    "waf",
];

pub(crate) fn parse_max_entries_env() -> usize {
    match std::env::var("LITEHTTPD_FW_MAX_ENTRIES") {
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(v) if v >= 1 => v,
            _ => {
                eprintln!(
                    "warn: invalid LITEHTTPD_FW_MAX_ENTRIES='{}', using default {}",
                    raw.trim(),
                    DEFAULT_MAX_BLOCKED_ENTRIES
                );
                DEFAULT_MAX_BLOCKED_ENTRIES
            }
        },
        Err(_) => DEFAULT_MAX_BLOCKED_ENTRIES,
    }
}

#[derive(Clone)]
pub(crate) struct BlockEntry {
    pub(crate) ip: String,
    pub(crate) target: cidr::BanTarget,
    pub(crate) blocked_at: SystemTime,
    pub(crate) ttl: Option<u64>,
    pub(crate) expires_at: Option<SystemTime>,
    pub(crate) source: String,
}

#[derive(Clone, Debug)]
pub(crate) struct WhitelistEntry {
    pub(crate) target: cidr::BanTarget,
    pub(crate) added_at: u64,
    pub(crate) note: String,
}

pub(crate) struct State {
    pub(crate) blocked: HashMap<String, BlockEntry>,
    pub(crate) dynamic_whitelist: BTreeMap<String, WhitelistEntry>,
    pub(crate) totals: HashMap<String, u64>,
    pub(crate) dirty: bool,
}

pub(crate) fn new_totals() -> HashMap<String, u64> {
    let mut m = HashMap::new();
    for s in KNOWN_SOURCES {
        m.insert(s.to_string(), 0);
    }
    m
}

#[derive(Clone)]
pub(crate) struct DaemonCtx {
    pub(crate) op_lock: Arc<Mutex<()>>,
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) agg_snapshot: Arc<RwLock<metrics::FirewalldAggregateSnapshot>>,
    pub(crate) backend: Arc<dyn backend::FirewallBackend + Send + Sync>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) allowed_gid: Option<u32>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) allowed_uid: Option<u32>,
    pub(crate) protected_targets: Arc<Vec<cidr::BanTarget>>,
    pub(crate) min_cidr_v4: u8,
    pub(crate) min_cidr_v6: u8,
    pub(crate) db_path: Option<PathBuf>,
    pub(crate) whitelist_db_path: Option<PathBuf>,
    pub(crate) max_entries: usize,
    pub(crate) started_at: SystemTime,
}

pub(crate) fn build_aggregate_snapshot(
    state: &State,
    backend_name: &str,
    started_at: SystemTime,
    now: SystemTime,
) -> metrics::FirewalldAggregateSnapshot {
    let uptime_secs = now
        .duration_since(started_at)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let active_cidr_bans = state
        .blocked
        .values()
        .filter(|e| e.target.is_cidr())
        .count() as u64;
    metrics::FirewalldAggregateSnapshot {
        available: true,
        backend: backend_name.to_string(),
        uptime_secs,
        active_bans: state.blocked.len() as u64,
        active_cidr_bans: Some(active_cidr_bans),
        total_ai_policy: state.totals.get("ai-policy").copied().unwrap_or(0),
        total_bot_challenge: state.totals.get("bot-challenge").copied().unwrap_or(0),
        total_brute_force: state.totals.get("brute-force").copied().unwrap_or(0),
        total_rate_limit: state.totals.get("rate-limit").copied().unwrap_or(0),
        total_manual: state.totals.get("manual").copied().unwrap_or(0),
        total_waf: state.totals.get("waf").copied().unwrap_or(0),
        total_worker: state.totals.get("worker").copied().unwrap_or(0),
    }
}

pub(crate) fn publish_aggregate_snapshot(
    agg: &Arc<RwLock<metrics::FirewalldAggregateSnapshot>>,
    snap: metrics::FirewalldAggregateSnapshot,
) {
    match agg.write() {
        Ok(mut g) => *g = snap,
        Err(poisoned) => *poisoned.into_inner() = snap,
    }
}

pub(crate) fn lock_state(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
    match state.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            eprintln!("warn: recovering poisoned state mutex");
            poisoned.into_inner()
        }
    }
}

pub(crate) fn lock_op(op_lock: &Arc<Mutex<()>>) -> MutexGuard<'_, ()> {
    match op_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Parse optional TTL field. Returns:
/// - Ok(None) if omitted (`b,<ip>` -> permanent block) or explicit `"perm"` (`b,<ip>,perm,<src>`)
/// - Ok(Some(secs)) if in 1..=MAX_TTL_SECS
/// - Err(...) if empty (`b,<ip>,`), malformed, 0, or > MAX_TTL_SECS
pub(crate) fn parse_ttl(field: Option<&str>) -> Result<Option<u64>, &'static str> {
    match field {
        None | Some("perm") => Ok(None),
        Some("") => Err("empty ttl"),
        Some(s) => {
            let v = s.parse::<u64>().map_err(|_| "invalid ttl")?;
            if v == 0 || v > MAX_TTL_SECS {
                return Err("ttl out of range");
            }
            Ok(Some(v))
        }
    }
}

pub(crate) fn is_known_source(s: &str) -> bool {
    KNOWN_SOURCES.contains(&s)
}

pub(crate) type PersistEntry = persist::PersistRecord;

pub(crate) fn snapshot_entries(state: &State) -> Vec<PersistEntry> {
    state
        .blocked
        .values()
        .map(|e| {
            (
                e.ip.clone(),
                e.blocked_at
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                e.ttl,
                e.source.clone(),
            )
        })
        .collect()
}

pub(crate) fn snapshot_whitelist(state: &State) -> Vec<persist::WhitelistRecord> {
    state
        .dynamic_whitelist
        .iter()
        .map(|(k, e)| (k.clone(), e.added_at, e.note.clone()))
        .collect()
}

pub(crate) fn dynamic_whitelist_conflict(
    wl: &BTreeMap<String, WhitelistEntry>,
    target: &cidr::BanTarget,
) -> Option<String> {
    for (k, entry) in wl {
        if entry.target.overlaps(target) {
            return Some(k.clone());
        }
    }
    None
}

/// Restore persisted dynamic whitelist entries, canonicalizing targets,
/// sanitizing notes, dropping invalid/static-overlapping entries, and enforcing
/// `MAX_WHITELIST_ENTRIES`.
pub(crate) fn restore_whitelist(
    saved: Vec<persist::WhitelistRecord>,
    protected_targets: &[cidr::BanTarget],
) -> (BTreeMap<String, WhitelistEntry>, bool) {
    let mut restored: BTreeMap<String, WhitelistEntry> = BTreeMap::new();
    let mut dirty = false;

    for (raw_target, added_at, raw_note) in saved {
        let target = match cidr::parse_target(&raw_target, 1, 1) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "warn: dropping invalid persisted whitelist entry '{}': {}",
                    raw_target, e
                );
                dirty = true;
                continue;
            }
        };
        if let Some(conflict) = target.protected_conflict(protected_targets) {
            eprintln!(
                "warn: dropping persisted whitelist entry '{}' overlapping static protected target {}",
                raw_target, conflict
            );
            dirty = true;
            continue;
        }
        let canonical = target.to_string();
        if canonical != raw_target {
            dirty = true;
        }
        let note = persist::sanitize_note(&raw_note);
        if note != raw_note {
            dirty = true;
        }
        if !restored.contains_key(&canonical) {
            if let Some(conflict) = dynamic_whitelist_conflict(&restored, &target) {
                eprintln!(
                    "warn: dropping overlapping persisted whitelist entry '{}' (overlaps '{}')",
                    canonical, conflict
                );
                dirty = true;
                continue;
            }
            if restored.len() >= MAX_WHITELIST_ENTRIES {
                eprintln!(
                    "warn: dropping persisted whitelist entry '{}' (exceeds limit {})",
                    canonical, MAX_WHITELIST_ENTRIES
                );
                dirty = true;
                continue;
            }
        }
        restored.insert(
            canonical,
            WhitelistEntry {
                target,
                added_at,
                note,
            },
        );
    }

    (restored, dirty)
}

struct RestorableCandidate {
    canonical: String,
    target: cidr::BanTarget,
    blocked_at: SystemTime,
    ttl: Option<u64>,
    expires_at: Option<SystemTime>,
    remaining_ttl: Option<u64>,
    source: String,
}

/// Restore non-expired persisted entries deterministically and apply them with
/// their remaining TTL while preserving the global non-overlap invariant and
/// skipping any entry overlapping static protected targets or dynamic whitelist.
pub(crate) fn restore_entries(
    saved: Vec<PersistEntry>,
    now: SystemTime,
    backend: &dyn backend::FirewallBackend,
    protected_targets: &[cidr::BanTarget],
    dynamic_whitelist: &BTreeMap<String, WhitelistEntry>,
    min_cidr_v4: u8,
    min_cidr_v6: u8,
) -> (HashMap<String, BlockEntry>, bool) {
    let mut restored: HashMap<String, BlockEntry> = HashMap::new();
    let mut candidates: Vec<RestorableCandidate> = Vec::new();
    let mut dirty = false;
    let mut had_backend_failure = false;

    for (raw_target, ts, ttl, raw_source) in saved {
        let target = match cidr::parse_target(&raw_target, min_cidr_v4, min_cidr_v6) {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "warn: dropping invalid persisted ban '{}': {}",
                    raw_target, e
                );
                dirty = true;
                continue;
            }
        };
        if let Some(conflict) = target.protected_conflict(protected_targets) {
            eprintln!(
                "warn: dropping persisted ban '{}' overlapping protected target {}",
                raw_target, conflict
            );
            dirty = true;
            continue;
        }
        if let Some(wl) = dynamic_whitelist_conflict(dynamic_whitelist, &target) {
            if let Err(e) = backend.unblock(&target) {
                eprintln!(
                    "warn: failed to unblock persisted ban '{}' overlapping dynamic whitelist {} (retaining in memory and DB for retry): {}",
                    raw_target, wl, e
                );
                had_backend_failure = true;
                let canonical = target.to_string();
                let source = persist::normalize_source(Some(raw_source.as_str())).to_string();
                if let Some(mut blocked_at) = UNIX_EPOCH.checked_add(Duration::from_secs(ts)) {
                    if blocked_at > now {
                        blocked_at = now;
                    }
                    let (valid_ttl, expires_at) = match ttl {
                        Some(t) if t > 0 && t <= MAX_TTL_SECS => {
                            (Some(t), blocked_at.checked_add(Duration::from_secs(t)))
                        }
                        _ => (None, None),
                    };
                    restored.insert(
                        canonical.clone(),
                        BlockEntry {
                            ip: canonical,
                            target,
                            blocked_at,
                            ttl: valid_ttl,
                            expires_at,
                            source,
                        },
                    );
                }
                continue;
            }
            eprintln!(
                "warn: dropping persisted ban '{}' overlapping dynamic whitelist {}",
                raw_target, wl
            );
            dirty = true;
            continue;
        }
        let canonical = target.to_string();
        if canonical != raw_target {
            dirty = true;
        }
        let source = persist::normalize_source(Some(raw_source.as_str())).to_string();
        if source != raw_source {
            dirty = true;
        }

        let mut blocked_at = match UNIX_EPOCH.checked_add(Duration::from_secs(ts)) {
            Some(t) => t,
            None => {
                dirty = true;
                continue;
            }
        };
        if blocked_at > now {
            // Guard against wall-clock rollback extending a persisted ban beyond its TTL.
            blocked_at = now;
            dirty = true;
        }

        let (valid_ttl, expires_at, remaining_ttl) = match ttl {
            None => (None, None, None),
            Some(t) if t == 0 || t > MAX_TTL_SECS => {
                dirty = true;
                continue;
            }
            Some(t) => match blocked_at.checked_add(Duration::from_secs(t)) {
                Some(exp) => match exp.duration_since(now) {
                    Ok(rem) if rem.as_secs() > 0 => (Some(t), Some(exp), Some(rem.as_secs())),
                    _ => {
                        // Already expired while daemon was down; best-effort remove any stale
                        // kernel rule (important for iptables which lacks native per-entry TTL).
                        let _ = backend.unblock(&target);
                        dirty = true;
                        continue;
                    }
                },
                None => {
                    dirty = true;
                    continue;
                }
            },
        };

        candidates.push(RestorableCandidate {
            canonical,
            target,
            blocked_at,
            ttl: valid_ttl,
            expires_at,
            remaining_ttl,
            source,
        });
    }

    // Deterministic priority: manual bans first -> shorter (broader) prefix ->
    // lexicographical key -> permanent before timed -> longer remaining TTL.
    candidates.sort_by(|a, b| {
        let a_non_manual = a.source != "manual";
        let b_non_manual = b.source != "manual";
        a_non_manual
            .cmp(&b_non_manual)
            .then_with(|| a.target.prefix_len().cmp(&b.target.prefix_len()))
            .then_with(|| a.canonical.cmp(&b.canonical))
            .then_with(|| a.remaining_ttl.is_some().cmp(&b.remaining_ttl.is_some()))
            .then_with(|| b.remaining_ttl.cmp(&a.remaining_ttl))
    });

    for cand in candidates {
        if restored.contains_key(&cand.canonical) {
            eprintln!(
                "warn: dropping duplicate persisted ban {} (source={})",
                cand.canonical, cand.source
            );
            dirty = true;
            continue;
        }
        if let Some(existing) = restored.values().find(|e| e.target.overlaps(&cand.target)) {
            eprintln!(
                "warn: dropping overlapping persisted ban {} (source={}) in favor of {} (source={})",
                cand.canonical, cand.source, existing.ip, existing.source
            );
            dirty = true;
            continue;
        }
        if let Err(e) = backend.block(&cand.target, cand.remaining_ttl) {
            eprintln!(
                "warn: restored block {} failed (preserving persisted DB): {}",
                cand.canonical, e
            );
            had_backend_failure = true;
            continue;
        }
        eprintln!(
            "restored block: {} (source={})",
            cand.canonical, cand.source
        );
        restored.insert(
            cand.canonical.clone(),
            BlockEntry {
                ip: cand.canonical,
                target: cand.target,
                blocked_at: cand.blocked_at,
                ttl: cand.ttl,
                expires_at: cand.expires_at,
                source: cand.source,
            },
        );
    }

    (restored, dirty && !had_backend_failure)
}

/// Sweep expired entries and persist under `op_lock`, preventing an older
/// sweep snapshot from racing with and overwriting a concurrent `flush` write.
pub(crate) fn sweep_expired_and_save(
    op_lock: &Arc<Mutex<()>>,
    state: &Arc<Mutex<State>>,
    backend: &dyn backend::FirewallBackend,
    now: SystemTime,
    persist_default_db: bool,
) -> (Vec<String>, Option<Vec<PersistEntry>>) {
    sweep_expired_with_saver(op_lock, state, backend, now, |entries| {
        if persist_default_db {
            persist::save(entries)
        } else {
            true
        }
    })
}

fn sweep_expired_with_saver<F>(
    op_lock: &Arc<Mutex<()>>,
    state: &Arc<Mutex<State>>,
    backend: &dyn backend::FirewallBackend,
    now: SystemTime,
    save_fn: F,
) -> (Vec<String>, Option<Vec<PersistEntry>>)
where
    F: FnOnce(&[PersistEntry]) -> bool,
{
    let _op_guard = lock_op(op_lock);
    let candidates: Vec<(String, cidr::BanTarget)> = {
        let guard = lock_state(state);
        guard
            .blocked
            .iter()
            .filter(|(_, e)| matches!(e.expires_at, Some(t) if t <= now))
            .map(|(ip, e)| (ip.clone(), e.target))
            .collect()
    };

    let mut unblocked = Vec::new();
    for (ip, target) in candidates {
        match backend.unblock(&target) {
            Ok(()) => unblocked.push(ip),
            Err(e) => eprintln!("warn: expire unblock {} failed (will retry): {}", ip, e),
        }
    }

    let to_save = {
        let mut guard = lock_state(state);
        for ip in &unblocked {
            guard.blocked.remove(ip);
            guard.dirty = true;
        }
        if guard.dirty {
            guard.dirty = false;
            Some(snapshot_entries(&guard))
        } else {
            None
        }
    };

    if let Some(entries) = to_save.as_ref() {
        if !save_fn(entries) {
            lock_state(state).dirty = true;
        }
    }

    (unblocked, to_save)
}

#[cfg(test)]
pub(crate) fn sweep_expired_to_path(
    op_lock: &Arc<Mutex<()>>,
    state: &Arc<Mutex<State>>,
    backend: &dyn backend::FirewallBackend,
    now: SystemTime,
    path: &Path,
) -> (Vec<String>, Option<Vec<PersistEntry>>) {
    sweep_expired_with_saver(op_lock, state, backend, now, |entries| {
        persist::save_to_path(path, entries).is_ok()
    })
}

#[cfg(test)]
pub(crate) fn sweep_expired(
    op_lock: &Arc<Mutex<()>>,
    state: &Arc<Mutex<State>>,
    backend: &dyn backend::FirewallBackend,
    now: SystemTime,
) -> (Vec<String>, Option<Vec<PersistEntry>>) {
    sweep_expired_and_save(op_lock, state, backend, now, false)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) struct MockBackend {
        pub(crate) calls: Mutex<Vec<(String, Option<u64>)>>,
    }

    impl MockBackend {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl backend::FirewallBackend for MockBackend {
        fn block(&self, target: &cidr::BanTarget, ttl_secs: Option<u64>) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push((format!("b:{}", target), ttl_secs));
            Ok(())
        }
        fn unblock(&self, target: &cidr::BanTarget) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push((format!("u:{}", target), None));
            Ok(())
        }
        fn name(&self) -> &str {
            "mock"
        }
    }

    pub(crate) struct FailingBackend;

    impl backend::FirewallBackend for FailingBackend {
        fn block(&self, _target: &cidr::BanTarget, _ttl_secs: Option<u64>) -> Result<(), String> {
            Err("simulated nft failure".to_string())
        }
        fn unblock(&self, _target: &cidr::BanTarget) -> Result<(), String> {
            Err("simulated unblock failure".to_string())
        }
        fn name(&self) -> &str {
            "failing"
        }
    }

    pub(crate) fn make_test_ctx(be: Arc<MockBackend>) -> DaemonCtx {
        DaemonCtx {
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(State {
                blocked: HashMap::new(),
                dynamic_whitelist: BTreeMap::new(),
                totals: new_totals(),
                dirty: false,
            })),
            agg_snapshot: Arc::new(RwLock::new(metrics::FirewalldAggregateSnapshot::default())),
            backend: be,
            allowed_gid: None,
            allowed_uid: None,
            protected_targets: Arc::new(vec![cidr::parse_target("198.51.100.1", 1, 1).unwrap()]),
            min_cidr_v4: cidr::DEFAULT_MIN_CIDR_V4,
            min_cidr_v6: cidr::DEFAULT_MIN_CIDR_V6,
            db_path: None,
            whitelist_db_path: None,
            max_entries: DEFAULT_MAX_BLOCKED_ENTRIES,
            started_at: SystemTime::now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{make_test_ctx, FailingBackend, MockBackend};
    use super::*;

    #[test]
    fn restore_skips_expired_and_uses_remaining_ttl() {
        let be = MockBackend::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        let saved = vec![
            // Expired 400s ago
            (
                "203.0.113.1".to_string(),
                1_700_000_000,
                Some(100),
                "manual".to_string(),
            ),
            // Blocked 100s ago with 300s TTL -> 200s remaining
            (
                "203.0.113.2".to_string(),
                1_700_000_400,
                Some(300),
                "rate-limit".to_string(),
            ),
            // Corrupt overflow TTL -> skipped
            (
                "203.0.113.3".to_string(),
                1_700_000_400,
                Some(u64::MAX),
                "manual".to_string(),
            ),
            // Loopback -> skipped
            (
                "127.0.0.1".to_string(),
                1_700_000_400,
                Some(300),
                "manual".to_string(),
            ),
        ];
        let empty_wl = BTreeMap::new();
        let (restored, dirty) = restore_entries(
            saved,
            now,
            be.as_ref(),
            &[],
            &empty_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(dirty);
        assert_eq!(restored.len(), 1);
        assert!(restored.contains_key("203.0.113.2"));
        assert_eq!(restored["203.0.113.2"].source, "rate-limit");
        let calls = be.calls.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            &[
                ("u:203.0.113.1".to_string(), None),
                ("b:203.0.113.2".to_string(), Some(200))
            ]
        );
    }

    #[test]
    fn valid_target_rejects_command_injection_and_malformed_inputs() {
        assert!(cidr::parse_target("203.0.113.10", 16, 32).is_ok());
        assert!(cidr::parse_target("2001:db8::42", 16, 32).is_ok());
        assert!(cidr::parse_target("203.0.113.0/24", 16, 32).is_ok());
        for bad in [
            "",
            "203.0.113.10; rm -rf /",
            "203.0.113.10\n1.2.3.4",
            "203.0.113.10 | id",
            "$(whoami)",
            "999.999.999.999",
            "203.0.113.10/24",
            "example.com",
        ] {
            assert!(
                cidr::parse_target(bad, 16, 32).is_err(),
                "expected invalid target rejection for {:?}",
                bad
            );
        }
    }

    #[test]
    fn protected_target_rejects_multicast_broadcast_and_v4_mapped_extra() {
        let extra = cidr::parse_protected_targets("198.51.100.7").unwrap();
        for ip_str in [
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::ffff:198.51.100.7",
            "::ffff:169.254.169.254",
        ] {
            let t = cidr::parse_target(ip_str, 16, 32).unwrap();
            assert!(
                t.protected_conflict(&extra).is_some(),
                "expected protected for {}",
                ip_str
            );
        }
        assert!(cidr::parse_target("203.0.113.42", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_none());
        assert!(cidr::parse_target("2001:db8::99", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_none());
    }

    #[test]
    fn sweep_expired_unblocks_only_lapsed_entries_and_returns_snapshot() {
        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());
        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        {
            let mut st = ctx.state.lock().unwrap();
            st.blocked.insert(
                "203.0.113.1".to_string(),
                BlockEntry {
                    ip: "203.0.113.1".to_string(),
                    target: cidr::parse_target("203.0.113.1", 16, 32).unwrap(),
                    blocked_at: t0,
                    ttl: Some(60),
                    expires_at: Some(t0 + Duration::from_secs(60)),
                    source: "brute-force".to_string(),
                },
            );
            st.blocked.insert(
                "203.0.113.2".to_string(),
                BlockEntry {
                    ip: "203.0.113.2".to_string(),
                    target: cidr::parse_target("203.0.113.2", 16, 32).unwrap(),
                    blocked_at: t0,
                    ttl: Some(300),
                    expires_at: Some(t0 + Duration::from_secs(300)),
                    source: "rate-limit".to_string(),
                },
            );
            st.blocked.insert(
                "203.0.113.3".to_string(),
                BlockEntry {
                    ip: "203.0.113.3".to_string(),
                    target: cidr::parse_target("203.0.113.3", 16, 32).unwrap(),
                    blocked_at: t0,
                    ttl: None,
                    expires_at: None,
                    source: "manual".to_string(),
                },
            );
        }

        let (expired, snapshot) = sweep_expired(
            &ctx.op_lock,
            &ctx.state,
            be.as_ref(),
            t0 + Duration::from_secs(120),
        );
        assert_eq!(expired, vec!["203.0.113.1".to_string()]);
        let snap = snapshot.expect("dirty snapshot expected after expiry");
        assert_eq!(snap.len(), 2);
        assert_eq!(
            be.calls.lock().unwrap().as_slice(),
            &[("u:203.0.113.1".to_string(), None)]
        );
        // Second sweep with no expirations and clean state yields None snapshot
        let (expired2, snapshot2) = sweep_expired(
            &ctx.op_lock,
            &ctx.state,
            be.as_ref(),
            t0 + Duration::from_secs(121),
        );
        assert!(expired2.is_empty());
        assert!(snapshot2.is_none());

        // When unblock fails, expired entry stays in state for retry
        let (expired_fail, _) = sweep_expired(
            &ctx.op_lock,
            &ctx.state,
            &FailingBackend,
            t0 + Duration::from_secs(500),
        );
        assert!(expired_fail.is_empty());
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .blocked
            .contains_key("203.0.113.2"));
    }

    #[test]
    fn restore_keeps_permanent_entries_and_drops_malformed_ips() {
        let be = MockBackend::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        let saved = vec![
            (
                "203.0.113.8".to_string(),
                1_700_000_000,
                None,
                "bot-challenge".to_string(),
            ),
            (
                "not-an-ip;id".to_string(),
                1_700_000_000,
                None,
                "manual".to_string(),
            ),
        ];
        let empty_wl = BTreeMap::new();
        let (restored, dirty) = restore_entries(
            saved,
            now,
            be.as_ref(),
            &[],
            &empty_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(dirty);
        assert_eq!(restored.len(), 1);
        assert!(restored["203.0.113.8"].expires_at.is_none());
        assert_eq!(
            be.calls.lock().unwrap().as_slice(),
            &[("b:203.0.113.8".to_string(), None)]
        );
    }

    #[test]
    fn restore_entries_resolves_overlaps_deterministically() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        // Deliberately reversed order: specific auto IP before broader manual CIDR,
        // and specific manual /25 before broader manual /24.
        let saved = vec![
            (
                "203.0.113.5".to_string(),
                1_700_000_400,
                Some(300),
                "rate-limit".to_string(),
            ),
            (
                "203.0.113.0/25".to_string(),
                1_700_000_400,
                Some(300),
                "manual".to_string(),
            ),
            (
                "203.0.113.0/24".to_string(),
                1_700_000_400,
                Some(300),
                "manual".to_string(),
            ),
            // Separate non-overlapping auto IP + manual IP that overlaps an auto CIDR:
            // manual IP MUST take precedence over auto CIDR!
            (
                "192.0.2.0/24".to_string(),
                1_700_000_400,
                Some(300),
                "rate-limit".to_string(),
            ),
            (
                "192.0.2.9".to_string(),
                1_700_000_400,
                Some(300),
                "manual".to_string(),
            ),
        ];

        let be = MockBackend::new();
        let empty_wl = BTreeMap::new();
        let (restored, dirty) = restore_entries(
            saved,
            now,
            be.as_ref(),
            &[],
            &empty_wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(dirty);
        assert_eq!(restored.len(), 2);
        // manual /24 beat manual /25 and auto .5
        assert!(restored.contains_key("203.0.113.0/24"));
        assert!(!restored.contains_key("203.0.113.0/25"));
        assert!(!restored.contains_key("203.0.113.5"));
        // manual 192.0.2.9 beat rate-limit 192.0.2.0/24
        assert!(restored.contains_key("192.0.2.9"));
        assert!(!restored.contains_key("192.0.2.0/24"));
    }

    #[test]
    fn sweep_expired_to_path_persists_under_op_lock_and_restores_dirty_on_failure() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fw-sweep-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let db_file = base.join("firewall.db");

        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());
        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        {
            let mut st = ctx.state.lock().unwrap();
            st.blocked.insert(
                "203.0.113.50".to_string(),
                BlockEntry {
                    ip: "203.0.113.50".to_string(),
                    target: cidr::parse_target("203.0.113.50", 16, 32).unwrap(),
                    blocked_at: t0,
                    ttl: Some(60),
                    expires_at: Some(t0 + Duration::from_secs(60)),
                    source: "manual".to_string(),
                },
            );
            st.blocked.insert(
                "203.0.113.51".to_string(),
                BlockEntry {
                    ip: "203.0.113.51".to_string(),
                    target: cidr::parse_target("203.0.113.51", 16, 32).unwrap(),
                    blocked_at: t0,
                    ttl: None,
                    expires_at: None,
                    source: "manual".to_string(),
                },
            );
        }

        let (expired, saved) = sweep_expired_to_path(
            &ctx.op_lock,
            &ctx.state,
            be.as_ref(),
            t0 + Duration::from_secs(120),
            &db_file,
        );
        assert_eq!(expired, vec!["203.0.113.50".to_string()]);
        assert!(saved.is_some());
        assert!(!ctx.state.lock().unwrap().dirty);
        let reloaded = persist::load_from_path(&db_file);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].0, "203.0.113.51");

        // Persistence failure (target path is a directory) restores dirty=true
        ctx.state.lock().unwrap().dirty = true;
        let _ = sweep_expired_to_path(
            &ctx.op_lock,
            &ctx.state,
            be.as_ref(),
            t0 + Duration::from_secs(121),
            &base,
        );
        assert!(ctx.state.lock().unwrap().dirty);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_reconciles_whitelist_before_bans_and_clears_stale_kernel_rules() {
        let protected = vec![cidr::parse_target("198.51.100.1", 1, 1).unwrap()];
        let saved_wl = vec![
            (
                "203.0.113.0/24".to_string(),
                1_700_000_000,
                "office\tnet".to_string(),
            ),
            (
                "198.51.100.1".to_string(),
                1_700_000_010,
                "static overlap".to_string(),
            ),
            (
                "127.0.0.1".to_string(),
                1_700_000_020,
                "loopback".to_string(),
            ),
            ("not-an-ip".to_string(), 1_700_000_030, "bad".to_string()),
        ];
        let (wl, wl_dirty) = restore_whitelist(saved_wl, &protected);
        assert!(wl_dirty);
        assert_eq!(wl.len(), 1);
        assert!(wl.contains_key("203.0.113.0/24"));
        assert_eq!(wl["203.0.113.0/24"].note, "officenet");

        let be = MockBackend::new();
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        let saved_bans = vec![
            // Covered by dynamic whitelist /24 -> must be skipped and unblocked in kernel
            (
                "203.0.113.42".to_string(),
                1_700_000_400,
                Some(300),
                "manual".to_string(),
            ),
            // Exact match with dynamic whitelist -> skipped and unblocked
            (
                "203.0.113.0/24".to_string(),
                1_700_000_400,
                None,
                "rate-limit".to_string(),
            ),
            // Disjoint IP -> restored
            (
                "192.0.2.5".to_string(),
                1_700_000_400,
                Some(300),
                "brute-force".to_string(),
            ),
        ];
        let (restored, bans_dirty) = restore_entries(
            saved_bans,
            now,
            be.as_ref(),
            &protected,
            &wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        assert!(bans_dirty);
        assert_eq!(restored.len(), 1);
        assert!(restored.contains_key("192.0.2.5"));
        let calls = be.calls.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            &[
                ("u:203.0.113.42".to_string(), None),
                ("u:203.0.113.0/24".to_string(), None),
                ("b:192.0.2.5".to_string(), Some(200)),
            ]
        );
    }

    #[test]
    fn restore_drops_overlapping_whitelist_and_retains_ban_when_unblock_fails() {
        let saved_wl = vec![
            (
                "203.0.113.0/24".to_string(),
                1_700_000_000,
                "parent".to_string(),
            ),
            (
                "203.0.113.10".to_string(),
                1_700_000_001,
                "child-overlap".to_string(),
            ),
        ];
        let (wl, wl_dirty) = restore_whitelist(saved_wl, &[]);
        assert!(wl_dirty);
        assert_eq!(wl.len(), 1);
        assert!(wl.contains_key("203.0.113.0/24"));

        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_500);
        let saved_bans = vec![(
            "203.0.113.42".to_string(),
            1_700_000_400,
            Some(300),
            "manual".to_string(),
        )];
        let (restored, bans_dirty) = restore_entries(
            saved_bans,
            now,
            &FailingBackend,
            &[],
            &wl,
            cidr::DEFAULT_MIN_CIDR_V4,
            cidr::DEFAULT_MIN_CIDR_V6,
        );
        // Must retain entry in memory and keep dirty=false so firewall.db is preserved.
        assert!(!bans_dirty);
        assert!(restored.contains_key("203.0.113.42"));
    }
}
