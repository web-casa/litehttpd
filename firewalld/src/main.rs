mod backend;
mod metrics;
mod persist;

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_SOCK_PATH: &str = "/run/litehttpd-firewalld/firewall.sock";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_TTL_SECS: u64 = 30 * 86_400; // 30 days hard cap (prevents SystemTime overflow)
const MAX_LINE_BYTES: usize = 512;
const MAX_STATUS_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const CONN_IO_TIMEOUT: Duration = Duration::from_secs(2);
const CLI_MUTATION_TIMEOUT: Duration = Duration::from_secs(10);
const CLI_FLUSH_TIMEOUT: Duration = Duration::from_secs(60);
const KNOWN_SOURCES: [&str; 4] = ["bot-challenge", "brute-force", "manual", "rate-limit"];

#[cfg(unix)]
mod sys {
    use std::ffi::{c_char, c_void, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_shutdown_signal(_sig: i32) {
        SIGNAL_STOP.store(true, Ordering::SeqCst);
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct PeerCred {
        pub pid: i32,
        pub uid: u32,
        pub gid: u32,
    }

    extern "C" {
        fn geteuid() -> u32;
        fn lchown(path: *const c_char, owner: u32, group: u32) -> i32;
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> i32;
    }

    pub fn install_shutdown_signals() {
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        unsafe {
            let _ = signal(SIGINT, handle_shutdown_signal);
            let _ = signal(SIGTERM, handle_shutdown_signal);
        }
    }

    pub fn shutdown_requested() -> bool {
        SIGNAL_STOP.load(Ordering::SeqCst)
    }

    #[cfg(target_os = "linux")]
    const SOL_SOCKET: i32 = 1;
    #[cfg(target_os = "linux")]
    const SO_PEERCRED: i32 = 17;

    pub fn current_euid() -> u32 {
        unsafe { geteuid() }
    }

    pub fn lchown_path(path: &Path, uid: Option<u32>, gid: Option<u32>) -> std::io::Result<()> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        let u = uid.unwrap_or(u32::MAX);
        let g = gid.unwrap_or(u32::MAX);
        let rc = unsafe { lchown(cpath.as_ptr(), u, g) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[cfg(target_os = "linux")]
    pub fn peer_cred(stream: &UnixStream) -> std::io::Result<PeerCred> {
        let mut cred = PeerCred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<PeerCred>() as u32;
        let rc = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                SOL_SOCKET,
                SO_PEERCRED,
                (&mut cred as *mut PeerCred).cast::<c_void>(),
                &mut len,
            )
        };
        if rc == 0 && len == std::mem::size_of::<PeerCred>() as u32 {
            Ok(cred)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

pub struct BlockEntry {
    pub ip: String,
    pub blocked_at: SystemTime,
    pub ttl: Option<u64>,
    pub expires_at: Option<SystemTime>,
    pub source: String,
}

pub struct State {
    pub blocked: HashMap<String, BlockEntry>,
    pub totals: HashMap<String, u64>,
    pub dirty: bool,
}

fn new_totals() -> HashMap<String, u64> {
    let mut m = HashMap::new();
    for s in KNOWN_SOURCES {
        m.insert(s.to_string(), 0);
    }
    m
}

#[derive(Clone)]
struct DaemonCtx {
    op_lock: Arc<Mutex<()>>,
    state: Arc<Mutex<State>>,
    agg_snapshot: Arc<RwLock<metrics::FirewalldAggregateSnapshot>>,
    backend: Arc<dyn backend::FirewallBackend + Send + Sync>,
    allowed_gid: Option<u32>,
    allowed_uid: Option<u32>,
    protected_ips: Arc<Vec<IpAddr>>,
    db_path: Option<PathBuf>,
    started_at: SystemTime,
}

fn build_aggregate_snapshot(
    state: &State,
    backend_name: &str,
    started_at: SystemTime,
    now: SystemTime,
) -> metrics::FirewalldAggregateSnapshot {
    let uptime_secs = now
        .duration_since(started_at)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    metrics::FirewalldAggregateSnapshot {
        available: true,
        backend: backend_name.to_string(),
        uptime_secs,
        active_bans: state.blocked.len() as u64,
        total_bot_challenge: state.totals.get("bot-challenge").copied().unwrap_or(0),
        total_brute_force: state.totals.get("brute-force").copied().unwrap_or(0),
        total_rate_limit: state.totals.get("rate-limit").copied().unwrap_or(0),
        total_manual: state.totals.get("manual").copied().unwrap_or(0),
    }
}

fn publish_aggregate_snapshot(
    agg: &Arc<RwLock<metrics::FirewalldAggregateSnapshot>>,
    snap: metrics::FirewalldAggregateSnapshot,
) {
    match agg.write() {
        Ok(mut g) => *g = snap,
        Err(poisoned) => *poisoned.into_inner() = snap,
    }
}

fn build_aggregate_json(ctx: &DaemonCtx, now: SystemTime) -> String {
    let snap = {
        let st = lock_state(&ctx.state);
        build_aggregate_snapshot(&st, ctx.backend.name(), ctx.started_at, now)
    };
    publish_aggregate_snapshot(&ctx.agg_snapshot, snap.clone());
    format!(
        "{{\"backend\":\"{}\",\"uptime_secs\":{},\"active_count\":{},\"totals\":{{\"bot-challenge\":{},\"brute-force\":{},\"manual\":{},\"rate-limit\":{}}}}}\n",
        json_escape(&snap.backend),
        snap.uptime_secs,
        snap.active_bans,
        snap.total_bot_challenge,
        snap.total_brute_force,
        snap.total_manual,
        snap.total_rate_limit
    )
}

struct ConnSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn lock_state(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
    match state.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            eprintln!("warn: recovering poisoned state mutex");
            poisoned.into_inner()
        }
    }
}

fn lock_op(op_lock: &Arc<Mutex<()>>) -> MutexGuard<'_, ()> {
    match op_lock.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Validate that a string is a legitimate IP address (prevents command injection).
fn parse_valid_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) using octet inspection for EL8/Ubuntu 22.04 MSRV.
fn ipv4_mapped(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = v6.octets();
    if o[..10] == [0; 10] && o[10] == 0xff && o[11] == 0xff {
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}

/// Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to native IPv4 so kernel rules
/// always target the IPv4 set/chain (`blocked4` / `iptables`) instead of silently
/// missing IPv4 packets in `blocked6` / `ip6tables`.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match ipv4_mapped(v6) {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Refuse to block loopback, unspecified, link-local, multicast, or operator-protected IPs.
fn is_protected_ip(ip: IpAddr, extra_protected: &[IpAddr]) -> bool {
    let canonical = canonical_ip(ip);

    if extra_protected
        .iter()
        .any(|&p| p == ip || p == canonical || canonical_ip(p) == canonical)
    {
        return true;
    }

    match canonical {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4 == Ipv4Addr::new(0, 0, 0, 0)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || v6 == Ipv6Addr::LOCALHOST
        }
    }
}

fn load_protected_ips() -> Vec<IpAddr> {
    let raw = match std::env::var("LITEHTTPD_FW_PROTECTED_IPS") {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    raw.split([',', ' ', '\t'])
        .filter_map(|tok| tok.trim().parse::<IpAddr>().ok())
        .collect()
}

/// Parse optional TTL field. Returns:
/// - Ok(None) if omitted (`b,<ip>` -> permanent block) or explicit `"perm"` (`b,<ip>,perm,<src>`)
/// - Ok(Some(secs)) if in 1..=MAX_TTL_SECS
/// - Err(...) if empty (`b,<ip>,`), malformed, 0, or > MAX_TTL_SECS
fn parse_ttl(field: Option<&str>) -> Result<Option<u64>, &'static str> {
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

fn is_known_source(s: &str) -> bool {
    KNOWN_SOURCES.contains(&s)
}

/// Resolve the gid the socket should be group-owned by. Numeric
/// LITEHTTPD_FW_SOCK_GID wins; otherwise look up comma-separated
/// LITEHTTPD_FW_SOCK_GROUP (default "nogroup,nobody") in /etc/group.
fn sock_group_gid() -> Option<u32> {
    if let Ok(g) = std::env::var("LITEHTTPD_FW_SOCK_GID") {
        let trimmed = g.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<u32>() {
                Ok(gid) => return Some(gid),
                Err(_) => {
                    eprintln!(
                        "warn: invalid LITEHTTPD_FW_SOCK_GID='{}', falling back to group lookup",
                        trimmed
                    );
                }
            }
        }
    }
    let content = std::fs::read_to_string("/etc/group").ok()?;
    let groups: Vec<String> = match std::env::var("LITEHTTPD_FW_SOCK_GROUP") {
        Ok(g) if !g.trim().is_empty() => g
            .split([',', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec!["nogroup".to_string(), "nobody".to_string()],
    };
    for want in &groups {
        for line in content.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 3 && cols[0] == want {
                if let Ok(gid) = cols[2].parse::<u32>() {
                    return Some(gid);
                }
            }
        }
    }
    None
}

fn allowed_peer_uid() -> Option<u32> {
    std::env::var("LITEHTTPD_FW_ALLOWED_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
}

/// Ensure the socket parent directory is owned by the daemon's euid (root in
/// production), is not a symlink, and is not group/world writable. Refuses to
/// proceed if an untrusted user can tamper with directory entries (prevents
/// nobody -> root symlink/TOCTOU privilege escalation).
#[cfg(unix)]
fn prepare_secure_sock_dir(dir: &Path, sock_gid: Option<u32>) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let euid = sys::current_euid();

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink socket directory: {}",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "socket parent is not a directory: {}",
                    dir.display()
                ));
            }
            if meta.uid() != euid {
                return Err(format!(
                    "unsafe socket directory owner (uid={}, expected {}): {}",
                    meta.uid(),
                    euid,
                    dir.display()
                ));
            }
            let mode = meta.mode() & 0o777;
            if (mode & 0o027) != 0 {
                return Err(format!(
                    "unsafe socket directory mode {:04o} (must not allow group write or other access): {}",
                    mode,
                    dir.display()
                ));
            }
            if euid == 0 {
                if let Some(gid) = sock_gid {
                    if meta.gid() != gid {
                        sys::lchown_path(dir, Some(0), Some(gid)).map_err(|e| {
                            format!("cannot chgrp socket directory {}: {}", dir.display(), e)
                        })?;
                    }
                    if mode != 0o750 {
                        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
                            .map_err(|e| {
                                format!("cannot chmod socket directory {}: {}", dir.display(), e)
                            })?;
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!("cannot create parent dir {}: {}", parent.display(), err)
                    })?;
                }
            }
            let target_mode = if euid == 0 { 0o750 } else { 0o700 };
            std::fs::DirBuilder::new()
                .mode(target_mode)
                .create(dir)
                .map_err(|err| format!("cannot create socket dir {}: {}", dir.display(), err))?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|err| format!("cannot stat socket dir {}: {}", dir.display(), err))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "created socket parent is not a real directory: {}",
                    dir.display()
                ));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(target_mode))
                .map_err(|err| format!("cannot chmod socket dir {}: {}", dir.display(), err))?;
            if euid == 0 {
                if let Some(gid) = sock_gid {
                    sys::lchown_path(dir, Some(0), Some(gid)).map_err(|err| {
                        format!("cannot chgrp socket dir {}: {}", dir.display(), err)
                    })?;
                }
            }
        }
        Err(e) => {
            return Err(format!("cannot stat socket dir {}: {}", dir.display(), e));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn bind_secure_socket(sock_path: &Path, sock_gid: Option<u32>) -> Result<UnixListener, String> {
    if let Some(dir) = sock_path.parent() {
        if !dir.as_os_str().is_empty() {
            prepare_secure_sock_dir(dir, sock_gid)?;
        }
    }

    // Remove a stale socket entry safely (symlink_metadata does not follow symlinks).
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.is_dir() {
            return Err(format!(
                "refusing to remove directory at socket path: {}",
                sock_path.display()
            ));
        }
        std::fs::remove_file(sock_path)
            .map_err(|e| format!("cannot remove stale {}: {}", sock_path.display(), e))?;
    }

    // Parent directory is already verified root-owned (or euid-owned) with
    // mode <= 0750 (no group write, no other access), so non-privileged users
    // cannot traverse or tamper with entries. Set 0660 first while root:root,
    // then lchown to worker group to grant worker connect permission atomically.
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("cannot bind {}: {}", sock_path.display(), e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| format!("cannot chmod {}: {}", sock_path.display(), e))?;
    }

    if sys::current_euid() == 0 {
        if let Some(gid) = sock_gid {
            if let Err(e) = sys::lchown_path(sock_path, Some(0), Some(gid)) {
                eprintln!("warn: cannot chgrp socket to gid {}: {}", gid, e);
            }
        } else {
            eprintln!(
                "warn: LITEHTTPD_FW_SOCK_GROUP not found; socket stays root-owned \
                 (set LITEHTTPD_FW_SOCK_GID if the web worker cannot connect)"
            );
        }
    }

    Ok(listener)
}

#[cfg(target_os = "linux")]
fn peer_in_supplementary_group(pid: i32, expected_uid: u32, want_gid: u32) -> bool {
    if pid <= 0 {
        return false;
    }
    let path = format!("/proc/{}/status", pid);
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut uid_matches = false;
    let mut in_group = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // /proc/<pid>/status Uid: real effective saved fs — guard against PID reuse
            uid_matches = rest
                .split_whitespace()
                .take(2)
                .filter_map(|tok| tok.parse::<u32>().ok())
                .any(|u| u == expected_uid);
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            in_group = rest
                .split_whitespace()
                .filter_map(|tok| tok.parse::<u32>().ok())
                .any(|g| g == want_gid);
        }
    }
    uid_matches && in_group
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerAuth {
    allowed: bool,
    is_admin: bool,
}

#[cfg(unix)]
fn classify_peer_cred<F>(
    cred: sys::PeerCred,
    euid: u32,
    allowed_uid: Option<u32>,
    allowed_gid: Option<u32>,
    supp_check: F,
) -> PeerAuth
where
    F: FnOnce(i32, u32, u32) -> bool,
{
    if cred.uid == 0 || cred.uid == euid {
        return PeerAuth {
            allowed: true,
            is_admin: true,
        };
    }
    if let Some(uid) = allowed_uid {
        if cred.uid == uid {
            return PeerAuth {
                allowed: true,
                is_admin: false,
            };
        }
    }
    if let Some(gid) = allowed_gid {
        if cred.gid == gid || supp_check(cred.pid, cred.uid, gid) {
            return PeerAuth {
                allowed: true,
                is_admin: false,
            };
        }
    }
    PeerAuth {
        allowed: false,
        is_admin: false,
    }
}

#[cfg(all(unix, test))]
fn is_peer_cred_authorized<F>(
    cred: sys::PeerCred,
    euid: u32,
    allowed_uid: Option<u32>,
    allowed_gid: Option<u32>,
    supp_check: F,
) -> bool
where
    F: FnOnce(i32, u32, u32) -> bool,
{
    classify_peer_cred(cred, euid, allowed_uid, allowed_gid, supp_check).allowed
}

#[cfg(target_os = "linux")]
fn peer_auth(stream: &UnixStream, ctx: &DaemonCtx) -> PeerAuth {
    let cred = match sys::peer_cred(stream) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("warn: SO_PEERCRED failed: {}", e);
            return PeerAuth {
                allowed: false,
                is_admin: false,
            };
        }
    };
    let euid = sys::current_euid();
    let auth = classify_peer_cred(
        cred,
        euid,
        ctx.allowed_uid,
        ctx.allowed_gid,
        peer_in_supplementary_group,
    );
    if !auth.allowed {
        eprintln!(
            "warn: rejected unauthorized UDS peer pid={} uid={} gid={}",
            cred.pid, cred.uid, cred.gid
        );
    }
    auth
}

#[cfg(not(target_os = "linux"))]
fn peer_auth(_stream: &UnixStream, _ctx: &DaemonCtx) -> PeerAuth {
    PeerAuth {
        allowed: true,
        is_admin: true,
    }
}

pub type PersistEntry = persist::PersistRecord;

fn snapshot_entries(state: &State) -> Vec<PersistEntry> {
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

/// Restore non-expired persisted entries and apply them with their remaining TTL.
fn restore_entries(
    saved: Vec<PersistEntry>,
    now: SystemTime,
    backend: &dyn backend::FirewallBackend,
    protected_ips: &[IpAddr],
) -> (HashMap<String, BlockEntry>, bool) {
    let mut restored = HashMap::new();
    let mut dirty = false;

    for (ip, ts, ttl, raw_source) in saved {
        let parsed_ip = match parse_valid_ip(&ip) {
            Some(addr) if !is_protected_ip(addr, protected_ips) => addr,
            _ => {
                dirty = true;
                continue;
            }
        };
        let canonical_ip = canonical_ip(parsed_ip).to_string();
        if canonical_ip != ip {
            dirty = true;
        }
        let source = persist::normalize_source(Some(raw_source.as_str())).to_string();

        let blocked_at = match UNIX_EPOCH.checked_add(Duration::from_secs(ts)) {
            Some(t) => t,
            None => {
                dirty = true;
                continue;
            }
        };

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
                        // Already expired while daemon was down; drop it.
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

        if let Err(e) = backend.block(&canonical_ip, remaining_ttl) {
            eprintln!("restored block {} failed: {}", canonical_ip, e);
            dirty = true;
            continue;
        }
        eprintln!("restored block: {} (source={})", canonical_ip, source);
        restored.insert(
            canonical_ip.clone(),
            BlockEntry {
                ip: canonical_ip,
                blocked_at,
                ttl: valid_ttl,
                expires_at,
                source,
            },
        );
    }

    (restored, dirty)
}

/// Sweep expired entries from `state` at timestamp `now`, serialized under
/// `op_lock` with `b`/`u` mutations so an expiring entry can never unblock a
/// concurrently re-blocked IP. Failed unblocks remain in `state` to be retried.
fn sweep_expired(
    op_lock: &Arc<Mutex<()>>,
    state: &Arc<Mutex<State>>,
    backend: &dyn backend::FirewallBackend,
    now: SystemTime,
) -> (Vec<String>, Option<Vec<PersistEntry>>) {
    let _op_guard = lock_op(op_lock);
    let candidates: Vec<String> = {
        let guard = lock_state(state);
        guard
            .blocked
            .iter()
            .filter(|(_, e)| matches!(e.expires_at, Some(t) if t <= now))
            .map(|(ip, _)| ip.clone())
            .collect()
    };

    let mut unblocked = Vec::new();
    for ip in candidates {
        match backend.unblock(&ip) {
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

    (unblocked, to_save)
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
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn build_status_json(ctx: &DaemonCtx, now: SystemTime) -> String {
    let st = lock_state(&ctx.state);
    let uptime_secs = now
        .duration_since(ctx.started_at)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut entries: Vec<&BlockEntry> = st.blocked.values().collect();
    entries.sort_by(|a, b| a.ip.cmp(&b.ip));

    let mut out = String::new();
    out.push_str(&format!(
        "{{\"backend\":\"{}\",\"uptime_secs\":{},\"active_count\":{},\"totals\":{{",
        json_escape(ctx.backend.name()),
        uptime_secs,
        entries.len()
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

fn render_status_table(json_line: &str) -> Result<String, String> {
    let trimmed = json_line.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(format!("unexpected status payload: {}", trimmed));
    }
    let backend = extract_json_str(trimmed, "backend").unwrap_or("unknown");
    let uptime = extract_json_val(trimmed, "uptime_secs").unwrap_or("0");
    let active = extract_json_val(trimmed, "active_count").unwrap_or("0");

    let totals_slice = trimmed
        .find("\"totals\":{")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"totals\":{".len()..];
            sub.find('}').map(|end| &sub[..end])
        })
        .unwrap_or("");
    let bf = extract_json_val(totals_slice, "brute-force").unwrap_or("0");
    let rl = extract_json_val(totals_slice, "rate-limit").unwrap_or("0");
    let bc = extract_json_val(totals_slice, "bot-challenge").unwrap_or("0");
    let man = extract_json_val(totals_slice, "manual").unwrap_or("0");

    let mut out = String::new();
    out.push_str("LiteHTTPD Firewalld Status\n");
    out.push_str(&format!("  Backend:      {}\n", backend));
    out.push_str(&format!("  Uptime:       {}s\n", uptime));
    out.push_str(&format!("  Active bans:  {}\n", active));
    out.push_str(&format!(
        "  Totals:       brute-force={}  rate-limit={}  bot-challenge={}  manual={}\n",
        bf, rl, bc, man
    ));

    let entries_slice = trimmed
        .find("\"entries\":[")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"entries\":[".len()..];
            sub.rfind(']').map(|end| &sub[..end])
        })
        .unwrap_or("");

    if entries_slice.trim().is_empty() {
        out.push_str("\nNo active bans.\n");
        return Ok(out);
    }

    out.push_str(&format!(
        "\n{:<39} {:<15} {:<10} {:<11} {}\n",
        "IP", "SOURCE", "TTL", "REMAINING", "BLOCKED_AT"
    ));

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
        let blocked_at = extract_json_val(obj, "blocked_at").unwrap_or("0");
        let ttl = match extract_json_val(obj, "ttl") {
            Some("null") | None => "perm".to_string(),
            Some(v) => format!("{}s", v),
        };
        let rem = match extract_json_val(obj, "remaining_secs") {
            Some("null") | None => "-".to_string(),
            Some(v) => format!("{}s", v),
        };
        out.push_str(&format!(
            "{:<39} {:<15} {:<10} {:<11} {}\n",
            ip, src, ttl, rem, blocked_at
        ));
        cursor = &rest[close + 1..];
    }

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

fn query_status_json(sock_path: &Path) -> Result<String, String> {
    query_uds_line(sock_path, b"sj\n")
}

fn parse_aggregate_from_json(json_line: &str) -> Option<metrics::FirewalldAggregateSnapshot> {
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
    let totals_slice = trimmed
        .find("\"totals\":{")
        .and_then(|pos| {
            let sub = &trimmed[pos + "\"totals\":{".len()..];
            sub.find('}').map(|end| &sub[..end])
        })
        .unwrap_or("");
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
    Some(metrics::FirewalldAggregateSnapshot {
        available: true,
        backend,
        uptime_secs,
        active_bans,
        total_bot_challenge,
        total_brute_force,
        total_rate_limit,
        total_manual,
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

fn print_usage() {
    eprintln!(
        "litehttpd-firewalld {}\n\nUsage:\n  litehttpd-firewalld                                         Run firewall daemon\n  litehttpd-firewalld status [OPTIONS]                        Query active bans and source totals\n  litehttpd-firewalld metrics [OPTIONS]                       Read OLS SHM & firewalld aggregate metrics\n  litehttpd-firewalld ban <IP> [TTL] [OPTIONS]                Block a single IPv4/IPv6 address\n  litehttpd-firewalld unban <IP> [OPTIONS]                    Unblock a single IPv4/IPv6 address (admin only)\n  litehttpd-firewalld flush (--source <SRC> | --all --yes)    Flush bans by source or all (admin only)\n\nStatus options:\n  --json                  Emit raw JSON status from daemon (UDS 'sj' command)\n  --sock <PATH>           Override Unix domain socket path (default: $LITEHTTPD_FW_SOCK or {})\n\nMetrics options:\n  --prometheus            Emit Prometheus text format (default)\n  --json                  Emit JSON metrics (no IP lists)\n  --metrics-shm <PATH>    Override OLS SHM metrics path (default: $LITEHTTPD_METRICS_PATH or {})\n  --sock <PATH>           Override Unix domain socket path\n\nBan / Unban / Flush options:\n  --source <SRC>          Source tag: bot-challenge, brute-force, manual, rate-limit\n  --ttl <SECS>            Optional ban duration in seconds (1..={}, omit for permanent)\n  --all                   Flush all active bans (requires --yes)\n  --yes                   Confirm destructive 'flush --all'\n  --sock <PATH>           Override Unix domain socket path\n\nGeneral options:\n  -V, --version           Print version\n  -h, --help              Show this help message",
        VERSION, DEFAULT_SOCK_PATH, metrics::DEFAULT_METRICS_SHM_PATH, MAX_TTL_SECS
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
        ip.ok_or_else(|| CliParseError::Error("ban requires an IP address".to_string()))?;
    let parsed_ip = parse_valid_ip(&raw_ip)
        .ok_or_else(|| CliParseError::Error(format!("invalid IP address '{}'", raw_ip)))?;
    Ok(BanCliArgs {
        ip: canonical_ip(parsed_ip).to_string(),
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

fn run_ban_cli(args: &[String]) -> i32 {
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
        ip.ok_or_else(|| CliParseError::Error("unban requires an IP address".to_string()))?;
    let parsed_ip = parse_valid_ip(&raw_ip)
        .ok_or_else(|| CliParseError::Error(format!("invalid IP address '{}'", raw_ip)))?;
    Ok(UnbanCliArgs {
        ip: canonical_ip(parsed_ip).to_string(),
        sock_override,
    })
}

fn run_unban_cli(args: &[String]) -> i32 {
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

fn run_flush_cli(args: &[String]) -> i32 {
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

fn run_metrics_cli(args: &[String]) -> i32 {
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

fn run_status_cli(args: &[String]) -> i32 {
    let mut json_mode = false;
    let mut sock_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other => {
                eprintln!("error: unknown status option '{}'", other);
                print_usage();
                return 1;
            }
        }
        i += 1;
    }

    let sock_path_str = sock_override.unwrap_or_else(|| {
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string())
    });
    match query_status_json(Path::new(&sock_path_str)) {
        Ok(line) => {
            if json_mode {
                print!("{}", line);
                0
            } else {
                match render_status_table(&line) {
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "status" => std::process::exit(run_status_cli(&args[1..])),
            "metrics" => std::process::exit(run_metrics_cli(&args[1..])),
            "ban" => std::process::exit(run_ban_cli(&args[1..])),
            "unban" => std::process::exit(run_unban_cli(&args[1..])),
            "flush" => std::process::exit(run_flush_cli(&args[1..])),
            "-V" | "--version" => {
                println!("litehttpd-firewalld {}", VERSION);
                return;
            }
            "-h" | "--help" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("error: unknown subcommand '{}'", other);
                print_usage();
                std::process::exit(1);
            }
        }
    }

    let sock_path_str =
        std::env::var("LITEHTTPD_FW_SOCK").unwrap_or_else(|_| DEFAULT_SOCK_PATH.to_string());
    let sock_path = Path::new(&sock_path_str);
    let sock_gid = sock_group_gid();
    let allowed_uid = allowed_peer_uid();
    let protected_ips = Arc::new(load_protected_ips());

    // Validate opt-in loopback metrics HTTP config BEFORE binding UDS so
    // invalid/non-loopback values fail closed immediately at startup.
    let metrics_listen_addr = match std::env::var("LITEHTTPD_METRICS_LISTEN") {
        Ok(raw) if !raw.trim().is_empty() => match metrics::parse_loopback_listen_addr(&raw) {
            Ok(addr) => Some(addr),
            Err(e) => {
                eprintln!("fatal: {}", e);
                std::process::exit(1);
            }
        },
        _ => None,
    };

    let listener = match bind_secure_socket(sock_path, sock_gid) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fatal: {}", e);
            std::process::exit(1);
        }
    };

    let fw_backend: Arc<dyn backend::FirewallBackend + Send + Sync> = Arc::from(backend::detect());
    eprintln!(
        "litehttpd-firewalld listening on {} (backend: {})",
        sock_path.display(),
        fw_backend.name()
    );

    let now = SystemTime::now();
    let (restored, restored_dirty) =
        restore_entries(persist::load(), now, fw_backend.as_ref(), &protected_ips);
    let mut initial_totals = new_totals();
    for entry in restored.values() {
        *initial_totals.entry(entry.source.clone()).or_insert(0) += 1;
    }

    let op_lock = Arc::new(Mutex::new(()));
    let initial_state = State {
        blocked: restored,
        totals: initial_totals,
        dirty: restored_dirty,
    };
    let initial_agg = build_aggregate_snapshot(&initial_state, fw_backend.name(), now, now);
    let state = Arc::new(Mutex::new(initial_state));
    let agg_snapshot = Arc::new(RwLock::new(initial_agg));
    let ctx = DaemonCtx {
        op_lock: op_lock.clone(),
        state: state.clone(),
        agg_snapshot: agg_snapshot.clone(),
        backend: fw_backend.clone(),
        allowed_gid: sock_gid,
        allowed_uid,
        protected_ips,
        db_path: Some(persist::db_path()),
        started_at: now,
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let active_conns = Arc::new(AtomicUsize::new(0));

    let http_handle = match metrics_listen_addr {
        Some(listen_addr) => {
            let shm_path = metrics::ShmReader::default_path();
            match metrics::spawn_http_exporter(
                listen_addr,
                shm_path.clone(),
                agg_snapshot.clone(),
                shutdown.clone(),
            ) {
                Ok((bound, h)) => {
                    eprintln!(
                        "litehttpd-firewalld metrics HTTP listening on http://{}/metrics (shm: {})",
                        bound,
                        shm_path.display()
                    );
                    Some(h)
                }
                Err(e) => {
                    eprintln!("fatal: {}", e);
                    std::process::exit(1);
                }
            }
        }
        None => None,
    };

    #[cfg(unix)]
    sys::install_shutdown_signals();

    // Debounced persistence + TTL cleanup + 2s aggregate snapshot refresh
    let sweep_handle = {
        let op = op_lock.clone();
        let st = state.clone();
        let agg = agg_snapshot.clone();
        let be = fw_backend.clone();
        let sd = shutdown.clone();
        let started = now;
        std::thread::spawn(move || loop {
            for _ in 0..10 {
                if sd.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            if sd.load(Ordering::SeqCst) {
                return;
            }
            let tick_now = SystemTime::now();
            let (expired, to_save) = sweep_expired(&op, &st, be.as_ref(), tick_now);
            for ip in expired {
                eprintln!("expired: {}", ip);
            }
            let snap = {
                let guard = lock_state(&st);
                build_aggregate_snapshot(&guard, be.name(), started, tick_now)
            };
            publish_aggregate_snapshot(&agg, snap);
            if let Some(entries) = to_save {
                if !persist::save(&entries) {
                    lock_state(&st).dirty = true;
                }
            }
        })
    };

    let _ = listener.set_nonblocking(true);
    loop {
        #[cfg(unix)]
        if sys::shutdown_requested() {
            eprintln!("litehttpd-firewalld shutting down gracefully, flushing state...");
            break;
        }
        match listener.accept() {
            Ok((mut s, _)) => {
                let _ = s.set_nonblocking(false);
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                    let _ = s.write_all(b"err busy\n");
                    continue;
                }
                let slot = ConnSlot {
                    active: active_conns.clone(),
                };
                let c = ctx.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    handle_conn(s, &c);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("accept error: {}", e);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    shutdown.store(true, Ordering::SeqCst);
    let _ = sweep_handle.join();
    if let Some(h) = http_handle {
        let _ = h.join();
    }
    let (_expired, to_save) =
        sweep_expired(&op_lock, &state, fw_backend.as_ref(), SystemTime::now());
    if let Some(entries) = to_save {
        let _ = persist::save(&entries);
    }
}

/// Read a single newline-delimited command bounded by `MAX_LINE_BYTES` so a
/// fragmented UDS stream never splits `b,ip,ttl\n` across two commands, an
/// unterminated EOF frame is never executed as a truncated command, and an
/// abusive peer cannot force unbounded memory allocation.
fn read_bounded_line<R: BufRead>(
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

fn handle_conn(stream: UnixStream, ctx: &DaemonCtx) {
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
fn process_command(cmd: &str, ctx: &DaemonCtx) -> String {
    process_command_with_auth(cmd, ctx, true)
}

enum FlushTarget<'a> {
    All,
    Source(&'a str),
}

fn process_command_with_auth(cmd: &str, ctx: &DaemonCtx, is_admin: bool) -> String {
    let parts: Vec<&str> = cmd.split(',').collect();
    match parts[0] {
        "b" if parts.len() >= 2 => {
            let ip_str = parts[1].trim();
            let parsed_ip = match parse_valid_ip(ip_str) {
                Some(addr) => addr,
                None => return format!("err b {}: invalid IP address\n", ip_str),
            };
            if is_protected_ip(parsed_ip, &ctx.protected_ips) {
                return format!("err b {}: protected IP address\n", ip_str);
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

            let canonical = canonical_ip(parsed_ip).to_string();

            // Serialize kernel mutation + state update against concurrent b/u/f/sweep.
            let _op_guard = lock_op(&ctx.op_lock);
            let result = ctx.backend.block(&canonical, ttl);
            if let Err(e) = result {
                // Re-block delete-then-add may have cleared an old kernel rule;
                // drop any stale tracked entry so state stays truthful.
                let mut st = lock_state(&ctx.state);
                if st.blocked.remove(&canonical).is_some() {
                    st.dirty = true;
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
            let parsed_ip = match parse_valid_ip(ip_str) {
                Some(addr) => addr,
                None => return format!("err u {}: invalid IP address\n", ip_str),
            };
            if is_protected_ip(parsed_ip, &ctx.protected_ips) {
                return format!("err u {}: protected IP address\n", ip_str);
            }
            let canonical = canonical_ip(parsed_ip).to_string();
            let _op_guard = lock_op(&ctx.op_lock);
            match ctx.backend.unblock(&canonical) {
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
            let mut candidates: Vec<String> = {
                let st = lock_state(&ctx.state);
                st.blocked
                    .iter()
                    .filter(|(_, entry)| match target {
                        FlushTarget::All => true,
                        FlushTarget::Source(src) => entry.source == src,
                    })
                    .map(|(ip, _)| ip.clone())
                    .collect()
            };
            candidates.sort();

            let mut unblocked = Vec::new();
            let mut failed: usize = 0;
            for ip in candidates {
                match ctx.backend.unblock(&ip) {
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
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct MockBackend {
        calls: Mutex<Vec<(String, Option<u64>)>>,
    }

    impl MockBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl backend::FirewallBackend for MockBackend {
        fn block(&self, ip: &str, ttl_secs: Option<u64>) -> Result<(), String> {
            self.calls
                .lock()
                .unwrap()
                .push((format!("b:{}", ip), ttl_secs));
            Ok(())
        }
        fn unblock(&self, ip: &str) -> Result<(), String> {
            self.calls.lock().unwrap().push((format!("u:{}", ip), None));
            Ok(())
        }
        fn name(&self) -> &str {
            "mock"
        }
    }

    fn make_test_ctx(be: Arc<MockBackend>) -> DaemonCtx {
        DaemonCtx {
            op_lock: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(State {
                blocked: HashMap::new(),
                totals: new_totals(),
                dirty: false,
            })),
            agg_snapshot: Arc::new(RwLock::new(metrics::FirewalldAggregateSnapshot::default())),
            backend: be,
            allowed_gid: None,
            allowed_uid: None,
            protected_ips: Arc::new(vec!["198.51.100.1".parse().unwrap()]),
            db_path: None,
            started_at: SystemTime::now(),
        }
    }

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
        let (restored, dirty) = restore_entries(saved, now, be.as_ref(), &[]);
        assert!(dirty);
        assert_eq!(restored.len(), 1);
        assert!(restored.contains_key("203.0.113.2"));
        assert_eq!(restored["203.0.113.2"].source, "rate-limit");
        let calls = be.calls.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            &[("b:203.0.113.2".to_string(), Some(200))]
        );
    }

    #[test]
    fn prepare_secure_sock_dir_rejects_group_writable_and_symlink() {
        let base = std::env::temp_dir().join(format!("litehttpd-fwdir-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let unsafe_dir = base.join("unsafe");
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(prepare_secure_sock_dir(&unsafe_dir, None).is_err());

        let safe_dir = base.join("safe");
        std::fs::create_dir(&safe_dir).unwrap();
        std::fs::set_permissions(&safe_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(prepare_secure_sock_dir(&safe_dir, None).is_ok());

        let link_dir = base.join("link");
        std::os::unix::fs::symlink(&safe_dir, &link_dir).unwrap();
        assert!(prepare_secure_sock_dir(&link_dir, None).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fragmented_uds_command_preserves_ttl_and_rejects_oversize_line() {
        let base = std::env::temp_dir().join(format!("litehttpd-fw-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = base.join("firewall.sock");

        let listener = bind_secure_socket(&sock, None).expect("bind should succeed");
        let mode = std::fs::symlink_metadata(&sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660);

        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());

        let srv_ctx = ctx.clone();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let s = stream.unwrap();
                handle_conn(s, &srv_ctx);
            }
        });

        // 1. Send a fragmented command byte-by-byte: TTL must NOT be dropped.
        {
            let mut client = UnixStream::connect(&sock).unwrap();
            client.write_all(b"b,203.0.113.55").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            client.write_all(b",120\n").unwrap();
            let mut resp = [0u8; 64];
            let n = client.read(&mut resp).unwrap();
            assert_eq!(&resp[..n], b"ok b 203.0.113.55\n");
        }
        {
            let calls = be.calls.lock().unwrap();
            assert_eq!(
                calls.as_slice(),
                &[("b:203.0.113.55".to_string(), Some(120))]
            );
        }

        // 2. Oversized line without newline must be rejected.
        {
            let mut client = UnixStream::connect(&sock).unwrap();
            let junk = vec![b'a'; MAX_LINE_BYTES + 64];
            let _ = client.write_all(&junk);
            let mut resp = [0u8; 64];
            let n = client.read(&mut resp).unwrap();
            assert_eq!(&resp[..n], b"err line too long\n");
        }

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    struct FailingBackend;

    impl backend::FirewallBackend for FailingBackend {
        fn block(&self, _ip: &str, _ttl_secs: Option<u64>) -> Result<(), String> {
            Err("simulated nft failure".to_string())
        }
        fn unblock(&self, _ip: &str) -> Result<(), String> {
            Err("simulated unblock failure".to_string())
        }
        fn name(&self) -> &str {
            "failing"
        }
    }

    #[test]
    fn valid_ip_rejects_command_injection_and_malformed_inputs() {
        assert!(parse_valid_ip("203.0.113.10").is_some());
        assert!(parse_valid_ip("2001:db8::42").is_some());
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
                parse_valid_ip(bad).is_none(),
                "expected invalid IP rejection for {:?}",
                bad
            );
        }
    }

    #[test]
    fn protected_ip_rejects_multicast_broadcast_and_v4_mapped_extra() {
        let extra: Vec<IpAddr> = vec!["198.51.100.7".parse().unwrap()];
        for ip_str in [
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
            "::ffff:198.51.100.7",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                is_protected_ip(ip, &extra),
                "expected protected for {}",
                ip_str
            );
        }
        assert!(!is_protected_ip("203.0.113.42".parse().unwrap(), &extra));
        assert!(!is_protected_ip("2001:db8::99".parse().unwrap(), &extra));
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
            protected_ips: Arc::new(Vec::new()),
            db_path: None,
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

        // restore_entries does not insert when backend.block fails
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
        );
        assert!(dirty);
        assert!(restored.is_empty());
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
        let (restored, dirty) = restore_entries(saved, now, be.as_ref(), &[]);
        assert!(dirty);
        assert_eq!(restored.len(), 1);
        assert!(restored["203.0.113.8"].expires_at.is_none());
        assert_eq!(
            be.calls.lock().unwrap().as_slice(),
            &[("b:203.0.113.8".to_string(), None)]
        );
    }

    #[test]
    fn prepare_secure_sock_dir_creates_missing_and_rejects_world_accessible_or_file() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fwdir-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Creates a missing leaf directory with safe permissions
        let created = base.join("newdir");
        assert!(prepare_secure_sock_dir(&created, None).is_ok());
        let mode = std::fs::symlink_metadata(&created)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode & 0o027, 0);

        // Rejects world-readable (0755) directory
        let world_dir = base.join("world");
        std::fs::create_dir(&world_dir).unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_secure_sock_dir(&world_dir, None).is_err());

        // Rejects non-directory file at parent path
        let reg = base.join("notadir");
        std::fs::write(&reg, b"x").unwrap();
        assert!(prepare_secure_sock_dir(&reg, None).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bind_secure_socket_refuses_directory_and_handles_coalesced_pipeline() {
        let base = std::env::temp_dir().join(format!("litehttpd-fw-pipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Directory at socket path must be refused
        let dir_as_sock = base.join("dirsock");
        std::fs::create_dir(&dir_as_sock).unwrap();
        assert!(bind_secure_socket(&dir_as_sock, None).is_err());

        // Stale regular file at socket path is safely replaced
        let sock = base.join("firewall.sock");
        std::fs::write(&sock, b"stale").unwrap();
        let listener = bind_secure_socket(&sock, None).expect("bind should replace stale file");

        let be = MockBackend::new();
        let ctx = make_test_ctx(be.clone());
        let srv_ctx = ctx.clone();
        let server = std::thread::spawn(move || {
            if let Some(Ok(s)) = listener.incoming().next() {
                handle_conn(s, &srv_ctx);
            }
        });

        // Write 4 coalesced commands in a single write_all (sticky packet test)
        let mut client = UnixStream::connect(&sock).unwrap();
        client
            .write_all(b"b,203.0.113.60,60\nb,2001:db8::60,120\nu,203.0.113.60\nq\n")
            .unwrap();
        let mut out = String::new();
        client.read_to_string(&mut out).unwrap();
        assert_eq!(
            out,
            "ok b 203.0.113.60\nok b 2001:db8::60\nok u 203.0.113.60\nok q\n"
        );

        server.join().unwrap();
        let calls = be.calls.lock().unwrap();
        assert_eq!(
            calls.as_slice(),
            &[
                ("b:203.0.113.60".to_string(), Some(60)),
                ("b:2001:db8::60".to_string(), Some(120)),
                ("u:203.0.113.60".to_string(), None),
            ]
        );
        let _ = std::fs::remove_dir_all(&base);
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

    #[cfg(unix)]
    #[test]
    fn peer_cred_authorization_enforces_uid_gid_and_supplementary_groups() {
        let root_cred = sys::PeerCred {
            pid: 10,
            uid: 0,
            gid: 0,
        };
        assert!(is_peer_cred_authorized(
            root_cred,
            1000,
            None,
            None,
            |_, _, _| false
        ));

        let same_euid = sys::PeerCred {
            pid: 11,
            uid: 1000,
            gid: 1000,
        };
        assert!(is_peer_cred_authorized(
            same_euid,
            1000,
            None,
            None,
            |_, _, _| false
        ));

        let worker_uid = sys::PeerCred {
            pid: 12,
            uid: 65534,
            gid: 99,
        };
        assert!(is_peer_cred_authorized(
            worker_uid,
            0,
            Some(65534),
            None,
            |_, _, _| false
        ));
        assert!(!is_peer_cred_authorized(
            worker_uid,
            0,
            Some(1001),
            Some(65534),
            |_, _, _| false
        ));

        // Primary GID match
        let worker_gid = sys::PeerCred {
            pid: 13,
            uid: 65534,
            gid: 65534,
        };
        assert!(is_peer_cred_authorized(
            worker_gid,
            0,
            None,
            Some(65534),
            |_, _, _| false
        ));

        // Supplementary GID match
        assert!(is_peer_cred_authorized(
            worker_uid,
            0,
            None,
            Some(65534),
            |pid, uid, gid| pid == 12 && uid == 65534 && gid == 65534
        ));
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

        let _ = std::fs::remove_dir_all(&base);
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
        );
        assert!(dirty);
        assert!(restored.contains_key("203.0.113.10"));
        assert_eq!(be2.calls.lock().unwrap()[0].0, "b:203.0.113.10");
    }

    struct SelectiveUnblockFailBackend {
        fail_ip: String,
    }

    impl backend::FirewallBackend for SelectiveUnblockFailBackend {
        fn block(&self, _ip: &str, _ttl_secs: Option<u64>) -> Result<(), String> {
            Ok(())
        }
        fn unblock(&self, ip: &str) -> Result<(), String> {
            if ip == self.fail_ip {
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
            protected_ips: Arc::new(Vec::new()),
            db_path: Some(db_file.clone()),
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

        // Reject CIDR, bad source, zero TTL
        assert!(matches!(
            parse_ban_args(&s(&["203.0.113.0/24"])),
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

        // unban parsing
        let u1 = parse_unban_args(&s(&["2001:0db8::0001", "--sock=/tmp/fw.sock"])).unwrap();
        assert_eq!(u1.ip, "2001:db8::1");
        assert_eq!(u1.sock_override.as_deref(), Some("/tmp/fw.sock"));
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
}
