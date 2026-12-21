mod auth;
mod backend;
mod cidr;
mod cli;
mod metrics;
mod persist;
mod protocol;
mod state;
#[cfg(unix)]
mod sys;

use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use crate::auth::{allowed_peer_uid, bind_secure_socket, peer_auth, sock_group_gid};
use crate::cli::{
    print_usage, run_allow_cli, run_ban_cli, run_flush_cli, run_metrics_cli, run_status_cli,
    run_unallow_cli, run_unban_cli, run_whitelist_cli, DEFAULT_SOCK_PATH, VERSION,
};
use crate::protocol::handle_conn_with_auth;
use crate::state::{
    build_aggregate_snapshot, lock_state, new_totals, parse_max_entries_env,
    publish_aggregate_snapshot, restore_entries, restore_whitelist, snapshot_whitelist,
    sweep_expired_and_save, DaemonCtx, State,
};

const MAX_CONCURRENT_CONNS: usize = 64;
const ADMIN_RESERVED_CONNS: usize = 8;

struct ConnPool {
    total_active: AtomicUsize,
    non_admin_active: AtomicUsize,
}

struct ConnSlot {
    pool: Arc<ConnPool>,
    is_admin: bool,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        if !self.is_admin {
            self.pool.non_admin_active.fetch_sub(1, Ordering::AcqRel);
        }
        self.pool.total_active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ConnPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            total_active: AtomicUsize::new(0),
            non_admin_active: AtomicUsize::new(0),
        })
    }

    fn total_active(&self) -> usize {
        self.total_active.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn non_admin_active(&self) -> usize {
        self.non_admin_active.load(Ordering::Acquire)
    }

    fn try_acquire(self: &Arc<Self>, is_admin: bool) -> Option<ConnSlot> {
        self.try_acquire_with_limits(is_admin, MAX_CONCURRENT_CONNS, ADMIN_RESERVED_CONNS)
    }

    fn try_acquire_with_limits(
        self: &Arc<Self>,
        is_admin: bool,
        max_total: usize,
        admin_reserved: usize,
    ) -> Option<ConnSlot> {
        let max_non_admin = max_total.saturating_sub(admin_reserved);
        if !is_admin {
            loop {
                let cur = self.non_admin_active.load(Ordering::Acquire);
                if cur >= max_non_admin {
                    return None;
                }
                if self
                    .non_admin_active
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            }
        }
        loop {
            let cur = self.total_active.load(Ordering::Acquire);
            if cur >= max_total {
                if !is_admin {
                    self.non_admin_active.fetch_sub(1, Ordering::AcqRel);
                }
                return None;
            }
            if self
                .total_active
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(ConnSlot {
                    pool: self.clone(),
                    is_admin,
                });
            }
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
            "allow" => std::process::exit(run_allow_cli(&args[1..])),
            "unallow" => std::process::exit(run_unallow_cli(&args[1..])),
            "whitelist" => std::process::exit(run_whitelist_cli(&args[1..])),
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

    // Validate protected IP/CIDR list, minimum CIDR prefix floors, and opt-in
    // loopback metrics HTTP config BEFORE binding UDS so any misconfiguration
    // fails closed immediately at daemon startup.
    let (min_cidr_v4, min_cidr_v6) = match cidr::load_min_cidr_limits() {
        Ok(limits) => limits,
        Err(e) => {
            eprintln!("fatal: {}", e);
            std::process::exit(1);
        }
    };
    let protected_targets = match cidr::load_protected_targets() {
        Ok(list) => Arc::new(list),
        Err(e) => {
            eprintln!("fatal: {}", e);
            std::process::exit(1);
        }
    };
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

    let fw_backend: Arc<dyn backend::FirewallBackend + Send + Sync> = Arc::from(backend::detect());
    if let Err(e) = fw_backend.init() {
        eprintln!("warn: initial firewall layout setup deferred: {}", e);
    }

    let now = SystemTime::now();
    let wl_db_path = persist::whitelist_db_path();
    let (dynamic_whitelist, wl_dirty) = restore_whitelist(
        persist::load_whitelist_from_path(&wl_db_path),
        &protected_targets,
    );
    let (restored, restored_dirty) = restore_entries(
        persist::load(),
        now,
        fw_backend.as_ref(),
        &protected_targets,
        &dynamic_whitelist,
        min_cidr_v4,
        min_cidr_v6,
    );
    let mut initial_totals = new_totals();
    for entry in restored.values() {
        *initial_totals.entry(entry.source.clone()).or_insert(0) += 1;
    }

    let op_lock = Arc::new(Mutex::new(()));
    let initial_state = State {
        blocked: restored,
        dynamic_whitelist,
        totals: initial_totals,
        dirty: restored_dirty,
    };
    if wl_dirty {
        let wl_snap = snapshot_whitelist(&initial_state);
        if let Err(e) = persist::save_whitelist_to_path(&wl_db_path, &wl_snap) {
            eprintln!(
                "warn: failed to persist reconciled whitelist {}: {}",
                wl_db_path.display(),
                e
            );
        }
    }
    let initial_agg = build_aggregate_snapshot(&initial_state, fw_backend.name(), now, now);
    let state = Arc::new(Mutex::new(initial_state));
    let agg_snapshot = Arc::new(RwLock::new(initial_agg));
    let max_entries = parse_max_entries_env();
    let ctx = DaemonCtx {
        op_lock: op_lock.clone(),
        state: state.clone(),
        agg_snapshot: agg_snapshot.clone(),
        backend: fw_backend.clone(),
        allowed_gid: sock_gid,
        allowed_uid,
        protected_targets: protected_targets.clone(),
        min_cidr_v4,
        min_cidr_v6,
        db_path: Some(persist::db_path()),
        whitelist_db_path: Some(wl_db_path),
        max_entries,
        started_at: now,
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let conn_pool = ConnPool::new();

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

    // Bind UDS only AFTER backend layout pre-warm, persisted-ban restoration,
    // and metrics HTTP listener setup complete so peers never queue behind
    // cold-start subprocesses before the accept loop begins.
    let listener = match bind_secure_socket(sock_path, sock_gid) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fatal: {}", e);
            std::process::exit(1);
        }
    };

    eprintln!(
        "litehttpd-firewalld listening on {} (backend: {}, min_cidr: v4=/{}, v6=/{}, protected={})",
        sock_path.display(),
        fw_backend.name(),
        min_cidr_v4,
        min_cidr_v6,
        protected_targets.len()
    );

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
            let (expired, _saved) = sweep_expired_and_save(&op, &st, be.as_ref(), tick_now, true);
            for ip in expired {
                eprintln!("expired: {}", ip);
            }
            let snap = {
                let guard = lock_state(&st);
                build_aggregate_snapshot(&guard, be.name(), started, tick_now)
            };
            publish_aggregate_snapshot(&agg, snap);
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
                let auth = peer_auth(&s, &ctx);
                if !auth.allowed {
                    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                    let _ = s.write_all(b"err unauthorized\n");
                    continue;
                }
                let slot = match conn_pool.try_acquire(auth.is_admin) {
                    Some(slot) => slot,
                    None => {
                        let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                        let _ = s.write_all(b"err busy\n");
                        continue;
                    }
                };
                let c = ctx.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    handle_conn_with_auth(s, &c, auth);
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
    // Drain in-flight UDS connection handlers (bounded to 2.5s) before final DB flush.
    for _ in 0..125 {
        if conn_pool.total_active() == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = sweep_handle.join();
    if let Some(h) = http_handle {
        let _ = h.join();
    }
    let (_expired, _saved) = sweep_expired_and_save(
        &op_lock,
        &state,
        fw_backend.as_ref(),
        SystemTime::now(),
        true,
    );
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::{ConnPool, ADMIN_RESERVED_CONNS, MAX_CONCURRENT_CONNS};
    use crate::auth::bind_secure_socket;
    use crate::protocol::{handle_conn, MAX_LINE_BYTES};
    use crate::state::test_support::{make_test_ctx, MockBackend};

    #[test]
    fn conn_pool_reserves_admin_slots_and_releases_on_drop() {
        let pool = ConnPool::new();
        let mut non_admin_slots = Vec::new();
        let max_non_admin = MAX_CONCURRENT_CONNS - ADMIN_RESERVED_CONNS;
        for _ in 0..max_non_admin {
            non_admin_slots.push(
                pool.try_acquire(false)
                    .expect("non-admin slot should be available"),
            );
        }
        assert_eq!(pool.non_admin_active(), max_non_admin);
        assert_eq!(pool.total_active(), max_non_admin);
        // Non-admin pool exhausted: 57th non-admin is rejected while admin slots remain open.
        assert!(pool.try_acquire(false).is_none());

        let mut admin_slots = Vec::new();
        for _ in 0..ADMIN_RESERVED_CONNS {
            admin_slots.push(
                pool.try_acquire(true)
                    .expect("reserved admin slot should be available"),
            );
        }
        assert_eq!(pool.total_active(), MAX_CONCURRENT_CONNS);
        assert!(pool.try_acquire(true).is_none());
        assert!(pool.try_acquire(false).is_none());

        // Dropping one admin slot frees capacity for another admin, still blocked for non-admin.
        admin_slots.pop();
        assert_eq!(pool.total_active(), MAX_CONCURRENT_CONNS - 1);
        assert!(pool.try_acquire(false).is_none());
        admin_slots.push(pool.try_acquire(true).expect("admin slot freed"));

        // Dropping all slots returns both counters to zero.
        drop(non_admin_slots);
        drop(admin_slots);
        assert_eq!(pool.non_admin_active(), 0);
        assert_eq!(pool.total_active(), 0);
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
}
