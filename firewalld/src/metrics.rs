//! Zero-intrusion lock-free SHM metrics reader, Prometheus/JSON renderer,
//! and opt-in isolated loopback HTTP exporter for `litehttpd-firewalld`.
//!
//! Security & compatibility contract (`AGENTS.md` §3):
//! - Pure `std` only (zero external crates), MSRV Rust 1.75.0 (`edition = "2021"`).
//! - Zero `unsafe` code: relies solely on `OpenOptions::custom_flags(O_NOFOLLOW | O_NONBLOCK)`
//!   and `FileExt::read_exact_at` with double-read torn-read detection.
//! - HTTP exporter is disabled by default, requires strict numeric loopback
//!   (`127.0.0.0/8` or `[::1]`), uses an isolated 8-connection cap separate from
//!   UDS, enforces 500ms I/O timeouts & 4 KB header cap, and never exposes IP lists.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};

pub const DEFAULT_METRICS_SHM_PATH: &str = "/run/litehttpd/metrics.shm";
pub const LHT_METRICS_MAGIC: u32 = 0x4C48_544D; // "LHTM"
pub const LHT_METRICS_VERSION: u32 = 1;
pub const LHT_METRICS_STRUCT_SIZE: usize = 4096;
pub const LHT_METRICS_FEAT_CL6: u32 = 1 << 0;
pub const LHT_METRICS_FEAT_CL7: u32 = 1 << 1;
pub const LHT_METRICS_FEAT_CL8: u32 = 1 << 2;
pub const LHT_METRICS_FEAT_CL9: u32 = 1 << 3;
const SHM_COUNTER_COUNT: usize = 55;

pub const MAX_METRICS_HTTP_CONNS: usize = 8;
const HTTP_IO_TIMEOUT: Duration = Duration::from_millis(500);
const HTTP_MAX_REQ_LINE_BYTES: usize = 512;
const HTTP_MAX_HEADER_BYTES: usize = 4096;
const HTTP_MAX_HEADER_COUNT: usize = 32;
const TORN_READ_MAX_DELTA: u64 = 1u64 << 32;

// Linux architecture-verified O_NOFOLLOW / O_NONBLOCK constants (pure std, zero
// external crates). Unknown Linux architectures fail at compile time rather than
// silently passing wrong flags to open(2). Directly verified against the live
// kernel in `open_shm_readonly_enforces_kernel_nofollow_and_nonblock_directly`.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
pub(crate) const O_NOFOLLOW: i32 = 0o100_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
pub(crate) const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    ))
))]
compile_error!("verify Linux O_NOFOLLOW/O_NONBLOCK constants for this target_arch");

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
pub(crate) const O_NONBLOCK: i32 = 0o4_000;

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) const O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) const O_NONBLOCK: i32 = 0x0004;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShmMetrics {
    pub generation: u32,
    pub started_at: u64,
    pub feature_flags: u32,

    // Cacheline 1 (64..96)
    pub requests_total: u64,
    pub htaccess_evals_total: u64,
    pub htaccess_cache_hits_total: u64,
    pub htaccess_cache_misses_total: u64,

    // Cacheline 2 (128..192)
    pub bc_triggered_total: u64,
    pub bc_trigger_rate_total: u64,
    pub bc_trigger_bruteforce_total: u64,
    pub bc_trigger_conn_total: u64,
    pub bc_trigger_error_total: u64,
    pub bc_trigger_preset_total: u64,
    pub bc_denied_total: u64,
    pub bc_fw_escalations_total: u64,

    // Cacheline 3 (192..256)
    pub pow_issued_total: u64,
    pub pow_passed_total: u64,
    pub pow_failed_total: u64,
    pub altcha_issued_total: u64,
    pub altcha_passed_total: u64,
    pub altcha_failed_total: u64,
    pub altcha_replay_total: u64,
    pub bc_fail_closed_total: u64,

    // Cacheline 4 (256..304)
    pub ratelimit_allowed_total: u64,
    pub ratelimit_blocked_total: u64,
    pub ratelimit_fw_escalations_total: u64,
    pub bruteforce_failures_total: u64,
    pub bruteforce_blocked_total: u64,
    pub bruteforce_fw_escalations_total: u64,

    // Cacheline 5 (320..368)
    pub auth_passed_total: u64,
    pub auth_denied_total: u64,
    pub esi_responses_total: u64,
    pub esi_includes_static_total: u64,
    pub esi_includes_dynamic_total: u64,
    pub esi_includes_failed_total: u64,

    // Cacheline 6 (384..424, valid iff feature_flags & LHT_METRICS_FEAT_CL6 != 0)
    pub auth_cache_hits_total: u64,
    pub auth_cache_misses_total: u64,
    pub firewalld_notify_errors_total: u64,
    pub altcha_table_saturated_total: u64,
    pub esi_includes_chunked_total: u64,

    // Cacheline 7 (448..512, valid iff feature_flags & LHT_METRICS_FEAT_CL7 != 0)
    pub policy_sig_verified_total: u64,
    pub policy_sig_failed_total: u64,
    pub policy_parse_errors_total: u64,
    pub policy_lkg_fallback_total: u64,
    pub ai_policy_allowed_total: u64,
    pub ai_policy_denied_total: u64,
    pub ai_policy_payment_total: u64,
    pub ai_policy_challenged_total: u64,

    // Cacheline 8 (512..560, valid iff feature_flags & LHT_METRICS_FEAT_CL8 != 0)
    pub verified_bot_rfc9421_total: u64,
    pub verified_bot_cidr_total: u64,
    pub verified_bot_spoofed_total: u64,
    pub verified_bot_sig_failed_total: u64,
    pub verified_bot_replay_blocked_total: u64,
    pub bot_score_high_total: u64,

    // Cacheline 9 (576..640, valid iff feature_flags & LHT_METRICS_FEAT_CL9 != 0)
    pub policy_epoch: u64,
    pub dir_plan_hits_total: u64,
    pub stat_cache_hits_total: u64,
    pub stat_cache_neg_hits_total: u64,
}

impl ShmMetrics {
    pub fn has_cl6(&self) -> bool {
        (self.feature_flags & LHT_METRICS_FEAT_CL6) != 0
    }

    pub fn has_cl7(&self) -> bool {
        (self.feature_flags & LHT_METRICS_FEAT_CL7) != 0
    }

    pub fn has_cl8(&self) -> bool {
        (self.feature_flags & LHT_METRICS_FEAT_CL8) != 0
    }

    pub fn has_cl9(&self) -> bool {
        (self.feature_flags & LHT_METRICS_FEAT_CL9) != 0
    }

    fn as_counter_array(&self) -> [u64; SHM_COUNTER_COUNT] {
        [
            self.requests_total,
            self.htaccess_evals_total,
            self.htaccess_cache_hits_total,
            self.htaccess_cache_misses_total,
            self.bc_triggered_total,
            self.bc_trigger_rate_total,
            self.bc_trigger_bruteforce_total,
            self.bc_trigger_conn_total,
            self.bc_trigger_error_total,
            self.bc_trigger_preset_total,
            self.bc_denied_total,
            self.bc_fw_escalations_total,
            self.pow_issued_total,
            self.pow_passed_total,
            self.pow_failed_total,
            self.altcha_issued_total,
            self.altcha_passed_total,
            self.altcha_failed_total,
            self.altcha_replay_total,
            self.bc_fail_closed_total,
            self.ratelimit_allowed_total,
            self.ratelimit_blocked_total,
            self.ratelimit_fw_escalations_total,
            self.bruteforce_failures_total,
            self.bruteforce_blocked_total,
            self.bruteforce_fw_escalations_total,
            self.auth_passed_total,
            self.auth_denied_total,
            self.esi_responses_total,
            self.esi_includes_static_total,
            self.esi_includes_dynamic_total,
            self.esi_includes_failed_total,
            self.auth_cache_hits_total,
            self.auth_cache_misses_total,
            self.firewalld_notify_errors_total,
            self.altcha_table_saturated_total,
            self.esi_includes_chunked_total,
            self.policy_sig_verified_total,
            self.policy_sig_failed_total,
            self.policy_parse_errors_total,
            self.policy_lkg_fallback_total,
            self.ai_policy_allowed_total,
            self.ai_policy_denied_total,
            self.ai_policy_payment_total,
            self.ai_policy_challenged_total,
            self.verified_bot_rfc9421_total,
            self.verified_bot_cidr_total,
            self.verified_bot_spoofed_total,
            self.verified_bot_sig_failed_total,
            self.verified_bot_replay_blocked_total,
            self.bot_score_high_total,
            self.policy_epoch,
            self.dir_plan_hits_total,
            self.stat_cache_hits_total,
            self.stat_cache_neg_hits_total,
        ]
    }

    fn apply_monotonic_clamp(&mut self, floor: &[u64; SHM_COUNTER_COUNT]) {
        let mut c = self.as_counter_array();
        for i in 0..SHM_COUNTER_COUNT {
            if c[i] < floor[i] {
                c[i] = floor[i];
            }
        }
        self.requests_total = c[0];
        self.htaccess_evals_total = c[1];
        self.htaccess_cache_hits_total = c[2];
        self.htaccess_cache_misses_total = c[3];
        self.bc_triggered_total = c[4];
        self.bc_trigger_rate_total = c[5];
        self.bc_trigger_bruteforce_total = c[6];
        self.bc_trigger_conn_total = c[7];
        self.bc_trigger_error_total = c[8];
        self.bc_trigger_preset_total = c[9];
        self.bc_denied_total = c[10];
        self.bc_fw_escalations_total = c[11];
        self.pow_issued_total = c[12];
        self.pow_passed_total = c[13];
        self.pow_failed_total = c[14];
        self.altcha_issued_total = c[15];
        self.altcha_passed_total = c[16];
        self.altcha_failed_total = c[17];
        self.altcha_replay_total = c[18];
        self.bc_fail_closed_total = c[19];
        self.ratelimit_allowed_total = c[20];
        self.ratelimit_blocked_total = c[21];
        self.ratelimit_fw_escalations_total = c[22];
        self.bruteforce_failures_total = c[23];
        self.bruteforce_blocked_total = c[24];
        self.bruteforce_fw_escalations_total = c[25];
        self.auth_passed_total = c[26];
        self.auth_denied_total = c[27];
        self.esi_responses_total = c[28];
        self.esi_includes_static_total = c[29];
        self.esi_includes_dynamic_total = c[30];
        self.esi_includes_failed_total = c[31];
        self.auth_cache_hits_total = c[32];
        self.auth_cache_misses_total = c[33];
        self.firewalld_notify_errors_total = c[34];
        self.altcha_table_saturated_total = c[35];
        self.esi_includes_chunked_total = c[36];
        self.policy_sig_verified_total = c[37];
        self.policy_sig_failed_total = c[38];
        self.policy_parse_errors_total = c[39];
        self.policy_lkg_fallback_total = c[40];
        self.ai_policy_allowed_total = c[41];
        self.ai_policy_denied_total = c[42];
        self.ai_policy_payment_total = c[43];
        self.ai_policy_challenged_total = c[44];
        self.verified_bot_rfc9421_total = c[45];
        self.verified_bot_cidr_total = c[46];
        self.verified_bot_spoofed_total = c[47];
        self.verified_bot_sig_failed_total = c[48];
        self.verified_bot_replay_blocked_total = c[49];
        self.bot_score_high_total = c[50];
        self.policy_epoch = c[51];
        self.dir_plan_hits_total = c[52];
        self.stat_cache_hits_total = c[53];
        self.stat_cache_neg_hits_total = c[54];
    }
}

/// Lightweight firewalld aggregate snapshot refreshed on mutations and the 2s sweep.
/// Deliberately contains NO IP lists so metrics endpoints never expose banned IPs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewalldAggregateSnapshot {
    pub available: bool,
    pub backend: String,
    pub uptime_secs: u64,
    pub active_bans: u64,
    pub active_cidr_bans: Option<u64>,
    pub total_ai_policy: u64,
    pub total_bot_challenge: u64,
    pub total_brute_force: u64,
    pub total_rate_limit: u64,
    pub total_manual: u64,
    pub total_waf: u64,
    pub total_worker: u64,
}

fn read_u32_ne(buf: &[u8; LHT_METRICS_STRUCT_SIZE], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_ne(buf: &[u8; LHT_METRICS_STRUCT_SIZE], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

pub fn parse_shm_bytes(buf: &[u8; LHT_METRICS_STRUCT_SIZE]) -> Option<ShmMetrics> {
    let magic = read_u32_ne(buf, 0);
    let version = read_u32_ne(buf, 4);
    let struct_size = read_u32_ne(buf, 8);
    let generation = read_u32_ne(buf, 12);
    if magic != LHT_METRICS_MAGIC
        || version != LHT_METRICS_VERSION
        || struct_size as usize != LHT_METRICS_STRUCT_SIZE
        || generation == 0
    {
        return None;
    }

    let feature_flags = read_u32_ne(buf, 24);
    let has_cl6 = (feature_flags & LHT_METRICS_FEAT_CL6) != 0;
    let has_cl7 = (feature_flags & LHT_METRICS_FEAT_CL7) != 0;
    let has_cl8 = (feature_flags & LHT_METRICS_FEAT_CL8) != 0;
    let has_cl9 = (feature_flags & LHT_METRICS_FEAT_CL9) != 0;

    Some(ShmMetrics {
        generation,
        started_at: read_u64_ne(buf, 16),
        feature_flags,

        requests_total: read_u64_ne(buf, 64),
        htaccess_evals_total: read_u64_ne(buf, 72),
        htaccess_cache_hits_total: read_u64_ne(buf, 80),
        htaccess_cache_misses_total: read_u64_ne(buf, 88),

        bc_triggered_total: read_u64_ne(buf, 128),
        bc_trigger_rate_total: read_u64_ne(buf, 136),
        bc_trigger_bruteforce_total: read_u64_ne(buf, 144),
        bc_trigger_conn_total: read_u64_ne(buf, 152),
        bc_trigger_error_total: read_u64_ne(buf, 160),
        bc_trigger_preset_total: read_u64_ne(buf, 168),
        bc_denied_total: read_u64_ne(buf, 176),
        bc_fw_escalations_total: read_u64_ne(buf, 184),

        pow_issued_total: read_u64_ne(buf, 192),
        pow_passed_total: read_u64_ne(buf, 200),
        pow_failed_total: read_u64_ne(buf, 208),
        altcha_issued_total: read_u64_ne(buf, 216),
        altcha_passed_total: read_u64_ne(buf, 224),
        altcha_failed_total: read_u64_ne(buf, 232),
        altcha_replay_total: read_u64_ne(buf, 240),
        bc_fail_closed_total: read_u64_ne(buf, 248),

        ratelimit_allowed_total: read_u64_ne(buf, 256),
        ratelimit_blocked_total: read_u64_ne(buf, 264),
        ratelimit_fw_escalations_total: read_u64_ne(buf, 272),
        bruteforce_failures_total: read_u64_ne(buf, 280),
        bruteforce_blocked_total: read_u64_ne(buf, 288),
        bruteforce_fw_escalations_total: read_u64_ne(buf, 296),

        auth_passed_total: read_u64_ne(buf, 320),
        auth_denied_total: read_u64_ne(buf, 328),
        esi_responses_total: read_u64_ne(buf, 336),
        esi_includes_static_total: read_u64_ne(buf, 344),
        esi_includes_dynamic_total: read_u64_ne(buf, 352),
        esi_includes_failed_total: read_u64_ne(buf, 360),

        auth_cache_hits_total: if has_cl6 { read_u64_ne(buf, 384) } else { 0 },
        auth_cache_misses_total: if has_cl6 { read_u64_ne(buf, 392) } else { 0 },
        firewalld_notify_errors_total: if has_cl6 { read_u64_ne(buf, 400) } else { 0 },
        altcha_table_saturated_total: if has_cl6 { read_u64_ne(buf, 408) } else { 0 },
        esi_includes_chunked_total: if has_cl6 { read_u64_ne(buf, 416) } else { 0 },

        policy_sig_verified_total: if has_cl7 { read_u64_ne(buf, 448) } else { 0 },
        policy_sig_failed_total: if has_cl7 { read_u64_ne(buf, 456) } else { 0 },
        policy_parse_errors_total: if has_cl7 { read_u64_ne(buf, 464) } else { 0 },
        policy_lkg_fallback_total: if has_cl7 { read_u64_ne(buf, 472) } else { 0 },
        ai_policy_allowed_total: if has_cl7 { read_u64_ne(buf, 480) } else { 0 },
        ai_policy_denied_total: if has_cl7 { read_u64_ne(buf, 488) } else { 0 },
        ai_policy_payment_total: if has_cl7 { read_u64_ne(buf, 496) } else { 0 },
        ai_policy_challenged_total: if has_cl7 { read_u64_ne(buf, 504) } else { 0 },

        verified_bot_rfc9421_total: if has_cl8 { read_u64_ne(buf, 512) } else { 0 },
        verified_bot_cidr_total: if has_cl8 { read_u64_ne(buf, 520) } else { 0 },
        verified_bot_spoofed_total: if has_cl8 { read_u64_ne(buf, 528) } else { 0 },
        verified_bot_sig_failed_total: if has_cl8 { read_u64_ne(buf, 536) } else { 0 },
        verified_bot_replay_blocked_total: if has_cl8 { read_u64_ne(buf, 544) } else { 0 },
        bot_score_high_total: if has_cl8 { read_u64_ne(buf, 552) } else { 0 },

        policy_epoch: if has_cl9 { read_u64_ne(buf, 576) } else { 0 },
        dir_plan_hits_total: if has_cl9 { read_u64_ne(buf, 584) } else { 0 },
        stat_cache_hits_total: if has_cl9 { read_u64_ne(buf, 592) } else { 0 },
        stat_cache_neg_hits_total: if has_cl9 { read_u64_ne(buf, 600) } else { 0 },
    })
}

/// Check whether two consecutive reads (`s1`, `s2`) represent a consistent,
/// non-torn observational snapshot of the same SHM generation & feature set.
fn is_consistent_pair(s1: &ShmMetrics, s2: &ShmMetrics) -> bool {
    if s1.generation != s2.generation
        || s1.started_at != s2.started_at
        || s1.feature_flags != s2.feature_flags
    {
        return false;
    }
    let a = s1.as_counter_array();
    let b = s2.as_counter_array();
    for i in 0..SHM_COUNTER_COUNT {
        if b[i] < a[i] || (b[i] - a[i]) >= TORN_READ_MAX_DELTA {
            return false;
        }
    }
    true
}

/// Safe double-read SHM reader tracking `(st_dev, st_ino, generation, feature_flags)`
/// for monotonic clamping across scrapes.
pub struct ShmReader {
    path: PathBuf,
    last_identity: Option<(u64, u64, u32, u32)>,
    last_counters: [u64; SHM_COUNTER_COUNT],
}

impl ShmReader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            last_identity: None,
            last_counters: [0u64; SHM_COUNTER_COUNT],
        }
    }

    pub fn default_path() -> PathBuf {
        std::env::var("LITEHTTPD_METRICS_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_METRICS_SHM_PATH))
    }

    pub fn read_once(path: &Path) -> Option<ShmMetrics> {
        let mut r = Self::new(path.to_path_buf());
        r.read_snapshot()
    }

    pub fn read_snapshot(&mut self) -> Option<ShmMetrics> {
        // Pre-check without following symlinks (defense in depth alongside O_NOFOLLOW).
        let lmeta = fs::symlink_metadata(&self.path).ok()?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            return None;
        }

        let file = open_shm_readonly(&self.path)?;
        let fmeta = file.metadata().ok()?;
        if !fmeta.file_type().is_file() || fmeta.len() as usize != LHT_METRICS_STRUCT_SIZE {
            return None;
        }

        #[cfg(unix)]
        let dev_ino = (fmeta.dev(), fmeta.ino());
        #[cfg(not(unix))]
        let dev_ino = (0u64, 0u64);

        let mut buf1 = [0u8; LHT_METRICS_STRUCT_SIZE];
        let mut buf2 = [0u8; LHT_METRICS_STRUCT_SIZE];
        let mut chosen: Option<ShmMetrics> = None;

        for _ in 0..3 {
            if read_full_page(&file, &mut buf1).is_err() {
                return None;
            }
            if read_full_page(&file, &mut buf2).is_err() {
                return None;
            }
            let s1 = match parse_shm_bytes(&buf1) {
                Some(s) => s,
                None => continue,
            };
            let s2 = match parse_shm_bytes(&buf2) {
                Some(s) => s,
                None => continue,
            };
            if buf1 == buf2 || is_consistent_pair(&s1, &s2) {
                chosen = Some(s2);
                break;
            }
        }

        let mut snap = chosen?;
        let identity = (dev_ino.0, dev_ino.1, snap.generation, snap.feature_flags);
        if self.last_identity == Some(identity) {
            snap.apply_monotonic_clamp(&self.last_counters);
        } else {
            self.last_identity = Some(identity);
        }
        self.last_counters = snap.as_counter_array();
        Some(snap)
    }
}

#[cfg(unix)]
fn open_shm_readonly(path: &Path) -> Option<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .ok()
}

#[cfg(not(unix))]
fn open_shm_readonly(path: &Path) -> Option<File> {
    OpenOptions::new().read(true).open(path).ok()
}

#[cfg(unix)]
fn read_full_page(file: &File, buf: &mut [u8; LHT_METRICS_STRUCT_SIZE]) -> std::io::Result<()> {
    file.read_exact_at(buf, 0)
}

#[cfg(not(unix))]
fn read_full_page(file: &File, buf: &mut [u8; LHT_METRICS_STRUCT_SIZE]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    let mut f = file;
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(buf)
}

/// Strictly validate `LITEHTTPD_METRICS_LISTEN`: numeric IP:port literal ONLY,
/// and IP MUST be native loopback (`127.0.0.0/8` or `[::1]`). Rejects hostnames,
/// `0.0.0.0`, `[::]`, public IPs, and IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`).
pub fn parse_loopback_listen_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty listen address".to_string());
    }
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        format!(
            "invalid LITEHTTPD_METRICS_LISTEN '{}': must be a numeric loopback IP:port (e.g. 127.0.0.1:9199 or [::1]:9199)",
            trimmed
        )
    })?;
    let is_strict_loopback = match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(), // strictly == ::1; rejects ::ffff:127.0.0.1
    };
    if !is_strict_loopback {
        return Err(format!(
            "refusing non-loopback LITEHTTPD_METRICS_LISTEN '{}': only 127.0.0.0/8 or [::1] is permitted",
            trimmed
        ));
    }
    Ok(addr)
}

fn push_metric_counter(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push_str(" counter\n");
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

fn push_metric_gauge(out: &mut String, name: &str, help: &str, value: u64) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push_str(" gauge\n");
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Render Prometheus exposition format (`0.0.4`). Always emits availability and
/// generation gauges so operators never experience silent monitoring blind spots.
pub fn render_prometheus(shm: Option<&ShmMetrics>, fw: &FirewalldAggregateSnapshot) -> String {
    let mut out = String::with_capacity(4096);

    push_metric_gauge(
        &mut out,
        "litehttpd_metrics_available",
        "Whether the OLS shared-memory metrics page is readable (1) or unavailable (0).",
        if shm.is_some() { 1 } else { 0 },
    );
    push_metric_gauge(
        &mut out,
        "litehttpd_metrics_generation",
        "Current generation of the OLS shared-memory metrics page (increments across master reloads).",
        shm.map(|s| s.generation as u64).unwrap_or(0),
    );
    push_metric_gauge(
        &mut out,
        "litehttpd_metrics_shm_start_time_seconds",
        "Unix timestamp when the current metrics SHM generation was initialized.",
        shm.map(|s| s.started_at).unwrap_or(0),
    );

    if let Some(s) = shm {
        push_metric_counter(
            &mut out,
            "litehttpd_requests_total",
            "Total HTTP requests observed by LiteHTTPD URI_MAP hook.",
            s.requests_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_htaccess_evals_total",
            "Total requests that evaluated one or more .htaccess directive lists.",
            s.htaccess_evals_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_htaccess_cache_hits_total",
            "Total .htaccess directive cache hits.",
            s.htaccess_cache_hits_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_htaccess_cache_misses_total",
            "Total .htaccess directive cache misses.",
            s.htaccess_cache_misses_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_botchallenge_triggered_total",
            "Total requests where BotChallenge enforcement triggered.",
            s.bc_triggered_total,
        );

        out.push_str("# HELP litehttpd_botchallenge_trigger_dimension_total BotChallenge triggers broken down by orthogonal detection dimension.\n");
        out.push_str("# TYPE litehttpd_botchallenge_trigger_dimension_total counter\n");
        out.push_str(&format!(
            "litehttpd_botchallenge_trigger_dimension_total{{dimension=\"rate_limit\"}} {}\n",
            s.bc_trigger_rate_total
        ));
        out.push_str(&format!(
            "litehttpd_botchallenge_trigger_dimension_total{{dimension=\"brute_force\"}} {}\n",
            s.bc_trigger_bruteforce_total
        ));
        out.push_str(&format!(
            "litehttpd_botchallenge_trigger_dimension_total{{dimension=\"conn_limit\"}} {}\n",
            s.bc_trigger_conn_total
        ));
        out.push_str(&format!(
            "litehttpd_botchallenge_trigger_dimension_total{{dimension=\"error_rate\"}} {}\n",
            s.bc_trigger_error_total
        ));
        out.push_str(&format!(
            "litehttpd_botchallenge_trigger_dimension_total{{dimension=\"preset\"}} {}\n",
            s.bc_trigger_preset_total
        ));

        push_metric_counter(
            &mut out,
            "litehttpd_botchallenge_denied_total",
            "Total requests denied (HTTP 403) by BotChallenge (action=deny, blocked, or max-tries).",
            s.bc_denied_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_botchallenge_firewall_escalations_total",
            "Total BotChallenge IP bans escalated to litehttpd-firewalld.",
            s.bc_fw_escalations_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_botchallenge_fail_closed_total",
            "Total BotChallenge/ALTCHA requests failed closed (HTTP 500/503) due to internal or render errors.",
            s.bc_fail_closed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_pow_issued_total",
            "Total builtin JS PoW challenge pages served.",
            s.pow_issued_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_pow_passed_total",
            "Total builtin JS PoW challenges solved successfully.",
            s.pow_passed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_pow_failed_total",
            "Total builtin JS PoW challenge submissions rejected.",
            s.pow_failed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_altcha_issued_total",
            "Total ALTCHA challenge pages served.",
            s.altcha_issued_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_altcha_passed_total",
            "Total ALTCHA verifications passed.",
            s.altcha_passed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_altcha_failed_total",
            "Total ALTCHA verifications rejected.",
            s.altcha_failed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_altcha_replay_total",
            "Total ALTCHA verification submissions rejected as replays.",
            s.altcha_replay_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_ratelimit_allowed_total",
            "Total RateLimit checks allowed.",
            s.ratelimit_allowed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_ratelimit_blocked_total",
            "Total RateLimit requests blocked (403/429/ban).",
            s.ratelimit_blocked_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_ratelimit_firewall_escalations_total",
            "Total RateLimit IP bans escalated to litehttpd-firewalld.",
            s.ratelimit_fw_escalations_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_bruteforce_failures_total",
            "Total BruteForce counted attempts/failures recorded.",
            s.bruteforce_failures_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_bruteforce_blocked_total",
            "Total BruteForce requests blocked (403/429).",
            s.bruteforce_blocked_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_bruteforce_firewall_escalations_total",
            "Total BruteForce IP bans escalated to litehttpd-firewalld.",
            s.bruteforce_fw_escalations_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_auth_passed_total",
            "Total Auth/ACL/Require evaluations passed.",
            s.auth_passed_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_auth_denied_total",
            "Total Auth/ACL/Require evaluations denied (401/403).",
            s.auth_denied_total,
        );
        push_metric_counter(
            &mut out,
            "litehttpd_esi_responses_total",
            "Total HTML responses processed by the LiteHTTPD ESI engine.",
            s.esi_responses_total,
        );

        out.push_str(
            "# HELP litehttpd_esi_includes_total Total ESI include operations by outcome.\n",
        );
        out.push_str("# TYPE litehttpd_esi_includes_total counter\n");
        out.push_str(&format!(
            "litehttpd_esi_includes_total{{kind=\"static\"}} {}\n",
            s.esi_includes_static_total
        ));
        out.push_str(&format!(
            "litehttpd_esi_includes_total{{kind=\"dynamic\"}} {}\n",
            s.esi_includes_dynamic_total
        ));
        out.push_str(&format!(
            "litehttpd_esi_includes_total{{kind=\"failed\"}} {}\n",
            s.esi_includes_failed_total
        ));
        if s.has_cl6() {
            out.push_str(&format!(
                "litehttpd_esi_includes_total{{kind=\"chunked\"}} {}\n",
                s.esi_includes_chunked_total
            ));
            push_metric_counter(
                &mut out,
                "litehttpd_auth_cache_hits_total",
                "Total AuthType Basic positive verification cache hits.",
                s.auth_cache_hits_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_auth_cache_misses_total",
                "Total AuthType Basic positive verification cache misses.",
                s.auth_cache_misses_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_firewalld_notify_errors_total",
                "Total OLS-to-firewalld UDS escalation notification failures.",
                s.firewalld_notify_errors_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_altcha_table_saturated_total",
                "Total ALTCHA 4-way replay table saturations triggering fail-closed denial.",
                s.altcha_table_saturated_total,
            );
        }
        if s.has_cl7() {
            push_metric_counter(
                &mut out,
                "litehttpd_policy_sig_verified_total",
                "Total .htaccess Ed25519 signature verifications succeeded.",
                s.policy_sig_verified_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_policy_sig_failed_total",
                "Total .htaccess policy signature or manifest verifications failed.",
                s.policy_sig_failed_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_policy_parse_errors_total",
                "Total .htaccess structural or directive syntax hard errors detected.",
                s.policy_parse_errors_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_policy_lkg_fallback_total",
                "Total requests served via Last-Known-Good policy fallback.",
                s.policy_lkg_fallback_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_ai_policy_allowed_total",
                "Total classified crawler requests allowed by AIPolicy.",
                s.ai_policy_allowed_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_ai_policy_denied_total",
                "Total requests denied (HTTP 403) by AIPolicy.",
                s.ai_policy_denied_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_ai_policy_payment_total",
                "Total requests answered with HTTP 402 Payment Required by AIPolicy.",
                s.ai_policy_payment_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_ai_policy_challenged_total",
                "Total requests escalated to challenge gate by AIPolicy.",
                s.ai_policy_challenged_total,
            );
        }
        if s.has_cl8() {
            push_metric_counter(
                &mut out,
                "litehttpd_verified_bot_rfc9421_total",
                "Total crawler requests cryptographically verified via RFC 9421 Web Bot Auth.",
                s.verified_bot_rfc9421_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_verified_bot_cidr_total",
                "Total crawler requests verified via official trusted CIDR ranges.",
                s.verified_bot_cidr_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_verified_bot_spoofed_total",
                "Total requests claiming a known crawler User-Agent that failed identity verification.",
                s.verified_bot_spoofed_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_verified_bot_sig_failed_total",
                "Total RFC 9421 Web Bot Auth signature verifications or trust bundle checks failed.",
                s.verified_bot_sig_failed_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_verified_bot_replay_blocked_total",
                "Total RFC 9421 Web Bot Auth requests rejected due to duplicate nonce replay.",
                s.verified_bot_replay_blocked_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_bot_score_high_total",
                "Total requests scoring BOT_SCORE >= 70.",
                s.bot_score_high_total,
            );
        }
        if s.has_cl9() {
            push_metric_gauge(
                &mut out,
                "litehttpd_policy_epoch",
                "Cross-process policy cache invalidation epoch (atomic CL9 counter).",
                s.policy_epoch,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_dir_plan_hits_total",
                "Total immutable dir_plan_t cache and early-to-main handoff hits.",
                s.dir_plan_hits_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_stat_cache_hits_total",
                "Total short-TTL positive stat cache hits.",
                s.stat_cache_hits_total,
            );
            push_metric_counter(
                &mut out,
                "litehttpd_stat_cache_neg_hits_total",
                "Total short-TTL negative (all-level ENOENT) stat cache hits.",
                s.stat_cache_neg_hits_total,
            );
        }
    }

    push_metric_gauge(
        &mut out,
        "litehttpd_firewalld_available",
        "Whether litehttpd-firewalld aggregate status is available (1) or unavailable (0).",
        if fw.available { 1 } else { 0 },
    );
    if fw.available {
        push_metric_gauge(
            &mut out,
            "litehttpd_firewalld_uptime_seconds",
            "Uptime of litehttpd-firewalld in seconds.",
            fw.uptime_secs,
        );
        push_metric_gauge(
            &mut out,
            "litehttpd_firewalld_active_bans",
            "Number of currently active firewall bans (IPs and CIDR subnets).",
            fw.active_bans,
        );
        if let Some(cidr_bans) = fw.active_cidr_bans {
            push_metric_gauge(
                &mut out,
                "litehttpd_firewalld_active_cidr_bans",
                "Number of currently active CIDR subnet bans.",
                cidr_bans,
            );
        }
        out.push_str("# HELP litehttpd_firewalld_bans_total Cumulative bans applied by litehttpd-firewalld per source.\n");
        out.push_str("# TYPE litehttpd_firewalld_bans_total counter\n");
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"ai-policy\"}} {}\n",
            fw.total_ai_policy
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"bot-challenge\"}} {}\n",
            fw.total_bot_challenge
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"brute-force\"}} {}\n",
            fw.total_brute_force
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"rate-limit\"}} {}\n",
            fw.total_rate_limit
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"manual\"}} {}\n",
            fw.total_manual
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"waf\"}} {}\n",
            fw.total_waf
        ));
        out.push_str(&format!(
            "litehttpd_firewalld_bans_total{{source=\"worker\"}} {}\n",
            fw.total_worker
        ));
    }

    out
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

/// Render structured JSON metrics (zero IP addresses).
pub fn render_json(shm: Option<&ShmMetrics>, fw: &FirewalldAggregateSnapshot) -> String {
    let shm_json = match shm {
        Some(s) => format!(
            "{{\"available\":true,\"generation\":{},\"started_at\":{},\"feature_flags\":{},\
             \"requests\":{{\"total\":{},\"htaccess_evals\":{},\"cache_hits\":{},\"cache_misses\":{}}},\
             \"botchallenge\":{{\"triggered\":{},\"dimensions\":{{\"rate_limit\":{},\"brute_force\":{},\"conn_limit\":{},\"error_rate\":{},\"preset\":{}}},\"denied\":{},\"fw_escalations\":{},\"fail_closed\":{}}},\
             \"pow\":{{\"issued\":{},\"passed\":{},\"failed\":{}}},\
             \"altcha\":{{\"issued\":{},\"passed\":{},\"failed\":{},\"replay\":{},\"table_saturated\":{}}},\
             \"ratelimit\":{{\"allowed\":{},\"blocked\":{},\"fw_escalations\":{}}},\
             \"bruteforce\":{{\"failures\":{},\"blocked\":{},\"fw_escalations\":{}}},\
             \"auth\":{{\"passed\":{},\"denied\":{},\"cache_hits\":{},\"cache_misses\":{}}},\
             \"esi\":{{\"responses\":{},\"includes_static\":{},\"includes_dynamic\":{},\"includes_failed\":{},\"includes_chunked\":{}}},\
             \"firewalld_notify_errors\":{},\
             \"policy_integrity\":{{\"sig_verified\":{},\"sig_failed\":{},\"parse_errors\":{},\"lkg_fallback\":{}}},\
             \"ai_policy\":{{\"allowed\":{},\"denied\":{},\"payment\":{},\"challenged\":{}}},\
             \"verified_bot\":{{\"rfc9421\":{},\"cidr\":{},\"spoofed\":{},\"sig_failed\":{},\"replay_blocked\":{},\"bot_score_high\":{}}},\
             \"dir_plan\":{{\"policy_epoch\":{},\"hits\":{},\"stat_cache_hits\":{},\"stat_cache_neg_hits\":{}}}}}",
            s.generation,
            s.started_at,
            s.feature_flags,
            s.requests_total,
            s.htaccess_evals_total,
            s.htaccess_cache_hits_total,
            s.htaccess_cache_misses_total,
            s.bc_triggered_total,
            s.bc_trigger_rate_total,
            s.bc_trigger_bruteforce_total,
            s.bc_trigger_conn_total,
            s.bc_trigger_error_total,
            s.bc_trigger_preset_total,
            s.bc_denied_total,
            s.bc_fw_escalations_total,
            s.bc_fail_closed_total,
            s.pow_issued_total,
            s.pow_passed_total,
            s.pow_failed_total,
            s.altcha_issued_total,
            s.altcha_passed_total,
            s.altcha_failed_total,
            s.altcha_replay_total,
            s.altcha_table_saturated_total,
            s.ratelimit_allowed_total,
            s.ratelimit_blocked_total,
            s.ratelimit_fw_escalations_total,
            s.bruteforce_failures_total,
            s.bruteforce_blocked_total,
            s.bruteforce_fw_escalations_total,
            s.auth_passed_total,
            s.auth_denied_total,
            s.auth_cache_hits_total,
            s.auth_cache_misses_total,
            s.esi_responses_total,
            s.esi_includes_static_total,
            s.esi_includes_dynamic_total,
            s.esi_includes_failed_total,
            s.esi_includes_chunked_total,
            s.firewalld_notify_errors_total,
            s.policy_sig_verified_total,
            s.policy_sig_failed_total,
            s.policy_parse_errors_total,
            s.policy_lkg_fallback_total,
            s.ai_policy_allowed_total,
            s.ai_policy_denied_total,
            s.ai_policy_payment_total,
            s.ai_policy_challenged_total,
            s.verified_bot_rfc9421_total,
            s.verified_bot_cidr_total,
            s.verified_bot_spoofed_total,
            s.verified_bot_sig_failed_total,
            s.verified_bot_replay_blocked_total,
            s.bot_score_high_total,
            s.policy_epoch,
            s.dir_plan_hits_total,
            s.stat_cache_hits_total,
            s.stat_cache_neg_hits_total
        ),
        None => "{\"available\":false,\"generation\":0,\"started_at\":0,\"feature_flags\":0}".to_string(),
    };

    let active_cidr_json = match fw.active_cidr_bans {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    let fw_json = format!(
        "{{\"available\":{},\"backend\":\"{}\",\"uptime_secs\":{},\"active_bans\":{},\"active_cidr_bans\":{},\"totals\":{{\"ai-policy\":{},\"bot-challenge\":{},\"brute-force\":{},\"rate-limit\":{},\"manual\":{},\"waf\":{},\"worker\":{}}}}}",
        fw.available,
        json_escape_str(&fw.backend),
        fw.uptime_secs,
        fw.active_bans,
        active_cidr_json,
        fw.total_ai_policy,
        fw.total_bot_challenge,
        fw.total_brute_force,
        fw.total_rate_limit,
        fw.total_manual,
        fw.total_waf,
        fw.total_worker
    );

    format!("{{\"shm\":{},\"firewalld\":{}}}\n", shm_json, fw_json)
}

struct HttpConnSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for HttpConnSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_hdr: Option<&str>,
    body: &[u8],
    head_only: bool,
) {
    let mut resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        status,
        content_type,
        body.len()
    );
    if let Some(h) = extra_hdr {
        resp.push_str(h);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes());
    if !head_only && !body.is_empty() {
        let _ = stream.write_all(body);
    }
}

enum HttpParseError {
    BadRequest,
    HeaderTooLarge,
}

struct ParsedHttpReq {
    method: String,
    path: String,
}

fn read_and_parse_http_request(stream: &mut TcpStream) -> Result<ParsedHttpReq, HttpParseError> {
    let deadline = Instant::now() + HTTP_IO_TIMEOUT;
    let mut raw = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let mut header_end: Option<usize> = None;

    while raw.len() <= HTTP_MAX_HEADER_BYTES {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => return Err(HttpParseError::BadRequest),
        };
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(HTTP_MAX_HEADER_BYTES + 1 - raw.len());
                raw.extend_from_slice(&tmp[..take]);
                if let Some(pos) = find_crlf_crlf(&raw) {
                    header_end = Some(pos);
                    break;
                }
                if raw.len() > HTTP_MAX_HEADER_BYTES {
                    return Err(HttpParseError::HeaderTooLarge);
                }
            }
            Err(_) => return Err(HttpParseError::BadRequest),
        }
    }

    let end = match header_end {
        Some(pos) => pos,
        None => {
            if raw.len() >= HTTP_MAX_HEADER_BYTES {
                return Err(HttpParseError::HeaderTooLarge);
            }
            return Err(HttpParseError::BadRequest);
        }
    };

    let head = std::str::from_utf8(&raw[..end]).map_err(|_| HttpParseError::BadRequest)?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or(HttpParseError::BadRequest)?;
    if req_line.is_empty() || req_line.len() > HTTP_MAX_REQ_LINE_BYTES {
        return Err(HttpParseError::HeaderTooLarge);
    }

    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or(HttpParseError::BadRequest)?;
    let target = parts.next().ok_or(HttpParseError::BadRequest)?;
    let version = parts.next().ok_or(HttpParseError::BadRequest)?;
    if parts.next().is_some()
        || (!version.starts_with("HTTP/1.1") && !version.starts_with("HTTP/1.0"))
    {
        return Err(HttpParseError::BadRequest);
    }

    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > HTTP_MAX_HEADER_COUNT {
            return Err(HttpParseError::HeaderTooLarge);
        }
        let colon = line.find(':').ok_or(HttpParseError::BadRequest)?;
        let name = line[..colon].trim();
        if name.is_empty() {
            return Err(HttpParseError::BadRequest);
        }
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(HttpParseError::BadRequest);
        }
    }

    let path_only = match target.find('?') {
        Some(q) => &target[..q],
        None => target,
    };
    Ok(ParsedHttpReq {
        method: method.to_string(),
        path: path_only.to_string(),
    })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0usize;
    while i + 4 <= buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn handle_http_conn(
    mut stream: TcpStream,
    reader: &Arc<Mutex<ShmReader>>,
    agg: &Arc<RwLock<FirewalldAggregateSnapshot>>,
) {
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let req = match read_and_parse_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpParseError::HeaderTooLarge) => {
            write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                None,
                b"Header too large\n",
                false,
            );
            return;
        }
        Err(HttpParseError::BadRequest) => {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                None,
                b"Bad request\n",
                false,
            );
            return;
        }
    };

    let head_only = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                Some("Allow: GET, HEAD"),
                b"Method not allowed\n",
                false,
            );
            return;
        }
    };

    let shm = match reader.lock() {
        Ok(mut g) => g.read_snapshot(),
        Err(p) => p.into_inner().read_snapshot(),
    };
    let fw = match agg.read() {
        Ok(g) => g.clone(),
        Err(p) => p.into_inner().clone(),
    };

    match req.path.as_str() {
        "/metrics" => {
            let body = render_prometheus(shm.as_ref(), &fw);
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                None,
                body.as_bytes(),
                head_only,
            );
        }
        "/metrics.json" => {
            let body = render_json(shm.as_ref(), &fw);
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                None,
                body.as_bytes(),
                head_only,
            );
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                None,
                b"Not found\n",
                head_only,
            );
        }
    }
}

/// Bind and spawn the opt-in non-blocking loopback HTTP metrics exporter.
/// Returns `(bound_addr, JoinHandle)` so callers (and tests with port 0) can
/// observe the exact bound address and join cleanly on shutdown.
pub fn spawn_http_exporter(
    addr: SocketAddr,
    shm_path: PathBuf,
    agg: Arc<RwLock<FirewalldAggregateSnapshot>>,
    shutdown: Arc<AtomicBool>,
) -> Result<(SocketAddr, JoinHandle<()>), String> {
    let listener = TcpListener::bind(addr)
        .map_err(|e| format!("cannot bind metrics HTTP on {}: {}", addr, e))?;
    let bound = listener
        .local_addr()
        .map_err(|e| format!("cannot read metrics HTTP local_addr: {}", e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot set metrics HTTP nonblocking: {}", e))?;

    let reader = Arc::new(Mutex::new(ShmReader::new(shm_path)));
    let active_http_conns = Arc::new(AtomicUsize::new(0));

    let handle = std::thread::spawn(move || {
        while !shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let prev = active_http_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_METRICS_HTTP_CONNS {
                        active_http_conns.fetch_sub(1, Ordering::AcqRel);
                        // Non-blocking best-effort 503 on accept thread (never stalls accept loop)
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.write(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let slot = HttpConnSlot {
                        active: active_http_conns.clone(),
                    };
                    let r = reader.clone();
                    let a = agg.clone();
                    std::thread::spawn(move || {
                        let _slot = slot;
                        handle_http_conn(stream, &r, &a);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    eprintln!("warn: metrics HTTP accept error: {}", e);
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });

    Ok((bound, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn make_valid_shm_buf(gen: u32, started_at: u64, reqs: u64, bc_trig: u64) -> [u8; 4096] {
        let mut buf = [0u8; 4096];
        buf[0..4].copy_from_slice(&LHT_METRICS_MAGIC.to_ne_bytes());
        buf[4..8].copy_from_slice(&LHT_METRICS_VERSION.to_ne_bytes());
        buf[8..12].copy_from_slice(&(LHT_METRICS_STRUCT_SIZE as u32).to_ne_bytes());
        buf[12..16].copy_from_slice(&gen.to_ne_bytes());
        buf[16..24].copy_from_slice(&started_at.to_ne_bytes());
        buf[64..72].copy_from_slice(&reqs.to_ne_bytes());
        buf[128..136].copy_from_slice(&bc_trig.to_ne_bytes());
        buf[224..232].copy_from_slice(&7u64.to_ne_bytes()); // altcha_passed_total
        buf[344..352].copy_from_slice(&3u64.to_ne_bytes()); // esi_includes_static_total
        buf
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "lht_fw_metrics_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn strict_loopback_validation_rejects_non_loopback_and_hostnames() {
        assert!(parse_loopback_listen_addr("127.0.0.1:9199").is_ok());
        assert!(parse_loopback_listen_addr("127.0.0.2:0").is_ok());
        assert!(parse_loopback_listen_addr("[::1]:9199").is_ok());

        // Must reject hostnames, wildcard, public IPs, and v4-mapped IPv6
        assert!(parse_loopback_listen_addr("localhost:9199").is_err());
        assert!(parse_loopback_listen_addr("0.0.0.0:9199").is_err());
        assert!(parse_loopback_listen_addr("[::]:9199").is_err());
        assert!(parse_loopback_listen_addr("192.168.1.10:9199").is_err());
        assert!(parse_loopback_listen_addr("[::ffff:127.0.0.1]:9199").is_err());
        assert!(parse_loopback_listen_addr("").is_err());
    }

    #[test]
    fn shm_reader_rejects_missing_corrupt_symlink_and_fifo() {
        let dir = temp_dir("sec");

        // Missing file -> None
        assert!(ShmReader::read_once(&dir.join("missing.shm")).is_none());

        // Wrong size -> None
        let bad_size = dir.join("small.shm");
        fs::write(&bad_size, b"short").unwrap();
        assert!(ShmReader::read_once(&bad_size).is_none());

        // Bad magic -> None
        let bad_magic = dir.join("badmagic.shm");
        fs::write(&bad_magic, [0u8; 4096]).unwrap();
        assert!(ShmReader::read_once(&bad_magic).is_none());

        // Valid target + symlink -> symlink MUST be rejected!
        let real = dir.join("real.shm");
        let buf = make_valid_shm_buf(1, 1700000000, 42, 5);
        fs::write(&real, buf).unwrap();
        let link = dir.join("link.shm");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(ShmReader::read_once(&link).is_none());

            // FIFO MUST NOT block and MUST be rejected immediately!
            let fifo = dir.join("metrics.fifo");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap();
            assert!(status.success());
            let t0 = Instant::now();
            assert!(ShmReader::read_once(&fifo).is_none());
            assert!(t0.elapsed() < Duration::from_secs(1));
        }

        // Real file succeeds and preserves monotonic clamp within same generation,
        // while resetting baseline cleanly when generation increments.
        let mut reader = ShmReader::new(real.clone());
        let s1 = reader.read_snapshot().unwrap();
        assert_eq!(s1.generation, 1);
        assert_eq!(s1.requests_total, 42);
        assert_eq!(s1.bc_triggered_total, 5);
        assert_eq!(s1.altcha_passed_total, 7);
        assert_eq!(s1.esi_includes_static_total, 3);

        // Simulate slight regression in same generation -> clamped monotonically
        let regressed = make_valid_shm_buf(1, 1700000000, 40, 5);
        fs::write(&real, regressed).unwrap();
        let s2 = reader.read_snapshot().unwrap();
        assert_eq!(s2.requests_total, 42);

        // Generation 2 reload -> allows fresh counter baseline
        let gen2 = make_valid_shm_buf(2, 1700000500, 10, 1);
        fs::write(&real, gen2).unwrap();
        let s3 = reader.read_snapshot().unwrap();
        assert_eq!(s3.generation, 2);
        assert_eq!(s3.requests_total, 10);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_shm_readonly_enforces_kernel_nofollow_and_nonblock_directly() {
        // Bypass symlink_metadata() to directly prove the kernel honors our
        // architecture-specific O_NOFOLLOW and O_NONBLOCK bits.
        let dir = temp_dir("kflags");
        let real = dir.join("real.shm");
        fs::write(&real, make_valid_shm_buf(1, 1700000000, 1, 0)).unwrap();

        let link = dir.join("link.shm");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            open_shm_readonly(&link).is_none(),
            "kernel O_NOFOLLOW MUST reject symlink directly with ELOOP"
        );

        let fifo = dir.join("fifo.shm");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let t0 = Instant::now();
        let opened = open_shm_readonly(&fifo);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "kernel O_NONBLOCK MUST prevent open(fifo) from blocking"
        );
        if let Some(f) = opened {
            assert!(!f.metadata().unwrap().file_type().is_file());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_read_detection_catches_backwards_and_halfword_jumps() {
        let s1 = parse_shm_bytes(&make_valid_shm_buf(1, 100, 50, 1)).unwrap();
        let s_ok = parse_shm_bytes(&make_valid_shm_buf(1, 100, 55, 2)).unwrap();
        assert!(is_consistent_pair(&s1, &s_ok));

        // Counter went backwards -> torn/inconsistent
        let s_back = parse_shm_bytes(&make_valid_shm_buf(1, 100, 49, 1)).unwrap();
        assert!(!is_consistent_pair(&s1, &s_back));

        // 32-bit upper halfword flip -> torn
        let s_torn = parse_shm_bytes(&make_valid_shm_buf(1, 100, 50 + (1u64 << 32), 1)).unwrap();
        assert!(!is_consistent_pair(&s1, &s_torn));

        // Generation mismatch -> inconsistent
        let s_gen = parse_shm_bytes(&make_valid_shm_buf(2, 100, 55, 2)).unwrap();
        assert!(!is_consistent_pair(&s1, &s_gen));
    }

    #[test]
    fn prometheus_and_json_render_unavailable_and_available_cleanly() {
        let fw = FirewalldAggregateSnapshot {
            available: true,
            backend: "nftables".to_string(),
            uptime_secs: 120,
            active_bans: 3,
            active_cidr_bans: Some(1),
            total_ai_policy: 5,
            total_bot_challenge: 2,
            total_brute_force: 1,
            total_rate_limit: 4,
            total_manual: 0,
            total_waf: 6,
            total_worker: 7,
        };

        // Unavailable SHM must still expose availability=0 gauge and omit counters
        let p_unavail = render_prometheus(None, &fw);
        assert!(p_unavail.contains("litehttpd_metrics_available 0\n"));
        assert!(!p_unavail.contains("litehttpd_requests_total"));
        assert!(p_unavail.contains("litehttpd_firewalld_active_bans 3\n"));
        assert!(p_unavail.contains("litehttpd_firewalld_active_cidr_bans 1\n"));
        assert!(p_unavail.contains("litehttpd_firewalld_bans_total{source=\"ai-policy\"} 5\n"));
        assert!(p_unavail.contains("litehttpd_firewalld_bans_total{source=\"waf\"} 6\n"));
        assert!(p_unavail.contains("litehttpd_firewalld_bans_total{source=\"worker\"} 7\n"));

        // Legacy daemon snapshot (active_cidr_bans: None) omits the CIDR gauge and emits null in JSON
        let fw_legacy = FirewalldAggregateSnapshot {
            active_cidr_bans: None,
            ..fw.clone()
        };
        let p_legacy = render_prometheus(None, &fw_legacy);
        assert!(!p_legacy.contains("litehttpd_firewalld_active_cidr_bans"));
        let j_legacy = render_json(None, &fw_legacy);
        assert!(j_legacy.contains("\"active_cidr_bans\":null"));

        // Available SHM exposes full _total counters and zero IP lists
        let shm = parse_shm_bytes(&make_valid_shm_buf(3, 1700000100, 123, 9)).unwrap();
        let p_avail = render_prometheus(Some(&shm), &fw);
        assert!(p_avail.contains("litehttpd_metrics_available 1\n"));
        assert!(p_avail.contains("litehttpd_metrics_generation 3\n"));
        assert!(p_avail.contains("litehttpd_requests_total 123\n"));
        assert!(p_avail.contains("litehttpd_altcha_passed_total 7\n"));
        assert!(p_avail.contains("litehttpd_esi_includes_total{kind=\"static\"} 3\n"));

        let j = render_json(Some(&shm), &fw);
        assert!(j.contains("\"available\":true"));
        assert!(j.contains("\"generation\":3"));
        assert!(j.contains("\"active_bans\":3"));
        assert!(j.contains("\"active_cidr_bans\":1"));
        assert!(j.contains("\"ai-policy\":5"));
        assert!(j.contains("\"waf\":6"));
        assert!(j.contains("\"worker\":7"));
        assert!(!j.contains("\"entries\""));
    }

    #[test]
    fn http_exporter_serves_metrics_enforces_hardening_and_exits_cleanly() {
        let dir = temp_dir("http");
        let shm_path = dir.join("metrics.shm");
        fs::write(&shm_path, make_valid_shm_buf(1, 1700000000, 88, 4)).unwrap();

        let agg = Arc::new(RwLock::new(FirewalldAggregateSnapshot {
            available: true,
            backend: "nftables".to_string(),
            uptime_secs: 42,
            active_bans: 2,
            active_cidr_bans: Some(1),
            total_ai_policy: 0,
            total_bot_challenge: 1,
            total_brute_force: 1,
            total_rate_limit: 0,
            total_manual: 0,
            total_waf: 0,
            total_worker: 0,
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let addr = parse_loopback_listen_addr("127.0.0.1:0").unwrap();
        let (bound, handle) =
            spawn_http_exporter(addr, shm_path.clone(), agg.clone(), shutdown.clone()).unwrap();

        // 1. GET /metrics -> 200 Prometheus text
        let resp = send_http(bound, b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("litehttpd_requests_total 88\n"));
        assert!(resp.contains("litehttpd_firewalld_active_bans 2\n"));

        // 2. GET /metrics.json -> 200 JSON
        let resp_j = send_http(
            bound,
            b"GET /metrics.json HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        );
        assert!(resp_j.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_j.contains("application/json"));
        assert!(resp_j.contains("\"total\":88"));

        // 3. HEAD /metrics -> 200 with Content-Length and empty body
        let resp_h = send_http(bound, b"HEAD /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp_h.starts_with("HTTP/1.1 200 OK\r\n"));
        let sep = resp_h.find("\r\n\r\n").unwrap();
        assert_eq!(resp_h[sep + 4..].len(), 0);

        // 4. POST -> 405 Method Not Allowed
        let resp_post = send_http(bound, b"POST /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp_post.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        // 5. Request smuggling header (Content-Length / Transfer-Encoding) -> 400
        let resp_cl = send_http(
            bound,
            b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\n",
        );
        assert!(resp_cl.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        // 6. Oversize header (> 4 KB) -> 431
        let mut big = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
        big.extend_from_slice(&[b'A'; 4200]);
        big.extend_from_slice(b"\r\n\r\n");
        let resp_big = send_http(bound, &big);
        assert!(resp_big.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"));

        // 7. Unknown path -> 404
        let resp_404 = send_http(bound, b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(resp_404.starts_with("HTTP/1.1 404 Not Found\r\n"));

        // 8. Slowloris partial request times out quickly (~500ms) with 400
        let t0 = Instant::now();
        let mut slow = TcpStream::connect(bound).unwrap();
        slow.write_all(b"GET /metrics").unwrap();
        let mut sbuf = String::new();
        let _ = slow.read_to_string(&mut sbuf);
        assert!(sbuf.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(t0.elapsed() < Duration::from_secs(2));

        // 9. Clean cooperative shutdown (SIGTERM equivalent) exits promptly (< 500ms)
        let t1 = Instant::now();
        shutdown.store(true, Ordering::SeqCst);
        handle.join().unwrap();
        assert!(t1.elapsed() < Duration::from_millis(500));

        let _ = fs::remove_dir_all(&dir);
    }

    fn send_http(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(req).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn rolling_upgrade_feature_flags_gates_cacheline_6() {
        // Legacy v2.7.0 SHM page: feature_flags == 0 with non-zero stale bytes in 384..424
        let mut legacy = [0u8; LHT_METRICS_STRUCT_SIZE];
        legacy[0..4].copy_from_slice(&LHT_METRICS_MAGIC.to_ne_bytes());
        legacy[4..8].copy_from_slice(&LHT_METRICS_VERSION.to_ne_bytes());
        legacy[8..12].copy_from_slice(&(LHT_METRICS_STRUCT_SIZE as u32).to_ne_bytes());
        legacy[12..16].copy_from_slice(&2u32.to_ne_bytes());
        legacy[16..24].copy_from_slice(&1700000000u64.to_ne_bytes());
        legacy[64..72].copy_from_slice(&55u64.to_ne_bytes());
        legacy[384..392].copy_from_slice(&0xDEADBEEFu64.to_ne_bytes());

        let m_old = parse_shm_bytes(&legacy).unwrap();
        assert!(!m_old.has_cl6());
        assert_eq!(m_old.requests_total, 55);
        assert_eq!(m_old.auth_cache_hits_total, 0);
        let prom_old = render_prometheus(Some(&m_old), &FirewalldAggregateSnapshot::default());
        assert!(prom_old.contains("litehttpd_requests_total 55"));
        assert!(!prom_old.contains("litehttpd_auth_cache_hits_total"));

        // v2.8.0 SHM page: LHT_METRICS_FEAT_CL6 set
        let mut v28 = legacy;
        v28[24..28].copy_from_slice(&LHT_METRICS_FEAT_CL6.to_ne_bytes());
        v28[384..392].copy_from_slice(&12u64.to_ne_bytes());
        v28[392..400].copy_from_slice(&3u64.to_ne_bytes());
        v28[400..408].copy_from_slice(&1u64.to_ne_bytes());
        v28[408..416].copy_from_slice(&2u64.to_ne_bytes());
        v28[416..424].copy_from_slice(&7u64.to_ne_bytes());

        let m_new = parse_shm_bytes(&v28).unwrap();
        assert!(m_new.has_cl6());
        assert_eq!(m_new.auth_cache_hits_total, 12);
        assert_eq!(m_new.auth_cache_misses_total, 3);
        assert_eq!(m_new.firewalld_notify_errors_total, 1);
        assert_eq!(m_new.altcha_table_saturated_total, 2);
        assert_eq!(m_new.esi_includes_chunked_total, 7);

        let prom_new = render_prometheus(Some(&m_new), &FirewalldAggregateSnapshot::default());
        assert!(prom_new.contains("litehttpd_auth_cache_hits_total 12"));
        assert!(prom_new.contains("litehttpd_esi_includes_total{kind=\"chunked\"} 7"));
        assert!(prom_new.contains("litehttpd_altcha_table_saturated_total 2"));

        // Double-read detects torn jump on Cacheline 6 counters too
        let mut torn = m_new.clone();
        torn.esi_includes_chunked_total += TORN_READ_MAX_DELTA;
        assert!(!is_consistent_pair(&m_new, &torn));
    }

    #[test]
    fn rolling_upgrade_feature_flags_gates_cacheline_7() {
        let mut page = [0u8; LHT_METRICS_STRUCT_SIZE];
        page[0..4].copy_from_slice(&LHT_METRICS_MAGIC.to_ne_bytes());
        page[4..8].copy_from_slice(&LHT_METRICS_VERSION.to_ne_bytes());
        page[8..12].copy_from_slice(&(LHT_METRICS_STRUCT_SIZE as u32).to_ne_bytes());
        page[12..16].copy_from_slice(&3u32.to_ne_bytes());
        page[16..24].copy_from_slice(&1700000100u64.to_ne_bytes());
        page[24..28].copy_from_slice(&LHT_METRICS_FEAT_CL6.to_ne_bytes());
        // Non-zero garbage in CL7 before CL7 bit is advertised must be ignored.
        page[448..456].copy_from_slice(&0xCAFE_BABEu64.to_ne_bytes());

        let m_v210 = parse_shm_bytes(&page).unwrap();
        assert!(m_v210.has_cl6());
        assert!(!m_v210.has_cl7());
        assert_eq!(m_v210.policy_sig_verified_total, 0);
        let prom_v210 = render_prometheus(Some(&m_v210), &FirewalldAggregateSnapshot::default());
        assert!(!prom_v210.contains("litehttpd_policy_sig_verified_total"));

        let feats = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7;
        page[24..28].copy_from_slice(&feats.to_ne_bytes());
        page[448..456].copy_from_slice(&11u64.to_ne_bytes());
        page[456..464].copy_from_slice(&2u64.to_ne_bytes());
        page[464..472].copy_from_slice(&3u64.to_ne_bytes());
        page[472..480].copy_from_slice(&4u64.to_ne_bytes());
        page[480..488].copy_from_slice(&5u64.to_ne_bytes());
        page[488..496].copy_from_slice(&6u64.to_ne_bytes());
        page[496..504].copy_from_slice(&7u64.to_ne_bytes());
        page[504..512].copy_from_slice(&8u64.to_ne_bytes());

        let m_v211 = parse_shm_bytes(&page).unwrap();
        assert!(m_v211.has_cl7());
        assert_eq!(m_v211.policy_sig_verified_total, 11);
        assert_eq!(m_v211.policy_sig_failed_total, 2);
        assert_eq!(m_v211.policy_parse_errors_total, 3);
        assert_eq!(m_v211.policy_lkg_fallback_total, 4);
        assert_eq!(m_v211.ai_policy_allowed_total, 5);
        assert_eq!(m_v211.ai_policy_denied_total, 6);
        assert_eq!(m_v211.ai_policy_payment_total, 7);
        assert_eq!(m_v211.ai_policy_challenged_total, 8);

        let prom_v211 = render_prometheus(Some(&m_v211), &FirewalldAggregateSnapshot::default());
        assert!(prom_v211.contains("litehttpd_policy_sig_verified_total 11"));
        assert!(prom_v211.contains("litehttpd_policy_lkg_fallback_total 4"));
        assert!(prom_v211.contains("litehttpd_ai_policy_payment_total 7"));
        assert!(prom_v211.contains("litehttpd_ai_policy_challenged_total 8"));

        let json_v211 = render_json(Some(&m_v211), &FirewalldAggregateSnapshot::default());
        assert!(json_v211.contains("\"policy_integrity\":{\"sig_verified\":11,\"sig_failed\":2,\"parse_errors\":3,\"lkg_fallback\":4}"));
        assert!(json_v211
            .contains("\"ai_policy\":{\"allowed\":5,\"denied\":6,\"payment\":7,\"challenged\":8}"));
    }

    #[test]
    fn rolling_upgrade_feature_flags_gates_cacheline_8() {
        let mut page = [0u8; LHT_METRICS_STRUCT_SIZE];
        page[0..4].copy_from_slice(&LHT_METRICS_MAGIC.to_ne_bytes());
        page[4..8].copy_from_slice(&LHT_METRICS_VERSION.to_ne_bytes());
        page[8..12].copy_from_slice(&(LHT_METRICS_STRUCT_SIZE as u32).to_ne_bytes());
        page[12..16].copy_from_slice(&4u32.to_ne_bytes());
        page[16..24].copy_from_slice(&1700000200u64.to_ne_bytes());
        let pre_cl8 = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7;
        page[24..28].copy_from_slice(&pre_cl8.to_ne_bytes());
        // Garbage in CL8 before CL8 bit is advertised must be ignored.
        page[512..520].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_ne_bytes());

        let m_v211 = parse_shm_bytes(&page).unwrap();
        assert!(!m_v211.has_cl8());
        assert_eq!(m_v211.verified_bot_rfc9421_total, 0);
        let prom_v211 = render_prometheus(Some(&m_v211), &FirewalldAggregateSnapshot::default());
        assert!(!prom_v211.contains("litehttpd_verified_bot_rfc9421_total"));

        let feats = pre_cl8 | LHT_METRICS_FEAT_CL8;
        page[24..28].copy_from_slice(&feats.to_ne_bytes());
        page[512..520].copy_from_slice(&21u64.to_ne_bytes());
        page[520..528].copy_from_slice(&34u64.to_ne_bytes());
        page[528..536].copy_from_slice(&5u64.to_ne_bytes());
        page[536..544].copy_from_slice(&3u64.to_ne_bytes());
        page[544..552].copy_from_slice(&2u64.to_ne_bytes());
        page[552..560].copy_from_slice(&13u64.to_ne_bytes());

        let m_v212 = parse_shm_bytes(&page).unwrap();
        assert!(m_v212.has_cl8());
        assert_eq!(m_v212.verified_bot_rfc9421_total, 21);
        assert_eq!(m_v212.verified_bot_cidr_total, 34);
        assert_eq!(m_v212.verified_bot_spoofed_total, 5);
        assert_eq!(m_v212.verified_bot_sig_failed_total, 3);
        assert_eq!(m_v212.verified_bot_replay_blocked_total, 2);
        assert_eq!(m_v212.bot_score_high_total, 13);

        let prom_v212 = render_prometheus(Some(&m_v212), &FirewalldAggregateSnapshot::default());
        assert!(prom_v212.contains("litehttpd_verified_bot_rfc9421_total 21"));
        assert!(prom_v212.contains("litehttpd_verified_bot_cidr_total 34"));
        assert!(prom_v212.contains("litehttpd_verified_bot_spoofed_total 5"));
        assert!(prom_v212.contains("litehttpd_verified_bot_replay_blocked_total 2"));
        assert!(prom_v212.contains("litehttpd_bot_score_high_total 13"));

        let json_v212 = render_json(Some(&m_v212), &FirewalldAggregateSnapshot::default());
        assert!(json_v212.contains("\"verified_bot\":{\"rfc9421\":21,\"cidr\":34,\"spoofed\":5,\"sig_failed\":3,\"replay_blocked\":2,\"bot_score_high\":13}"));
    }

    #[test]
    fn rolling_upgrade_feature_flags_gates_cacheline_9() {
        let mut page = [0u8; LHT_METRICS_STRUCT_SIZE];
        page[0..4].copy_from_slice(&LHT_METRICS_MAGIC.to_ne_bytes());
        page[4..8].copy_from_slice(&LHT_METRICS_VERSION.to_ne_bytes());
        page[8..12].copy_from_slice(&(LHT_METRICS_STRUCT_SIZE as u32).to_ne_bytes());
        page[12..16].copy_from_slice(&5u32.to_ne_bytes());
        page[16..24].copy_from_slice(&1700000300u64.to_ne_bytes());
        let pre_cl9 = LHT_METRICS_FEAT_CL6 | LHT_METRICS_FEAT_CL7 | LHT_METRICS_FEAT_CL8;
        page[24..28].copy_from_slice(&pre_cl9.to_ne_bytes());
        // Garbage in CL9 before CL9 bit is advertised must be ignored.
        page[576..584].copy_from_slice(&0xCAFE_BABE_DEAD_BEEFu64.to_ne_bytes());
        page[584..592].copy_from_slice(&999u64.to_ne_bytes());

        let m_old = parse_shm_bytes(&page).unwrap();
        assert!(!m_old.has_cl9());
        assert_eq!(m_old.policy_epoch, 0);
        assert_eq!(m_old.dir_plan_hits_total, 0);
        let prom_old = render_prometheus(Some(&m_old), &FirewalldAggregateSnapshot::default());
        assert!(!prom_old.contains("litehttpd_policy_epoch"));
        assert!(!prom_old.contains("litehttpd_dir_plan_hits_total"));

        let feats = pre_cl9 | LHT_METRICS_FEAT_CL9;
        page[24..28].copy_from_slice(&feats.to_ne_bytes());
        page[576..584].copy_from_slice(&7u64.to_ne_bytes());
        page[584..592].copy_from_slice(&123u64.to_ne_bytes());
        page[592..600].copy_from_slice(&45u64.to_ne_bytes());
        page[600..608].copy_from_slice(&12u64.to_ne_bytes());

        let m_v3 = parse_shm_bytes(&page).unwrap();
        assert!(m_v3.has_cl9());
        assert_eq!(m_v3.policy_epoch, 7);
        assert_eq!(m_v3.dir_plan_hits_total, 123);
        assert_eq!(m_v3.stat_cache_hits_total, 45);
        assert_eq!(m_v3.stat_cache_neg_hits_total, 12);

        let prom_v3 = render_prometheus(Some(&m_v3), &FirewalldAggregateSnapshot::default());
        assert!(prom_v3.contains("litehttpd_policy_epoch 7"));
        assert!(prom_v3.contains("litehttpd_dir_plan_hits_total 123"));
        assert!(prom_v3.contains("litehttpd_stat_cache_hits_total 45"));
        assert!(prom_v3.contains("litehttpd_stat_cache_neg_hits_total 12"));

        let json_v3 = render_json(Some(&m_v3), &FirewalldAggregateSnapshot::default());
        assert!(json_v3.contains("\"dir_plan\":{\"policy_epoch\":7,\"hits\":123,\"stat_cache_hits\":45,\"stat_cache_neg_hits\":12}"));
    }

    #[test]
    fn http_header_read_enforces_total_deadline_against_slow_drip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client_thread = std::thread::spawn(move || {
            if let Ok(mut client) = TcpStream::connect(addr) {
                for _ in 0..10 {
                    if client.write_all(b"G").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(120));
                }
            }
        });

        let (mut server_stream, _) = listener.accept().expect("accept");
        let _ = server_stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
        let start = Instant::now();
        let res = read_and_parse_http_request(&mut server_stream);
        let elapsed = start.elapsed();
        drop(server_stream);
        let _ = client_thread.join();

        assert!(matches!(res, Err(HttpParseError::BadRequest)));
        assert!(
            elapsed < Duration::from_millis(950),
            "slow-drip header read exceeded total deadline: {:?}",
            elapsed
        );
    }
}
