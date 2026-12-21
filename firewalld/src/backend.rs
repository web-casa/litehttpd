//! Firewall backend abstraction: nftables, iptables/ip6tables, or no-op.
//!
//! nftables layout (created idempotently on first use without duplicating rules):
//!   table inet litehttpd {
//!     set blocked4      { type ipv4_addr; flags timeout; }
//!     set blocked6      { type ipv6_addr; flags timeout; }
//!     # Created lazily on first CIDR ban (Linux >= 4.18 nft_set_rbtree):
//!     set blocked4_cidr { type ipv4_addr; flags interval, timeout; }
//!     set blocked6_cidr { type ipv6_addr; flags interval, timeout; }
//!     chain input    { type filter hook input    priority -1; policy accept;
//!                      ip  saddr @blocked4      drop
//!                      ip6 saddr @blocked6      drop
//!                      ip  saddr @blocked4_cidr drop
//!                      ip6 saddr @blocked6_cidr drop }
//!     chain blockfwd { type filter hook forward  priority -1; policy accept;
//!                      ip  saddr @blocked4      drop
//!                      ip6 saddr @blocked6      drop
//!                      ip  saddr @blocked4_cidr drop
//!                      ip6 saddr @blocked6_cidr drop }
//!   }
//! Element timeouts carry the per-block TTL, so the kernel ages rules out
//! even if this daemon dies (defense in depth alongside the daemon's own
//! expiry sweep). `auto-merge` is deliberately NOT enabled so every CIDR
//! entry stays 1:1 with daemon state and unblocks deterministically.

use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cidr::BanTarget;

const BACKEND_CMD_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CMD_OUTPUT_BYTES: usize = 256 * 1024;

pub trait FirewallBackend: Send + Sync {
    fn init(&self) -> Result<(), String> {
        Ok(())
    }
    fn block(&self, target: &BanTarget, ttl_secs: Option<u64>) -> Result<(), String>;
    fn unblock(&self, target: &BanTarget) -> Result<(), String>;
    fn name(&self) -> &str;
}

pub struct NftablesBackend;
pub struct IptablesBackend;
pub struct NoopBackend;

const ALLOWED_FW_BINS: [&str; 3] = ["nft", "iptables", "ip6tables"];
const TRUSTED_BIN_DIRS: [&str; 4] = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

pub(crate) fn resolve_bin_in_dirs(name: &str, dirs: &[&str]) -> Result<PathBuf, String> {
    if !ALLOWED_FW_BINS.contains(&name) {
        return Err(format!("refusing non-allowlisted binary '{}'", name));
    }
    for dir in dirs {
        let candidate = Path::new(dir).join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "firewall binary '{}' not found in trusted system directories",
        name
    ))
}

pub(crate) fn resolve_trusted_bin(name: &str) -> Result<PathBuf, String> {
    resolve_bin_in_dirs(name, &TRUSTED_BIN_DIRS)
}

fn run_trusted_cmd(bin_name: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    let bin_path = resolve_trusted_bin(bin_name)?;
    let bin_str = bin_path.to_string_lossy();
    run_cmd_bounded(&bin_str, args, timeout)
}

/// Run a child firewall binary with a strict wall-clock timeout and bounded
/// pipe draining so a wedged `nft`/`iptables` call can never stall `op_lock`.
pub(crate) fn run_cmd_bounded(
    bin: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<Output, String> {
    if !Path::new(bin).is_absolute() {
        return Err(format!("refusing non-absolute executable path '{}'", bin));
    }
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = p.take(MAX_CMD_OUTPUT_BYTES as u64).read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = p.take(MAX_CMD_OUTPUT_BYTES as u64).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let mut polls: u32 = 0;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    // Detach reader threads instead of joining so a descendant that
                    // inherited the pipe write-end cannot stall op_lock past deadline.
                    drop(out_handle);
                    drop(err_handle);
                    return Err(format!(
                        "command '{}' timed out after {}ms",
                        bin,
                        timeout.as_millis()
                    ));
                }
                let sleep_ms = if polls < 10 { 1 } else { 10 };
                polls = polls.saturating_add(1);
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(out_handle);
                drop(err_handle);
                return Err(e.to_string());
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Run `nft` for idempotent object setup (`add table` / `add set` / `add chain` / `add rule`)
/// where `File exists` / `already exists` means the object is already in place.
/// NEVER use this for `add element` (see [`nft_add_element_strict`]).
fn nft_ensure_object(args: &[&str]) -> Result<(), String> {
    let out = run_trusted_cmd("nft", args, BACKEND_CMD_TIMEOUT)?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("File exists") || err.contains("already exists") {
        Ok(())
    } else {
        Err(err.trim().to_string())
    }
}

/// Run `nft add element ...` strictly: ANY non-zero exit (including `File exists`
/// or overlapping interval conflict) is returned as an error so a failed delete
/// or kernel conflict can never silently fail open.
fn nft_add_element_strict(args: &[&str]) -> Result<(), String> {
    let out = run_trusted_cmd("nft", args, BACKEND_CMD_TIMEOUT)?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if err.is_empty() {
        Err(format!("nft exited with status {}", out.status))
    } else {
        Err(err)
    }
}

/// Delete a single IP or CIDR element from a named set. Tolerates only
/// missing-element/missing-set errors; real errors fail explicitly.
fn nft_delete_element(set: &str, elem: &str) -> Result<(), String> {
    let element = format!("{{ {} }}", elem);
    let out = run_trusted_cmd(
        "nft",
        &["delete", "element", "inet", "litehttpd", set, &element],
        BACKEND_CMD_TIMEOUT,
    )?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("No such file or directory") || err.contains("does not exist") {
        Ok(())
    } else {
        Err(err.trim().to_string())
    }
}

/// Detect kernel/nftables errors indicating `flags interval, timeout;` is not
/// supported on the current host kernel (requires Linux >= 4.18 `nft_set_rbtree`).
pub(crate) fn is_nft_unsupported_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("operation not supported")
        || lower.contains("not supported")
        || lower.contains("eopnotsupp")
}

/// Exact whitespace-delimited token check against `nft list chain` output so
/// `@blocked4` never false-matches `@blocked4_cidr`, while tolerating optional
/// `counter packets N bytes M` and trailing `# handle N` comments.
pub(crate) fn chain_has_drop_rule(chain_listing: &str, family: &str, set: &str) -> bool {
    let at_set = format!("@{}", set);
    for raw_line in chain_listing.lines() {
        let line = raw_line.split('#').next().unwrap_or("");
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        if tokens[0] == family
            && tokens[1] == "saddr"
            && tokens[2] == at_set
            && tokens[tokens.len() - 1] == "drop"
        {
            let middle = &tokens[3..tokens.len() - 1];
            let only_counter_tokens = middle.iter().all(|t| {
                *t == "counter"
                    || *t == "packets"
                    || *t == "bytes"
                    || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            });
            if only_counter_tokens {
                return true;
            }
        }
    }
    false
}

/// Ensure a drop rule for `@set` exists once in `chain` (prevents unbounded
/// rule duplication across daemon restarts).
fn nft_ensure_drop_rule(chain: &str, family: &str, set: &str) -> Result<(), String> {
    let existing = run_trusted_cmd(
        "nft",
        &["list", "chain", "inet", "litehttpd", chain],
        BACKEND_CMD_TIMEOUT,
    )?;
    if existing.status.success() {
        let stdout = String::from_utf8_lossy(&existing.stdout);
        if chain_has_drop_rule(&stdout, family, set) {
            return Ok(());
        }
    }
    nft_ensure_object(&[
        "add",
        "rule",
        "inet",
        "litehttpd",
        chain,
        family,
        "saddr",
        &format!("@{}", set),
        "drop",
    ])
}

/// Initialize the base single-IP nftables layout (`blocked4` / `blocked6`).
/// Deliberately decoupled from CIDR interval sets so single-IP blocking always
/// works even on older kernels without `flags interval, timeout;`.
fn ensure_nft_layout() -> Result<(), String> {
    static LAYOUT_GUARD: Mutex<bool> = Mutex::new(false);
    let mut done = match LAYOUT_GUARD.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if *done {
        return Ok(());
    }
    nft_ensure_object(&["add", "table", "inet", "litehttpd"])?;
    nft_ensure_object(&[
        "add",
        "set",
        "inet",
        "litehttpd",
        "blocked4",
        "{",
        "type",
        "ipv4_addr;",
        "flags",
        "timeout;",
        "}",
    ])?;
    nft_ensure_object(&[
        "add",
        "set",
        "inet",
        "litehttpd",
        "blocked6",
        "{",
        "type",
        "ipv6_addr;",
        "flags",
        "timeout;",
        "}",
    ])?;
    // Two hook chains: traffic addressed to this host hits INPUT, while
    // DNAT'd traffic (container port maps, gateways, VMs behind NAT)
    // traverses FORWARD — block both so the rule bites in every
    // deployment shape (same approach fail2ban uses).
    nft_ensure_object(&[
        "add",
        "chain",
        "inet",
        "litehttpd",
        "input",
        "{",
        "type",
        "filter",
        "hook",
        "input",
        "priority",
        "-1;",
        "policy",
        "accept;",
        "}",
    ])?;
    nft_ensure_drop_rule("input", "ip", "blocked4")?;
    nft_ensure_drop_rule("input", "ip6", "blocked6")?;

    nft_ensure_object(&[
        "add",
        "chain",
        "inet",
        "litehttpd",
        "blockfwd",
        "{",
        "type",
        "filter",
        "hook",
        "forward",
        "priority",
        "-1;",
        "policy",
        "accept;",
        "}",
    ])?;
    nft_ensure_drop_rule("blockfwd", "ip", "blocked4")?;
    nft_ensure_drop_rule("blockfwd", "ip6", "blocked6")?;

    *done = true;
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CidrLayoutState {
    Uninit,
    Ready,
    Unsupported(String),
}

pub(crate) fn ensure_cidr_layout_with<F>(
    state: &mut CidrLayoutState,
    setup_fn: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
{
    match state {
        CidrLayoutState::Ready => return Ok(()),
        CidrLayoutState::Unsupported(ref reason) => return Err(reason.clone()),
        CidrLayoutState::Uninit => {}
    }

    match setup_fn() {
        Ok(()) => {
            *state = CidrLayoutState::Ready;
            Ok(())
        }
        Err(e) => {
            if is_nft_unsupported_error(&e) {
                let msg = format!(
                    "nftables kernel does not support CIDR interval+timeout sets (requires Linux >= 4.18): {}",
                    e
                );
                *state = CidrLayoutState::Unsupported(msg.clone());
                Err(msg)
            } else {
                // Transient error: keep Uninit so a later call can retry.
                Err(e)
            }
        }
    }
}

/// Lazily initialize the CIDR interval+timeout sets (`blocked4_cidr`,
/// `blocked6_cidr`) and their drop rules. Negatively caches `EOPNOTSUPP` so
/// unsupported kernels fail fast without stalling `BACKEND_OP_LOCK`.
fn ensure_nft_cidr_layout() -> Result<(), String> {
    ensure_nft_layout()?;

    static CIDR_LAYOUT_GUARD: Mutex<CidrLayoutState> = Mutex::new(CidrLayoutState::Uninit);
    let mut state = match CIDR_LAYOUT_GUARD.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    ensure_cidr_layout_with(&mut state, || {
        nft_ensure_object(&[
            "add",
            "set",
            "inet",
            "litehttpd",
            "blocked4_cidr",
            "{",
            "type",
            "ipv4_addr;",
            "flags",
            "interval,",
            "timeout;",
            "}",
        ])?;
        nft_ensure_object(&[
            "add",
            "set",
            "inet",
            "litehttpd",
            "blocked6_cidr",
            "{",
            "type",
            "ipv6_addr;",
            "flags",
            "interval,",
            "timeout;",
            "}",
        ])?;
        nft_ensure_drop_rule("input", "ip", "blocked4_cidr")?;
        nft_ensure_drop_rule("input", "ip6", "blocked6_cidr")?;
        nft_ensure_drop_rule("blockfwd", "ip", "blocked4_cidr")?;
        nft_ensure_drop_rule("blockfwd", "ip6", "blocked6_cidr")?;
        Ok(())
    })
}

/// Which named nftables set a canonical target belongs in.
pub(crate) fn set_for(target: &BanTarget) -> &'static str {
    match target {
        BanTarget::Ip(IpAddr::V4(_)) => "blocked4",
        BanTarget::Ip(IpAddr::V6(_)) => "blocked6",
        BanTarget::Cidr4(_, _) => "blocked4_cidr",
        BanTarget::Cidr6(_, _) => "blocked6_cidr",
    }
}

/// Pick the appropriate iptables binary for an IPv4 or IPv6 target (IP or CIDR).
pub(crate) fn iptables_bin_for(target: &BanTarget) -> &'static str {
    if target.is_ipv4() {
        "iptables"
    } else {
        "ip6tables"
    }
}

/// Serializes kernel firewall mutations (delete+add in nft, -C+-I in iptables)
/// without blocking read-only daemon state queries.
static BACKEND_OP_LOCK: Mutex<()> = Mutex::new(());

fn lock_backend_op() -> std::sync::MutexGuard<'static, ()> {
    match BACKEND_OP_LOCK.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl FirewallBackend for NftablesBackend {
    fn init(&self) -> Result<(), String> {
        let _guard = lock_backend_op();
        ensure_nft_layout()
    }

    fn block(&self, target: &BanTarget, ttl_secs: Option<u64>) -> Result<(), String> {
        let _guard = lock_backend_op();
        if target.is_cidr() {
            ensure_nft_cidr_layout()?;
        } else {
            ensure_nft_layout()?;
        }
        let set = set_for(target);
        let spec = target.to_string();

        // Refresh an existing element's TTL cleanly: nft's `add element` keeps
        // the previous timeout (or errors with File exists on interval sets), so
        // delete first and fail explicitly if a real delete error occurs.
        nft_delete_element(set, &spec)?;

        // "timeout <n>s" element clause; a block without TTL is permanent
        // until explicitly unblocked. TTL 0 = no timeout requested.
        let ttl_str = match ttl_secs {
            Some(t) if t > 0 => format!(" timeout {}s", t),
            _ => String::new(),
        };
        let element = format!("{{ {}{} }}", spec, ttl_str);
        nft_add_element_strict(&["add", "element", "inet", "litehttpd", set, &element])
    }

    fn unblock(&self, target: &BanTarget) -> Result<(), String> {
        let _guard = lock_backend_op();
        let set = set_for(target);
        let spec = target.to_string();
        nft_delete_element(set, &spec)
    }

    fn name(&self) -> &str {
        "nftables"
    }
}

const IPTABLES_CHAINS: [&str; 2] = ["INPUT", "FORWARD"];

fn iptables_block_chain(bin: &str, chain: &str, spec: &str) -> Result<(), String> {
    if run_trusted_cmd(
        bin,
        &["-C", chain, "-s", spec, "-j", "DROP"],
        BACKEND_CMD_TIMEOUT,
    )
    .map(|o| o.status.success())
    .unwrap_or(false)
    {
        return Ok(());
    }
    let out = run_trusted_cmd(
        bin,
        &["-I", chain, "-s", spec, "-j", "DROP"],
        BACKEND_CMD_TIMEOUT,
    )?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn iptables_unblock_chain(bin: &str, chain: &str, spec: &str) -> Result<(), String> {
    for _ in 0..32 {
        let out = run_trusted_cmd(
            bin,
            &["-D", chain, "-s", spec, "-j", "DROP"],
            BACKEND_CMD_TIMEOUT,
        )?;
        if out.status.success() {
            continue;
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("Bad rule") || err.contains("matching") || err.contains("does not exist") {
            return Ok(());
        }
        return Err(err.trim().to_string());
    }
    Ok(())
}

impl FirewallBackend for IptablesBackend {
    fn block(&self, target: &BanTarget, ttl_secs: Option<u64>) -> Result<(), String> {
        let _guard = lock_backend_op();
        // iptables has no native per-rule timeout; the daemon's expiry
        // sweep removes the rule when the block entry lapses.
        let _ = ttl_secs;
        let bin = iptables_bin_for(target);
        let spec = target.to_string();
        let mut applied: Vec<&str> = Vec::new();
        for chain in IPTABLES_CHAINS {
            if let Err(e) = iptables_block_chain(bin, chain, &spec) {
                for prev in applied {
                    let _ = iptables_unblock_chain(bin, prev, &spec);
                }
                return Err(e);
            }
            applied.push(chain);
        }
        Ok(())
    }

    fn unblock(&self, target: &BanTarget) -> Result<(), String> {
        let _guard = lock_backend_op();
        let bin = iptables_bin_for(target);
        let spec = target.to_string();
        let mut first_err: Option<String> = None;
        for chain in IPTABLES_CHAINS {
            if let Err(e) = iptables_unblock_chain(bin, chain, &spec) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn name(&self) -> &str {
        "iptables"
    }
}

impl FirewallBackend for NoopBackend {
    fn block(&self, _target: &BanTarget, _ttl_secs: Option<u64>) -> Result<(), String> {
        Ok(())
    }
    fn unblock(&self, _target: &BanTarget) -> Result<(), String> {
        Ok(())
    }
    fn name(&self) -> &str {
        "noop"
    }
}

pub fn detect() -> Box<dyn FirewallBackend + Send + Sync> {
    if run_trusted_cmd("nft", &["list", "tables"], BACKEND_CMD_TIMEOUT)
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        Box::new(NftablesBackend)
    } else if run_trusted_cmd("iptables", &["-L"], BACKEND_CMD_TIMEOUT)
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        Box::new(IptablesBackend)
    } else {
        eprintln!("warning: no firewall backend detected, using noop");
        Box::new(NoopBackend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cidr::{parse_target, DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6};

    #[test]
    fn selects_v4_v6_ip_and_cidr_sets_and_binaries() {
        let v4_ip = parse_target("203.0.113.5", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();
        let v6_ip = parse_target("2001:db8::1", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();
        let v4_cidr =
            parse_target("203.0.113.0/24", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();
        let v6_cidr =
            parse_target("2001:db8::/32", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();

        assert_eq!(set_for(&v4_ip), "blocked4");
        assert_eq!(set_for(&v6_ip), "blocked6");
        assert_eq!(set_for(&v4_cidr), "blocked4_cidr");
        assert_eq!(set_for(&v6_cidr), "blocked6_cidr");

        assert_eq!(iptables_bin_for(&v4_ip), "iptables");
        assert_eq!(iptables_bin_for(&v4_cidr), "iptables");
        assert_eq!(iptables_bin_for(&v6_ip), "ip6tables");
        assert_eq!(iptables_bin_for(&v6_cidr), "ip6tables");
    }

    #[test]
    fn chain_drop_rule_token_matching_distinguishes_blocked4_from_cidr_set() {
        let only_cidr = "\
table inet litehttpd {
    chain input {
        type filter hook input priority filter - 1; policy accept;
        ip saddr @blocked4_cidr drop
        ip6 saddr @blocked6_cidr counter packets 12 bytes 840 drop # handle 9
    }
}";
        assert!(!chain_has_drop_rule(only_cidr, "ip", "blocked4"));
        assert!(!chain_has_drop_rule(only_cidr, "ip6", "blocked6"));
        assert!(chain_has_drop_rule(only_cidr, "ip", "blocked4_cidr"));
        assert!(chain_has_drop_rule(only_cidr, "ip6", "blocked6_cidr"));

        let restricted_rule = "\
table inet litehttpd {
    chain input {
        tcp dport 80 ip saddr @blocked4 drop
        ip saddr @blocked4 accept
        ip saddr @blocked4 log drop
    }
}";
        assert!(!chain_has_drop_rule(restricted_rule, "ip", "blocked4"));

        let both = "\
table inet litehttpd {
    chain input {
        ip saddr @blocked4 drop # handle 3
        ip saddr @blocked4_cidr drop # handle 4
    }
}";
        assert!(chain_has_drop_rule(both, "ip", "blocked4"));
        assert!(chain_has_drop_rule(both, "ip", "blocked4_cidr"));
    }

    #[test]
    fn cidr_layout_three_state_machine_caches_eopnotsupp_and_retries_transient() {
        let mut st = CidrLayoutState::Uninit;
        let mut calls = 0usize;

        // Transient error keeps Uninit so a retry runs setup again.
        let r1 = ensure_cidr_layout_with(&mut st, || {
            calls += 1;
            Err("command 'nft' timed out after 5000ms".to_string())
        });
        assert!(r1.is_err());
        assert_eq!(st, CidrLayoutState::Uninit);
        assert_eq!(calls, 1);

        // Permanent EOPNOTSUPP transitions to Unsupported and is cached.
        let r2 = ensure_cidr_layout_with(&mut st, || {
            calls += 1;
            Err("Error: Could not process rule: Operation not supported".to_string())
        });
        assert!(r2.unwrap_err().contains("requires Linux >= 4.18"));
        assert!(matches!(st, CidrLayoutState::Unsupported(_)));
        assert_eq!(calls, 2);

        // Subsequent call MUST fast-fail from cache without invoking setup_fn.
        let r3 = ensure_cidr_layout_with(&mut st, || {
            calls += 1;
            Ok(())
        });
        assert!(r3.is_err());
        assert_eq!(calls, 2);

        // Separate state machine transitioning Uninit -> Ready caches success.
        let mut st2 = CidrLayoutState::Uninit;
        let mut calls2 = 0usize;
        assert!(ensure_cidr_layout_with(&mut st2, || {
            calls2 += 1;
            Ok(())
        })
        .is_ok());
        assert_eq!(st2, CidrLayoutState::Ready);
        assert!(ensure_cidr_layout_with(&mut st2, || {
            calls2 += 1;
            Err("should not run".to_string())
        })
        .is_ok());
        assert_eq!(calls2, 1);
    }

    #[test]
    fn noop_backend_succeeds_and_reports_name() {
        let noop = NoopBackend;
        let v4 = parse_target("203.0.113.1", 16, 32).unwrap();
        let v6 = parse_target("2001:db8::1", 16, 32).unwrap();
        let cidr = parse_target("203.0.113.0/24", 16, 32).unwrap();
        assert_eq!(noop.name(), "noop");
        assert!(noop.block(&v4, Some(60)).is_ok());
        assert!(noop.block(&v6, None).is_ok());
        assert!(noop.block(&cidr, Some(300)).is_ok());
        assert!(noop.unblock(&v4).is_ok());
        assert!(noop.unblock(&cidr).is_ok());
    }

    #[test]
    fn bounded_subprocess_enforces_timeout() {
        let ok = run_cmd_bounded("/bin/sh", &["-c", "echo hi"], Duration::from_secs(2)).unwrap();
        assert!(ok.status.success());
        assert_eq!(String::from_utf8_lossy(&ok.stdout).trim(), "hi");

        let err =
            run_cmd_bounded("/bin/sh", &["-c", "sleep 5"], Duration::from_millis(120)).unwrap_err();
        assert!(err.contains("timed out"), "unexpected err: {}", err);

        let rel_err =
            run_cmd_bounded("sh", &["-c", "echo hi"], Duration::from_secs(1)).unwrap_err();
        assert!(
            rel_err.contains("non-absolute"),
            "unexpected err: {}",
            rel_err
        );
    }

    #[test]
    fn trusted_bin_resolver_enforces_allowlist_and_fixed_dirs() {
        let base = std::env::temp_dir().join(format!("litehttpd-fw-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let d1 = base.join("d1");
        let d2 = base.join("d2");
        std::fs::create_dir_all(&d1).unwrap();
        std::fs::create_dir_all(&d2).unwrap();
        let fake_nft = d2.join("nft");
        std::fs::write(&fake_nft, b"").unwrap();

        let d1s = d1.to_string_lossy().into_owned();
        let d2s = d2.to_string_lossy().into_owned();
        assert_eq!(resolve_bin_in_dirs("nft", &[&d1s, &d2s]).unwrap(), fake_nft);
        assert!(resolve_bin_in_dirs("iptables", &[&d1s, &d2s]).is_err());
        assert!(resolve_bin_in_dirs("../nft", &[&d1s, &d2s]).is_err());
        assert!(resolve_bin_in_dirs("/usr/sbin/nft", &[&d1s, &d2s]).is_err());
        assert!(resolve_bin_in_dirs("sh", &[&d1s, &d2s]).is_err());
        assert!(resolve_trusted_bin("sh").is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
