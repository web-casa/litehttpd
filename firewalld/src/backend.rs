//! Firewall backend abstraction: nftables, iptables/ip6tables, or no-op.
//!
//! nftables layout (created idempotently on first use without duplicating rules):
//!   table inet litehttpd {
//!     set blocked4 { type ipv4_addr; flags timeout; }
//!     set blocked6 { type ipv6_addr; flags timeout; }
//!     chain input { type filter hook input priority -1; policy accept;
//!                   ip  saddr @blocked4 drop
//!                   ip6 saddr @blocked6 drop }
//!     chain blockfwd { type filter hook forward priority -1; policy accept;
//!                      ip  saddr @blocked4 drop
//!                      ip6 saddr @blocked6 drop }
//!   }
//! Element timeouts carry the per-block TTL, so the kernel ages rules out
//! even if this daemon dies (defense in depth alongside the daemon's own
//! expiry sweep).

use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;

pub trait FirewallBackend: Send + Sync {
    fn block(&self, ip: &str, ttl_secs: Option<u64>) -> Result<(), String>;
    fn unblock(&self, ip: &str) -> Result<(), String>;
    fn name(&self) -> &str;
}

pub struct NftablesBackend;
pub struct IptablesBackend;
pub struct NoopBackend;

/// Run `nft` and treat "already exists" as success (idempotent setup).
fn nft_ok(args: &[&str]) -> Result<(), String> {
    let out = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("File exists") || err.contains("already exists") {
        Ok(())
    } else {
        Err(err.to_string())
    }
}

/// Ensure a drop rule for `@set` exists once in `chain` (prevents unbounded
/// rule duplication across daemon restarts).
fn nft_ensure_drop_rule(chain: &str, family: &str, set: &str) -> Result<(), String> {
    let existing = Command::new("nft")
        .args(["list", "chain", "inet", "litehttpd", chain])
        .output()
        .map_err(|e| e.to_string())?;
    let expected = format!("{} saddr @{} drop", family, set);
    if existing.status.success() {
        let stdout = String::from_utf8_lossy(&existing.stdout);
        if stdout.contains(&expected) {
            return Ok(());
        }
    }
    nft_ok(&[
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

fn ensure_nft_layout() -> Result<(), String> {
    static LAYOUT_GUARD: Mutex<bool> = Mutex::new(false);
    let mut done = match LAYOUT_GUARD.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if *done {
        return Ok(());
    }
    nft_ok(&["add", "table", "inet", "litehttpd"])?;
    nft_ok(&[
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
    nft_ok(&[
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
    nft_ok(&[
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

    nft_ok(&[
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

/// Which named set an IP belongs in (v4/v6 are distinct nft types).
pub(crate) fn set_for(ip: &str) -> Result<&'static str, String> {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Ok("blocked4"),
        Ok(IpAddr::V6(_)) => Ok("blocked6"),
        Err(_) => Err(format!("invalid IP: {}", ip)),
    }
}

/// Pick the appropriate iptables binary for an IPv4 or IPv6 address.
pub(crate) fn iptables_bin_for(ip: &str) -> Result<&'static str, String> {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Ok("iptables"),
        Ok(IpAddr::V6(_)) => Ok("ip6tables"),
        Err(_) => Err(format!("invalid IP: {}", ip)),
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
    fn block(&self, ip: &str, ttl_secs: Option<u64>) -> Result<(), String> {
        let _guard = lock_backend_op();
        ensure_nft_layout()?;
        let set = set_for(ip)?;
        // Refresh an existing element's TTL cleanly: nft's `add element`
        // keeps the previous timeout on an already-present entry, so delete
        // first (best-effort) and then add with the requested timeout.
        let del_el = format!("{{ {} }}", ip);
        let _ = Command::new("nft")
            .args(["delete", "element", "inet", "litehttpd", set, &del_el])
            .output();

        // "timeout <n>s" element clause; a block without TTL is permanent
        // until explicitly unblocked. TTL 0 = no timeout requested.
        let ttl_str = match ttl_secs {
            Some(t) if t > 0 => format!(" timeout {}s", t),
            _ => String::new(),
        };
        let element = format!("{{ {}{} }}", ip, ttl_str);
        nft_ok(&["add", "element", "inet", "litehttpd", set, &element])
    }

    fn unblock(&self, ip: &str) -> Result<(), String> {
        let _guard = lock_backend_op();
        let set = set_for(ip)?;
        let element = format!("{{ {} }}", ip);
        let out = Command::new("nft")
            .args(["delete", "element", "inet", "litehttpd", set, &element])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("No such file or directory") || err.contains("does not exist") {
            Ok(())
        } else {
            Err(err.to_string())
        }
    }

    fn name(&self) -> &str {
        "nftables"
    }
}

const IPTABLES_CHAINS: [&str; 2] = ["INPUT", "FORWARD"];

fn iptables_block_chain(bin: &str, chain: &str, ip: &str) -> Result<(), String> {
    if Command::new(bin)
        .args(["-C", chain, "-s", ip, "-j", "DROP"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return Ok(());
    }
    let out = Command::new(bin)
        .args(["-I", chain, "-s", ip, "-j", "DROP"])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

fn iptables_unblock_chain(bin: &str, chain: &str, ip: &str) -> Result<(), String> {
    for _ in 0..32 {
        let out = Command::new(bin)
            .args(["-D", chain, "-s", ip, "-j", "DROP"])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            continue;
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("Bad rule") || err.contains("matching") || err.contains("does not exist") {
            return Ok(());
        }
        return Err(err.to_string());
    }
    Ok(())
}

impl FirewallBackend for IptablesBackend {
    fn block(&self, ip: &str, ttl_secs: Option<u64>) -> Result<(), String> {
        let _guard = lock_backend_op();
        // iptables has no native per-rule timeout; the daemon's expiry
        // sweep removes the rule when the block entry lapses.
        let _ = ttl_secs;
        let bin = iptables_bin_for(ip)?;
        let mut applied: Vec<&str> = Vec::new();
        for chain in IPTABLES_CHAINS {
            if let Err(e) = iptables_block_chain(bin, chain, ip) {
                for prev in applied {
                    let _ = iptables_unblock_chain(bin, prev, ip);
                }
                return Err(e);
            }
            applied.push(chain);
        }
        Ok(())
    }

    fn unblock(&self, ip: &str) -> Result<(), String> {
        let _guard = lock_backend_op();
        let bin = iptables_bin_for(ip)?;
        let mut first_err: Option<String> = None;
        for chain in IPTABLES_CHAINS {
            if let Err(e) = iptables_unblock_chain(bin, chain, ip) {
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
    fn block(&self, _ip: &str, _ttl_secs: Option<u64>) -> Result<(), String> {
        Ok(())
    }
    fn unblock(&self, _ip: &str) -> Result<(), String> {
        Ok(())
    }
    fn name(&self) -> &str {
        "noop"
    }
}

pub fn detect() -> Box<dyn FirewallBackend + Send + Sync> {
    if Command::new("nft")
        .args(["list", "tables"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        Box::new(NftablesBackend)
    } else if Command::new("iptables")
        .arg("-L")
        .output()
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

    #[test]
    fn selects_v4_and_v6_sets_and_binaries() {
        assert_eq!(set_for("203.0.113.5").unwrap(), "blocked4");
        assert_eq!(set_for("2001:db8::1").unwrap(), "blocked6");
        assert!(set_for("not-an-ip").is_err());

        assert_eq!(iptables_bin_for("203.0.113.5").unwrap(), "iptables");
        assert_eq!(iptables_bin_for("2001:db8::1").unwrap(), "ip6tables");
        assert!(iptables_bin_for("bad").is_err());
    }

    #[test]
    fn rejects_injection_payloads_in_backend_routing() {
        for bad in [
            "203.0.113.5; rm -rf /",
            "203.0.113.5\n",
            "203.0.113.5 } ; flush ruleset",
            "",
        ] {
            assert!(set_for(bad).is_err(), "set_for accepted {:?}", bad);
            assert!(
                iptables_bin_for(bad).is_err(),
                "iptables_bin_for accepted {:?}",
                bad
            );
        }
    }

    #[test]
    fn noop_backend_succeeds_and_reports_name() {
        let noop = NoopBackend;
        assert_eq!(noop.name(), "noop");
        assert!(noop.block("203.0.113.1", Some(60)).is_ok());
        assert!(noop.block("2001:db8::1", None).is_ok());
        assert!(noop.unblock("203.0.113.1").is_ok());
    }
}
