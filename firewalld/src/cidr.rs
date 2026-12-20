//! Canonical IP and CIDR target parsing, overlap detection, and protected-range
//! enforcement for `litehttpd-firewalld`.
//!
//! Compatibility contract (`AGENTS.md` §3):
//! - Pure `std` only (zero external crates), MSRV Rust 1.75.0 (`edition = "2021"`).
//! - Does NOT call post-1.75 `std` APIs (e.g. `Ipv6Addr::to_ipv4_mapped`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_MIN_CIDR_V4: u8 = 16;
pub const ABSOLUTE_MIN_CIDR_V4: u8 = 8;
pub const DEFAULT_MIN_CIDR_V6: u8 = 32;
pub const ABSOLUTE_MIN_CIDR_V6: u8 = 16;

/// Canonical firewall ban target.
///
/// Invariants guaranteed by [`parse_target`]:
/// - `Ip(IpAddr::V6(_))` is never IPv4-mapped (`::ffff:a.b.c.d` unwraps to `Ip(IpAddr::V4(_))`).
/// - `Cidr4(net, prefix)` always has `prefix <= 31` (`/32` normalizes to `Ip(V4)`)
///   and all host bits cleared.
/// - `Cidr6(net, prefix)` always has `prefix <= 127` (`/128` normalizes to `Ip(V6)` or `Ip(V4)`)
///   and all host bits cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BanTarget {
    Ip(IpAddr),
    Cidr4(Ipv4Addr, u8),
    Cidr6(Ipv6Addr, u8),
}

impl fmt::Display for BanTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BanTarget::Ip(ip) => write!(f, "{}", ip),
            BanTarget::Cidr4(net, prefix) => write!(f, "{}/{}", net, prefix),
            BanTarget::Cidr6(net, prefix) => write!(f, "{}/{}", net, prefix),
        }
    }
}

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) via octet inspection for Rust 1.75.0 MSRV.
pub fn ipv4_mapped(v6: Ipv6Addr) -> Option<Ipv4Addr> {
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
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match ipv4_mapped(v6) {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix)
    }
}

#[inline]
fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        !0u128
    } else {
        !0u128 << (128 - prefix)
    }
}

fn parse_strict_prefix(raw: &str) -> Option<u8> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse::<u8>().ok()
}

/// Parse a single IP or canonical CIDR target.
///
/// - Rejects command-injection payloads, whitespace, malformed prefixes, and
///   non-canonical CIDRs with non-zero host bits (returning a hint with the
///   canonical network address).
/// - Normalizes `/32` -> `Ip(V4)`, `/128` -> `Ip(V6)` (or `Ip(V4)` if IPv4-mapped),
///   and `::ffff:a.b.c.d` -> `Ip(V4)`.
/// - Enforces minimum CIDR prefix lengths `min_v4` (for IPv4 CIDRs) and `min_v6`
///   (for IPv6 CIDRs).
pub fn parse_target(raw: &str, min_v4: u8, min_v6: u8) -> Result<BanTarget, String> {
    if raw.is_empty() {
        return Err("invalid IP/CIDR address".to_string());
    }

    match raw.split_once('/') {
        None => {
            let ip: IpAddr = raw
                .parse()
                .map_err(|_| "invalid IP/CIDR address".to_string())?;
            Ok(BanTarget::Ip(canonical_ip(ip)))
        }
        Some((addr_str, prefix_str)) => {
            let ip: IpAddr = addr_str
                .parse()
                .map_err(|_| "invalid IP/CIDR address".to_string())?;
            let prefix = parse_strict_prefix(prefix_str)
                .ok_or_else(|| format!("invalid CIDR prefix '/{}'", prefix_str))?;

            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!(
                            "invalid IPv4 CIDR prefix /{} (must be {}..=32)",
                            prefix, min_v4
                        ));
                    }
                    if prefix == 32 {
                        return Ok(BanTarget::Ip(IpAddr::V4(v4)));
                    }
                    if prefix < min_v4 {
                        return Err(format!(
                            "IPv4 CIDR prefix /{} is too broad (minimum allowed: /{})",
                            prefix, min_v4
                        ));
                    }
                    let bits = u32::from(v4);
                    let masked = bits & ipv4_mask(prefix);
                    if bits != masked {
                        let canonical_net = Ipv4Addr::from(masked);
                        return Err(format!(
                            "non-canonical CIDR '{}': host bits are set (use {}/{})",
                            raw, canonical_net, prefix
                        ));
                    }
                    Ok(BanTarget::Cidr4(v4, prefix))
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!(
                            "invalid IPv6 CIDR prefix /{} (must be {}..=128)",
                            prefix, min_v6
                        ));
                    }
                    if prefix == 128 {
                        return Ok(BanTarget::Ip(canonical_ip(IpAddr::V6(v6))));
                    }
                    if prefix < min_v6 {
                        return Err(format!(
                            "IPv6 CIDR prefix /{} is too broad (minimum allowed: /{})",
                            prefix, min_v6
                        ));
                    }
                    let bits = u128::from(v6);
                    let masked = bits & ipv6_mask(prefix);
                    if bits != masked {
                        let canonical_net = Ipv6Addr::from(masked);
                        return Err(format!(
                            "non-canonical CIDR '{}': host bits are set (use {}/{})",
                            raw, canonical_net, prefix
                        ));
                    }
                    Ok(BanTarget::Cidr6(v6, prefix))
                }
            }
        }
    }
}

impl BanTarget {
    pub fn is_cidr(&self) -> bool {
        matches!(self, BanTarget::Cidr4(_, _) | BanTarget::Cidr6(_, _))
    }

    pub fn is_ipv4(&self) -> bool {
        matches!(self, BanTarget::Ip(IpAddr::V4(_)) | BanTarget::Cidr4(_, _))
    }

    pub fn prefix_len(&self) -> u8 {
        match self {
            BanTarget::Ip(IpAddr::V4(_)) => 32,
            BanTarget::Ip(IpAddr::V6(_)) => 128,
            BanTarget::Cidr4(_, p) => *p,
            BanTarget::Cidr6(_, p) => *p,
        }
    }

    fn as_v4_net(&self) -> Option<(u32, u8)> {
        match self {
            BanTarget::Ip(IpAddr::V4(v4)) => Some((u32::from(*v4), 32)),
            BanTarget::Cidr4(net, p) => Some((u32::from(*net), *p)),
            _ => None,
        }
    }

    fn as_v6_net(&self) -> Option<(u128, u8)> {
        match self {
            BanTarget::Ip(IpAddr::V6(v6)) => Some((u128::from(*v6), 128)),
            BanTarget::Cidr6(net, p) => Some((u128::from(*net), *p)),
            _ => None,
        }
    }

    /// Returns `true` if `self` and `other` share at least one address
    /// (covers IP↔IP, IP↔CIDR, and CIDR↔CIDR uniformly).
    pub fn overlaps(&self, other: &BanTarget) -> bool {
        if let (Some((a, ap)), Some((b, bp))) = (self.as_v4_net(), other.as_v4_net()) {
            let mask = ipv4_mask(ap.min(bp));
            return (a & mask) == (b & mask);
        }
        if let (Some((a, ap)), Some((b, bp))) = (self.as_v6_net(), other.as_v6_net()) {
            let mask = ipv6_mask(ap.min(bp));
            return (a & mask) == (b & mask);
        }
        false
    }

    /// Returns `true` if `self` is a superset of (or equal to) `other`,
    /// i.e. every address covered by `other` is also covered by `self`.
    /// Covers IP↔IP, CIDR↔IP, and CIDR↔CIDR uniformly.
    pub fn contains(&self, other: &BanTarget) -> bool {
        if let (Some((a, ap)), Some((b, bp))) = (self.as_v4_net(), other.as_v4_net()) {
            if ap > bp {
                return false;
            }
            let mask = ipv4_mask(ap);
            return (a & mask) == (b & mask);
        }
        if let (Some((a, ap)), Some((b, bp))) = (self.as_v6_net(), other.as_v6_net()) {
            if ap > bp {
                return false;
            }
            let mask = ipv6_mask(ap);
            return (a & mask) == (b & mask);
        }
        false
    }

    /// Returns the built-in reserved/loopback/multicast protected targets
    /// that can never be banned or dynamically removed.
    pub fn builtin_protected_targets() -> Vec<BanTarget> {
        const BUILTIN_PROTECTED_V4: [(Ipv4Addr, u8); 6] = [
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(0, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(255, 255, 255, 255), 32),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
        ];

        const BUILTIN_PROTECTED_V6: [(Ipv6Addr, u8); 5] = [
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128),
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
        ];

        let mut out = Vec::with_capacity(BUILTIN_PROTECTED_V4.len() + BUILTIN_PROTECTED_V6.len());
        for (net, prefix) in BUILTIN_PROTECTED_V4 {
            out.push(if prefix == 32 {
                BanTarget::Ip(IpAddr::V4(net))
            } else {
                BanTarget::Cidr4(net, prefix)
            });
        }
        for (net, prefix) in BUILTIN_PROTECTED_V6 {
            out.push(if prefix == 128 {
                BanTarget::Ip(IpAddr::V6(net))
            } else {
                BanTarget::Cidr6(net, prefix)
            });
        }
        out
    }

    /// Check whether this target overlaps any built-in reserved/loopback range
    /// or any operator-configured protected IP/CIDR. Returns the conflicting
    /// protected range/IP string if blocked.
    pub fn protected_conflict(&self, extra_protected: &[BanTarget]) -> Option<String> {
        for prot in extra_protected {
            if self.overlaps(prot) {
                return Some(prot.to_string());
            }
        }
        for builtin in Self::builtin_protected_targets() {
            if self.overlaps(&builtin) {
                return Some(builtin.to_string());
            }
        }
        None
    }
}

/// Parse `LITEHTTPD_FW_MIN_CIDR_V4` and `LITEHTTPD_FW_MIN_CIDR_V6` values.
/// Fails closed on any non-numeric or out-of-range value.
pub fn parse_min_cidr_limits(
    raw_v4: Option<&str>,
    raw_v6: Option<&str>,
) -> Result<(u8, u8), String> {
    let min_v4 = match raw_v4.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_MIN_CIDR_V4,
        Some(s) => {
            let v = parse_strict_prefix(s).ok_or_else(|| {
                format!(
                    "invalid LITEHTTPD_FW_MIN_CIDR_V4='{}': must be an integer in {}..=32",
                    s, ABSOLUTE_MIN_CIDR_V4
                )
            })?;
            if !(ABSOLUTE_MIN_CIDR_V4..=32).contains(&v) {
                return Err(format!(
                    "LITEHTTPD_FW_MIN_CIDR_V4={} out of range (allowed: {}..=32)",
                    v, ABSOLUTE_MIN_CIDR_V4
                ));
            }
            v
        }
    };

    let min_v6 = match raw_v6.map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_MIN_CIDR_V6,
        Some(s) => {
            let v = parse_strict_prefix(s).ok_or_else(|| {
                format!(
                    "invalid LITEHTTPD_FW_MIN_CIDR_V6='{}': must be an integer in {}..=128",
                    s, ABSOLUTE_MIN_CIDR_V6
                )
            })?;
            if !(ABSOLUTE_MIN_CIDR_V6..=128).contains(&v) {
                return Err(format!(
                    "LITEHTTPD_FW_MIN_CIDR_V6={} out of range (allowed: {}..=128)",
                    v, ABSOLUTE_MIN_CIDR_V6
                ));
            }
            v
        }
    };

    Ok((min_v4, min_v6))
}

pub fn load_min_cidr_limits() -> Result<(u8, u8), String> {
    let raw_v4 = std::env::var("LITEHTTPD_FW_MIN_CIDR_V4").ok();
    let raw_v6 = std::env::var("LITEHTTPD_FW_MIN_CIDR_V6").ok();
    parse_min_cidr_limits(raw_v4.as_deref(), raw_v6.as_deref())
}

/// Parse `LITEHTTPD_FW_PROTECTED_IPS` supporting both single IPs and canonical CIDRs.
/// Fails closed if ANY token is malformed or has non-canonical host bits.
pub fn parse_protected_targets(raw: &str) -> Result<Vec<BanTarget>, String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ' ', '\t']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Protected ranges may be broader than the ban floor (e.g. 10.0.0.0/8, fc00::/7),
        // so allow /1..=/32 and /1..=/128 while still requiring canonical host bits.
        let target = parse_target(trimmed, 1, 1).map_err(|e| {
            format!(
                "invalid LITEHTTPD_FW_PROTECTED_IPS entry '{}': {}",
                trimmed, e
            )
        })?;
        out.push(target);
    }
    Ok(out)
}

pub fn load_protected_targets() -> Result<Vec<BanTarget>, String> {
    match std::env::var("LITEHTTPD_FW_PROTECTED_IPS") {
        Ok(raw) if !raw.trim().is_empty() => parse_protected_targets(&raw),
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_canonical_ips_cidrs_and_normalizes_host_prefixes() {
        assert_eq!(
            parse_target("203.0.113.5", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap(),
            BanTarget::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_target("203.0.113.5/32", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap(),
            BanTarget::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_target(
                "::ffff:203.0.113.5",
                DEFAULT_MIN_CIDR_V4,
                DEFAULT_MIN_CIDR_V6
            )
            .unwrap(),
            BanTarget::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_target(
                "::ffff:203.0.113.5/128",
                DEFAULT_MIN_CIDR_V4,
                DEFAULT_MIN_CIDR_V6
            )
            .unwrap(),
            BanTarget::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        );
        assert_eq!(
            parse_target(
                "2001:0db8::0001/128",
                DEFAULT_MIN_CIDR_V4,
                DEFAULT_MIN_CIDR_V6
            )
            .unwrap()
            .to_string(),
            "2001:db8::1"
        );
        let c4 = parse_target("203.0.113.0/24", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();
        assert!(c4.is_cidr());
        assert!(c4.is_ipv4());
        assert_eq!(c4.to_string(), "203.0.113.0/24");

        let c6 = parse_target("2001:0db8::/32", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap();
        assert!(c6.is_cidr());
        assert!(!c6.is_ipv4());
        assert_eq!(c6.to_string(), "2001:db8::/32");
    }

    #[test]
    fn strictly_rejects_non_canonical_host_bits_with_hint() {
        let err4 =
            parse_target("203.0.113.55/24", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap_err();
        assert!(err4.contains("non-canonical CIDR"), "got: {}", err4);
        assert!(err4.contains("use 203.0.113.0/24"), "got: {}", err4);

        let err6 =
            parse_target("2001:db8::1/64", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap_err();
        assert!(err6.contains("non-canonical CIDR"), "got: {}", err6);
        assert!(err6.contains("use 2001:db8::/64"), "got: {}", err6);
    }

    #[test]
    fn enforces_prefix_bounds_and_rejects_malformed_or_injection_inputs() {
        // Too broad for defaults (/16 for v4, /32 for v6)
        let e_v4 =
            parse_target("198.51.0.0/15", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap_err();
        assert!(e_v4.contains("too broad"), "got: {}", e_v4);
        let e_v6 =
            parse_target("2001:db8::/31", DEFAULT_MIN_CIDR_V4, DEFAULT_MIN_CIDR_V6).unwrap_err();
        assert!(e_v6.contains("too broad"), "got: {}", e_v6);

        // Relaxed limits permit /8 and /16
        assert!(parse_target("198.0.0.0/8", 8, 16).is_ok());
        assert!(parse_target("2001::/16", 8, 16).is_ok());

        for bad in [
            "",
            "203.0.113.0/33",
            "203.0.113.0/+24",
            "203.0.113.0/024",
            "203.0.113.0/24/8",
            "203.0.113.0/",
            "2001:db8::/129",
            "203.0.113.5; rm -rf /",
            "203.0.113.5\n",
            "203.0.113.0/24 } ; flush ruleset",
            "example.com/24",
        ] {
            assert!(
                parse_target(bad, 8, 16).is_err(),
                "expected rejection for {:?}",
                bad
            );
        }
    }

    #[test]
    fn overlap_detection_covers_ip_cidr_and_cidr_cidr() {
        let ip_in = parse_target("203.0.113.42", 16, 32).unwrap();
        let ip_out = parse_target("203.0.114.42", 16, 32).unwrap();
        let net24 = parse_target("203.0.113.0/24", 16, 32).unwrap();
        let net25 = parse_target("203.0.113.0/25", 16, 32).unwrap();
        let net25_hi = parse_target("203.0.113.128/25", 16, 32).unwrap();
        let net16 = parse_target("203.0.0.0/16", 16, 32).unwrap();
        let v6 = parse_target("2001:db8::/32", 16, 32).unwrap();
        let v6_sub = parse_target("2001:db8:1::/48", 16, 32).unwrap();
        let v6_ip = parse_target("2001:db8:1::9", 16, 32).unwrap();

        assert!(net24.overlaps(&ip_in));
        assert!(ip_in.overlaps(&net24));
        assert!(!net24.overlaps(&ip_out));
        assert!(net24.overlaps(&net25));
        assert!(net25.overlaps(&net24));
        assert!(net16.overlaps(&net24));
        assert!(!net25.overlaps(&net25_hi));
        assert!(!net24.overlaps(&v6));
        assert!(v6.overlaps(&v6_sub));
        assert!(v6_sub.overlaps(&v6_ip));
        assert!(v6.overlaps(&v6_ip));
    }

    #[test]
    fn contains_distinguishes_parent_subset_and_exact_match() {
        let ip_in = parse_target("203.0.113.42", 16, 32).unwrap();
        let ip_same = parse_target("::ffff:203.0.113.42/128", 16, 32).unwrap();
        let ip_out = parse_target("203.0.114.42", 16, 32).unwrap();
        let net24 = parse_target("203.0.113.0/24", 16, 32).unwrap();
        let net25 = parse_target("203.0.113.0/25", 16, 32).unwrap();
        let net25_hi = parse_target("203.0.113.128/25", 16, 32).unwrap();
        let net16 = parse_target("203.0.0.0/16", 16, 32).unwrap();
        let v6_32 = parse_target("2001:db8::/32", 16, 32).unwrap();
        let v6_48 = parse_target("2001:db8:1::/48", 16, 32).unwrap();
        let v6_ip = parse_target("2001:db8:1::9", 16, 32).unwrap();

        // Exact matches (including unwrapped IPv4-mapped IPv6)
        assert!(ip_in.contains(&ip_same));
        assert!(ip_same.contains(&ip_in));
        assert!(net24.contains(&net24));
        assert!(v6_48.contains(&v6_48));

        // Strict parent contains child, child does NOT contain parent
        assert!(net24.contains(&ip_in));
        assert!(!ip_in.contains(&net24));
        assert!(net24.contains(&net25));
        assert!(!net25.contains(&net24));
        assert!(net16.contains(&net24));
        assert!(!net24.contains(&net16));
        assert!(net16.contains(&ip_in));
        assert!(!ip_in.contains(&net16));

        // Disjoint and cross-family never contain
        assert!(!net24.contains(&ip_out));
        assert!(!net25.contains(&net25_hi));
        assert!(!net25_hi.contains(&net25));
        assert!(!net24.contains(&v6_32));
        assert!(!v6_32.contains(&net24));

        // IPv6 hierarchy
        assert!(v6_32.contains(&v6_48));
        assert!(!v6_48.contains(&v6_32));
        assert!(v6_48.contains(&v6_ip));
        assert!(!v6_ip.contains(&v6_48));
        assert!(v6_32.contains(&v6_ip));
        assert!(!v6_ip.contains(&v6_32));
    }

    #[test]
    fn protected_conflict_catches_builtin_and_operator_cidrs() {
        let extra =
            parse_protected_targets("198.51.100.1, 10.0.0.0/8, 2001:db8:ffff::/48").unwrap();
        assert_eq!(extra.len(), 3);

        // Built-in reserved ranges
        assert!(parse_target("127.0.0.1", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("127.0.0.0/16", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("169.254.0.0/16", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("224.0.0.0/16", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("240.0.0.0/16", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("fe80::/64", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        assert!(parse_target("ff00::/32", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());
        // IPv4-mapped IPv6 subnet is blocked via ::ffff:0:0/96
        assert!(parse_target("::ffff:203.0.113.0/120", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_some());

        // Operator-configured IP & CIDR (both directions: ban contains protected, protected contains ban)
        let c_op_ip = parse_target("198.51.100.0/24", 16, 32)
            .unwrap()
            .protected_conflict(&extra);
        assert_eq!(c_op_ip.as_deref(), Some("198.51.100.1"));

        let c_op_net = parse_target("10.20.30.0/24", 16, 32)
            .unwrap()
            .protected_conflict(&extra);
        assert_eq!(c_op_net.as_deref(), Some("10.0.0.0/8"));

        let c_op_v6 = parse_target("2001:db8:ffff:1::/64", 16, 32)
            .unwrap()
            .protected_conflict(&extra);
        assert_eq!(c_op_v6.as_deref(), Some("2001:db8:ffff::/48"));

        // Non-overlapping public CIDR is clean
        assert!(parse_target("203.0.113.0/24", 16, 32)
            .unwrap()
            .protected_conflict(&extra)
            .is_none());
    }

    #[test]
    fn env_parsers_fail_closed_on_invalid_values() {
        assert_eq!(parse_min_cidr_limits(None, None).unwrap(), (16, 32));
        assert_eq!(
            parse_min_cidr_limits(Some("8"), Some("16")).unwrap(),
            (8, 16)
        );
        assert_eq!(
            parse_min_cidr_limits(Some("32"), Some("128")).unwrap(),
            (32, 128)
        );
        assert!(parse_min_cidr_limits(Some("7"), None).is_err());
        assert!(parse_min_cidr_limits(Some("33"), None).is_err());
        assert!(parse_min_cidr_limits(Some("abc"), None).is_err());
        assert!(parse_min_cidr_limits(None, Some("15")).is_err());
        assert!(parse_min_cidr_limits(None, Some("129")).is_err());

        assert!(parse_protected_targets("198.51.100.1, bogus-token").is_err());
        assert!(parse_protected_targets("198.51.100.5/24").is_err());
    }
}
