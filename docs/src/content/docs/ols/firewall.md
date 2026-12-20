---
title: Firewall Daemon
description: Kernel-level blocking — brute-force escalation to nftables via the litehttpd-firewalld daemon
---

When brute-force protection trips, LiteHTTPD can escalate the block from
application-level 403s to **kernel-level packet drops** through a small
companion daemon (`litehttpd-firewalld`, a single static Rust binary,
~450 KB, no runtime dependencies).

## How the chain works

```
client exceeds BruteForceAllowedAttempts
  → module sends "b,<ip>,<ttl>" over a unix socket   (exactly once per attacker per window)
    → litehttpd-firewalld adds the IP to an nftables set with a kernel timeout
      → packets from that IP are dropped at the INPUT and FORWARD hooks
        → TTL expires → kernel removes the rule, daemon sweeps its bookkeeping
```

The application-level 403 keeps working without the daemon — the daemon is
purely additive hardening (attackers are cut off before they can consume
even a connection slot).

## Install

```bash
# build (or download the release binary)
cd firewalld && cargo build --release
install -m 755 target/release/litehttpd-firewalld /usr/local/bin/

# systemd
install -m 644 firewalld/litehttpd-firewalld.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now litehttpd-firewalld
```

The daemon must run as root (nftables/iptables). Its dedicated runtime
directory `/run/litehttpd-firewalld` (`0750 root:<worker_group>`,
isolated from BotChallenge's `/run/litehttpd`) holds the socket at
`/run/litehttpd-firewalld/firewall.sock` (`0660`, verified via Linux
`SO_PEERCRED`) so only authorized OLS workers can connect; override with
`LITEHTTPD_FW_SOCK_GID` or `LITEHTTPD_FW_ALLOWED_UID`.

## Kernel layout

```
table inet litehttpd {
  set blocked4      { type ipv4_addr; flags timeout; }
  set blocked6      { type ipv6_addr; flags timeout; }
  set blocked4_cidr { type ipv4_addr; flags interval, timeout; } # created lazily on first CIDR ban
  set blocked6_cidr { type ipv6_addr; flags interval, timeout; } # created lazily on first CIDR ban
  chain input    { type filter hook input    priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; ip saddr @blocked4_cidr drop; ip6 saddr @blocked6_cidr drop; }
  chain blockfwd { type filter hook forward  priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; ip saddr @blocked4_cidr drop; ip6 saddr @blocked6_cidr drop; }
}
```

Two hook chains because DNAT'd traffic (container port maps, NAT gateways)
traverses FORWARD, not INPUT — the same dual approach fail2ban uses.
Per-block TTLs are kernel element timeouts (capped at 30 days), so rules
age out even if the daemon dies. Single-IP banning (`@blocked4`/`@blocked6`) is
completely decoupled from CIDR interval sets (`@blocked4_cidr`/`@blocked6_cidr`):
if an older kernel rejects interval+timeout sets with `EOPNOTSUPP`, single-IP
nftables banning continues unaffected while CIDR operations gracefully fall back
to `iptables`/`ip6tables`. When `nftables` is unavailable, the daemon falls back
to `iptables` + `ip6tables` (`INPUT` + `FORWARD` with deduplication). Loopback,
private/reserved, link-local, multicast, unspecified, broadcast, and
operator-configured protected IPs/CIDRs are never blocked.

## Persistence

Blocks are persisted atomically to `/var/lib/litehttpd/firewall.db`
(mode `0600`, debounced 10s sweep) and re-applied with their remaining
TTL on daemon restart (expired entries are dropped).

## Verified behaviour

Container CI (real OLS + nftables + WordPress `wp-login.php`):

```
attempt 1-3: 200        (within threshold)
attempt 4:   403        (threshold crossed, escalation fired once)
attempt 5:   connection dropped by the KERNEL
nft:         elements = { <ip> timeout 20s expires ... }
after TTL:   traffic served again (kernel timeout + daemon sweep)
```

## Ops CLI, CIDR Banning & Privilege Tiering (v2.8.0+ / v2.9.0+)

Administrators (`root` or the daemon's `euid`) can manage both single-IP and
IPv4/IPv6 CIDR kernel bans directly via the same Unix domain socket:

```bash
# Query active bans (table or JSON, optionally filtered by source)
litehttpd-firewalld status
litehttpd-firewalld status --source manual
litehttpd-firewalld status --source rate-limit --json

# Block a single IP or canonical CIDR subnet (optional TTL in seconds; omit for permanent)
litehttpd-firewalld ban 203.0.113.50 3600 --source manual
litehttpd-firewalld ban 203.0.113.0/24 7200 --source manual
litehttpd-firewalld ban 2001:db8:cafe::/48 3600 --source manual

# Unblock a single IP or exact CIDR (admin only)
litehttpd-firewalld unban 203.0.113.50
litehttpd-firewalld unban 203.0.113.0/24

# Flush bans by source or clear all (admin only; --all requires --yes)
litehttpd-firewalld flush --source rate-limit
litehttpd-firewalld flush --all --yes
```

- **Privilege tiering (`SO_PEERCRED`)**: OLS worker peers (`allowed_uid` /
  `allowed_gid`) may only issue single-IP `b`, `s`, `sj`, `sa`, and `q`.
  **CIDR bans**, `u` (unban), and `f` (flush) strictly require
  `cred.uid == 0 || cred.uid == daemon_euid` (checked before policy/backend work).
- **Strict CIDR safety rails (v2.9.0+)**:
  - Non-canonical host bits (e.g. `203.0.113.55/24`) are **strictly rejected**
    with a canonical hint (`use 203.0.113.0/24`).
  - Default minimum prefix lengths are `/16` for IPv4 (`LITEHTTPD_FW_MIN_CIDR_V4`,
    valid `8..=32`) and `/32` for IPv6 (`LITEHTTPD_FW_MIN_CIDR_V6`, valid
    `16..=128`).
  - **Unified non-overlap guard**: Overlapping active single-IP or CIDR targets
    are rejected (same-key re-ban refreshes TTL/source) to avoid nftables
    interval conflicts and silent bypasses on partial unbans.
  - **Fail-closed startup config**: Invalid entries in `LITEHTTPD_FW_PROTECTED_IPS`
    (which accepts both IPs and canonical CIDRs) or out-of-range
    `LITEHTTPD_FW_MIN_CIDR_*` abort daemon startup instead of silently ignoring
    protection rules.
- **Honest `flush` semantics & timeouts**: Every `nft`/`iptables` command has a
  5-second bounded timeout. `flush` unblocks matching entries item by item, removes
  only kernel-confirmed entries, retains failed entries with `dirty = true` for
  retry, and reports `ok f removed=N failed=M` (exiting non-zero if `failed > 0`).

## Dynamic Whitelist (v3.3.0+)

Administrators (`root` or the daemon's `euid`) can manage a persisted dynamic IP/CIDR whitelist alongside immutable static protection rules (`builtin` reserved ranges and `env` targets from `LITEHTTPD_FW_PROTECTED_IPS`):

```bash
# Add an IP or canonical CIDR to the dynamic whitelist (note: max 128 bytes, no commas/control chars)
litehttpd-firewalld allow 203.0.113.10 --note "monitoring node"
litehttpd-firewalld allow 198.51.100.0/24 --note "office egress"

# Override an active broader parent CIDR ban (otherwise rejected with err parent_ban_conflict)
litehttpd-firewalld allow 203.0.113.10 --force

# Remove a dynamic whitelist entry (builtin/env entries are immutable and return err protected)
litehttpd-firewalld unallow 203.0.113.10

# List static (builtin, env) and dynamic whitelist entries (table or JSON)
litehttpd-firewalld whitelist
litehttpd-firewalld whitelist --json
```

- **Persistence**: Dynamic entries (up to `4096`) are written atomically to `/var/lib/litehttpd/whitelist.db` (mode `0600`, override with `LITEHTTPD_FW_WHITELIST_DB`) **before** updating `firewall.db` or publishing in-memory state, and reconciled ahead of stale bans on restart.
- **Immutable Static Protection**: Built-in reserved ranges (`builtin`) and `LITEHTTPD_FW_PROTECTED_IPS` entries (`env`) cannot be removed (`err protected`); dynamic entries overlapping a static protected target are rejected.
- **Bidirectional CIDR Overlap & Parent-Ban Guard**: Active bans overlapping a newly allowed target are checked bidirectionally; if a broader parent CIDR ban covers the allowed target, `allow` fails closed with `err parent_ban_conflict <cidr>` unless `--force` is supplied.

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `LITEHTTPD_FW_SOCK` | `/run/litehttpd-firewalld/firewall.sock` | Socket path (both sides honour it) |
| `LITEHTTPD_FW_DB` | `/var/lib/litehttpd/firewall.db` | Persistence file (`0600`) |
| `LITEHTTPD_FW_WHITELIST_DB` | `/var/lib/litehttpd/whitelist.db` (sibling of `LITEHTTPD_FW_DB`) | Dynamic whitelist persistence file (`0600`) |
| `LITEHTTPD_FW_SOCK_GROUP` | `nogroup,nobody` | Group granted socket access |
| `LITEHTTPD_FW_SOCK_GID` | (from group lookup) | Numeric group override |
| `LITEHTTPD_FW_ALLOWED_UID` | (unset) | Additional UID permitted by `SO_PEERCRED` |
| `LITEHTTPD_FW_PROTECTED_IPS` | (unset) | Comma/space-separated IPs or canonical CIDRs refused from blocking (invalid values fail closed at startup) |
| `LITEHTTPD_FW_MIN_CIDR_V4` | `16` | Minimum allowed IPv4 CIDR prefix length (`8..=32`) |
| `LITEHTTPD_FW_MIN_CIDR_V6` | `32` | Minimum allowed IPv6 CIDR prefix length (`16..=128`) |
