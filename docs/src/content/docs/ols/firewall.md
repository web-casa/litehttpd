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
  set blocked4 { type ipv4_addr; flags timeout; }
  set blocked6 { type ipv6_addr; flags timeout; }
  chain input    { type filter hook input    priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
  chain blockfwd { type filter hook forward  priority -1; ip saddr @blocked4 drop; ip6 saddr @blocked6 drop; }
}
```

Two hook chains because DNAT'd traffic (container port maps, NAT gateways)
traverses FORWARD, not INPUT — the same dual approach fail2ban uses.
Per-block TTLs are kernel element timeouts (capped at 30 days), so rules
age out even if the daemon dies. When `nftables` is unavailable, the
daemon falls back to `iptables` + `ip6tables` (`INPUT` + `FORWARD` with
deduplication). Loopback, link-local, multicast, unspecified, broadcast,
and operator-configured protected IPs are never blocked.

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

## Ops CLI & Privilege Tiering (v2.8.0+)

Administrators (`root` or the daemon's `euid`) can manage single-IP kernel bans
directly via the same Unix domain socket:

```bash
# Query active bans (table or JSON)
litehttpd-firewalld status
litehttpd-firewalld status --json

# Block a single IPv4/IPv6 address (optional TTL in seconds; omit for permanent)
litehttpd-firewalld ban 203.0.113.50 3600 --source manual

# Unblock a single IP (admin only)
litehttpd-firewalld unban 203.0.113.50

# Flush bans by source or clear all (admin only; --all requires --yes)
litehttpd-firewalld flush --source rate-limit
litehttpd-firewalld flush --all --yes
```

- **Privilege tiering (`SO_PEERCRED`)**: OLS worker peers (`allowed_uid` /
  `allowed_gid`) may only issue `b`, `s`, `sj`, `sa`, and `q`. Destructive verbs
  `u` (unban) and `f` (flush) strictly require `cred.uid == 0 || cred.uid == daemon_euid`.
- **Honest `flush` semantics & timeouts**: Every `nft`/`iptables` command has a
  5-second bounded timeout. `flush` unblocks matching IPs item by item, removes
  only kernel-confirmed entries, retains failed entries with `dirty = true` for
  retry, and reports `ok f removed=N failed=M` (exiting non-zero if `failed > 0`).

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `LITEHTTPD_FW_SOCK` | `/run/litehttpd-firewalld/firewall.sock` | Socket path (both sides honour it) |
| `LITEHTTPD_FW_DB` | `/var/lib/litehttpd/firewall.db` | Persistence file (`0600`) |
| `LITEHTTPD_FW_SOCK_GROUP` | `nogroup,nobody` | Group granted socket access |
| `LITEHTTPD_FW_SOCK_GID` | (from group lookup) | Numeric group override |
| `LITEHTTPD_FW_ALLOWED_UID` | (unset) | Additional UID permitted by `SO_PEERCRED` |
| `LITEHTTPD_FW_PROTECTED_IPS` | (unset) | Comma/space-separated IPs refused from blocking |
