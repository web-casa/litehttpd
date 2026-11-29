# Spec: litehttpd-firewalld — standalone firewall daemon

## Architecture
```
[OLS worker (module)]  --UDS text-->  [litehttpd-firewalld (Rust daemon)]
                                           |-- nftables (preferred)
                                           |-- iptables (fallback)
                                           `-- noop (degraded)
```

## Protocol (UDS, line-oriented text)
| Command | Response | Description |
|---------|----------|-------------|
| `b,<ip>[,ttl]` | `ok b <ip>` / `err ...` | Block IP, optional TTL seconds (`1..=2592000`, 30-day cap) |
| `u,<ip>` | `ok u <ip>` / `err ...` | Unblock IP |
| `s` | `ok s N entries\n...` | List blocked IPs |
| `q` | `ok q` | Close connection |

Lines are read with a bounded newline-delimited reader (`MAX_LINE_BYTES = 512`), preventing fragmented-read TTL truncation and unbounded memory allocation.

## Backend detection (at startup)
1. `nft list tables` succeeds → nftables (`inet litehttpd`, separate `blocked4`/`blocked6` timeout sets, idempotent drop rules on `input` + `blockfwd`)
2. `iptables -L` succeeds → iptables + ip6tables (`INPUT` + `FORWARD` chains, `-C` deduplication)
3. Neither → noop (log warning, module-side degradation active)

## Persistence
- File: `/var/lib/litehttpd/firewall.db` (mode `0600`, tab-separated: `ip\ttimestamp\tttl`, atomic temp-file + `fsync` + `rename`)
- Saved via debounced 10s sweep alongside expired-entry removal (outside the state mutex)
- Restored on startup with remaining TTL computed safely (`checked_add`), skipping expired, corrupt, or protected IPs

## Escalation trigger (module side)
- The daemon is notified ONCE per attacker per detection window — on the
  request that first crosses the threshold (`attempt_count ==
  allowed_attempts`). Later blocked requests still get the application
  403 but skip the UDS round-trip. Window reset re-arms escalation.
- TTL passed to the daemon equals the detection window.

## Degradation (module side)
When daemon is unavailable:
- Module continues with per-worker SHM blocklist only (P4 infrastructure)
- Every escalation attempt is a fresh connection (bounded 100ms
  connect/send/receive), so a wedged or absent daemon never delays a
  request and never leaves stale fds
- No HTTP request is ever delayed by daemon unavailability

## Security
- Dedicated runtime directory `/run/litehttpd-firewalld` (Scheme A1: `RuntimeDirectory=litehttpd-firewalld`, root-owned `0750 root:<worker_group>`, separated from BotChallenge's `/run/litehttpd`)
- Startup verifies the parent directory is real (non-symlink), owned by `euid`, and neither group-writable nor world-accessible (`mode & 0o027 == 0`)
- Socket path `/run/litehttpd-firewalld/firewall.sock` (`0660 root:<worker_group>`)
- Linux `SO_PEERCRED` peer verification on every connection (permits `uid == 0`, daemon `euid`, `LITEHTTPD_FW_ALLOWED_UID`, or primary/supplementary `LITEHTTPD_FW_SOCK_GID`)
- IP validation via `IpAddr::parse` + protected IP refusal (loopback, unspecified, link-local, multicast, broadcast, IPv4-mapped loopback/link-local, and operator-configured `LITEHTTPD_FW_PROTECTED_IPS`)
- Backend commands use `Command::new` (`execve`, no shell)
- Concurrency cap: `MAX_CONCURRENT_CONNS = 64` with 2s per-connection I/O timeout

## References
- nftables set documentation
- systemd service unit conventions
- Design pattern: half-sync/half-async (POSA2) — though this daemon is simple
  enough that the UDS accept loop suffices
