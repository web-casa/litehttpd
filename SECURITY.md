# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via **GitHub Security Advisories** on the repository instead of opening a public issue or pull request.

- Provide a clear description of the vulnerability, affected component/version, reproduction steps or PoC, and potential impact.
- Do not include production secrets, private keys, or live customer data in reports.

## Supported Versions

| Version | Supported |
| --- | --- |
| `3.4.x` (latest minor release) | Yes |
| `< 3.4.0` | No (upgrade to latest release) |

## Response SLA

- **Initial acknowledgement**: within 72 hours.
- **Triage & severity assessment**: within 7 business days.
- **Fix / advisory target**: Critical/High issues prioritized for the next patch release; coordinated disclosure once fixes are published to RPM/APT repositories and GitHub Releases.

## Scope

In scope:
- `litehttpd_htaccess.so` (C11 LSIAPI integration & pure-`std` Rust `litehttpd-core`)
- `patches/` against pinned OpenLiteSpeed `1.9.6`
- `litehttpd-firewalld`, `litehttpd-audit`, `litehttpd-policy`, `litehttpd-explain`, and `litehttpd-confconv`
- `litehttpd-admin` (Go daemon and Svelte 5 web UI)
- Official RPM/DEB packaging, maintainer scriptlets, systemd units, and `packaging/setup-repo.sh`
- Supply-chain / release signing workflows (`.github/workflows/release.yml`)

Out of scope:
- Vulnerabilities requiring physical host access or pre-existing `root` compromise
- Upstream OpenLiteSpeed/PHP issues unrelated to LiteHTTPD code or patches (please also report those upstream)
- Issues only reproducible on unsupported EOL distributions or custom-modified builds
