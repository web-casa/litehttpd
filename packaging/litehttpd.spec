%global module_name  litehttpd_htaccess
%global install_dir  /usr/local/lsws
# Disable RPM's distro LTO flag for this module package. The shared object is
# small, and LTO has proven fragile under release emulation builders.
%global _lto_cflags %{nil}

Name:           litehttpd
Version:        3.4.3
Release:        1%{?dist}
Summary:        Apache .htaccess compatibility module for OpenLiteSpeed

License:        GPLv3+
URL:            https://litehttpd.com/
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  cmake >= 3.14
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  git-core
BuildRequires:  libxcrypt-devel
BuildRequires:  pcre2-devel
BuildRequires:  rust
BuildRequires:  systemd-rpm-macros

Requires:       (openlitespeed >= 1.7.0 or openlitespeed-litehttpd >= 1.7.0)
Requires:       bash
Requires:       curl
Requires:       python3

%description
Apache .htaccess compatibility module for OpenLiteSpeed.
Supports 137 directive types including Header, Redirect, RedirectPermanent,
RedirectTemp, SetEnv, Expires, php_value/php_flag,
RewriteRule/RewriteCond/RewriteBase/RewriteOptions (RewriteMap is intentionally
disabled in .htaccess for security; use native OLS vhost configuration for
RewriteMap), If/ElseIf/Else with ap_expr, AddDefaultCharset, DefaultType,
Satisfy, Options, Require (ip/env/all/valid-user/user/group/expr/not expr) and
<RequireNone>/<RequireAll>/<RequireAny>, AuthGroupFile + hardened AuthType Basic
(bcrypt cost cap + HMAC-keyed positive cache + confined auth file loading),
DirectoryIndex, FilesMatch, RemoveType, RemoveHandler, Action, AllowOverride
union AllowOverrideList filtering, ESI, native 5D BotChallenge with pure-std
Rust ALTCHA v1, RateLimit (action=challenge|ban), brute-force protection,
per-directory AIPolicy + AIPolicyVerify (Content-Signal + RSL Link + 402/403/
BotChallenge), RFC 9421 Web Bot Auth + trusted crawler CIDR verification +
programmable BOT_SCORE, and pure-std Rust Ed25519 .htaccess policy integrity +
atomic LKG hot-reload.
Includes litehttpd-confconv, litehttpd-explain (offline .htaccess policy
simulator & CI assertion CLI), litehttpd-policy (Ed25519 policy + RFC 9421
bot-keygen/bot-sign/bot-verify-bundle CLI), litehttpd-update-verified-bots,
litehttpd-firewalld (with systemd unit, disabled by default), and
litehttpd-audit (.htaccess compatibility auditor CLI).

Works with stock OpenLiteSpeed. For php_value/php_flag and native OLS RewriteRule
execution, use with openlitespeed-litehttpd (PHPConfig + Rewrite patches).

%prep
%autosetup -n %{name}-%{version}

%build
cmake -B build \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=OFF \
    -DCMAKE_INSTALL_PREFIX=%{install_dir} \
    -DCMAKE_C_FLAGS="%{optflags}" \
    -DCMAKE_CXX_FLAGS="%{optflags}"
cmake --build build %{?_smp_mflags}

# Build pure-std Rust operational CLIs (zero external crates -> --offline safe)
cargo build --release --offline --manifest-path rust/Cargo.toml -p litehttpd-audit -p litehttpd-policy
cargo build --release --offline --manifest-path firewalld/Cargo.toml

# Verify litehttpd_htaccess.so and litehttpd-explain carry zero unexpected DT_NEEDED libraries
for art in build/%{module_name}.so build/litehttpd-explain; do
    NEEDED_OUT="$(readelf -d "$art" | grep -F '(NEEDED)' || true)"
    printf '=== DT_NEEDED %s ===\n%s\n' "$art" "$NEEDED_OUT"
    if printf '%s\n' "$NEEDED_OUT" | grep -Ev 'lib(pcre2-8|crypt|gcc_s|c|pthread|dl|m|rt)\.so|ld-linux'; then
        echo "FATAL: unexpected DT_NEEDED library in $art" >&2
        exit 1
    fi
done

%check
echo "RPM build skips FetchContent-based tests; CI runs ctest separately."

%install
install -D -m 755 build/%{module_name}.so \
    %{buildroot}%{install_dir}/modules/%{module_name}.so
install -D -m 755 build/litehttpd-confconv \
    %{buildroot}%{install_dir}/bin/litehttpd-confconv
install -D -m 755 build/litehttpd-explain \
    %{buildroot}%{install_dir}/bin/litehttpd-explain
install -D -m 755 firewalld/target/release/litehttpd-firewalld \
    %{buildroot}%{install_dir}/bin/litehttpd-firewalld
install -D -m 755 rust/target/release/litehttpd-audit \
    %{buildroot}%{install_dir}/bin/litehttpd-audit
install -D -m 755 rust/target/release/litehttpd-policy \
    %{buildroot}%{install_dir}/bin/litehttpd-policy
install -D -m 755 tools/update-verified-bots.sh \
    %{buildroot}%{install_dir}/bin/litehttpd-update-verified-bots

install -d -m 755 %{buildroot}%{_bindir}
ln -sf %{install_dir}/bin/litehttpd-confconv %{buildroot}%{_bindir}/litehttpd-confconv
ln -sf %{install_dir}/bin/litehttpd-explain %{buildroot}%{_bindir}/litehttpd-explain
ln -sf %{install_dir}/bin/litehttpd-firewalld %{buildroot}%{_bindir}/litehttpd-firewalld
ln -sf %{install_dir}/bin/litehttpd-audit %{buildroot}%{_bindir}/litehttpd-audit
ln -sf %{install_dir}/bin/litehttpd-policy %{buildroot}%{_bindir}/litehttpd-policy
ln -sf %{install_dir}/bin/litehttpd-update-verified-bots %{buildroot}%{_bindir}/litehttpd-update-verified-bots

# Install firewalld systemd unit (NOT auto-enabled; operator opts in via systemctl)
install -D -m 644 firewalld/litehttpd-firewalld.service \
    %{buildroot}%{_unitdir}/litehttpd-firewalld.service

install -d -m 755 %{buildroot}%{_tmpfilesdir}
cat > %{buildroot}%{_tmpfilesdir}/litehttpd.conf <<'TMPF'
# LiteHTTPD BotChallenge runtime directory (Scheme A1: root-owned 0750 so
# OLS workers can read the 0640 secret without holding directory write access).
d /run/litehttpd 0750 root nogroup -
TMPF
chmod 644 %{buildroot}%{_tmpfilesdir}/litehttpd.conf
install -d -m 755 %{buildroot}/etc/tmpfiles.d
touch %{buildroot}/etc/tmpfiles.d/litehttpd.conf

%pre
getent group nogroup >/dev/null 2>&1 || groupadd -r nogroup || true
exit 0

%post
validate_worker_group() {
    _grp="$1"
    case "$_grp" in
        ''|root|wheel|sudo|adm|shadow|disk|kmem|tty|docker|lxd|libvirt|systemd-journal|crontab|mail|staff)
            return 1
            ;;
    esac
    _gid="$(getent group "$_grp" 2>/dev/null | awk -F: '{print $3; exit}' || true)"
    case "$_gid" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    return 0
}

is_safe_path() {
    case "$1" in
        ''|*[!A-Za-z0-9._/-]*) return 1 ;;
        *) return 0 ;;
    esac
}

run_as_lsadm_sh() {
    _script="$1"
    shift
    if command -v runuser >/dev/null 2>&1; then
        runuser -u lsadm -- sh -c "$_script" _ "$@"
    else
        _args=""
        for _a in "$@"; do
            is_safe_path "$_a" || return 1
            _args="${_args} '${_a}'"
        done
        su -s /bin/sh lsadm -c "exec sh -c \"\$0\" _${_args}" -- "$_script"
    fi
}

append_ols_file() {
    _target="$1"
    _marker="$2"
    _stanza="$3"
    is_safe_path "$_target" || return 1
    [ ! -L "$_target" ] && [ -f "$_target" ] || return 0
    _owner="$(stat -c %U "$_target" 2>/dev/null || true)"
    if [ "$_owner" = "lsadm" ]; then
        if ! grep -Eq "$_marker" "$_target" 2>/dev/null; then
            printf '%s' "$_stanza" | run_as_lsadm_sh 'set -eu; [ ! -L "$1" ] && [ -f "$1" ] || exit 1; cat >> "$1"' "$_target"
        fi
    elif [ "$_owner" = "root" ]; then
        _parent="$(dirname "$_target")"
        if [ ! -L "$_parent" ] && [ "$(stat -c %U "$_parent" 2>/dev/null || true)" = "root" ]; then
            if ! grep -Eq "$_marker" "$_target" 2>/dev/null; then
                printf '%s' "$_stanza" >> "$_target"
            fi
        fi
    fi
}

OLS_CONF="%{install_dir}/conf/httpd_config.conf"
if [ "$1" -eq 1 ] && [ ! -L "$OLS_CONF" ] && [ -f "$OLS_CONF" ]; then
    append_ols_file "$OLS_CONF" \
        '^[[:space:]]*module[[:space:]]+%{module_name}\b' \
        "$(printf '\nmodule %{module_name} {\n    ls_enabled              1\n}\n')"
fi

# Provision /run/litehttpd as 0750 root:<worker_group> (Scheme A1).
BCDIR=/run/litehttpd
BCGROUP=""
if [ ! -L "$OLS_CONF" ] && [ -f "$OLS_CONF" ]; then
    BCGROUP=$(awk '$1=="group"{print $2; exit}' "$OLS_CONF" 2>/dev/null || true)
fi
BCGROUP=${BCGROUP:-nogroup}
if ! validate_worker_group "$BCGROUP"; then
    if validate_worker_group nobody; then
        BCGROUP=nobody
    elif validate_worker_group nogroup; then
        BCGROUP=nogroup
    else
        BCGROUP=root
    fi
fi
if [ "$BCGROUP" != "nogroup" ] && [ -d /etc/tmpfiles.d ] && \
   [ ! -e /etc/tmpfiles.d/litehttpd.conf ] && [ ! -L /etc/tmpfiles.d/litehttpd.conf ]; then
    cat > /etc/tmpfiles.d/litehttpd.conf <<TMPF 2>/dev/null || true
d $BCDIR 0750 root $BCGROUP -
TMPF
fi
if [ -d /run/systemd/system ] && command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create %{_tmpfilesdir}/litehttpd.conf >/dev/null 2>&1 || true
    [ -f /etc/tmpfiles.d/litehttpd.conf ] && \
        systemd-tmpfiles --create /etc/tmpfiles.d/litehttpd.conf >/dev/null 2>&1 || true
fi
if [ ! -L "$BCDIR" ]; then
    install -d -m 0750 -o root -g "$BCGROUP" "$BCDIR" 2>/dev/null || true
    chown -h root:"$BCGROUP" "$BCDIR" 2>/dev/null || true
    chmod 0750 "$BCDIR" 2>/dev/null || true
fi

%preun
%systemd_preun litehttpd-firewalld.service

%postun
%systemd_postun_with_restart litehttpd-firewalld.service
if [ "$1" -eq 0 ]; then
    OLS_CONF="%{install_dir}/conf/httpd_config.conf"
    if [ ! -L "$OLS_CONF" ] && [ -f "$OLS_CONF" ]; then
        _owner="$(stat -c %U "$OLS_CONF" 2>/dev/null || true)"
        if [ "$_owner" = "lsadm" ]; then
            if command -v runuser >/dev/null 2>&1; then
                runuser -u lsadm -- sh -c 'set -eu; [ ! -L "$1" ] && [ -f "$1" ] || exit 0; sed -i "/^[[:space:]]*module[[:space:]]\+%{module_name}[[:space:]]*{/,/^[[:space:]]*}/d" "$1"' _ "$OLS_CONF" || true
            else
                su -s /bin/sh lsadm -c "exec sh -c 'set -eu; [ ! -L \"\$1\" ] && [ -f \"\$1\" ] || exit 0; sed -i \"/^[[:space:]]*module[[:space:]]\\+%{module_name}[[:space:]]*{/,/^[[:space:]]*}/d\" \"\$1\"' _ '$OLS_CONF'" || true
            fi
        elif [ "$_owner" = "root" ] && [ ! -L "$(dirname "$OLS_CONF")" ] && \
             [ "$(stat -c %U "$(dirname "$OLS_CONF")" 2>/dev/null || true)" = "root" ]; then
            sed -i '/^[[:space:]]*module[[:space:]]\+%{module_name}[[:space:]]*{/,/^[[:space:]]*}/d' "$OLS_CONF"
        fi
    fi
    rm -f /etc/tmpfiles.d/litehttpd.conf
fi

%files
%license LICENSE
%{install_dir}/modules/%{module_name}.so
%{install_dir}/bin/litehttpd-confconv
%{install_dir}/bin/litehttpd-explain
%{install_dir}/bin/litehttpd-firewalld
%{install_dir}/bin/litehttpd-audit
%{install_dir}/bin/litehttpd-policy
%{install_dir}/bin/litehttpd-update-verified-bots
%{_bindir}/litehttpd-confconv
%{_bindir}/litehttpd-explain
%{_bindir}/litehttpd-firewalld
%{_bindir}/litehttpd-audit
%{_bindir}/litehttpd-policy
%{_bindir}/litehttpd-update-verified-bots
%{_unitdir}/litehttpd-firewalld.service
%{_tmpfilesdir}/litehttpd.conf
%ghost %config(noreplace) /etc/tmpfiles.d/litehttpd.conf

%changelog
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.3-1
- Release LiteHTTPD 3.4.3 aligned with litehttpd-admin 3.4.3 (restore
  three-tier lsi_session_remove_req_header() dispatch for RequestHeader unset
  on stock unpatched OLS while preserving LSI_HEADEROP_DELETE and EdgeAuth
  fail-closed 403 on patched OLS 1.9.6+, fix GCC 13/14 & Clang libFuzzer
  linking, align Go auth race test concurrency, and upgrade Actions to node24)
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.2-1
- Release LiteHTTPD 3.4.2 aligned with litehttpd-admin 3.4.2 (OLS 1.9.6
  lsiapi_shim multi-line Set-Cookie/Link header op fix, 6 Apache .htaccess
  parity & fail-open fixes across Expires/ACL/continuations/dirwalker/Redirect/
  Header/RequestHeader, Apache default Order Deny,Allow, litehttpd-audit expr=
  parity, and litehttpd-confconv O_NOFOLLOW+0644 hardening)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.1-1
- Release LiteHTTPD 3.4.1 aligned with litehttpd-admin 3.4.1 (full-stack
  security hardening, 137 DIR_* directives adding EsiRequireResponseHeader &
  EsiIncludeAllowPrefix, esi-subreq-v2 HMAC client-IP binding, EdgeJwtVerify
  /etc/litehttpd root confinement, SipHash-2-4 SHM v4, Rust firewalld/core/policy
  hardening, Go admin RBAC/SSRF/BundleV1/auth hardening, EL8-compatible systemd
  sandbox, GPG-pinned setup-repo.sh --dry-run, and security-guard.sh)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.0-1
- Release LiteHTTPD 3.4.0 aligned with litehttpd-admin 3.4.0 (135 DIR_*
  directives, Rust FFI ABI v7, Native Edge Auth EdgeApiKey/EdgeApiKeyHeader/
  EdgeJwtVerify, BotChallengePreset wp-dynamic, litehttpd-audit LHT-OLS-006,
  litehttpd-explain Apache parity annotations, OLS 1.9.6 StaticUrlFileCache
  Options -Indexes fix, TOTP 2FA, Multi-Admin RBAC, 8 DNS-01 providers, and
  135 OpenAPI routes)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.3.0-1
- Release LiteHTTPD 3.3.0 aligned with litehttpd-admin 3.3.0 (zero C11 hot-path
  changes; firewalld dynamic whitelist, Proxy Gateway Pro, OLS .rtreport
  telemetry & Prometheus exporter, Alerts Center, snapshot diff, sanitized
  config export/import, multi-LSPHP switching, DNSPod/Route53 DNS-01 & OCSP,
  119 OpenAPI routes & 19 MCP tools)
* Sun Dec 20 2026 LiteHTTPD <noreply@litehttpd.com> - 3.2.0-1
- Release LiteHTTPD 3.2.0 aligned with litehttpd-admin 3.2.0 (ACME DNS-01
  wildcard certs, 3-way TLS/PQC audit, scoped Bearer API tokens, OpenAPI 3.1.0,
  MCP stdio server, and Agent Skill)
* Sat Dec 19 2026 LiteHTTPD <noreply@litehttpd.com> - 2.14.0-1
- Release LiteHTTPD 2.14.0 (Modularization, 76-Case Apache 2.4 Conformance, PQC Gates & Hot-Path Fix):
  - Modularized src/mod_htaccess.c into 4 C11 TUs with frozen 399-symbol .so export allowlist gate
  - Modularized firewalld/src/main.rs into 6 pure-std Rust modules, added real Rust 1.75.0 MSRV CI job, and hardened persistence/capacity/shutdown
  - Fixed verified Apache 2.4 conformance edge cases (<If> nested containers, Header onsuccess 2xx/304 scope, RedirectMatch query-string preservation & PCRE2 fail-closed, AddDefaultCharset MIME scope & cross-container Off override) and expanded live differential suite to 76/76 cases
  - Expanded FM_REGEX_CACHE_SLOTS (4->64) and HTRE_CACHE_SLOTS (16->64) eliminating regex JIT thrashing on multi-<FilesMatch> .htaccess files

* Fri Dec 18 2026 LiteHTTPD <noreply@litehttpd.com> - 2.13.0-1
- Release LiteHTTPD 2.13.0 (OpenLiteSpeed 1.9.6 & Full Upstream Security Refresh):
  - Aligned standalone module and CLI release with LiteHTTPD 2.13.0 / OLS 1.9.6
  - Added automatic OLS 1.9.6 worker_vault.conf.stamp refresh in
    litehttpd-update-verified-bots when workerVault 1 is enabled
  - Updated ModSecurity bridge DetectionOnly warning and litehttpd-audit
    guidance for libmodsecurity 3.0.18 breaking defaults (Phase 2/4 & body limits)

* Sat Dec 05 2026 LiteHTTPD <noreply@litehttpd.com> - 2.12.2-1
- Release LiteHTTPD 2.12.2:
  - Expanded standalone module RPM builds to native EL 8/9/10 x86_64 and aarch64
  - Unified multi-version RPM + GPG-signed APT repository setup and hardened
    two-phase zero-404 publishing

* Sat Dec 05 2026 LiteHTTPD <noreply@litehttpd.com> - 2.12.1-1
- Maintenance release LiteHTTPD 2.12.1:
  - Fixed Options -Indexes bypass on stock OLS 1.7/1.8 autoindex redirects
    (/_autoindex/default.php / LS_AI_PATH and custom autoIndexURI aliases)
    while preserving custom vhost indexFiles resolution
  - Synced COMPATIBILITY_SCOREBOARD.md (132 DIR_* directive types)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.12.0-1
- Release LiteHTTPD 2.12.0 (RFC 9421 Web Bot Auth, Trusted Crawler CIDRs, BOT_SCORE & AIPolicyVerify):
  - Added pure-std Rust RFC 8941/9421 Ed25519 Web Bot Auth verifier & signer,
    per-bot merged IPv4/IPv6 CIDR trust bundle (/etc/litehttpd/verified-bots.conf),
    right-to-left multi-hop X-Forwarded-For peeling (LITEHTTPD_TRUSTED_PROXIES),
    and deterministic BOT_SCORE (0..100) in litehttpd-core (ABI v5, zero external crates)
  - Added 5 append-only directives (125 -> 130 DIR_* types, 0 consistency gaps):
    VerifiedBot, VerifiedBotNonceReplay, VerifiedBotMaxWindow, VerifiedBotSigPolicy,
    and AIPolicyVerify (spoof-deny | spoof-challenge | require-verified)
  - Added 6th isolated SHM table LHTvb4 (v: prefix, 2048 slots inside existing
    LHTbf4 pool for rolling-upgrade continuity), 7 write-protected session env vars
    (VERIFIED_BOT*, BOT_SCORE*), RFC 9421 header tamper protection, and LSCache
    anti-cache-poisoning (X-LiteSpeed-Cache-Control: no-cache + Vary merge)
  - Extended SHM Metrics v1 with Cacheline 8 (LHT_METRICS_FEAT_CL8, 6 counters),
    upgraded litehttpd-policy (bot-keygen, bot-sign, bot-verify-bundle),
    litehttpd-explain, litehttpd-audit (LHT-BOT-001), and shipped
    litehttpd-update-verified-bots

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.11.0-1
- Release LiteHTTPD 2.11.0 (Ed25519 Policy Integrity, Atomic LKG Hot-Reload & Per-Directory AIPolicy):
  - Added pure-std Rust SHA-512 + RFC 8032 PureEd25519 .htaccess policy integrity
    (LHTSIG-V1 domain/scope/version/expires/sha256 binding, zero OpenSSL/BoringSSL
    dependency, ABI v4) and optional read-only manifest anti-deletion/anti-rollback
  - Added structured parser diagnostics (htaccess_parse_ex), nanosecond file-meta
    cache, and atomic Last-Known-Good (LKG) hot-reload with anti-DoS bad-snapshot cache
  - Shipped pure-std Rust CLI litehttpd-policy (keygen, sign, verify, manifest-gen, inspect)
  - Added 5 per-directory AIPolicy directives (120 -> 125 DIR_* types, 0 consistency gaps):
    AIPolicy, AIPolicySignal, AIPolicyLicense, AIPolicyExempt, AIPolicyBot with two-phase
    runtime classification/enforcement (402 Payment Required + RSL Link, 403, isolated
    3-state BotChallenge handoff, tri-state Content-Signal, Vary: User-Agent merge,
    and ErrorDocument 402/403 immunity)
  - Extended SHM Metrics v1 with rolling-upgrade safe Cacheline 7 (LHT_METRICS_FEAT_CL7,
    8 policy/AIPolicy counters) and integrated AIPolicy/signing into litehttpd-explain
    and litehttpd-audit (LHT-AI-001)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.10.0-1
- Release LiteHTTPD 2.10.0 (Apache 2.4 Conformance, Differential Scoreboard & litehttpd-explain):
  - Closed 5 Apache 2.4 conformance gaps (116 -> 120 DIR_* types, 0 consistency gaps):
    Require expr / Require not expr (pure-std Rust ap_expr + 3-state authz),
    <RequireNone> container, AuthGroupFile + Require group (generalized auth-file
    confinement with HTACCESS_VHROOT / LITEHTTPD_AUTH_ALLOWED_DIRS),
    RedirectPermanent / RedirectTemp with query-string preservation, and
    AllowOverride union AllowOverrideList (fail-closed + anti-fail-open container guard)
  - Shipped standalone C11 offline policy simulator & CI assertion CLI litehttpd-explain
    sharing the exact CMake litehttpd_core_objs object library with litehttpd_htaccess.so
    (10-stage trace, JSON/text output, root refusal, credential redaction, audit explain passthrough)
  - Added blocking real Apache 2.4 vs real OpenLiteSpeed differential conformance engine
    (tests/e2e/compare/conformance.py, 51 cases across 9 Apache families + 4 OLS extensions)
    and deterministic COMPATIBILITY_SCOREBOARD.md
  - Fixed OLS custom response-header replacement in lsi_session_set_resp_header()
    (caught by live Apache 2.4 differential suite on Header edit / Header edit*)
  - Upgraded litehttpd-audit with 120-enum completeness checks, Require expr validation,
    <RequireNone>/AuthGroupFile support, and explain subcommand passthrough

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.9.0-1
- Release LiteHTTPD 2.9.0 (CIDR Firewalld, Cross-Language Fuzzing, QSD & Audit Deepening):
  - Added admin-only IPv4/IPv6 CIDR banning in litehttpd-firewalld (strict canonical
    host-bit enforcement, 3-state nftables interval set layout with EOPNOTSUPP fallback,
    non-overlap guards, deterministic restore, status --source, active_cidr_bans metric)
  - Repaired Clang libFuzzer CMake wiring across 6 C/C++/Rust FFI targets with blocking
    CI fuzz-smoke job and Rust 60k-iteration mutation fuzz gate
  - Added Apache 2.4 [QSD] support and atomic chained path/query updates in
    htaccess_rewrite_native.c with lsi_session_set_uri_internal_qs(), dropped
    rewrite_native_exec & altcha_serve_page stack frames (< 2.5 KB), and eliminated
    all GCC Release -O2 compiler warnings
  - Deepened litehttpd-audit with C-parser-aligned container nesting & If/ElseIf/Else
    sibling validation (LHT-STRUCT-001), executor-aligned config bounds (LHT-CFG-001),
    and non-blocking security advisories (LHT-SEC-001)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.8.0-1
- Release LiteHTTPD 2.8.0 (Rust Wave 3, Stack Hardening, Ops CLI & Audit/Metrics Upgrades):
  - Migrated unified crypto (SHA-256/HMAC/cteq/FNV-1a), Basic Auth / $apr1$ / {SHA}
    parsing, BotChallenge cookie/URI/HTML-JS rendering, and bounded incremental
    HTTP/1.1 + RFC 9112 Transfer-Encoding: chunked dynamic ESI parser (64 KiB cap)
    into pure-std Rust litehttpd-core (ABI v3)
  - Remediated all 13 >8 KB C stack frames across src/*.c and enabled portable
    -Werror=frame-larger-than=8192 stack guard
  - Added privilege-tiered litehttpd-firewalld ban/unban/flush single-IP Ops CLI
    (SO_PEERCRED admin-only u/f, 5s backend timeouts, honest partial-failure flush)
  - Extended SHM Metrics v1 with Header feature_flags (LHT_METRICS_FEAT_CL6) and
    Cacheline 6 (5 counters) with rolling-upgrade compatibility
  - Upgraded litehttpd-audit with real litehttpd-core ap_expr validation, OASIS
    SARIF 2.1.0 output (--format sarif), and 116-directive enum completeness checks

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 2.7.0-1
- Release LiteHTTPD 2.7.0 (Rust Wave 2 + Zero-Intrusion Security Observability):
  - Migrated ESI streaming state machine (quote-aware src parser, full-slice
    tag scan, heap-allocated static include scratch) and ap_expr single-pass
    lexer/AST parser into pure-std Rust litehttpd-core (ABI v2)
  - Added Master-mmap 0640 lock-free 4 KB SHM security metrics page
    (/run/litehttpd/metrics.shm, fd closed before fork, generation tracking)
  - Added litehttpd-firewalld metrics [--prometheus|--json] CLI and opt-in
    non-blocking loopback HTTP exporter (LITEHTTPD_METRICS_LISTEN, max 8 conns,
    zero IP lists exposed)

* Sun Nov 29 2026 LiteHTTPD <noreply@litehttpd.com> - 2.6.1-1
- Maintenance release LiteHTTPD 2.6.1:
  - Dynamic ESI loopback fetcher upgraded to staggered hedged connections with
    SO_LINGER(1, 0) TCP RST cleanup for reliable 2-worker SO_REUSEPORT operation
    while preserving anti-amplification FETCH_FATAL aborts
  - Added AGENTS.md engineering constitution (Rust vs OLS C/C++ decision gate
    and Rust 1.75 MSRV / Cargo.lock v3 / GLIBC 2.28 compatibility contract)
  - Rust CLIs derive --version from CARGO_PKG_VERSION; synchronized public mirror

* Sun Nov 29 2026 LiteHTTPD <noreply@litehttpd.com> - 2.6.0-1
- Release LiteHTTPD 2.6.0 (116 directives, dual-track pure-std Rust):
  - Native 5-dimension BotChallenge engine (Mode on-demand, ConnLimit,
    opt-in FailLimit, MaxTries/BlockTTL, Preset, Escalate firewall, DebugHeader)
  - Pure-std Rust litehttpd-core ALTCHA v1 statically linked into .so
  - Hardened AuthType Basic (bcrypt cost cap + HMAC-keyed 256-slot positive cache)
  - Bundled litehttpd-firewalld (source tags + status [--json] CLI + systemd unit)
    and litehttpd-audit (.htaccess compatibility auditor CLI)

* Sat Nov 28 2026 LiteHTTPD <noreply@litehttpd.com> - 2.5.0-1
- Release LiteHTTPD 2.5.0 (OLS 1.9.5 baseline, 98 directives):
  - FIFO O_NONBLOCK hardening for .htaccess and AuthUserFile reads
  - .htaccess permission policy: fail-closed HTTP 500 on S_IWOTH (0666),
    warn+allow on S_IWGRP (0664) with LITEHTTPD_STRICT_GROUP_WRITE=1 opt-in
  - Server-side doc_root / declaring-file 64-bit scoped RateLimit & BruteForce
    with SHM v3 schema (ip[72], LHTbf3/LHTrl3), removing Host-header bucketing
  - Phases 0-5 security/concurrency hardening (LSI_DATA_HTTP, unified ABI
    handshake, Scheme A1 /run/litehttpd & /run/litehttpd-firewalld)

* Fri Nov 27 2026 LiteHTTPD <noreply@litehttpd.com> - 2.4.0-1
- Align module package version with LiteHTTPD 2.4.0 (98 directives)
- Scheme A1 BotChallenge runtime dir (/run/litehttpd 0750 root:<worker_group>)
- Comprehensive security & concurrency hardening (LSI_DATA_HTTP, unified ABI handshake)

* Thu Jun 11 2026 LiteHTTPD <noreply@web.casa> - 0.2.2-1
- Security hardening (audit + Codex cross-review):
  - Fix Require user/group auth fail-open; Require user enforced, unknown
    Require forms fail closed (incl. inside RequireAny/RequireAll)
  - Confine AuthUserFile to the document root (O_NOFOLLOW + TOCTOU re-check)
  - BruteForceTrustedProxy gates X-Forwarded-For (anti-spoof)
  - Private SHM segment names + magic guard; expression DoS/ReDoS guards
  - Build with stack-protector-strong, FORTIFY, full RELRO, noexecstack

* Sat Apr 04 2026 LiteHTTPD <noreply@web.casa> - 0.2.1-1
- Initial public release
- 80 .htaccess directives, 90%+ Apache compatible
- LiteHTTPD-Full and LiteHTTPD-Thin editions
- litehttpd-confconv Apache config converter
- 4 rounds security audit + 7 Codex review rounds

* Mon Mar 30 2026 litehttpd maintainer <noreply@example.com> - 0.2.0-1
- 64 directive types, 734 unit tests
- PHPConfig dual-mode (native API + env-var fallback)
- URI_MAP hook (matches CyberPanel architecture)
- OLS native ls_hash/ls_shmhash integration via dlsym
