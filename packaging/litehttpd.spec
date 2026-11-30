%global module_name  litehttpd_htaccess
%global install_dir  /usr/local/lsws
# Disable RPM's distro LTO flag for this module package. The shared object is
# small, and LTO has proven fragile under release emulation builders.
%global _lto_cflags %{nil}

Name:           litehttpd
Version:        2.10.0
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

%description
Apache .htaccess compatibility module for OpenLiteSpeed.
Supports 120 directive types including Header, Redirect, RedirectPermanent,
RedirectTemp, SetEnv, Expires, php_value/php_flag,
RewriteRule/RewriteCond/RewriteBase/RewriteOptions (RewriteMap is intentionally
disabled in .htaccess for security; use native OLS vhost configuration for
RewriteMap), If/ElseIf/Else with ap_expr, AddDefaultCharset, DefaultType,
Satisfy, Options, Require (ip/env/all/valid-user/user/group/expr/not expr) and
<RequireNone>/<RequireAll>/<RequireAny>, AuthGroupFile + hardened AuthType Basic
(bcrypt cost cap + HMAC-keyed positive cache + confined auth file loading),
DirectoryIndex, FilesMatch, RemoveType, RemoveHandler, Action, AllowOverride
union AllowOverrideList filtering, ESI, native 5D BotChallenge with pure-std
Rust ALTCHA v1, RateLimit (action=challenge|ban), and brute-force protection.
Includes litehttpd-confconv, litehttpd-explain (offline .htaccess policy
simulator & CI assertion CLI), litehttpd-firewalld (with systemd unit, disabled
by default), and litehttpd-audit (.htaccess compatibility auditor CLI).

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
cargo build --release --offline --manifest-path rust/Cargo.toml -p litehttpd-audit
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

install -d -m 755 %{buildroot}%{_bindir}
ln -sf %{install_dir}/bin/litehttpd-confconv %{buildroot}%{_bindir}/litehttpd-confconv
ln -sf %{install_dir}/bin/litehttpd-explain %{buildroot}%{_bindir}/litehttpd-explain
ln -sf %{install_dir}/bin/litehttpd-firewalld %{buildroot}%{_bindir}/litehttpd-firewalld
ln -sf %{install_dir}/bin/litehttpd-audit %{buildroot}%{_bindir}/litehttpd-audit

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
OLS_CONF="%{install_dir}/conf/httpd_config.conf"
if [ "$1" -eq 1 ] && [ -f "$OLS_CONF" ] && ! grep -Eq '^[[:space:]]*module[[:space:]]+%{module_name}\b' "$OLS_CONF"; then
    cat >> "$OLS_CONF" <<'MODEOF'

module %{module_name} {
    ls_enabled              1
}
MODEOF
fi

# Provision /run/litehttpd as 0750 root:<worker_group> (Scheme A1).
BCDIR=/run/litehttpd
BCGROUP=""
if [ -f "$OLS_CONF" ]; then
    BCGROUP=$(awk '$1=="group"{print $2; exit}' "$OLS_CONF" 2>/dev/null || true)
fi
BCGROUP=${BCGROUP:-nogroup}
if ! getent group "$BCGROUP" >/dev/null 2>&1; then
    if getent group nobody >/dev/null 2>&1; then
        BCGROUP=nobody
    else
        BCGROUP=root
    fi
fi
if [ "$BCGROUP" != "nogroup" ] && [ -d /etc/tmpfiles.d ]; then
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
    chown root:"$BCGROUP" "$BCDIR" 2>/dev/null || true
    chmod 0750 "$BCDIR" 2>/dev/null || true
fi

%preun
%systemd_preun litehttpd-firewalld.service

%postun
%systemd_postun_with_restart litehttpd-firewalld.service
if [ "$1" -eq 0 ]; then
    OLS_CONF="%{install_dir}/conf/httpd_config.conf"
    if [ -f "$OLS_CONF" ]; then
        sed -i '/^[[:space:]]*module[[:space:]]\+%{module_name}[[:space:]]*{/,/^[[:space:]]*}/d' "$OLS_CONF"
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
%{_bindir}/litehttpd-confconv
%{_bindir}/litehttpd-explain
%{_bindir}/litehttpd-firewalld
%{_bindir}/litehttpd-audit
%{_unitdir}/litehttpd-firewalld.service
%{_tmpfilesdir}/litehttpd.conf
%ghost %config(noreplace) /etc/tmpfiles.d/litehttpd.conf

%changelog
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
