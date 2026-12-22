%global debug_package %{nil}
%global _lto_cflags %{nil}

Name:           litehttpd-admin
Version:        3.4.3
Release:        1%{?dist}
Summary:        Standalone zero-PHP HTTPS/UDS control panel for LiteHTTPD

License:        GPLv3+
URL:            https://litehttpd.com/
Source0:        litehttpd-admin-%{version}.tar.gz
Source1:        litehttpd-admin-webui-%{version}.tar.gz
Source2:        litehttpd-admin.service
Source3:        litehttpd-admin.json.example

BuildRequires:  binutils
BuildRequires:  systemd-rpm-macros

%description
Standalone, zero-PHP HTTPS/UDS web control panel for LiteHTTPD and OpenLiteSpeed.
Built as a static pure-stdlib Go binary with an embedded Svelte 5 UI bundle.
Provides live SHM metrics, 5D BotChallenge/AI policy/firewalld management,
.htaccess audit and explain workbench, atomic OLS configuration transactions
with snapshot rollback, ACME v2 HTTP-01 TLS automation, and lightweight site
provisioning.

This package is optional and does not overwrite OpenLiteSpeed's legacy
admin_config.conf on install. Run 'sudo litehttpd-admin takeover-7080' to
explicitly transition port 7080 from legacy WebAdmin.

%prep
%setup -q -n litehttpd-admin-%{version}
%if 0%{?webui_sha256:1}
printf '%s  %s\n' '%{webui_sha256}' '%{SOURCE1}' | sha256sum -c -
%endif
if tar -tzf %{SOURCE1} | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
    echo "FATAL: unsafe absolute or parent-traversal path in Source1 tarball" >&2
    exit 1
fi
if tar -tzvf %{SOURCE1} | grep -Eq '^[lh]'; then
    echo "FATAL: symlink or hardlink member rejected in Source1 tarball" >&2
    exit 1
fi
rm -rf admin/internal/webui/dist
mkdir -p admin/internal/webui/dist
tar -xzf %{SOURCE1} -C admin/internal/webui/dist

%build
test -s admin/internal/webui/dist/index.html || {
    echo "FATAL: admin/internal/webui/dist/index.html missing from Source1" >&2
    exit 1
}
if grep -q 'LITEHTTPD_ADMIN_PLACEHOLDER_UI' admin/internal/webui/dist/index.html; then
    echo "FATAL: placeholder UI detected in Source1 dist/index.html" >&2
    exit 1
fi
if grep -Eq '^[[:space:]]*require[[:space:]]' admin/go.mod; then
    echo "FATAL: admin/go.mod must remain pure stdlib (zero require lines)" >&2
    exit 1
fi

(
    cd admin
    GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 \
        go build -trimpath -tags release_webui \
        -ldflags "-s -w -X main.version=%{version}" \
        -o litehttpd-admin ./cmd/litehttpd-admin
)

if readelf -V admin/litehttpd-admin 2>/dev/null | grep -Eq 'GLIBC_2\.(29|[3-9][0-9])'; then
    echo "FATAL: litehttpd-admin requires GLIBC newer than EL8 provides" >&2
    exit 1
fi

admin/litehttpd-admin version | grep -q 'release_webui=true' || {
    echo "FATAL: litehttpd-admin binary was not built with release_webui=true" >&2
    exit 1
}

%install
install -D -m 0755 admin/litehttpd-admin %{buildroot}%{_bindir}/litehttpd-admin
install -D -m 0644 %{SOURCE2} %{buildroot}%{_unitdir}/litehttpd-admin.service
install -D -m 0640 %{SOURCE3} %{buildroot}/etc/litehttpd/admin.json
install -d -m 0700 %{buildroot}/var/lib/litehttpd-admin

%post
# Ensure /var/www and the ACME webroot exist before ProtectSystem=strict mounts
# ReadWritePaths=-/var/www on minimal servers that do not yet have /var/www.
if [ ! -e /var/www ] && [ ! -L /var/www ]; then
    install -d -m 0755 -o root -g root /var/www
fi
if [ -d /var/www ] && [ ! -L /var/www ] && [ ! -e /var/www/.litehttpd-acme-webroot ] && [ ! -L /var/www/.litehttpd-acme-webroot ]; then
    install -d -m 0755 -o root -g root /var/www/.litehttpd-acme-webroot
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

LEGACY_7080=0
OLS_ADMIN_CONF="/usr/local/lsws/admin/conf/admin_config.conf"
if [ -f "$OLS_ADMIN_CONF" ] && grep -Eq '^[[:space:]]*address[[:space:]]+[^#]*:7080([^0-9]|$)' "$OLS_ADMIN_CONF" 2>/dev/null; then
    LEGACY_7080=1
elif command -v ss >/dev/null 2>&1 && ss -tlnH 2>/dev/null | grep -Eq ':7080([^0-9]|$)'; then
    LEGACY_7080=1
fi

echo ""
echo "=== litehttpd-admin installed ==="
echo "Existing OpenLiteSpeed admin_config.conf was NOT modified."
if [ "$LEGACY_7080" -eq 1 ]; then
    echo "Port 7080 appears to be in use by legacy OLS WebAdmin (or another process)."
    echo "To take over port 7080 cleanly (creates a backup first):"
    echo "  sudo litehttpd-admin takeover-7080 && sudo systemctl enable --now litehttpd-admin && sudo litehttpd-admin setup-token"
    echo "Or edit /etc/litehttpd/admin.json to bind a different listen_addr before starting."
else
    echo "To enable and initialize litehttpd-admin:"
    echo "  sudo systemctl enable --now litehttpd-admin && sudo litehttpd-admin setup-token"
fi
echo "Security: prefer binding loopback (\"listen_addr\": \"127.0.0.1:7080\"), configuring"
echo "  \"ip_allowlist\", or accessing via SSH tunnel instead of exposing :7080 publicly."
echo ""

%preun
%systemd_preun litehttpd-admin.service

%postun
%systemd_postun_with_restart litehttpd-admin.service

%files
%attr(0755,root,root) %{_bindir}/litehttpd-admin
%attr(0644,root,root) %{_unitdir}/litehttpd-admin.service
%config(noreplace) %attr(0640,root,root) /etc/litehttpd/admin.json
%dir %attr(0700,root,root) /var/lib/litehttpd-admin

%changelog
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.3-1
- Release litehttpd-admin 3.4.3: align
  TestSetupTokenPersistenceLockoutAndConsume concurrency to
  MaxAuthOpPBKDF2InFlight to eliminate 2-vCPU -race flakiness, and upgrade
  GitHub Actions workflows to native node24 major versions
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.2-1
- Release litehttpd-admin 3.4.2: harden serveSPA redirect canonicalization
  against leading /\ backslash protocol-relative URLs, switch webhook HMAC
  signing to zero-prealloc streaming mac.Write(), simplify validationf() error
  multi-wrapping, and enable CodeQL Go security-extended scanning (0 alerts)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.1-1
- Release litehttpd-admin 3.4.1 (security hardening): multi-tenant RBAC field
  guards on /sites/{name}/detail & /proxies/{name}, BundleV1 relative static
  subpath confinement, unified UDS allowlist & IMDS/obfuscated numeric IP SSRF
  blocking, ExtraAllowedRoots per-tx isolation & crash recovery, <<< single-line
  heredoc rejection, split PBKDF2 semaphores with (IP, username) backoff &
  role-aware session eviction, fail-closed tokens.json cache, and archcheck
  RULE-09/10 + RBAC reflection invariant tests
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.4.0-1
- Release litehttpd-admin 3.4.0: pure-stdlib RFC 6238/4226 TOTP 2FA with SVG
  QR code and recovery codes (plus reset-totp CLI), Schema v2 Multi-Admin RBAC
  (admin/operator/viewer with site_scope_mode), Active Sessions visibility &
  revocation, Native Edge Auth UI (EdgeApiKey/EdgeApiKeyHeader/EdgeJwtVerify),
  litehttpd-explain Apache parity annotations, 8 built-in DNS-01 providers
  (adds Hetzner Cloud DNS, Porkbun v3, DigitalOcean v2), and 135 OpenAPI 3.1.0
  routes
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 3.3.0-1
- Release litehttpd-admin 3.3.0: Proxy Gateway Pro (weighted load balancing,
  header presets, Edge Access Lists, active upstream health monitoring), OLS
  .rtreport live telemetry + 3-tier ring series + Prometheus exporter, Access
  Log Live Tail SSE, multi-channel Alerts Center (isolated alerts.key vault),
  multi-file snapshot unified Myers diff & crash-safe tx journal, zero-secret
  sanitized config export/import, multi-version LSPHP switching, DNSPod &
  Route53 DNS-01, RFC 6960 OCSP stapling/verification, 119 OpenAPI 3.1.0 routes,
  and 19 MCP tools
* Sun Dec 20 2026 LiteHTTPD <noreply@litehttpd.com> - 3.2.0-1
- Release litehttpd-admin 3.2.0: ACME DNS-01 wildcard/multi-SAN certificates
  (Cloudflare, Aliyun, Generic Signed Webhook + AES-256-GCM vault), 3-way
  TLS/PQC consistency audit, EnsureListenerDefaultSSL fallback cert seeding,
  zero-exec /proc/<pid>/cgroup Systemd discovery + opt-in Docker/Podman UDS
  discovery, 6-scope Bearer API tokens, OpenAPI 3.1.0 spec, pure-stdlib MCP
  stdio server, and netguard SSRF/cloud-metadata protection
* Sat Dec 19 2026 LiteHTTPD <noreply@litehttpd.com> - 2.14.2-1
- Add standalone optional litehttpd-admin RPM packaging (EL8/EL9/EL10, x86_64/aarch64)
