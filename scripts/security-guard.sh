#!/usr/bin/env bash
# =============================================================================
# LiteHTTPD Repository Security Guard
#
# Self-contained static checks wired into `scripts/quality.sh blocking`:
#   1. Packaging & installer hardening (setup-repo.sh, specs, DEB maintainer
#      scripts, tarball installers)
#   2. Systemd unit sandboxing baseline (EL8 systemd 239 compatible)
#   3. GitHub Actions workflow least-privilege & supply-chain rules
#   4. C11 env-var blacklist guard (LITEHTTPD_ prefix blocked)
#   5. C11 X-Forwarded-For direct header lookup allowlist
#
# Usage: bash scripts/security-guard.sh
# =============================================================================

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

FAIL=0

pass() {
    printf '[OK]   %s\n' "$*"
}

fail() {
    printf '[FAIL] %s\n' "$*" >&2
    FAIL=$((FAIL + 1))
}

strip_comments() {
    awk '
        /^[[:space:]]*#/ { print ""; next }
        { print }
    ' < "$1"
}

echo "=== LiteHTTPD Security Guard ==="

# ── 1. setup-repo.sh HTTPS + GPG pinning checks ──
SETUP_SH="packaging/setup-repo.sh"
if [ -f "$SETUP_SH" ]; then
    nc="$(strip_comments "$SETUP_SH")"
    if printf '%s\n' "$nc" | grep -Eq '(^|[^[:alnum:]_])http://'; then
        fail "$SETUP_SH contains plaintext http:// URL"
    elif printf '%s\n' "$nc" | grep -Eq 'https(\\)?\?://'; then
        fail "$SETUP_SH URL regex allows http:// downgrade"
    else
        pass "$SETUP_SH enforces strict https:// URL validation"
    fi

    if printf '%s\n' "$nc" | grep -Eq 'EXPECTED_GPG_FPR="[0-9A-F]{40}"' && \
       printf '%s\n' "$nc" | grep -Eq 'EXPECTED_GPG_SHA256="[0-9a-f]{64}"'; then
        pass "$SETUP_SH pins primary GPG fingerprint and SHA256"
    else
        fail "$SETUP_SH missing pinned EXPECTED_GPG_FPR or EXPECTED_GPG_SHA256"
    fi

    bad_tls=0
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if printf '%s\n' "$line" | grep -Eq '^[[:space:]]*curl[[:space:]]'; then
            if ! printf '%s\n' "$line" | grep -Eq -- "--proto[[:space:]]+['\"]?=https['\"]?([[:space:]]|$)" || \
               ! printf '%s\n' "$line" | grep -Eq -- '--tlsv1\.[23]([[:space:]]|$)'; then
                fail "$SETUP_SH curl call missing --proto '=https' or --tlsv1.2+: $line"
                bad_tls=1
            fi
        fi
        if printf '%s\n' "$line" | grep -Eq '^[[:space:]]*wget[[:space:]]'; then
            if ! printf '%s\n' "$line" | grep -Eq -- '--https-only'; then
                fail "$SETUP_SH wget call missing --https-only: $line"
                bad_tls=1
            fi
        fi
    done <<< "$nc"
    [ "$bad_tls" -eq 0 ] && pass "$SETUP_SH curl/wget enforce HTTPS + TLS 1.2+"
else
    fail "missing $SETUP_SH"
fi

# ── 2. RPM specs, DEB maintainer scripts, and tarball installers ──
# Use temp file with grep (avoid SIGPIPE on >64KB specs under pipefail).
nc_tmp="$(mktemp)"
trap 'rm -f "$nc_tmp"' EXIT

SCRIPT_TARGETS=()
for f in \
    packaging/litehttpd.spec \
    packaging/openlitespeed-litehttpd.spec \
    packaging/litehttpd-admin.spec \
    packaging/tarball/install-module.sh \
    packaging/tarball/install-patch.sh \
    packaging/tarball/install-full.sh \
    private-packaging/debian/openlitespeed-litehttpd/preinst \
    private-packaging/debian/openlitespeed-litehttpd/postinst \
    private-packaging/debian/openlitespeed-litehttpd/prerm \
    private-packaging/debian/openlitespeed-litehttpd/postrm \
    private-packaging/debian/litehttpd/preinst \
    private-packaging/debian/litehttpd/postinst \
    private-packaging/debian/litehttpd/prerm \
    private-packaging/debian/litehttpd/postrm \
    private-packaging/debian/litehttpd-admin/postinst; do
    [ -f "$f" ] && SCRIPT_TARGETS+=("$f")
done

pkg_bad=0
for f in "${SCRIPT_TARGETS[@]}"; do
    strip_comments "$f" > "$nc_tmp"

    # Secret/key generation requires umask 077
    if grep -Eq '(openssl[[:space:]]+(req|genrsa|genpkey)|-keyout|>[[:space:]]*"?\$?(HTPASSWD|PASSFILE|SSLKEY)|htpasswd[[:space:]]+-c)' "$nc_tmp"; then
        if ! grep -Eq '(^|[[:space:];(])umask[[:space:]]+0?077([[:space:];)]|$)' "$nc_tmp"; then
            fail "$f generates keys/passwords without umask 077"
            pkg_bad=1
        fi
    fi

    # No plaintext password var on CLI argv
    if grep -Eq '(admin_php.*\$(ADMIN_)?PASS|htpasswd[[:space:]]+-[A-Za-z]*b[[:space:]].*\$|-pass(in|out)?[[:space:]]+pass:\$)' "$nc_tmp"; then
        fail "$f passes secret variable on process argv"
        pkg_bad=1
    fi

    # No root chown without -h on secret vars
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if printf '%s\n' "$line" | grep -Eq '(^|[[:space:];&|])chown[[:space:]]' && \
           printf '%s\n' "$line" | grep -Eq '\$(HTPASSWD|SSLKEY|SSLCERT)|/htpasswd|/webadmin\.key' && \
           ! printf '%s\n' "$line" | grep -Eq 'chown[[:space:]]+-[A-Za-z]*h'; then
            fail "$f chown without -h on secret path: $line"
            pkg_bad=1
        fi
        if printf '%s\n' "$line" | grep -Eq '>>[[:space:]]*"?(\$OLS_CONF|[^[:space:]]*httpd_config\.conf)' && \
           ! printf '%s\n' "$line" | grep -Eq 'runuser|su[[:space:]]'; then
            fail "$f appends as root to httpd_config.conf: $line"
            pkg_bad=1
        fi
    done < "$nc_tmp"

    # /etc/tmpfiles.d/ writes must preserve existing files and symlinks
    if grep -Eq '(>[[:space:]]*|tee[[:space:]]+|install[[:space:]].*|cp[[:space:]].*|mv[[:space:]].*)["'"'"']?/etc/tmpfiles\.d/' "$nc_tmp"; then
        if ! grep -Eq '![[:space:]]+-e[[:space:]]+["'"'"']?/etc/tmpfiles\.d/' "$nc_tmp" || \
           ! grep -Eq '![[:space:]]+-L[[:space:]]+["'"'"']?/etc/tmpfiles\.d/' "$nc_tmp"; then
            fail "$f writes /etc/tmpfiles.d/ without both ! -e and ! -L guards"
            pkg_bad=1
        fi
    fi
done
[ "$pkg_bad" -eq 0 ] && pass "packaging specs, maintainer scripts, and tarball installers pass hardening checks (${#SCRIPT_TARGETS[@]} files)"

# ── 3. Systemd units ──
unit_bad=0
for u in \
    firewalld/litehttpd-firewalld.service \
    packaging/litehttpd-admin.service \
    private-packaging/debian/openlitespeed-litehttpd/lshttpd.service; do
    [ -f "$u" ] || continue
    nc="$(strip_comments "$u")"
    if ! printf '%s\n' "$nc" | grep -Eq '^LimitCORE=0[[:space:]]*$'; then
        fail "$u missing LimitCORE=0"
        unit_bad=1
    fi
    if ! printf '%s\n' "$nc" | grep -Eq '^ProtectKernelModules=(yes|true|1|on)[[:space:]]*$'; then
        fail "$u missing ProtectKernelModules=yes"
        unit_bad=1
    fi
    case "$(basename "$u")" in
        lshttpd.service) ;;
        *)
            last_cap="$(printf '%s\n' "$nc" | awk -F= '/^CapabilityBoundingSet=/{v=$2} END{print v}')"
            if [ -z "$last_cap" ] || printf '%s\n' "$last_cap" | grep -Eq '^[[:space:]]*~'; then
                fail "$u must restrict CapabilityBoundingSet= with an allowlist"
                unit_bad=1
            fi
            if ! printf '%s\n' "$nc" | grep -Eq '^UMask=0?077[[:space:]]*$'; then
                fail "$u missing UMask=0077"
                unit_bad=1
            fi
            if ! printf '%s\n' "$nc" | grep -Eq '^NoNewPrivileges=(yes|true|1|on)[[:space:]]*$'; then
                fail "$u missing NoNewPrivileges=yes"
                unit_bad=1
            fi
            ;;
    esac
done
[ "$unit_bad" -eq 0 ] && pass "systemd units pass sandboxing baseline"

# ── 4. GitHub Actions workflows least-privilege & supply-chain checks ──
wf_bad=0
wf_count=0
for wf in .github/workflows/*.yml .github/workflows/*.yaml; do
    [ -f "$wf" ] || continue
    wf_count=$((wf_count + 1))
    nc="$(strip_comments "$wf")"
    if printf '%s\n' "$nc" | awk '
        /^permissions:/ {
            if ($0 ~ /write-all/) { found = 1 }
            flag = 1; next
        }
        /^[^[:space:]]/ { flag = 0 }
        flag && /^[[:space:]]+contents:[[:space:]]*write([[:space:]]|$)/ { found = 1 }
        END { exit !found }
    '; then
        fail "$wf grants top-level contents: write or write-all"
        wf_bad=1
    fi
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        if printf '%s\n' "$line" | grep -Eq '(^|[[:space:];&|])pip3?[[:space:]]+install[[:space:]]'; then
            if ! printf '%s\n' "$line" | grep -Eq -- '--require-hashes'; then
                if printf '%s\n' "$line" | awk '{
                    in_pip = 0
                    for (i = 1; i <= NF; i++) {
                        if ($i ~ /^pip3?$/ && $(i+1) == "install") { in_pip = 1; i++; continue }
                        if (!in_pip) continue
                        if ($i ~ /^[;&|]/) { in_pip = 0; continue }
                        if ($i ~ /^-/) continue
                        if ($i !~ /==/) { exit 0 }
                    }
                    exit 1
                }'; then
                    fail "$wf contains unpinned pip install: $line"
                    wf_bad=1
                fi
            fi
        fi
    done <<< "$nc"
done
[ "$wf_bad" -eq 0 ] && pass "GitHub Actions workflows pass least-privilege & pip pinning checks ($wf_count files)"

# ── 5. C11 env-var blacklist guard (LITEHTTPD_ prefix) ──
ENV_C="src/htaccess_exec_env.c"
if [ -f "$ENV_C" ]; then
    if awk '
        /^int is_env_blacklisted\(/ { in_fn = 1 }
        in_fn && /strncasecmp\(name,[[:space:]]*"LITEHTTPD_",[[:space:]]*10\)[[:space:]]*==[[:space:]]*0/ { found = 1 }
        in_fn && /^\}/ { in_fn = 0 }
        END { exit !found }
    ' "$ENV_C"; then
        pass "$ENV_C blocks LITEHTTPD_ prefix in is_env_blacklisted"
    else
        fail "$ENV_C does not block LITEHTTPD_ prefix in is_env_blacklisted"
    fi
else
    fail "missing $ENV_C"
fi

# ── 6. C11 direct X-Forwarded-For header lookup allowlist ──
xff_hits="$(
    grep -rnE 'lsi_session_get_req_header_by_name\([^;]*X-Forwarded-For' src/ || true
)"
xff_unexpected=""
if [ -n "$xff_hits" ]; then
    while IFS= read -r hit; do
        [ -n "$hit" ] || continue
        file="${hit%%:*}"
        case "$file" in
            src/htaccess_client_ip.c | \
            src/htaccess_expr.c)
                ;;
            *)
                xff_unexpected="${xff_unexpected}${hit}"$'\n'
                ;;
        esac
    done <<< "$xff_hits"
fi
if [ -z "$xff_unexpected" ]; then
    pass "no unexpected direct X-Forwarded-For lookups in src/"
else
    fail "unexpected direct X-Forwarded-For header lookup(s) outside allowlisted helpers:"
    printf '%s' "$xff_unexpected" >&2
fi

if [ "$FAIL" -ne 0 ]; then
    printf '\nSecurity guard FAILED with %d finding(s).\n' "$FAIL" >&2
    exit 1
fi
printf '\nSecurity guard PASSED (0 findings).\n'
