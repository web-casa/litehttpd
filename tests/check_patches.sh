#!/usr/bin/env bash
# =============================================================================
# Patch and release-target consistency checker
#
# This catches mistakes that a compiled-binary strings check cannot catch, such
# as a patched symbol being present while the added control flow is broken.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TARGET_OLS_VERSION="1.9.5"
FAIL=0

fail() {
    echo "ERROR: $*" >&2
    FAIL=1
}

echo "========================================"
echo " Patch Consistency Check"
echo "========================================"

SPEC="$ROOT/packaging/openlitespeed-litehttpd.spec"
RELEASE_YML="$ROOT/.github/workflows/release.yml"
REWRITE_PATCH="$ROOT/patches/0002-lsiapi-rewrite.patch"
READAPACHE_PATCH="$ROOT/patches/0003-readapacheconf.patch"
ASSET_ARCH_TGZ_LITERAL="\${ASSET_ARCH}-linux.tgz"
HAS_RELEASE_PACKAGING=0
if [ -f "$SPEC" ] &&
    [ -f "$RELEASE_YML" ] &&
    [ -f "$ROOT/packaging/setup-repo.sh" ]; then
    HAS_RELEASE_PACKAGING=1
fi

existing_files() {
    local path

    for path in "$@"; do
        [ -f "$path" ] && printf '%s\n' "$path"
    done
}

if [ "$HAS_RELEASE_PACKAGING" = "1" ]; then
    spec_version="$(awk '/^%global[[:space:]]+ols_version[[:space:]]+/ { print $3; exit }' "$SPEC")"
    if [ "$spec_version" != "$TARGET_OLS_VERSION" ]; then
        fail "spec pins OLS $spec_version, expected $TARGET_OLS_VERSION"
    else
        echo "OK: spec pins OLS $TARGET_OLS_VERSION"
    fi
else
    echo "SKIP: release packaging checks unavailable in this checkout"
fi

mapfile -t build_critical_files < <(existing_files \
    "$RELEASE_YML" \
    "$ROOT/tests/e2e/Dockerfile.custom-ols" \
    "$ROOT/tests/e2e/compare/Dockerfile.ols-module" \
    "$ROOT/tests/e2e/vps-5engine/deploy.sh" \
    "$ROOT/integration-tests/Dockerfile.ols" \
    "$ROOT/patches/README.md")

if [ "${#build_critical_files[@]}" -gt 0 ] &&
    grep -Eq 'v1\.8\.5|openlitespeed-1\.8\.5|/tmp/v1\.8\.5\.tar\.gz|v1\.9\.4|openlitespeed-1\.9\.4|/tmp/v1\.9\.4\.tar\.gz|libpcre3-dev' \
        "${build_critical_files[@]}"; then
    fail "build-critical files still contain stale OLS 1.8.5/1.9.4 or system PCRE1 references"
elif [ "$HAS_RELEASE_PACKAGING" = "1" ] && awk '
    /^%changelog/ { in_changelog = 1 }
    !in_changelog && /v1\.8\.5|openlitespeed-1\.8\.5|\/tmp\/v1\.8\.5\.tar\.gz|v1\.9\.4|openlitespeed-1\.9\.4|\/tmp\/v1\.9\.4\.tar\.gz|libpcre3-dev/ { bad = 1 }
    END { exit bad ? 0 : 1 }
' "$SPEC"; then
    fail "active spec sections still contain stale OLS 1.8.5/1.9.4 or system PCRE1 references"
else
    echo "OK: build-critical files no longer reference stale OLS 1.8.5/1.9.4 or system PCRE1"
fi

if [ "$HAS_RELEASE_PACKAGING" = "1" ]; then
    if grep -q 'platform: linux/arm64' "$RELEASE_YML" ||
    grep -q 'qemu: true' "$RELEASE_YML" ||
    grep -q 'docker/setup-qemu-action' "$RELEASE_YML"; then
        fail "release workflow still contains QEMU ARM64 emulation (must use native ubuntu-24.04-arm)"
    elif ! grep -q 'asset_arch: x86_64' "$RELEASE_YML" ||
    ! grep -q 'asset_arch: aarch64' "$RELEASE_YML" ||
    ! grep -q 'aarch64' "$ROOT/packaging/setup-repo.sh"; then
        fail "release workflow or repo setup is missing native dual-arch (x86_64 + aarch64) support"
    elif ! grep -Fq "$ASSET_ARCH_TGZ_LITERAL" "$RELEASE_YML"; then
        fail "release workflow no longer names tarballs from the selected asset architecture"
    else
        echo "OK: release workflow publishes native dual-arch (x86_64 + aarch64) artifacts with zero QEMU"
    fi

    if ! grep -Fq 'rm -f %{buildroot}%{install_dir}/adminpasswd' "$SPEC" ||
    ! grep -q 'build-time WebAdmin password' "$SPEC" ||
    ! grep -q 'LSWS/adminpasswd' "$RELEASE_YML" ||
    ! grep -q 'LSWS/adminpasswd' "$ROOT/tests/e2e/Dockerfile.custom-ols"; then
        fail "release packaging is missing build-time WebAdmin password removal/checks"
    else
        echo "OK: release packaging removes build-time WebAdmin password"
    fi

    if ! grep -Eq '^Requires:[[:space:]]+libcrypt\.so\.1\(\)\(64bit\)$' "$SPEC" ||
    grep -Eq '^%if[[:space:]]+0%\{\?el10\}' "$SPEC"; then
        fail "spec must require libcrypt.so.1()(64bit) unconditionally instead of %if 0%{?el10}"
    else
        echo "OK: spec requires libcrypt.so.1()(64bit) for EL8/EL9/EL10 runtime compatibility"
    fi
fi

if ! grep -q 'HttpContext tmpCtx;' "$REWRITE_PATCH"; then
    fail "rewrite patch no longer creates the temporary HttpContext required by parseRules"
else
    echo "OK: rewrite patch keeps parseRules context"
fi

if ! grep -q 'getStatusCode()' "$REWRITE_PATCH"; then
    fail "rewrite patch no longer exposes RewriteEngine::getStatusCode()"
else
    echo "OK: rewrite patch keeps redirect status propagation"
fi

if ! grep -q 'text_len > 1024 \* 1024' "$REWRITE_PATCH"; then
    fail "rewrite patch is missing the 1MB parse input limit"
else
    echo "OK: rewrite patch keeps parse input limit"
fi

if awk '
    /if \(!rules_text \|\| text_len <= 0\)/ {
        getline next_line
        if (next_line ~ /if \(text_len > 1024 \* 1024\)/)
            bad = 1
    }
    END { exit bad ? 0 : 1 }
' "$REWRITE_PATCH"; then
    fail "rewrite patch has the known broken guard: null/empty check falls through to size check"
else
    echo "OK: rewrite patch guard is braced/structured"
fi

if grep -q 'LOG_LEVEL_WARN' "$READAPACHE_PATCH"; then
    fail "readapacheconf patch uses LOG_LEVEL_WARN (plainconf.h only defines LOG_LEVEL_ERR and LOG_LEVEL_INFO)"
else
    echo "OK: readapacheconf patch uses valid plainconf LOG_LEVEL constants"
fi

if [ -n "${OLS_SOURCE_DIR:-}" ]; then
    if [ ! -d "$OLS_SOURCE_DIR" ]; then
        fail "OLS_SOURCE_DIR does not exist: $OLS_SOURCE_DIR"
    else
        tmpdir="$(mktemp -d)"
        trap 'rm -rf "$tmpdir"' EXIT
        cp -a "$OLS_SOURCE_DIR/." "$tmpdir/src/"
        for patch_file in "$ROOT"/patches/000{1,2,3}-*.patch; do
            patch_name="$(basename "$patch_file")"
            echo "Dry-run apply (0 fuzz, 0 offset): $patch_name"
            if ! dry_out="$(cd "$tmpdir/src" && patch -p1 --dry-run --fuzz=0 < "$patch_file" 2>&1)"; then
                echo "$dry_out" >&2
                fail "patch dry-run failed: $patch_name"
                break
            fi
            if printf '%s\n' "$dry_out" | grep -Eiq 'offset|fuzz'; then
                echo "$dry_out" >&2
                fail "patch dry-run had non-zero offset or fuzz: $patch_name"
                break
            fi
            if ! apply_out="$(cd "$tmpdir/src" && patch -p1 --fuzz=0 < "$patch_file" 2>&1)"; then
                echo "$apply_out" >&2
                fail "patch apply failed: $patch_name"
                break
            fi
            if printf '%s\n' "$apply_out" | grep -Eiq 'offset|fuzz'; then
                echo "$apply_out" >&2
                fail "patch apply had non-zero offset or fuzz: $patch_name"
                break
            fi
        done
        echo "OK: patches apply cleanly (0 fuzz, 0 offset) to OLS_SOURCE_DIR"

        APPLIED="$tmpdir/src"
        if ! grep -q 'set_php_config_value' "$APPLIED/include/ls.h" ||
            ! grep -q 'set_php_config_flag' "$APPLIED/include/ls.h" ||
            ! grep -q 'litehttpd_get_abi_info' "$APPLIED/src/lsiapi/lsiapilib.cpp" ||
            ! grep -q 'litehttpd_lsiapi_extensions_v1' "$APPLIED/src/lsiapi/lsiapilib.cpp" ||
            ! grep -q 'getReqPHPConfig' "$APPLIED/src/lsiapi/lsiapilib.cpp" ||
            ! grep -q 'getReqPHPConfig' "$APPLIED/src/extensions/lsapi/lsapireq.cpp" ||
            ! grep -q 'pCfg->buildLsapiEnv();' "$APPLIED/src/lsiapi/lsiapilib.cpp"; then
            fail "patch 0001 semantic check failed: per-request PHPConfig / ABI handshake path is incomplete"
        else
            echo "OK: patch 0001 exposes per-request PHPConfig, ABI handshake, and rebuilds LSAPI env"
        fi

        if ! grep -q 'parse_rewrite_rules' "$APPLIED/include/ls.h" ||
            ! grep -q 'exec_rewrite_rules' "$APPLIED/include/ls.h" ||
            ! grep -q 'getStatusCode()' "$APPLIED/src/http/rewriteengine.h" ||
            ! grep -q 'clearContextState(REWRITE_REDIR)' "$APPLIED/src/lsiapi/lsiapilib.cpp" ||
            ! grep -q 'pReq->postRewriteProcess' "$APPLIED/src/lsiapi/lsiapilib.cpp" ||
            ! grep -q 'REWRITE_REDIR' "$APPLIED/src/lsiapi/lsiapilib.cpp"; then
            fail "patch 0002 semantic check failed: Rewrite LSIAPI path is incomplete"
        else
            echo "OK: patch 0002 exposes rewrite parse/exec/free, RewriteBase override, and redirect flow"
        fi

        if ! grep -q 'apacheconf_parser.c' "$APPLIED/src/main/CMakeLists.txt" ||
            ! grep -q 'ols_config_writer.c' "$APPLIED/src/main/CMakeLists.txt" ||
            ! grep -q 'readApacheConf: parsing' "$APPLIED/src/main/plainconf.cpp" ||
            ! grep -q 'calloc(1, sizeof(ap_config_t))' "$APPLIED/src/main/plainconf.cpp" ||
            ! grep -q 'ap_parse_config' "$APPLIED/src/main/plainconf.cpp" ||
            ! grep -q 'ols_write_config' "$APPLIED/src/main/plainconf.cpp" ||
            ! grep -q 'loadConfFile(outputDir)' "$APPLIED/src/main/plainconf.cpp"; then
            fail "patch 0003 semantic check failed: readApacheConf integration is incomplete"
        elif awk '
            /ap_parse_config\(apachePath/ { parse_line = NR }
            /strncmp\(portmapArg, "portmap=", 8\)/ { portmap_line = NR }
            END { exit (parse_line > 0 && portmap_line > parse_line) ? 1 : 0 }
        ' "$APPLIED/src/main/plainconf.cpp"; then
            fail "patch 0003 applies portmap before ap_parse_config (would be wiped by memset)"
        else
            echo "OK: patch 0003 wires heap-allocated readApacheConf and applies portmap after parse"
        fi

        if [ -f "$ROOT/patches/0004-autoindex-403.patch" ]; then
            fail "deprecated patches/0004-autoindex-403.patch must not exist (Options -Indexes handled in module)"
        else
            echo "OK: deprecated patch 0004 removed (Options -Indexes enforced by module)"
        fi
    fi
fi

echo "========================================"
exit "$FAIL"
