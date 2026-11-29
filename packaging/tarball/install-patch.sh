#!/bin/sh
# install-patch.sh — overlay the PATCHED openlitespeed binary + litehttpd
# module onto an EXISTING OpenLiteSpeed install, enabling the full feature set
# (RewriteRule execution, php_value/php_flag, readApacheConf, Options -Indexes
# returns 403).
#
# IMPORTANT: the patched binary is built for a SPECIFIC OpenLiteSpeed version
# and must match the version already installed (the rest of the lsws tree —
# admin console, configs — is version-specific). The script refuses to run on
# a mismatched version. The original binary is backed up before replacement.
#
# Layout shipped in the tarball:
#   litehttpd-ols-patch-<ver>/
#     ├── openlitespeed            (patched binary)
#     ├── litehttpd_htaccess.so
#     ├── VERSION                  (the OLS version this patch targets)
#     └── install.sh   (this script)
#
# Usage:
#   sudo ./install.sh
#   sudo LSWS_HOME=/opt/lsws ./install.sh
#   sudo FORCE_VERSION=1 ./install.sh   # skip the version match check (risky)
set -eu

PREFIX="${LSWS_HOME:-/usr/local/lsws}"
HERE=$(cd "$(dirname "$0")" && pwd)
NEWBIN="$HERE/openlitespeed"
SO="$HERE/litehttpd_htaccess.so"
EXPECT_VER=$(cat "$HERE/VERSION" 2>/dev/null || echo "")

if [ "$(id -u)" != 0 ]; then
    echo "ERROR: run as root (sudo ./install.sh)" >&2
    exit 1
fi
if [ ! -f "$NEWBIN" ] || [ ! -f "$SO" ]; then
    echo "ERROR: tarball payload missing — re-extract the package." >&2
    exit 1
fi

have_library() {
    lib="$1"
    if command -v ldconfig >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q "$lib"; then
        return 0
    fi
    for dir in /lib /lib64 /usr/lib /usr/lib64 \
        /lib/aarch64-linux-gnu /usr/lib/aarch64-linux-gnu \
        /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu
    do
        [ -e "$dir/$lib" ] && return 0
    done
    return 1
}

ensure_runtime_deps() {
    # EL10 no longer ships libcrypt.so.1 by default, but the EL8-built patched
    # OLS binary still needs that compatibility library.
    have_library libcrypt.so.1 && return 0

    echo "Installing runtime compatibility dependency: libcrypt.so.1"
    if command -v dnf >/dev/null 2>&1; then
        dnf -y install libxcrypt-compat
    elif command -v yum >/dev/null 2>&1; then
        yum -y install libxcrypt-compat
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update
        apt-get install -y libcrypt1
    else
        echo "ERROR: libcrypt.so.1 is missing and no supported package manager was found." >&2
        echo "Install libxcrypt-compat (EL) or libcrypt1 (Debian/Ubuntu), then re-run." >&2
        exit 1
    fi

    have_library libcrypt.so.1 || {
        echo "ERROR: libcrypt.so.1 is still missing after dependency installation." >&2
        exit 1
    }
}

ensure_runtime_deps

BIN="$PREFIX/bin/openlitespeed"
if [ ! -x "$BIN" ]; then
    echo "ERROR: OpenLiteSpeed not found at $BIN." >&2
    echo "  Install the official OpenLiteSpeed $EXPECT_VER first, or set LSWS_HOME." >&2
    exit 1
fi

# ── Version match check ──
CUR=$(cat "$PREFIX/VERSION" 2>/dev/null || true)
if [ -z "$CUR" ]; then
    CUR=$("$BIN" -v 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
fi
if [ -n "$EXPECT_VER" ] && [ "$CUR" != "$EXPECT_VER" ]; then
    echo "ERROR: installed OpenLiteSpeed version is '${CUR:-unknown}', but this" >&2
    echo "       patch package targets $EXPECT_VER." >&2
    echo "  The patched binary must match the installed version. Options:" >&2
    echo "   - install official OpenLiteSpeed $EXPECT_VER, then re-run, or" >&2
    echo "   - use the module-only overlay (litehttpd-module-*.tgz), or" >&2
    echo "   - use the full tarball (openlitespeed-litehttpd-*.tgz)." >&2
    echo "  (To override at your own risk: FORCE_VERSION=1 sudo ./install.sh)" >&2
    [ "${FORCE_VERSION:-0}" = "1" ] || exit 1
    echo "FORCE_VERSION=1 set — proceeding despite version mismatch."
fi

# ── Back up + replace the binary ──
BAK="$BIN.orig.$(date +%Y%m%d%H%M%S)"
cp -a "$BIN" "$BAK"
echo "Backed up original binary -> $BAK"
install -m 755 "$NEWBIN" "$BIN"

# ── Install + enable the module ──
install -m 755 "$SO" "$PREFIX/modules/litehttpd_htaccess.so"
CONF="$PREFIX/conf/httpd_config.conf"
if [ -f "$CONF" ] && ! grep -q '^module litehttpd_htaccess' "$CONF"; then
    cp -a "$CONF" "$CONF.litehttpd.bak" 2>/dev/null || true
    printf '\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n' >> "$CONF"
fi

# ── BotChallenge runtime dir (Scheme A1) ──
BCDIR=/run/litehttpd
BCGROUP=""
if [ -f "$CONF" ]; then
    BCGROUP=$(awk '$1=="group"{print $2; exit}' "$CONF" 2>/dev/null || true)
fi
BCGROUP=${BCGROUP:-nogroup}
if ! getent group "$BCGROUP" >/dev/null 2>&1; then
    if getent group nobody >/dev/null 2>&1; then
        BCGROUP=nobody
    else
        BCGROUP=root
    fi
fi
if [ ! -L "$BCDIR" ]; then
    install -d -m 0750 -o root -g "$BCGROUP" "$BCDIR"
    chown root:"$BCGROUP" "$BCDIR" 2>/dev/null || true
    chmod 0750 "$BCDIR" 2>/dev/null || true
fi
if [ -d /etc/tmpfiles.d ] || [ -d /run/systemd/system ]; then
    mkdir -p /etc/tmpfiles.d 2>/dev/null || true
    cat > /etc/tmpfiles.d/litehttpd.conf <<TMPF 2>/dev/null || true
d $BCDIR 0750 root $BCGROUP -
TMPF
fi

echo ""
echo "=== Patched binary + module installed onto $PREFIX ==="
echo "Restart OpenLiteSpeed: $PREFIX/bin/lswsctrl restart"
echo "Rollback: cp -a '$BAK' '$BIN' && $PREFIX/bin/lswsctrl restart"
echo "Full feature set enabled (RewriteRule, php_value/flag, readApacheConf)."
