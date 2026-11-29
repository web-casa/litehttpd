#!/bin/sh
# install-module.sh — overlay the litehttpd_htaccess module onto an EXISTING
# OpenLiteSpeed install (official package or any build). Version-independent:
# the module uses only the public LSIAPI, so it works on any OLS >= 1.7.
#
# It does NOT replace the openlitespeed binary, so RewriteRule and php_value
# are parsed but NOT executed (those need the patched binary — use the
# litehttpd-ols-patch overlay or the full tarball for those features).
#
# Layout shipped in the tarball:
#   litehttpd-module-<ver>/
#     ├── litehttpd_htaccess.so
#     └── install.sh   (this script)
#
# Usage:
#   sudo ./install.sh
#   sudo LSWS_HOME=/opt/lsws ./install.sh
set -eu

PREFIX="${LSWS_HOME:-/usr/local/lsws}"
HERE=$(cd "$(dirname "$0")" && pwd)
SO="$HERE/litehttpd_htaccess.so"

if [ "$(id -u)" != 0 ]; then
    echo "ERROR: run as root (sudo ./install.sh)" >&2
    exit 1
fi
if [ ! -f "$SO" ]; then
    echo "ERROR: $SO not found — is this the extracted tarball?" >&2
    exit 1
fi
if [ ! -d "$PREFIX/modules" ] || [ ! -f "$PREFIX/conf/httpd_config.conf" ]; then
    echo "ERROR: OpenLiteSpeed not found at $PREFIX." >&2
    echo "  Install the official OpenLiteSpeed first, or set LSWS_HOME." >&2
    exit 1
fi

install -m 755 "$SO" "$PREFIX/modules/litehttpd_htaccess.so"

CONF="$PREFIX/conf/httpd_config.conf"
if ! grep -q '^module litehttpd_htaccess' "$CONF"; then
    cp -a "$CONF" "$CONF.litehttpd.bak" 2>/dev/null || true
    printf '\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n' >> "$CONF"
    echo "Enabled module in $CONF (backup: $CONF.litehttpd.bak)"
else
    echo "Module already enabled in $CONF"
fi

# ── BotChallenge runtime dir (Scheme A1) ──
BCDIR=/run/litehttpd
BCGROUP=$(awk '$1=="group"{print $2; exit}' "$CONF" 2>/dev/null || true)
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
echo "=== litehttpd_htaccess module installed onto $PREFIX ==="
echo "Restart OpenLiteSpeed: $PREFIX/bin/lswsctrl restart"
echo "NOTE: RewriteRule / php_value are parsed but NOT executed with the stock"
echo "      binary. For those, use litehttpd-ols-patch-*.tgz or the full tarball."
