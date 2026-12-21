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

CONF="$PREFIX/conf/httpd_config.conf"
if ! is_safe_path "$CONF" || [ -L "$CONF" ]; then
    echo "ERROR: unsafe httpd_config.conf path: $CONF" >&2
    exit 1
fi
if ! grep -Eq '^[[:space:]]*module[[:space:]]+litehttpd_htaccess\b' "$CONF"; then
    _owner="$(stat -c %U "$CONF" 2>/dev/null || true)"
    if [ "$_owner" = "lsadm" ]; then
        run_as_lsadm_sh '
            set -eu
            [ ! -L "$1" ] && [ -f "$1" ] || exit 1
            if [ ! -e "$1.litehttpd.bak" ] && [ ! -L "$1.litehttpd.bak" ]; then
                cp -a "$1" "$1.litehttpd.bak" 2>/dev/null || true
            fi
            printf "\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n" >> "$1"
        ' "$CONF"
        echo "Enabled module in $CONF (backup: $CONF.litehttpd.bak)"
    elif [ "$_owner" = "root" ] && [ ! -L "$(dirname "$CONF")" ] && \
         [ "$(stat -c %U "$(dirname "$CONF")" 2>/dev/null || true)" = "root" ]; then
        if [ ! -e "$CONF.litehttpd.bak" ] && [ ! -L "$CONF.litehttpd.bak" ]; then
            cp -a "$CONF" "$CONF.litehttpd.bak" 2>/dev/null || true
        fi
        printf '\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n' >> "$CONF"
        echo "Enabled module in $CONF (backup: $CONF.litehttpd.bak)"
    else
        echo "WARN: skipping automatic edit of $CONF (unexpected owner: ${_owner:-unknown}); add module litehttpd_htaccess manually" >&2
    fi
else
    echo "Module already enabled in $CONF"
fi

# ── BotChallenge runtime dir (Scheme A1) ──
BCDIR=/run/litehttpd
BCGROUP=$(awk '$1=="group"{print $2; exit}' "$CONF" 2>/dev/null || true)
BCGROUP=${BCGROUP:-nogroup}
if ! validate_worker_group "$BCGROUP"; then
    if validate_worker_group nogroup; then
        BCGROUP=nogroup
    elif validate_worker_group nobody; then
        BCGROUP=nobody
    else
        BCGROUP=root
    fi
fi
if [ ! -L "$BCDIR" ]; then
    install -d -m 0750 -o root -g "$BCGROUP" "$BCDIR"
    chown -h root:"$BCGROUP" "$BCDIR" 2>/dev/null || true
    chmod 0750 "$BCDIR" 2>/dev/null || true
fi
if [ -d /etc/tmpfiles.d ] || [ -d /run/systemd/system ]; then
    mkdir -p /etc/tmpfiles.d 2>/dev/null || true
    if [ ! -e /etc/tmpfiles.d/litehttpd.conf ] && [ ! -L /etc/tmpfiles.d/litehttpd.conf ]; then
        cat > /etc/tmpfiles.d/litehttpd.conf <<TMPF 2>/dev/null || true
d $BCDIR 0750 root $BCGROUP -
TMPF
    fi
fi

echo ""
echo "=== litehttpd_htaccess module installed onto $PREFIX ==="
echo "Restart OpenLiteSpeed: $PREFIX/bin/lswsctrl restart"
echo "NOTE: RewriteRule / php_value are parsed but NOT executed with the stock"
echo "      binary. For those, use litehttpd-ols-patch-*.tgz or the full tarball."
