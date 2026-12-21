#!/bin/sh
# install-full.sh — install the LiteHTTPD-Full edition (patched OpenLiteSpeed
# + bundled litehttpd_htaccess module) from this binary tarball.
#
# Layout shipped in the tarball:
#   openlitespeed-litehttpd-<ver>/
#     ├── lsws/         (the complete patched install tree)
#     └── install.sh    (this script)
#
# Usage:
#   sudo ./install.sh            # fresh install to /usr/local/lsws
#   sudo FORCE=1 ./install.sh    # back up an existing install and reinstall
#   sudo LSWS_HOME=/opt/lsws ./install.sh
set -eu

PREFIX="${LSWS_HOME:-/usr/local/lsws}"
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/lsws"

if [ "$(id -u)" != 0 ]; then
    echo "ERROR: run as root (sudo ./install.sh)" >&2
    exit 1
fi
if [ ! -d "$SRC" ]; then
    echo "ERROR: $SRC not found — is this the extracted tarball?" >&2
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
    # EL10 no longer ships libcrypt.so.1 by default, but the EL8-built OLS
    # binary and bundled WebAdmin PHP still need that compatibility library.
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

# Read-only target preflight BEFORE modifying system accounts or $PREFIX.
if [ -e "$PREFIX" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "ERROR: $PREFIX already exists." >&2
    echo "  - To patch an existing OpenLiteSpeed in place, use the overlay" >&2
    echo "    package (litehttpd-ols-patch-*.tgz) — it keeps your config." >&2
    echo "  - To replace it with this full build, re-run with FORCE=1" >&2
    echo "    (the existing tree will be backed up)." >&2
    exit 1
fi

# ── Service accounts (matches RPM %pre / DEB preinst; validate BEFORE moving $PREFIX) ──
getent group lsadm >/dev/null 2>&1 || groupadd -r lsadm
lsadm_gid="$(getent group lsadm 2>/dev/null | awk -F: '{print $3}' || true)"
getent passwd lsadm >/dev/null 2>&1 || \
    useradd -g "${lsadm_gid:-lsadm}" -d / -r -s /usr/sbin/nologin -c lsadm lsadm >/dev/null 2>&1 || \
    useradd -g "${lsadm_gid:-lsadm}" -d / -r -s /sbin/nologin -c lsadm lsadm >/dev/null 2>&1
if ! getent group lsadm >/dev/null 2>&1 || ! getent passwd lsadm >/dev/null 2>&1; then
    echo "ERROR: failed to provision required WebAdmin account 'lsadm'" >&2
    exit 1
fi
getent group nogroup >/dev/null 2>&1 || groupadd -r nogroup || true
# Dedicated unprivileged worker account required by OLS 1.9.6+ workerUser lswrkr.
getent group lswrkr >/dev/null 2>&1 || groupadd -r lswrkr
lswrkr_gid="$(getent group lswrkr 2>/dev/null | awk -F: '{print $3}' || true)"
getent passwd lswrkr >/dev/null 2>&1 || \
    useradd -g "${lswrkr_gid:-lswrkr}" -d / -r -M -s /usr/sbin/nologin -c lswrkr lswrkr >/dev/null 2>&1 || \
    useradd -g "${lswrkr_gid:-lswrkr}" -d / -r -M -s /sbin/nologin -c lswrkr lswrkr >/dev/null 2>&1
lswrkr_uid="$(id -u lswrkr 2>/dev/null || true)"
lsadm_uid="$(id -u lsadm 2>/dev/null || true)"
nobody_uid="$(id -u nobody 2>/dev/null || true)"
if ! getent group lswrkr >/dev/null 2>&1 || [ -z "$lswrkr_uid" ] || [ "$lswrkr_uid" -le 10 ] || \
   [ "$lswrkr_uid" = "$lsadm_uid" ] || [ "$lswrkr_uid" = "$nobody_uid" ]; then
    echo "ERROR: failed to provision valid unprivileged worker account 'lswrkr' (uid=${lswrkr_uid:-missing}; OLS 1.9.6 requires uid > 10 distinct from nobody and lsadm)" >&2
    exit 1
fi

# Back up any existing installation only after accounts are validated.
if [ -e "$PREFIX" ]; then
    BAK="${PREFIX}.bak.$(date +%Y%m%d%H%M%S)"
    echo "FORCE=1: moving existing $PREFIX -> $BAK"
    mv "$PREFIX" "$BAK"
fi

# ── Copy the install tree ──
mkdir -p "$PREFIX"
if cp --help 2>/dev/null | grep -q -- '--no-preserve'; then
    cp -a --no-preserve=context "$SRC/." "$PREFIX/"
else
    cp -a "$SRC/." "$PREFIX/"
fi
echo TGZ > "$PREFIX/PLAT"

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

# ── Enable litehttpd module + rewrite + index.php (matches RPM %post) ──
CONF="$PREFIX/conf/httpd_config.conf"
if [ ! -L "$CONF" ] && [ -f "$CONF" ] && ! grep -Eq '^[[:space:]]*module[[:space:]]+litehttpd_htaccess\b' "$CONF"; then
    printf '\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n' >> "$CONF"
fi
VHCONF="$PREFIX/conf/vhosts/Example/vhconf.conf"
if [ ! -L "$VHCONF" ] && [ -f "$VHCONF" ]; then
    sed -i '/^rewrite[[:space:]]*{/,/^}/s/enable 0/enable 1/' "$VHCONF" || true
    sed -i '/indexFiles/{ /index\.php/!s/indexFiles.*/indexFiles index.php, index.html/ }' "$VHCONF" || true
fi

# ── Least-privilege ownership matrix (aligned with OLS 1.9.6 fixServerDirs & DEB/RPM) ──
# NEVER chown bin/, modules/, admin/fcgi-bin/, fcgi-bin/, or root_exec_allow.conf
# to lsadm: systemd starts lswsctrl as root, so writable binaries would allow
# lsadm -> root privilege escalation.
WS_USER="$(awk '$1=="user"{print $2; exit}' "$CONF" 2>/dev/null || true)"
WS_GROUP="$(awk '$1=="group"{print $2; exit}' "$CONF" 2>/dev/null || true)"
WRK_USER="$(awk '$1=="workerUser"{print $2; exit}' "$CONF" 2>/dev/null || true)"
WS_USER="${WS_USER:-nobody}"
WS_GROUP="${WS_GROUP:-nogroup}"
if ! getent passwd "$WS_USER" >/dev/null 2>&1; then
    WS_USER="nobody"
fi
if ! validate_worker_group "$WS_GROUP"; then
    if validate_worker_group nogroup; then
        WS_GROUP="nogroup"
    elif validate_worker_group nobody; then
        WS_GROUP="nobody"
    else
        WS_GROUP="root"
    fi
    # Cross-distro tarball (built on EL8 with `group nobody`) on Debian/Ubuntu (`nogroup`):
    # update httpd_config.conf so OLS 1.9.6 starts out of the box.
    if [ ! -L "$CONF" ] && [ -f "$CONF" ]; then
        sed -i -E "s|^([[:space:]]*group[[:space:]]+)[^[:space:]]+|\\1${WS_GROUP}|" "$CONF"
    fi
fi
if [ -z "$WRK_USER" ] || ! getent passwd "$WRK_USER" >/dev/null 2>&1; then
    WRK_USER="$WS_USER"
fi

chown -h root:root "$PREFIX"
for dir in "$PREFIX/bin" "$PREFIX/modules" "$PREFIX/admin/fcgi-bin" "$PREFIX/fcgi-bin"; do
    [ ! -L "$dir" ] && [ -d "$dir" ] && chown -RP root:root "$dir"
done
if [ ! -L "$PREFIX/admin/cgid/conf/root_exec_allow.conf" ] && \
   [ -f "$PREFIX/admin/cgid/conf/root_exec_allow.conf" ]; then
    chown -h root:root "$PREFIX/admin/cgid/conf/root_exec_allow.conf"
    chmod 0644 "$PREFIX/admin/cgid/conf/root_exec_allow.conf"
fi
if [ ! -L "$PREFIX/conf" ] && [ ! -L "$PREFIX/conf/worker_vault.conf" ] && \
   [ -f "$PREFIX/conf/worker_vault.conf" ]; then
    chmod 0644 "$PREFIX/conf/worker_vault.conf"
fi
for dir in "$PREFIX/conf" "$PREFIX/admin/conf" "$PREFIX/admin/tmp" \
           "$PREFIX/DEFAULT/conf" "$PREFIX/Example/conf"; do
    [ ! -L "$dir" ] && [ -d "$dir" ] && chown -RP lsadm:lsadm "$dir"
done
# Keep conf/worker_vault.conf root-owned (OLS master policy file).
if [ ! -L "$PREFIX/conf/worker_vault.conf" ] && [ -f "$PREFIX/conf/worker_vault.conf" ]; then
    chown -h root:root "$PREFIX/conf/worker_vault.conf"
fi
for dir in "$PREFIX/logs" "$PREFIX/admin/logs"; do
    if [ ! -L "$dir" ] && [ -d "$dir" ]; then
        chown -h "root:${WS_GROUP}" "$dir"
        chmod 0750 "$dir"
    fi
done
if [ ! -L "$PREFIX/cachedata" ] && [ -d "$PREFIX/cachedata" ]; then
    chown -RP "${WS_USER}:${WS_GROUP}" "$PREFIX/cachedata"
    chmod 0755 "$PREFIX/cachedata"
fi
if [ ! -L "$PREFIX/tmp" ] && [ ! -L "$PREFIX/tmp/ocspcache" ] && [ -d "$PREFIX/tmp/ocspcache" ]; then
    chmod 0700 "$PREFIX/tmp/ocspcache"
fi
for dir in "$PREFIX/tmp" "$PREFIX/autoupdate"; do
    if [ ! -L "$dir" ] && [ -d "$dir" ]; then
        chown -RP "${WRK_USER}:${WS_GROUP}" "$dir"
        chmod 0755 "$dir"
    fi
done
for dir in "$PREFIX/admin/cgid" "$PREFIX/admin/tmp"; do
    [ ! -L "$dir" ] && [ -d "$dir" ] && chgrp -h "$WS_GROUP" "$dir"
done

# Self-check least-privilege invariant before returning success.
[ "$(stat -c %U:%G "$PREFIX/bin/openlitespeed")" = "root:root" ] || {
    echo "ERROR: $PREFIX/bin/openlitespeed must be root:root" >&2
    exit 1
}
[ "$(stat -c %U:%G "$PREFIX/modules/litehttpd_htaccess.so")" = "root:root" ] || {
    echo "ERROR: $PREFIX/modules/litehttpd_htaccess.so must be root:root" >&2
    exit 1
}
if [ -f "$CONF" ] && [ "$(stat -c %U:%G "$CONF")" != "lsadm:lsadm" ]; then
    echo "ERROR: $CONF must be lsadm:lsadm" >&2
    exit 1
fi

# ── systemd unit (optional, only if systemd is present) ──
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    cat > /etc/systemd/system/lshttpd.service <<UNIT
[Unit]
Description=OpenLiteSpeed (LiteHTTPD)
After=network.target

[Service]
Type=forking
PIDFile=/tmp/lshttpd/lshttpd.pid
ExecStart=$PREFIX/bin/lswsctrl start
ExecStop=$PREFIX/bin/lswsctrl stop
ExecReload=$PREFIX/bin/lswsctrl restart
Restart=on-failure
RestartSec=5
LimitCORE=0
ProtectKernelModules=yes

[Install]
WantedBy=multi-user.target
UNIT
    if command -v restorecon >/dev/null 2>&1; then
        restorecon -RF "$PREFIX" /etc/systemd/system/lshttpd.service 2>/dev/null || true
    fi
    systemctl daemon-reload || true
    echo "systemd unit installed: systemctl enable --now lshttpd"
fi

# ── BotChallenge runtime dir (Scheme A1: matches RPM %post + tmpfiles.d) ──
# Root owns /run/litehttpd (0750 root:<worker_group>); OLS master init or
# tools/rotate-botsecret.sh provisions the 0640 secret so workers are read-only.
BCDIR=/run/litehttpd
BCGROUP="$WS_GROUP"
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
echo "=== LiteHTTPD-Full installed to $PREFIX ==="
echo "Start now : $PREFIX/bin/lswsctrl start"
echo "Admin     : set a password with $PREFIX/admin/misc/admpass.sh"
echo "Module    : litehttpd_htaccess enabled (RewriteRule + php_value execute)"
