#!/bin/bash
# rotate-botsecret.sh — atomically rotate the BotChallenge HMAC secret.
#
# Why: credential cookies are HMAC'd with a shared secret
# (/run/litehttpd/botchallenge.secret). Rotating it invalidates every
# outstanding cookie — visitors simply solve one more challenge — e.g.
# after suspected cookie harvesting or on a schedule.
#
# Security model (Scheme A1):
#   - Directory /run/litehttpd is 0750 root:<worker_group> (workers have NO
#     write access, eliminating nobody -> root symlink/TOCTOU escalation).
#   - Secret file is 0640 root:<worker_group> (workers read-only).
#   - New secret is staged inside a private 0700 root-owned temp dir before
#     chmod/chown and atomic mv(1).
#
# Usage:  sudo tools/rotate-botsecret.sh [--no-restart]
# Secret: /run/litehttpd/botchallenge.secret (override with
#         LITEHTTPD_BOT_SECRET, mirroring the module)
set -euo pipefail

LSWS="${LSWS_HOME:-/usr/local/lsws}"
SECRET="${LITEHTTPD_BOT_SECRET:-/run/litehttpd/botchallenge.secret}"
DIR="$(dirname "$SECRET")"
CONF="$LSWS/conf/httpd_config.conf"

[ "$(id -u)" -eq 0 ] || { echo "must run as root (needs chown)" >&2; exit 1; }
[ -f "$CONF" ] || { echo "config not found: $CONF" >&2; exit 1; }

# Worker group from server config (module workers read the 0640 secret)
BCUSER=$(awk '$1=="user" {print $2; exit}' "$CONF")
BCGROUP=$(awk '$1=="group"{print $2; exit}' "$CONF")
BCUSER=${BCUSER:-nobody}
BCGROUP=${BCGROUP:-nogroup}
getent passwd "$BCUSER" >/dev/null || { echo "worker user '$BCUSER' missing" >&2; exit 1; }
getent group  "$BCGROUP" >/dev/null || BCGROUP=$(id -gn "$BCUSER")

# Refuse symlink directory or symlink secret target (fail-closed)
if [ -L "$DIR" ]; then
    echo "ERROR: refusing symlink runtime directory: $DIR" >&2
    exit 1
fi

umask 077
# Lock runtime directory to root:<worker_group> 0750 BEFORE touching anything inside.
install -d -m 0750 -o root -g "$BCGROUP" "$DIR"
chown root:"$BCGROUP" "$DIR"
chmod 0750 "$DIR"

if [ -L "$SECRET" ]; then
    echo "ERROR: refusing symlink secret path: $SECRET" >&2
    exit 1
fi

# Atomic swap: stage under root-only temp file inside the now root-only-writable
# directory, set 0640 root:<worker_group>, then atomically rename into place.
TMP="$(mktemp "$DIR/.botsecret.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
dd if=/dev/urandom of="$TMP" bs=32 count=1 status=none
chown root:"$BCGROUP" "$TMP"
chmod 0640 "$TMP"
mv -f "$TMP" "$SECRET"
trap - EXIT
echo "rotated: $SECRET (owner root:$BCGROUP, mode 0640)"

if [ "${1:-}" != "--no-restart" ] && [ -x "$LSWS/bin/lswsctrl" ]; then
    "$LSWS/bin/lswsctrl" restart
    echo "OLS restarted: new workers now sign with the new secret."
else
    echo "restart skipped — run '$LSWS/bin/lswsctrl restart' yourself."
fi
