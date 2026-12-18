#!/bin/bash
# =============================================================================
# update-verified-bots.sh — Hardened supply-chain sync tool for official
# crawler IP feeds -> /etc/litehttpd/verified-bots.conf (LiteHTTPD v2.12.0).
#
# Security guarantees:
#   - Pinned official HTTPS feed URLs only (TLS >= 1.2, --max-redirs 0, 2 MiB cap).
#   - Strict Python3 JSON schema + CIDR sanity checks (rejects private, loopback,
#     link-local, multicast, reserved, IPv4 < /8, IPv6 < /24, empty feeds, and
#     oversized feeds > 4096 prefixes).
#   - All-or-nothing publication: any single feed fetch/parse failure aborts
#     before touching the live /etc/litehttpd/verified-bots.conf.
#   - Merges optional /etc/litehttpd/verified-bots.local.conf ONLY after checking
#     non-symlink, regular file, root ownership, and zero S_IWGRP|S_IWOTH bits.
#   - Stages under umask 077 via mktemp inside target dir, verifies syntax &
#     cryptographic keys with `litehttpd-policy bot-verify-bundle`, chmods 0644,
#     and publishes atomically via same-filesystem mv(1).
# =============================================================================
set -euo pipefail

OUT_FILE="/etc/litehttpd/verified-bots.conf"
LOCAL_FILE="/etc/litehttpd/verified-bots.local.conf"
POLICY_BIN="${LITEHTTPD_POLICY_BIN:-litehttpd-policy}"
OFFLINE_FIXTURE_DIR=""
ALLOW_NONROOT=0
DRY_RUN=0

usage() {
    cat >&2 <<'EOF'
Usage: update-verified-bots.sh [options]

Options:
  --out <path>                  Destination bundle path (default: /etc/litehttpd/verified-bots.conf)
  --local <path>                Optional local Ed25519 key/CIDR overlay (default: /etc/litehttpd/verified-bots.local.conf)
  --policy-bin <path>           Path to litehttpd-policy binary (default: litehttpd-policy)
  --offline-fixture-dir <dir>   Read <bot_id>.json fixtures from <dir> instead of network HTTPS
  --allow-nonroot               Allow same-UID ownership for offline CI / developer testing
  --dry-run                     Validate and print compiled bundle to stdout without writing --out
  -h, --help                    Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --out)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            OUT_FILE="$2"
            shift 2
            ;;
        --local)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            LOCAL_FILE="$2"
            shift 2
            ;;
        --policy-bin)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            POLICY_BIN="$2"
            shift 2
            ;;
        --offline-fixture-dir)
            [ "$#" -ge 2 ] || { usage; exit 1; }
            OFFLINE_FIXTURE_DIR="$2"
            shift 2
            ;;
        --allow-nonroot)
            ALLOW_NONROOT=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument '$1'" >&2
            usage
            exit 1
            ;;
    esac
done

CUR_UID="$(id -u)"
if [ "$ALLOW_NONROOT" -eq 0 ] && [ "$CUR_UID" -ne 0 ]; then
    echo "error: must run as root (uid 0), or pass --allow-nonroot for offline testing" >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required for strict JSON/CIDR feed validation" >&2
    exit 1
fi

if ! command -v "$POLICY_BIN" >/dev/null 2>&1 && [ ! -x "$POLICY_BIN" ]; then
    echo "error: litehttpd-policy binary not found or not executable: $POLICY_BIN" >&2
    exit 1
fi

check_secure_owner_and_mode() {
    local target="$1"
    local kind="$2"
    if [ -L "$target" ]; then
        echo "error: refusing symlink $kind: $target" >&2
        return 1
    fi
    local meta owner perm perm_dec
    meta="$(stat -c '%u %a' "$target")" || return 1
    owner="${meta%% *}"
    perm="${meta##* }"
    perm_dec=$((8#$perm))
    if [ "$owner" -ne 0 ] && { [ "$ALLOW_NONROOT" -eq 0 ] || [ "$owner" -ne "$CUR_UID" ]; }; then
        echo "error: insecure owner uid=$owner on $kind: $target" >&2
        return 1
    fi
    if [ $((perm_dec & 0022)) -ne 0 ]; then
        echo "error: refusing group/world-writable ($perm) $kind: $target" >&2
        return 1
    fi
    return 0
}

umask 077
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/.lht-vb-sync.XXXXXX")"
TMP_BUNDLE=""
cleanup() {
    rm -rf "$WORK_DIR"
    if [ -n "$TMP_BUNDLE" ] && [ -e "$TMP_BUNDLE" ]; then
        rm -f "$TMP_BUNDLE"
    fi
}
trap cleanup EXIT

# Pinned official crawler IPv4/IPv6 JSON feeds:
# Format: <bot_id>|<category>|<ua_tokens_csv>|<https_url>|<fixture_filename>
FEEDS=(
    "googlebot|search|Googlebot,GoogleOther|https://developers.google.com/static/crawling/ipranges/common-crawlers.json|googlebot.json"
    "bingbot|search|bingbot|https://www.bing.com/toolbox/bingbot.json|bingbot.json"
    "gptbot|ai-train|GPTBot|https://openai.com/gptbot.json|gptbot.json"
    "oai-searchbot|search|OAI-SearchBot|https://openai.com/searchbot.json|oai-searchbot.json"
    "chatgpt-user|ai-input|ChatGPT-User|https://openai.com/chatgpt-user.json|chatgpt-user.json"
    "applebot|search|Applebot|https://search.developer.apple.com/applebot.json|applebot.json"
    "perplexitybot|search|PerplexityBot|https://www.perplexity.ai/perplexitybot.json|perplexitybot.json"
)

for entry in "${FEEDS[@]}"; do
    IFS='|' read -r bot_id _ _ url fixture_name <<<"$entry"
    dest="$WORK_DIR/$fixture_name"
    if [ -n "$OFFLINE_FIXTURE_DIR" ]; then
        src_fix="$OFFLINE_FIXTURE_DIR/$fixture_name"
        if [ ! -f "$src_fix" ] || [ -L "$src_fix" ]; then
            echo "error: missing or symlinked offline fixture for $bot_id: $src_fix" >&2
            exit 1
        fi
        cp -- "$src_fix" "$dest"
    else
        if ! curl --proto '=https' --tlsv1.2 --max-redirs 0 \
            --connect-timeout 10 --max-time 30 --max-filesize 2097152 \
            -fsS -o "$dest" "$url"; then
            echo "error: failed to fetch official HTTPS feed for $bot_id ($url)" >&2
            exit 1
        fi
    fi
done

COMPILED_FEEDS="$WORK_DIR/compiled.conf"
python3 - "$WORK_DIR" "$COMPILED_FEEDS" "${FEEDS[@]}" <<'PY'
import datetime
import ipaddress
import json
import os
import sys

work_dir = sys.argv[1]
out_path = sys.argv[2]
feeds = sys.argv[3:]

MAX_PREFIXES_PER_FEED = 4096

PROHIBITED_V4 = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in (
        "0.0.0.0/8",       # "This" network (RFC 1122)
        "10.0.0.0/8",      # Private-Use (RFC 1918)
        "100.64.0.0/10",   # Shared CGNAT Space (RFC 6598)
        "127.0.0.0/8",     # Loopback (RFC 1122)
        "169.254.0.0/16",  # Link-Local (RFC 3927)
        "172.16.0.0/12",   # Private-Use (RFC 1918)
        "192.0.0.0/24",    # IETF Protocol Assignments (RFC 6890)
        "192.0.2.0/24",    # TEST-NET-1 (RFC 5737)
        "192.88.99.0/24",  # 6to4 Relay Anycast (RFC 7526)
        "192.168.0.0/16",  # Private-Use (RFC 1918)
        "198.18.0.0/15",   # Benchmarking (RFC 2544)
        "198.51.100.0/24", # TEST-NET-2 (RFC 5737)
        "203.0.113.0/24",  # TEST-NET-3 (RFC 5737)
        "224.0.0.0/4",     # Multicast (RFC 5771)
        "240.0.0.0/4",     # Reserved / Limited Broadcast (RFC 1112 / RFC 919)
    )
)

PROHIBITED_V6 = tuple(
    ipaddress.IPv6Network(cidr)
    for cidr in (
        "::/128",          # Unspecified (RFC 4291)
        "::1/128",         # Loopback (RFC 4291)
        "::ffff:0:0/96",   # IPv4-mapped (RFC 4291)
        "64:ff9b::/96",    # IPv4-IPv6 Translation (RFC 6052)
        "64:ff9b:1::/48",  # Local-Use IPv4/IPv6 Translation (RFC 8215)
        "100::/64",        # Discard-Only (RFC 6666)
        "2001::/23",       # IETF Protocol Assignments / Teredo (RFC 2928)
        "2001:db8::/32",   # Documentation (RFC 3849)
        "2002::/16",       # 6to4 (RFC 3056)
        "fc00::/7",        # Unique-Local (RFC 4193)
        "fe80::/10",       # Link-Local Unicast (RFC 4291)
        "ff00::/8",        # Multicast (RFC 4291)
    )
)

def validate_network(raw: str, expect_version: int) -> str:
    if not isinstance(raw, str):
        raise ValueError("prefix is not a string")
    s = raw.strip()
    net = ipaddress.ip_network(s, strict=False)
    if net.version != expect_version:
        raise ValueError(f"IP version mismatch in {s}")
    if expect_version == 4 and net.prefixlen < 8:
        raise ValueError(f"refusing overly broad IPv4 prefix {net}")
    if expect_version == 6 and net.prefixlen < 24:
        raise ValueError(f"refusing overly broad IPv6 prefix {net}")
    if (
        not net.is_global
        or net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
    ):
        raise ValueError(f"refusing non-global/reserved prefix {net}")
    if expect_version == 4:
        for bad in PROHIBITED_V4:
            if net.overlaps(bad):
                raise ValueError(f"refusing IPv4 prefix {net} overlapping reserved range {bad}")
    else:
        if getattr(net.network_address, "ipv4_mapped", None) is not None:
            raise ValueError(f"refusing IPv4-mapped IPv6 prefix {net}")
        for bad in PROHIBITED_V6:
            if net.overlaps(bad):
                raise ValueError(f"refusing IPv6 prefix {net} overlapping reserved range {bad}")
    return str(net)

lines = [
    "# Auto-generated by litehttpd update-verified-bots.sh",
    "# Generated-At: "
    + datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "# Format-Version: 1",
    "",
]

for spec in feeds:
    bot_id, category, ua_csv, _url, fname = spec.split("|", 4)
    fpath = os.path.join(work_dir, fname)
    with open(fpath, "rb") as fp:
        raw_bytes = fp.read(2 * 1024 * 1024 + 1)
    if len(raw_bytes) == 0 or len(raw_bytes) > 2 * 1024 * 1024:
        raise SystemExit(f"error: invalid feed byte size for {bot_id}")
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise SystemExit(f"error: malformed JSON for {bot_id}: {exc}")
    if not isinstance(doc, dict) or not isinstance(doc.get("prefixes"), list):
        raise SystemExit(f"error: missing 'prefixes' list for {bot_id}")
    prefixes = doc["prefixes"]
    if len(prefixes) < 1 or len(prefixes) > MAX_PREFIXES_PER_FEED:
        raise SystemExit(
            f"error: prefix count {len(prefixes)} out of bounds (1..{MAX_PREFIXES_PER_FEED}) for {bot_id}"
        )

    validated = []
    seen = set()
    for item in prefixes:
        if not isinstance(item, dict):
            raise SystemExit(f"error: non-object prefix entry in {bot_id}")
        v4 = item.get("ipv4Prefix")
        v6 = item.get("ipv6Prefix")
        if v4 is not None and v6 is not None:
            raise SystemExit(f"error: ambiguous dual prefix entry in {bot_id}")
        try:
            if v4 is not None:
                norm = validate_network(v4, 4)
            elif v6 is not None:
                norm = validate_network(v6, 6)
            else:
                continue
        except ValueError as exc:
            raise SystemExit(f"error: {bot_id} feed rejected: {exc}")
        if norm not in seen:
            seen.add(norm)
            validated.append(norm)

    if not validated:
        raise SystemExit(f"error: zero usable global prefixes extracted for {bot_id}")

    lines.append(f"bot {bot_id} category={category} ua={ua_csv}")
    for cidr in validated:
        lines.append(f"cidr {cidr} bot={bot_id}")
    lines.append("")

with open(out_path, "w", encoding="utf-8") as out_fp:
    out_fp.write("\n".join(lines))
PY

if [ -e "$LOCAL_FILE" ] || [ -L "$LOCAL_FILE" ]; then
    check_secure_owner_and_mode "$LOCAL_FILE" "local overlay file"
    if [ ! -f "$LOCAL_FILE" ]; then
        echo "error: local overlay is not a regular file: $LOCAL_FILE" >&2
        exit 1
    fi
    {
        echo "# --- Local overlay: $LOCAL_FILE ---"
        grep -Ev '^[[:space:]]*version([[:space:]]|$)' "$LOCAL_FILE" || true
    } >>"$COMPILED_FEEDS"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    "$POLICY_BIN" bot-verify-bundle "$COMPILED_FEEDS" >&2
    cat "$COMPILED_FEEDS"
    exit 0
fi

OUT_DIR="$(dirname "$OUT_FILE")"
if [ ! -d "$OUT_DIR" ]; then
    if [ "$CUR_UID" -eq 0 ] && [ "$OUT_DIR" = "/etc/litehttpd" ]; then
        install -d -m 0755 -o root -g root "$OUT_DIR"
    else
        echo "error: destination directory does not exist: $OUT_DIR" >&2
        exit 1
    fi
fi

check_secure_owner_and_mode "$OUT_DIR" "destination directory"
if [ -L "$OUT_FILE" ]; then
    echo "error: refusing symlink destination file: $OUT_FILE" >&2
    exit 1
fi

TMP_BUNDLE="$(mktemp "$OUT_DIR/.verified-bots.conf.tmp.XXXXXX")"
cat "$COMPILED_FEEDS" >"$TMP_BUNDLE"

# Cryptographic & structural gate BEFORE atomic publication
"$POLICY_BIN" bot-verify-bundle "$TMP_BUNDLE" >/dev/null

if [ "$CUR_UID" -eq 0 ]; then
    chown 0:0 "$TMP_BUNDLE"
fi
chmod 0644 "$TMP_BUNDLE"
mv -f "$TMP_BUNDLE" "$OUT_FILE"
TMP_BUNDLE=""
echo "updated: $OUT_FILE (mode 0644)"

# OLS 1.9.6+ workerVault caches copied /etc files across starts until
# conf/worker_vault.conf.stamp is touched and OLS undergoes a full cold restart
# (`lswsctrl fullrestart` or `lswsctrl stop && lswsctrl start`; plain `restart`
# is a graceful reload and does not rebuild the vault).
# Only touch the live stamp when writing to the production bundle path
# (/etc/litehttpd/verified-bots.conf), and delegate to litehttpd-policy
# (openat + O_NOFOLLOW + fstat + futimens) under umask 022 so root never
# suffers a symlink/hardlink TOCTOU inside lsadm-owned conf/.
LSWS_ROOT="${LSWS_HOME:-/usr/local/lsws}"
LSWS_ROOT="${LSWS_ROOT%/}"
VAULT_STAMP="${LSWS_ROOT}/conf/worker_vault.conf.stamp"
HTTPD_CONF="${LSWS_ROOT}/conf/httpd_config.conf"
if [ "$CUR_UID" -eq 0 ] && [ "$OUT_FILE" = "/etc/litehttpd/verified-bots.conf" ] && \
   [ -n "$LSWS_ROOT" ] && [ ! -L "$LSWS_ROOT" ] && [ -d "$LSWS_ROOT" ] && \
   [ ! -L "${LSWS_ROOT}/conf" ] && [ -d "${LSWS_ROOT}/conf" ]; then
    vault_trigger=""
    if [ ! -L "$HTTPD_CONF" ] && [ -f "$HTTPD_CONF" ] && grep -Eq '^[[:space:]]*workerVault[[:space:]]+1([[:space:]]|$)' "$HTTPD_CONF"; then
        vault_trigger="workerVault 1 configured"
    elif [ ! -L "$VAULT_STAMP" ] && [ -f "$VAULT_STAMP" ]; then
        vault_trigger="existing worker_vault.conf.stamp detected"
    fi
    if [ -n "$vault_trigger" ]; then
        if stamp_err="$( (umask 022 && "$POLICY_BIN" vault-touch-stamp "$LSWS_ROOT") 2>&1 >/dev/null )"; then
            echo "notice: ${vault_trigger}; touched $VAULT_STAMP — run '${LSWS_ROOT}/bin/lswsctrl fullrestart' (or stop && start) to refresh worker sandbox"
        else
            echo "warning: ${vault_trigger}, but failed to safely touch $VAULT_STAMP: ${stamp_err}" >&2
        fi
    fi
fi
