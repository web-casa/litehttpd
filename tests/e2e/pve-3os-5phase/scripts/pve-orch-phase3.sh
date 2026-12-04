#!/usr/bin/env bash
# ==============================================================================
# pve-orch-phase3.sh — Host-Resident Phase 1 Refresh + Magento Seed + Phase 3
#
# Runs sequentially on PVE host (immune to Cloudflare Tunnel SSH disconnects):
#   1. Validates ALL target VMIDs against {374, 375, 376} BEFORE touching state
#   2. Acquires /run/litehttpd-pve-lab.lock BEFORE inspecting/touching VMs
#   3. Verifies existing LOCKFILE.phase3.sha256 without overwriting hashes,
#      staging magento-2.4.8-p1-seed.tar.gz atomically under MemAvailable gate
#      and independent monotonic host watchdog (fd 9 closed in children)
#   4. Releases staging VM cleanly before targeting other VMs
#   5. Refreshes snap-p1-ready & executes pve-run-vm-phase3.sh sequentially
# ==============================================================================
set -euo pipefail

LAB_DIR="/mnt/lab-data/litehttpd-lab"
SCRIPTS_DIR="${LAB_DIR}/scripts"
LOGS_DIR="${LAB_DIR}/logs"
APPS_CACHE="${LAB_DIR}/pkg-cache/apps"
LOCKFILE_NAME="LOCKFILE.phase3.sha256"
LOCK_FILE="/run/litehttpd-pve-lab.lock"
LAB_KEY="/root/.ssh/litehttpd_lab_ed25519"

RUN_MODE="auto"
SKIP_P1_VMS=","
while [ "$#" -gt 0 ]; do
    case "$1" in
        --detach)
            RUN_MODE="detach"
            shift
            ;;
        --foreground)
            RUN_MODE="foreground"
            shift
            ;;
        --skip-p1-vm)
            SKIP_P1_VMS="${SKIP_P1_VMS}${2},"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--detach|--foreground] [--skip-p1-vm VMID] [374|375|376 ...]"
            exit 0
            ;;
        -*)
            echo "FATAL: unknown option '$1'" >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done

if [ "$#" -eq 0 ]; then
    TARGETS=(374 375 376)
else
    TARGETS=("$@")
fi

# 0. Strict allowlist validation BEFORE acquiring lock or modifying any VM/watchdog
for vmid in "${TARGETS[@]}"; do
    case "$vmid" in
        374|375|376) ;;
        *)
            echo "FATAL: unsupported VMID '${vmid}' (allowed: 374, 375, 376)" >&2
            exit 2
            ;;
    esac
done

if [ "$RUN_MODE" = "detach" ]; then
    mkdir -p "$LOGS_DIR"
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        echo "FATAL: another LiteHTTPD PVE lab runner holds ${LOCK_FILE}!" >&2
        exit 1
    fi
    DETACH_TS="$(date +%Y%m%d-%H%M%S)"
    DETACH_LOG="${LOGS_DIR}/orch-phase3-${DETACH_TS}.log"
    DETACH_PIDFILE="${LOGS_DIR}/orch-phase3.pid"
    EXTRA_ARGS=()
    IFS=',' read -ra _sk_arr <<< "$SKIP_P1_VMS"
    for _sk in "${_sk_arr[@]}"; do
        [ -n "$_sk" ] && EXTRA_ARGS+=(--skip-p1-vm "$_sk")
    done
    LITEHTTPD_LAB_LOCK_OWNED=1 nohup setsid "$0" --foreground "${EXTRA_ARGS[@]}" "${TARGETS[@]}" \
        </dev/null >"$DETACH_LOG" 2>&1 9>&9 &
    DETACH_PID=$!
    echo "$DETACH_PID" > "$DETACH_PIDFILE"
    sleep 1
    if ! kill -0 "$DETACH_PID" 2>/dev/null; then
        echo "FATAL: detached orchestrator exited prematurely (see ${DETACH_LOG}):" >&2
        tail -n 30 "$DETACH_LOG" >&2 || true
        exit 1
    fi
    echo "DETACHED_PID=${DETACH_PID}"
    echo "DETACHED_LOG=${DETACH_LOG}"
    echo "DETACHED_PIDFILE=${DETACH_PIDFILE}"
    exit 0
fi

if [ "$RUN_MODE" = "auto" ] && [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ] &&
    [ -z "${STY:-}${TMUX:-}" ]; then
    echo "FATAL: refusing direct SSH/TTY launch without --detach (or explicit --foreground)." >&2
    echo "Run: $0 --detach ${TARGETS[*]}" >&2
    exit 2
fi

if [ "${LITEHTTPD_LAB_LOCK_OWNED:-0}" != "1" ] || [ ! -e "/proc/$$/fd/9" ]; then
    exec 9>"$LOCK_FILE"
    if ! flock -w 15 9; then
        echo "FATAL: another LiteHTTPD PVE lab runner holds ${LOCK_FILE}!" >&2
        exit 1
    fi
fi
export LITEHTTPD_LAB_LOCK_OWNED=1

STAGING_VM_STARTED=0
STAGING_WD_PID=""
cleanup_staging() {
    local rc=0
    if [ "$STAGING_VM_STARTED" -eq 1 ]; then
        if [ "$(qm status 374 | awk '{print $2}')" != "stopped" ]; then
            if ! qm stop 374 --timeout 60; then
                echo "FATAL: qm stop 374 failed during cleanup_staging" >&2
                rc=1
            fi
        fi
        if [ "$(qm status 374 | awk '{print $2}')" = "stopped" ]; then
            if ! qm rollback 374 snap-p1-ready; then
                echo "FATAL: qm rollback 374 snap-p1-ready failed during cleanup_staging" >&2
                rc=1
            fi
        else
            echo "FATAL: VM 374 still running after cleanup stop attempt" >&2
            rc=1
        fi
        if [ "$rc" -eq 0 ]; then
            STAGING_VM_STARTED=0
        fi
    fi
    if [ -n "$STAGING_WD_PID" ]; then
        kill "$STAGING_WD_PID" 2>/dev/null || true
        wait "$STAGING_WD_PID" 2>/dev/null || true
        STAGING_WD_PID=""
    fi
    if [ "$rc" -ne 0 ]; then
        return "$rc"
    fi
}
trap cleanup_staging EXIT
trap 'trap - EXIT; cleanup_staging; exit 130' INT
trap 'trap - EXIT; cleanup_staging; exit 143' TERM

lockfile_has_entry() {
    local target="${1#./}"
    local lockfile="$2"
    awk -v t="$target" '
        {
            if (index($0, "  ") == 65 || index($0, " *") == 65) {
                p = substr($0, 67)
                sub(/^\.\//, "", p)
                if (p == t) {
                    found = 1
                    exit 0
                }
            }
        }
        END { exit !found }
    ' "$lockfile"
}

lockfile_without_entry() {
    local target="${1#./}"
    local lockfile="$2"
    awk -v t="$target" '
        {
            if (index($0, "  ") == 65 || index($0, " *") == 65) {
                p = substr($0, 67)
                sub(/^\.\//, "", p)
                if (p == t) {
                    next
                }
            }
            print
        }
    ' "$lockfile"
}

discover_vm_ip() {
    local vmid="$1"
    local vm_mac guest_ip=""
    vm_mac="$(qm config "$vmid" | sed -n 's/^net0: [^=]*=\([0-9A-Fa-f:]*\).*/\L\1/p')"
    for _ in $(seq 1 45); do
        for lf in /var/lib/misc/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases; do
            if [ -r "$lf" ]; then
                guest_ip="$(awk -v m="$vm_mac" 'tolower($2) == m {print $3; exit}' "$lf")"
                [ -n "$guest_ip" ] && break
            fi
        done
        if [ -z "$guest_ip" ]; then
            guest_ip="$(ip neigh show dev vmbr2 | awk -v m="$vm_mac" 'tolower($5) == m && $1 ~ /^192\.168\.2\./ {print $1; exit}')"
        fi
        if [ -n "$guest_ip" ]; then
            rm -f "${LAB_DIR}/vm_known_hosts.${vmid}"
            if ssh-keyscan -T 3 -t ed25519 "$guest_ip" > "${LAB_DIR}/vm_known_hosts.${vmid}" 2>/dev/null && \
               [ -s "${LAB_DIR}/vm_known_hosts.${vmid}" ]; then
                if ssh -n -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes \
                    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.${vmid}" \
                    -o ConnectTimeout=3 "root@${guest_ip}" 'echo READY' >/dev/null 2>&1; then
                    printf '%s\n' "$guest_ip"
                    return 0
                fi
            fi
        fi
        sleep 2
    done
    return 1
}

BASE_PHASE3_ARCHIVES=(
    composer.phar
    Joomla_5.2.4-Stable-Full_Package.tar.gz
    nextcloud-31.0.2.tar.bz2
    grav-admin-v1.7.48.zip
    grav-plugin-sitemap.zip
    grav-plugin-feed.zip
    grav-plugin-langswitcher.zip
    laravel-11-seed.tar.gz
    drupal-11.1.3-seed.tar.gz
    opensearch-2.19.1-linux-x64.tar.gz
)
MAGENTO_ARCHIVE="magento-2.4.8-p1-seed.tar.gz"

# Ensure vmbr2 HTTP cache server is up (MUST close fd 9 so daemon never holds lab lock)
if ! ss -tlnp | grep -c "192\.168\.2\.2:18888" >/dev/null; then
    nohup python3 -m http.server 18888 --bind 192.168.2.2 --directory "$LAB_DIR" \
        >"${LOGS_DIR}/cache-httpd.log" 2>&1 </dev/null 9>&- &
    sleep 1
fi

cd "$APPS_CACHE"

# 1. Verify existing checksums fail-closed BEFORE trusting or modifying cache
if [ -f "$LOCKFILE_NAME" ]; then
    for f in "${BASE_PHASE3_ARCHIVES[@]}"; do
        if ! lockfile_has_entry "$f" "$LOCKFILE_NAME"; then
            echo "FATAL: ${LOCKFILE_NAME} missing expected entry '${f}'" >&2
            exit 1
        fi
    done
    if lockfile_has_entry "$MAGENTO_ARCHIVE" "$LOCKFILE_NAME"; then
        sha256sum -c "$LOCKFILE_NAME" >/dev/null
    else
        lockfile_without_entry "$MAGENTO_ARCHIVE" "$LOCKFILE_NAME" | sha256sum -c - >/dev/null
        rm -f "${MAGENTO_ARCHIVE}"
    fi
else
    for f in "${BASE_PHASE3_ARCHIVES[@]}"; do
        if [ ! -s "$f" ]; then
            echo "FATAL: missing base Phase 3 archive '${f}' and no ${LOCKFILE_NAME}" >&2
            exit 1
        fi
    done
    sha256sum "${BASE_PHASE3_ARCHIVES[@]}" > "${LOCKFILE_NAME}.tmp.$$"
    mv -f "${LOCKFILE_NAME}.tmp.$$" "$LOCKFILE_NAME"
fi

# 2. Stage magento-2.4.8-p1-seed.tar.gz atomically only if not already verified
if ! lockfile_has_entry "$MAGENTO_ARCHIVE" "$LOCKFILE_NAME"; then
    for other in 375 376; do
        ost="$(qm status "$other" | awk '{print $2}')"
        if [ "$ost" != "stopped" ]; then
            echo "FATAL: VM ${other} is ${ost}; cannot boot VM 374 for Magento staging" >&2
            exit 1
        fi
    done
    if [ "$(qm status 374 | awk '{print $2}')" != "stopped" ]; then
        echo "=== [Orch] Stopping running VM 374 before clean Magento staging ==="
        qm shutdown 374 --timeout 30 || qm stop 374 --timeout 30 || qm stop 374
        [ "$(qm status 374 | awk '{print $2}')" = "stopped" ]
    fi

    MEM_AVAIL_KIB="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
    if [ "$MEM_AVAIL_KIB" -lt 8388608 ]; then
        echo "FATAL: Host MemAvailable (${MEM_AVAIL_KIB} kB) < 8388608 kB (8192 MiB) staging gate!" >&2
        exit 1
    fi

    echo "=== [Orch] Staging ${MAGENTO_ARCHIVE} at 1Gbps inside VM 374 (MemAvailable=${MEM_AVAIL_KIB} kB) ==="
    qm rollback 374 snap-p1-ready
    qm start 374
    STAGING_VM_STARTED=1
    "${SCRIPTS_DIR}/pve-host-watchdog.sh" 374 "${LOGS_DIR}/watchdog-stage-374.log" >/dev/null 2>&1 9>&- &
    STAGING_WD_PID=$!

    GIP="$(discover_vm_ip 374)"
    ssh -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.374" \
        -o ServerAliveInterval=15 -o ServerAliveCountMax=6 "root@${GIP}" <<'MAG_EOF'
set -euo pipefail
rm -rf /tmp/mag-stage
mkdir -p /tmp/mag-stage/.composer-home
curl -fsSL -o /tmp/mag-stage/composer.phar http://192.168.2.2:18888/pkg-cache/apps/composer.phar
export COMPOSER_HOME=/tmp/mag-stage/.composer-home
export COMPOSER_NO_INTERACTION=1
export COMPOSER_ALLOW_SUPERUSER=1
/opt/php84/bin/php -d memory_limit=2G /tmp/mag-stage/composer.phar config --global audit.block-insecure false 2>/dev/null || true
cd /tmp/mag-stage
/opt/php84/bin/php -d memory_limit=2G /tmp/mag-stage/composer.phar create-project --no-dev --prefer-dist --no-progress \
    --repository-url=https://mirror.mage-os.org/ magento/project-community-edition=2.4.8-p1 magento2
tar -czf /tmp/magento-2.4.8-p1-seed.tar.gz -C /tmp/mag-stage magento2
rm -rf /tmp/mag-stage
MAG_EOF
    PART_ARCHIVE="${APPS_CACHE}/${MAGENTO_ARCHIVE}.part.$$"
    rm -f "$PART_ARCHIVE"
    scp -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.374" \
        "root@${GIP}:/tmp/magento-2.4.8-p1-seed.tar.gz" "$PART_ARCHIVE"
    ssh -n -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.374" \
        "root@${GIP}" 'rm -f /tmp/magento-2.4.8-p1-seed.tar.gz'
    tar -tzf "$PART_ARCHIVE" >/dev/null
    mv -f "$PART_ARCHIVE" "${APPS_CACHE}/${MAGENTO_ARCHIVE}"
    lockfile_without_entry "$MAGENTO_ARCHIVE" "$LOCKFILE_NAME" > "${LOCKFILE_NAME}.tmp.$$" || true
    sha256sum "$MAGENTO_ARCHIVE" >> "${LOCKFILE_NAME}.tmp.$$"
    mv -f "${LOCKFILE_NAME}.tmp.$$" "$LOCKFILE_NAME"

    cleanup_staging
fi

sha256sum -c "$LOCKFILE_NAME" >/dev/null
echo "=== [Orch] ${LOCKFILE_NAME} VERIFIED ($(wc -l < "$LOCKFILE_NAME") archives) ==="

# 3. For each target VM: stop cleanly if leftover running, enforce 8GiB MemAvailable gate, rollback, then run Phase 1 -> 3
preflight_vm_for_rollback() {
    local target_vmid="$1"
    for other in 374 375 376; do
        [ "$other" = "$target_vmid" ] && continue
        local ost
        ost="$(qm status "$other" | awk '{print $2}')"
        if [ "$ost" != "stopped" ]; then
            echo "FATAL: VM ${other} is ${ost}; refusing rollback of VM ${target_vmid} (Single-Active-VM policy)" >&2
            exit 1
        fi
    done
    local cur_st mem_avail_kib
    cur_st="$(qm status "$target_vmid" | awk '{print $2}')"
    if [ "$cur_st" != "stopped" ]; then
        echo "=== [Orch] Stopping running VM ${target_vmid} before rollback to snap-p1-ready ==="
        qm shutdown "$target_vmid" --timeout 30 || qm stop "$target_vmid" --timeout 30 || qm stop "$target_vmid"
        if [ "$(qm status "$target_vmid" | awk '{print $2}')" != "stopped" ]; then
            echo "FATAL: VM ${target_vmid} failed to reach stopped state before rollback" >&2
            exit 1
        fi
    fi
    mem_avail_kib="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
    if [ "$mem_avail_kib" -lt 8388608 ]; then
        echo "FATAL: Host MemAvailable (${mem_avail_kib} kB) < 8388608 kB (8192 MiB); refusing rollback of VM ${target_vmid}" >&2
        exit 1
    fi
}

for vmid in "${TARGETS[@]}"; do
    echo "=================================================================="
    echo "=== [Orch] VM ${vmid}: Preflight, Rollback snap-p1-ready & Phase 3 ==="
    echo "=================================================================="
    preflight_vm_for_rollback "$vmid"
    qm rollback "$vmid" snap-p1-ready
    if [[ "$SKIP_P1_VMS" == *",${vmid},"* ]]; then
        echo "=== [Orch] Skipping Phase 1 rebuild on VM ${vmid} (--skip-p1-vm ${vmid}; snap-p1-ready already current) ==="
    else
        "${SCRIPTS_DIR}/pve-run-vm-phase1.sh" "$vmid"
    fi
    "${SCRIPTS_DIR}/pve-run-vm-phase3.sh" "$vmid"
done

echo "=== [Orch] ALL REQUESTED TARGETS (${TARGETS[*]}) PASSED PHASE 3 ==="
