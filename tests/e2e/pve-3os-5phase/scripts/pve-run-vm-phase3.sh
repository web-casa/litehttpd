#!/usr/bin/env bash
# ==============================================================================
# pve-run-vm-phase3.sh — Single-Active-VM Phase 3 Runner on PVE Host
#
# Enforces:
#   1. Zero other active VMs in {374, 375, 376} + host flock serialization
#   2. Host MemAvailable >= 8192 MiB (8388608 kB)
#   3. Rolls VM back to pristine `snap-p1-ready` snapshot before booting
#   4. Background independent monotonic-clock pve-host-watchdog.sh
#   5. Boots VM -> runs guest-phase3-apps.sh with live heartbeat -> shuts down
# ==============================================================================
set -euo pipefail

VMID="${1:?Usage: $0 <374|375|376>}"
case "$VMID" in
    374 | 375 | 376) ;;
    *)
        echo "FATAL: invalid VMID=${VMID}" >&2
        exit 2
        ;;
esac

LAB_DIR="/mnt/lab-data/litehttpd-lab"
SCRIPTS_DIR="${LAB_DIR}/scripts"
LOGS_DIR="${LAB_DIR}/logs"
LAB_KEY="/root/.ssh/litehttpd_lab_ed25519"
LOCK_FILE="/run/litehttpd-pve-lab.lock"

if [ "${LITEHTTPD_LAB_LOCK_OWNED:-0}" != "1" ] || [ ! -e "/proc/$$/fd/9" ]; then
    exec 9>"$LOCK_FILE"
    if ! flock -w 15 9; then
        echo "FATAL: another LiteHTTPD PVE lab runner holds ${LOCK_FILE}!" >&2
        exit 1
    fi
fi

for other in 374 375 376; do
    [ "$other" = "$VMID" ] && continue
    st="$(qm status "$other" | awk '{print $2}')"
    if [ "$st" != "stopped" ]; then
        echo "FATAL: VM ${other} is ${st} (Single-Active-VM policy forbids running ${VMID} concurrently)" >&2
        exit 1
    fi
done

CUR_ST="$(qm status "$VMID" | awk '{print $2}')"
if [ "$CUR_ST" != "stopped" ]; then
    echo "Stopping VM ${VMID} before clean rollback to snap-p1-ready..."
    qm shutdown "$VMID" --timeout 45 || qm stop "$VMID"
    for _ in $(seq 1 20); do
        [ "$(qm status "$VMID" | awk '{print $2}')" = "stopped" ] && break
        sleep 1
    done
fi

MEM_AVAIL_KIB="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
echo "Preflight Phase 3 VM=${VMID} MemAvailable=${MEM_AVAIL_KIB} kB (~$((MEM_AVAIL_KIB / 1024)) MiB)"
if [ "$MEM_AVAIL_KIB" -lt 8388608 ]; then
    echo "FATAL: Host MemAvailable (${MEM_AVAIL_KIB} kB) < 8388608 kB (8192 MiB) gate!" >&2
    exit 1
fi

echo "=== Rolling VM ${VMID} back to pristine snap-p1-ready ==="
qm rollback "$VMID" snap-p1-ready
if [ "$MEM_AVAIL_KIB" -ge 9437184 ]; then
    echo "Host MemAvailable >= 9216 MiB — raising VM ${VMID} memory to 5120 MB for Magento 2 + OpenSearch window"
    qm set "$VMID" --memory 5120 --balloon 0 >/dev/null
fi

if ! ss -tlnp | grep -c "192\.168\.2\.2:18888" >/dev/null; then
    nohup python3 -m http.server 18888 --bind 192.168.2.2 --directory "$LAB_DIR" \
        >"${LOGS_DIR}/cache-httpd.log" 2>&1 9>&- &
    sleep 1
fi

echo "=== Starting VM ${VMID} for Phase 3 ==="
qm start "$VMID"
"${SCRIPTS_DIR}/pve-host-watchdog.sh" "$VMID" "${LOGS_DIR}/watchdog-p3-${VMID}.log" >/dev/null 2>&1 9>&- &
WD_PID=$!

cleanup() {
    local rc="${1:-0}"
    if [ "$rc" -ne 0 ]; then
        echo "Phase 3 runner exiting with rc=${rc} — stopping VM ${VMID} before releasing watchdog..." >&2
        qm shutdown "$VMID" --timeout 30 >/dev/null 2>&1 || qm stop "$VMID" >/dev/null 2>&1 || true
        for _ in $(seq 1 20); do
            [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" = "stopped" ] && break
            sleep 1
        done
        if [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" != "stopped" ]; then
            qm stop "$VMID" --skiplock 1 >/dev/null 2>&1 || true
            sleep 2
        fi
        qm set "$VMID" --memory 4096 --balloon 0 >/dev/null 2>&1 || true
    fi
    if [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" = "stopped" ]; then
        kill "$WD_PID" 2>/dev/null || true
        wait "$WD_PID" 2>/dev/null || true
    fi
}
trap 'cleanup "$?"' EXIT

VM_MAC="$(qm config "$VMID" | sed -n 's/^net0: [^=]*=\([0-9A-Fa-f:]*\).*/\L\1/p')"
echo "Waiting for DHCP lease & SSH for VM ${VMID} (MAC=${VM_MAC})..."

GUEST_IP=""
for _ in $(seq 1 60); do
    for lease_file in /var/lib/misc/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases; do
        if [ -r "$lease_file" ]; then
            ip_cand="$(awk -v m="$VM_MAC" 'tolower($2) == m {print $3; exit}' "$lease_file")"
            if [ -n "$ip_cand" ]; then
                GUEST_IP="$ip_cand"
                break
            fi
        fi
    done
    if [ -z "$GUEST_IP" ]; then
        ip_cand="$(ip neigh show dev vmbr2 | awk -v m="$VM_MAC" 'tolower($5) == m && $1 ~ /^192\.168\.2\./ {print $1; exit}')"
        [ -n "$ip_cand" ] && GUEST_IP="$ip_cand"
    fi
    if [ -n "$GUEST_IP" ]; then
        rm -f "${LAB_DIR}/vm_known_hosts.${VMID}"
        if ssh-keyscan -T 3 -t ed25519 "$GUEST_IP" > "${LAB_DIR}/vm_known_hosts.${VMID}" 2>/dev/null && \
           [ -s "${LAB_DIR}/vm_known_hosts.${VMID}" ]; then
            if ssh -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes \
                -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.${VMID}" \
                -o ConnectTimeout=3 "root@${GUEST_IP}" 'echo SSH_READY' >/dev/null 2>&1; then
                break
            fi
        fi
    fi
    sleep 3
done

if [ -z "$GUEST_IP" ]; then
    echo "FATAL: Could not discover IP / SSH into VM ${VMID}" >&2
    exit 1
fi
echo "VM ${VMID} reachable at ${GUEST_IP} on vmbr2!"

GUEST_SSH=(
    ssh -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.${VMID}"
    -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=6 "root@${GUEST_IP}"
)

"${GUEST_SSH[@]}" 'mkdir -p /root/phase3'
"${GUEST_SSH[@]}" 'cat > /root/phase3/guest-phase3-apps.sh && chmod 0755 /root/phase3/guest-phase3-apps.sh' \
    < "${SCRIPTS_DIR}/guest-phase3-apps.sh"

echo "=== [VM ${VMID}] Executing Phase 3 Six Real-World PHP Apps & Distro Native PHP Suite ==="
LOG_FILE="${LOGS_DIR}/vm-${VMID}-phase3-apps.log"
: > "$LOG_FILE"
"${GUEST_SSH[@]}" 'ionice -c 3 nice -n 19 /root/phase3/guest-phase3-apps.sh' >> "$LOG_FILE" 2>&1 9>&- &
RUN_PID=$!
while kill -0 "$RUN_PID" 2>/dev/null; do
    sleep 20
    last_ln="$(tail -n 1 "$LOG_FILE" 2>/dev/null || true)"
    printf '[VM %s P3 heartbeat %s] %s\n' "$VMID" "$(date '+%H:%M:%S')" "${last_ln:0:110}"
done
if ! wait "$RUN_PID"; then
    echo "Phase 3 FAILED on VM ${VMID} — tailing log:" >&2
    tail -n 45 "$LOG_FILE" >&2
    exit 1
fi
tail -n 45 "$LOG_FILE"

echo "=== [VM ${VMID}] Phase 3 PASSED — Shutting down cleanly ==="
qm shutdown "$VMID" --timeout 60 || qm stop "$VMID"
for _ in $(seq 1 30); do
    [ "$(qm status "$VMID" | awk '{print $2}')" = "stopped" ] && break
    sleep 1
done
[ "$(qm status "$VMID" | awk '{print $2}')" = "stopped" ]
qm set "$VMID" --memory 4096 --balloon 0 >/dev/null
cleanup 0
trap - EXIT
echo "=== VM ${VMID} Phase 3 COMPLETE, memory restored to 4096 MB & stopped cleanly ==="
