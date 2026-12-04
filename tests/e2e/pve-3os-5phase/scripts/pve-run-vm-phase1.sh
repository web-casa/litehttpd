#!/usr/bin/env bash
# ==============================================================================
# pve-run-vm-phase1.sh — Single-Active-VM Phase 1 Runner on PVE Host
#
# Enforces:
#   1. Zero other active VMs in {374, 375, 376}
#   2. Host MemAvailable >= 8192 MiB (8388608 kB)
#   3. Background independent monotonic-clock pve-host-watchdog.sh
#   4. Clean bootstrap -> build -> smoke -> snapshot `snap-p1-ready` -> shutdown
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

# 1. Single-Active-VM & Host Memory Preflight Gate
for other in 374 375 376; do
    [ "$other" = "$VMID" ] && continue
    st="$(qm status "$other" | awk '{print $2}')"
    if [ "$st" != "stopped" ]; then
        echo "FATAL: VM ${other} is ${st} (Single-Active-VM policy forbids running ${VMID} concurrently)" >&2
        exit 1
    fi
done

CUR_ST="$(qm status "$VMID" | awk '{print $2}')"
MEM_AVAIL_KIB="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
echo "Preflight VM=${VMID} status=${CUR_ST} MemAvailable=${MEM_AVAIL_KIB} kB (~$((MEM_AVAIL_KIB / 1024)) MiB)"

if [ "$CUR_ST" = "stopped" ]; then
    if [ "$MEM_AVAIL_KIB" -lt 8388608 ]; then
        echo "FATAL: Host MemAvailable (${MEM_AVAIL_KIB} kB) < 8388608 kB (8192 MiB) gate!" >&2
        exit 1
    fi
else
    if [ "$MEM_AVAIL_KIB" -lt 4194304 ]; then
        echo "FATAL: Host MemAvailable (${MEM_AVAIL_KIB} kB) < 4194304 kB while VM ${VMID} already running!" >&2
        qm shutdown "$VMID" --timeout 30 || qm stop "$VMID"
        exit 1
    fi
fi

# Ensure vmbr2 HTTP cache server is up
if ! ss -tlnp | grep -c "192\.168\.2\.2:18888" >/dev/null; then
    nohup python3 -m http.server 18888 --bind 192.168.2.2 --directory "$LAB_DIR" \
        >"${LOGS_DIR}/cache-httpd.log" 2>&1 9>&- &
    sleep 1
fi

# 2. Start VM (if stopped) & Attach Independent Host Watchdog
if [ "$CUR_ST" = "stopped" ]; then
    echo "=== Starting VM ${VMID} ==="
    qm start "$VMID"
else
    echo "=== Resuming already-running VM ${VMID} ==="
fi
"${SCRIPTS_DIR}/pve-host-watchdog.sh" "$VMID" "${LOGS_DIR}/watchdog-live-${VMID}.log" >/dev/null 2>&1 9>&- &
WD_PID=$!

cleanup() {
    local rc="${1:-0}"
    if [ "$rc" -ne 0 ]; then
        echo "Phase 1 runner exiting with rc=${rc} — stopping VM ${VMID} before releasing watchdog..." >&2
        qm shutdown "$VMID" --timeout 30 >/dev/null 2>&1 || qm stop "$VMID" >/dev/null 2>&1 || true
        for _ in $(seq 1 20); do
            [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" = "stopped" ] && break
            sleep 1
        done
        if [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" != "stopped" ]; then
            qm stop "$VMID" --skiplock 1 >/dev/null 2>&1 || true
            sleep 2
        fi
    fi
    if [ "$(qm status "$VMID" 2>/dev/null | awk '{print $2}')" = "stopped" ]; then
        kill "$WD_PID" 2>/dev/null || true
        wait "$WD_PID" 2>/dev/null || true
    fi
}
trap 'cleanup "$?"' EXIT

# 3. Discover Guest IP on vmbr2 by exact MAC address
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
    qm shutdown "$VMID" --timeout 30 || qm stop "$VMID"
    exit 1
fi
echo "VM ${VMID} reachable at ${GUEST_IP} on vmbr2!"

GUEST_SSH=(
    ssh -F /dev/null -i "$LAB_KEY" -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="${LAB_DIR}/vm_known_hosts.${VMID}"
    -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=6 "root@${GUEST_IP}"
)

# 4. Upload & Execute Phase 1 Scripts Inside Guest
"${GUEST_SSH[@]}" 'mkdir -p /root/phase1'
for sc in guest-net-and-ca.sh guest-build-engines.sh guest-configure-and-smoke.sh; do
    "${GUEST_SSH[@]}" "cat > /root/phase1/${sc} && chmod 0755 /root/phase1/${sc}" < "${SCRIPTS_DIR}/${sc}"
done

echo "=== [VM ${VMID}] Step A: Network, Stateful nftables, ns-attacker & Lab CA ==="
"${GUEST_SSH[@]}" '/root/phase1/guest-net-and-ca.sh' | tee "${LOGS_DIR}/vm-${VMID}-stepA-net.log"

# Install qemu-guest-agent early so PVE guest agent channel is active, then take snap-p0-clean
"${GUEST_SSH[@]}" '
if command -v dnf >/dev/null 2>&1; then
    dnf -y install qemu-guest-agent >/dev/null 2>&1 && systemctl enable --now qemu-guest-agent || true
else
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 update -qq && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y -qq qemu-guest-agent >/dev/null 2>&1 && systemctl enable --now qemu-guest-agent || true
fi
sync
'
if ! qm listsnapshot "$VMID" | awk '{print $2}' | grep -Fxq "snap-p0-clean"; then
    qm snapshot "$VMID" snap-p0-clean --description "Clean OS + lab_guard nftables + Lab CA" >/dev/null
fi

# If ols-1.9.5-src.tar.gz is not yet cached on PVE host, clone once inside VM & cache on host
if [ ! -f "${LAB_DIR}/pkg-cache/ols-1.9.5-src.tar.gz" ]; then
    echo "=== Caching OLS v1.9.5 git source tree onto PVE labdata ==="
    "${GUEST_SSH[@]}" '
        if command -v dnf >/dev/null 2>&1; then dnf -y install git-core tar gzip >/dev/null 2>&1; else apt-get install -y -qq git ca-certificates tar gzip >/dev/null 2>&1; fi
        rm -rf /tmp/ols-src
        git clone --depth 1 --recurse-submodules --branch v1.9.5 https://github.com/litespeedtech/openlitespeed.git /tmp/ols-src >/dev/null 2>&1
        tar -czf - -C /tmp ols-src
    ' > "${LAB_DIR}/pkg-cache/ols-1.9.5-src.tar.gz.tmp"
    mv -f "${LAB_DIR}/pkg-cache/ols-1.9.5-src.tar.gz.tmp" "${LAB_DIR}/pkg-cache/ols-1.9.5-src.tar.gz"
    sha256sum "${LAB_DIR}/pkg-cache/ols-1.9.5-src.tar.gz" >> "${LAB_DIR}/pkg-cache/LOCKFILE.phase1.sha256"
    "${GUEST_SSH[@]}" 'rm -rf /tmp/ols-src'
fi

echo "=== [VM ${VMID}] Step B: Building 3-SAPI PHP 8.4.28, Stock/Patched OLS 1.9.5 & LiteHTTPD v2.12.0 ==="
"${GUEST_SSH[@]}" 'ionice -c 3 nice -n 19 /root/phase1/guest-build-engines.sh' > "${LOGS_DIR}/vm-${VMID}-stepB-build.log" 2>&1 || {
    echo "Step B FAILED on VM ${VMID} — tailing build log:" >&2
    tail -n 45 "${LOGS_DIR}/vm-${VMID}-stepB-build.log" >&2
    exit 1
}
tail -n 15 "${LOGS_DIR}/vm-${VMID}-stepB-build.log"

echo "=== [VM ${VMID}] Step C: Multi-Engine Configure & Phase 1.3 Smoke Gate ==="
"${GUEST_SSH[@]}" '/root/phase1/guest-configure-and-smoke.sh' | tee "${LOGS_DIR}/vm-${VMID}-stepC-smoke.log"

# 5. Snapshot `snap-p1-ready` (enforcing <= 2 snapshots cap) & Clean Shutdown
echo "=== [VM ${VMID}] Shutting down & creating snapshot snap-p1-ready ==="
qm shutdown "$VMID" --timeout 60 || qm stop "$VMID"
for _ in $(seq 1 30); do
    [ "$(qm status "$VMID" | awk '{print $2}')" = "stopped" ] && break
    sleep 1
done
[ "$(qm status "$VMID" | awk '{print $2}')" = "stopped" ]
cleanup 0
trap - EXIT

if qm listsnapshot "$VMID" | awk '{print $2}' | grep -Fxq "snap-p1-ready"; then
    qm delsnapshot "$VMID" snap-p1-ready >/dev/null
fi
qm snapshot "$VMID" snap-p1-ready --description "Phase 1 verified baseline (v2.12.0 + 3-SAPI PHP 8.4.28 + Patched/Stock OLS 1.9.5)"
if qm listsnapshot "$VMID" | awk '{print $2}' | grep -Fxq "snap-p0-clean"; then
    qm delsnapshot "$VMID" snap-p0-clean >/dev/null
fi
echo "=== VM ${VMID} Phase 1 COMPLETE & stopped cleanly at snap-p1-ready ==="
