#!/usr/bin/env bash
# ==============================================================================
# pve-host-watchdog.sh — Independent Monotonic-Clock PVE Host Resource Watchdog
#
# Hard safety contract:
#   - Scoped STRICTLY to newly created LiteHTTPD lab VMs {374, 375, 376}.
#     Refuses to start for any other VMID.
#   - Samples host /proc/meminfo, /proc/vmstat, /proc/pressure/{memory,io},
#     LVM thin-pool pve/data (Data% & Meta%), and /var/lib/vz every 5s.
#   - On trip at monotonic T0:
#       * Branch A: non-blocking `timeout -k 1 3 qm guest exec` workload kill
#       * Branch B: non-blocking `timeout -k 2 20 qm shutdown --timeout 18`
#       * Branch C: independent timer wakes at T0 + 25s (5s scheduling margin
#         before T0 + 30s initiation target) and runs `timeout -k 5 15 qm stop`
#         unless coordinator has already confirmed `status: stopped`.
#       * Dedicated confirmation window up to T0 + 60s; explicitly logs
#         DEADLINE_MISSED: stop_initiation (>30s) or stop_confirmation (>60s).
# ==============================================================================
set -euo pipefail

TARGET_VMID="${1:-}"
LOG_FILE="${2:-/mnt/lab-data/litehttpd-lab/logs/watchdog-${TARGET_VMID}.log}"

case "$TARGET_VMID" in
    374 | 375 | 376) ;;
    *)
        printf 'FATAL: pve-host-watchdog refuses VMID=%s (allowed: 374, 375, 376 only)\n' "$TARGET_VMID" >&2
        exit 2
        ;;
esac

QM_BIN="${QM_BIN:-qm}"
LVS_BIN="${LVS_BIN:-lvs}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-5}"
MEM_FLOOR_KIB="${MEM_FLOOR_KIB:-3670016}" # 3584 MiB
SWPOUT_RATE_LIMIT="${SWPOUT_RATE_LIMIT:-512}"
PSI_MEM_LIMIT="${PSI_MEM_LIMIT:-15.0}"
PSI_IO_AVG60_LIMIT="${PSI_IO_AVG60_LIMIT:-45.0}"
THIN_DATA_LIMIT="${THIN_DATA_LIMIT:-75.0}"
THIN_META_LIMIT="${THIN_META_LIMIT:-50.0}"
LOCAL_PCT_LIMIT="${LOCAL_PCT_LIMIT:-93}"
LOCAL_DROP_LIMIT_KIB="${LOCAL_DROP_LIMIT_KIB:-1048576}" # 1024 MiB unexpected write guard on /var/lib/vz
LAB_PCT_LIMIT="${LAB_PCT_LIMIT:-90}"
FORCE_TRIP_REASON="${FORCE_TRIP_REASON:-}"

mkdir -p "$(dirname "$LOG_FILE")"

mono_now() {
    awk '{print $1}' /proc/uptime
}

ts_log() {
    local m
    m="$(mono_now)"
    printf '[%s mono=%s vmid=%s] %s\n' "$(date -Is)" "$m" "$TARGET_VMID" "$*" | tee -a "$LOG_FILE"
}

float_gt() {
    awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0.0 > b + 0.0) }'
}

read_pswpout() {
    awk '/^pswpout / {print $2; found=1} END {if (!found) print 0}' /proc/vmstat
}

read_mem_avail_kib() {
    awk '/^MemAvailable:/ {print $2}' /proc/meminfo
}

read_psi_full_metric() {
    local file="$1" key="${2:-avg10}"
    if [ -r "$file" ]; then
        awk -v k="${key}=" '/^full / {
            for (i = 1; i <= NF; i++) {
                if (index($i, k) == 1) {
                    sub("^" k, "", $i);
                    print $i;
                    exit;
                }
            }
        }' "$file"
    else
        printf '0.00\n'
    fi
}

escalate_and_halt() {
    local reason="$1"
    local t0
    t0="$(mono_now)"
    local state_dir
    state_dir="$(mktemp -d "/tmp/lht-wd-${TARGET_VMID}.XXXXXX")"

    ts_log "TRIPPED reason=\"${reason}\" T0=${t0}"

    # Branch A: Best-effort guest workload signal (strictly bounded <= 4s)
    (
        timeout -k 1 3 "$QM_BIN" guest exec "$TARGET_VMID" -- \
            pkill -9 -f '(wrk|cc1|cc1plus|rustc|cargo|php|java)' >/dev/null 2>&1 || true
    ) &
    local pid_a=$!

    # Branch B: Best-effort graceful ACPI/guest-agent shutdown (bounded <= 22s)
    (
        timeout -k 2 20 "$QM_BIN" shutdown "$TARGET_VMID" --timeout 18 >/dev/null 2>&1 || true
    ) &
    local pid_b=$!

    # Branch C: Independent monotonic timer — wakes at T0 + 25s (5s margin before 30s target)
    (
        sleep 25
        if [ -f "${state_dir}/stopped.flag" ]; then
            exit 0
        fi
        local t_init delta_init rc_stop=0
        t_init="$(mono_now)"
        delta_init="$(awk -v a="$t_init" -v b="$t0" 'BEGIN {printf "%.3f", a - b}')"
        printf '%s\n' "$t_init" > "${state_dir}/t_stop_init"
        if float_gt "$delta_init" "30.0"; then
            ts_log "DEADLINE_MISSED: stop_initiation delta=${delta_init}s (>30.0s)"
        else
            ts_log "FORCE_STOP_INIT delta=${delta_init}s (<=30.0s target)"
        fi
        timeout -k 5 15 "$QM_BIN" stop "$TARGET_VMID" --skiplock 1 >>"$LOG_FILE" 2>&1 || rc_stop=$?
        printf '%s\n' "$rc_stop" > "${state_dir}/stop_rc"
        ts_log "FORCE_STOP_RETURNED rc=${rc_stop} elapsed=$(awk -v a="$(mono_now)" -v b="$t0" 'BEGIN {printf "%.3f", a - b}')s"
    ) &
    local pid_c=$!

    # Independent status confirmation loop up to T0 + 60s (includes 10s post-stop margin)
    local confirmed=0
    while true; do
        local now elapsed st_out=""
        now="$(mono_now)"
        elapsed="$(awk -v a="$now" -v b="$t0" 'BEGIN {printf "%.3f", a - b}')"
        st_out="$(timeout -k 1 3 "$QM_BIN" status "$TARGET_VMID" 2>/dev/null || true)"
        if printf '%s' "$st_out" | grep -q 'status: stopped'; then
            touch "${state_dir}/stopped.flag"
            confirmed=1
            local mem_after
            mem_after="$(read_mem_avail_kib)"
            if float_gt "$elapsed" "60.0"; then
                ts_log "DEADLINE_MISSED: stop_confirmation delta=${elapsed}s (>60.0s) MemAvailable=${mem_after}kB"
                kill "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
                wait "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
                rm -rf "$state_dir"
                exit 99
            fi
            ts_log "CONFIRMED_STOPPED T_confirm=${now} delta=${elapsed}s MemAvailable=${mem_after}kB"
            break
        fi
        if float_gt "$elapsed" "60.0"; then
            ts_log "DEADLINE_MISSED: stop_confirmation delta=${elapsed}s (>60.0s) status=\"${st_out}\""
            pgrep -af "kvm.*-id ${TARGET_VMID}\\b" >>"$LOG_FILE" 2>&1 || true
            kill "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
            wait "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
            rm -rf "$state_dir"
            exit 99
        fi
        sleep 2
    done

    kill "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
    wait "$pid_a" "$pid_b" "$pid_c" 2>/dev/null || true
    rm -rf "$state_dir"
    if [ "$confirmed" -eq 1 ]; then
        exit 42
    fi
    exit 99
}

ts_log "WATCHDOG_START mem_floor_kib=${MEM_FLOOR_KIB} swpout_rate=${SWPOUT_RATE_LIMIT}/s"

if [ -n "$FORCE_TRIP_REASON" ]; then
    escalate_and_halt "$FORCE_TRIP_REASON"
fi

mem_breach=0
swp_breach=0
psi_mem_breach=0
psi_io_breach=0
prev_swp="$(read_pswpout)"
prev_mono="$(mono_now)"
init_local_avail_kib="$(df --output=avail /var/lib/vz 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)"

while true; do
    sleep "$SAMPLE_INTERVAL"

    # Exit cleanly if target VM is already stopped and no emergency occurred
    st_now="$(timeout -k 1 3 "$QM_BIN" status "$TARGET_VMID" 2>/dev/null || true)"
    if printf '%s' "$st_now" | grep -q 'status: stopped'; then
        ts_log "WATCHDOG_EXIT_CLEAN target VM ${TARGET_VMID} is stopped"
        exit 0
    fi

    cur_mono="$(mono_now)"
    cur_mem="$(read_mem_avail_kib)"
    cur_swp="$(read_pswpout)"
    dt="$(awk -v a="$cur_mono" -v b="$prev_mono" 'BEGIN {d = a - b; print (d > 0.1 ? d : 1.0)}')"
    swp_rate="$(awk -v c="$cur_swp" -v p="$prev_swp" -v d="$dt" 'BEGIN {printf "%.1f", (c >= p ? (c - p) / d : 0.0)}')"
    prev_swp="$cur_swp"
    prev_mono="$cur_mono"

    if [ "$cur_mem" -lt "$MEM_FLOOR_KIB" ]; then
        mem_breach=$((mem_breach + 1))
    else
        mem_breach=0
    fi

    if float_gt "$swp_rate" "$SWPOUT_RATE_LIMIT"; then
        swp_breach=$((swp_breach + 1))
    else
        swp_breach=0
    fi

    psi_mem="$(read_psi_full_metric /proc/pressure/memory avg10)"
    psi_io60="$(read_psi_full_metric /proc/pressure/io avg60)"
    if float_gt "$psi_mem" "$PSI_MEM_LIMIT"; then
        psi_mem_breach=$((psi_mem_breach + 1))
    else
        psi_mem_breach=0
    fi
    if float_gt "$psi_io60" "$PSI_IO_AVG60_LIMIT"; then
        psi_io_breach=$((psi_io_breach + 1))
    else
        psi_io_breach=0
    fi

    lvs_line="$(timeout -k 1 3 "$LVS_BIN" --noheadings -o data_percent,metadata_percent pve/data 2>/dev/null | awk '{print $1, $2}' || echo "0 0")"
    thin_data="${lvs_line%% *}"
    thin_meta="${lvs_line##* }"
    local_pct="$(df --output=pcent /var/lib/vz 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)"
    local_avail_kib="$(df --output=avail /var/lib/vz 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)"
    lab_pct="$(df --output=pcent /mnt/lab-data 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 0)"

    if [ "$mem_breach" -ge 2 ]; then
        escalate_and_halt "MemAvailable=${cur_mem}kB (<${MEM_FLOOR_KIB}kB x2)"
    fi
    if [ "$swp_breach" -ge 3 ]; then
        escalate_and_halt "pswpout_rate=${swp_rate}pages/s (>${SWPOUT_RATE_LIMIT} x3)"
    fi
    if [ "$psi_mem_breach" -ge 2 ]; then
        escalate_and_halt "PSI memory full avg10=${psi_mem} (>${PSI_MEM_LIMIT} x2)"
    fi
    if [ "$psi_io_breach" -ge 6 ]; then
        escalate_and_halt "PSI io full avg60=${psi_io60} (>${PSI_IO_AVG60_LIMIT} x6)"
    fi
    if float_gt "${thin_data:-0}" "$THIN_DATA_LIMIT" || float_gt "${thin_meta:-0}" "$THIN_META_LIMIT"; then
        escalate_and_halt "thinpool pve/data Data%=${thin_data} Meta%=${thin_meta}"
    fi
    if [ "${local_pct:-0}" -gt "$LOCAL_PCT_LIMIT" ]; then
        escalate_and_halt "/var/lib/vz Use%=${local_pct}% (>${LOCAL_PCT_LIMIT}%)"
    fi
    if [ "${init_local_avail_kib:-0}" -gt 0 ] && [ "${local_avail_kib:-0}" -gt 0 ] && \
       [ $((init_local_avail_kib - local_avail_kib)) -gt "$LOCAL_DROP_LIMIT_KIB" ]; then
        escalate_and_halt "/var/lib/vz Avail dropped $(( (init_local_avail_kib - local_avail_kib) / 1024 ))MiB (>1024MiB)"
    fi
    if [ "${lab_pct:-0}" -gt "$LAB_PCT_LIMIT" ]; then
        escalate_and_halt "/mnt/lab-data Use%=${lab_pct}% (>${LAB_PCT_LIMIT}%)"
    fi
done
