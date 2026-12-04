#!/usr/bin/env bash
# ==============================================================================
# pve-orch-phase4-5.sh — Host-Resident Sequential Phase 4 & Phase 5 Orchestrator
#
# Runs sequentially on PVE host (immune to Cloudflare Tunnel SSH disconnects):
#   1. Validates ALL target VMIDs against {374, 375, 376} BEFORE touching state
#   2. Acquires /run/litehttpd-pve-lab.lock BEFORE inspecting/touching VMs
#   3. Executes pve-run-vm-phase4.sh and/or pve-run-vm-phase5.sh sequentially
# ==============================================================================
set -euo pipefail

LAB_DIR="/mnt/lab-data/litehttpd-lab"
SCRIPTS_DIR="${LAB_DIR}/scripts"
LOGS_DIR="${LAB_DIR}/logs"
LOCK_FILE="/run/litehttpd-pve-lab.lock"

RUN_MODE="auto"
PHASES="both"
REFRESH_P1=0
SKIP_P1_VMS=","
SKIP_P4_VMS=","
ORIG_ARGS=("$@")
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
        --refresh-p1)
            REFRESH_P1=1
            shift
            ;;
        --skip-p1-vm)
            SKIP_P1_VMS="${SKIP_P1_VMS}${2},"
            shift 2
            ;;
        --skip-p4-vm)
            SKIP_P4_VMS="${SKIP_P4_VMS}${2},"
            shift 2
            ;;
        --phase4-only)
            PHASES="4"
            shift
            ;;
        --phase5-only)
            PHASES="5"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--detach|--foreground] [--refresh-p1] [--phase4-only|--phase5-only] [374|375|376 ...]"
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
    DETACH_LOG="${LOGS_DIR}/orch-phase4-5-${DETACH_TS}.log"
    DETACH_PIDFILE="${LOGS_DIR}/orch-phase4-5.pid"
    FWD_ARGS=(--foreground)
    [ "$REFRESH_P1" -eq 1 ] && FWD_ARGS+=(--refresh-p1)
    IFS=',' read -ra _sk_arr <<< "$SKIP_P1_VMS"
    for _sk in "${_sk_arr[@]}"; do
        [ -n "$_sk" ] && FWD_ARGS+=(--skip-p1-vm "$_sk")
    done
    IFS=',' read -ra _sk4_arr <<< "$SKIP_P4_VMS"
    for _sk4 in "${_sk4_arr[@]}"; do
        [ -n "$_sk4" ] && FWD_ARGS+=(--skip-p4-vm "$_sk4")
    done
    [ "$PHASES" = "4" ] && FWD_ARGS+=(--phase4-only)
    [ "$PHASES" = "5" ] && FWD_ARGS+=(--phase5-only)
    FWD_ARGS+=("${TARGETS[@]}")
    LITEHTTPD_LAB_LOCK_OWNED=1 nohup setsid "$0" "${FWD_ARGS[@]}" \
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
    echo "Run: $0 --detach ${ORIG_ARGS[*]}" >&2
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

if ! ss -tlnp | grep -c "192\.168\.2\.2:18888" >/dev/null; then
    nohup python3 -m http.server 18888 --bind 192.168.2.2 --directory "$LAB_DIR" \
        >"${LOGS_DIR}/cache-httpd.log" 2>&1 </dev/null 9>&- &
    sleep 1
fi

for vmid in "${TARGETS[@]}"; do
    if [ "$REFRESH_P1" -eq 1 ] && [[ "$SKIP_P1_VMS" != *",${vmid},"* ]]; then
        echo "=================================================================="
        echo "=== [Orch P4-5] VM ${vmid}: Incremental Phase 1 Refresh (snap-p1-ready) ==="
        echo "=================================================================="
        for other in 374 375 376; do
            [ "$other" = "$vmid" ] && continue
            if [ "$(qm status "$other" </dev/null | awk '{print $2}')" != "stopped" ]; then
                echo "FATAL: VM ${other} is running; refusing rollback of VM ${vmid}" >&2
                exit 1
            fi
        done
        if [ "$(qm status "$vmid" </dev/null | awk '{print $2}')" != "stopped" ]; then
            qm shutdown "$vmid" --timeout 30 </dev/null || qm stop "$vmid" --timeout 30 </dev/null || qm stop "$vmid" </dev/null
        fi
        if [ "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)" -lt 8388608 ]; then
            echo "FATAL: Host MemAvailable < 8192 MiB before Phase 1 refresh of VM ${vmid}" >&2
            exit 1
        fi
        qm rollback "$vmid" snap-p1-ready </dev/null
        "${SCRIPTS_DIR}/pve-run-vm-phase1.sh" "$vmid"
    fi
    if { [ "$PHASES" = "both" ] || [ "$PHASES" = "4" ]; } && [[ "$SKIP_P4_VMS" != *",${vmid},"* ]]; then
        echo "=================================================================="
        echo "=== [Orch P4-5] VM ${vmid}: Phase 4 LSCache & ESI 4-Track Suite ==="
        echo "=================================================================="
        "${SCRIPTS_DIR}/pve-run-vm-phase4.sh" "$vmid"
    fi
    if [ "$PHASES" = "both" ] || [ "$PHASES" = "5" ]; then
        echo "=================================================================="
        echo "=== [Orch P4-5] VM ${vmid}: Phase 5 Security, ASan & Bench Suite ==="
        echo "=================================================================="
        "${SCRIPTS_DIR}/pve-run-vm-phase5.sh" "$vmid"
    fi
done

echo "=== [Orch P4-5] ALL REQUESTED TARGETS (${TARGETS[*]}) PASSED PHASES=${PHASES} ==="
