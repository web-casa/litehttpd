#!/usr/bin/env bash
# litehttpd local HTTP throughput benchmark
# Usage: ./scripts/bench.sh [duration] [concurrency] [runs]
set -euo pipefail

DURATION=${1:-20}
CONCURRENCY=${2:-50}
RUNS=${3:-5}
URL=${BENCH_URL:-"http://127.0.0.1:8088/"}
ALLOW_NON_2XX=${BENCH_ALLOW_NON_2XX:-0}
BASELINE_FILE=${BENCH_BASELINE_FILE:-"scripts/.bench-baseline.local"}

command -v wrk >/dev/null || { echo "wrk not installed" >&2; exit 1; }
command -v bc >/dev/null || { echo "bc not installed" >&2; exit 1; }
command -v curl >/dev/null || { echo "curl not installed" >&2; exit 1; }

if ! [[ "$RUNS" =~ ^[0-9]+$ ]]; then
    echo "FAIL: runs must be an integer >= 3 (got: $RUNS)" >&2
    exit 1
fi
RUNS=$((10#$RUNS))
if [ "$RUNS" -lt 3 ]; then
    echo "FAIL: runs must be an integer >= 3 (got: $RUNS)" >&2
    exit 1
fi

echo "=== litehttpd benchmark ==="
echo "URL: $URL"
echo "Duration: ${DURATION}s, Concurrency: $CONCURRENCY, Runs: $RUNS"
echo ""

# Preflight HTTP probe before warmup (aligned with wrk 2xx/3xx gate)
PROBE_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "$URL")
if [ "$ALLOW_NON_2XX" != "1" ] && ! [[ "$PROBE_CODE" =~ ^[23][0-9][0-9]$ ]]; then
    echo "FAIL: preflight probe returned HTTP $PROBE_CODE for $URL" >&2
    exit 1
fi

# Warmup (fail fast on transport/server failure)
WARMUP_OUT=$(wrk -t2 -c10 -d5s "$URL" 2>&1) || {
    echo "FAIL: warmup wrk exited non-zero:" >&2
    echo "$WARMUP_OUT" >&2
    exit 1
}
if echo "$WARMUP_OUT" | grep -Eq 'Socket errors:'; then
    echo "FAIL: socket errors during warmup:" >&2
    echo "$WARMUP_OUT" >&2
    exit 1
fi
if [ "$ALLOW_NON_2XX" != "1" ] && echo "$WARMUP_OUT" | grep -Eq 'Non-2xx or 3xx responses:'; then
    echo "FAIL: non-2xx/3xx responses during warmup:" >&2
    echo "$WARMUP_OUT" >&2
    exit 1
fi

# Run N times with zero-error gate, report median
RESULTS=()
for ((i = 1; i <= RUNS; i++)); do
    WRK_OUT=$(wrk -t4 -c"$CONCURRENCY" -d"${DURATION}s" "$URL" 2>&1) || {
        echo "FAIL: wrk exited non-zero in run $i:" >&2
        echo "$WRK_OUT" >&2
        exit 1
    }
    if echo "$WRK_OUT" | grep -Eq 'Socket errors:'; then
        echo "FAIL: socket errors in run $i:" >&2
        echo "$WRK_OUT" >&2
        exit 1
    fi
    if [ "$ALLOW_NON_2XX" != "1" ] && echo "$WRK_OUT" | grep -Eq 'Non-2xx or 3xx responses:'; then
        echo "FAIL: non-2xx/3xx responses in run $i:" >&2
        echo "$WRK_OUT" >&2
        exit 1
    fi
    RPS=$(echo "$WRK_OUT" | awk '/^Requests\/sec:/ {print $2; exit}')
    if ! [[ "$RPS" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
        echo "FAIL: could not parse Requests/sec in run $i:" >&2
        echo "$WRK_OUT" >&2
        exit 1
    fi
    RESULTS+=("$RPS")
    echo "Run $i: $RPS req/s"
done

# Median (handles both odd and even sample counts)
mapfile -t SORTED < <(printf '%s\n' "${RESULTS[@]}" | sort -n)
N=${#SORTED[@]}
if [ "$N" -lt 3 ]; then
    echo "FAIL: insufficient valid benchmark runs ($N)" >&2
    exit 1
fi
if (( N % 2 == 1 )); then
    MEDIAN=${SORTED[$(( N / 2 ))]}
else
    LOW=${SORTED[$(( N / 2 - 1 ))]}
    HIGH=${SORTED[$(( N / 2 ))]}
    MEDIAN=$(echo "scale=2; ($LOW + $HIGH) / 2" | bc)
fi
echo ""
echo "=== Median: $MEDIAN req/s ==="

# Compare with local baseline if exists
if [ -f "$BASELINE_FILE" ]; then
    BASELINE=$(cat "$BASELINE_FILE")
    if ! [[ "$BASELINE" =~ ^[0-9]+(\.[0-9]+)?$ ]] || (( $(echo "$BASELINE <= 0" | bc -l) )); then
        echo "FAIL: invalid baseline value: $BASELINE" >&2
        exit 1
    fi
    PERC=$(echo "scale=1; $MEDIAN * 100 / $BASELINE" | bc)
    echo "Baseline: $BASELINE req/s"
    echo "Ratio: ${PERC}% of baseline"
    # Fail if >5% regression
    if (( $(echo "$PERC < 95" | bc -l) )); then
        echo "FAIL: performance regression > 5%" >&2
        exit 1
    fi
else
    echo "$MEDIAN" > "$BASELINE_FILE"
    echo "Baseline saved: $MEDIAN req/s ($BASELINE_FILE)"
fi
