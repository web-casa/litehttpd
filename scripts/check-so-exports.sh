#!/usr/bin/env bash
# Verify that litehttpd_htaccess.so exports match the frozen allowlist with zero
# unexpected new symbols, zero lost baseline symbols, and zero pcre2_* re-exports.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SO_PATH="${1:-$ROOT/build/litehttpd_htaccess.so}"
ALLOWLIST="${2:-$ROOT/tests/so_export_allowlist.txt}"

if [ ! -f "$SO_PATH" ]; then
    echo "FAIL: shared object not found: $SO_PATH" >&2
    exit 1
fi
if [ ! -f "$ALLOWLIST" ]; then
    echo "FAIL: export allowlist not found: $ALLOWLIST" >&2
    exit 1
fi

TMPDIR_EX="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_EX"' EXIT

# Extract defined dynamic C/FFI symbols (excluding compiler/libc/Rust-std runtime internals).
# Note: Only Rust legacy-mangled symbols ending with 17h<16-hex>E are excluded under _ZN,
# so any unexpected Itanium C++ _ZN... export will still be caught.
nm -D --defined-only "$SO_PATH" \
    | awk '{print $NF}' \
    | grep -Ev '^(_R|_ZN.*17h[0-9a-f]{16}E$|__rust|rust_eh_|__bss|_edata|_end|_init|_fini|__cxa_|__gmon_|__deregister_|__register_|_ITM_|__frame_dummy)' \
    | LC_ALL=C sort -u >"$TMPDIR_EX/actual.txt"

tr -d '\r' <"$ALLOWLIST" | sed 's/[[:space:]]*$//' | grep -v '^$' | LC_ALL=C sort -u >"$TMPDIR_EX/expected.txt"

# Explicit ban on accidental PCRE2 symbol re-export (conflicts with OLS core PCRE2)
if grep -q '^pcre2_' "$TMPDIR_EX/actual.txt"; then
    echo "FAIL: unexpected pcre2_* symbols re-exported from $SO_PATH:" >&2
    grep '^pcre2_' "$TMPDIR_EX/actual.txt" >&2
    exit 1
fi

# Verify mandatory OLS module descriptor symbol exists
if ! grep -Fxq 'litehttpd_htaccess' "$TMPDIR_EX/actual.txt"; then
    echo "FAIL: mandatory OLS module symbol 'litehttpd_htaccess' missing from $SO_PATH" >&2
    exit 1
fi

ADDED="$(comm -23 "$TMPDIR_EX/actual.txt" "$TMPDIR_EX/expected.txt")"
REMOVED="$(comm -13 "$TMPDIR_EX/actual.txt" "$TMPDIR_EX/expected.txt")"

if [ -n "$ADDED" ] || [ -n "$REMOVED" ]; then
    echo "FAIL: dynamic export drift detected in $SO_PATH vs $ALLOWLIST" >&2
    if [ -n "$ADDED" ]; then
        echo "  Unexpected new exports (mark internal helpers LHT_INTERNAL or update allowlist):" >&2
        printf '%s\n' "$ADDED" | sed 's/^/    + /' >&2
    fi
    if [ -n "$REMOVED" ]; then
        echo "  Missing baseline exports:" >&2
        printf '%s\n' "$REMOVED" | sed 's/^/    - /' >&2
    fi
    exit 1
fi

COUNT="$(wc -l <"$TMPDIR_EX/actual.txt" | tr -d ' ')"
echo "OK: $SO_PATH exports match allowlist ($COUNT symbols, 0 drift, 0 pcre2_* leaks)"
