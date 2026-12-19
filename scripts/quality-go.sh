#!/usr/bin/env bash
# =============================================================================
# LiteHTTPD Go backend quality gate (admin/ — litehttpd-admin)
#
# Usage:
#   bash scripts/quality-go.sh [blocking|full]
#
# Environment:
#   REQUIRE_TOOLS=0|1      Default: 0; 1 fails if golangci-lint missing in blocking mode
#                          (full mode always fails closed if required tools are missing/incompatible)
#   GO_MIN_COVERAGE=<pct>  Default: 70; minimum unrounded business statement coverage % [0..100]
#   GO_COVER_PROFILE=path  Optional output coverprofile path (must not be a symlink);
#                          defaults to a private mktemp -d directory cleaned on exit
#   SKIP_MULTIARCH=0|1     Default: 0; 1 skips cross-arch compile matrix in full mode
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ADMIN_DIR="$ROOT/admin"

MODE="${1:-blocking}"
: "${REQUIRE_TOOLS:=0}"
: "${GO_MIN_COVERAGE:=70}"
: "${GO_COVER_PROFILE:=}"
: "${SKIP_MULTIARCH:=0}"

log() {
    printf '%s\n' "$*"
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

have_tool() {
    command -v "$1" >/dev/null 2>&1
}

usage() {
    cat <<'USAGE'
Usage: bash scripts/quality-go.sh [blocking|full]

Modes:
  blocking  Pure-stdlib guard, gofmt -s, go vet, archcheck, golangci-lint (if available),
            race tests + exact business coverage threshold (./cmd/... ./internal/...),
            and secret hygiene.
  full      Everything in blocking (failing closed on missing/incompatible tools and
            missing/placeholder webui dist) plus release_webui tests/lint, govulncheck,
            and multi-arch static release builds.
USAGE
}

case "$MODE" in
    blocking | full) ;;
    -h | --help | help)
        usage
        exit 0
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

if [ ! -d "$ADMIN_DIR" ]; then
    die "missing required directory: $ADMIN_DIR"
fi

if ! printf '%s\n' "$GO_MIN_COVERAGE" | grep -Eq '^[0-9]+(\.[0-9]+)?$'; then
    die "GO_MIN_COVERAGE must be a numeric percentage in [0, 100]: $GO_MIN_COVERAGE"
fi
if ! awk -v min="$GO_MIN_COVERAGE" 'BEGIN { exit !(min + 0 >= 0 && min + 0 <= 100) }'; then
    die "GO_MIN_COVERAGE must be within [0, 100]: $GO_MIN_COVERAGE"
fi

WORK_TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$WORK_TMP_DIR"
}
trap cleanup EXIT

if [ -n "$GO_COVER_PROFILE" ]; then
    if [ -L "$GO_COVER_PROFILE" ]; then
        die "GO_COVER_PROFILE must not be a symlink: $GO_COVER_PROFILE"
    fi
    if [ -d "$GO_COVER_PROFILE" ]; then
        die "GO_COVER_PROFILE must not be a directory: $GO_COVER_PROFILE"
    fi
    COVER_PROFILE="$GO_COVER_PROFILE"
else
    COVER_PROFILE="$WORK_TMP_DIR/litehttpd-admin.cover"
fi

has_real_webui_dist() {
    [ -s "$ADMIN_DIR/internal/webui/dist/index.html" ] &&
        ! grep -q 'LITEHTTPD_ADMIN_PLACEHOLDER_UI' "$ADMIN_DIR/internal/webui/dist/index.html"
}

require_real_webui_dist() {
    if ! has_real_webui_dist; then
        die "admin/internal/webui/dist/index.html is missing or contains placeholder UI (required in '$MODE' mode)"
    fi
}

# 1. Pure-stdlib & toolchain guard
check_stdlib_guard() {
    log "==> [1/9] Pure-stdlib & toolchain guard"
    local go_mod="$ADMIN_DIR/go.mod"
    [ -f "$go_mod" ] || die "missing $go_mod"
    grep -Fxq 'go 1.27.5' "$go_mod" || die "admin/go.mod must declare exact 'go 1.27.5'"
    if grep -Eq '^[[:space:]]*(require|replace)([[:space:]]|$)' "$go_mod"; then
        die "admin/go.mod must remain pure stdlib (zero require/replace lines)"
    fi
    if [ -e "$ADMIN_DIR/go.sum" ]; then
        die "admin/go.sum must not exist for a zero-dependency Go module"
    fi
    grep -Fq '_ "time/tzdata"' "$ADMIN_DIR/cmd/litehttpd-admin/main.go" ||
        die 'admin/cmd/litehttpd-admin/main.go must import _ "time/tzdata"'
    log "    OK: go 1.27.5, zero require/replace, no go.sum, tzdata embedded"
}

# 2. Formatting (gofmt -s)
check_gofmt() {
    log "==> [2/9] gofmt -s check"
    have_tool gofmt || die "missing required tool: gofmt"
    local unformatted
    unformatted="$(cd "$ADMIN_DIR" && find . -name '*.go' -not -path './web/*' -print0 | xargs -0 -r gofmt -s -l)"
    if [ -n "$unformatted" ]; then
        printf 'Unformatted Go files (run gofmt -s -w):\n%s\n' "$unformatted" >&2
        exit 1
    fi
    log "    OK: all Go files cleanly formatted (gofmt -s)"
}

# 3. go vet
check_govet() {
    log "==> [3/9] go vet"
    have_tool go || die "missing required tool: go"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off go vet ./...)
    if [ "$MODE" = "full" ]; then
        require_real_webui_dist
        (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off go vet -tags release_webui ./internal/webui ./cmd/litehttpd-admin)
    elif has_real_webui_dist; then
        (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off go vet -tags release_webui ./internal/webui ./cmd/litehttpd-admin)
    fi
    log "    OK: go vet passed"
}

# 4. Custom AST security & architecture gate (archcheck)
check_archcheck() {
    log "==> [4/9] AST security & architecture gate (archcheck)"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1 go test -race -count=1 ./tools/archcheck)
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off go run ./tools/archcheck .)
    log "    OK: archcheck passed"
}

# 5. golangci-lint (requires Go 1.27+ build; never falls back to older Go builds)
check_golangci_lint() {
    log "==> [5/9] golangci-lint"
    local lint_bin="" cand ver_out saw_incompatible=0
    for cand in "$(command -v golangci-lint 2>/dev/null || true)" /usr/local/bin/golangci-lint "${HOME:-}/go/bin/golangci-lint"; do
        if [ -z "$cand" ] || [ ! -x "$cand" ]; then
            continue
        fi
        ver_out="$("$cand" --version 2>/dev/null | head -n 1 || true)"
        if printf '%s\n' "$ver_out" | grep -Eq 'built with go1\.(2[7-9]|[3-9][0-9])'; then
            lint_bin="$cand"
            break
        fi
        saw_incompatible=1
    done
    if [ -z "$lint_bin" ]; then
        if [ "$MODE" = "full" ] || [ "$REQUIRE_TOOLS" = "1" ]; then
            if [ "$saw_incompatible" = "1" ]; then
                die "no compatible golangci-lint found (must be built with Go >= 1.27)"
            fi
            die "missing required tool: golangci-lint"
        fi
        if [ "$saw_incompatible" = "1" ]; then
            log "    SKIP: only incompatible golangci-lint (Go < 1.27) found"
        else
            log "    SKIP: golangci-lint not installed"
        fi
        return 0
    fi
    log "    using: $lint_bin ($("$lint_bin" --version | head -n 1))"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off "$lint_bin" run ./...)
    if [ "$MODE" = "full" ]; then
        require_real_webui_dist
        (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off "$lint_bin" run --build-tags=release_webui ./internal/webui)
    elif has_real_webui_dist; then
        (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off "$lint_bin" run --build-tags=release_webui ./internal/webui)
    fi
    log "    OK: golangci-lint passed"
}

# 6. govulncheck (full mode; fails closed if missing or incompatible)
check_govulncheck() {
    log "==> [6/9] govulncheck"
    if [ "$MODE" != "full" ]; then
        log "    SKIP: govulncheck runs in 'full' mode"
        return 0
    fi
    local vuln_bin="" cand ver_out saw_incompatible=0
    for cand in "${HOME:-}/go/bin/govulncheck" /usr/local/bin/govulncheck "$(command -v govulncheck 2>/dev/null || true)"; do
        if [ -z "$cand" ] || [ ! -x "$cand" ]; then
            continue
        fi
        ver_out="$("$cand" -version 2>/dev/null | head -n 1 || true)"
        if printf '%s\n' "$ver_out" | grep -Eq 'Go: go1\.(2[7-9]|[3-9][0-9])'; then
            vuln_bin="$cand"
            break
        fi
        saw_incompatible=1
    done
    if [ -z "$vuln_bin" ]; then
        if [ "$saw_incompatible" = "1" ]; then
            die "no compatible govulncheck found (must be built with Go >= 1.27)"
        fi
        die "missing required tool: govulncheck"
    fi
    log "    using: $vuln_bin ($("$vuln_bin" -version 2>/dev/null | tr '\n' ' '))"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local "$vuln_bin" ./...)
    log "    OK: govulncheck passed"
}

# 7. Race detector + exact unrounded business coverage threshold (excludes tools/archcheck)
check_race_and_coverage() {
    log "==> [7/9] go test -race + business coverage >= ${GO_MIN_COVERAGE}% (./cmd/... ./internal/...)"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1 \
        go test -race -count=1 -coverprofile="$COVER_PROFILE" ./cmd/... ./internal/...)
    if [ "$MODE" = "full" ]; then
        require_real_webui_dist
        (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1 \
            go test -race -tags release_webui -count=1 ./internal/webui)
    fi

    local total_line cov_stats exact_pct cov_stmts total_stmts cov_ok
    total_line="$(cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off go tool cover -func="$COVER_PROFILE" | tail -n 1)"
    log "    go tool cover summary: $total_line"

    cov_stats="$(awk -v min="$GO_MIN_COVERAGE" '
        NR == 1 { next }
        NF >= 3 {
            key = $1
            stmts = $2 + 0
            cnt = $3 + 0
            if (!(key in seen) || stmts > seen_stmts[key]) {
                seen[key] = 1
                seen_stmts[key] = stmts
            }
            if (cnt > 0) {
                covered[key] = 1
            }
        }
        END {
            total = 0
            cov = 0
            for (k in seen) {
                total += seen_stmts[k]
                if (k in covered) {
                    cov += seen_stmts[k]
                }
            }
            if (total == 0) {
                exit 1
            }
            pct = (cov * 100.0) / total
            ok = (cov * 100 >= (min + 0) * total) ? 1 : 0
            printf "%.4f %d %d %d\n", pct, cov, total, ok
        }
    ' "$COVER_PROFILE")" || die "failed to compute exact statement coverage from $COVER_PROFILE"

    read -r exact_pct cov_stmts total_stmts cov_ok <<<"$cov_stats"
    if [ "$cov_ok" != "1" ]; then
        die "business Go coverage ${exact_pct}% (${cov_stmts}/${total_stmts} statements) is below minimum threshold ${GO_MIN_COVERAGE}%"
    fi
    log "    OK: business coverage ${exact_pct}% (${cov_stmts}/${total_stmts} statements) >= ${GO_MIN_COVERAGE}%"
}

# 8. Multi-arch & static release build (full mode)
check_multiarch_build() {
    log "==> [8/9] Multi-arch & static release build"
    if [ "$MODE" != "full" ]; then
        log "    SKIP: multi-arch & static release build runs in 'full' mode"
        return 0
    fi
    require_real_webui_dist
    local build_dir="$WORK_TMP_DIR/multiarch"
    mkdir -p "$build_dir"
    if [ "$SKIP_MULTIARCH" != "1" ]; then
        local target goos goarch out_bin
        for target in linux/amd64 linux/arm64 darwin/arm64; do
            goos="${target%/*}"
            goarch="${target#*/}"
            out_bin="$build_dir/litehttpd-admin-${goos}-${goarch}"
            log "    building ${goos}/${goarch} (CGO_ENABLED=0)"
            (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 \
                GOOS="$goos" GOARCH="$goarch" \
                go build -trimpath -o "$out_bin" ./cmd/litehttpd-admin)
        done
    else
        log "    SKIP: cross-arch matrix skipped (SKIP_MULTIARCH=1)"
    fi

    local rel_bin="$build_dir/litehttpd-admin-release"
    log "    building release_webui static binary"
    (cd "$ADMIN_DIR" && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 \
        go build -trimpath -tags release_webui \
        -ldflags "-s -w -X main.version=quality" \
        -o "$rel_bin" ./cmd/litehttpd-admin)

    have_tool readelf || die "missing required tool: readelf"
    local readelf_out
    if ! readelf_out="$(readelf -V "$rel_bin" 2>&1)"; then
        die "readelf -V failed on $rel_bin: $readelf_out"
    fi
    if printf '%s\n' "$readelf_out" | grep -Eq 'GLIBC_2\.(29|[3-9][0-9])'; then
        die "release binary requires GLIBC newer than 2.28"
    fi

    have_tool ldd || die "missing required tool: ldd"
    local ldd_out
    ldd_out="$(ldd "$rel_bin" 2>&1 || true)"
    case "$ldd_out" in
        *"not a dynamic executable"* | *"statically linked"*) ;;
        *)
            die "release binary is not statically linked: $ldd_out"
            ;;
    esac
    log "    OK: multi-arch & static release build passed"
}

# 9. Secret & artifact hygiene
check_secret_hygiene() {
    log "==> [9/9] Secret & binary hygiene"
    local bad_files
    bad_files="$(find "$ADMIN_DIR" \
        \( -path "$ADMIN_DIR/web/node_modules" -o -path "$ADMIN_DIR/web/dist" -o -path "$ADMIN_DIR/internal/webui/dist" \) -prune -o \
        -type f \( -name '*.token' -o -name '*.key' -o -name '*.pem' -o -name 'litehttpd-admin' \) -print)"
    if [ -n "$bad_files" ]; then
        printf 'Stray secret or binary files found under admin/:\n%s\n' "$bad_files" >&2
        exit 1
    fi
    log "    OK: no stray tokens, keys, certs, or binaries under admin/"
}

check_stdlib_guard
check_gofmt
check_govet
check_archcheck
check_golangci_lint
check_govulncheck
check_race_and_coverage
check_multiarch_build
check_secret_hygiene

log "PASS: litehttpd-admin Go quality gate ($MODE)"
