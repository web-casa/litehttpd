#!/usr/bin/env bash
# Report whether the public mirror tree needs a sync from the private release
# source, without modifying the working public-repo checkout.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REF="HEAD"
MANIFEST_DIR=""
STRICT=0

usage() {
    cat <<'USAGE'
Usage: bash scripts/check-public-release-sync.sh [options]

Builds a temporary public mirror tree from a release ref using the same managed
path rules as public-repo/sync.sh, then compares it with the public-repo tree
tracked at that ref. This is a report by default; use --strict to fail when the
public mirror needs a follow-up sync commit.

Options:
  --ref REF            Release ref to inspect. Default: HEAD.
  --manifest-dir DIR   Write summary and public-sync.patch under DIR.
  --strict             Fail if the public mirror tree would change.
  -h, --help           Show this help.
USAGE
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --ref)
            [ "$#" -ge 2 ] || fail "--ref requires a value"
            REF="$2"
            shift
            ;;
        --manifest-dir)
            [ "$#" -ge 2 ] || fail "--manifest-dir requires a value"
            MANIFEST_DIR="$2"
            shift
            ;;
        --strict)
            STRICT=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
    shift
done

cd "$ROOT"
REF_SHA="$(git rev-parse --verify "${REF}^{commit}")" || fail "unknown release ref: $REF"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/private" "$tmpdir/before" "$tmpdir/after"
git archive --format=tar "$REF_SHA" | tar xf - -C "$tmpdir/private"

if [ ! -d "$tmpdir/private/public-repo/litehttpd" ]; then
    if [ "$STRICT" = "1" ]; then
        fail "public-repo/litehttpd missing at $REF_SHA"
    fi
    if [ -n "$MANIFEST_DIR" ]; then
        mkdir -p "$MANIFEST_DIR"
        : >"$MANIFEST_DIR/public-sync.patch"
        {
            printf 'release_ref=%q\n' "$REF"
            printf 'release_sha=%s\n' "$REF_SHA"
            printf 'sync_needed=0\n'
            printf 'changed_paths=0\n'
        } >"$MANIFEST_DIR/summary.env"
    fi
    printf 'INFO: public-repo/litehttpd absent at %s (public mirror checkout); skipping mirror delta check.\n' "$REF_SHA"
    exit 0
fi
cp -a "$tmpdir/private/public-repo/litehttpd/." "$tmpdir/before/"
cp -a "$tmpdir/private/public-repo/litehttpd/." "$tmpdir/after/"

managed_dirs="src include tools tests docs patches rust firewalld admin packaging scripts skills .github"
for managed_dir in $managed_dirs; do
    rm -rf "$tmpdir/after/$managed_dir"
    if [ -d "$tmpdir/private/$managed_dir" ]; then
        cp -a "$tmpdir/private/$managed_dir" "$tmpdir/after/"
    fi
done

for file in .gitattributes CMakeLists.txt CHANGELOG.md COMPATIBILITY.md COMPATIBILITY_SCOREBOARD.md LICENSE README.md README_CN.md AGENTS.md SECURITY.md; do
    if [ -e "$tmpdir/private/$file" ]; then
        cp -a "$tmpdir/private/$file" "$tmpdir/after/"
    fi
done

rm -rf "$tmpdir/after/private-packaging" "$tmpdir/after/packaging/debian" \
    "$tmpdir/after/admin/bin" "$tmpdir/after/admin/internal/webui/dist"
rm -f "$tmpdir/after/docs/rpm-build-lessons.md" "$tmpdir/after/.env" \
    "$tmpdir/after/scripts/vm-e2e-round.sh" \
    "$tmpdir/after/scripts/.bench-baseline" \
    "$tmpdir/after/scripts/.bench-baseline.local"
find "$tmpdir/after" -name .git -prune -o -type d \
    \( -name node_modules -o -name dist -o -name out -o -name build \
       -o -name 'build-*' -o -name target -o -name __pycache__ \
       -o -name _deps -o -name CMakeFiles -o -name .astro \) \
    -prune -exec rm -rf {} +
find "$tmpdir/after" -name .git -prune -o -type f \
    \( -name '*.so' -o -name '*.o' -o -name '*.a' -o -name '*.dylib' \
       -o -name '*.gcda' -o -name '*.gcno' -o -name '*.gcov' -o -name '*.pyc' \
       -o -name '*.rpm' -o -name '*.deb' -o -name '*.tgz' -o -name '*.tar.*' \
       -o -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' \
       -o -name '.env' -o -name '.env.*' -o -name '*.token' \
       -o -name 'adminpasswd' -o -name 'htpasswd' \) \
    -exec rm -f {} +

# Direct private-leak scan on the existing public mirror tree (independent of
# before->after diff so any previously leaked private-packaging files are caught).
leaked_public="$(
    find "$tmpdir/before" -name .git -prune -o \
        \( -path "$tmpdir/before/private-packaging" -o -path "$tmpdir/before/private-packaging/*" \
           -o -path "$tmpdir/before/packaging/debian" -o -path "$tmpdir/before/packaging/debian/*" \
           -o -path "$tmpdir/before/admin/bin" -o -path "$tmpdir/before/admin/bin/*" \
           -o -path "$tmpdir/before/admin/internal/webui/dist" -o -path "$tmpdir/before/admin/internal/webui/dist/*" \
           -o -path "$tmpdir/before/docs/rpm-build-lessons.md" \
           -o -name 'build-*-deb.sh' -o -name 'verify-deb-in-container.sh' \
           -o -name 'build-apt-repo.sh' -o -name 'verify-apt-repo-in-container.sh' \
           -o -name 'vm-e2e-round.sh' -o -name '.bench-baseline*' \
           -o -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' \
           -o -name '*.tgz' -o -name '*.tar.*' -o -name '*.rpm' -o -name '*.deb' \
           -o -name '.env' -o -name '.env.*' -o -name '*.token' \
           -o -name 'adminpasswd' -o -name 'htpasswd' \) \
        -print
)"
if [ -n "$leaked_public" ]; then
    printf 'FATAL: private-only paths present in public-repo/litehttpd:\n%s\n' "$leaked_public" >&2
    exit 1
fi

# Content-level anti-leak scan using private-only blocklist (case-insensitive).
blocklist="$tmpdir/private/private-packaging/public-sync-blocklist.regex"
if [ ! -f "$blocklist" ]; then
    fail "missing private anti-leak blocklist at $REF_SHA: private-packaging/public-sync-blocklist.regex"
fi
tr -d '\r' <"$blocklist" | grep -Ev '^[[:space:]]*(#|$)' >"$tmpdir/blocklist.ere" || true
[ -s "$tmpdir/blocklist.ere" ] || fail "anti-leak blocklist is empty at $REF_SHA"
pat_rc=0
grep -Ei -f "$tmpdir/blocklist.ere" /dev/null >/dev/null 2>&1 || pat_rc=$?
if [ "$pat_rc" -gt 1 ]; then
    fail "invalid regex in anti-leak blocklist at $REF_SHA (grep rc=$pat_rc)"
fi
for scan_root in "$tmpdir/before" "$tmpdir/after"; do
    scan_rc=0
    infra_hits="$(
        grep -rnEIi --exclude-dir=.git -f "$tmpdir/blocklist.ere" "$scan_root"
    )" || scan_rc=$?
    if [ "$scan_rc" -gt 1 ]; then
        fail "anti-leak grep failed on $scan_root (rc=$scan_rc)"
    fi
    if [ "$scan_rc" -eq 0 ] && [ -n "$infra_hits" ]; then
        printf 'FATAL: internal infrastructure references present in %s (file:line):\n' "$scan_root" >&2
        printf '%s\n' "$infra_hits" | cut -d: -f1,2 | sed 's/^/  /' >&2
        exit 1
    fi

    # Generic secret-pattern scan (excludes documented synthetic UI/AWS docs placeholders).
    secret_rc=0
    secret_hits="$(
        grep -rnEI --exclude-dir=.git \
            'BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE[[:space:]]KEY|AKIA[0-9A-Z]{16}|ghp[_][A-Za-z0-9]{36}|github_pat[_][A-Za-z0-9_]{10,}' \
            "$scan_root" | \
            grep -Ev 'AKIAIOSFODNN7EXAMPLE|placeholder="-----BEGIN PRIVATE KEY-----"'
    )" || secret_rc=$?
    if [ "$secret_rc" -gt 1 ]; then
        fail "generic secret grep failed on $scan_root (rc=$secret_rc)"
    fi
    if [ "$secret_rc" -eq 0 ] && [ -n "$secret_hits" ]; then
        printf 'FATAL: potential secret material present in %s (file:line):\n' "$scan_root" >&2
        printf '%s\n' "$secret_hits" | cut -d: -f1,2 | sed 's/^/  /' >&2
        exit 1
    fi
done

diff_status=0
diff -ruN "$tmpdir/before" "$tmpdir/after" >"$tmpdir/public-sync.patch" || diff_status="$?"
case "$diff_status" in
    0|1) ;;
    *) fail "diff failed with status $diff_status" ;;
esac

set +e
changed_paths="$(
    diff -qr "$tmpdir/before" "$tmpdir/after" 2>/dev/null | wc -l | tr -d ' '
)"
set -e
sync_needed=0
if [ "$changed_paths" -gt 0 ]; then
    sync_needed=1
fi

if [ -n "$MANIFEST_DIR" ]; then
    mkdir -p "$MANIFEST_DIR"
    cp "$tmpdir/public-sync.patch" "$MANIFEST_DIR/public-sync.patch"
    {
        printf 'release_ref=%q\n' "$REF"
        printf 'release_sha=%s\n' "$REF_SHA"
        printf 'sync_needed=%s\n' "$sync_needed"
        printf 'changed_paths=%s\n' "$changed_paths"
    } >"$MANIFEST_DIR/summary.env"
fi

if git rev-parse --verify origin/main >/dev/null 2>&1; then
    if git merge-base --is-ancestor origin/main "$REF_SHA"; then
        printf 'Public origin/main is an ancestor of %s; direct fast-forward may be possible.\n' "$REF_SHA"
    else
        printf 'INFO: origin/main diverges from %s; use public-repo sync flow, not a direct private-history merge.\n' "$REF_SHA"
    fi
fi

if [ "$sync_needed" = "1" ]; then
    printf 'WARN: public mirror sync report has %s changed path(s).\n' "$changed_paths" >&2
    if [ -n "$MANIFEST_DIR" ]; then
        printf 'Public sync patch: %s/public-sync.patch\n' "$MANIFEST_DIR" >&2
    fi
    if [ "$STRICT" = "1" ]; then
        fail "public mirror requires a sync commit"
    fi
else
    printf 'OK: public mirror tree is in sync for %s\n' "$REF_SHA"
fi
