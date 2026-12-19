#!/usr/bin/env bash
# Validate release tag, changelog, and GitHub Release note metadata.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${GITHUB_REF_NAME:-}"
MANIFEST_DIR=""

usage() {
    cat <<'USAGE'
Usage: bash scripts/check-release-metadata.sh [--tag vX.Y.Z] [--manifest-dir DIR]

Checks that the release tag, spec versions, changelog heading, directive count,
and release-note template agree before a formal release workflow publishes
assets.
USAGE
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --tag)
            [ "$#" -ge 2 ] || fail "--tag requires a value"
            TAG="$2"
            shift
            ;;
        --manifest-dir)
            [ "$#" -ge 2 ] || fail "--manifest-dir requires a value"
            MANIFEST_DIR="$2"
            shift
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

ols_version="$(awk '/^%global[[:space:]]+ols_version[[:space:]]+/ {print $3; exit}' packaging/openlitespeed-litehttpd.spec)"
ols_release="$(awk '/^Release:[[:space:]]+/ {print $2; exit}' packaging/openlitespeed-litehttpd.spec)"
release_version="$(awk '/^%global[[:space:]]+litehttpd_version[[:space:]]+/ {print $3; exit}' packaging/openlitespeed-litehttpd.spec)"
module_version="$(awk '/^Version:[[:space:]]+/ {print $2; exit}' packaging/litehttpd.spec)"
admin_version="$(awk '/^Version:[[:space:]]+/ {print $2; exit}' packaging/litehttpd-admin.spec)"
firewalld_version="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ {print $2; exit}' firewalld/Cargo.toml)"
rust_core_version="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ {print $2; exit}' rust/litehttpd-core/Cargo.toml)"
rust_audit_version="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ {print $2; exit}' rust/litehttpd-audit/Cargo.toml)"
rust_policy_version="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ {print $2; exit}' rust/litehttpd-policy/Cargo.toml)"
changelog_version="$(awk '/^## \[[0-9]+\.[0-9]+\.[0-9]+\]/ {sub(/^## \[/, ""); sub(/\].*/, ""); print; exit}' CHANGELOG.md)"
directive_count="$(awk '
    /typedef enum/ { in_enum=1 }
    in_enum && /DIR_[A-Z_]+/ {
        line=$0
        while (match(line, /DIR_[A-Z_]+/)) {
            name=substr(line, RSTART, RLENGTH)
            if (name != "DIR_NONE" && name != "DIR_COUNT") seen[name]=1
            line=substr(line, RSTART + RLENGTH)
        }
    }
    in_enum && /\}[[:space:]]*directive_type_t;/ { in_enum=0 }
    END { for (name in seen) count++; print count + 0 }
' include/htaccess_directive.h)"

[ -n "$ols_version" ] || fail "could not read OLS version from openlitespeed spec"
printf '%s\n' "$ols_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || \
    fail "unexpected OLS version format: $ols_version"
printf '%s\n' "$ols_release" | grep -Eq '^[1-9][0-9]*\.litehttpd%\{\?dist\}$' || \
    fail "openlitespeed-litehttpd.spec Release must match <N>.litehttpd%{?dist}, got: $ols_release"
[ -n "$release_version" ] || fail "could not read litehttpd release version from openlitespeed spec"
[ -n "$module_version" ] || fail "could not read module version from litehttpd spec"
[ -n "$admin_version" ] || fail "could not read admin version from litehttpd-admin spec"
[ -n "$changelog_version" ] || fail "could not read top changelog version"
[ "$module_version" = "$release_version" ] || \
    fail "litehttpd.spec module version $module_version does not match release version $release_version"
[ "$admin_version" = "$release_version" ] || \
    fail "litehttpd-admin.spec version $admin_version does not match release version $release_version"
[ "$firewalld_version" = "$release_version" ] || \
    fail "firewalld/Cargo.toml version $firewalld_version does not match release version $release_version"
[ "$rust_core_version" = "$release_version" ] || \
    fail "rust/litehttpd-core/Cargo.toml version $rust_core_version does not match release version $release_version"
[ "$rust_audit_version" = "$release_version" ] || \
    fail "rust/litehttpd-audit/Cargo.toml version $rust_audit_version does not match release version $release_version"
[ "$rust_policy_version" = "$release_version" ] || \
    fail "rust/litehttpd-policy/Cargo.toml version $rust_policy_version does not match release version $release_version"

for lockfile in firewalld/Cargo.lock rust/Cargo.lock; do
    [ -f "$lockfile" ] || fail "missing lockfile: $lockfile"
    lock_mismatch="$(awk -v expected="$release_version" '
        /^name = "litehttpd-[a-z0-9-]+"/ { pkg=$0; gsub(/^name = "|"/, "", pkg); next }
        pkg != "" && /^version = "/ {
            ver=$0; gsub(/^version = "|"/, "", ver)
            if (ver != expected) print pkg "=" ver
            pkg=""
        }
    ' "$lockfile")"
    [ -z "$lock_mismatch" ] || \
        fail "$lockfile litehttpd package version mismatch (expected $release_version): $lock_mismatch"
done

[ "$changelog_version" = "$release_version" ] || \
    fail "CHANGELOG top version $changelog_version does not match release version $release_version"

if [ -n "$TAG" ]; then
    case "$TAG" in
        v*) tag_version="${TAG#v}" ;;
        *) fail "release tag must start with v, got: $TAG" ;;
    esac
    [ "$tag_version" = "$release_version" ] || \
        fail "release tag $TAG does not match release version $release_version"
fi

if [ "$directive_count" -lt 132 ]; then
    fail "directive count unexpectedly low (expected >= 132): $directive_count"
fi

grep -Fq "Apache .htaccess compatibility module for OpenLiteSpeed (${directive_count} directive types" \
    .github/workflows/release.yml || \
    fail "release note template does not mention ${directive_count} directive types"
grep -Fq "litehttpd v__VERSION__" .github/workflows/release.yml || \
    fail "release note template missing version placeholder"
grep -Fq "https://rpms.litehttpd.com/setup.sh" .github/workflows/release.yml || \
    fail "release note template missing unified repo quick install"
grep -Fq "openlitespeed-litehttpd-*.el8.{x86_64,aarch64}.rpm" .github/workflows/release.yml || \
    fail "release note template missing dual-arch RPM section"
grep -Fq "litehttpd-module-*-{x86_64,aarch64}-linux.tgz" .github/workflows/release.yml || \
    fail "release note template missing dual-arch module tarball section"
grep -Fq "litehttpd-policy" packaging/litehttpd.spec || \
    fail "packaging/litehttpd.spec does not package litehttpd-policy"
grep -Fq "litehttpd-policy" packaging/openlitespeed-litehttpd.spec || \
    fail "packaging/openlitespeed-litehttpd.spec does not package litehttpd-policy"

if [ -n "$MANIFEST_DIR" ]; then
    mkdir -p "$MANIFEST_DIR"
    {
        printf 'release_version=%s\n' "$release_version"
        printf 'ols_version=%s\n' "$ols_version"
        printf 'module_version=%s\n' "$module_version"
        printf 'admin_version=%s\n' "$admin_version"
        printf 'changelog_version=%s\n' "$changelog_version"
        printf 'directive_count=%s\n' "$directive_count"
        if [ -n "$TAG" ]; then
            printf 'tag=%s\n' "$TAG"
        fi
    } >"$MANIFEST_DIR/release-metadata.env"
fi

printf 'OK: release metadata version=%s ols=%s module=%s admin=%s directives=%s\n' \
    "$release_version" "$ols_version" "$module_version" "$admin_version" "$directive_count"
