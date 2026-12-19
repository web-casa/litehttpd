#!/usr/bin/env bash
# Validate release artifact names and metadata against the release workflow
# matrix. Default mode reports missing matrix slots; --require-full makes any
# missing slot a release blocker.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REQUIRE_FULL="${RELEASE_REQUIRE_FULL_ARTIFACTS:-0}"
if [ -n "${RELEASE_EXPECT_DEB+x}" ]; then
    EXPECT_DEB="$RELEASE_EXPECT_DEB"
elif [ -f "$ROOT/private-packaging/debian/build-ols-deb.sh" ]; then
    EXPECT_DEB=1
else
    EXPECT_DEB=0
fi
OLS_SPEC="$ROOT/packaging/openlitespeed-litehttpd.spec"
MODULE_SPEC="$ROOT/packaging/litehttpd.spec"
ADMIN_SPEC="$ROOT/packaging/litehttpd-admin.spec"

usage() {
    cat <<'USAGE'
Usage: bash scripts/check-release-artifacts.sh [--require-full] [--expect-deb|--no-deb] [artifact-dir ...]

If no artifact directories are given, the script looks in:
  /tmp/ols-p2-x86-artifacts
  /tmp/ols-p2-artifacts
  output
  artifacts

Environment:
  RELEASE_REQUIRE_FULL_ARTIFACTS=1  Fail if any expected matrix slot is missing.
  RELEASE_EXPECT_DEB=0|1            Override .deb matrix expectation (auto-detected from private-packaging/debian).
USAGE
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --require-full)
            REQUIRE_FULL=1
            shift
            ;;
        --expect-deb)
            EXPECT_DEB=1
            shift
            ;;
        --no-deb)
            EXPECT_DEB=0
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            break
            ;;
    esac
done

die() {
    echo "ERROR: $*" >&2
    exit 1
}

have_tool() {
    command -v "$1" >/dev/null 2>&1
}

need_tool() {
    have_tool "$1" || die "missing required tool: $1"
}

collect_artifact_dirs() {
    if [ "$#" -gt 0 ]; then
        printf '%s\n' "$@"
        return 0
    fi

    printf '%s\n' \
        /tmp/ols-p2-x86-artifacts \
        /tmp/ols-p2-artifacts \
        "$ROOT/output" \
        "$ROOT/artifacts"
}

collect_artifact_files() {
    while IFS= read -r artifact_dir; do
        [ -d "$artifact_dir" ] || continue
        find "$artifact_dir" -maxdepth 1 -type f \
            \( -name '*.so' -o -name '*.rpm' -o -name '*.tgz' -o -name '*.deb' \)
    done < <(collect_artifact_dirs "$@")
}

spec_global_value() {
    local name="$1"
    local file="$2"

    awk -v name="$name" \
        '$1 == "%global" && $2 == name { print $3; exit }' "$file"
}

spec_version() {
    local file="$1"

    awk '$1 == "Version:" { print $2; exit }' "$file"
}

spec_release_base() {
    local file="$1"
    local raw

    raw="$(awk '$1 == "Release:" { print $2; exit }' "$file")"
    printf '%s\n' "${raw%%\%\{?dist\}*}"
}

count_matches() {
    local pattern="$1"

    find "$ARTIFACT_DIR" -maxdepth 1 -type f -name "$pattern" | wc -l | tr -d ' '
}

first_match() {
    local pattern="$1"

    find "$ARTIFACT_DIR" -maxdepth 1 -type f -name "$pattern" | sort | head -1
}

mark_present_or_missing() {
    local pattern="$1"
    local label="$2"
    local count

    count="$(count_matches "$pattern")"
    if [ "$count" -eq 1 ]; then
        echo "OK: $label"
        return 0
    fi
    if [ "$count" -gt 1 ]; then
        die "duplicate artifacts for $label ($pattern): $count"
    fi

    echo "MISSING: $label"
    MISSING_COUNT=$((MISSING_COUNT + 1))
    return 0
}

handle_unexpected_artifact() {
    local base="$1"

    if [ "$REQUIRE_FULL" = "1" ]; then
        die "unexpected release artifact name: $base"
    fi
    echo "UNEXPECTED: $base"
}

validate_rpm_metadata() {
    local rpm_file="$1"
    local expected_name="$2"
    local expected_version="$3"
    local expected_dist="$4"
    local expected_arch="$5"
    local base rpm_metadata rpm_name rpm_version rpm_release rpm_arch rpm_contents

    base="$(basename "$rpm_file")"
    rpm_metadata="$(rpm -qp --queryformat '%{NAME} %{VERSION} %{RELEASE} %{ARCH}\n' "$rpm_file")" ||
        die "cannot read RPM metadata: $base"
    read -r rpm_name rpm_version rpm_release rpm_arch <<< "$rpm_metadata"

    [ "$rpm_name" = "$expected_name" ] ||
        die "RPM name mismatch: $base has $rpm_name, expected $expected_name"
    [ "$rpm_version" = "$expected_version" ] ||
        die "RPM version mismatch: $base has $rpm_version, expected $expected_version"
    [ "$rpm_arch" = "$expected_arch" ] ||
        die "RPM arch mismatch: $base has $rpm_arch, expected $expected_arch"
    case "$rpm_release" in
        *".$expected_dist"*) ;;
        *) die "RPM release missing .$expected_dist: $base has $rpm_release" ;;
    esac

    rpm_contents="$(rpm -qpl "$rpm_file")" || die "cannot list RPM contents: $base"
    if printf '%s\n' "$rpm_contents" | grep -Eq '(/adminpasswd$|/phpbuild(/|$))'; then
        die "RPM contains build-time secret or phpbuild tree: $base"
    fi
}

validate_elf_arch() {
    local elf_file="$1"
    local expected_arch="$2"
    local label="$3"
    local machine expected_pattern

    if ! have_tool readelf; then
        return 0
    fi
    case "$expected_arch" in
        x86_64) expected_pattern='Advanced Micro Devices X86-64' ;;
        aarch64) expected_pattern='AArch64' ;;
        *) die "unsupported ELF arch assertion: $expected_arch" ;;
    esac
    machine="$(readelf -h "$elf_file" 2>/dev/null | awk -F: '/Machine:/ { gsub(/^[[:space:]]+/, "", $2); print $2; exit }')"
    printf '%s\n' "$machine" | grep -Fq "$expected_pattern" || \
        die "ELF architecture mismatch for $label: expected $expected_arch ($expected_pattern), got '${machine:-unknown}'"
}

validate_tgz() {
    local tgz_file="$1"
    local expected_arch="${2:-}"
    local base tmp_extract elf_candidate tgz_contents

    base="$(basename "$tgz_file")"
    tgz_contents="$(tar tzf "$tgz_file")" || die "cannot list tarball contents: $base"
    if printf '%s\n' "$tgz_contents" | grep -Eq '(^|/)adminpasswd$|(^|/)phpbuild(/|$)'; then
        die "tarball contains build-time secret or phpbuild tree: $base"
    fi
    if [ -n "$expected_arch" ] && have_tool readelf; then
        elf_candidate="$(printf '%s\n' "$tgz_contents" | grep -E '(^|/)(lsws/bin/openlitespeed|openlitespeed|litehttpd_htaccess\.so)$' | head -1 || true)"
        if [ -n "$elf_candidate" ]; then
            tmp_extract="$(mktemp -d)"
            tar xzf "$tgz_file" -C "$tmp_extract" "$elf_candidate"
            validate_elf_arch "$tmp_extract/$elf_candidate" "$expected_arch" "$base ($elf_candidate)"
            rm -rf "$tmp_extract"
        fi
    fi
}

validate_deb_metadata() {
    local deb_file="$1"
    local expected_name="$2"
    local expected_version="$3"
    local expected_arch="$4"
    local base deb_name deb_version deb_arch deb_conflicts deb_provides deb_depends deb_contents

    base="$(basename "$deb_file")"
    deb_name="$(dpkg-deb -f "$deb_file" Package)" || die "cannot read DEB Package: $base"
    deb_version="$(dpkg-deb -f "$deb_file" Version)" || die "cannot read DEB Version: $base"
    deb_arch="$(dpkg-deb -f "$deb_file" Architecture)" || die "cannot read DEB Architecture: $base"
    deb_conflicts="$(dpkg-deb -f "$deb_file" Conflicts)"
    deb_provides="$(dpkg-deb -f "$deb_file" Provides)"
    deb_depends="$(dpkg-deb -f "$deb_file" Depends)"
    deb_contents="$(dpkg-deb -c "$deb_file")" || die "cannot list DEB contents: $base"

    [ "$deb_name" = "$expected_name" ] || \
        die "DEB name mismatch: $base has $deb_name, expected $expected_name"
    [ "$deb_version" = "$expected_version" ] || \
        die "DEB version mismatch: $base has $deb_version, expected $expected_version"
    [ "$deb_arch" = "$expected_arch" ] || \
        die "DEB arch mismatch: $base has $deb_arch, expected $expected_arch"

    if [ "$expected_name" = "openlitespeed-litehttpd" ]; then
        printf '%s\n' "$deb_provides" | grep -Fq "openlitespeed" || \
            die "DEB missing Provides: openlitespeed ($base)"
        printf '%s\n' "$deb_conflicts" | grep -Fq "openlitespeed" || \
            die "DEB missing Conflicts: openlitespeed ($base)"
        printf '%s\n' "$deb_conflicts" | grep -Fq "litehttpd" || \
            die "DEB missing Conflicts: litehttpd ($base)"
        if [ "$expected_arch" = "arm64" ]; then
            printf '%s\n' "$deb_depends" | grep -Fq "libatomic1" || \
                die "arm64 OLS DEB missing libatomic1 dependency ($base)"
        fi
    elif [ "$expected_name" = "litehttpd" ]; then
        printf '%s\n' "$deb_depends" | grep -Fq "openlitespeed" || \
            die "module DEB missing Depends: openlitespeed ($base)"
        printf '%s\n' "$deb_conflicts" | grep -Fq "openlitespeed-litehttpd" || \
            die "module DEB missing Conflicts: openlitespeed-litehttpd ($base)"
    elif [ "$expected_name" = "litehttpd-admin" ]; then
        printf '%s\n' "$deb_contents" | grep -Fq "usr/bin/litehttpd-admin" || \
            die "admin DEB missing usr/bin/litehttpd-admin ($base)"
        printf '%s\n' "$deb_contents" | grep -Fq "usr/lib/systemd/system/litehttpd-admin.service" || \
            die "admin DEB missing litehttpd-admin.service ($base)"
        printf '%s\n' "$deb_contents" | grep -Fq "etc/litehttpd/admin.json" || \
            die "admin DEB missing etc/litehttpd/admin.json ($base)"
    fi

    if printf '%s\n' "$deb_contents" | grep -Eq '(^|/)(adminpasswd|phpbuild(/|$)|admin/conf/(htpasswd|webadmin\.crt|webadmin\.key|jcryption_keypair)$)'; then
        die "DEB contains build-time secret or phpbuild tree: $base"
    fi
}

need_tool rpm
need_tool tar
if [ "$EXPECT_DEB" = "1" ]; then
    need_tool dpkg-deb
fi

expected_ols_version="$(spec_global_value ols_version "$OLS_SPEC")"
expected_ols_release="$(spec_release_base "$OLS_SPEC")"
expected_module_version="$(spec_version "$MODULE_SPEC")"
expected_module_release="$(spec_release_base "$MODULE_SPEC")"
expected_admin_version="$(spec_version "$ADMIN_SPEC")"
expected_admin_release="$(spec_release_base "$ADMIN_SPEC")"
[ -n "$expected_ols_version" ] || die "could not read OLS version from $OLS_SPEC"
[ -n "$expected_ols_release" ] || die "could not read OLS release from $OLS_SPEC"
[ -n "$expected_module_version" ] || die "could not read module version from $MODULE_SPEC"
[ -n "$expected_module_release" ] || die "could not read module release from $MODULE_SPEC"
[ -n "$expected_admin_version" ] || die "could not read admin version from $ADMIN_SPEC"
[ -n "$expected_admin_release" ] || die "could not read admin release from $ADMIN_SPEC"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
ARTIFACT_DIR="$tmpdir/artifacts"
mkdir -p "$ARTIFACT_DIR"
artifact_list="$tmpdir/artifact-files.txt"
duplicate_list="$tmpdir/duplicate-artifacts.txt"

collect_artifact_files "$@" | sort > "$artifact_list"
while IFS= read -r artifact_file; do
    [ -n "$artifact_file" ] || continue
    basename "$artifact_file"
done < "$artifact_list" | sort | uniq -d > "$duplicate_list"
if [ -s "$duplicate_list" ]; then
    echo "Duplicate artifact names across input directories:" >&2
    while IFS= read -r duplicate; do
        [ -n "$duplicate" ] || continue
        echo "  $duplicate" >&2
        grep -F "/$duplicate" "$artifact_list" | sed 's/^/    /' >&2
    done < "$duplicate_list"
    die "duplicate artifact names would make release validation ambiguous"
fi
while IFS= read -r artifact_file; do
    [ -n "$artifact_file" ] || continue
    cp "$artifact_file" "$ARTIFACT_DIR/"
done < "$artifact_list"

MISSING_COUNT=0
RELEASE_ARCHES=(x86_64 aarch64)

echo "========================================"
echo " Release Artifact Matrix Check"
echo "========================================"
echo "Artifacts:  $ARTIFACT_DIR"
echo "Expected:   OpenLiteSpeed $expected_ols_version, litehttpd $expected_module_version, litehttpd-admin $expected_admin_version"
echo "Strict:     $REQUIRE_FULL"

echo "--- Module .so matrix ---"
for platform in el8 el9 el10 ubuntu22; do
    for arch in "${RELEASE_ARCHES[@]}"; do
        name="litehttpd_htaccess-${platform}-${arch}.so"
        mark_present_or_missing "$name" "litehttpd_htaccess ${platform}/${arch}"
        so_file="$(first_match "$name")"
        [ -n "$so_file" ] || continue
        validate_elf_arch "$so_file" "$arch" "$name"
    done
done

echo "--- OLS RPM matrix ---"
for dist in el8 el9 el10; do
    for arch in "${RELEASE_ARCHES[@]}"; do
        pattern="openlitespeed-litehttpd-${expected_ols_version}-*.${dist}.${arch}.rpm"
        mark_present_or_missing "$pattern" "openlitespeed-litehttpd RPM ${dist}/${arch}"
        rpm_file="$(first_match "$pattern")"
        [ -n "$rpm_file" ] || continue
        validate_rpm_metadata "$rpm_file" openlitespeed-litehttpd "$expected_ols_version" "$dist" "$arch"
    done
done

echo "--- Module RPM matrix ---"
for dist in el8 el9 el10; do
    for arch in "${RELEASE_ARCHES[@]}"; do
        pattern="litehttpd-${expected_module_version}-*.${dist}.${arch}.rpm"
        mark_present_or_missing "$pattern" "litehttpd module RPM ${dist}/${arch}"
        rpm_file="$(first_match "$pattern")"
        [ -n "$rpm_file" ] || continue
        validate_rpm_metadata "$rpm_file" litehttpd "$expected_module_version" "$dist" "$arch"
    done
done

echo "--- Admin RPM matrix ---"
for dist in el8 el9 el10; do
    for arch in "${RELEASE_ARCHES[@]}"; do
        pattern="litehttpd-admin-${expected_admin_version}-*.${dist}.${arch}.rpm"
        mark_present_or_missing "$pattern" "litehttpd-admin RPM ${dist}/${arch}"
        rpm_file="$(first_match "$pattern")"
        [ -n "$rpm_file" ] || continue
        validate_rpm_metadata "$rpm_file" litehttpd-admin "$expected_admin_version" "$dist" "$arch"
    done
done

echo "--- Binary tarball matrix ---"
for arch in "${RELEASE_ARCHES[@]}"; do
    for name in \
        "openlitespeed-litehttpd-${expected_ols_version}-${arch}-linux.tgz" \
        "litehttpd-ols-patch-${expected_ols_version}-${arch}-linux.tgz" \
        "litehttpd-module-${expected_module_version}-${arch}-linux.tgz"
    do
        mark_present_or_missing "$name" "$name"
        tgz_file="$(first_match "$name")"
        [ -n "$tgz_file" ] || continue
        validate_tgz "$tgz_file" "$arch"
    done
done

if [ "$EXPECT_DEB" = "1" ]; then
    echo "--- OLS DEB matrix (deb13 / ubuntu2604, amd64 / arm64) ---"
    for dist in deb13 ubuntu2604; do
        for arch in amd64 arm64; do
            expected_deb_ver="${expected_ols_version}-${expected_ols_release}+${dist}"
            name="openlitespeed-litehttpd_${expected_deb_ver}_${arch}.deb"
            mark_present_or_missing "$name" "openlitespeed-litehttpd DEB ${dist}/${arch}"
            deb_file="$(first_match "$name")"
            [ -n "$deb_file" ] || continue
            validate_deb_metadata "$deb_file" openlitespeed-litehttpd "$expected_deb_ver" "$arch"
        done
    done

    echo "--- Module DEB matrix (deb13 / ubuntu2604, amd64 / arm64) ---"
    for dist in deb13 ubuntu2604; do
        for arch in amd64 arm64; do
            expected_deb_ver="${expected_module_version}-${expected_module_release}+${dist}"
            name="litehttpd_${expected_deb_ver}_${arch}.deb"
            mark_present_or_missing "$name" "litehttpd module DEB ${dist}/${arch}"
            deb_file="$(first_match "$name")"
            [ -n "$deb_file" ] || continue
            validate_deb_metadata "$deb_file" litehttpd "$expected_deb_ver" "$arch"
        done
    done

    echo "--- Admin DEB matrix (deb13 / ubuntu2604, amd64 / arm64) ---"
    for dist in deb13 ubuntu2604; do
        for arch in amd64 arm64; do
            expected_deb_ver="${expected_admin_version}-${expected_admin_release}+${dist}"
            name="litehttpd-admin_${expected_deb_ver}_${arch}.deb"
            mark_present_or_missing "$name" "litehttpd-admin DEB ${dist}/${arch}"
            deb_file="$(first_match "$name")"
            [ -n "$deb_file" ] || continue
            validate_deb_metadata "$deb_file" litehttpd-admin "$expected_deb_ver" "$arch"
        done
    done
fi

echo "--- Unexpected artifact scan ---"
while IFS= read -r artifact_file; do
    [ -n "$artifact_file" ] || continue
    base="$(basename "$artifact_file")"
    case "$base" in
        litehttpd_htaccess-el8-x86_64.so | \
        litehttpd_htaccess-el9-x86_64.so | \
        litehttpd_htaccess-el10-x86_64.so | \
        litehttpd_htaccess-ubuntu22-x86_64.so | \
        litehttpd_htaccess-el8-aarch64.so | \
        litehttpd_htaccess-el9-aarch64.so | \
        litehttpd_htaccess-el10-aarch64.so | \
        litehttpd_htaccess-ubuntu22-aarch64.so | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el8.x86_64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el9.x86_64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el10.x86_64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el8.aarch64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el9.aarch64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-*.el10.aarch64.rpm | \
        litehttpd-"${expected_module_version}"-*.el8.x86_64.rpm | \
        litehttpd-"${expected_module_version}"-*.el9.x86_64.rpm | \
        litehttpd-"${expected_module_version}"-*.el10.x86_64.rpm | \
        litehttpd-"${expected_module_version}"-*.el8.aarch64.rpm | \
        litehttpd-"${expected_module_version}"-*.el9.aarch64.rpm | \
        litehttpd-"${expected_module_version}"-*.el10.aarch64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el8.x86_64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el9.x86_64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el10.x86_64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el8.aarch64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el9.aarch64.rpm | \
        litehttpd-admin-"${expected_admin_version}"-*.el10.aarch64.rpm | \
        openlitespeed-litehttpd-"${expected_ols_version}"-x86_64-linux.tgz | \
        litehttpd-ols-patch-"${expected_ols_version}"-x86_64-linux.tgz | \
        litehttpd-module-"${expected_module_version}"-x86_64-linux.tgz | \
        openlitespeed-litehttpd-"${expected_ols_version}"-aarch64-linux.tgz | \
        litehttpd-ols-patch-"${expected_ols_version}"-aarch64-linux.tgz | \
        litehttpd-module-"${expected_module_version}"-aarch64-linux.tgz)
            ;;
        openlitespeed-litehttpd_"${expected_ols_version}"-"${expected_ols_release}"+deb13_amd64.deb | \
        openlitespeed-litehttpd_"${expected_ols_version}"-"${expected_ols_release}"+deb13_arm64.deb | \
        openlitespeed-litehttpd_"${expected_ols_version}"-"${expected_ols_release}"+ubuntu2604_amd64.deb | \
        openlitespeed-litehttpd_"${expected_ols_version}"-"${expected_ols_release}"+ubuntu2604_arm64.deb | \
        litehttpd_"${expected_module_version}"-"${expected_module_release}"+deb13_amd64.deb | \
        litehttpd_"${expected_module_version}"-"${expected_module_release}"+deb13_arm64.deb | \
        litehttpd_"${expected_module_version}"-"${expected_module_release}"+ubuntu2604_amd64.deb | \
        litehttpd_"${expected_module_version}"-"${expected_module_release}"+ubuntu2604_arm64.deb | \
        litehttpd-admin_"${expected_admin_version}"-"${expected_admin_release}"+deb13_amd64.deb | \
        litehttpd-admin_"${expected_admin_version}"-"${expected_admin_release}"+deb13_arm64.deb | \
        litehttpd-admin_"${expected_admin_version}"-"${expected_admin_release}"+ubuntu2604_amd64.deb | \
        litehttpd-admin_"${expected_admin_version}"-"${expected_admin_release}"+ubuntu2604_arm64.deb)
            if [ "$EXPECT_DEB" != "1" ]; then
                handle_unexpected_artifact "$base"
            fi
            ;;
        *)
            handle_unexpected_artifact "$base"
            ;;
    esac
done < <(find "$ARTIFACT_DIR" -maxdepth 1 -type f | sort)

echo "Missing matrix slots: $MISSING_COUNT"
if [ "$REQUIRE_FULL" = "1" ] && [ "$MISSING_COUNT" -gt 0 ]; then
    die "release artifact matrix is incomplete"
fi

echo "========================================"
