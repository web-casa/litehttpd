#!/usr/bin/env bash
# Validate the release workflow matrix and release-package safety checks.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RELEASE_YML="$ROOT/.github/workflows/release.yml"
FAIL=0

fail() {
    echo "ERROR: $*" >&2
    FAIL=1
}

require_literal() {
    local literal="$1"
    local label="$2"

    if grep -Fq -- "$literal" "$RELEASE_YML"; then
        echo "OK: $label"
    else
        fail "$label missing ($literal)"
    fi
}

require_regex() {
    local regex="$1"
    local label="$2"

    if grep -Eq "$regex" "$RELEASE_YML"; then
        echo "OK: $label"
    else
        fail "$label missing ($regex)"
    fi
}

count_literal() {
    local literal="$1"
    local count

    count="$(grep -F -c -- "$literal" "$RELEASE_YML" || true)"
    printf '%s\n' "${count:-0}"
}

require_count_at_least() {
    local literal="$1"
    local minimum="$2"
    local label="$3"
    local count

    count="$(count_literal "$literal")"
    if [ "$count" -ge "$minimum" ]; then
        echo "OK: $label ($count >= $minimum)"
    else
        fail "$label count too low: $count < $minimum ($literal)"
    fi
}

forbid_literal() {
    local literal="$1"
    local label="$2"

    if grep -Fq -- "$literal" "$RELEASE_YML"; then
        fail "$label still present ($literal)"
    else
        echo "OK: $label absent"
    fi
}

echo "========================================"
echo " Release Matrix Check"
echo "========================================"

RELEASE_ARCHES=(x86_64 aarch64)

for suffix in \
    el8-x86_64 el9-x86_64 el10-x86_64 ubuntu22-x86_64 \
    el8-aarch64 el9-aarch64 el10-aarch64 ubuntu22-aarch64
do
    require_literal "suffix: $suffix" "module .so matrix includes $suffix"
done

for arch in "${RELEASE_ARCHES[@]}"; do
    require_count_at_least "arch_suffix: $arch" 3 "module RPM matrix includes el8/el9/el10 for $arch"
    require_count_at_least "asset_arch: $arch" 3 "OLS RPM matrix includes el8/el9/el10 for $arch"
done

for dist in el8 el9 el10; do
    require_count_at_least "dist_tag: $dist" 2 "OLS RPM matrix includes $dist for x86_64 and aarch64"
    require_literal "repo/\$dist/\$arch/RPMS" "RPM repo loop publishes $dist per arch"
done

forbid_literal "platform: linux/arm64" "QEMU ARM64 container platform overrides"
forbid_literal "qemu: true" "QEMU-enabled release jobs"
forbid_literal "docker/setup-qemu-action@v3" "QEMU setup action"
require_literal "fail-fast: false" "OLS RPM matrix fail-fast disabled"
require_literal "timeout-minutes: 180" "OLS RPM native dual-arch build timeout"
require_literal "timeout-minutes: 45" "DEB repackage/module build timeout"
require_literal "runs-on: ubuntu-24.04-arm" "native ARM64 runner for ARM64 DEB legs"
require_literal "runner: ubuntu-24.04-arm" "native ARM64 runner in dual-arch matrices"
require_literal "group: release-\${{ github.ref_name }}" "release concurrency guard"
require_literal "has_deb_packaging:" "preflight exports has_deb_packaging gate"
require_literal "needs.preflight.outputs.has_deb_packaging == 'true'" "DEB jobs gated on private packaging presence"
require_literal "build-deb-ols-amd64:" "release workflow defines build-deb-ols-amd64"
require_literal "build-deb-ols-arm64:" "release workflow defines build-deb-ols-arm64"
require_literal "build-deb-module:" "release workflow defines build-deb-module"
require_literal "private-packaging/debian/build-ols-deb.sh" "DEB OLS jobs invoke private packaging builder"
require_literal "private-packaging/debian/build-module-deb.sh" "DEB module job invokes private packaging builder"
require_literal "private-packaging/debian/verify-deb-in-container.sh" "DEB jobs verify packages inside target containers"
require_literal "private-packaging/debian/build-apt-repo.sh" "publish repo builds signed multi-version APT repository"
require_literal "private-packaging/debian/verify-apt-repo-in-container.sh" "publish repo verifies APT repository in clean containers"

require_literal "bash tests/check_patches.sh" "release workflow runs patch consistency checks"
require_literal "bash scripts/check-release-source-isolated.sh" "release workflow checks clean release source"
require_literal "bash scripts/check-release-metadata.sh" "release workflow checks release metadata"
require_literal "bash scripts/check-apps-matrix-budget-policy.sh" "release workflow checks budget policy"
require_literal "bash scripts/check-public-release-sync.sh" "release workflow reports public sync delta"
require_literal "gh release delete-asset" "release workflow clears stale draft assets"
require_literal "-DBUILD_TESTING=OFF" "module .so release build skips test dependency fetch"
require_count_at_least "pcre2-devel" 12 "EL release module builds install PCRE2 development files"
require_count_at_least "libpcre2-dev" 2 "Ubuntu release module builds install PCRE2 development files"
require_literal "bash scripts/create-release-source-cache.sh /tmp" "release workflow creates source cache"
require_literal "--with source_cache" "OLS rpmbuild uses source cache"
require_literal "/tmp/third-party-src.tar.gz:/tmp/third-party-src.tar.gz:ro" "third-party source cache is mounted"
require_literal "/tmp/third-party-deps-src.tar.gz:/tmp/third-party-deps-src.tar.gz:ro" "third-party dependency cache is mounted"
require_literal "/tmp/php-7.4.33.tar.gz:/tmp/php-7.4.33.tar.gz:ro" "PHP source cache is mounted"
require_literal "/tmp/php-litespeed-8.1.tgz:/tmp/php-litespeed-8.1.tgz:ro" "LSAPI source cache is mounted"

require_literal "LSWS/adminpasswd" "release workflow checks build-time WebAdmin password"
require_literal "LSWS/phpbuild" "release workflow checks phpbuild removal"
require_literal "install libstdc++-static" "release workflow installs libstdc++-static for mod_security/mod_lua linking"
require_literal "LSWS/modules/mod_security.so" "release workflow checks bundled mod_security.so"
require_literal "GLIBC_2\\\\.(29|[3-9][0-9])" "release workflow checks admin_php GLIBC ceiling"
require_literal "PHP 7.4.33 (litespeed)" "release workflow checks local admin_php"
require_literal "lib(xml2|z|nsl)\\\\.so" "release workflow checks admin_php has zero dynamic libxml2/libz/libnsl"
# shellcheck disable=SC2016
require_literal '[ "$P1" -ge 1 ] && [ "$P2" -ge 1 ] && [ "$P3" -ge 1 ]' "release workflow checks P1/P2/P3 patch markers"
require_literal "X25519MLKEM768" "release workflow checks BoringSSL PQC X25519MLKEM768 marker"
forbid_literal "0004-autoindex-403.patch" "deprecated autoindex patch"
# shellcheck disable=SC2016
require_literal '${ASSET_ARCH}-linux.tgz' "tarball names include asset architecture"
require_regex 'grep -Eq "\(\^\|/\)adminpasswd\$|\(\^\|/\)phpbuild\(/\|\$\)"' "full tgz secret/build artifact check"

require_literal "repo_gpgcheck=1" "setup repo enables repo metadata GPG verification"
require_literal "for dist in el8 el9 el10" "publish repo loops over EL versions"
require_literal "for arch in x86_64 aarch64" "publish repo loops over x86_64 and aarch64"
require_literal "createrepo_c \"repo/\$dist/\$arch/\"" "publish repo generates repodata per arch"
require_literal "repodata/repomd.xml" "publish repo signs repomd.xml"
require_literal "--digest-algo SHA256" "publish repo enforces SHA256 GPG signatures"
require_literal "repo-prev" "publish repo retains all historical versions from R2"
require_literal "max-age=3600, must-revalidate" "two-phase R2 upload caches versioned packages safely"
require_literal "max-age=60, must-revalidate" "two-phase R2 upload sets short TTL on repo metadata"
require_literal "IS_PRIVATE_REPO:" "preflight enforces fail-closed gates on private repository"
require_literal "SHA256SUMS.asc" "publish repo signs root SHA256SUMS"
require_literal "find artifacts -maxdepth 1 -name '*.tgz'" "publish repo copies tarballs without unsafe glob"
require_literal "REPO_REQUIRE_FULL_MATRIX=1 bash scripts/check-rpm-repo-dry-run.sh artifacts" \
    "publish repo validates full RPM matrix before signing/uploading"
require_literal "set -euo pipefail" "publish repo signing step fails closed"
# shellcheck disable=SC2016
require_literal 'rpmsign --addsign "$rpm_file"' "publish repo does not hide rpmsign failures behind a pipeline"
require_literal "RELEASE_REQUIRE_FULL_ARTIFACTS=1" \
    "final release validates complete artifact matrix before publishing"
require_literal "RELEASE_EXPECT_DEB=" \
    "final release passes dual-repo DEB expectation to artifact check"
require_count_at_least "uploaded=0" 8 "release uploads fail closed after retry exhaustion"

if command -v python3 >/dev/null 2>&1; then
    if python3 - "$RELEASE_YML" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
jobs = wf.get("jobs", {})
fin = jobs.get("finalize-release", {})
needs = set(fin.get("needs", []))
expected = {
    "preflight",
    "build-module",
    "build-rpm-module",
    "build-rpm-ols",
    "publish-rpm-repo",
    "build-deb-ols-amd64",
    "build-deb-ols-arm64",
    "build-deb-module",
    "test",
}
missing = sorted(expected - needs)
if missing:
    print(f"missing finalize-release needs: {missing}", file=sys.stderr)
    sys.exit(1)
pub = jobs.get("publish-rpm-repo", {})
pub_needs = set(pub.get("needs", []))
expected_pub = {
    "preflight",
    "build-rpm-module",
    "build-rpm-ols",
    "build-deb-ols-amd64",
    "build-deb-ols-arm64",
    "build-deb-module",
    "test",
}
missing_pub = sorted(expected_pub - pub_needs)
if missing_pub:
    print(f"missing publish-rpm-repo needs: {missing_pub}", file=sys.stderr)
    sys.exit(1)
arm64_deb_needs = set(jobs.get("build-deb-ols-arm64", {}).get("needs", []))
if "build-rpm-ols" not in arm64_deb_needs:
    print("build-deb-ols-arm64 must reuse build-rpm-ols aarch64 tarball", file=sys.stderr)
    sys.exit(1)
for job_name in ("build-deb-ols-amd64", "build-deb-ols-arm64", "build-deb-module"):
    if_expr = str(jobs.get(job_name, {}).get("if", ""))
    if "has_deb_packaging" not in if_expr:
        print(f"{job_name} missing has_deb_packaging guard", file=sys.stderr)
        sys.exit(1)
PY
    then
        echo "OK: publish-rpm-repo & finalize-release YAML topology and DEB job guards verified"
    else
        fail "publish-rpm-repo / finalize-release YAML topology or DEB job guard check failed"
    fi
fi

echo "========================================"
exit "$FAIL"
