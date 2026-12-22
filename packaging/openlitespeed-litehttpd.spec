%global ols_version  1.9.6
%global litehttpd_version 3.4.3
%global install_dir  /usr/local/lsws
%global third_party_commit 0ef87715ec57d67d01964cb45e21532b0c97a12b
%global php_version 7.4.33
%global lsapi_version 8.1
%global php_src_sha256 5a2337996f07c8a097e03d46263b5c98d2c8e355227756351421003bea8f463e
%global lsapi_src_sha256 aa79814b939a0877d83910e11d21255a801842f0fca0796fde970774f41c296e
%global psol_version 1.11.33.4
%global boringssl_commit 8b43ff0f72137b31b23d482f0b2344186d797b03
%global zlib_commit 99623ef7097352da7993ba614161fd6a311e046e
%global zlib_sha256 f0d590dd90243a12f551ee13359bf6c634249c55b316fa2b7dbecabe7ae9a904
%global libaio_sha256 2c44d1c5fd0d43752287c9ae1eb9c023f04ef848ea8d4aafa46e9aedb678200b
%global pcre_sha256 4e6ce03e0336e8b4a3d6c2b70b1c5e18590a5673a98186da90d4f33c23defc09
%global pcre2_version 10.50
%global pcre2_sha256 6b82c13aec938cc8187e31d067277160ebd2262524c3ecd2dbf392511d623e4d
%global psol_sha256 97408b04bf7395ab34d7b5baed95ae3dc928746213ca02590773b66a7697a7dc
%global libxml2_version 2.15.4
%global libxml2_sha256 98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821
%global yajl_sha256 3fb73364a5a30efe615046d07e6db9d09fd2b41c763c5f7d3bfb121cd5c5ac5a
%global expat_tag R_2_11_0
%global expat_commit bbdb35e85b68284cb20ad8876c56e9b80175babb
%global ip2loc_tag 8.7.0
%global ip2loc_commit e0ecd2216fb8d373fa1b3a687051100379c9f600
%global maxminddb_tag 1.14.1
%global maxminddb_commit 4a3d17a621c0ebcb81498fd34d313f67fd940ab5
%global curl_tag curl-7_88_1
%global lmdb_commit 0c8b94738866b1ba7ffac27287fd6cab83f2ade4
%global libbcrypt_commit 55ff64349dec3012cfbbb1c4f92d4dbd46920213
%global zstd_version 1.6.0
%global zstd_sha256 2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8
%global modsec_version 3.0.18
%global modsec_commit 98f35453fc7e555bf7e2a1ed663e4b908bbada55
%global modsec_python_commit bc625d5bb0bac6a64bcce8dc9902208612399348
%global modsec_libinjection_commit 40946c5c6a0800a6d6c77d829635e66a6353a934
%global modsec_mbedtls_commit 0fe989b6b514192783c469039edd325fd0989806
%global modsec_mbedtls_framework_commit dff9da04438d712f7647fd995bc90fadd0c0e2ce
%global modsec_tf_psa_crypto_commit 29160dd877d29658279fd683b2ae57b320ddcf09
%global modsec_mldsa_native_commit 5772b4f4a0105694b1203abb582273f78fa951b7
%global modsec_secrules_tests_commit f73c73027ef49ccf99c7911744929a71d15ff419
%bcond_with source_cache
%define debug_package %{nil}
# Disable all brp-* post-install processing to prevent binary replacement
%define __spec_install_post %{nil}
%define __os_install_post %{nil}

Name:           openlitespeed-litehttpd
Version:        %{ols_version}
Release:        12.litehttpd%{?dist}
Summary:        OpenLiteSpeed with LiteHTTPD patches (fully static, like official)
AutoReqProv:    no

License:        GPLv3+
URL:            https://openlitespeed.org/
Source0:        https://github.com/litespeedtech/openlitespeed/archive/v%{ols_version}.tar.gz
Source1:        0001-lsiapi-phpconfig.patch
Source2:        0002-lsiapi-rewrite.patch
Source3:        0003-readapacheconf.patch
Source5:        apacheconf_parser.c
Source6:        apacheconf_parser.h
Source7:        ols_config_writer.c
Source8:        ols_config_writer.h
# Module source tarball (created by CI from the repo checkout)
Source9:        litehttpd-module-src.tar.gz
%if %{with source_cache}
# Pinned source cache created by scripts/create-release-source-cache.sh.
Source10:       third-party-src.tar.gz
Source11:       php-%{php_version}.tar.gz
Source12:       php-litespeed-%{lsapi_version}.tgz
Source13:       third-party-deps-src.tar.gz
%endif

# ── Build tools only for OLS — all OLS libraries compiled from third-party sources ──
# Matches official LiteSpeed approach: NO system -devel packages for OLS itself.
# PCRE2, BoringSSL, expat, zlib, brotli, udns, etc. all built statically
# from litespeedtech/third-party repository. libcap/libaio/expat devel
# packages provide build-time system headers expected by upstream build.sh.
# libxml2-devel/zlib-devel are only for rebuilding WebAdmin admin_php locally
# so the full RPM/tgz does not ship upstream's aarch64 GLIBC_2.29 binary.
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  cmake >= 3.17
BuildRequires:  make
BuildRequires:  bison
BuildRequires:  autoconf
BuildRequires:  automake
BuildRequires:  libtool
BuildRequires:  pkgconfig
BuildRequires:  binutils
BuildRequires:  which
BuildRequires:  git
BuildRequires:  wget
BuildRequires:  clang
BuildRequires:  patch
BuildRequires:  perl
BuildRequires:  golang
BuildRequires:  cargo
BuildRequires:  rust
BuildRequires:  libcap-devel
BuildRequires:  libaio-devel
BuildRequires:  expat-devel
BuildRequires:  libxml2-devel
BuildRequires:  zlib-devel
BuildRequires:  libstdc++-devel
BuildRequires:  libstdc++-static
BuildRequires:  libxcrypt-devel
BuildRequires:  systemd-rpm-macros

Provides:       openlitespeed = %{ols_version}
Conflicts:      openlitespeed

# Runtime deps — match official OLS RPM (no library deps, all static).
# All el8/el9/el10 RPMs are built on EL8 and link libcrypt.so.1; declaring the
# SONAME capability resolves to libxcrypt on EL8 and libxcrypt-compat on EL9/EL10
# (avoiding %%if 0%%{?el10}, which is always false inside an EL8 builder).
Requires:       /bin/sh
Requires:       bash
Requires:       curl
Requires:       python3
Requires:       libnsl
Requires:       openssl
Requires:       libcrypt.so.1()(64bit)

%description
OpenLiteSpeed %{ols_version} with LiteHTTPD patches applied.
All third-party libraries (BoringSSL, PCRE2, expat, zlib, brotli, etc.)
are statically compiled from source, matching the official LiteSpeed build.

Patches:
- 0001: Per-request PHPConfig, set_req_header, and ABI handshake LSIAPI extensions
- 0002: RewriteRule execution (parse/exec/free with RewriteBase support)
- 0003: readApacheConf embedded parser (in-process Apache config conversion)

%prep
%setup -q -n openlitespeed-%{ols_version}
# Copy embedded Apache config parser/writer into OLS source tree
cp %{SOURCE5} src/main/
cp %{SOURCE6} src/main/
cp %{SOURCE7} src/main/
cp %{SOURCE8} src/main/
# Apply patches with strict zero-fuzz / zero-offset enforcement
for patch_src in %{SOURCE1} %{SOURCE2} %{SOURCE3}; do
    patch_out="$(patch -p1 --fuzz=0 --no-backup-if-mismatch < "$patch_src" 2>&1)" || {
        echo "FATAL: patch failed: $patch_src" >&2
        echo "$patch_out" >&2
        exit 1
    }
    echo "$patch_out"
    if printf '%s\n' "$patch_out" | grep -Eiq 'offset|fuzz'; then
        echo "FATAL: patch had non-zero offset or fuzz: $patch_src" >&2
        exit 1
    fi
done

# Source-level guard: a strings check can prove symbols exist, but not that the
# added control flow is correct. The rewrite patch must reject null/empty text,
# enforce the size limit, block RewriteFile via depth=1000/inVhRoot=1, and then
# continue to parse valid rule text.
grep -q "HttpContext tmpCtx;" src/lsiapi/lsiapilib.cpp || \
    { echo "FATAL: rewrite patch missing parseRules context"; exit 1; }
grep -q "RewriteEngine::parseRules(p, &pHandle->rules, NULL, &tmpCtx, 1000, 1)" src/lsiapi/lsiapilib.cpp || \
    { echo "FATAL: rewrite patch missing RewriteFile depth/inVhRoot confinement"; exit 1; }
grep -q "text_len > 1024 \\* 1024" src/lsiapi/lsiapilib.cpp || \
    { echo "FATAL: rewrite patch missing parse input limit"; exit 1; }
if awk '/if \(!rules_text \|\| text_len <= 0\)/ { getline n; if (n ~ /if \(text_len > 1024 \* 1024\)/) bad = 1 } END { exit bad ? 0 : 1 }' src/lsiapi/lsiapilib.cpp; then
    echo "FATAL: rewrite patch has broken guard and would always return NULL"
    exit 1
fi

%build
# ── Build third-party static libraries (like official LiteSpeed) ──
# Uses a pinned litespeedtech/third-party cache when CI passes
# --with source_cache. Manual builds can still fall back to fetching the same
# pinned commit online.
cd ..
%if %{with source_cache}
if [ ! -d third-party ]; then
    echo "=== Extracting pinned third-party source cache ==="
    rm -rf .third-party-cache
    mkdir -p .third-party-cache
    tar --no-same-owner -xzf %{SOURCE10} -C .third-party-cache
    if [ -d .third-party-cache/third-party/script ]; then
        mv .third-party-cache/third-party third-party
    elif [ -f .third-party-cache/script/build_ols.sh ]; then
        mv .third-party-cache third-party
    else
        echo "FATAL: third-party-src.tar.gz missing script/build_ols.sh"
        exit 1
    fi
    rm -rf .third-party-cache
    cache_commit=$(git -C third-party rev-parse HEAD 2>/dev/null || true)
    [ "$cache_commit" = "%{third_party_commit}" ] || \
        { echo "FATAL: third-party cache commit mismatch: $cache_commit"; exit 1; }
fi
echo "=== Extracting pinned third-party dependency source cache ==="
rm -rf .third-party-deps-cache third-party-deps-src
mkdir -p .third-party-deps-cache
tar xzf %{SOURCE13} -C .third-party-deps-cache
if [ -f .third-party-deps-cache/third-party-deps-src/SHA256SUMS ]; then
    mv .third-party-deps-cache/third-party-deps-src third-party-deps-src
elif [ -f .third-party-deps-cache/SHA256SUMS ]; then
    mv .third-party-deps-cache third-party-deps-src
else
    echo "FATAL: third-party-deps-src.tar.gz missing SHA256SUMS"
    exit 1
fi
rm -rf .third-party-deps-cache
(
    cd third-party-deps-src
    sha256sum -c SHA256SUMS
    grep -Fxq "ModSecurity %{modsec_commit}" MANIFEST
    grep -Fxq "bindings/python %{modsec_python_commit}" MANIFEST
    grep -Fxq "others/libinjection %{modsec_libinjection_commit}" MANIFEST
    grep -Fxq "others/mbedtls %{modsec_mbedtls_commit}" MANIFEST
    grep -Fxq "others/mbedtls/framework %{modsec_mbedtls_framework_commit}" MANIFEST
    grep -Fxq "others/mbedtls/tf-psa-crypto %{modsec_tf_psa_crypto_commit}" MANIFEST
    grep -Fxq "others/mbedtls/tf-psa-crypto/framework %{modsec_mbedtls_framework_commit}" MANIFEST
    grep -Fxq "others/mbedtls/tf-psa-crypto/drivers/pqcp/mldsa-native %{modsec_mldsa_native_commit}" MANIFEST
    grep -Fxq "test/test-cases/secrules-language-tests %{modsec_secrules_tests_commit}" MANIFEST
)
export LITEHTTPD_TP_DEPS_CACHE="%{_builddir}/third-party-deps-src"
%endif
if [ ! -d third-party ]; then
    echo "=== Fetching pinned third-party source online ==="
    git init third-party
    git -C third-party remote add origin https://github.com/litespeedtech/third-party.git
    git -C third-party fetch --depth 1 origin %{third_party_commit}
    git -C third-party checkout --detach %{third_party_commit}
fi
[ -f third-party/script/build_ols.sh ] || \
    { echo "FATAL: third-party checkout missing script/build_ols.sh"; exit 1; }
mkdir -p third-party/lib64
cd third-party/script/
    # build_ols.sh has BUILD_LIBS list. The original list includes
    # "unittest-cpp" which no longer exists; upstream replaced it with
    # "bcrypt". This sed ensures compatibility with older third-party
    # snapshots that still reference unittest-cpp.
    sed -i -e "s/unittest-cpp/bcrypt/g" ./build_ols.sh
    # Shallow submodule checkouts leave several upstream build scripts on a
    # detached commit. Their unconditional "git pull" can then fail with
    # divergent-branch errors before they check out their pinned tag. Fetching
    # tags is enough for those scripts and does not mutate the checkout.
    sed -i -e 's/^[[:space:]]*git pull[[:space:]]*$/git fetch --tags --force || true/' ./build_*.sh
    # Fresh udns checkouts do not have a Makefile until configure runs.
    sed -i -e 's/^[[:space:]]*make clean[[:space:]]*$/make clean || true/' ./build_udns.sh

    cat > ./build_zlib.sh <<'BUILD_ZLIB_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

ZLIB_COMMIT="%{zlib_commit}"
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf zlib
    echo "%{zlib_sha256}  $LITEHTTPD_TP_DEPS_CACHE/zlib-${ZLIB_COMMIT}.tar.gz" | sha256sum -c -
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/zlib-${ZLIB_COMMIT}.tar.gz"
    mv "zlib-${ZLIB_COMMIT}" zlib
elif [ ! -d "zlib" ]; then
    git clone https://github.com/madler/zlib.git
    git -C zlib checkout --force "$ZLIB_COMMIT"
fi

cd zlib
CFLAGS="-fPIC -O3" ./configure --prefix="$PREFIX" --static
make install
BUILD_ZLIB_SH
    chmod +x ./build_zlib.sh

    cat > ./build_bcrypt.sh <<'BUILD_BCRYPT_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf libbcrypt
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/libbcrypt-%{libbcrypt_commit}.tar.gz"
    mv "libbcrypt-%{libbcrypt_commit}" libbcrypt
elif [ ! -d "libbcrypt" ]; then
    git clone https://github.com/litespeedtech/libbcrypt.git
fi

cd libbcrypt
make
cp bcrypt.h ../../include
cp bcrypt.a ../../lib/libbcrypt.a
BUILD_BCRYPT_SH
    chmod +x ./build_bcrypt.sh

    cat > ./build_libaio.sh <<'BUILD_LIBAIO_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

PACKAGE=libaio-0.3.113
rm -rf "$PACKAGE" libaio-libaio-0.3.113
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    cp "$LITEHTTPD_TP_DEPS_CACHE/$PACKAGE.tar.gz" "$PACKAGE.tar.gz"
else
    # pagure.io removed its archive endpoints; Debian serves the identical
    # upstream git-tag tree from a stable CDN (inner dir: libaio-0.3.113)
    wget -O "$PACKAGE.tar.gz" https://deb.debian.org/debian/pool/main/liba/libaio/libaio_0.3.113.orig.tar.gz
fi
echo "%{libaio_sha256}  $PACKAGE.tar.gz" | sha256sum -c -
tar xzf "$PACKAGE.tar.gz"
# pagure archives unpack to libaio-libaio-0.3.113, Debian orig to
# libaio-0.3.113 — accept either
if [ -d libaio-libaio-0.3.113 ]; then mv libaio-libaio-0.3.113 "$PACKAGE"; fi
rm -f "$PACKAGE.tar.gz"

cd "$PACKAGE"
make prefix="$PREFIX" install
rm -f "$PREFIX"/lib/libaio.so*
BUILD_LIBAIO_SH
    chmod +x ./build_libaio.sh

    cat > ./build_pcre.sh <<'BUILD_PCRE_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

PACKAGE=pcre-8.45
rm -rf "$PACKAGE"
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    cp "$LITEHTTPD_TP_DEPS_CACHE/$PACKAGE.tar.gz" "$PACKAGE.tar.gz"
else
    wget "https://ftp.exim.org/pub/pcre/$PACKAGE.tar.gz"
fi
echo "%{pcre_sha256}  $PACKAGE.tar.gz" | sha256sum -c -
tar xzf "$PACKAGE.tar.gz"
rm -f "$PACKAGE.tar.gz"

cd "$PACKAGE"
./configure --prefix="$PREFIX" --enable-jit --enable-unicode-properties --enable-utf --with-pic --with-match-limit=100000 --enable-shared=no
make install
BUILD_PCRE_SH
    chmod +x ./build_pcre.sh

    cat > ./build_pcre2.sh <<'BUILD_PCRE2_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

PACKAGE=pcre2-%{pcre2_version}
rm -rf "$PACKAGE"
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    cp "$LITEHTTPD_TP_DEPS_CACHE/$PACKAGE.tar.gz" "$PACKAGE.tar.gz"
else
    wget "https://github.com/PCRE2Project/pcre2/releases/download/$PACKAGE/$PACKAGE.tar.gz"
fi
echo "%{pcre2_sha256}  $PACKAGE.tar.gz" | sha256sum -c -
tar xzf "$PACKAGE.tar.gz"
rm -f "$PACKAGE.tar.gz"

cd "$PACKAGE"
./configure --prefix="$PREFIX" --enable-jit --enable-pcre2-8 --enable-unicode --with-pic --with-match-limit=100000 --enable-shared=no --enable-static
make install
BUILD_PCRE2_SH
    chmod +x ./build_pcre2.sh

    cat > ./build_psol.sh <<'BUILD_PSOL_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

PSOL_VER=1.11.33.4
TARGET="$PSOL_VER.tar.gz"

if [ ! -f "psol-$PSOL_VER/include/out/Release/obj/gen/net/instaweb/public/version.h" ]; then
    rm -rf psol "psol-$PSOL_VER" "../psol-$PSOL_VER"
    if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
        cp "$LITEHTTPD_TP_DEPS_CACHE/$TARGET" "$TARGET"
    else
        curl -fsSLO "https://dl.google.com/dl/page-speed/psol/$TARGET"
    fi
    echo "%{psol_sha256}  $TARGET" | sha256sum -c -
    tar -xzf "$TARGET"
    mv psol "psol-$PSOL_VER"
    cd ..
    ln -sf "src/psol-$PSOL_VER" "psol-$PSOL_VER"

    cat <<'EOF' > "psol-$PSOL_VER/include/pagespeed/kernel/base/scoped_ptr.h"
/**
* Due the compiling issue, this file was updated from the original file.
*/
#ifndef PAGESPEED_KERNEL_BASE_SCOPED_PTR_H_
#define PAGESPEED_KERNEL_BASE_SCOPED_PTR_H_
#include "base/memory/scoped_ptr.h"

namespace net_instaweb {
template<typename T> class scoped_array : public scoped_ptr<T[]> {
public:
    scoped_array() : scoped_ptr<T[]>() {}
    explicit scoped_array(T* t) : scoped_ptr<T[]>(t) {}
};
}
#endif
EOF
fi
BUILD_PSOL_SH
    chmod +x ./build_psol.sh

    cat > ./build_libxml2.sh <<'BUILD_LIBXML2_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

VERSION=%{libxml2_version}
if [ ! -e "libxml2-$VERSION" ]; then
    if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
        cp "$LITEHTTPD_TP_DEPS_CACHE/libxml2-$VERSION.tar.xz" .
    else
        wget "https://download.gnome.org/sources/libxml2/${VERSION%.*}/libxml2-$VERSION.tar.xz"
    fi
    echo "%{libxml2_sha256}  libxml2-$VERSION.tar.xz" | sha256sum -c -
    tar xJf "libxml2-$VERSION.tar.xz"
    ln -sf "libxml2-$VERSION" libxml2
fi
cd libxml2

CPPFLAGS="-fPIC ${CPPFLAGS:-}" ./configure --prefix="$PREFIX" --with-python=no --disable-shared --with-lzma=no --with-zlib="$PREFIX"
make
if [ ! -f ./.libs/libxml2.a ]; then
    echo "FATAL: libxml2.a not built"
    exit 1
fi
make install
rm -f "$PREFIX"/lib/libxml2.so* "$PREFIX"/lib/libz.so*
BUILD_LIBXML2_SH
    chmod +x ./build_libxml2.sh

    cat > ./build_yajl.sh <<'BUILD_YAJL_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

rm -rf yajl-2.1.0
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    cp "$LITEHTTPD_TP_DEPS_CACHE/yajl-2.1.0.tar.gz" .
else
    wget https://github.com/lloyd/yajl/archive/refs/tags/2.1.0.tar.gz -O yajl-2.1.0.tar.gz
fi
echo "%{yajl_sha256}  yajl-2.1.0.tar.gz" | sha256sum -c -
tar -xzf yajl-2.1.0.tar.gz
cd yajl-2.1.0
./configure -p "$PREFIX"

cd build
cmake -DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_C_FLAGS="-fPIC" ..
make install
cd ../../..
cp patches/libtool/libyajl.la lib/libyajl.la
echo "libdir='$PREFIX/lib'" >> lib/libyajl.la
mv lib/libyajl_s.a lib/libyajl.a
rm -f lib/libyajl.so*
BUILD_YAJL_SH
    chmod +x ./build_yajl.sh

    cat > ./build_expat.sh <<'BUILD_EXPAT_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

if [ ! -d libexpat ]; then
    git clone https://github.com/libexpat/libexpat.git
fi
cd libexpat
if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    git fetch --tags --force || true
    git checkout %{expat_tag}
else
    expat_head="$(git rev-parse HEAD)"
    [ "$expat_head" = "%{expat_commit}" ] || { echo "FATAL: libexpat submodule commit mismatch: $expat_head (expected %{expat_commit})" >&2; exit 1; }
fi
cd expat

rm -rf build
mkdir build
cd build
cmake -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DEXPAT_SHARED_LIBS=OFF \
    -DEXPAT_BUILD_DOCS=OFF \
    -DEXPAT_BUILD_EXAMPLES=OFF \
    -DEXPAT_BUILD_TESTS=OFF \
    -DEXPAT_BUILD_TOOLS=OFF \
    ..
cmake --build . --target install -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}"
BUILD_EXPAT_SH
    chmod +x ./build_expat.sh

    cat > ./build_ip2loc.sh <<'BUILD_IP2LOC_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
cd src/ip2loc

if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    git reset --hard
    git fetch --tags --force || true
    git checkout %{ip2loc_tag}
else
    ip2loc_head="$(git rev-parse HEAD)"
    [ "$ip2loc_head" = "%{ip2loc_commit}" ] || { echo "FATAL: ip2loc submodule commit mismatch: $ip2loc_head (expected %{ip2loc_commit})" >&2; exit 1; }
fi

autoreconf -i -v --force
./configure --prefix="$PREFIX" --disable-shared
make install
BUILD_IP2LOC_SH
    chmod +x ./build_ip2loc.sh

    cat > ./build_libmaxminddb.sh <<'BUILD_LIBMAXMINDDB_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
cd src/libmaxminddb

if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    git reset --hard
    git fetch --tags --force || true
    git checkout %{maxminddb_tag}
else
    mmdb_head="$(git rev-parse HEAD)"
    [ "$mmdb_head" = "%{maxminddb_commit}" ] || { echo "FATAL: libmaxminddb submodule commit mismatch: $mmdb_head (expected %{maxminddb_commit})" >&2; exit 1; }
fi

./bootstrap
CPPFLAGS="-I../include" ./configure --disable-tests --prefix="$PREFIX" --disable-shared --disable-binaries
make install
cp src/libmaxminddb.la "$PREFIX/lib"
cp include/maxminddb_config.h "$PREFIX/include"
BUILD_LIBMAXMINDDB_SH
    chmod +x ./build_libmaxminddb.sh

    cat > ./build_lmdb.sh <<'BUILD_LMDB_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

REMOTE_URL='https://github.com/LMDB/lmdb.git'
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf lmdb
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/lmdb-%{lmdb_commit}.tar.gz"
    mv "lmdb-%{lmdb_commit}" lmdb
else
    if [ -d "lmdb" ]; then
        CUR_REMOTE=$(git config --file=./lmdb/.git/config --get remote.origin.url)
        if [ "${REMOTE_URL}" != "${CUR_REMOTE}" ]; then
            rm -rf ./lmdb
        fi
    fi
    if [ ! -d "lmdb" ]; then
        git clone --depth 1 --branch mdb.master "$REMOTE_URL" lmdb
    fi
    cd lmdb
    git checkout --force mdb.master
    git fetch --tags --force || true
    cd ..
fi

cd lmdb/libraries/liblmdb/
XCFLAGS=-fPIC make
if [ ! -f liblmdb.a ]; then
    echo "FATAL: liblmdb.a not built"
    exit 1
fi
cp *.h ../../../../include
cp *.a ../../../../lib
cd ../../../../
cp patches/libtool/liblmdb.la lib/liblmdb.la
echo "libdir='$PREFIX/lib'" >> lib/liblmdb.la
BUILD_LMDB_SH
    chmod +x ./build_lmdb.sh

    # Upstream build_curl.sh clones the full curl repository and then checks
    # out the curl-7_88_1 tag. Fetch only that tag so release builds do not
    # depend on a large mutable history download.
    cat > ./build_curl.sh <<'BUILD_CURL_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd "$PREFIX/src"

CURL_TAG=curl-7_88_1
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf curl
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/curl-$CURL_TAG.tar.gz"
    mv "curl-$CURL_TAG" curl
elif [ ! -d curl/.git ]; then
    rm -rf curl
    clone_rc=0
    git clone --depth 1 --branch "$CURL_TAG" https://github.com/curl/curl.git curl ||
        clone_rc=$?
    if [ "$clone_rc" -ne 0 ]; then
        rm -rf curl
        mkdir curl
        git -C curl init
        git -C curl remote add origin https://github.com/curl/curl.git
        git -C curl fetch --depth 1 origin "refs/tags/$CURL_TAG"
        git -C curl checkout --detach FETCH_HEAD
    fi
fi

cd curl
if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    git remote remove origin 2>/dev/null || true
    git remote add origin https://github.com/curl/curl.git
    git fetch --depth 1 origin "refs/tags/$CURL_TAG" || true
    git checkout --force "$CURL_TAG" || git checkout --detach FETCH_HEAD
    git reset --hard
fi

./buildconf
# boringssl 8b43ff0's libssl.a needs the C++ runtime (std::terminate,
# __cxa_*); its configure probes are pure-C and fail without -lstdc++
CFLAGS="-fPIC" LIBS="-lpthread -lstdc++" ./configure --prefix="$PREFIX" --with-ssl="$PREFIX" --with-brotli=no --enable-shared=no --enable-ldap=no --without-nghttp2 --without-nghttp3
make -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}"
make install
BUILD_CURL_SH
    chmod +x ./build_curl.sh

    # Upstream build_libmodsec.sh performs a full clone and then checks out the
    # v%{modsec_version} tag. On slow CI networks this can hang for a long time before the
    # useful checkout even starts. Fetch the exact tag shallowly and keep the
    # same configure flags.
    cat > ./build_libmodsec.sh <<'BUILD_LIBMODSEC_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src"
cd src

if [ ! -d yajl-2.1.0 ]; then
    ../script/build_yajl.sh
    cd src
fi

if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf ModSecurity
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/modsecurity-v%{modsec_version}-recursive.tar.gz"
elif [ ! -d ModSecurity/.git ]; then
    rm -rf ModSecurity
    clone_rc=0
    git clone --depth 1 --branch v%{modsec_version} https://github.com/owasp-modsecurity/ModSecurity ModSecurity ||
        clone_rc=$?
    if [ "$clone_rc" -ne 0 ]; then
        rm -rf ModSecurity
        mkdir ModSecurity
        git -C ModSecurity init
        git -C ModSecurity remote add origin https://github.com/owasp-modsecurity/ModSecurity
        git -C ModSecurity fetch --depth 1 origin refs/tags/v%{modsec_version}
        git -C ModSecurity checkout --detach FETCH_HEAD
    fi
fi

cd ModSecurity
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    grep -Fxq "ModSecurity %{modsec_commit}" .litehttpd-source-manifest
    grep -Fxq "bindings/python %{modsec_python_commit}" .litehttpd-source-manifest
    grep -Fxq "others/libinjection %{modsec_libinjection_commit}" .litehttpd-source-manifest
    grep -Fxq "others/mbedtls %{modsec_mbedtls_commit}" .litehttpd-source-manifest
    grep -Fxq "others/mbedtls/framework %{modsec_mbedtls_framework_commit}" .litehttpd-source-manifest
    grep -Fxq "others/mbedtls/tf-psa-crypto %{modsec_tf_psa_crypto_commit}" .litehttpd-source-manifest
    grep -Fxq "others/mbedtls/tf-psa-crypto/framework %{modsec_mbedtls_framework_commit}" .litehttpd-source-manifest
    grep -Fxq "others/mbedtls/tf-psa-crypto/drivers/pqcp/mldsa-native %{modsec_mldsa_native_commit}" .litehttpd-source-manifest
    grep -Fxq "test/test-cases/secrules-language-tests %{modsec_secrules_tests_commit}" .litehttpd-source-manifest
else
    git reset --hard
    git fetch --depth 1 origin refs/tags/v%{modsec_version} || true
    git checkout --force v%{modsec_version} || git checkout --detach FETCH_HEAD
fi

export PATH=/home/build/tools/bin/:$PATH
sh build.sh
if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf others/mbedtls
    git submodule update --init --recursive --depth 1 --jobs 1 ||
        git submodule update --init --recursive --jobs 1
fi
CPPFLAGS="-fPIC ${CPPFLAGS:-}" ./configure --with-yajl=$PREFIX --with-maxmind=$PREFIX --disable-shared --enable-static --with-pcre2=$PREFIX --with-curl=$PREFIX --with-libxml=$PREFIX --with-lmdb=$PREFIX --with-lua=$PREFIX --disable-examples
# OLS only needs ModSecurity's bundled helper libraries, headers, and the
# static library. Building the top-level default target also compiles docs,
# rules-check, benchmark, unit, and regression binaries that are never
# packaged or used by the runtime image.
make -C others -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}"
make -C src -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}"

cp -r headers/modsecurity ../../include/
cp src/.libs/libmodsecurity.a ../../lib/
BUILD_LIBMODSEC_SH
    chmod +x ./build_libmodsec.sh

    # Upstream build_bssl.sh clones the entire BoringSSL history and then
    # checks out a pinned commit. That is slow and brittle in CI, especially
    # on aarch64/QEMU legs. Keep the same pinned commit and build steps, but
    # fetch only the required object graph.
    cat > ./build_bssl.sh <<'BUILD_BSSL_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src" "$PREFIX/lib" "$PREFIX/include"
cd "$PREFIX/src"

# boringssl rev pinned by litespeedtech/third-party %{third_party_commit} (their
# build_bssl.sh still anchors 8b43ff0; bssl_lstls.patch is coupled to it)
BSSL_COMMIT=%{boringssl_commit}
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    rm -rf boringssl
    tar xzf "$LITEHTTPD_TP_DEPS_CACHE/boringssl-$BSSL_COMMIT.tar.gz"
    mv "boringssl-$BSSL_COMMIT" boringssl
elif [ ! -d "boringssl/.git" ]; then
    rm -rf boringssl
    mkdir boringssl
    git -C boringssl init
fi

cd boringssl
if [ -z "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    git remote remove origin 2>/dev/null || true
    git remote add origin https://github.com/google/boringssl.git
    git fetch --depth 1 origin "$BSSL_COMMIT"
    git checkout --force FETCH_HEAD
    git reset --hard "$BSSL_COMMIT"
fi

rm -rf build

patch -p1 < ../../patches/boringssl/bssl_lstls.patch
# bssl_inttypes.patch (test/tool files only) no longer applies on
# 8b43ff0 — upstream fixed the includes; we build crypto/ssl/decrepit
# only, so it is not needed.
sed -i -e "s/-Werror//" CMakeLists.txt

mkdir build
cd build
if [ "$(uname -m)" = "aarch64" ]; then
    cmake ../ -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS="-fPIC" -DCMAKE_CXX_FLAGS="-fPIC" -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++
else
    cmake ../ -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS="-fPIC" -DCMAKE_CXX_FLAGS="-fPIC"
fi
cmake --build . --target crypto -j"${LITEHTTPD_BUILD_JOBS:-4}"
cmake --build . --target ssl -j"${LITEHTTPD_BUILD_JOBS:-4}"
cmake --build . --target decrepit -j"${LITEHTTPD_BUILD_JOBS:-4}"

# This loop runs INSIDE build/. 8b43ff0 links the libs into the build
# root (libcrypto.a ...); older revs put them under build/<target>/
for t in crypto ssl decrepit; do
    if [ -f "lib$t.a" ]; then
        cp "lib$t.a" ../../../lib
    elif [ -f "$t/lib$t.a" ]; then
        cp "$t/lib$t.a" ../../../lib
    else
        echo "FATAL: boringssl lib$t.a not found in build/" >&2
        exit 1
    fi
done

cd ..
cp -r include/openssl ../../include/
BUILD_BSSL_SH
    chmod +x ./build_bssl.sh

    # Build static libzstd.a from pinned zstd %{zstd_version} source (Decision 2A / Z1)
    # so OLS %{ols_version} ships Accept-Encoding: zstd with zero dynamic libzstd.so dependency.
    # Uses classic out-of-source cmake + make (compatible with CMake 3.10+ / EL8 cmake).
    cat > ./build_zstd.sh <<'BUILD_ZSTD_SH'
#!/bin/sh
set -eu

cd "$(dirname "$0")"
cd ..
PREFIX="$(pwd)"
mkdir -p "$PREFIX/src" "$PREFIX/lib" "$PREFIX/include"
cd "$PREFIX/src"

VER="%{zstd_version}"
ARCHIVE="zstd-${VER}.tar.gz"
if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    cp -f "$LITEHTTPD_TP_DEPS_CACHE/$ARCHIVE" "$ARCHIVE"
elif [ ! -s "$ARCHIVE" ]; then
    wget -q -O "$ARCHIVE" "https://github.com/facebook/zstd/releases/download/v${VER}/${ARCHIVE}"
fi
echo "%{zstd_sha256}  ${ARCHIVE}" | sha256sum -c -

rm -rf "zstd-${VER}" zstd
tar xzf "$ARCHIVE"
ln -s "zstd-${VER}" zstd
cd "zstd-${VER}"

cmake --version
rm -rf build-static
mkdir -p build-static
cd build-static
cmake ../build/cmake \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_BUILD_TYPE=Release \
    -DZSTD_BUILD_SHARED=OFF \
    -DZSTD_BUILD_STATIC=ON \
    -DZSTD_BUILD_PROGRAMS=OFF \
    -DZSTD_BUILD_TESTS=OFF \
    -DZSTD_LEGACY_SUPPORT=OFF \
    -DZSTD_MULTITHREAD_SUPPORT=ON
make -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}"
make install

[ -s "$PREFIX/lib/libzstd.a" ] || { echo "FATAL: static libzstd.a missing at $PREFIX/lib/libzstd.a" >&2; exit 1; }
[ -s "$PREFIX/include/zstd.h" ] || { echo "FATAL: zstd.h missing at $PREFIX/include/zstd.h" >&2; exit 1; }
if find "$PREFIX/lib" "$PREFIX/lib64" -maxdepth 1 -name 'libzstd.so*' 2>/dev/null | grep -q .; then
    echo "FATAL: unexpected shared libzstd.so* installed in third-party prefix" >&2
    exit 1
fi
BUILD_ZSTD_SH
    chmod +x ./build_zstd.sh

    BUILD_LIBS_LINE=$(grep '^BUILD_LIBS=' ./build_ols.sh)
    [ -n "$BUILD_LIBS_LINE" ] || { echo "FATAL: BUILD_LIBS= not found in third-party/script/build_ols.sh"; exit 1; }
    case "$BUILD_LIBS_LINE" in
        *zstd*) ;;
        *) BUILD_LIBS_LINE=$(printf '%s\n' "$BUILD_LIBS_LINE" | sed 's/"$/ zstd"/') ;;
    esac
    cat > ./build_ols.sh <<'BUILD_OLS_SH'
#!/bin/sh
set -eu
BUILD_LIBS=""

cd "$(dirname "$0")"
cd ..

mkdir -p lib64
export GIT_TERMINAL_PROMPT=0
export GIT_HTTP_LOW_SPEED_LIMIT="${GIT_HTTP_LOW_SPEED_LIMIT:-32768}"
export GIT_HTTP_LOW_SPEED_TIME="${GIT_HTTP_LOW_SPEED_TIME:-120}"

retry_cmd()
{
    label="$1"
    shift
    rc=0
    for attempt in 1 2 3
    do
        if "$@"; then
            return 0
        else
            rc=$?
        fi
        echo "WARN: ${label} failed (attempt ${attempt}/3, rc=${rc})" >&2
        sleep $((attempt * 10))
    done
    return "$rc"
}

if [ -n "${LITEHTTPD_TP_DEPS_CACHE:-}" ]; then
    for repo in src/brotli src/libexpat src/ip2loc src/libmaxminddb src/luajit src/udns
    do
        [ -d "$repo" ] || { echo "FATAL: source-cache third-party submodule missing: $repo"; exit 1; }
    done
else
    retry_cmd "third-party submodule update" git submodule update --init --depth 1 --recommend-shallow --jobs 1
    for repo in src/libexpat src/libinjection src/ip2loc src/libmaxminddb
    do
        if [ -d "$repo" ]; then
            git -C "$repo" fetch --tags --force || true
        fi
    done
fi
cd script

for BUILD_LIB in $BUILD_LIBS
do
    retry_cmd "build_${BUILD_LIB}" sh -e "./build_${BUILD_LIB}.sh"
done
BUILD_OLS_SH
    sed -i "s|^BUILD_LIBS=.*|$BUILD_LIBS_LINE|" ./build_ols.sh
    grep -q 'zstd' ./build_ols.sh || { echo "FATAL: zstd not injected into third-party BUILD_LIBS"; exit 1; }
    chmod +x ./build_ols.sh
    git config --global http.version HTTP/1.1 || true
    git config --global http.lowSpeedLimit 32768 || true
    git config --global http.lowSpeedTime 120 || true
    ./build_ols.sh
    cd ../..
cd openlitespeed-%{ols_version}

# ── Patch build.sh for rpmbuild compatibility ──

# 1. Skip preparelibquic: lsquic submodule already populated in tarball
sed -i 's/^\s*preparelibquic\s*$/# preparelibquic (skipped for rpmbuild)/' build.sh

# 2. Skip lsrecaptcha Go build (Go 1.21+ dropped legacy GOPATH mode)
sed -i '/cd src\/modules\/lsrecaptcha/,/cd \.\.\/.\.\/\.\.\//s/^/#/' build.sh
grep -q '^#.*lsrecaptcha' build.sh || { echo "FATAL: lsrecaptcha skip sed failed"; exit 1; }

# 3. Skip third-party clone in build.sh (already built above)
sed -i '/! -d third-party/,/^fi$/s/^/#/' build.sh
grep -q '^#.*third-party' build.sh || { echo "FATAL: third-party skip sed failed"; exit 1; }

# 4. Skip build.sh package installation. RPM BuildRequires and the builder
# image own dependency installation; letting upstream run dnf/yum here makes
# release builds network-mutable and can hang inside rpmbuild.
sed -i 's/^\([[:space:]]*\)prepareLinux[[:space:]]*$/\1echo "prepareLinux skipped for rpmbuild (BuildRequires already installed)"/' build.sh
grep -q 'prepareLinux skipped for rpmbuild' build.sh || { echo "FATAL: prepareLinux skip sed failed"; exit 1; }

# 5. Disable cmake GIT_SUBMODULE (tarball is not a git repo) and hard-pin
# static zstd %{zstd_version} from third-party so FindZstd.cmake never falls back to host libs.
MOD_LUA_HITS=$(grep -c -- '-DMOD_LUA=\$MOD_LUA' build.sh || true)
[ "$MOD_LUA_HITS" -eq 1 ] || { echo "FATAL: expected exactly 1 -DMOD_LUA=\$MOD_LUA line in build.sh, got $MOD_LUA_HITS"; exit 1; }
sed -i 's|-DMOD_LUA=\$MOD_LUA|-DMOD_LUA=$MOD_LUA -DGIT_SUBMODULE=OFF -DWITH_ZSTD=ON -DZSTD_INCLUDE_DIR=%{_builddir}/third-party/include -DZSTD_LIBRARY=%{_builddir}/third-party/lib/libzstd.a|' build.sh
ZSTD_FLAG_HITS=$(grep -c -- '-DWITH_ZSTD=ON' build.sh || true)
[ "$ZSTD_FLAG_HITS" -eq 1 ] || { echo "FATAL: expected exactly 1 -DWITH_ZSTD=ON line in build.sh, got $ZSTD_FLAG_HITS"; exit 1; }

BUILD_LOG=%{_builddir}/openlitespeed-build.log
build_sh_rc=0
bash build.sh > "$BUILD_LOG" 2>&1 || build_sh_rc=$?
if [ "$build_sh_rc" -ne 0 ]; then
    echo "WARN: build.sh exited with rc=$build_sh_rc"
    tail -80 "$BUILD_LOG"
    if [ ! -e dist/bin/openlitespeed ] && [ ! -e build/src/openlitespeed ]; then
        echo "FATAL: build.sh failed before producing the OpenLiteSpeed binary"
        exit "$build_sh_rc"
    fi
fi

# build.sh can report failure due to optional modules (pagespeed, lsrecaptcha)
# after the core binary is built. If not in dist/bin/, try direct make.
if [ ! -e dist/bin/openlitespeed ]; then
    echo "=== build.sh did not produce dist/bin/openlitespeed; build log tail ==="
    tail -120 "$BUILD_LOG"
    echo "build.sh did not produce binary, running make directly..."
    MAKE_LOG=%{_builddir}/openlitespeed-make-openlitespeed.log
    make_rc=0
    make -C build -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}" openlitespeed mod_security > "$MAKE_LOG" 2>&1 || make_rc=$?
    if [ "$make_rc" -ne 0 ]; then
        echo "WARN: make openlitespeed/mod_security exited with rc=$make_rc"
        tail -120 "$MAKE_LOG"
    fi
    mkdir -p dist/bin dist/modules
    cp build/src/openlitespeed dist/bin/ 2>/dev/null || true
    # Copy any .so modules that were successfully built
    find build/src/modules -name "*.so" -exec cp {} dist/modules/ \; 2>/dev/null || true
fi
[ -e dist/bin/openlitespeed ] || { echo "FATAL: OpenLiteSpeed binary was not produced"; exit 1; }
[ -s dist/modules/mod_security.so ] || { echo "FATAL: dist/modules/mod_security.so was not produced (check libstdc++-static / libmodsecurity build)"; tail -120 "$BUILD_LOG"; exit 1; }
if [ "$(uname -m)" = "x86_64" ] && [ ! -s dist/modules/mod_lua.so ]; then
    echo "FATAL: dist/modules/mod_lua.so was not produced on x86_64"
    tail -120 "$BUILD_LOG"
    exit 1
fi

# Verify patches survived the build (CRITICAL: build.sh/install.sh can overwrite)
echo "=== Verifying patches in compiled binary ==="
PATCH_CHECK=$(strings dist/bin/openlitespeed | grep -c "set_php_config_value")
echo "set_php_config_value: $PATCH_CHECK occurrences"
if [ "$PATCH_CHECK" -lt 1 ]; then
    echo "WARNING: Patch 0001 (PHPConfig) not found in binary!"
    echo "Attempting to rebuild from cmake..."
    MAKE_LOG=%{_builddir}/openlitespeed-make-patch-rebuild.log
    make -C build -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}" openlitespeed > "$MAKE_LOG" 2>&1 || \
        { echo "FATAL: patch rebuild make failed"; tail -120 "$MAKE_LOG"; exit 1; }
    cp build/src/openlitespeed dist/bin/openlitespeed
    PATCH_CHECK=$(strings dist/bin/openlitespeed | grep -c "set_php_config_value")
    echo "After rebuild: set_php_config_value: $PATCH_CHECK"
    [ "$PATCH_CHECK" -lt 1 ] && echo "FATAL: Patches still missing!" && exit 1
fi

# Mandatory static Zstd gate (runs unconditionally even after build.sh fallback)
echo "=== Verifying static Zstd %{zstd_version} linkage ==="
[ -f build/CMakeCache.txt ] || { echo "FATAL: build/CMakeCache.txt missing"; exit 1; }
grep -Eq '^WITH_ZSTD:(STRING|UNINITIALIZED)=ON$' build/CMakeCache.txt || \
    { echo "FATAL: CMakeCache WITH_ZSTD is not ON"; grep -i zstd build/CMakeCache.txt || true; exit 1; }
grep -Fxq "ZSTD_INCLUDE_DIR:PATH=%{_builddir}/third-party/include" build/CMakeCache.txt || \
    { echo "FATAL: CMakeCache ZSTD_INCLUDE_DIR did not select pinned third-party include"; grep -i zstd build/CMakeCache.txt || true; exit 1; }
grep -Fxq "ZSTD_LIBRARY:FILEPATH=%{_builddir}/third-party/lib/libzstd.a" build/CMakeCache.txt || \
    { echo "FATAL: CMakeCache ZSTD_LIBRARY did not select pinned static libzstd.a"; grep -i zstd build/CMakeCache.txt || true; exit 1; }
strings dist/bin/openlitespeed | grep -q "zstdCompressLevel" || \
    { echo "FATAL: USE_ZSTD (zstdCompressLevel) missing from openlitespeed binary"; exit 1; }
if ! nm -n dist/bin/openlitespeed 2>/dev/null | grep -q 'ZSTD_compressStream2'; then
    strings dist/bin/openlitespeed | grep -q 'ZSTD_compressStream2' || \
        echo "WARN: ZSTD_compressStream2 symbol not visible (stripped), zstdCompressLevel + CMakeCache verified"
fi
NEEDED_OUT="$(readelf -d dist/bin/openlitespeed)"
if printf "%s\n" "$NEEDED_OUT" | grep -F "(NEEDED)" | grep -iq "libzstd"; then
    echo "FATAL: openlitespeed dynamically links libzstd instead of static libzstd.a!"
    printf "%s\n" "$NEEDED_OUT" | grep -F "(NEEDED)"
    exit 1
fi
echo "OK: static Zstd verified (CMakeCache + USE_ZSTD + zero DT_NEEDED libzstd)"

# Mandatory BoringSSL PQC X25519MLKEM768 hybrid key-exchange gate
PQC_STRINGS="$(mktemp)"
strings dist/bin/openlitespeed > "$PQC_STRINGS"
grep -Fq "X25519MLKEM768" "$PQC_STRINGS" || {
    rm -f "$PQC_STRINGS"
    echo "FATAL: BoringSSL PQC X25519MLKEM768 support missing from openlitespeed binary!"
    exit 1
}
rm -f "$PQC_STRINGS"
echo "OK: BoringSSL PQC X25519MLKEM768 verified in compiled binary"

# Save patched binary to build dir (not /tmp, avoids race on shared hosts)
SAVE_DIR=%{_builddir}/litehttpd-artifacts
mkdir -p $SAVE_DIR
cp dist/bin/openlitespeed $SAVE_DIR/openlitespeed-patched
echo "=== Saved patched binary ==="

# ── Build litehttpd_htaccess.so module in same EL8 environment ──
# Source9 is a tarball of the litehttpd repo (created by CI, no git clone needed)
echo "=== Building litehttpd module ==="
cd %{_builddir}
tar xzf %{SOURCE9} -C . 2>/dev/null || true
[ -d litehttpd-module/src ] || { echo "FATAL: litehttpd-module-src.tar.gz missing or invalid"; exit 1; }
cd litehttpd-module
# Build the network-facing module with exploit-mitigation flags. CMakeLists.txt
# already applies stack protector / FORTIFY / RELRO; passing %optflags here adds
# the distro's hardening on top (this spec disables brp-* post-processing, so
# nothing reintroduces these flags otherwise).
MODULE_CONFIG_LOG=%{_builddir}/litehttpd-module-configure.log
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
      -DPCRE2_ROOT="%{_builddir}/third-party" \
      -DCMAKE_C_FLAGS="%{optflags} -DNDEBUG" > "$MODULE_CONFIG_LOG" 2>&1 || \
    { echo "FATAL: Module configure failed"; tail -120 "$MODULE_CONFIG_LOG"; exit 1; }
tail -3 "$MODULE_CONFIG_LOG"
MODULE_BUILD_LOG=%{_builddir}/litehttpd-module-build.log
cmake --build build --target litehttpd_htaccess litehttpd-confconv litehttpd-explain -j"${LITEHTTPD_BUILD_JOBS:-$(nproc)}" > "$MODULE_BUILD_LOG" 2>&1 || \
    { echo "FATAL: Module build failed"; tail -120 "$MODULE_BUILD_LOG"; exit 1; }
tail -3 "$MODULE_BUILD_LOG"
[ -f build/litehttpd_htaccess.so ] || { echo "FATAL: Module build failed!"; exit 1; }
[ -x build/litehttpd-confconv ] || { echo "FATAL: litehttpd-confconv build failed!"; exit 1; }
[ -x build/litehttpd-explain ] || { echo "FATAL: litehttpd-explain build failed!"; exit 1; }

# Build pure-std Rust operational CLIs (zero external crates -> --offline safe)
cargo build --release --offline --manifest-path rust/Cargo.toml -p litehttpd-audit -p litehttpd-policy
cargo build --release --offline --manifest-path firewalld/Cargo.toml
[ -x rust/target/release/litehttpd-audit ] || { echo "FATAL: litehttpd-audit build failed!"; exit 1; }
[ -x rust/target/release/litehttpd-policy ] || { echo "FATAL: litehttpd-policy build failed!"; exit 1; }
[ -x firewalld/target/release/litehttpd-firewalld ] || { echo "FATAL: litehttpd-firewalld build failed!"; exit 1; }

strip build/litehttpd_htaccess.so build/litehttpd-confconv build/litehttpd-explain \
    rust/target/release/litehttpd-audit rust/target/release/litehttpd-policy \
    firewalld/target/release/litehttpd-firewalld
cp build/litehttpd_htaccess.so $SAVE_DIR/litehttpd_htaccess.so
cp build/litehttpd-confconv $SAVE_DIR/litehttpd-confconv
cp build/litehttpd-explain $SAVE_DIR/litehttpd-explain
cp rust/target/release/litehttpd-audit $SAVE_DIR/litehttpd-audit
cp rust/target/release/litehttpd-policy $SAVE_DIR/litehttpd-policy
cp tools/update-verified-bots.sh $SAVE_DIR/litehttpd-update-verified-bots
cp firewalld/target/release/litehttpd-firewalld $SAVE_DIR/litehttpd-firewalld
cp firewalld/litehttpd-firewalld.service $SAVE_DIR/litehttpd-firewalld.service

# Verify litehttpd_htaccess.so and litehttpd-explain carry zero unexpected DT_NEEDED libraries
for art in $SAVE_DIR/litehttpd_htaccess.so $SAVE_DIR/litehttpd-explain; do
    MOD_NEEDED="$(readelf -d "$art" | grep -F '(NEEDED)' || true)"
    printf '=== DT_NEEDED %s ===\n%s\n' "$(basename "$art")" "$MOD_NEEDED"
    if printf '%s\n' "$MOD_NEEDED" | grep -Ev 'lib(pcre2-8|crypt|gcc_s|c|pthread|dl|m|rt)\.so|ld-linux'; then
        echo "FATAL: unexpected DT_NEEDED library in $(basename "$art")" >&2
        exit 1
    fi
done
# Verify litehttpd_htaccess.so does not re-export static PCRE2 symbols (PCRE2 10.50 contract)
command -v nm >/dev/null 2>&1 || { echo "FATAL: nm (binutils) required to verify zero PCRE2 symbol re-exports" >&2; exit 1; }
if nm -D --defined-only "$SAVE_DIR/litehttpd_htaccess.so" | grep -Eq '[[:space:]]pcre2_'; then
    echo "FATAL: litehttpd_htaccess.so unexpectedly re-exports static PCRE2 symbols!" >&2
    nm -D --defined-only "$SAVE_DIR/litehttpd_htaccess.so" | grep -E '[[:space:]]pcre2_' | head -n 20 >&2
    exit 1
fi
# Verify EL8 glibc 2.28 ceiling on all compiled LiteHTTPD binaries/libs
for bin in $SAVE_DIR/litehttpd_htaccess.so $SAVE_DIR/litehttpd-confconv \
           $SAVE_DIR/litehttpd-explain $SAVE_DIR/litehttpd-audit \
           $SAVE_DIR/litehttpd-policy $SAVE_DIR/litehttpd-firewalld; do
    if readelf -V "$bin" 2>/dev/null | grep -Eq 'GLIBC_2\.(29|[3-9][0-9])'; then
        echo "FATAL: $(basename "$bin") requires GLIBC newer than EL8 provides" >&2
        readelf -V "$bin" | grep -o 'GLIBC_[0-9]\+\.[0-9]\+' | sort -uV >&2
        exit 1
    fi
done
echo "=== Module .so & Rust CLIs built: $(ls -lh $SAVE_DIR/litehttpd_htaccess.so | awk '{print $5}') ==="

%install
sed -i "s#SERVERROOT=%{install_dir}#SERVERROOT=%{buildroot}%{install_dir}#" ols.conf
sed -i -e 's:USE_LSPHP7=yes:USE_LSPHP7=no:g' install.sh

%if %{with source_cache}
# Seed the WebAdmin PHP build with pinned archives. The upstream build script
# already reuses a saved PHP archive; below we also patch it to keep the saved
# LSAPI archive instead of deleting and re-downloading it.
PHP_BUILD_CACHE=%{buildroot}%{install_dir}/phpbuild
mkdir -p "$PHP_BUILD_CACHE"
cp -f %{SOURCE11} "$PHP_BUILD_CACHE/php-%{php_version}.tar.gz"
cp -f %{SOURCE12} "$PHP_BUILD_CACHE/php-litespeed-%{lsapi_version}.tgz"
echo "%{php_src_sha256}  $PHP_BUILD_CACHE/php-%{php_version}.tar.gz" | sha256sum -c -
echo "%{lsapi_src_sha256}  $PHP_BUILD_CACHE/php-litespeed-%{lsapi_version}.tgz" | sha256sum -c -
%endif

# Upstream install.sh downloads prebuilt admin_php before trying a local build.
# On aarch64 that binary requires GLIBC_2.29, which breaks the EL8-built full
# RPM/tgz. build.sh wraps dist/install.sh into top-level install.sh and moves
# the real installer to dist/_in.sh, so patch every possible generated path and
# fail closed if the download branch was not found.
adminphp_installer_patched=n
for adminphp_installer in install.sh dist/install.sh dist/_in.sh; do
    [ -f "$adminphp_installer" ] || continue
    if grep -Fq 'www.litespeedtech.com/packages/lsphp' "$adminphp_installer"; then
        sed -i \
            -e 's/if \[ "x\$OS" = "xLinux" \] ; then/if false \&\& [ "x$OS" = "xLinux" ] ; then/' \
            "$adminphp_installer"
        grep -Fq 'if false && [ "x$OS" = "xLinux" ] ; then' "$adminphp_installer" && \
            adminphp_installer_patched=y
    fi
done
[ "$adminphp_installer_patched" = y ] || \
    { echo "FATAL: admin_php installer download path was not patched"; exit 1; }

# Keep rpmbuild installation hermetic with respect to the build host. Upstream
# install.sh is designed for interactive server installation and otherwise
# probes public IP, installs host packages, registers systemd units, and can
# update webcache helper code from LiteSpeed's shared-code endpoint.
for generated_installer in install.sh dist/install.sh dist/_in.sh; do
    [ -f "$generated_installer" ] || continue
    sed -i \
        -e 's#\$DLCMD \$LSWS_HOME/myip http://cyberpanel.sh/?ip#printf "%s\\n" "127.0.0.1" > "$LSWS_HOME/myip"#' \
        -e 's#^[[:space:]]*\$LSWS_HOME/admin/misc/rc-inst.sh[[:space:]]*$#        echo "service registration skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*yum install -y libnsl[[:space:]]*$#            echo "libnsl install skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*\$LSWS_HOME/admin/misc/lscmctl[[:space:]]*--update-lib[[:space:]]*$#echo "webcache helper update skipped for rpmbuild"#' \
        "$generated_installer"
done
for generated_functions in dist/functions.sh functions.sh; do
    [ -f "$generated_functions" ] || continue
    sed -i \
        -e 's#^[[:space:]]*yum -y install libxcrypt-compat libnsl[[:space:]]*$#            echo "libxcrypt-compat libnsl install skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*yum -y install libatomic[[:space:]]*$#            echo "libatomic install skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*apt -y install libatomic1[[:space:]]*$#            echo "libatomic1 install skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*\$LSWS_HOME/admin/misc/rc-inst.sh[[:space:]]*$#                echo "service registration skipped for rpmbuild"#' \
        -e 's#^[[:space:]]*create_lswrkr[[:space:]]*$#        echo "lswrkr creation deferred to RPM %pre (hermetic rpmbuild)"#' \
        -e 's#^[[:space:]]*disable_worker_user[[:space:]]*$#            echo "keeping workerUser lswrkr active for target host (%pre creates lswrkr)"#' \
        "$generated_functions"
done
side_effect_check_files=
for side_effect_check_file in install.sh dist/install.sh dist/_in.sh dist/functions.sh functions.sh; do
    [ -f "$side_effect_check_file" ] && side_effect_check_files="$side_effect_check_files $side_effect_check_file"
done
if [ -n "$side_effect_check_files" ] && \
    grep -RInE 'cyberpanel\.sh/\?ip|^[[:space:]]*(yum -y install (libxcrypt-compat libnsl|libatomic)|apt -y install libatomic1|yum install -y libnsl)[[:space:]]*$|lscmctl[[:space:]]+--update-lib|^[[:space:]]*\$LSWS_HOME/admin/misc/rc-inst\.sh[[:space:]]*$|^[[:space:]]*create_lswrkr[[:space:]]*$' \
        $side_effect_check_files; then
    echo "FATAL: rpmbuild-host network/package/service/user side effect patch failed"
    exit 1
fi

# Fix the bundled PHP 7.4/LSAPI build script so the litespeed SAPI is actually
# enabled when the installer falls through to the local admin_php build.
for adminphp_build in dist/admin/misc/build_admin_php.sh admin/misc/build_admin_php.sh; do
    [ -f "$adminphp_build" ] || continue
    sed -i \
        -e 's/--with-litespeed/--enable-litespeed/g' \
        -e 's/--enable-xml /--enable-xml --with-libxml /g' \
        -e 's/[[:space:]]--with-libexpat-dir=\/usr//g' \
        -e 's/BUILDCONF_FORCE=N/BUILDCONF_FORCE=Y/g' \
        -e 's/cat \/dev\/null ${LOG_FILE}/: > ${LOG_FILE}/g' \
        -e 's/^mkdir ${PHP_BUILD_DIR}$/mkdir -p ${PHP_BUILD_DIR}/g' \
        "$adminphp_build"
    awk '
        $0 == "if [ -e php-litespeed-${LSAPI_VERSION}.tgz ] ; then" {
            print "if [ -e php-litespeed-${LSAPI_VERSION}.tgz ] ; then"
            print "\tmain_msg \"php-litespeed-${LSAPI_VERSION}.tgz already downloaded, use the saved copy.\""
            print "else"
            print "\tDOWNLOAD_URL=\"https://www.litespeedtech.com/packages/lsapi/php-litespeed-${LSAPI_VERSION}.tgz\""
            print "\tmain_msg \"Retrieving LSAPI from ${DOWNLOAD_URL}\""
            print "\t${DL_METHOD} \"php-litespeed-${LSAPI_VERSION}.tgz\" ${DOWNLOAD_URL}"
            print "\tcheck_errs $? \"Could not retrieve LSAPI archive\""
            print "fi"
            skip = 1
            next
        }
        skip {
            if ($0 == "check_errs $? \"Could not retrieve LSAPI archive\"") {
                skip = 0
            }
            next
        }
        { print }
    ' "$adminphp_build" > "$adminphp_build.patched"
    mv -f "$adminphp_build.patched" "$adminphp_build"
    # Patch ext/libxml/libxml.c for libxml2 2.12+ compatibility (ATTRIBUTE_UNUSED
    # removed; xmlStructuredErrorFunc takes const xmlError *) so admin_php links
    # statically against third-party/lib/libxml2.a + libz.a (zero libxml2.so.2
    # dependency — required for Ubuntu 26.04+ which ships libxml2-16 only).
    awk '
        $0 ~ /\.\/buildconf --force/ {
            print "\tsed -i -e '\''s/int compression ATTRIBUTE_UNUSED/int compression/'\'' -e '\''s/php_libxml_structured_error_handler(void \\*userData, xmlErrorPtr error)/php_libxml_structured_error_handler(void *userData, const xmlError *error)/'\'' ext/libxml/libxml.c"
            print "\tcheck_errs $? \"Could not patch ext/libxml/libxml.c for static libxml2\""
        }
        { print }
    ' "$adminphp_build" > "$adminphp_build.patched"
    mv -f "$adminphp_build.patched" "$adminphp_build"
    chmod 755 "$adminphp_build"
    grep -Fq 'mkdir -p ${PHP_BUILD_DIR}' "$adminphp_build" || \
        { echo "FATAL: admin_php build script mkdir -p patch failed"; exit 1; }
    grep -Fq 'already downloaded, use the saved copy' "$adminphp_build" || \
        { echo "FATAL: admin_php LSAPI cache patch failed"; exit 1; }
    grep -Fq 'php_libxml_structured_error_handler' "$adminphp_build" || \
        { echo "FATAL: admin_php static libxml2 compat patch failed"; exit 1; }
done
TP_PREFIX="%{_builddir}/third-party"
[ -s "$TP_PREFIX/lib/libxml2.a" ] || { echo "FATAL: static libxml2.a missing at $TP_PREFIX/lib/libxml2.a"; exit 1; }
[ -s "$TP_PREFIX/lib/libz.a" ] || { echo "FATAL: static libz.a missing at $TP_PREFIX/lib/libz.a"; exit 1; }
rm -f "$TP_PREFIX"/lib/libxml2.so* "$TP_PREFIX"/lib/libz.so*
PKG_CONFIG_LIBDIR="$TP_PREFIX/lib/pkgconfig" \
LIBXML_CFLAGS="-I$TP_PREFIX/include/libxml2 -I$TP_PREFIX/include" \
LIBXML_LIBS="-L$TP_PREFIX/lib -lxml2 -lz -lm -ldl" \
ZLIB_CFLAGS="-I$TP_PREFIX/include" \
ZLIB_LIBS="-L$TP_PREFIX/lib -lz" \
bash install.sh

# Systemd unit
mkdir -p %{buildroot}%{_unitdir}
if [ -f %{buildroot}%{install_dir}/admin/misc/lshttpd.service ]; then
    mv %{buildroot}%{install_dir}/admin/misc/lshttpd.service %{buildroot}%{_unitdir}/
else
    sed "s:%%LSWS_CTRL%%:%{install_dir}/bin/lswsctrl:g" \
        dist/admin/misc/lshttpd.service.in > %{buildroot}%{_unitdir}/lshttpd.service
fi
chmod 644 %{buildroot}%{_unitdir}/lshttpd.service

# tmpfiles.d — runtime dir for the BotChallenge shared secret (Scheme A1).
# Directory is root:<worker_group> 0750 so workers can read the 0640 secret
# (provisioned by OLS master init or rotate-botsecret.sh) without holding
# directory write permission.
mkdir -p %{buildroot}%{_tmpfilesdir}
cat > %{buildroot}%{_tmpfilesdir}/litehttpd.conf <<'TMPF'
# LiteHTTPD BotChallenge runtime dir (Scheme A1: root-owned 0750; 0640 secret
# provisioned by OLS master init or tools/rotate-botsecret.sh).
d /run/litehttpd 0750 root nogroup -
TMPF
chmod 644 %{buildroot}%{_tmpfilesdir}/litehttpd.conf
mkdir -p %{buildroot}/etc/tmpfiles.d
touch %{buildroot}/etc/tmpfiles.d/litehttpd.conf

# Init script (compat)
mkdir -p %{buildroot}/etc/init.d
if [ -f %{buildroot}%{install_dir}/admin/misc/lsws.rc ]; then
    cp %{buildroot}%{install_dir}/admin/misc/lsws.rc %{buildroot}/etc/init.d/lsws
else
    sed "s:%%LSWS_CTRL%%:%{install_dir}/bin/lswsctrl:" \
        dist/admin/misc/lsws.rc.in > %{buildroot}/etc/init.d/lsws 2>/dev/null || true
fi
chmod 0755 %{buildroot}/etc/init.d/lsws 2>/dev/null || true

# Mark as RPM install
echo 'RPM' > %{buildroot}%{install_dir}/PLAT

# Clean up buildroot prefix leaked into installed text files
# -I skips binary files (ELF, gzip, images, etc.) — sed on binaries corrupts them
grep -rlI "%{buildroot}" %{buildroot} 2>/dev/null | \
    xargs -r sed -i "s#%{buildroot}##g"
find %{buildroot} -type l | while read link; do
    target=$(readlink "$link")
    case "$target" in *%{buildroot}*)
        newtarget="${target#%{buildroot}}"
        ln -snf "$newtarget" "$link"
    ;; esac
done

# CRITICAL: Restore patched binary LAST — after all cleanup steps.
SAVE_DIR=%{_builddir}/litehttpd-artifacts
cp -f $SAVE_DIR/openlitespeed-patched %{buildroot}%{install_dir}/bin/openlitespeed
cp -f $SAVE_DIR/openlitespeed-patched dist/bin/openlitespeed 2>/dev/null || true
cp -f $SAVE_DIR/openlitespeed-patched build/src/openlitespeed 2>/dev/null || true
chmod 755 %{buildroot}%{install_dir}/bin/openlitespeed

# Install bundled module .so + LiteHTTPD CLIs (built in same EL8 environment)
cp -f $SAVE_DIR/litehttpd_htaccess.so %{buildroot}%{install_dir}/modules/litehttpd_htaccess.so
chmod 755 %{buildroot}%{install_dir}/modules/litehttpd_htaccess.so
install -D -m 755 $SAVE_DIR/litehttpd-confconv %{buildroot}%{install_dir}/bin/litehttpd-confconv
install -D -m 755 $SAVE_DIR/litehttpd-explain %{buildroot}%{install_dir}/bin/litehttpd-explain
install -D -m 755 $SAVE_DIR/litehttpd-firewalld %{buildroot}%{install_dir}/bin/litehttpd-firewalld
install -D -m 755 $SAVE_DIR/litehttpd-audit %{buildroot}%{install_dir}/bin/litehttpd-audit
install -D -m 755 $SAVE_DIR/litehttpd-policy %{buildroot}%{install_dir}/bin/litehttpd-policy
install -D -m 755 $SAVE_DIR/litehttpd-update-verified-bots %{buildroot}%{install_dir}/bin/litehttpd-update-verified-bots
install -d -m 755 %{buildroot}%{_bindir}
ln -sf %{install_dir}/bin/litehttpd-confconv %{buildroot}%{_bindir}/litehttpd-confconv
ln -sf %{install_dir}/bin/litehttpd-explain %{buildroot}%{_bindir}/litehttpd-explain
ln -sf %{install_dir}/bin/litehttpd-firewalld %{buildroot}%{_bindir}/litehttpd-firewalld
ln -sf %{install_dir}/bin/litehttpd-audit %{buildroot}%{_bindir}/litehttpd-audit
ln -sf %{install_dir}/bin/litehttpd-policy %{buildroot}%{_bindir}/litehttpd-policy
ln -sf %{install_dir}/bin/litehttpd-update-verified-bots %{buildroot}%{_bindir}/litehttpd-update-verified-bots
# Install firewalld systemd unit (NOT auto-enabled; operator opts in via systemctl)
install -D -m 644 $SAVE_DIR/litehttpd-firewalld.service %{buildroot}%{_unitdir}/litehttpd-firewalld.service
[ -s %{buildroot}%{install_dir}/modules/mod_security.so ] || \
    { echo "FATAL: mod_security.so missing from installed buildroot modules"; exit 1; }
echo "=== Module .so + CLIs installed into RPM (litehttpd_htaccess.so + mod_security.so + CLIs) ==="

ADMINPHP=%{buildroot}%{install_dir}/admin/fcgi-bin/admin_php
LSPHP5=%{buildroot}%{install_dir}/fcgi-bin/lsphp5
[ -x "$ADMINPHP" ] || { echo "FATAL: admin_php missing or not executable"; exit 1; }
[ -x "$LSPHP5" ] || { echo "FATAL: lsphp5 missing or not executable"; exit 1; }
"$ADMINPHP" -v 2>&1 | grep -q "PHP 7.4.33 (litespeed)" || \
    { echo "FATAL: admin_php is not the locally built litespeed PHP 7.4.33"; exit 1; }
"$LSPHP5" -v >/dev/null 2>&1 || \
    { echo "FATAL: bundled lsphp5 cannot run on this build host"; exit 1; }
if readelf -V "$ADMINPHP" 2>/dev/null | grep -Eq 'GLIBC_2\.(29|[3-9][0-9])'; then
    echo "FATAL: admin_php requires GLIBC newer than EL8 provides"
    readelf -V "$ADMINPHP" | grep -o 'GLIBC_[0-9]\+\.[0-9]\+' | sort -uV
    exit 1
fi
for phpbin in "$ADMINPHP" "$LSPHP5"; do
    if readelf -d "$phpbin" 2>/dev/null | grep -F '(NEEDED)' | grep -Eq 'lib(xml2|z|nsl)\.so'; then
        echo "FATAL: $phpbin dynamically links libxml2/libz/libnsl instead of static archives!"
        readelf -d "$phpbin" | grep -F '(NEEDED)'
        exit 1
    fi
done
ADMINPHP_SMOKE="$(mktemp)"
cat > "$ADMINPHP_SMOKE" <<'PHPSMOKE'
<?php
$p = xml_parser_create();
if (!$p) exit(2);
$tags = [];
xml_set_element_handler($p, function($p, $name) use (&$tags) { $tags[] = $name; }, function() {});
if (!xml_parse($p, "<root><item>ok</item></root>", true)) exit(4);
xml_parser_free($p);
if ($tags !== ["ROOT", "ITEM"]) exit(5);
if (gzuncompress(gzcompress("litehttpd")) !== "litehttpd") exit(3);
if (libxml_get_last_error() !== false) exit(6);
echo "ADMINPHP_STATIC_XML_ZLIB_OK\n";
PHPSMOKE
"$ADMINPHP" -q "$ADMINPHP_SMOKE" | grep -Fq "ADMINPHP_STATIC_XML_ZLIB_OK" || \
    { rm -f "$ADMINPHP_SMOKE"; echo "FATAL: admin_php static libxml2/zlib runtime check failed"; exit 1; }
rm -f "$ADMINPHP_SMOKE"
echo "=== admin_php verification passed (GLIBC<=2.28, static libxml2+zlib) ==="

# The upstream installer creates an adminpasswd file during rpmbuild. Shipping
# that file would publish one shared WebAdmin credential across every RPM/tgz
# built from this artifact.
rm -f %{buildroot}%{install_dir}/adminpasswd
[ ! -e %{buildroot}%{install_dir}/adminpasswd ] || \
    { echo "FATAL: build-time WebAdmin password would be packaged"; exit 1; }

# Do not ship PHP source/build artifacts in full RPM/tgz. The installer leaves
# phpbuild behind after compiling WebAdmin PHP; runtime only needs admin_php and
# fcgi-bin/lsphp5.
rm -rf %{buildroot}%{install_dir}/phpbuild

# Deterministic OLS 1.9.6 workerUser / workerVault defaults & per-file public trust root rules.
# NEVER copy the whole /etc/litehttpd directory into worker_vault.conf (private *.key files may live there).
STAGED_CONF=%{buildroot}%{install_dir}/conf/httpd_config.conf
STAGED_VAULT=%{buildroot}%{install_dir}/conf/worker_vault.conf
STAGED_CGID_ALLOW=%{buildroot}%{install_dir}/admin/cgid/conf/root_exec_allow.conf
[ -f "$STAGED_CONF" ] || { echo "FATAL: staged httpd_config.conf missing"; exit 1; }
grep -Eq '^[[:space:]]*workerUser[[:space:]]+lswrkr([[:space:]]|$)' "$STAGED_CONF" || \
    { echo "FATAL: staged httpd_config.conf missing active workerUser lswrkr"; exit 1; }
grep -Eq '^[[:space:]]*workerVault[[:space:]]+0([[:space:]]|$)' "$STAGED_CONF" || \
    { echo "FATAL: staged httpd_config.conf missing workerVault 0"; exit 1; }
[ -f "$STAGED_VAULT" ] || { echo "FATAL: staged conf/worker_vault.conf missing"; exit 1; }
[ -f "$STAGED_CGID_ALLOW" ] || { echo "FATAL: staged admin/cgid/conf/root_exec_allow.conf missing"; exit 1; }
chmod 0644 "$STAGED_VAULT"
chmod 0644 "$STAGED_CGID_ALLOW"
if ! grep -Eq '^[[:space:]]*/etc/litehttpd/verified-bots\.conf[[:space:]]+/etc/litehttpd/verified-bots\.conf[[:space:]]+copy-try([[:space:]]|$)' "$STAGED_VAULT"; then
    cat >> "$STAGED_VAULT" <<'LHTVAULT'

# LiteHTTPD public trust roots (per-file copy-try only; NEVER copy /etc/litehttpd
# directory because Ed25519 signing private keys (*.key) must never enter worker vaults).
/etc/litehttpd/verified-bots.conf /etc/litehttpd/verified-bots.conf copy-try
LHTVAULT
fi
if ! grep -Eq '^[[:space:]]*/etc/litehttpd/policy-pubkeys\.txt[[:space:]]+/etc/litehttpd/policy-pubkeys\.txt[[:space:]]+copy-try([[:space:]]|$)' "$STAGED_VAULT"; then
    cat >> "$STAGED_VAULT" <<'LHTVAULT'
/etc/litehttpd/policy-pubkeys.txt  /etc/litehttpd/policy-pubkeys.txt  copy-try
LHTVAULT
fi

FINAL_STRINGS="$(mktemp)"
strings %{buildroot}%{install_dir}/bin/openlitespeed > "$FINAL_STRINGS"
P1=$(grep -Fc "set_php_config_value" "$FINAL_STRINGS" || true)
P2=$(grep -Fc "parse_rewrite_rules" "$FINAL_STRINGS" || true)
P3=$(grep -Fc "readApacheConf" "$FINAL_STRINGS" || true)
ZSTD_CFG=$(grep -Fc "zstdCompressLevel" "$FINAL_STRINGS" || true)
PQC_KEM=$(grep -Fc "X25519MLKEM768" "$FINAL_STRINGS" || true)
rm -f "$FINAL_STRINGS"
echo "=== Final binary verification: P1=$P1 P2=$P2 P3=$P3 ZSTD=$ZSTD_CFG PQC=$PQC_KEM ==="
[ "$P1" -ge 1 ] && [ "$P2" -ge 1 ] && [ "$P3" -ge 1 ] || \
    { echo "FATAL: Patches missing!"; exit 1; }
[ "$ZSTD_CFG" -ge 1 ] || \
    { echo "FATAL: Static zstd support (zstdCompressLevel) missing!"; exit 1; }
[ "$PQC_KEM" -ge 1 ] || \
    { echo "FATAL: BoringSSL PQC X25519MLKEM768 missing!"; exit 1; }

%pre
getent group lsadm > /dev/null || groupadd -r lsadm
lsadm_gid=$(getent group lsadm 2>/dev/null | awk -F : '{ print $3; }')
getent passwd lsadm > /dev/null || \
    useradd -g "${lsadm_gid:-lsadm}" -d / -r -s /sbin/nologin -c "lsadm" lsadm >/dev/null 2>&1 || \
    useradd -g "${lsadm_gid:-lsadm}" -d / -r -s /usr/sbin/nologin -c "lsadm" lsadm >/dev/null 2>&1
if ! getent group lsadm >/dev/null 2>&1 || ! getent passwd lsadm >/dev/null 2>&1; then
    echo "ERROR: failed to provision required WebAdmin account 'lsadm'" >&2
    exit 1
fi
getent group nogroup > /dev/null || groupadd -r nogroup || true
# Dedicated unprivileged worker account required by OLS 1.9.6+ workerUser lswrkr.
getent group lswrkr > /dev/null || groupadd -r lswrkr
lswrkr_gid=$(getent group lswrkr 2>/dev/null | awk -F : '{ print $3; }')
getent passwd lswrkr > /dev/null || \
    useradd -g "${lswrkr_gid:-lswrkr}" -d / -r -M -s /sbin/nologin -c "lswrkr" lswrkr >/dev/null 2>&1 || \
    useradd -g "${lswrkr_gid:-lswrkr}" -d / -r -M -s /usr/sbin/nologin -c "lswrkr" lswrkr >/dev/null 2>&1
lswrkr_uid=$(id -u lswrkr 2>/dev/null || true)
lsadm_uid=$(id -u lsadm 2>/dev/null || true)
nobody_uid=$(id -u nobody 2>/dev/null || true)
if ! getent group lswrkr >/dev/null 2>&1 || [ -z "$lswrkr_uid" ] || [ "$lswrkr_uid" -le 10 ] || \
   [ "$lswrkr_uid" = "$lsadm_uid" ] || [ "$lswrkr_uid" = "$nobody_uid" ]; then
    echo "ERROR: failed to provision valid unprivileged worker account 'lswrkr' (uid=${lswrkr_uid:-missing}; OLS 1.9.6 requires uid > 10 distinct from nobody and lsadm)" >&2
    exit 1
fi
exit 0

%post
%systemd_post lshttpd.service

validate_worker_group() {
    _grp="$1"
    case "$_grp" in
        ''|root|wheel|sudo|adm|shadow|disk|kmem|tty|docker|lxd|libvirt|systemd-journal|crontab|mail|staff)
            return 1
            ;;
    esac
    _gid="$(getent group "$_grp" 2>/dev/null | awk -F: '{print $3; exit}' || true)"
    case "$_gid" in
        ''|0|*[!0-9]*) return 1 ;;
    esac
    return 0
}

is_safe_path() {
    case "$1" in
        ''|*[!A-Za-z0-9._/-]*) return 1 ;;
        *) return 0 ;;
    esac
}

run_as_lsadm_sh() {
    _script="$1"
    shift
    if command -v runuser >/dev/null 2>&1; then
        runuser -u lsadm -- sh -c "$_script" _ "$@"
    else
        _args=""
        for _a in "$@"; do
            is_safe_path "$_a" || return 1
            _args="${_args} '${_a}'"
        done
        su -s /bin/sh lsadm -c "exec sh -c \"\$0\" _${_args}" -- "$_script"
    fi
}

append_ols_file() {
    _target="$1"
    _marker="$2"
    _stanza="$3"
    is_safe_path "$_target" || return 1
    [ ! -L "$_target" ] && [ -f "$_target" ] || return 0
    _owner="$(stat -c %U "$_target" 2>/dev/null || true)"
    if [ "$_owner" = "lsadm" ]; then
        if ! grep -Eq "$_marker" "$_target" 2>/dev/null; then
            printf '%s' "$_stanza" | run_as_lsadm_sh 'set -eu; [ ! -L "$1" ] && [ -f "$1" ] || exit 1; cat >> "$1"' "$_target"
        fi
    elif [ "$_owner" = "root" ]; then
        _parent="$(dirname "$_target")"
        if [ ! -L "$_parent" ] && [ "$(stat -c %U "$_parent" 2>/dev/null || true)" = "root" ]; then
            if ! grep -Eq "$_marker" "$_target" 2>/dev/null; then
                printf '%s' "$_stanza" >> "$_target"
            fi
        fi
    fi
}

# ── Resolve user / group / workerUser from httpd_config.conf ──
CONF=%{install_dir}/conf/httpd_config.conf
VHCONF=%{install_dir}/conf/vhosts/Example/vhconf.conf
WS_USER=""
WS_GROUP=""
WRK_USER=""
if [ ! -L "$CONF" ] && [ -f "$CONF" ]; then
    WS_USER=$(awk '$1=="user"{print $2; exit}' "$CONF" 2>/dev/null || true)
    WS_GROUP=$(awk '$1=="group"{print $2; exit}' "$CONF" 2>/dev/null || true)
    WRK_USER=$(awk '$1=="workerUser"{print $2; exit}' "$CONF" 2>/dev/null || true)
fi
WS_USER=${WS_USER:-nobody}
WS_GROUP=${WS_GROUP:-nogroup}
if ! getent passwd "$WS_USER" >/dev/null 2>&1; then
    WS_USER=nobody
fi
if ! validate_worker_group "$WS_GROUP"; then
    if validate_worker_group nogroup; then
        WS_GROUP=nogroup
    elif validate_worker_group nobody; then
        WS_GROUP=nobody
    else
        WS_GROUP=root
    fi
fi
if [ -z "$WRK_USER" ] || ! getent passwd "$WRK_USER" >/dev/null 2>&1; then
    WRK_USER="$WS_USER"
fi

# ── Least-privilege ownership matrix (aligned with OLS 1.9.6 fixServerDirs) ──
# Keep bin/, modules/, admin/fcgi-bin/, fcgi-bin/, and root_exec_allow.conf
# root-owned so WebAdmin (lsadm) or workers cannot overwrite privileged binaries.
# Use -h/-RP and symlink checks; NEVER run root chmod on tmp/ocspcache during
# upgrades (tmp/ is worker-owned; OLS 1.9.6 fixServerDirs repairs tmp/ocspcache
# safely at startup using openat(O_NOFOLLOW) + fchown/fchmod).
chown -h root:root %{install_dir} 2>/dev/null || true
if [ ! -L %{install_dir}/admin/cgid/conf/root_exec_allow.conf ] && \
   [ -f %{install_dir}/admin/cgid/conf/root_exec_allow.conf ]; then
    chown -h root:root %{install_dir}/admin/cgid/conf/root_exec_allow.conf 2>/dev/null || true
    chmod 0644 %{install_dir}/admin/cgid/conf/root_exec_allow.conf 2>/dev/null || true
fi
if [ "${1:-0}" -eq 1 ] && [ ! -L %{install_dir}/conf ] && \
   [ ! -L %{install_dir}/conf/worker_vault.conf ] && [ -f %{install_dir}/conf/worker_vault.conf ]; then
    chmod 0644 %{install_dir}/conf/worker_vault.conf 2>/dev/null || true
fi
for dir in %{install_dir}/conf %{install_dir}/admin/conf %{install_dir}/admin/tmp \
           %{install_dir}/DEFAULT/conf %{install_dir}/Example/conf; do
    [ ! -L "$dir" ] && [ -d "$dir" ] && chown -RP lsadm:lsadm "$dir" 2>/dev/null || true
done
# Keep conf/worker_vault.conf root-owned (OLS master policy file; chown -h never follows symlinks).
if [ ! -L %{install_dir}/conf/worker_vault.conf ] && [ -f %{install_dir}/conf/worker_vault.conf ]; then
    chown -h root:root %{install_dir}/conf/worker_vault.conf 2>/dev/null || true
fi
for dir in %{install_dir}/logs %{install_dir}/admin/logs; do
    if [ ! -L "$dir" ] && [ -d "$dir" ]; then
        chown -h root:"$WS_GROUP" "$dir" 2>/dev/null || true
        chmod 0750 "$dir" 2>/dev/null || true
    fi
done
if [ ! -L %{install_dir}/cachedata ] && [ -d %{install_dir}/cachedata ]; then
    chown -RP "${WS_USER}:${WS_GROUP}" %{install_dir}/cachedata 2>/dev/null || true
    chmod 0755 %{install_dir}/cachedata 2>/dev/null || true
fi
if [ "${1:-0}" -eq 1 ] && [ ! -L %{install_dir}/tmp ] && \
   [ ! -L %{install_dir}/tmp/ocspcache ] && [ -d %{install_dir}/tmp/ocspcache ]; then
    chmod 0700 %{install_dir}/tmp/ocspcache 2>/dev/null || true
fi
for dir in %{install_dir}/tmp %{install_dir}/autoupdate; do
    if [ ! -L "$dir" ] && [ -d "$dir" ]; then
        chown -RP "${WRK_USER}:${WS_GROUP}" "$dir" 2>/dev/null || true
        chmod 0755 "$dir" 2>/dev/null || true
    fi
done
for dir in %{install_dir}/admin/cgid %{install_dir}/admin/tmp; do
    [ ! -L "$dir" ] && [ -d "$dir" ] && chgrp -h "$WS_GROUP" "$dir" 2>/dev/null || true
done

# ── BotChallenge runtime dir (Scheme A1) ──
# Create /run/litehttpd as 0750 root:<worker_group> (tmpfiles.d covers reboots).
# OLS master init / rotate-botsecret.sh provisions the 0640 secret inside.
BCDIR=/run/litehttpd
BCGROUP="$WS_GROUP"
if [ "$BCGROUP" != "nogroup" ] && [ -d /etc/tmpfiles.d ] && \
   [ ! -e /etc/tmpfiles.d/litehttpd.conf ] && [ ! -L /etc/tmpfiles.d/litehttpd.conf ]; then
    cat > /etc/tmpfiles.d/litehttpd.conf <<TMPF 2>/dev/null || true
d $BCDIR 0750 root $BCGROUP -
TMPF
fi
if [ -d /run/systemd/system ] && command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create %{_tmpfilesdir}/litehttpd.conf >/dev/null 2>&1 || true
    [ -f /etc/tmpfiles.d/litehttpd.conf ] && \
        systemd-tmpfiles --create /etc/tmpfiles.d/litehttpd.conf >/dev/null 2>&1 || true
fi
if [ ! -L "$BCDIR" ]; then
    install -d -m 0750 -o root -g "$BCGROUP" "$BCDIR" 2>/dev/null || true
    chown -h root:"$BCGROUP" "$BCDIR" 2>/dev/null || true
    chmod 0750 "$BCDIR" 2>/dev/null || true
fi

# ── LiteHTTPD post-install tuning ──
# Strategy: only run on fresh install ($1==1) with grep guards for idempotency.
# On upgrade, user's config is preserved by %config(noreplace).
if [ "$1" -eq 1 ]; then
    # Auto-enable litehttpd module: only if module block not already in config
    if [ ! -L "$CONF" ] && [ -f "$CONF" ] && [ -f "%{install_dir}/modules/litehttpd_htaccess.so" ]; then
        append_ols_file "$CONF" \
            '^[[:space:]]*module[[:space:]]+litehttpd_htaccess\b' \
            "$(printf '\nmodule litehttpd_htaccess {\n  ls_enabled 1\n}\n')"
    fi

    # Enable rewrite and index.php in vhost (as lsadm when lsadm-owned)
    if [ ! -L "$VHCONF" ] && [ -f "$VHCONF" ]; then
        if [ "$(stat -c %U "$VHCONF" 2>/dev/null || true)" = "lsadm" ]; then
            run_as_lsadm_sh '
                set -eu
                [ ! -L "$1" ] && [ -f "$1" ] || exit 0
                sed -i "/^rewrite[[:space:]]*{/,/^}/s/enable 0/enable 1/" "$1" 2>/dev/null || true
                sed -i "/indexFiles/{ /index\\.php/!s/indexFiles.*/indexFiles index.php, index.html/ }" "$1" 2>/dev/null || true
            ' "$VHCONF" || true
        elif [ "$(stat -c %U "$VHCONF" 2>/dev/null || true)" = "root" ] && [ ! -L "$(dirname "$VHCONF")" ] && \
             [ "$(stat -c %U "$(dirname "$VHCONF")" 2>/dev/null || true)" = "root" ]; then
            sed -i '/^rewrite\s*{/,/^}/s/enable 0/enable 1/' "$VHCONF" 2>/dev/null || true
            sed -i '/indexFiles/{ /index\.php/!s/indexFiles.*/indexFiles index.php, index.html/ }' "$VHCONF" 2>/dev/null || true
        fi
    fi

    # Enable static Zstd (.lzs) auto-compression on fresh install (upstream OLS
    # defaults zstdAutoUpdateStatic to 0). Idempotent grep guards preserve edits.
    if [ ! -L "$CONF" ] && [ -f "$CONF" ] && grep -q '^tuning[[:space:]]*{' "$CONF" 2>/dev/null; then
        if [ "$(stat -c %U "$CONF" 2>/dev/null || true)" = "lsadm" ]; then
            run_as_lsadm_sh '
                set -eu
                [ ! -L "$1" ] && [ -f "$1" ] || exit 0
                for zkv in \
                    "enableZstdCompress      1" \
                    "zstdCompressLevel       3" \
                    "zstdAutoUpdateStatic    1" \
                    "zstdStaticCompressLevel 3"; do
                    zkey="${zkv%% *}"
                    if ! grep -Eq "^[[:space:]]*${zkey}[[:space:]]" "$1" 2>/dev/null; then
                        sed -i "/^tuning[[:space:]]*{/a\\  ${zkv}" "$1" 2>/dev/null || true
                    fi
                done
            ' "$CONF" || true
        elif [ "$(stat -c %U "$CONF" 2>/dev/null || true)" = "root" ] && [ ! -L "$(dirname "$CONF")" ] && \
             [ "$(stat -c %U "$(dirname "$CONF")" 2>/dev/null || true)" = "root" ]; then
            for zkv in \
                "enableZstdCompress      1" \
                "zstdCompressLevel       3" \
                "zstdAutoUpdateStatic    1" \
                "zstdStaticCompressLevel 3"; do
                zkey="${zkv%% *}"
                if ! grep -Eq "^[[:space:]]*${zkey}[[:space:]]" "$CONF" 2>/dev/null; then
                    sed -i "/^tuning[[:space:]]*{/a\\  ${zkv}" "$CONF" 2>/dev/null || true
                fi
            done
        fi
        if [ ! -L "$VHCONF" ] && [ -f "$VHCONF" ]; then
            append_ols_file "$VHCONF" \
                '^[[:space:]]*enableZstd[[:space:]]' \
                "$(printf '\nenableZstd                1\n')"
        fi
    fi
fi

%preun
if [ $1 = 0 ]; then
    %systemd_preun lshttpd.service
    %systemd_preun litehttpd-firewalld.service
fi

%postun
%systemd_postun_with_restart lshttpd.service
%systemd_postun_with_restart litehttpd-firewalld.service
if [ "$1" -eq 0 ]; then
    rm -f /etc/tmpfiles.d/litehttpd.conf
fi

%files
%defattr(-,root,root,-)
%license GPL.txt
%dir %{install_dir}
%config(noreplace) %{install_dir}/conf/httpd_config.conf
%config(noreplace) %{install_dir}/conf/worker_vault.conf
%config(noreplace) %{install_dir}/conf/vhosts/
%config(noreplace) %{install_dir}/admin/cgid/conf/root_exec_allow.conf
%{install_dir}/*
%{_bindir}/litehttpd-confconv
%{_bindir}/litehttpd-explain
%{_bindir}/litehttpd-firewalld
%{_bindir}/litehttpd-audit
%{_bindir}/litehttpd-policy
%{_bindir}/litehttpd-update-verified-bots
/etc/init.d/lsws
%{_unitdir}/lshttpd.service
%{_unitdir}/litehttpd-firewalld.service
%{_tmpfilesdir}/litehttpd.conf
%ghost %config(noreplace) /etc/tmpfiles.d/litehttpd.conf

%changelog
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-12.litehttpd
- Release LiteHTTPD 3.4.3 on OpenLiteSpeed 1.9.6 (stock OLS RequestHeader
  unset regression fix, CI/fuzzing hardening, and native node24 Actions):
  - lsiapi_shim: restore three-tier lsi_session_remove_req_header() dispatch
    (stock unpatched OLS overwrites HTTP_<NAME> with ""; older patched OLS
    falls back to LSI_HEADEROP_SET("", 0) + HTTP_<NAME>=""; patched OLS 1.9.6+
    with LITEHTTPD_FEAT_REQ_HEADER_DELETE keeps LSI_HEADEROP_DELETE for
    EdgeAuth fail-closed 403 enforcement); verified by AbiHandshakeTest and
    live Apache 2.4 conformance (HDR-05, 76/76 passing)
  - CI & fuzzing: move extern "C" out of anonymous namespace in
    tests/unit/test_track_b_security.cpp for GCC 13/14, add missing
    src/htaccess_client_ip.c to tests/fuzz/CMakeLists.txt (all 9 libFuzzer
    targets), align Go admin TestSetupTokenPersistenceLockoutAndConsume to
    MaxAuthOpPBKDF2InFlight, and upgrade all 7 workflows to native node24
* Tue Dec 22 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-11.litehttpd
- Release LiteHTTPD 3.4.2 on OpenLiteSpeed 1.9.6 (Apache .htaccess parity,
  real OLS 1.9.6 multi-line response header fix, and security/CodeQL hardening):
  - OLS 1.9.6 lsiapi_shim: fix set_resp_header() enum mismatch between OLS
    include/ls.h and HttpRespHeaders::add() internal ops (ADD=0, APPEND=2),
    preserving separate Set-Cookie and Link header lines on stock & patched OLS
  - Apache .htaccess parity & fail-open fixes: Expires weeks/optional plus/now;
    Allow/Deny env=[!]VAR, partial IPv4 prefixes & dotted netmasks, unmatchable
    host warnings, and Apache default Order Deny,Allow; backslash line
    continuations; deterministic child-sibling non-shadowing in dirwalker;
    RFC 3986 percent-encoding of decoded Redirect/RedirectMatch paths +
    #fragment?query fix; multi-line Header edit (Set-Cookie/Link), quote
    unescaping & printer round-trip, RequestHeader env= & %{VAR}e, and
    fail-closed expr= rejection (aligned with litehttpd-audit LHT-HDR-001)
  - Hardening: litehttpd-confconv O_NOFOLLOW+0644 output creation, Go admin
    SPA backslash redirect guard & streaming HMAC signing, CodeQL C/C++ + Go
    security-extended (0 open alerts)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-10.litehttpd
- Release LiteHTTPD 3.4.1 on OpenLiteSpeed 1.9.6 (full-stack security hardening,
  137 DIR_* directives adding EsiRequireResponseHeader & EsiIncludeAllowPrefix):
  - OLS 0001 patch & C11 engine: raw HttpReq header strip + fail-closed on
    unpatched OLS, LITEHTTPD_ env blacklist, unified multi-hop XFF/PROXY client
    IP resolver, SipHash-2-4 keyed SHM v4, AltchaIf/BotChallengeIf fail-closed,
    edge_auth_cache_lock fallback, esi-subreq-v2 HMAC client-IP binding,
    rws_append 64 KiB cap, \t/C0 redirect protection, EdgeJwtVerify
    /etc/litehttpd secret-root confinement
  - Rust core/policy/firewalld: admin-reserved UDS slots, slow-drip deadline &
    empty-line cap, non-admin finite TTL/source allowlist/80% ceiling,
    O_NOFOLLOW|O_NONBLOCK DB load, trusted absolute nft/iptables paths, 0600
    private key enforcement, full-length scoped_cookie_mac
  - Go litehttpd-admin: multi-tenant RBAC field guards, BundleV1 subpath
    confinement, unified UDS allowlist & IMDS/obfuscated IP SSRF blocking,
    ExtraAllowedRoots per-tx isolation, <<< heredoc rejection, split PBKDF2
    semaphores & role-aware eviction, fail-closed tokens.json cache, archcheck
    RULE-09/10 & RBAC reflection tests
  - Packaging, systemd & CI: runuser privilege drop + umask 077, strict https://
    setup-repo.sh with single-primary-key GPG fingerprint pinning & --dry-run,
    EL8-compatible firewalld.service sandbox, release.yml contents:read &
    SHA256SUMS.asc, git archive sync + secret scanner, security-guard.sh
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-9.litehttpd
- Release LiteHTTPD 3.4.0 on OpenLiteSpeed 1.9.6 (135 DIR_* directives,
  Rust FFI ABI v7, TOTP 2FA + SVG QR + recovery codes, Multi-Admin RBAC,
  Active Sessions, Native Edge Auth EdgeApiKey/EdgeApiKeyHeader/EdgeJwtVerify
  with LSCache isolation & SHM v4 LHTak4 rate limiting, BotChallengePreset
  wp-dynamic, litehttpd-audit LHT-OLS-006, litehttpd-explain Apache parity
  annotations, 8 DNS-01 providers incl. Hetzner/Porkbun/DigitalOcean,
  135 OpenAPI routes, and OLS 1.9.6 StaticUrlFileCache Options -Indexes fix)
* Mon Dec 21 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-8.litehttpd
- Release LiteHTTPD 3.3.0 on OpenLiteSpeed 1.9.6 (zero C11 hot-path/OLS patch
  changes; Proxy Gateway Pro with Edge Access Lists & active health monitoring,
  OLS .rtreport live telemetry & Prometheus export, Access Log SSE, multi-channel
  Alerts Center, multi-file snapshot diff & crash-safe tx journal, sanitized
  config export/import, multi-version LSPHP switching, DNSPod/Route53 DNS-01 &
  OCSP stapling, firewalld dynamic whitelist, 119 OpenAPI routes & 19 MCP tools)
* Sun Dec 20 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-7.litehttpd
- Release LiteHTTPD 3.2.0 on OpenLiteSpeed 1.9.6 (ACME DNS-01 wildcard certs,
  3-way TLS/PQC audit, Systemd/opt-in container discovery, scoped Bearer API
  tokens, OpenAPI 3.1.0, MCP stdio server, and Agent Skill)
* Sat Dec 19 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-2.litehttpd
- LiteHTTPD 2.14.0 on OpenLiteSpeed 1.9.6 (Modularization, 76-Case Apache 2.4 Conformance, PQC Gates & Hot-Path Fix):
  - Enforced build-time X25519MLKEM768 post-quantum TLS 1.3 / HTTP/3 symbol verification across RPM, DEB, tarball, and CI gates
  - Modularized src/mod_htaccess.c (4 C11 TUs) and firewalld/src/main.rs (6 pure-std Rust modules) with frozen 399-symbol .so export allowlist, real Rust 1.75.0 MSRV CI gate, and hardened persistence/shutdown
  - Fixed verified Apache 2.4 edge cases (<If> nested containers, Header onsuccess 2xx/304 scope, RedirectMatch query-string preservation & PCRE2 fail-closed, AddDefaultCharset MIME scope & cross-container Off override) and expanded live Apache 2.4 differential suite to 76/76 cases
  - Expanded per-worker PCRE2 regex caches (FM_REGEX_CACHE_SLOTS 4->64, HTRE_CACHE_SLOTS 16->64) eliminating 0%-hit JIT thrashing on WordPress .htaccess files with 5+ <FilesMatch> blocks
  - Monotonic EVR bump (1.9.6-2.litehttpd) for clean dnf upgrade over 1.9.6-1.litehttpd

* Fri Dec 18 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.6-1.litehttpd
- LiteHTTPD 2.13.0 on OpenLiteSpeed 1.9.6 (Full Upstream Security & Dependency Refresh):
  - Rebased OpenLiteSpeed to v1.9.6 (lsquic v4.12.1, dedicated workerUser lswrkr,
    opt-in workerVault sandbox, Open Directory Cache, CGI root_exec_allow.conf,
    RewriteFile depth/vhRoot confinement, zero-fuzz/zero-offset patches 0001-0003)
  - Upgraded static libmodsecurity to v3.0.18 (18 security advisories + libinjection v4.0.3),
    static zstd to v1.6.0 (CVE-2026-124851), static PCRE2 to v10.50 (5+ GHSAs, zero
    symbol re-export), static zlib to v1.4 (CVE-2026-85091), static libxml2 to v2.15.4
    (CVE-2026-86138/86139/86140), and litespeedtech/third-party to 0ef87715ec
    (libexpat 2.11.0, libmaxminddb 1.14.1, ip2loc 8.7.0, udns GCC fix; BoringSSL kept
    at pinned 8b43ff0f)
  - Added lswrkr worker account provisioning, unified least-privilege directory ownership
    matrix across RPM/DEB/Tarball, per-file public trust root rules in worker_vault.conf,
    and automatic worker_vault.conf.stamp touch in litehttpd-update-verified-bots

* Sat Dec 05 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-11.litehttpd
- LiteHTTPD 2.12.2 on OpenLiteSpeed 1.9.5 (Unified RPM + APT Distribution & Native Dual-Arch):
  - Published native x86_64 and aarch64 packages across EL 8/9/10, Debian 13 (trixie),
    and Ubuntu 26.04 LTS (resolute) with zero QEMU emulation
  - Added multi-version append-only RPM & GPG-signed APT repository publishing on
    https://rpms.litehttpd.com/ with unified setup.sh, two-phase zero-404 R2 sync,
    signed SHA256SUMS.asc, and ELF architecture cross-checks

* Sat Dec 05 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-10.litehttpd
- Maintenance release LiteHTTPD 2.12.1 on OpenLiteSpeed 1.9.5:
  - Fixed Options -Indexes bypass on stock OLS 1.7/1.8 when HSPS_FILE_MAP
    redirects unresolved non-empty directories to /_autoindex/default.php
    (or custom autoIndexURI aliases outside doc_root), while preserving
    legitimate custom vhost indexFiles resolution
  - Statically linked libxml2 + libz into local WebAdmin admin_php (zero
    libxml2.so.2 runtime dependency, full Ubuntu 26.04 LTS & Debian 13 compat)
  - Synced COMPATIBILITY_SCOREBOARD.md (132 DIR_* directive types)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-9.litehttpd
- LiteHTTPD 2.12.0 on OpenLiteSpeed 1.9.5 (RFC 9421 Web Bot Auth, Trusted Crawler CIDRs, BOT_SCORE & AIPolicyVerify):
  - Added pure-std Rust RFC 8941/9421 Ed25519 Web Bot Auth verifier & signer,
    per-bot merged IPv4/IPv6 CIDR trust bundle (/etc/litehttpd/verified-bots.conf),
    right-to-left multi-hop X-Forwarded-For peeling (LITEHTTPD_TRUSTED_PROXIES),
    and deterministic BOT_SCORE (0..100) in litehttpd-core (ABI v5, zero external crates)
  - Added 5 append-only directives (125 -> 130 DIR_* types, 0 consistency gaps):
    VerifiedBot, VerifiedBotNonceReplay, VerifiedBotMaxWindow, VerifiedBotSigPolicy,
    and AIPolicyVerify (spoof-deny | spoof-challenge | require-verified)
  - Added 6th isolated SHM table LHTvb4 (v: prefix, 2048 slots inside existing
    LHTbf4 pool for rolling-upgrade continuity), 7 write-protected session env vars,
    RFC 9421 header tamper protection, and LSCache anti-cache-poisoning
  - Extended SHM Metrics v1 with Cacheline 8 (LHT_METRICS_FEAT_CL8, 6 counters),
    upgraded litehttpd-policy (bot-keygen, bot-sign, bot-verify-bundle; EL8 GLIBC
    2.28 ceiling verified), litehttpd-explain, litehttpd-audit (LHT-BOT-001), and
    bundled litehttpd-update-verified-bots

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-8.litehttpd
- LiteHTTPD 2.11.0 on OpenLiteSpeed 1.9.5 (Ed25519 Policy Integrity, Atomic LKG Hot-Reload & Per-Directory AIPolicy):
  - Added pure-std Rust SHA-512 + RFC 8032 PureEd25519 .htaccess policy integrity
    (LHTSIG-V1 domain/scope/version/expires/sha256 binding, zero OpenSSL/BoringSSL
    dependency, ABI v4) and optional read-only manifest anti-deletion/anti-rollback
  - Added structured parser diagnostics (htaccess_parse_ex), nanosecond file-meta
    cache, and atomic Last-Known-Good (LKG) hot-reload with anti-DoS bad-snapshot cache
  - Bundled pure-std Rust CLI litehttpd-policy (keygen, sign, verify, manifest-gen,
    inspect; EL8 GLIBC 2.28 ceiling verified)
  - Added 5 per-directory AIPolicy directives (120 -> 125 DIR_* types, 0 consistency gaps):
    AIPolicy, AIPolicySignal, AIPolicyLicense, AIPolicyExempt, AIPolicyBot with two-phase
    runtime classification/enforcement (402 Payment Required + RSL Link, 403, isolated
    3-state BotChallenge handoff, tri-state Content-Signal, Vary: User-Agent merge,
    and ErrorDocument 402/403 immunity)
  - Extended SHM Metrics v1 with rolling-upgrade safe Cacheline 7 (LHT_METRICS_FEAT_CL7,
    8 policy/AIPolicy counters) and integrated AIPolicy/signing into litehttpd-explain
    and litehttpd-audit (LHT-AI-001)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-7.litehttpd
- LiteHTTPD 2.10.0 on OpenLiteSpeed 1.9.5 (Apache 2.4 Conformance, Differential Scoreboard & litehttpd-explain):
  - Closed 5 Apache 2.4 conformance gaps (116 -> 120 DIR_* types, 0 consistency gaps):
    Require expr / Require not expr (pure-std Rust ap_expr + 3-state authz),
    <RequireNone> container, AuthGroupFile + Require group (generalized auth-file
    confinement with HTACCESS_VHROOT / LITEHTTPD_AUTH_ALLOWED_DIRS),
    RedirectPermanent / RedirectTemp with query-string preservation, and
    AllowOverride union AllowOverrideList (fail-closed + anti-fail-open container guard)
  - Bundled standalone C11 offline policy simulator & CI assertion CLI litehttpd-explain
    (sharing CMake litehttpd_core_objs with litehttpd_htaccess.so; zero unexpected DT_NEEDED,
    EL8 GLIBC 2.28 ceiling verified)
  - Fixed OLS custom response-header replacement in lsi_session_set_resp_header()
    (caught by real Apache 2.4 differential conformance suite on Header edit / edit*)
  - Added blocking real Apache 2.4 vs OLS differential conformance suite (51 cases)
    and deterministic COMPATIBILITY_SCOREBOARD.md

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-6.litehttpd
- LiteHTTPD 2.9.0 on OpenLiteSpeed 1.9.5 (CIDR Firewalld, Cross-Language Fuzzing, QSD & Audit):
  - Upgraded litehttpd-firewalld with admin-only IPv4/IPv6 CIDR banning (canonical
    network validation, decoupled 3-state nftables interval sets, unified non-overlap
    guard, status --source, litehttpd_firewalld_active_cidr_bans metric)
  - Repaired Clang libFuzzer build across 6 C/C++/Rust FFI targets with blocking CI gate
  - Added Apache 2.4 [QSD] support & atomic chained path/query synchronization in
    htaccess_rewrite_native.c, dropped rewrite_native_exec & altcha_serve_page stack
    frames below 2.5 KB, and achieved zero GCC Release -O2 warnings across all C files
  - Deepened litehttpd-audit with C-parser-aligned container stack (LHT-STRUCT-001),
    executor-aligned config bounds (LHT-CFG-001), and security advisories (LHT-SEC-001)

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-5.litehttpd
- LiteHTTPD 2.8.0 on OpenLiteSpeed 1.9.5 (Rust Wave 3, Stack Hardening & Ops/Audit):
  - Migrated unified crypto, Basic Auth/$apr1$/{SHA}, BotChallenge parsers/renderers,
    and incremental HTTP/1.1 + RFC 9112 chunked dynamic ESI parser (64 KiB cap) into
    statically linked pure-std Rust litehttpd-core (ABI v3)
  - Remediated all 13 >8 KB C stack frames with portable -Werror=frame-larger-than=8192
  - Added privilege-tiered litehttpd-firewalld ban/unban/flush single-IP Ops CLI
    (admin-only u/f via SO_PEERCRED, 5s backend timeouts) and SHM Metrics Cacheline 6
    (Header feature_flags rolling-upgrade safe)
  - Upgraded litehttpd-audit with real ap_expr validation, SARIF 2.1.0, and 116-directive checks

* Mon Nov 30 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-4.litehttpd
- LiteHTTPD 2.7.0 on OpenLiteSpeed 1.9.5 (Rust Wave 2 + B2 Observability):
  - Migrated ESI streaming state machine and ap_expr lexer/AST parser into
    statically linked pure-std Rust litehttpd-core (ABI v2)
  - Added Master-mmap 0640 lock-free SHM security metrics (/run/litehttpd/metrics.shm,
    fd closed before worker fork) with hot-path instrumentation
  - Upgraded litehttpd-firewalld with metrics [--prometheus|--json] CLI and
    opt-in loopback Prometheus/JSON HTTP exporter (ReadOnlyPaths=-/run/litehttpd)

* Sun Nov 29 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-3.litehttpd
- Maintenance release LiteHTTPD 2.6.1 on OpenLiteSpeed 1.9.5:
  - Dynamic ESI loopback fetcher upgraded to staggered hedged connections with
    SO_LINGER(1, 0) TCP RST cleanup for 2-worker SO_REUSEPORT reliability
  - Added AGENTS.md engineering constitution (Rust vs OLS C/C++ decision gate
    and offline MSRV/GLIBC compatibility contract)
  - Rust CLIs derive --version from CARGO_PKG_VERSION

* Sun Nov 29 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-2.litehttpd
- LiteHTTPD 2.6.0 on OpenLiteSpeed 1.9.5 (116 directives, dual-track pure-std Rust):
  - Native 5-dimension BotChallenge engine (Mode on-demand, ConnLimit,
    opt-in FailLimit, MaxTries/BlockTTL, Preset, Escalate firewall, DebugHeader)
  - Pure-std Rust litehttpd-core ALTCHA v1 statically linked into litehttpd_htaccess.so
  - Hardened AuthType Basic (bcrypt cost cap + HMAC-keyed 256-slot positive cache)
  - Bundled litehttpd-confconv, litehttpd-firewalld (source tags + status CLI +
    systemd unit, not auto-enabled), and litehttpd-audit (.htaccess auditor CLI)
  - Fresh-install %%post static Zstd defaults (zstdAutoUpdateStatic 1, level 3)

* Sat Nov 28 2026 LiteHTTPD <noreply@litehttpd.com> - 1.9.5-1.litehttpd
- Rebase patched OpenLiteSpeed build to v1.9.5 (litehttpd 2.5.0):
  - upstream 1.9.5: openat2/restrained docroot symlink confinement, native
    autoindex, cached HTTP Basic auth, Accept-Encoding: zstd, modsecurity
    tri-state (off/on/always), real set_resp_header error propagation
  - static zstd %{zstd_version} built from pinned SHA256 source (-DWITH_ZSTD=ON,
    explicit ZSTD_INCLUDE_DIR/ZSTD_LIBRARY pins, zero libzstd.so DT_NEEDED)
  - libmodsecurity upgraded 3.0.15 -> %{modsec_version} (owasp-modsecurity)
  - zero-fuzz, zero-offset OLS 1.9.5 patches (0001-0003; 0004 removed)
  - litehttpd 2.5.0: Phases 0-5 security hardening, FIFO O_NONBLOCK guards,
    0664 umask-002 policy with LITEHTTPD_STRICT_GROUP_WRITE=1 opt-in,
    server-side doc_root/file-scoped RateLimit/BruteForce SHM v3

* Sat Oct 31 2026 LiteHTTPD <noreply@web.casa> - 1.9.4-4.litehttpd
- Rebase patched OpenLiteSpeed build to v1.9.4 (litehttpd 2.4.0):
  - upstream 1.9.4: WebAdmin disabled by default; admin_php rebuilt for
    CVE-2026-109618 / CVE-2026-109619 (php2shell, CVSS 9.2); brotli
    1.2.1 for CVE-2026-111497; 103 Early Hints; server push dropped
  - upstream 1.9.3: CGI execution and protocol security hardening
  - upstream 1.9.2: HTTP/2 and HTTP/3 header validation, lsquic 4.9.3+
  - third-party pinned to 2f450154 (brotli v1.2.1 submodule)
  - litehttpd 2.4.0: BotChallenge codex-review fixes (URI-length gate
    bypass, 302-to-clean-URL after PoW, PoW overflow guard)

* Thu Jul 02 2026 LiteHTTPD <noreply@web.casa> - 1.9.1-4.litehttpd
- Add pinned source-cache mode for release builds:
  - litespeedtech/third-party pinned to commit %{third_party_commit}
  - PHP %{php_version} and php-litespeed %{lsapi_version} archives verified by SHA256
  - WebAdmin PHP build reuses cached PHP/LSAPI archives when provided
- Tighten build.sh error handling so real OLS build failures are not swallowed.
- Remove build-time generated WebAdmin adminpasswd from RPM/tgz artifacts.

* Wed Jul 01 2026 LiteHTTPD <noreply@web.casa> - 1.9.1-1.litehttpd
- Rebase patched OpenLiteSpeed build to v1.9.1:
  - upstream HTTP/2 and HTTP/3 protocol hardening
  - upstream general code hardening
  - upstream PCRE2 regex engine migration
- Fix RewriteRule LSIAPI guard so patched .htaccess RewriteRule execution
  is not disabled by an unconditional NULL return.

* Thu Jun 11 2026 LiteHTTPD <noreply@web.casa> - 1.8.5-3.litehttpd
- Security hardening (litehttpd module 2.1.4):
  - Fix Require user/group auth fail-open; Require user enforced, unknown
    Require forms fail closed (also inside RequireAny/RequireAll)
  - Confine AuthUserFile to the document root (O_NOFOLLOW + TOCTOU re-check)
  - BruteForceTrustedProxy gates X-Forwarded-For (anti-spoof)
  - SHM private segment names + magic guard; expression DoS/ReDoS guards
  - Build with stack-protector-strong, FORTIFY, full RELRO, noexecstack

* Tue Apr 07 2026 LiteHTTPD <noreply@web.casa> - 1.8.5-2.litehttpd
- Switch to fully static build (match official LiteSpeed approach)
- All third-party libs built from source via litespeedtech/third-party
- No more system -devel package dependencies
- Binary now ~9MB (was 37MB with dynamic linking)
- EL10 fully supported (pcre1 statically compiled)
- Add libxcrypt-compat requirement for EL10

* Sat Apr 04 2026 LiteHTTPD <noreply@web.casa> - 1.8.5-1.litehttpd
- OpenLiteSpeed v1.8.5 with LiteHTTPD patches
- Patch 0001: PHPConfig LSIAPI extensions
- Patch 0002: RewriteRule execution
- Patch 0003: readApacheConf embedded parser
- Patch 0004: Options -Indexes returns 403
