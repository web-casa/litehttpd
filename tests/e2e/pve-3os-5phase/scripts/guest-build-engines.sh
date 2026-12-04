#!/usr/bin/env bash
# ==============================================================================
# guest-build-engines.sh — Phase 1 Multi-Distro Homologous Build Script
#
# Targets: AlmaLinux 10.2, Ubuntu 26.04 LTS (GCC 15), Debian 13 (Trixie)
# Builds with `-j 3` to respect PVE host CPU/RAM headroom:
#   1. PHP 8.4.28 in 3 separate build directories (fpm, lsphp, mod_php apxs2)
#      + apcu-5.1.24 + redis-6.1.0 sharing /opt/php84/etc
#   2. Stock OpenLiteSpeed 1.9.5 -> /opt/lsws-stock
#   3. Patched OpenLiteSpeed 1.9.5 (patches 0001..0003, --fuzz=0) -> /opt/lsws-patched
#   4. LiteHTTPD v2.12.0 (strict -std=gnu11 -Wall -Wextra -Werror + pure-std Rust)
#      + .el10 RPM build verification on AlmaLinux 10
# ==============================================================================
set -euo pipefail

PVE_CACHE_URL="${PVE_CACHE_URL:-http://192.168.2.2:18888}"
BUILD_JOBS="${BUILD_JOBS:-3}"
WORK_ROOT="/opt/lab-build"
CACHE_DIR="/opt/lab-cache"
mkdir -p "$WORK_ROOT" "$CACHE_DIR"

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 1 Build on ${PRETTY_NAME} (ID=${ID}, VERSION_ID=${VERSION_ID:-unknown}) ==="

# 1. Install OS packages & create unprivileged `labweb` runtime account
if ! id -u labweb >/dev/null 2>&1; then
    useradd -r -s /sbin/nologin -d /srv/lab -m labweb
fi

if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    dnf -y install epel-release dnf-plugins-core
    /usr/bin/crb enable || dnf config-manager --set-enabled crb
    dnf -y install \
        gcc gcc-c++ libstdc++-static clang golang make cmake autoconf automake libtool bison perl which \
        patch git-core tar xz bzip2 unzip curl wget jq \
        python3 rpm-build systemd-rpm-macros rust cargo nftables iproute procps-ng psmisc lsof \
        policycoreutils-python-utils audit \
        httpd httpd-devel mod_ssl apr-devel apr-util-devel \
        openssl-devel pcre2-devel zlib-devel libzstd-devel expat-devel libcap-devel libaio-devel \
        libxcrypt-devel libxml2-devel sqlite-devel libcurl-devel \
        oniguruma-devel libzip-devel libpng-devel libjpeg-turbo-devel \
        libwebp-devel freetype-devel libicu-devel libxslt-devel \
        libsodium-devel bzip2-devel readline-devel systemd-devel \
        >/tmp/pkg-install.log 2>&1 || {
            tail -n 35 /tmp/pkg-install.log >&2
            exit 1
        }
    APXS_BIN="/usr/bin/apxs"
else
    OS_FAMILY="debian"
    export DEBIAN_FRONTEND=noninteractive
    systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
    if [[ "$ID" == "debian" ]] && [ -f /etc/apt/mirrors/debian.list ]; then
        [ -f /etc/apt/mirrors/debian.list.bak ] || cp -a /etc/apt/mirrors/debian.list /etc/apt/mirrors/debian.list.bak
        echo "https://mirrors.tuna.tsinghua.edu.cn/debian" > /etc/apt/mirrors/debian.list
        if [ -f /etc/apt/mirrors/debian-security.list ]; then
            [ -f /etc/apt/mirrors/debian-security.list.bak ] || cp -a /etc/apt/mirrors/debian-security.list /etc/apt/mirrors/debian-security.list.bak
            echo "https://mirrors.tuna.tsinghua.edu.cn/debian-security" > /etc/apt/mirrors/debian-security.list
        fi
    fi
    apt-get -o DPkg::Lock::Timeout=180 update -qq
    apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends \
        build-essential gcc g++ clang golang make cmake autoconf automake libtool bison perl \
        pkg-config patch git ca-certificates \
        tar xz-utils bzip2 unzip curl wget jq python3 rustc cargo \
        nftables iproute2 procps psmisc lsof apparmor-utils \
        apache2 apache2-dev libapr1-dev libaprutil1-dev \
        libssl-dev libpcre2-dev zlib1g-dev libexpat1-dev libcap-dev libaio-dev \
        libcrypt-dev libxml2-dev libsqlite3-dev libcurl4-openssl-dev \
        libonig-dev libzip-dev libpng-dev libjpeg-dev libwebp-dev \
        libfreetype-dev libicu-dev libxslt1-dev libsodium-dev \
        libbz2-dev libreadline-dev libbrotli-dev libzstd-dev \
        >/tmp/pkg-install.log 2>&1 || {
            tail -n 35 /tmp/pkg-install.log >&2
            exit 1
        }
    # Stop default distro apache2 so it never grabs 0.0.0.0:80
    systemctl disable --now apache2 >/dev/null 2>&1 || true
    APXS_BIN="/usr/bin/apxs"
fi

if [[ "$OS_FAMILY" == "rhel" ]]; then
    systemctl disable --now httpd >/dev/null 2>&1 || true
fi

echo "Toolchain versions: gcc=$(gcc -dumpfullversion) rustc=$(rustc --version) cmake=$(cmake --version | head -n1)"

# 2. Fetch byte-identical locked archives from PVE host cache & verify SHA-256
cd "$CACHE_DIR"
curl -fsSL -o LOCKFILE.phase1.sha256 "${PVE_CACHE_URL}/pkg-cache/LOCKFILE.phase1.sha256"
for f in php-8.4.28.tar.xz apcu-5.1.24.tgz redis-6.1.0.tgz openlitespeed-1.9.5.tgz; do
    [ -f "$f" ] || curl -fsSL -o "$f" "${PVE_CACHE_URL}/pkg-cache/${f}"
    expected="$(awk -v fn="$f" '$2 ~ ("(^|/)" fn "$") {print $1; exit}' LOCKFILE.phase1.sha256)"
    printf '%s  %s\n' "$expected" "$f" | sha256sum -c -
done

curl -fsSL -o litehttpd-v2.12.0.tar.gz "${PVE_CACHE_URL}/src/litehttpd-v2.12.0.tar.gz"
expected_lht="$(awk '$2 ~ /litehttpd-v2\.12\.0\.tar\.gz$/ {print $1; exit}' LOCKFILE.phase1.sha256)"
printf '%s  litehttpd-v2.12.0.tar.gz\n' "$expected_lht" | sha256sum -c -

rm -rf "$WORK_ROOT/litehttpd" "$WORK_ROOT/litehttpd-v2.12.0"
mkdir -p "$WORK_ROOT/litehttpd"
tar -xzf litehttpd-v2.12.0.tar.gz --strip-components=1 -C "$WORK_ROOT/litehttpd"

# 3. Build Homologous PHP 8.4.28 in 3 Separate Directories (fpm, lsphp, apxs2)
if [ ! -x /opt/php84/sbin/php-fpm ] || [ ! -x /opt/php84/bin/lsphp ] || \
   [ ! -x /opt/php84-apxs/bin/php-config ] || \
   [ ! -f "$(/opt/php84-apxs/bin/php-config --extension-dir 2>/dev/null || echo /nonexistent)/redis.so" ]; then
    echo "=== Building PHP 8.4.28 (3 separate build dirs: fpm, lsphp, apxs2) ==="
    if [ ! -d "$WORK_ROOT/php-8.4.28" ]; then
        tar -xJf "$CACHE_DIR/php-8.4.28.tar.xz" -C "$WORK_ROOT"
    fi

    COMMON_PHP_ARGS=(
        --with-config-file-path=/opt/php84/etc
        --with-config-file-scan-dir=/opt/php84/etc/conf.d
        --disable-debug
        --disable-phpdbg
        --enable-bcmath
        --enable-calendar
        --enable-exif
        --enable-ftp
        --enable-gd
        --enable-intl
        --enable-mbstring
        --enable-mysqlnd
        --enable-opcache
        --enable-pcntl
        --enable-shmop
        --enable-soap
        --enable-sockets
        --enable-sysvmsg
        --enable-sysvsem
        --enable-sysvshm
        --with-bz2
        --with-curl
        --with-freetype
        --with-jpeg
        --with-webp
        --with-mysqli=mysqlnd
        --with-openssl
        --with-pdo-mysql=mysqlnd
        --with-sodium
        --with-xsl
        --with-zip
        --with-zlib
    )

    # Pass 1: FPM + CLI -> /opt/php84
    if [ ! -x /opt/php84/sbin/php-fpm ]; then
        rm -rf "$WORK_ROOT/build-fpm"
        mkdir -p "$WORK_ROOT/build-fpm"
        pushd "$WORK_ROOT/build-fpm" >/dev/null
        "$WORK_ROOT/php-8.4.28/configure" --prefix=/opt/php84 \
            --enable-fpm --with-fpm-user=labweb --with-fpm-group=labweb --disable-cgi \
            "${COMMON_PHP_ARGS[@]}" >/tmp/php-fpm-conf.log 2>&1
        make -j"$BUILD_JOBS" >/tmp/php-fpm-make.log 2>&1
        make install >/tmp/php-fpm-install.log 2>&1
        popd >/dev/null
    fi

    EXT_DIR="$(/opt/php84/bin/php-config --extension-dir)"

    # Pass 2: LiteSpeed SAPI (lsphp) -> separate build dir, zero --enable-fpm mix!
    if [ ! -x /opt/php84/bin/lsphp ]; then
        if [ -x "$WORK_ROOT/build-lsphp/sapi/litespeed/lsphp" ]; then
            install -m 0755 "$WORK_ROOT/build-lsphp/sapi/litespeed/lsphp" /opt/php84/bin/lsphp
        else
            rm -rf "$WORK_ROOT/build-lsphp"
            mkdir -p "$WORK_ROOT/build-lsphp"
            pushd "$WORK_ROOT/build-lsphp" >/dev/null
            EXTENSION_DIR="$EXT_DIR" "$WORK_ROOT/php-8.4.28/configure" --prefix=/opt/php84-ls \
                --enable-litespeed --disable-cgi --disable-cli \
                "${COMMON_PHP_ARGS[@]}" >/tmp/php-ls-conf.log 2>&1
            make -j"$BUILD_JOBS" >/tmp/php-ls-make.log 2>&1
            install -m 0755 sapi/litespeed/lsphp /opt/php84/bin/lsphp
            popd >/dev/null
        fi
    fi

    # Pass 3: Apache 2 Handler (libphp.so via apxs2) -> separate build dir + matching ZTS/NTS extension dir!
    if [ ! -x /opt/php84-apxs/bin/php-config ]; then
        mkdir -p /opt/php84/lib
        if [ ! -f "$WORK_ROOT/build-apxs2/libs/libphp.so" ] && [ ! -f "$WORK_ROOT/build-apxs2/.libs/libphp.so" ]; then
            rm -rf "$WORK_ROOT/build-apxs2" /opt/php84-apxs
            mkdir -p "$WORK_ROOT/build-apxs2"
            pushd "$WORK_ROOT/build-apxs2" >/dev/null
            "$WORK_ROOT/php-8.4.28/configure" --prefix=/opt/php84-apxs \
                --with-apxs2="$APXS_BIN" --disable-cgi \
                "${COMMON_PHP_ARGS[@]}" >/tmp/php-apxs-conf.log 2>&1
            make -j"$BUILD_JOBS" >/tmp/php-apxs-make.log 2>&1
            popd >/dev/null
        fi
        pushd "$WORK_ROOT/build-apxs2" >/dev/null
        if [ -f libs/libphp.so ]; then
            install -m 0755 libs/libphp.so /opt/php84/lib/libphp84.so
        else
            install -m 0755 .libs/libphp.so /opt/php84/lib/libphp84.so
        fi
        make install-cli install-build install-headers install-modules install-programs >/tmp/php-apxs-install.log 2>&1
        popd >/dev/null
    fi

    # Build PECL apcu-5.1.24 & redis-6.1.0 for both /opt/php84 (FPM+LSPHP) and /opt/php84-apxs (mod_php)
    for php_pfx in /opt/php84 /opt/php84-apxs; do
        pfx_ext_dir="$("${php_pfx}/bin/php-config" --extension-dir)"
        if [ -f "${pfx_ext_dir}/apcu.so" ] && [ -f "${pfx_ext_dir}/redis.so" ]; then
            continue
        fi
        for pecl_base in apcu-5.1.24 redis-6.1.0; do
            rm -rf "${WORK_ROOT:?}/${pecl_base}"
            tar -xzf "${CACHE_DIR}/${pecl_base}.tgz" -C "$WORK_ROOT"
            pushd "${WORK_ROOT}/${pecl_base}" >/dev/null
            "${php_pfx}/bin/phpize" >/dev/null
            ./configure --with-php-config="${php_pfx}/bin/php-config" >/tmp/${pecl_base}-conf.log 2>&1
            make -j"$BUILD_JOBS" >/tmp/${pecl_base}-make.log 2>&1
            make install >/dev/null
            popd >/dev/null
        done
    done

    install -d -m 0755 /opt/php84/etc/conf.d
    cp "$WORK_ROOT/php-8.4.28/php.ini-production" /opt/php84/etc/php.ini
    cat > /opt/php84/etc/conf.d/10-lab.ini <<EOF
zend_extension=opcache.so
extension=apcu.so
extension=redis.so
apc.enabled=1
apc.enable_cli=1
opcache.enable=1
pcre.jit=0
memory_limit=256M
upload_max_filesize=64M
post_max_size=64M
date.timezone=UTC
expose_php=Off
EOF
    rm -rf "$WORK_ROOT/php-8.4.28" "$WORK_ROOT/build-fpm" "$WORK_ROOT/build-lsphp" "$WORK_ROOT/build-apxs2"
fi

# 4. Install Stock OLS 1.9.5 (/opt/lsws-stock) & Build Patched OLS 1.9.5 (/opt/lsws-patched)
install_ols_layout() {
    local target_prefix="$1"
    if [ ! -d "$target_prefix/conf" ]; then
        rm -rf "$WORK_ROOT/openlitespeed"
        tar -xzf "$CACHE_DIR/openlitespeed-1.9.5.tgz" -C "$WORK_ROOT"
        sed -i "s|^OLS_HOME=.*|OLS_HOME=${target_prefix}|" "$WORK_ROOT/openlitespeed/install.sh" || true
        pushd "$WORK_ROOT/openlitespeed" >/dev/null
        # Configure install.conf to install into custom prefix without starting default service
        sed -i \
            -e "s|^LSWS_HOME=.*|LSWS_HOME=${target_prefix}|" \
            -e "s|^USER=.*|USER=labweb|" \
            -e "s|^GROUP=.*|GROUP=labweb|" \
            -e "s|^INST_USER=.*|INST_USER=labweb|" \
            -e "s|^INST_GROUP=.*|INST_GROUP=labweb|" \
            install.sh 2>/dev/null || true
        bash install.sh >/tmp/ols-layout-install.log 2>&1 || true
        popd >/dev/null
        # If upstream install.sh hardcoded /usr/local/lsws, relocate cleanly
        if [ ! -d "$target_prefix/conf" ] && [ -d /usr/local/lsws/conf ]; then
            /usr/local/lsws/bin/lswsctrl stop >/dev/null 2>&1 || true
            systemctl disable --now lsws >/dev/null 2>&1 || true
            rm -rf "$target_prefix"
            mv /usr/local/lsws "$target_prefix"
        fi
        rm -rf "$WORK_ROOT/openlitespeed"
    fi
}

install_ols_layout /opt/lsws-stock
install_ols_layout /opt/lsws-patched
systemctl disable --now lsws lshttpd >/dev/null 2>&1 || true

PATCH_SET_KEY="$(cat \
    "$WORK_ROOT/litehttpd/patches/0001-lsiapi-phpconfig.patch" \
    "$WORK_ROOT/litehttpd/patches/0002-lsiapi-rewrite.patch" \
    "$WORK_ROOT/litehttpd/patches/0003-readapacheconf.patch" \
    "$WORK_ROOT/litehttpd/tools/apacheconf_parser.c" \
    "$WORK_ROOT/litehttpd/tools/apacheconf_parser.h" \
    "$WORK_ROOT/litehttpd/tools/ols_config_writer.c" \
    "$WORK_ROOT/litehttpd/tools/ols_config_writer.h" | sha256sum | awk '{print $1}')"

if [ "$(cat /opt/lsws-patched/bin/openlitespeed.patch_key 2>/dev/null || true)" != "$PATCH_SET_KEY" ] || \
   [ ! -f /opt/lsws-patched/bin/openlitespeed.patched_ok ]; then
    echo "=== Cloning/Extracting OLS v1.9.5 & Building Patched OLS (patches 0001..0003, key=${PATCH_SET_KEY:0:12}) ==="
    rm -rf "$WORK_ROOT/ols-src"
    if curl -fsSI "${PVE_CACHE_URL}/pkg-cache/ols-1.9.5-src.tar.gz" >/dev/null 2>&1; then
        [ -f "$CACHE_DIR/ols-1.9.5-src.tar.gz" ] || curl -fsSL -o "$CACHE_DIR/ols-1.9.5-src.tar.gz" "${PVE_CACHE_URL}/pkg-cache/ols-1.9.5-src.tar.gz"
        exp_ols_src="$(awk '$2 ~ /(^|\/)ols-1\.9\.5-src\.tar\.gz$/ {print $1; exit}' "$CACHE_DIR/LOCKFILE.phase1.sha256")"
        [ -n "$exp_ols_src" ]
        (cd "$CACHE_DIR" && printf '%s  ols-1.9.5-src.tar.gz\n' "$exp_ols_src" | sha256sum -c -)
        tar -xzf "$CACHE_DIR/ols-1.9.5-src.tar.gz" -C "$WORK_ROOT"
    else
        git clone --depth 1 --recurse-submodules --branch v1.9.5 \
            https://github.com/litespeedtech/openlitespeed.git "$WORK_ROOT/ols-src"
    fi
    pushd "$WORK_ROOT/ols-src" >/dev/null
    cp "$WORK_ROOT/litehttpd/tools/apacheconf_parser.c" \
       "$WORK_ROOT/litehttpd/tools/apacheconf_parser.h" \
       "$WORK_ROOT/litehttpd/tools/ols_config_writer.c" \
       "$WORK_ROOT/litehttpd/tools/ols_config_writer.h" src/main/
    for pfile in \
        "$WORK_ROOT/litehttpd/patches/0001-lsiapi-phpconfig.patch" \
        "$WORK_ROOT/litehttpd/patches/0002-lsiapi-rewrite.patch" \
        "$WORK_ROOT/litehttpd/patches/0003-readapacheconf.patch"; do
        pout="$(patch -p1 --fuzz=0 < "$pfile")"
        printf '%s\n' "$pout"
        if grep -qi 'offset' <<<"$pout"; then
            echo "FATAL: non-zero offset applying ${pfile}!" >&2
            exit 1
        fi
    done
    popd >/dev/null

    pushd "$WORK_ROOT/ols-src" >/dev/null
    GCC_MAJOR="$(gcc -dumpversion | cut -d. -f1)"
    OLS_EXTRA_C_FLAGS="-O2"
    if [ "$GCC_MAJOR" -ge 15 ]; then
        echo "GCC ${GCC_MAJOR} detected: using -std=gnu17 for legacy OLS third-party C targets"
        OLS_EXTRA_C_FLAGS="-O2 -std=gnu17"
    fi

    # Build pinned OLS third-party core static libs (commit 2f45015407c5c4baa5bbe30d7a37c2f82ec050a3)
    # Consumes SHA256-verified tarballs cached on PVE host (zero unshallow GitHub clones / zero dead pagure URLs!)
    TP_DIR="$WORK_ROOT/third-party"
    if [ ! -f "$TP_DIR/include/udns.h" ] || [ ! -f "$TP_DIR/lib64/libssl.a" ] || [ ! -f "$TP_DIR/lib64/libxml2.a" ]; then
        echo "=== Building OLS pinned third-party core static libraries ==="
        for tp_arc in \
            boringssl-8b43ff0f72137b31b23d482f0b2344186d797b03.tar.gz \
            libaio-0.3.113.tar.gz \
            pcre-8.45.tar.gz \
            pcre2-10.45.tar.gz \
            libxml2-2.15.3.tar.xz \
            libbcrypt-55ff64349dec3012cfbbb1c4f92d4dbd46920213.tar.gz; do
            [ -f "$CACHE_DIR/$tp_arc" ] || curl -fsSL -o "$CACHE_DIR/$tp_arc" "${PVE_CACHE_URL}/pkg-cache/${tp_arc}"
            exp_tp="$(awk -v fn="$tp_arc" '$2 ~ ("(^|/)" fn "$") {print $1; exit}' "$CACHE_DIR/LOCKFILE.phase1.sha256")"
            (cd "$CACHE_DIR" && printf '%s  %s\n' "$exp_tp" "$tp_arc" | sha256sum -c -)
        done

        if [ "$(git -C "$TP_DIR" rev-parse HEAD 2>/dev/null || true)" != "2f45015407c5c4baa5bbe30d7a37c2f82ec050a3" ]; then
            rm -rf "$TP_DIR"
            if curl -fsSI "${PVE_CACHE_URL}/pkg-cache/third-party-2f450154.tar.gz" >/dev/null 2>&1; then
                [ -f "$CACHE_DIR/third-party-2f450154.tar.gz" ] || curl -fsSL -o "$CACHE_DIR/third-party-2f450154.tar.gz" "${PVE_CACHE_URL}/pkg-cache/third-party-2f450154.tar.gz"
                exp_tp_repo="$(awk '$2 ~ /(^|\/)third-party-2f450154\.tar\.gz$/ {print $1; exit}' "$CACHE_DIR/LOCKFILE.phase1.sha256")"
                [ -n "$exp_tp_repo" ]
                (cd "$CACHE_DIR" && printf '%s  third-party-2f450154.tar.gz\n' "$exp_tp_repo" | sha256sum -c -)
                tar -xzf "$CACHE_DIR/third-party-2f450154.tar.gz" -C "$WORK_ROOT"
            else
                mkdir -p "$TP_DIR"
                git -C "$TP_DIR" init >/dev/null
                git -C "$TP_DIR" remote add origin https://github.com/litespeedtech/third-party.git
                git -C "$TP_DIR" fetch --depth 1 origin 2f45015407c5c4baa5bbe30d7a37c2f82ec050a3 >/tmp/tp-fetch.log 2>&1
                git -C "$TP_DIR" checkout --detach 2f45015407c5c4baa5bbe30d7a37c2f82ec050a3 >/dev/null 2>&1
                git -C "$TP_DIR" submodule update --init --depth 1 --jobs 1 >/tmp/tp-submod.log 2>&1
                for repo in src/libexpat src/ip2loc src/libmaxminddb; do
                    if [ -d "$TP_DIR/$repo" ]; then
                        git -C "$TP_DIR/$repo" fetch --tags --force >/dev/null 2>&1 || true
                    fi
                done
            fi
        fi
        mkdir -p "$TP_DIR/lib64" "$TP_DIR/include" "$TP_DIR/src"
        [ -e "$TP_DIR/lib" ] || ln -s lib64 "$TP_DIR/lib"

        pushd "$TP_DIR/script" >/dev/null
        # Export CMAKE_POLICY_VERSION_MINIMUM=3.5 for CMake 3.31+ / CMake 4.0 (EL10 & Ubuntu 26.04)
        export CMAKE_POLICY_VERSION_MINIMUM=3.5
        sed -i \
            -e 's/^[[:space:]]*git pull[[:space:]]*$/true/' \
            -e 's/^[[:space:]]*git fetch.*$/true/' \
            -e 's/^[[:space:]]*git checkout .*$/true/' \
            -e 's/^[[:space:]]*mkdir out$/rm -rf out \&\& mkdir -p out/' \
            -e 's/^[[:space:]]*mkdir build$/rm -rf build \&\& mkdir -p build/' \
            ./build_*.sh
        sed -i -e 's/-DEXPAT_SHARED_LIBS=OFF/-DEXPAT_SHARED_LIBS=OFF -DEXPAT_BUILD_DOCS=OFF -DEXPAT_BUILD_EXAMPLES=OFF -DEXPAT_BUILD_TESTS=OFF -DEXPAT_BUILD_TOOLS=OFF/' ./build_expat.sh
        cat > ./build_udns.sh <<'UDNS_EOF'
#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
PREFIX="$(pwd)"
cd "$PREFIX/src/udns"
make distclean >/dev/null 2>&1 || rm -f config.h config.status Makefile ./*.o ./*.a dnsget rblcheck ex-rdns
CC="gcc -std=gnu17 -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=incompatible-pointer-types -Wno-error=return-mismatch -Wno-error=int-conversion" \
    CFLAGS="-g -Wall -W -O2 -fPIC" ./configure --disable-ipv6
grep -q "HAVE_INET_PTON_NTOP" config.h
make -j"$(nproc)" libudns.a
cp udns.h "$PREFIX/include/"
cp libudns.a "$PREFIX/lib64/"
ranlib "$PREFIX/lib64/libudns.a"
UDNS_EOF
        chmod +x ./build_udns.sh

        cat > ./build_bssl.sh <<BSSL_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf boringssl boringssl-8b43ff0f72137b31b23d482f0b2344186d797b03
tar -xzf "${CACHE_DIR}/boringssl-8b43ff0f72137b31b23d482f0b2344186d797b03.tar.gz"
mv boringssl-8b43ff0f72137b31b23d482f0b2344186d797b03 boringssl
cd boringssl
patch -p1 < ../../patches/boringssl/bssl_lstls.patch
sed -i -e "s/-Werror//g" CMakeLists.txt
mkdir build && cd build
cmake ../ -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS="-fPIC" -DCMAKE_CXX_FLAGS="-fPIC"
cmake --build . --target crypto ssl decrepit -j"\$(nproc)"
for t in crypto ssl decrepit; do
    if [ -f "lib\${t}.a" ]; then cp "lib\${t}.a" ../../../lib64/; else cp "\${t}/lib\${t}.a" ../../../lib64/; fi
done
cd ..
cp -r include/openssl ../../include/
BSSL_EOF

        cat > ./build_libaio.sh <<AIO_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf libaio-0.3.113 libaio-libaio-0.3.113
tar -xzf "${CACHE_DIR}/libaio-0.3.113.tar.gz"
[ -d libaio-libaio-0.3.113 ] && mv libaio-libaio-0.3.113 libaio-0.3.113
cd libaio-0.3.113
make prefix="\$PREFIX" install
rm -f "\$PREFIX"/lib/libaio.so* "\$PREFIX"/lib64/libaio.so*
AIO_EOF

        cat > ./build_pcre.sh <<PCRE_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf pcre-8.45
tar -xzf "${CACHE_DIR}/pcre-8.45.tar.gz"
cd pcre-8.45
./configure --prefix="\$PREFIX" --libdir="\$PREFIX/lib64" --enable-jit --enable-unicode-properties --enable-utf --with-pic --with-match-limit=100000 --enable-shared=no
make -j"\$(nproc)" install
PCRE_EOF

        cat > ./build_pcre2.sh <<PCRE2_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf pcre2-10.45
tar -xzf "${CACHE_DIR}/pcre2-10.45.tar.gz"
cd pcre2-10.45
./configure --prefix="\$PREFIX" --libdir="\$PREFIX/lib64" --enable-jit --enable-pcre2-8 --enable-unicode --with-pic --with-match-limit=100000 --enable-shared=no --enable-static
make -j"\$(nproc)" install
PCRE2_EOF

        cat > ./build_bcrypt.sh <<BCRYPT_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf libbcrypt libbcrypt-55ff64349dec3012cfbbb1c4f92d4dbd46920213
tar -xzf "${CACHE_DIR}/libbcrypt-55ff64349dec3012cfbbb1c4f92d4dbd46920213.tar.gz"
mv libbcrypt-55ff64349dec3012cfbbb1c4f92d4dbd46920213 libbcrypt
cd libbcrypt
make -j"\$(nproc)" CC="gcc -std=gnu17"
cp bcrypt.a "\$PREFIX/lib64/libbcrypt.a"
cp crypt_blowfish.h bcrypt.h "\$PREFIX/include/" 2>/dev/null || cp bcrypt.h "\$PREFIX/include/"
BCRYPT_EOF

        cat > ./build_libxml2.sh <<XML2_EOF
#!/usr/bin/env bash
set -euo pipefail
cd "\$(dirname "\$0")/.."
PREFIX="\$(pwd)"
cd "\$PREFIX/src"
rm -rf libxml2 libxml2-2.15.3
tar -xJf "${CACHE_DIR}/libxml2-2.15.3.tar.xz"
cd libxml2-2.15.3
CPPFLAGS="-fPIC \${CPPFLAGS:-}" ./configure --prefix="\$PREFIX" --libdir="\$PREFIX/lib64" --with-python=no --disable-shared --with-lzma=no
make -j"\$(nproc)"
test -f ./.libs/libxml2.a
make install
XML2_EOF

        chmod +x ./build_bssl.sh ./build_libaio.sh ./build_pcre.sh ./build_pcre2.sh ./build_bcrypt.sh ./build_libxml2.sh

        SHIM_BIN="$(mktemp -d /tmp/nproc-shim.XXXXXX)"
        printf '#!/usr/bin/env bash\necho "%s"\n' "$BUILD_JOBS" > "$SHIM_BIN/nproc"
        chmod +x "$SHIM_BIN/nproc"

        tp_lib_built() {
            case "$1" in
                brotli) [ -f "$TP_DIR/lib64/libbrotlidec.a" ] || [ -f "$TP_DIR/lib64/libbrotlidec-static.a" ] ;;
                zlib) [ -f "$TP_DIR/lib64/libz.a" ] ;;
                bssl) [ -f "$TP_DIR/lib64/libssl.a" ] && [ -f "$TP_DIR/lib64/libcrypto.a" ] ;;
                bcrypt) [ -f "$TP_DIR/lib64/libbcrypt.a" ] ;;
                expat) [ -f "$TP_DIR/lib64/libexpat.a" ] ;;
                libaio) [ -f "$TP_DIR/lib64/libaio.a" ] ;;
                ip2loc) [ -f "$TP_DIR/lib64/libIP2Location.a" ] ;;
                libmaxminddb) [ -f "$TP_DIR/lib64/libmaxminddb.a" ] ;;
                pcre) [ -f "$TP_DIR/lib64/libpcre.a" ] ;;
                pcre2) [ -f "$TP_DIR/lib64/libpcre2-8.a" ] ;;
                libxml2) [ -f "$TP_DIR/lib64/libxml2.a" ] ;;
                udns) [ -f "$TP_DIR/include/udns.h" ] && [ -f "$TP_DIR/lib64/libudns.a" ] ;;
                *) return 1 ;;
            esac
        }

        for tp_lib in brotli zlib bssl bcrypt expat libaio ip2loc libmaxminddb pcre pcre2 libxml2 udns; do
            if tp_lib_built "$tp_lib"; then
                echo "  -> third-party/${tp_lib} already built, reusing"
                continue
            fi
            echo "  -> third-party/build_${tp_lib}.sh"
            PATH="$SHIM_BIN:$PATH" CFLAGS="$OLS_EXTRA_C_FLAGS -fPIC" CXXFLAGS="-O2 -fPIC" \
                bash -e "./build_${tp_lib}.sh" >"/tmp/tp-${tp_lib}.log" 2>&1 || {
                    rm -rf "$SHIM_BIN"
                    echo "FATAL: third-party build_${tp_lib}.sh failed:" >&2
                    tail -n 40 "/tmp/tp-${tp_lib}.log" >&2
                    exit 1
                }
        done
        rm -rf "$SHIM_BIN"
        popd >/dev/null
        test -f "$TP_DIR/include/udns.h"
        test -f "$TP_DIR/lib/libssl.a"
    fi

    # Clean explicit CMake build of Patched OLS core + cache/gzip modules (no lua/modsec/pagespeed)
    git submodule update --init --recursive >/dev/null 2>&1 || true
    if [ ! -f build/CMakeCache.txt ]; then
        cmake -B build \
            -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
            -DCMAKE_BUILD_TYPE=RelWithDebInfo \
            -DCMAKE_C_FLAGS="$OLS_EXTRA_C_FLAGS" \
            -DCMAKE_CXX_FLAGS="-O2" \
            -DMOD_PAGESPEED=OFF \
            -DMOD_SECURITY=OFF \
            -DMOD_LUA=OFF >/tmp/ols-cmake.log 2>&1 || {
                cat /tmp/ols-cmake.log >&2
                exit 1
            }
    fi
    cmake --build build -j "$BUILD_JOBS" >/tmp/ols-make.log 2>&1 || {
        grep -n -C 3 -E "error:|undefined reference" /tmp/ols-make.log >&2 || true
        tail -n 45 /tmp/ols-make.log >&2
        exit 1
    }

    test -x build/src/openlitespeed
    nm -D build/src/openlitespeed | grep -c "litehttpd_get_abi_info" >/dev/null || {
        echo "FATAL: Patch 0001 ABI symbol (litehttpd_get_abi_info) missing from compiled openlitespeed!" >&2
        exit 1
    }
    nm -D build/src/openlitespeed | grep -c "litehttpd_lsiapi_extensions_v1" >/dev/null || {
        echo "FATAL: Patch 0001/0002 extension symbol (litehttpd_lsiapi_extensions_v1) missing from compiled openlitespeed!" >&2
        exit 1
    }
    strings build/src/openlitespeed | grep -c "readApacheConf: parsing" >/dev/null || {
        echo "FATAL: Patch 0003 (readApacheConf) missing from compiled openlitespeed!" >&2
        exit 1
    }
    install -m 0755 build/src/openlitespeed /opt/lsws-patched/bin/openlitespeed
    ln -sfn openlitespeed /opt/lsws-patched/bin/lshttpd
    find build/src/modules -name '*.so' -exec install -m 0755 {} /opt/lsws-patched/modules/ \; 2>/dev/null || true
    sha256sum /opt/lsws-patched/bin/openlitespeed > /opt/lsws-patched/bin/openlitespeed.patched_ok
    printf '%s\n' "$PATCH_SET_KEY" > /opt/lsws-patched/bin/openlitespeed.patch_key
    popd >/dev/null
    rm -rf "$WORK_ROOT/ols-src" "$WORK_ROOT/third-party"
fi

# 5. Build & Install LiteHTTPD v2.12.0 (Strict -std=gnu11 -Wall -Wextra -Werror + Offline Rust)
LHT_SRC_KEY="$(sha256sum "$CACHE_DIR/litehttpd-v2.12.0.tar.gz" | awk '{print $1}')"
if [ "$(cat /opt/lsws-patched/modules/litehttpd_htaccess.src_key 2>/dev/null || true)" != "$LHT_SRC_KEY" ] || \
   [ ! -f /opt/lsws-patched/modules/litehttpd_htaccess.sha256 ] || \
   [ ! -x /usr/local/sbin/litehttpd-firewalld ]; then
    echo "=== Building LiteHTTPD v2.12.0 Full Suite (src_key=${LHT_SRC_KEY:0:12}) ==="
    pushd "$WORK_ROOT/litehttpd" >/dev/null
    grep -Fx 'version = 3' rust/Cargo.lock firewalld/Cargo.lock >/dev/null

    cargo build --release --offline --locked --manifest-path rust/Cargo.toml --workspace -j "$BUILD_JOBS"
    cargo build --release --offline --locked --manifest-path firewalld/Cargo.toml -j "$BUILD_JOBS"

    rm -rf build-rel
    cmake -B build-rel -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_FLAGS="-O2 -DNDEBUG -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Werror" \
        -DBUILD_TESTING=OFF
    cmake --build build-rel -j "$BUILD_JOBS" --target litehttpd_htaccess litehttpd-confconv litehttpd-explain

    GIT_SHA="${LHT_SRC_KEY:0:12}"
    install -d -m 0755 /opt/lsws-patched/modules /etc/litehttpd /run/litehttpd
    SO_VER_PATH="/opt/lsws-patched/modules/litehttpd_htaccess.so.${GIT_SHA}"
    install -m 0755 build-rel/litehttpd_htaccess.so "$SO_VER_PATH"
    strip --strip-unneeded "$SO_VER_PATH"
    ln -sfn "litehttpd_htaccess.so.${GIT_SHA}" /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp
    mv -Tf /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp /opt/lsws-patched/modules/litehttpd_htaccess.so
    sha256sum "$SO_VER_PATH" > /opt/lsws-patched/modules/litehttpd_htaccess.sha256
    printf '%s\n' "$LHT_SRC_KEY" > /opt/lsws-patched/modules/litehttpd_htaccess.src_key

    install -m 0755 build-rel/litehttpd-confconv /usr/local/bin/litehttpd-confconv
    install -m 0755 build-rel/litehttpd-explain /usr/local/bin/litehttpd-explain
    install -m 0755 rust/target/release/litehttpd-audit /usr/local/bin/litehttpd-audit
    install -m 0755 rust/target/release/litehttpd-policy /usr/local/bin/litehttpd-policy
    install -m 0755 tools/update-verified-bots.sh /usr/local/bin/litehttpd-update-verified-bots
    install -m 0755 firewalld/target/release/litehttpd-firewalld /usr/local/sbin/litehttpd-firewalld

    # On AlmaLinux 10, also verify RPM spec packaging (.el10.x86_64.rpm)
    if [[ "$OS_FAMILY" == "rhel" ]]; then
        echo "=== Verifying AlmaLinux 10 (.el10) RPM Build from packaging/litehttpd.spec ==="
        RPM_TOP="$WORK_ROOT/rpmbuild"
        rm -rf "$RPM_TOP"
        mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
        tar -czf "$RPM_TOP/SOURCES/litehttpd-2.12.0.tar.gz" \
            --exclude='./build-rel' \
            --exclude='./rust/target' \
            --exclude='./firewalld/target' \
            --transform='s|^\.|litehttpd-2.12.0|' .
        cp packaging/litehttpd.spec "$RPM_TOP/SPECS/"
        rpmbuild --define "_topdir $RPM_TOP" -bb "$RPM_TOP/SPECS/litehttpd.spec" >/tmp/rpmbuild-el10.log 2>&1
        ls -lh "$RPM_TOP"/RPMS/x86_64/*.rpm
    fi
    popd >/dev/null
fi

echo "=== Phase 1 Build Completed Successfully on ${PRETTY_NAME} ==="
