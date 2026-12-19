#!/bin/bash
# LiteHTTPD Package Repository Setup (RPM: EL8/9/10 + APT: Debian 13 / Ubuntu 26.04)
# Usage: curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash

set -euo pipefail

REPO_URL="${REPO_URL:-https://rpms.litehttpd.com}"
REPO_URL="${REPO_URL%/}"
if ! printf '%s\n' "$REPO_URL" | grep -Eq '^https?://[A-Za-z0-9._~:/@+-]+$'; then
    echo "Error: Invalid REPO_URL: $REPO_URL" >&2
    exit 1
fi
GPG_KEY_URL="$REPO_URL/RPM-GPG-KEY-litehttpd"
APT_KEYRING_URL="$REPO_URL/litehttpd-archive-keyring.gpg"

echo "=== LiteHTTPD Package Repository Setup ==="

if [ ! -f /etc/os-release ]; then
    echo "Error: Cannot detect OS version (/etc/os-release missing)" >&2
    exit 1
fi

# shellcheck source=/dev/null
. /etc/os-release

ID="${ID:-}"
ID_LIKE="${ID_LIKE:-}"
VERSION_ID="${VERSION_ID:-}"
VERSION_CODENAME="${VERSION_CODENAME:-}"
ARCH="$(uname -m)"

download_to() {
    local url="$1"
    local dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "Error: curl or wget is required to download repository key" >&2
        exit 1
    fi
}

setup_apt_repo() {
    local suite="$1"
    local deb_arch=""

    case "$ARCH" in
        x86_64)  deb_arch="amd64" ;;
        aarch64) deb_arch="arm64" ;;
        *)
            echo "Error: Unsupported architecture: $ARCH (supported: x86_64, aarch64)" >&2
            exit 1
            ;;
    esac

    echo "Detected: ${PRETTY_NAME:-$ID $suite} (${deb_arch})"
    echo "Installing GPG keyring..."
    mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
    local tmp_key
    tmp_key="$(mktemp)"
    trap 'rm -f "$tmp_key"' EXIT
    download_to "$APT_KEYRING_URL" "$tmp_key"
    install -m 0644 "$tmp_key" /usr/share/keyrings/litehttpd-archive-keyring.gpg
    rm -f "$tmp_key"
    trap - EXIT

    # Remove legacy one-line .list if present so DEB822 .sources is authoritative.
    rm -f /etc/apt/sources.list.d/litehttpd.list

    cat > /etc/apt/sources.list.d/litehttpd.sources << EOF
Types: deb
URIs: ${REPO_URL}/apt
Suites: ${suite}
Components: main
Architectures: ${deb_arch}
Signed-By: /usr/share/keyrings/litehttpd-archive-keyring.gpg
EOF
    chmod 0644 /etc/apt/sources.list.d/litehttpd.sources

    echo "Repository configured: /etc/apt/sources.list.d/litehttpd.sources"
    echo "Updating APT package index..."
    apt-get update -o Dir::Etc::sourcelist=/dev/null \
        -o Dir::Etc::sourceparts="/etc/apt/sources.list.d" \
        -o APT::Get::List-Cleanup=0 || apt-get update
    echo ""
    echo "Install LiteHTTPD (Full mode - patched OLS + module + CLIs):"
    echo "  apt install openlitespeed-litehttpd"
    echo ""
    echo "Or install standalone module only (for existing stock OpenLiteSpeed):"
    echo "  apt install litehttpd"
    echo ""
    echo "Optional zero-PHP HTTPS/UDS control panel:"
    echo "  apt install litehttpd-admin"
    echo ""
    echo "Done!"
}

setup_rpm_repo() {
    local MAJOR
    MAJOR="$(printf '%s\n' "$VERSION_ID" | cut -d. -f1)"

    if [ "$MAJOR" != "8" ] && [ "$MAJOR" != "9" ] && [ "$MAJOR" != "10" ]; then
        echo "Error: Unsupported EL version: $MAJOR (supported: 8, 9, 10)" >&2
        exit 1
    fi

    if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "aarch64" ]; then
        echo "Error: Unsupported architecture: $ARCH (supported: x86_64, aarch64)" >&2
        exit 1
    fi

    echo "Detected: EL${MAJOR} ${ARCH}"
    echo "Importing GPG key..."
    rpm --import "$GPG_KEY_URL"

    cat > /etc/yum.repos.d/litehttpd.repo << EOF
[litehttpd]
name=LiteHTTPD - EL${MAJOR} (${ARCH})
baseurl=${REPO_URL}/el${MAJOR}/${ARCH}/
gpgcheck=1
repo_gpgcheck=1
gpgkey=${GPG_KEY_URL}
enabled=1
EOF

    echo "Repository configured: /etc/yum.repos.d/litehttpd.repo"
    echo ""
    echo "Install LiteHTTPD (Full mode - patched OLS + module + CLIs):"
    echo "  dnf install openlitespeed-litehttpd"
    echo ""
    echo "Or install standalone module only (for existing stock OpenLiteSpeed):"
    echo "  dnf install litehttpd"
    echo ""
    echo "Optional zero-PHP HTTPS/UDS control panel:"
    echo "  dnf install litehttpd-admin"
    echo ""
    echo "Done!"
}

case "$ID" in
    debian)
        if [ "$VERSION_CODENAME" = "trixie" ] || [ "${VERSION_ID%%.*}" = "13" ]; then
            setup_apt_repo "trixie"
            exit 0
        fi
        echo "Error: Unsupported Debian release: ${VERSION_CODENAME:-$VERSION_ID} (supported: Debian 13 / trixie)" >&2
        exit 1
        ;;
    ubuntu)
        if [ "$VERSION_CODENAME" = "resolute" ] || [ "$VERSION_ID" = "26.04" ]; then
            setup_apt_repo "resolute"
            exit 0
        fi
        echo "Error: Unsupported Ubuntu release: ${VERSION_CODENAME:-$VERSION_ID} (supported: Ubuntu 26.04 LTS / resolute)" >&2
        exit 1
        ;;
    almalinux|rocky|rhel|centos|ol|eurolinux|cloudlinux|virtuozzo)
        setup_rpm_repo
        exit 0
        ;;
    *)
        case " $ID_LIKE " in
            *" rhel "* | *" centos "* | *" fedora "*)
                setup_rpm_repo
                exit 0
                ;;
        esac
        echo "Error: Unsupported OS: ${PRETTY_NAME:-$ID} (supported: EL 8/9/10, Debian 13 trixie, Ubuntu 26.04 resolute)" >&2
        exit 1
        ;;
esac
