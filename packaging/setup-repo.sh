#!/bin/bash
# LiteHTTPD Package Repository Setup (RPM: EL8/9/10 + APT: Debian 13 / Ubuntu 26.04)
# Usage:
#   curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
#   # Or download, inspect, and preview first (recommended for security-sensitive hosts):
#   curl --proto '=https' --tlsv1.2 -fsSLo setup.sh https://rpms.litehttpd.com/setup.sh
#   less setup.sh && bash setup.sh --dry-run && sudo bash setup.sh
#
# Trust model note:
#   Pinning EXPECTED_GPG_FPR / EXPECTED_GPG_SHA256 / EXPECTED_KEYRING_SHA256
#   prevents a compromised mirror/CDN from substituting a malicious repository
#   signing key or smuggling extra keys into the keyring. Piping a remote URL
#   directly into `curl | bash` still trusts the initial HTTPS script transport.

set -euo pipefail

EXPECTED_GPG_FPR="968585603CE000E95358AA13A7FCE4474D334226"
EXPECTED_GPG_SHA256="0d07678c8499b712ff1ab2581db373a7d1e2f7a76892adc7bd326d61fc8e6cbf"
EXPECTED_KEYRING_SHA256="93732fc2344ab94a76ef46979c8d796e1bf4f61747cbe09c1e89dd403a708a09"

DRY_RUN=0

usage() {
    cat <<'USAGE'
Usage: setup-repo.sh [--dry-run] [-h|--help]

Options:
  --dry-run   Detect OS/arch, validate REPO_URL, and print pinned GPG fingerprint
              and target file paths without requiring root or modifying disk.
  -h, --help  Show this help message.

Environment:
  REPO_URL    Repository base URL (strict HTTPS only).
              Default: https://rpms.litehttpd.com
USAGE
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

validate_repo_url() {
    local url="$1"
    # Reject empty strings and control characters (including embedded CR/LF) BEFORE regex matching.
    case "$url" in
        ''|*[[:cntrl:]]*) return 1 ;;
    esac
    # Strict HTTPS only; forbid userinfo (@), query/fragment, and whitespace.
    printf '%s\n' "$url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
}

REPO_URL="${REPO_URL:-https://rpms.litehttpd.com}"
REPO_URL="${REPO_URL%/}"
if ! validate_repo_url "$REPO_URL"; then
    echo "Error: Invalid REPO_URL (strict https:// only, no userinfo/control chars): $REPO_URL" >&2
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
    if ! validate_repo_url "$url"; then
        echo "Error: Refusing to download invalid or non-HTTPS URL: $url" >&2
        exit 1
    fi
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 --max-filesize 1048576 --retry 3 --max-time 30 -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        local wget_rc=0
        if command -v timeout >/dev/null 2>&1; then
            timeout 30 wget --https-only --secure-protocol=TLSv1_2 --timeout=30 -qO- "$url" | head -c 1048577 > "$dest" || wget_rc=$?
        else
            wget --https-only --secure-protocol=TLSv1_2 --timeout=30 -qO- "$url" | head -c 1048577 > "$dest" || wget_rc=$?
        fi
        local size
        size="$(wc -c < "$dest" | tr -d ' ')"
        if [ "$size" -gt 1048576 ]; then
            rm -f "$dest"
            echo "Error: Downloaded file from $url exceeded 1 MiB limit" >&2
            exit 1
        fi
        if [ "$wget_rc" -ne 0 ]; then
            rm -f "$dest"
            echo "Error: Failed to download $url (rc=${wget_rc})" >&2
            exit 1
        fi
    else
        echo "Error: curl or wget is required to download repository key" >&2
        exit 1
    fi
}

verify_sha256_file() {
    local path="$1"
    local expected="$2"
    local label="$3"
    if ! command -v sha256sum >/dev/null 2>&1; then
        echo "Error: sha256sum is required to verify ${label}" >&2
        return 1
    fi
    local actual
    actual="$(sha256sum "$path" | awk '{print tolower($1)}')"
    if [ "$actual" != "$expected" ]; then
        echo "Error: ${label} SHA256 mismatch! expected=${expected} got=${actual}" >&2
        return 1
    fi
    return 0
}

verify_and_export_single_gpg_key() {
    local in_key="$1"
    local out_key="$2"
    local mode="$3" # armor|dearmor

    printf '%s\n' "$EXPECTED_GPG_FPR" | grep -Eq '^[0-9A-F]{40}$' || {
        echo "Error: Invalid EXPECTED_GPG_FPR format" >&2
        return 1
    }

    if command -v gpg >/dev/null 2>&1; then
        local gnupg colons primary_fprs
        gnupg="$(mktemp -d)" || return 1
        chmod 0700 "$gnupg"
        # Capture gpg output and check exit status separately from awk.
        colons="$(GNUPGHOME="$gnupg" gpg --batch --no-options --show-keys --with-colons --with-fingerprint "$in_key" 2>/dev/null)" || {
            rm -rf "$gnupg"
            echo "Error: gpg failed to parse downloaded key" >&2
            return 1
        }
        # Require EXACTLY ONE primary 'pub' key and its immediate 'fpr' MUST equal expected_fpr.
        primary_fprs="$(printf '%s\n' "$colons" | awk -F: '
            $1 == "pub" { want_fpr = 1; pubs++; next }
            $1 == "sub" { want_fpr = 0; next }
            $1 == "fpr" && want_fpr { print toupper($10); want_fpr = 0; next }
            END { if (pubs != 1) exit 2 }
        ')" || {
            rm -rf "$gnupg"
            echo "Error: Downloaded key bundle must contain exactly 1 primary GPG key" >&2
            return 1
        }
        if [ "$primary_fprs" != "$EXPECTED_GPG_FPR" ]; then
            rm -rf "$gnupg"
            echo "Error: GPG fingerprint mismatch! expected=${EXPECTED_GPG_FPR} got=${primary_fprs}" >&2
            return 1
        fi
        GNUPGHOME="$gnupg" gpg --batch --no-options --import "$in_key" >/dev/null 2>&1 || {
            rm -rf "$gnupg"
            echo "Error: Failed to import verified GPG key into isolated keyring" >&2
            return 1
        }
        if [ "$mode" = "dearmor" ]; then
            GNUPGHOME="$gnupg" gpg --batch --no-options --export "$EXPECTED_GPG_FPR" > "$out_key" || {
                rm -rf "$gnupg"
                return 1
            }
        else
            GNUPGHOME="$gnupg" gpg --batch --no-options --armor --export "$EXPECTED_GPG_FPR" > "$out_key" || {
                rm -rf "$gnupg"
                return 1
            }
        fi
        rm -rf "$gnupg"
        [ -s "$out_key" ] || return 1
        return 0
    fi

    # Fallback on minimal EL containers without gpg: verify exact pinned SHA256 of ASCII-armored key.
    if [ "$mode" = "armor" ]; then
        local actual_sha
        command -v sha256sum >/dev/null 2>&1 || {
            echo "Error: sha256sum is required to verify RPM GPG key" >&2
            return 1
        }
        actual_sha="$(sha256sum "$in_key" | awk '{print tolower($1)}')"
        if [ "$actual_sha" != "$EXPECTED_GPG_SHA256" ]; then
            echo "Error: RPM GPG key SHA256 mismatch! expected=${EXPECTED_GPG_SHA256} got=${actual_sha}" >&2
            return 1
        fi
        cp "$in_key" "$out_key"
        return 0
    fi

    echo "Error: gpg is required to verify and dearmor ASCII-armored GPG key" >&2
    return 1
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
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "Mode: dry-run (no files modified)"
        echo "Repo URL: ${REPO_URL}/apt (suite=${suite}, arch=${deb_arch})"
        echo "Pinned GPG FPR: ${EXPECTED_GPG_FPR}"
        echo "Pinned ASCII Key SHA256: ${EXPECTED_GPG_SHA256}"
        echo "Pinned APT Keyring SHA256: ${EXPECTED_KEYRING_SHA256}"
        echo "Target keyring: /usr/share/keyrings/litehttpd-archive-keyring.gpg"
        echo "Target sources: /etc/apt/sources.list.d/litehttpd.sources"
        return 0
    fi

    echo "Installing verified GPG keyring..."
    mkdir -p /usr/share/keyrings /etc/apt/sources.list.d
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    chmod 0700 "$tmp_dir"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    if command -v gpg >/dev/null 2>&1; then
        download_to "$GPG_KEY_URL" "$tmp_dir/RPM-GPG-KEY-litehttpd"
        verify_and_export_single_gpg_key "$tmp_dir/RPM-GPG-KEY-litehttpd" "$tmp_dir/litehttpd-archive-keyring.gpg" "dearmor"
    else
        download_to "$APT_KEYRING_URL" "$tmp_dir/litehttpd-archive-keyring.gpg"
        verify_sha256_file "$tmp_dir/litehttpd-archive-keyring.gpg" "$EXPECTED_KEYRING_SHA256" "APT keyring"
    fi

    install -m 0644 -o root -g root "$tmp_dir/litehttpd-archive-keyring.gpg" /usr/share/keyrings/litehttpd-archive-keyring.gpg
    rm -rf "$tmp_dir"
    trap - EXIT INT TERM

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
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "Mode: dry-run (no files modified)"
        echo "Repo URL: ${REPO_URL}/el${MAJOR}/${ARCH}/"
        echo "Pinned GPG FPR: ${EXPECTED_GPG_FPR}"
        echo "Pinned ASCII Key SHA256: ${EXPECTED_GPG_SHA256}"
        echo "Target keyring: /etc/pki/rpm-gpg/RPM-GPG-KEY-litehttpd"
        echo "Target repo: /etc/yum.repos.d/litehttpd.repo"
        return 0
    fi

    echo "Downloading and verifying GPG key..."
    mkdir -p /etc/pki/rpm-gpg /etc/yum.repos.d
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    chmod 0700 "$tmp_dir"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    download_to "$GPG_KEY_URL" "$tmp_dir/RPM-GPG-KEY-litehttpd"
    verify_and_export_single_gpg_key "$tmp_dir/RPM-GPG-KEY-litehttpd" "$tmp_dir/verified.asc" "armor"
    install -m 0644 -o root -g root "$tmp_dir/verified.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-litehttpd
    rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-litehttpd
    rm -rf "$tmp_dir"
    trap - EXIT INT TERM

    cat > /etc/yum.repos.d/litehttpd.repo << EOF
[litehttpd]
name=LiteHTTPD - EL${MAJOR} (${ARCH})
baseurl=${REPO_URL}/el${MAJOR}/${ARCH}/
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-litehttpd
enabled=1
EOF
    chmod 0644 /etc/yum.repos.d/litehttpd.repo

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
