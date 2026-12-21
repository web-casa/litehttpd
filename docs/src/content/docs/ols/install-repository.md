---
title: "Install from Repository"
description: "Step-by-step instructions for installing OpenLiteSpeed from official RPM and APT repositories."
---

LiteHTTPD provides a **unified GPG-signed RPM + APT repository** at `https://rpms.litehttpd.com/` covering both `x86_64` and `aarch64` with full multi-version history retention.

## LiteHTTPD Official Unified Repository (Recommended)

One setup command configures the right signed repository automatically for **EL 8/9/10 (`x86_64` & `aarch64`)** and **Debian 13 (`trixie`) / Ubuntu 26.04 LTS (`resolute`) (`amd64` & `arm64`)**:

```bash
curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
```

For security-sensitive hosts, download, inspect, and preview with `--dry-run` before running as root:

```bash
curl --proto '=https' --tlsv1.2 -fsSLo setup.sh https://rpms.litehttpd.com/setup.sh
less setup.sh && bash setup.sh --dry-run && sudo bash setup.sh
```

`setup.sh` enforces strict `https://` URLs (TLS 1.2+, 1 MiB download cap, no userinfo/control chars) and verifies the single primary GPG signing key against pinned 40-char fingerprint `968585603CE000E95358AA13A7FCE4474D334226` and SHA-256 digests.

- **EL 8 / 9 / 10 (AlmaLinux, Rocky, RHEL)**: writes `/etc/yum.repos.d/litehttpd.repo` with `gpgcheck=1` and `repo_gpgcheck=1`, then install:
  ```bash
  sudo dnf install -y openlitespeed-litehttpd
  ```
- **Debian 13 & Ubuntu 26.04 LTS**: installs pre-dearmored `/usr/share/keyrings/litehttpd-archive-keyring.gpg` (zero `gnupg` required) and modern DEB822 `/etc/apt/sources.list.d/litehttpd.sources`, then install:
  ```bash
  sudo apt install -y openlitespeed-litehttpd
  ```
- **Version pinning & rollback**: all historical versions remain indexed:
  ```bash
  dnf --showduplicates list openlitespeed-litehttpd litehttpd
  apt-cache madison openlitespeed-litehttpd litehttpd
  ```

---

## Upstream Stock OpenLiteSpeed Repositories (For LiteHTTPD-Thin)

If you prefer stock OpenLiteSpeed (without LiteHTTPD's OLS 1.9.6 patches) and plan to add `litehttpd` (Thin) separately, LiteSpeed maintains upstream repositories below.

### AlmaLinux / Rocky Linux 9

#### Add the Repository

```bash
rpm -Uvh https://rpms.litespeedtech.com/centos/litespeed-repo-1.3-1.el9.noarch.rpm
```

#### Install OpenLiteSpeed

```bash
dnf install openlitespeed
```

#### Install PHP (Optional)

```bash
dnf install lsphp83 lsphp83-common lsphp83-mysqlnd lsphp83-opcache
```

### Ubuntu 22.04 / 24.04

#### Add the Repository and Install

```bash
wget -O - https://rpms.litespeedtech.com/debian/enable_lst_debian_repo.sh | bash
apt update
apt install openlitespeed
```

#### Install PHP (Optional)

```bash
apt install lsphp83 lsphp83-common lsphp83-mysql lsphp83-opcache
```

### Debian 12

The same repository script works for Debian:

```bash
wget -O - https://rpms.litespeedtech.com/debian/enable_lst_debian_repo.sh | bash
apt update
apt install openlitespeed
```

## Post-Installation Setup

### Set WebAdmin Password

After installation, set the admin password for the WebAdmin GUI:

```bash
/usr/local/lsws/admin/misc/admpass.sh
```

This prompts for a username and password. The credentials are stored in `/usr/local/lsws/admin/conf/htpasswd`.

Alternatively, the randomly generated initial password can be found at:

```
/usr/local/lsws/adminpasswd
```

### Start and Stop the Server

```bash
# Start
/usr/local/lsws/bin/lswsctrl start

# Stop
/usr/local/lsws/bin/lswsctrl stop

# Restart
/usr/local/lsws/bin/lswsctrl restart

# Check status
/usr/local/lsws/bin/lswsctrl status
```

On systems using systemd:

```bash
systemctl start lsws
systemctl stop lsws
systemctl restart lsws
systemctl enable lsws   # Start on boot
```

### Access the WebAdmin GUI

Open your browser and navigate to:

```
https://your-server-ip:7080
```

Accept the self-signed certificate warning and log in with the credentials you set above. The WebAdmin interface lets you manage listeners, virtual hosts, SSL, and modules through a graphical interface.

### Verify the Installation

The default site is served on port 8088. Open:

```
http://your-server-ip:8088
```

You should see the OpenLiteSpeed congratulations page.

### Firewall Configuration

If you use `firewalld` (AlmaLinux/Rocky):

```bash
firewall-cmd --permanent --add-port=7080/tcp
firewall-cmd --permanent --add-port=80/tcp
firewall-cmd --permanent --add-port=443/tcp
firewall-cmd --reload
```

If you use `ufw` (Ubuntu/Debian):

```bash
ufw allow 7080/tcp
ufw allow 80/tcp
ufw allow 443/tcp
```

## Next Steps

- [Basic Configuration](/ols/basic-config/) -- understand the main config file.
- [Virtual Hosts](/ols/virtual-hosts/) -- set up your first site.
- [SSL / TLS](/ols/ssl/) -- enable HTTPS.
