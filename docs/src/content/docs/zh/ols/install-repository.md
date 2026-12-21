---
title: "从仓库安装"
description: "从官方 RPM 和 APT 仓库安装 OpenLiteSpeed 的逐步指南。"
---

LiteHTTPD 在 `https://rpms.litehttpd.com/` 提供**统一 GPG 签名 RPM + APT 官方仓库**，全面覆盖原生 `x86_64` 与 `aarch64` 并保留全部历史版本。

## LiteHTTPD 官方统一仓库（推荐）

一条命令即可自动为 **EL 8/9/10（`x86_64` & `aarch64`）** 与 **Debian 13（`trixie`）/ Ubuntu 26.04 LTS（`resolute`）（`amd64` & `arm64`）** 完成签名仓库配置：

```bash
curl -fsSL https://rpms.litehttpd.com/setup.sh | sudo bash
```

对安全性要求较高的主机，建议先下载、审阅并使用 `--dry-run` 预览，再以 root 执行：

```bash
curl --proto '=https' --tlsv1.2 -fsSLo setup.sh https://rpms.litehttpd.com/setup.sh
less setup.sh && bash setup.sh --dry-run && sudo bash setup.sh
```

`setup.sh` 强制校验严格 `https://` URL（TLS 1.2+、1 MiB 下载上限、禁止 userinfo 与控制字符），并将单主钥 GPG 签名密钥与内置 40 位指纹 `968585603CE000E95358AA13A7FCE4474D334226` 及 SHA-256 摘要严格比对。

- **EL 8 / 9 / 10（AlmaLinux / Rocky / RHEL）**：自动导入公钥并写入 `/etc/yum.repos.d/litehttpd.repo`（开启 `gpgcheck=1` 与 `repo_gpgcheck=1`），随后安装：
  ```bash
  sudo dnf install -y openlitespeed-litehttpd
  ```
- **Debian 13 & Ubuntu 26.04 LTS**：下载预反装甲密钥 `/usr/share/keyrings/litehttpd-archive-keyring.gpg`（无需预装 `gnupg`）并写入现代 DEB822 `/etc/apt/sources.list.d/litehttpd.sources`，随后安装：
  ```bash
  sudo apt install -y openlitespeed-litehttpd
  ```
- **多版本查询与回滚**：仓库永久保留历史版本：
  ```bash
  dnf --showduplicates list openlitespeed-litehttpd litehttpd
  apt-cache madison openlitespeed-litehttpd litehttpd
  ```

---

## 上游原版 OpenLiteSpeed 官方仓库（搭配 LiteHTTPD-Thin 使用）

如果您只需保留原版 OpenLiteSpeed 并单独叠加 `litehttpd`（Thin）模块，可参考以下上游仓库步骤。

### AlmaLinux / Rocky Linux 9 安装

#### 添加仓库

```bash
rpm -Uvh https://rpms.litespeedtech.com/centos/litespeed-repo-1.3-1.el9.noarch.rpm
```

#### 安装 OpenLiteSpeed

```bash
dnf install openlitespeed
```

#### 安装 PHP（可选）

```bash
dnf install lsphp83 lsphp83-common lsphp83-mysqlnd lsphp83-opcache
```

### Ubuntu 22.04 / 24.04 安装

#### 添加仓库并安装

```bash
wget -O - https://rpms.litespeedtech.com/debian/enable_lst_debian_repo.sh | bash
apt update
apt install openlitespeed
```

#### 安装 PHP（可选）

```bash
apt install lsphp83 lsphp83-common lsphp83-mysql lsphp83-opcache
```

### Debian 12 安装

Debian 使用相同的仓库脚本：

```bash
wget -O - https://rpms.litespeedtech.com/debian/enable_lst_debian_repo.sh | bash
apt update
apt install openlitespeed
```

## 安装后配置

### 设置 WebAdmin 密码

安装完成后，为 WebAdmin 管理界面设置管理员密码：

```bash
/usr/local/lsws/admin/misc/admpass.sh
```

该脚本会提示输入用户名和密码。凭据存储在 `/usr/local/lsws/admin/conf/htpasswd` 中。

或者，可以在以下位置找到随机生成的初始密码：

```
/usr/local/lsws/adminpasswd
```

### 启动和停止服务器

```bash
# 启动
/usr/local/lsws/bin/lswsctrl start

# 停止
/usr/local/lsws/bin/lswsctrl stop

# 重启
/usr/local/lsws/bin/lswsctrl restart

# 查看状态
/usr/local/lsws/bin/lswsctrl status
```

在使用 systemd 的系统上：

```bash
systemctl start lsws
systemctl stop lsws
systemctl restart lsws
systemctl enable lsws   # 开机自启
```

### 访问 WebAdmin 管理界面

打开浏览器，访问：

```
https://your-server-ip:7080
```

接受自签名证书警告，然后使用上面设置的凭据登录。WebAdmin 界面允许您通过图形界面管理监听器、虚拟主机、SSL 和模块。

### 验证安装

默认站点在 8088 端口提供服务。打开：

```
http://your-server-ip:8088
```

您应该能看到 OpenLiteSpeed 的欢迎页面。

### 防火墙配置

如果使用 `firewalld`（AlmaLinux/Rocky）：

```bash
firewall-cmd --permanent --add-port=7080/tcp
firewall-cmd --permanent --add-port=80/tcp
firewall-cmd --permanent --add-port=443/tcp
firewall-cmd --reload
```

如果使用 `ufw`（Ubuntu/Debian）：

```bash
ufw allow 7080/tcp
ufw allow 80/tcp
ufw allow 443/tcp
```

## 下一步

- [基础配置](/zh/ols/basic-config/) -- 了解主配置文件。
- [虚拟主机](/zh/ols/virtual-hosts/) -- 设置您的第一个站点。
- [SSL / TLS](/zh/ols/ssl/) -- 启用 HTTPS。
