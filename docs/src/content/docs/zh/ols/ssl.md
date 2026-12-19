---
title: "SSL / TLS"
description: "为 OpenLiteSpeed 与 LiteHTTPD 配置 SSL/TLS 证书、Let's Encrypt 自动续期及默认抗量子加密（X25519MLKEM768）。"
---

## 监听器 SSL 配置

在 `/usr/local/lsws/conf/httpd_config.conf` 中为监听器启用 SSL：

```apache
listener HTTPS {
    address                 *:443
    secure                  1
    keyFile                 /etc/letsencrypt/live/example.com/privkey.pem
    certFile                /etc/letsencrypt/live/example.com/fullchain.pem
    certChain               1
    sslProtocol             24
    ciphers                 ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
    enableECDHE             1
    enableDHE               0
    map                     example.com example.com, www.example.com
}
```

### SSL 参数

| 参数 | 说明 |
|---|---|
| `keyFile` | PEM 编码私钥的路径 |
| `certFile` | PEM 编码证书的路径（使用 fullchain 以获得最佳兼容性） |
| `certChain` | 设为 `1` 启用证书链验证 |
| `sslProtocol` | 启用协议的位掩码。`24` = TLS 1.2 + TLS 1.3 |
| `ciphers` | 以冒号分隔的密码套件列表 |
| `enableECDHE` | 启用 ECDHE 密钥交换（`1` = 开启） |
| `enableDHE` | 启用 DHE 密钥交换（`0` = 关闭，建议关闭以提升性能） |

### 协议位掩码值

| 值 | 协议 |
|---|---|
| 1 | SSL 3.0（不安全，请勿使用） |
| 2 | TLS 1.0（已弃用） |
| 4 | TLS 1.1（已弃用） |
| 8 | TLS 1.2 |
| 16 | TLS 1.3 |
| 24 | TLS 1.2 + TLS 1.3（推荐） |

## Let's Encrypt 集成

### 使用 Certbot

安装 certbot 并获取证书：

```bash
# AlmaLinux / Rocky
dnf install certbot

# Ubuntu / Debian
apt install certbot
```

使用 webroot 方式获取证书。OLS 会自动提供验证文件：

```bash
certbot certonly --webroot -w /var/www/example.com/public/ -d example.com -d www.example.com
```

然后将监听器指向生成的文件：

```apache
keyFile                 /etc/letsencrypt/live/example.com/privkey.pem
certFile                /etc/letsencrypt/live/example.com/fullchain.pem
```

重启 OLS：

```bash
systemctl restart lsws
```

### 自动续期

Certbot 会安装 systemd 定时器或 cron 任务来自动续期。添加续期后的部署钩子以重启 OLS：

```bash
# 创建 /etc/letsencrypt/renewal-hooks/deploy/restart-ols.sh
#!/bin/bash
systemctl restart lsws
```

```bash
chmod +x /etc/letsencrypt/renewal-hooks/deploy/restart-ols.sh
```

测试续期：

```bash
certbot renew --dry-run
```

## 按虚拟主机配置 SSL

对于基于 SNI 的多域名 SSL，可以在虚拟主机配置中或通过 WebAdmin 为每个虚拟主机配置证书。OLS 会根据请求的主机名自动选择正确的证书。

在 WebAdmin 管理界面中：
1. 进入 **Virtual Hosts** > 您的虚拟主机 > **SSL**。
2. 设置 **Private Key File** 和 **Certificate File**。
3. 保存并重启。

## HTTP 到 HTTPS 重定向

添加重写规则将所有 HTTP 流量重定向到 HTTPS。在虚拟主机配置中：

```apache
rewrite {
    enable                  1
    rules                   <<<END_rules
RewriteCond %{HTTPS} !on
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
    END_rules
}
```

或在 `.htaccess` 中（使用 LiteHTTPD 模块）：

```apache
RewriteEngine On
RewriteCond %{HTTPS} !on
RewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
```

## OCSP Stapling

启用 OCSP stapling 以加速 SSL 握手。在 WebAdmin 管理界面中：

1. 进入 **Listeners** > 您的 HTTPS 监听器 > **SSL** 标签页。
2. 将 **Enable OCSP Stapling** 设为 `Yes`。
3. 保存并重启。

## 抗量子加密（`X25519MLKEM768`）

**LiteHTTPD-Full**（`openlitespeed-litehttpd`，基于 OpenLiteSpeed `1.9.6`）静态链接 **BoringSSL `0.20260713.0`** 与 **`lsquic 4.12.1`**，只要监听器 `sslProtocol` 包含 TLS 1.3（如推荐值 `sslProtocol 24` 或 `16`），即在 **TLS 1.3（TCP）** 与 **HTTP/3（QUIC）** 上**默认启用混合抗量子密钥交换 `X25519MLKEM768`**（NIST FIPS 203 ML-KEM-768 + X25519）。

### 能力范围与诚实边界
- **当前已实现抗量子保护**：TLS 1.3 / HTTP/3 会话密钥协商（`X25519MLKEM768`）与对称数据加密/哈希（AES-256-GCM / ChaCha20-Poly1305 / SHA-256 / SHA-384），可有效抵御“先截获密文、未来用量子计算解密（Harvest Now, Decrypt Later）”攻击，同时对旧版客户端自动无缝回退至经典 `X25519`。
- **自动化门禁覆盖边界**：RPM、DEB、tarball 与容器镜像均执行构建期 BoringSSL `X25519MLKEM768` 符号门禁；DEB 容器验证同时执行真实双 `SslContext`（`:7080` 管理口 + `:8443` 前端数据口）的 OpenSSL `3.5+` TCP TLS 1.3 `X25519MLKEM768` 与经典 `X25519` 回退握手校验；HTTP/3（QUIC）端到端自动握手校验规划在后续版本补齐。
- **当前保持经典密码学（支持算法敏捷演进）**：公网 WebPKI X.509 站点证书（ECDSA P-256/P-384 / RSA）与短期 Ed25519 签名（`litehttpd-policy`、RFC 9421 Web Bot Auth）仍保持经典体系，待主流 CA 与浏览器完成抗量子证书链标准落地后平滑演进。

### 一键验真命令（OpenSSL 3.5+）
使用支持 `X25519MLKEM768` 的客户端（如 Debian 13 OpenSSL `3.5.10` / Ubuntu 26.04 OpenSSL `3.5.5`）即可现场验证 PQC 协商与经典回退：

```bash
# 1. 验证混合抗量子密钥交换（需客户端 OpenSSL >= 3.5）
openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \
  | grep -E 'Protocol|Cipher|Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key'

# 2. 验证旧版 TLS 1.3 客户端经典 X25519 平滑回退
openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups X25519 </dev/null 2>&1 \
  | grep -E 'Protocol|Cipher|Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key'
```

### TLS 1.3 实测握手开销（禁用会话复用的纯新建连接）
测试环境：隔离 8 vCPU KVM（`Intel Xeon E-2288G`，服务端 LiteHTTPD-Full `v2.14.0` / OLS `1.9.6` 固定 4 核、OpenSSL `3.5.10` `libssl` 客户端固定 4 核，AlmaLinux 9；每组 1,000 次顺序新建握手 + 4 线程 10 秒并发压测，0 错误）：

| TLS 1.3 密钥交换组 | 平均延迟 | P50 延迟 | P95 延迟 | P99 延迟 | 4 线程新建握手吞吐 |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `X25519`（经典） | 0.590 ms | 0.591 ms | 0.647 ms | 0.673 ms | 5,617.4 次/秒 |
| **`X25519MLKEM768`（抗量子混合）** | **0.816 ms** | **0.816 ms** | **0.860 ms** | **0.872 ms** | **4,205.8 次/秒（74.9%）** |

实测开启 `X25519MLKEM768` 对纯新建 TLS 1.3 握手的 P50 延迟增量仅 **`+0.225 ms`（225 微秒）**，在 HTTP/2 与 HTTP/3 长连接复用阶段更是零额外开销。

## 安全建议

- 使用 `sslProtocol 24`（仅 TLS 1.2 + 1.3），确保 TLS 1.3 与 HTTP/3 默认启用 `X25519MLKEM768`。
- 禁用 DHE，使用 ECDHE 以获得更好的性能。
- 使用强密码列表。优先使用 GCM 和 ChaCha20 密码。
- 启用 HSTS 头。请参阅[安全头](/zh/ols/security-headers/)。
- 定期在证书过期前续期。

## 下一步

- [监听器](/zh/ols/listeners/) -- 监听器配置基础。
- [安全头](/zh/ols/security-headers/) -- 添加 HSTS 及其他头。
- [虚拟主机](/zh/ols/virtual-hosts/) -- 按虚拟主机配置 SSL。
