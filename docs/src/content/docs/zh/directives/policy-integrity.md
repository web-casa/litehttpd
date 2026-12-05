---
title: 策略完整性签名 (Ed25519)
description: .htaccess 密码学签名（LHTSIG-V1）、防删防回滚清单与原子 Last-Known-Good (LKG) 热重载。
---

LiteHTTPD 内置密码学 `.htaccess` 完整性校验（`LHTSIG-V1`，纯 `std` Rust SHA-512 + RFC 8032 PureEd25519，零 OpenSSL/BoringSSL 依赖），结合只读策略清单与原子 **Last-Known-Good (LKG)** 热重载，彻底防范 Web 应用被入侵后篡改 `.htaccess`。

## 威胁模型与权限隔离

- **进程 / Vhost 独占开关**：签名开关与故障回退策略只能通过服务端环境变量配置，`.htaccess` 无法覆盖。
- **Root 只读密钥环与清单**：`LITEHTTPD_POLICY_PUBKEY_FILE` 与 `LITEHTTPD_POLICY_MANIFEST_FILE` 必须位于 Web 不可写、root 拥有且无符号链接的路径下。
- **作用域绑定（`LHTSIG-V1`）**：每个 `.htaccess.sig` 绑定 `(domain, 规范化 scope, 单调 version, kid, expires, sha256)`，禁止将 `/public` 的合法签名复制到 `/admin` 或跨租户重放。

## 服务端 / Vhost 环境变量

| 变量 | 可选值 / 默认 | 语义 |
| :--- | :--- | :--- |
| `LITEHTTPD_POLICY_SIGNING` | `off`（默认）\| `verify` \| `enforce-root` | `verify`：每个存在的 `.htaccess` 必须验签通过；`enforce-root`：额外要求根目录必须存在已签名 `/.htaccess` |
| `LITEHTTPD_ON_POLICY_ERROR` | `fail-closed` \| `last-known-good` | 开启签名后默认 `fail-closed`（返回 `500`）；`last-known-good` 在运行时遇篡改或语法错误时保留上一份已验证 AST |
| `LITEHTTPD_POLICY_PUBKEY_FILE` | `/etc/litehttpd/policy-pubkeys.txt` | Root 只读公钥环（`<kid>=ed25519:<base64_32B_pubkey>`，最多 16 把活跃密钥） |
| `LITEHTTPD_POLICY_MANIFEST_FILE` | *（可选）* | 只读防删/防回滚清单（`<domain> <scope> <min_version> <required=0\|1>`） |
| `LITEHTTPD_POLICY_DOMAIN` | `default` | 租户/集群签名域（`[A-Za-z0-9._-]{1,64}`） |
| `LITEHTTPD_POLICY_STRICT_UNKNOWN` | `0` \| `1` | 将未知指令视为硬解析错误（触发 LKG 或 `500`） |
| `LITEHTTPD_POLICY_CLOCK_SKEW_SEC` | `60`（`0..300`） | 最大允许时钟偏移（秒） |

## 运维流程（`litehttpd-policy`）

```bash
# 1. 生成 Ed25519 密钥对（私钥自动 0600，拒绝符号链接）
sudo install -d -m 0755 /etc/litehttpd
sudo litehttpd-policy keygen \
  --kid prod-2026 \
  --private-out /etc/litehttpd/policy.key \
  --public-out /etc/litehttpd/policy-pubkeys.txt
sudo chmod 0644 /etc/litehttpd/policy-pubkeys.txt

# 2. 对单个 .htaccess 签名（或传 --recursive <dir> 批量签名）
litehttpd-policy sign \
  --key /etc/litehttpd/policy.key \
  --domain site-a \
  --root /var/www/site-a/html \
  --version 1 \
  --expires +30d \
  /var/www/site-a/html/.htaccess

# 3. 可选：生成防删/防回滚只读清单
sudo litehttpd-policy manifest-gen \
  --domain site-a \
  --root /var/www/site-a/html \
  --out /etc/litehttpd/policy-manifest.txt

# 4. 离线验证或结合 litehttpd-explain 在 CI 中模拟
litehttpd-policy verify \
  --keyring /etc/litehttpd/policy-pubkeys.txt \
  --domain site-a \
  --root /var/www/site-a/html \
  /var/www/site-a/html/.htaccess
```

## SHM 安全指标（Cacheline 7）

通过 `litehttpd-firewalld metrics --prometheus` / `--json` 暴露：
- `litehttpd_policy_sig_verified_total`
- `litehttpd_policy_sig_failed_total`
- `litehttpd_policy_lkg_fallback_total`
- `litehttpd_policy_parse_errors_total`
