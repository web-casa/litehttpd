---
title: Verified Bot Auth (RFC 9421 验签)
description: 零外部依赖的 RFC 9421 Ed25519 Web Bot Auth、官方爬虫 CIDR 核验、可编程 BOT_SCORE 与 AIPolicyVerify 防伪造。
---

LiteHTTPD 在 `litehttpd_htaccess.so` 内原生集成密码学与网络来源双重爬虫核验（基于纯 `std` Rust `litehttpd-core` **ABI v6**，零 OpenSSL/BoringSSL 依赖，`catch_unwind` FFI 隔离）：

- **RFC 9421 / RFC 8941 Ed25519 Web Bot Auth**：校验 `Signature-Input` + `Signature`（`tag="web-bot-auth"`、`alg="ed25519"`），强制绑定 `Signature-Agent`，支持 `strict`（默认）与 `compat` 策略。
- **官方爬虫合并 CIDR 索引**：基于 `/etc/litehttpd/verified-bots.conf` 编译按爬虫隔离的 IPv4/IPv6 合并区间，O(log M) 二分查找。
- **六态核验状态机**：签名无效或重放的请求**绝不回退**至 IP/CIDR 核验。
- **可编程 `BOT_SCORE`（`0..100`）与 7 个只读安全环境变量**：在 `on_uri_map` 阶段 `(00)` 最先计算，防止 `.htaccess` 内 `SetEnv`/`RewriteRule [E=...]` 篡改。

## 信任包（`/etc/litehttpd/verified-bots.conf`）

Worker 进程会通过文件元数据自动热重载 `/etc/litehttpd/verified-bots.conf`（可用 `LITEHTTPD_VERIFIED_BOTS_FILE` 覆盖）。从 `/` 到信任包文件的每一级路径必须为 `root` 所有且禁止符号链接与组/全局写权限，否则 fail-closed 返回 **HTTP 500**。

```bash
# 可选：写入本地 Ed25519 合作方公钥覆盖文件
sudo install -d -m 0755 -o root -g root /etc/litehttpd
sudo tee /etc/litehttpd/verified-bots.local.conf >/dev/null <<'EOF'
key partner-k1 bot=gptbot alg=ed25519 pub=O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik=
EOF
sudo chmod 0644 /etc/litehttpd/verified-bots.local.conf

# 拉取官方 HTTPS JSON IP 源、校验并原子发布
sudo litehttpd-update-verified-bots
```

## 反向代理多跳剥离（`LITEHTTPD_TRUSTED_PROXIES`）

当位于 Cloudflare、ALB、HAProxy 或 Nginx 之后时：

1. 在进程/vhost 级设置管理员环境变量 `LITEHTTPD_TRUSTED_PROXIES="10.0.0.0/8,172.16.0.0/12"`（`.htaccess` 不可扩展信任代理）。
2. 务必保持 OpenLiteSpeed 全局 `useClientIpInHeader` 为 **`0`（关闭）**，由 LiteHTTPD 执行安全的自右向左 `X-Forwarded-For` 剥离，避免左侧伪造注入。

## `.htaccess` 指令（`AllowOverride Limit`）

| 指令 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `VerifiedBot On\|Off` | `Off` | 开启阶段 `(00)` 爬虫核验、`BOT_SCORE`、防缓存投毒头与 7 个只读变量 |
| `VerifiedBotNonceReplay On\|Off` | `Off` | 强制 RFC 9421 `nonce` 并通过独立 SHM 表 `LHTvb4` 拒绝单机重放 |
| `VerifiedBotMaxWindow <1..3600>` | `300` | RFC 9421 签名允许的最大 `expires - created` 有效期（秒） |
| `VerifiedBotSigPolicy strict\|compat` | `strict` | `strict` 要求 `GET`/`HEAD` + `@method` + 完整目标 URI；`compat` 允许仅 `@authority` |
| `AIPolicyVerify Off\|spoof-deny\|spoof-challenge\|require-verified` | `Off` | 与 [AIPolicy](/zh/directives/ai-policy/) 联动（非 `Off` 时隐式开启 `VerifiedBot`） |

## 只读安全变量与 `BOT_SCORE`

`BOT_SCORE` 越低越可信（`0` = 已验证真实爬虫，`100` = 高风险伪造/自动化客户端），全部 7 个变量对 `.htaccess` 写保护：
- `VERIFIED_BOT`、`VERIFIED_BOT_METHOD`（`rfc9421|cidr|""`）、`VERIFIED_BOT_ASSURANCE`（`request|authority|cidr|""`）、`VERIFIED_BOT_CATEGORY`
- `VERIFIED_BOT_SPOOFED`（UA 冒充已知爬虫且核验失败时为 `1`，否则为 `0`）
- `BOT_SCORE`（`"0"`..`"100"`）、`BOT_SCORE_REASONS`

```apache
# 放行已核验爬虫、403 JSON 拦截冒充者、对高分可疑采集触发 BotChallenge：
VerifiedBot On
VerifiedBotNonceReplay On
AIPolicy search=allow ai-train=payment ai-input=allow
AIPolicyLicense /licenses/rsl.xml
AIPolicyVerify spoof-deny

BotChallenge On
BotChallengeMode on-demand
BotChallengeIf "%{ENV:BOT_SCORE} -ge 60 && %{ENV:VERIFIED_BOT} == ''"
```

## CLI 签名与 CI 离线模拟

```bash
# 生成 Ed25519 密钥对
litehttpd-policy bot-keygen --kid partner-2026 --bot partnerbot \
  --private-out /etc/litehttpd/partner.key --public-out /etc/litehttpd/partner.pub.conf

# 校验已编译信任包
litehttpd-policy bot-verify-bundle /etc/litehttpd/verified-bots.conf

# 使用 litehttpd-explain 离线断言 Googlebot 核验结果
litehttpd-explain --root /var/www/html --uri /articles/2026 \
  --ip 66.249.66.1 --ua "Mozilla/5.0 (compatible; Googlebot/2.1)" \
  --bot-bundle /etc/litehttpd/verified-bots.conf \
  --expect-status 200 --expect-verified-bot googlebot --expect-bot-score-max 0
```
