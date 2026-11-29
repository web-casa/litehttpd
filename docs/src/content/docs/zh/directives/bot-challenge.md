---
title: Bot Challenge 与 ALTCHA（人机挑战）
description: LiteHTTPD 原生 5 维正交防御引擎，支持内置 JS PoW 与纯 std Rust ALTCHA v1
---

`BotChallenge` 是 LiteHTTPD 全自托管、零 CDN 依赖的反爬虫与七层防护引擎。
v2.6.0 摒弃了黑盒敏感度滑块，推出清晰的 **5 维正交触发模型**、**内核防火墙联动**
（`litehttpd-firewalld`）以及静态链接进 `litehttpd_htaccess.so` 的 **纯 `std` Rust ALTCHA v1** SHA-256 工作量证明引擎。

## 指令总览

### 核心与触发模式
| 指令 | 语法 | 默认值 |
|------|------|--------|
| `BotChallenge` | `On \| Off` | `Off` |
| `BotChallengeMode` | `always \| on-demand` | `always`（100% 兼容 v2.5.0） |
| `BotChallengeTTL` | `seconds`（`>= 60`） | `3600` |
| `BotChallengeDifficulty` | `bits`（`8`–`24`） | `16` |
| `BotChallengeExempt` | `"regex"`（User-Agent 豁免） | 无 |
| `BotChallengeTrustedProxy` | `"cidr列表"`（可信代理最右 XFF） | 无 |
| `BotChallengePage` | `template.html`（内置页自定义模板） | 内置页 |
| `BotChallengeIf` | `"ap_expr"`（按请求条件生效） | 恒真 |

### v2.6.0 5 维触发、升级与可观测性
| 指令 | 语法 | 默认值 |
|------|------|--------|
| `BotChallengeConnLimit` | `N`（`0`=关闭，按 docroot 统计并发上限） | `0` |
| `BotChallengeFailLimit` | `N`（`0`=关闭，可选 HTTP `401/403/404` 阈值） | `0` |
| `BotChallengeFailWindow` | `seconds`（`10`–`3600`） | `300` |
| `BotChallengeMaxTries` | `N`（`1`–`50`，挑战失败上限） | `5` |
| `BotChallengeBlockTTL` | `seconds`（`10`–`86400`，封禁时长） | `600` |
| `BotChallengeAction` | `challenge \| deny` | `challenge` |
| `BotChallengeEscalate` | `none \| firewall` | `none` |
| `BotChallengeRobotList` | `"regex"`（合法爬虫白名单） | 无 |
| `BotChallengeRobotHits` | `N`（合法爬虫每 10 秒配额） | `30` |
| `BotChallengeVerifyCaptcha` | `On \| Off`（响应 `[E=verifycaptcha]`） | `On` |
| `BotChallengePreset` | `wp-login \| ai-bots` | 无 |
| `BotChallengeDebugHeader` | `On \| Off`（输出 `X-LiteHTTPD-Challenge`） | `Off` |

### v2.6.0 ALTCHA v1 提供商（纯 `std` Rust `litehttpd-core`）
| 指令 | 语法 | 默认值 |
|------|------|--------|
| `BotChallengeProvider` | `builtin \| altcha` | `builtin` |
| `AltchaMaxNumber` | `1000`–`10000000`（SHA-256 搜索上界） | `100000` |
| `AltchaTTL` | `seconds`（`30`–`600`） | `120` |
| `AltchaInvisible` | `On \| Off`（自动求解或勾选框） | `On` |
| `AltchaIf` | `"ap_expr"`（按请求切换 ALTCHA） | 恒真 |

## 推荐配置示例

### 按需防御（5 维触发 + ALTCHA + 防火墙升级）
```apache
BotChallenge On
BotChallengeMode on-demand
BotChallengeProvider altcha
BotChallengePreset wp-login

# 1. 限流平滑切入挑战（或 action=ban 直接 429 + 内核封禁）
RateLimit 60/60s burst=20 action=challenge

# 2. 可选 401/403/404 扫目录触发（200 OK 零 SHM 写开销）
BotChallengeFailLimit 15
BotChallengeFailWindow 300

# 3. 站点级并发防洪
BotChallengeConnLimit 80

# 4. 暴力破解先出挑战，屡败再 403 + 断连 + 内核封禁
BruteForceProtection On
BruteForceAllowedAttempts 5
BruteForceWindow 300
BruteForceAction challenge-drop

# 5. 精准规则触发（原版 OLS 与补丁 OLS 均支持）
RewriteEngine On
RewriteRule ^xmlrpc\.php$ - [E=verifycaptcha:deny]

# 挑战屡败自动升级内核防火墙封禁
BotChallengeMaxTries 5
BotChallengeBlockTTL 600
BotChallengeEscalate firewall
BotChallengeDebugHeader On
```

### 始终拦截模式（兼容 v2.5.0）
```apache
BotChallenge On
BotChallengeDifficulty 18
BotChallengeExempt "(?i)(googlebot|bingbot)"
```

## 5 维正交触发机制

开启 `BotChallengeMode on-demand` 后，正常请求零干扰直通；仅当任一维度触发时才介入挑战或拦截：

1. **限流触发（`RateLimit ... action=challenge|ban`）**：超限时平滑切入 PoW 挑战而非直接 403；`action=ban` 返回 `429` 并带 `rate-limit` 标签通知 `litehttpd-firewalld` 封禁。
2. **可选错误爆发触发（`BotChallengeFailLimit`）**：默认 `0`（关闭，`200 OK` 零 SHM 写入）。开启后统计非自拒绝的 `401/403/404` 响应，识别扫描器与爆破。
3. **并发连接触发（`BotChallengeConnLimit`）**：在 SHM v4 中按 docroot 统计在途并发数，内置 120 秒陈旧计数恢复并在 `LSI_HKPT_HTTP_END` 幂等释放。
4. **暴力破解联动（`BruteForceAction challenge|challenge-drop`）**：超限时先要求通过人机挑战，避免误伤共享 NAT；超过 `BotChallengeMaxTries` 后升级为 403 断连及内核封禁。
5. **显式规则与预设（`[E=verifycaptcha]`、`[E=verifycaptcha:deny]`、`BotChallengePreset`、`BotChallengeIf`）**：
   - `[E=verifycaptcha]` 触发挑战（若 `BotChallenge` 未开启则 fail-closed 返回 403）。
   - `[E=verifycaptcha:deny]` 触发挑战并在超过 `BotChallengeMaxTries` 后强制返回 403 拒绝（若需首次即直接 403，请配置 `BotChallengeAction deny`）。
   - `BotChallengePreset wp-login` 保护 `wp-login.php` / `xmlrpc.php`；`ai-bots` 针对常见 AI 爬虫 UA。

## ALTCHA v1 引擎（`BotChallengeProvider altcha`）

- **纯 `std` Rust 实现**：通过 `liblitehttpd_core.a` 静态编入 `litehttpd_htaccess.so`（零外部 crate、零额外 `DT_NEEDED`、零 CDN）。
- **HTTPS 专属 + HTTP 自动降级**：浏览器 WebCrypto `SHA-256` 依赖安全上下文。HTTPS 下返回内联 ALTCHA v1 页面（含 Web Worker 与 `setTimeout` 兜底），走同路径查询端点 `?__lha=challenge`（`GET`）和 `?__lha=verify`（`POST`，8 KB 上限）；纯 HTTP 自动回退 `builtin` FNV-1a 挑战，避免死循环。
- **防重放与 Cookie 互通**：已消费挑战写入独立 SHM v4 重放表（`LHTal4`，仅驱逐过期项，满桶 fail-closed）。验证通过后签发与 `builtin` 统一的 HMAC-SHA256 `lhttpd_bot` Cookie，并携带目录有效 `difficulty`，防止跨子目录降级绕过。

## 运维与观测工具

- **共享密钥**：`/run/litehttpd/botchallenge.secret`（`0640 root:<worker_group>`），支持 `LITEHTTPD_BOT_SECRET` 覆盖与 `tools/rotate-botsecret.sh` 原子轮换。
- **排障响应头**：`BotChallengeDebugHeader On` 输出 `X-LiteHTTPD-Challenge: <reason>`，一眼看清命中哪个触发维度。
- **防火墙状态观测 CLI**：查看当前内核封禁列表与按来源分类累计计数（`brute-force`、`rate-limit`、`bot-challenge`、`manual`）：
  ```bash
  litehttpd-firewalld status
  litehttpd-firewalld status --json
  ```
- **`.htaccess` 兼容性审计 CLI**：迁移前一键扫描并生成改写建议（含检测旧版 `BotChallengeSensitivity`、`[E=verifycaptcha: deny]` 空格等问题）：
  ```bash
  litehttpd-audit /var/www/html
  litehttpd-audit --json --strict /var/www/html/.htaccess
  ```
