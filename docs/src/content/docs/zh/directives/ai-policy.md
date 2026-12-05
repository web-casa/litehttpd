---
title: AI Policy 与 Content-Signal
description: 按目录粒度控制 AI 爬虫行为，支持 Content-Signal 声明、RSL 许可头、402/403 执行与 AIPolicyVerify 防伪造。
---

LiteHTTPD 支持直接在 `.htaccess` 中实现目录级 AI 爬虫治理，将机器可读声明头（`Content-Signal` 与 RSL `Link: rel="license"`）与确定性运行时执行（`allow`、`deny`、`payment` HTTP `402`、隔离 `BotChallenge` PoW 挑战）融为一体。

## 指令参考（`AllowOverride Limit`，仅限目录顶层）

`AIPolicy*` 指令仅允许出现在 `.htaccess` 顶层或 `<IfModule>` 内；写入 `<If>`、`<Files>`、`<FilesMatch>`、`<Limit>` 等运行时容器会被作为语法错误拒绝。

```apache
# /var/www/site/.htaccess — 全站默认策略
AIPolicy search=allow ai-train=payment ai-input=challenge
AIPolicySignal On
AIPolicyLicense /licenses/rsl.xml
AIPolicyExempt ^PartnerResearchBot/1\.0
AIPolicyBot ai-train MyCustomDatasetBot
AIPolicyVerify spoof-challenge
```

```apache
# /var/www/site/blog/.htaccess — 子目录恢复开放
AIPolicy Off
```

| 指令 | 语法 | 继承规则 |
| :--- | :--- | :--- |
| `AIPolicy` | `Off` \| `[search=<act>] [ai-train=<act>] [ai-input=<act>]`（`<act>` ∈ `allow\|deny\|payment\|challenge`） | 按类别覆盖；`Off` 重置父目录类别并同步关闭 `AIPolicyVerify` |
| `AIPolicySignal` | `On` \| `Off` | 单例覆盖；仅对显式配置的类别输出三态 `Content-Signal` |
| `AIPolicyLicense` | `<url>` \| `Off` \| `None` | 单例覆盖；校验安全路径/URL 并附加 `<url>; rel="license"; type="application/rsl+xml"` |
| `AIPolicyExempt` | `<pcre2-regex>` | 父子目录累加；命中的 UA 获得 `allow`（`AI_POLICY_ACTION=exempt`） |
| `AIPolicyBot` | `<none\|search\|ai-train\|ai-input> <ua-substring>` | 父子目录累加（后者优先）；覆盖内置爬虫分类表 |
| `AIPolicyVerify` | `Off` \| `spoof-deny` \| `spoof-challenge` \| `require-verified` | 将密码学 [RFC 9421 爬虫验签](/zh/directives/verified-bot-auth/) 耦合进 `AIPolicy` 执行 |

## 两阶段执行与可编程环境变量

1. **阶段 1（早期分类 — 在 `<If>` 与 `Require expr` 之前）**：
   导出 3 个请求级环境变量：
   - `AI_BOT_CATEGORY`：`none` | `search` | `ai-train` | `ai-input`
   - `AI_BOT_NAME`：命中的标准或自定义爬虫标识（否则为空）
   - `AI_POLICY_ACTION`：`allow` | `deny` | `payment` | `challenge` | `exempt`

   ```apache
   Require expr %{ENV:AI_BOT_CATEGORY} != 'ai-train'
   ```

2. **阶段 2（运行时拦截与防缓存投毒）**：
   - `allow`：正常放行并递增 `litehttpd_ai_policy_allowed_total`。
   - `deny`：返回 `403 Forbidden` JSON 响应，不受 `ErrorDocument 403` 覆盖。
   - `payment`：返回 `402 Payment Required` JSON + RSL `Link` 头，不受 `ErrorDocument 402` 覆盖。
   - `challenge`：升级至 `BotChallenge` 三态隔离（未配置时自动启用内置安全 PoW；显式 `BotChallenge Off` 时 fail-closed 返回 `403`）。
   - 存在任意非 `allow` 动作时，自动合并 `Vary: User-Agent` 并对拦截/挑战响应添加 `Cache-Control: private, no-store` 与 `X-LiteSpeed-Cache-Control: no-cache`。

## 离线模拟与静态审计

```bash
# 静态检查 LHT-AI-001 语法与容器告警
litehttpd-audit --strict /var/www/site/.htaccess

# 在 CI 中离线模拟 GPTBot 行为
litehttpd-explain --root /var/www/site --uri /article \
  --ua "Mozilla/5.0 (compatible; GPTBot/1.2)" \
  --expect-status 402
```
