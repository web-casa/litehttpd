---
title: ModSecurity 桥接
description: 用 SecRuleEngine 实现目录级 WAF 控制，以及 OLS 1.9.6 + ModSecurity 3.0.18 能力与升级须知
---

`.htaccess` 中的 `SecRuleEngine` 提供目录级 ModSecurity 控制——这是
LiteSpeed 企业版具备而原版 OpenLiteSpeed 缺少的能力。LiteHTTPD 将其桥接到
OLS 的 `mod_security` 模块（OLS 1.9.6 内置 `libmodsecurity 3.0.18`）。

## `.htaccess` 指令

| 指令 | 取值 | 效果 |
|------|------|------|
| `SecRuleEngine` | `On` | 无动作——引擎保持服务器配置的状态（默认） |
| `SecRuleEngine` | `Off` | 该目录下的所有请求跳过 WAF（需 OLS 配置 `modsecurity on`） |
| `SecRuleEngine` | `DetectionOnly` | libmodsecurity 不支持逐请求设置；记录警告并按 `On` 处理（向保护侧失败） |

## 示例

为某个触发规则的旧插件端点关闭 WAF：

```apache
# /wp-content/plugins/legacy-form/.htaccess
SecRuleEngine Off
```

该目录之外的一切保持完整 WAF 检测。

## 工作原理

OLS 自带的 `mod_security` 模块在请求环境变量 `modsecurity` 等于 `off`
时完全跳过该请求——与 OLS 缓存模块处理缓存命中用的是同一机制。LiteHTTPD
在**早于** WAF 钩子的 URI 钩子上设置该变量，因此旁路必然赢得竞争。

合并遵循 Apache 目录语义：目录链中最深一级的 `SecRuleEngine` 生效
（子目录 `On` 覆盖父目录 `Off`）。

## ModSecurity 3.0.18 能力与升级须知（服务器 / 虚拟主机规则）

LiteHTTPD-Full 在 OpenLiteSpeed 1.9.6 上内置 **`libmodsecurity 3.0.18`**（修复 18 项上游安全公告，含 `libinjection v4.0.3`）。

:::caution[ModSecurity 3.0.18 破坏性默认行为变更]
从 `3.0.17`（`v2.12.x`）升级到 `3.0.18`（`v2.13.0+`）前，请务必核对以下上游安全变更：
- **默认请求/响应体限制生效**：未配置 `SecRequestBodyLimit` 时默认 `134217728`（128 MiB），未配置 `SecResponseBodyLimit` 时默认 `524288`（512 KiB，设为 `0` 表示无限制），且 `SecRequestBodyLimitAction` / `SecResponseBodyLimitAction` 默认均为 `Reject`。
- **Phase 2 / Phase 4 强制执行**：即使关闭 `SecRequestBodyAccess Off` 或 `SecResponseBodyAccess Off`，Phase 2 与 Phase 4 规则现在仍会运行（与 ModSecurity v2 行为一致——例如 OWASP CRS 949110 入站异常拦截将首次生效）。
- **`.htaccess SecRuleEngine DetectionOnly`**：由于 LiteHTTPD 桥接将 `DetectionOnly` 视为 `On`，开启后 Phase 2/4 规则会直接拦截；如需仅审计模式，请在虚拟主机级配置 `SecRuleEngine DetectionOnly`。
- **严格 Multipart 解析与集合级正则排除**：Multipart 解析遇到首个非法 part header 即终止并置位 `REQBODY_ERROR`（规则 `200002`）；正则排除（如 `!ARGS:/re/`）仅作用于显式命名的集合。
:::

在 OLS 服务器或虚拟主机的 `modsecurity_rules` / `modsecurity_rules_file` 中可直接使用以下高级能力：

### JSON 与 XML 请求体解析
```apache
SecRequestBodyAccess On
SecRequestBodyJsonDepthLimit 512
SecParseXmlIntoArgs On

# 对 application/json 启用 JSON 解析器
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

# 对 XML 请求启用 XML 解析器
SecRule REQUEST_HEADERS:Content-Type "^(?:application|text)/xml" \
    "id:200002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
```

### 按规则/标签精细排除参数（`ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag`）
无需对整个目录关闭 WAF，可仅对特定路径的指定参数放行单条规则或规则标签：

```apache
# 对 /wp-admin/post.php 的 ARGS:html_body 排除规则 942100
# 注意：ctl:ruleRemoveTargetById 仅接受单个规则 ID（不支持 942100-942199 区间写法），
# 多条规则请重复写多个 ctl 动作。
SecRule REQUEST_URI "@beginsWith /wp-admin/post.php" \
    "id:200010,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:html_body"

# 按标签整组排除指定参数
SecRule REQUEST_URI "@beginsWith /api/webhook" \
    "id:200011,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:payload"
```

### 能力边界矩阵

| 能力项 | `.htaccess`（LiteHTTPD 桥接） | OLS 服务器 / VHost（`mod_security`） |
|--------|-------------------------------|-------------------------------------|
| `SecRuleEngine Off`（目录级旁路） | 支持（需 OLS 为 `modsecurity on`） | 支持 |
| `SecRuleEngine DetectionOnly` | 按 `On` 处理（fail-safe） | 支持（`SecRuleEngine DetectionOnly` / `ctl:ruleEngine=DetectionOnly`） |
| `modsecurity always` 三态（OLS 1.9.5+） | 不可旁路（忽略 `modsecurity=off` 环境变量） | 支持（`off` / `on` / `always`） |
| JSON / XML 解析（`SecRequestBodyJsonDepthLimit`、`SecParseXmlIntoArgs`） | 不适用 | 支持（libmodsecurity 3.0.18） |
| `ctl:ruleRemoveTargetById`（单 ID）/ `ByTag` | 不桥接（可用 `litehttpd-audit` 扫描检出） | 支持（libmodsecurity 3.0.18） |
| `SecRuleRemoveById` | 不桥接 | 服务器/虚拟主机规则文件支持 |

## 已验证行为

在 OLS 1.9.6 + libmodsecurity 3.0.18 下验证：

| 请求 / 配置 | 结果 |
|-------------|------|
| `/?s=1' OR '1'='1`（WAF `modsecurity on`） | **403** —— 规则拦截 |
| 同一请求在 `SecRuleEngine Off` 目录下（OLS `modsecurity on`） | **200** —— 旁路生效 |
| 同一请求在 `SecRuleEngine Off` 目录下（OLS `modsecurity always`） | **403** —— 旁路被强制忽略 |
| `POST` 含 SQLi 的 JSON 请求（`requestBodyProcessor=JSON`） | **403** —— JSON 字段被检测 |
| 同上 JSON 请求配合 `ctl:ruleRemoveTargetById=<id>;ARGS:json.field` | **200** —— 目标字段放行 |

## 限制

- **OLS 1.9.5 `modsecurity always` 三态边界**：OLS 1.9.5 引入了 `off` / `on` / `always` 三态配置。当站点或服务器配置为 `modsecurity always` 时，OLS 会刻意跳过请求环境变量 `modsecurity=off` 的检查，此时 `.htaccess` 中的 `SecRuleEngine Off` 不会生效。如需允许目录级关闭 WAF，请配置为 `modsecurity on`。
- `SecRuleRemoveById` 与目录级规则排除在 libmodsecurity 中无逐请求接口，未被桥接。迁移前可运行 `litehttpd-audit` 扫描 `.htaccess` 中的规则修改指令并获取改写建议。
- 需要 OLS 已安装并启用 `mod_security` 模块；未安装时指令被接受但无可旁路对象。
