---
title: 认证
description: 认证指令参考
---

认证指令用于通过 HTTP Basic 认证为目录启用密码保护。用户将通过浏览器内置的登录对话框输入凭据。

## 指令参考

| 指令 | 语法 | 说明 |
|------|------|------|
| `AuthType` | `AuthType Basic` | 设置认证类型（仅支持 `Basic`） |
| `AuthName` | `AuthName "realm"` | 设置登录提示中显示的认证领域名称 |
| `AuthUserFile` | `AuthUserFile /path/to/.htpasswd` | 使用 `htpasswd` 创建的密码文件绝对路径（受 `doc_root`、校验过的 `HTACCESS_VHROOT` 或 `LITEHTTPD_AUTH_ALLOWED_DIRS` 边界保护） |
| `AuthGroupFile` | `AuthGroupFile /path/to/.htgroups` | Apache 群组文件绝对路径（`groupname: user1 user2`，支持 `\` 续行，与 `AuthUserFile` 共用路径边界保护，v2.10.0+） |

将 `AuthType`、`AuthName`、`AuthUserFile`（以及按组授权时的 `AuthGroupFile`）与 `Require` 配合使用。

### Require 指令

| 指令 | 含义 |
|------|------|
| `Require valid-user` | 任何在 `AuthUserFile` 中拥有有效凭据的用户 |
| `Require user alice bob` | 仅列出的用户名（且凭据有效） |
| `Require group admins editors` | 属于 `AuthGroupFile` 中任一指定组的已认证用户（v2.10.0+；未认证返回 `401`，已认证非组成员返回 `403`） |

任何无法识别的 `Require` 形式同样会安全失败（拒绝访问），而不会被静默丢弃，因此拼写错误绝不会导致目录失去保护。

## 示例

### 保护目录

```apache
AuthType Basic
AuthName "Restricted Area"
AuthUserFile /home/user/example.com/.htpasswd
Require valid-user
```

### 保护 WordPress 管理页面

```apache
<Files "wp-login.php">
  AuthType Basic
  AuthName "WordPress Admin"
  AuthUserFile /home/user/example.com/.htpasswd
  Require valid-user
</Files>
```

### 创建密码文件

使用 `htpasswd` 工具创建和管理密码文件：

```bash
# 创建新文件并添加用户
htpasswd -c /home/user/example.com/.htpasswd admin

# 向已有文件中添加用户
htpasswd /home/user/example.com/.htpasswd editor
```

:::caution
**认证文件路径边界保护（`AuthUserFile` 与 `AuthGroupFile`）**：出于安全考虑，认证文件路径被严格限制在站点 `doc_root`、经校验的 `HTACCESS_VHROOT`（必须是 `doc_root` 的祖先目录且不能为 `/`）或运维显式配置的 `LITEHTTPD_AUTH_ALLOWED_DIRS`（冒号分隔目录白名单，任一项无效则 fail-closed）之内。打开时逐层执行 `openat(O_NOFOLLOW)` 并在打开后通过 `/proc/self/fd` 二次复核，防止逃逸到其他租户文件或 `/etc/shadow`。超出边界的路径会被拒绝并返回 HTTP `500`。

如果认证文件放在 Web 根目录内，请阻止直接下载（`.ht*` 文件默认也会被拦截）：

```apache
<FilesMatch "^\.ht(passwd|groups)$">
  Require all denied
</FilesMatch>
```
:::

:::note
仅支持 `AuthType Basic`，不支持 Digest 认证。
:::
