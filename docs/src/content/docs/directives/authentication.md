---
title: Authentication
description: Protect directories with HTTP Basic authentication using AuthType, AuthName, and AuthUserFile.
---

Authentication directives enable password protection for directories using HTTP Basic authentication. Users are prompted for credentials via the browser's built-in login dialog.

## Directive Reference

| Directive | Syntax | Description |
|-----------|--------|-------------|
| `AuthType` | `AuthType Basic` | Set the authentication type (only `Basic` is supported) |
| `AuthName` | `AuthName "realm"` | Set the authentication realm shown in the login prompt |
| `AuthUserFile` | `AuthUserFile /path/to/.htpasswd` | Absolute path to the password file created with `htpasswd` (confined to `doc_root`, validated `HTACCESS_VHROOT`, or `LITEHTTPD_AUTH_ALLOWED_DIRS`). |
| `AuthGroupFile` | `AuthGroupFile /path/to/.htgroups` | Absolute path to the Apache group file (`groupname: user1 user2`, supporting `\` line continuations; same confinement rules as `AuthUserFile`, v2.10.0+). |

Use `AuthType`, `AuthName`, and `AuthUserFile` (plus `AuthGroupFile` for group rules) together with `Require` to control access.

### Require directives

| Directive | Meaning |
|-----------|---------|
| `Require valid-user` | Any user with valid credentials in the `AuthUserFile` |
| `Require user alice bob` | Only the listed usernames (with valid credentials) |
| `Require group admins editors` | Authenticated users belonging to at least one listed group in `AuthGroupFile` (v2.10.0+; returns `401` if unauthenticated, `403` if authenticated non-member) |

Any unrecognised `Require` form also fails closed (denies access) instead of being silently dropped, so a typo can never leave a directory unprotected.

## Examples

### Protect a Directory

```apache
AuthType Basic
AuthName "Restricted Area"
AuthUserFile /home/user/example.com/.htpasswd
Require valid-user
```

### Protect WordPress Admin

```apache
<Files "wp-login.php">
  AuthType Basic
  AuthName "WordPress Admin"
  AuthUserFile /home/user/example.com/.htpasswd
  Require valid-user
</Files>
```

### Restrict to specific users

```apache
AuthType Basic
AuthName "Staff Only"
AuthUserFile /home/user/example.com/.htpasswd
Require user alice bob
```

Only `alice` and `bob` (with valid passwords) are allowed; any other valid user is denied.

### Creating the Password File

Use the `htpasswd` utility to create and manage password files:

```bash
# Create a new file with a user
htpasswd -c /home/user/example.com/.htpasswd admin

# Add another user to an existing file
htpasswd /home/user/example.com/.htpasswd editor
```

:::caution
**Auth file confinement (`AuthUserFile` & `AuthGroupFile`)**: For security, auth
file paths are confined to the site's document root, an explicitly validated
`HTACCESS_VHROOT` (must be an ancestor of `doc_root` and never `/`), or an
operator-configured `LITEHTTPD_AUTH_ALLOWED_DIRS` colon-separated allowlist
(fail-closed if any entry is invalid). Files are opened component-by-component
with `openat(O_NOFOLLOW)` and re-verified after open so `.htaccess` cannot
escape into another tenant's files or `/etc/shadow`. Paths outside allowed
roots are rejected with HTTP `500`.

If the auth file lives inside the web root, protect it from download (`.ht*`
names are also blocked by default):

```apache
<FilesMatch "^\.ht(passwd|groups)$">
  Require all denied
</FilesMatch>
```
:::

:::note
Only `AuthType Basic` is supported. Digest authentication is not available.
:::
