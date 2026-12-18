---
title: ModSecurity Bridge
description: Per-directory WAF control with SecRuleEngine and ModSecurity 3.0.18 capabilities on OpenLiteSpeed 1.9.6
---

`SecRuleEngine` in `.htaccess` gives per-directory ModSecurity control —
a LiteSpeed Enterprise feature that stock OpenLiteSpeed lacks. LiteHTTPD
bridges it to the OLS `mod_security` module (`libmodsecurity 3.0.18` on OLS 1.9.6).

## `.htaccess` Directives

| Directive | Syntax | Effect |
|-----------|--------|--------|
| `SecRuleEngine` | `On` | No-op — the engine keeps its configured state (default) |
| `SecRuleEngine` | `Off` | WAF bypassed for every request under this directory (when OLS uses `modsecurity on`) |
| `SecRuleEngine` | `DetectionOnly` | Not expressible per-request through libmodsecurity; logged and treated as `On` (fails toward protection) |

## Example

Disable the WAF for one legacy plugin endpoint that trips a rule:

```apache
# /wp-content/plugins/legacy-form/.htaccess
SecRuleEngine Off
```

Everything outside that directory keeps full WAF inspection.

## How it works

OLS's own `mod_security` module bypasses a request entirely when the
request environment variable `modsecurity` equals `off` — the same
mechanism the OLS cache module uses for cache-served hits. LiteHTTPD sets
that variable from an **early URI hook** that runs before the WAF's own
hook, so the bypass wins the race deterministically.

Merging follows Apache per-directory semantics: the deepest
`SecRuleEngine` in the directory chain wins (a child `On` overrides a
parent `Off`).

## ModSecurity 3.0.18 Capabilities & Upgrade Notes (Server / VHost Rules)

LiteHTTPD-Full bundles **`libmodsecurity 3.0.18`** (fixing 18 upstream security advisories, with `libinjection v4.0.3`) on OpenLiteSpeed 1.9.6.

:::caution[ModSecurity 3.0.18 Breaking Defaults]
When upgrading from `3.0.17` (`v2.12.x`) to `3.0.18` (`v2.13.0+`), review these upstream security-driven behavior changes:
- **Default body limits are now enforced**: unset `SecRequestBodyLimit` defaults to `134217728` (128 MiB), unset `SecResponseBodyLimit` defaults to `524288` (512 KiB; set `0` for unlimited), and unset `SecRequestBodyLimitAction` / `SecResponseBodyLimitAction` defaults to `Reject`.
- **Phase 2 & Phase 4 always run**: Phase 2 rules now run even with `SecRequestBodyAccess Off`, and Phase 4 rules run on every response even with `SecResponseBodyAccess Off` (matching ModSecurity v2 — OWASP CRS anomaly blocking such as rule `949110` now fires on sites that previously skipped these phases).
- **`.htaccess SecRuleEngine DetectionOnly`**: Because LiteHTTPD bridges `DetectionOnly` as `On`, sites relying on `DetectionOnly` in `.htaccess` will see Phase 2/4 detections actively block. Use vhost-level `SecRuleEngine DetectionOnly` when audit-only mode is required.
- **Strict multipart parsing & scoped regex exclusions**: Multipart parsing halts on the first invalid part header (`REQBODY_ERROR`, rule `200002`), and regex target exclusions (`!ARGS:/re/`) only apply to the explicitly named collection.
:::

The following advanced features are available inside OLS server/vhost
`modsecurity_rules` / `modsecurity_rules_file`:

### JSON & XML Body Inspection
```apache
SecRequestBodyAccess On
SecRequestBodyJsonDepthLimit 512
SecParseXmlIntoArgs On

# Enable JSON body processor for application/json
SecRule REQUEST_HEADERS:Content-Type "^application/json" \
    "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

# Enable XML body processor for XML payloads
SecRule REQUEST_HEADERS:Content-Type "^(?:application|text)/xml" \
    "id:200002,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
```

### Runtime Target Exclusions (`ctl:ruleRemoveTargetById` / `ctl:ruleRemoveTargetByTag`)
Instead of turning off the entire WAF for a URI, exclude specific arguments from a single rule or tag:

```apache
# Exclude ARGS:html_body from rule 942100 on /wp-admin/post.php
# NOTE: ctl:ruleRemoveTargetById accepts a SINGLE rule ID (not a range like 942100-942199).
# Repeat the ctl action for each rule ID.
SecRule REQUEST_URI "@beginsWith /wp-admin/post.php" \
    "id:200010,phase:1,pass,nolog,ctl:ruleRemoveTargetById=942100;ARGS:html_body"

# Exclude a parameter across an entire tag family
SecRule REQUEST_URI "@beginsWith /api/webhook" \
    "id:200011,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=attack-sqli;ARGS:payload"
```

### Capability Matrix

| Capability | `.htaccess` (LiteHTTPD) | OLS Server / VHost (`mod_security`) |
|------------|-------------------------|--------------------------------------|
| `SecRuleEngine Off` (per-directory bypass) | Supported (requires OLS `modsecurity on`) | Supported |
| `SecRuleEngine DetectionOnly` | Treated as `On` (fail-safe) | Supported (`SecRuleEngine DetectionOnly` / `ctl:ruleEngine=DetectionOnly`) |
| `modsecurity always` tri-state (OLS 1.9.5+) | Cannot bypass (`modsecurity=off` env ignored) | Supported (`off` / `on` / `always`) |
| JSON / XML body parsing (`SecRequestBodyJsonDepthLimit`, `SecParseXmlIntoArgs`) | Not applicable | Supported (libmodsecurity 3.0.18) |
| `ctl:ruleRemoveTargetById` (single ID) / `ByTag` | Not bridged (use `litehttpd-audit` to detect) | Supported (libmodsecurity 3.0.18) |
| `SecRuleRemoveById` | Not bridged | Supported in server/vhost rule files |

## Verified behaviour

Against OLS 1.9.6 with libmodsecurity 3.0.18:

| Request / Config | Result |
|------------------|--------|
| `/?s=1' OR '1'='1` (WAF `modsecurity on`) | **403** — rule fires |
| Same request under `SecRuleEngine Off` (OLS `modsecurity on`) | **200** — bypassed |
| Same request under `SecRuleEngine Off` (OLS `modsecurity always`) | **403** — bypass intentionally ignored |
| `POST` JSON payload with SQLi (`requestBodyProcessor=JSON`) | **403** — `ARGS_POST` inspected |
| Same JSON payload with `ctl:ruleRemoveTargetById=<id>;ARGS:json.field` | **200** — targeted field excluded |

## Limitations

- **OLS 1.9.5 `modsecurity always` tri-state**: OLS 1.9.5 introduced a three-state server/vhost
  setting (`off` / `on` / `always`). When set to `modsecurity always`, OLS intentionally ignores the
  per-request `modsecurity=off` environment variable, so `.htaccess` `SecRuleEngine Off` cannot
  bypass the WAF. Use `modsecurity on` when per-directory `SecRuleEngine Off` overrides are needed.
- `SecRuleRemoveById` and per-directory rule exclusions have no per-request
  surface in libmodsecurity and are not bridged from `.htaccess`. Run `litehttpd-audit`
  to locate `.htaccess` rule-mutation directives before migrating.
- Requires the OLS `mod_security` module to be installed and enabled in
  server config; without it the directive is accepted but has nothing to
  bypass.
