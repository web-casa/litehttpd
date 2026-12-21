---
title: ESI
description: Edge Side Includes — fragment inclusion, comment stripping and variable substitution
---

ESI processing is opt-in per directory with `EsiEnable`. When enabled,
response bodies of **handler output** (PHP and other dynamic handlers)
are filtered through the ESI engine; static files served from the OLS
sendfile fast path are not transformed.

## Directives

| Directive | Syntax | Default |
|-----------|--------|---------|
| `EsiEnable` | `On\|Off` | Off |
| `EsiRequireResponseHeader` | `On\|Off` | Off |
| `EsiIncludeAllowPrefix` | `<prefix>\|Off` | Off (unrestricted) |

- **`EsiRequireResponseHeader On`** (`v3.4.1+`): requires upstream responses to
  also emit `X-LiteSpeed-ESI: on` before ESI tag processing runs, preventing
  unintended ESI evaluation on user-generated HTML responses.
- **`EsiIncludeAllowPrefix <prefix>`** (`v3.4.1+`): restricts
  `<esi:include src="...">` targets to paths matching `<prefix>` (segment-aware
  for prefixes without a trailing `/`, matching exact, `/`, or `?` boundaries).
  Pass `Off` to clear an inherited prefix.

## Supported Tags

| Tag | Effect |
|-----|--------|
| `<esi:include src="/frag.html"/>` | Inline a fragment from the document root |
| `<esi:remove> … </esi:remove>` | Strip the enclosed content |
| `<esi:comment> … </esi:comment>` | Strip (comments never reach the client) |
| `<esi:vars> … </esi:vars>` | Substitute `$(VARIABLE)` references |

Supported variables inside `<esi:vars>`: `$(HTTP_USER_AGENT)`,
`$(HTTP_COOKIE)`, `$(HTTP_REFERER)`, `$(HTTP_HOST)`, `$(QUERY_STRING)`,
`$(REQUEST_METHOD)`, `$(REMOTE_ADDR)`. Unknown variables expand to an
empty string (W3C behaviour).

## Example

```apache
# .htaccess
EsiEnable On
```

```php
<?php
echo 'A<esi:include src="/frag.html"/>B';
echo '<esi:comment>internal note</esi:comment>C';
```

Response body the client receives (assuming `/frag.html` contains
`FRAGMENT`): `AFRAGMENTBC`.

## Include Security

`<esi:include>` is hardened against file disclosure:

- `src` must be an absolute path **inside the document root** — resolved
  with `realpath` containment, so intermediate symlinked directories cannot
  escape (an attacker-writable `uploads/` symlink aimed at `/etc` is
  refused)
- path traversal (`..`) rejected
- `O_NOFOLLOW` open; regular files only; 64 KB per fragment
- a missing or oversized fragment simply removes the tag — the page is
  still served

## Content-Type Gating

ESI applies to `text/html` and `application/xhtml+xml` responses only, and
never to compressed bodies. Other content types pass through untouched.

## Chunk-Boundary Correctness

Since LiteHTTPD v2.7.0, the ESI tag state machine, quote-aware `<esi:include src>`
attribute parser, `$(VARIABLE)` expander, URI validator, and dynamic placeholder
splicer run inside the pure-`std` Rust core (`rust/litehttpd-core/src/esi.rs`)
statically linked into `litehttpd_htaccess.so`. Tags split across response chunks
(streamed output) are reassembled before processing, full-response tag scanning
never misses tags past 4 KB, and `data-src=` / `>` inside quoted attributes are
handled safely without leaking ESI markup.

## Dynamic Includes

An `src` that does not match a static file (or points at a handler such
as `.php`) is resolved as a **loopback sub-request**: the fragment runs
the full OLS pipeline — `.htaccess`, PHP/LSAPI, mod_security — and its
response body is spliced into the page. This is the LSWS Enterprise
dynamic-ESI behaviour.

```apache
EsiEnable On
```

```php
<?php echo 'Hello <esi:include src="/cart-summary.php"/>!'; ?>
```

`/cart-summary.php` executes with the parent's **Cookie** and **Host**
headers forwarded, so session-dependent fragments render correctly. Query
strings pass through (`/frag.php?n=7`).

Semantics and safeguards:

- **Hold-and-join**: output is retained from the first dynamic include
  and joined at response end — a page never streams out of order.
- **Hard budgets**: 1s per fragment, 2.5s per page (env
  `LITEHTTPD_ESI_DYN_TIMEOUT_MS` / `LITEHTTPD_ESI_DYN_TOTAL_MS`), 16
  fragments per page, 64 KB per fragment body. Every overflow removes the
  tag and completes the page (fail-open).
- **Loop protection & HMAC client-IP binding (`esi-subreq-v2`, `v3.4.1+`)**:
  fragment requests carry `X-LiteHttpd-Esi-Subrequest: 1` (visible to PHP in
  `$_SERVER`) plus an HMAC-SHA256-signed timestamp, host, request target, and
  client IP binding; a marked request refuses further *dynamic* includes —
  static ESI inside fragments still works.
- **Fail-closed `/proc/self/fd` re-verification (`v3.4.1+`)**: static include
  reads fail closed if Linux `readlink("/proc/self/fd/<fd>")` fails or escapes
  the resolved document root.
- **Handler files are never inlined as source**: `.php` and friends skip
  the static fast path unconditionally.
- **Chunked dynamic responses (v2.8.0+)**: Loopback dynamic fragments may stream
  `Transfer-Encoding: chunked` (PHP `ob_flush()`/`flush()`, Node.js, Python).
  The pure-`std` Rust incremental HTTP/1.1 + RFC 9112 parser
  (`rust/litehttpd-core/src/esi_http.rs`) decodes chunk extensions and trailers
  while strictly enforcing the 64 KB decoded body cap, 8 KB header cap, 128 KB
  wire cap, 4096 max chunks, and rejecting CL+TE smuggling, duplicate headers,
  non-identity `Content-Encoding`, and truncated responses.
- **Workers**: the joiner blocks briefly while a *different* OLS worker
  serves the fragment (with retries against connection-routing races).
  Run OLS with **Children ≥ 2**; on a single-worker instance every
  fragment times out and pages complete fail-open.
- The loopback target defaults to `127.0.0.1:80`; override with
  `LITEHTTPD_ESI_LOOPBACK=host:port`.
