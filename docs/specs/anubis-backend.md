# P2 Design Memo: Anubis Backend & Dynamic Zstd Streaming (Deferred)

> **Status**: Design memo only — **NOT implemented in LiteHTTPD v2.6.0**.
> Recorded to preserve architectural decisions for a future release without
> expanding v2.6.0 scope or adding external runtime dependencies.

## 1. Anubis Forward-Auth / External PoW Backend

### Context
In v2.6.0, LiteHTTPD ships two zero-dependency in-process challenge providers:
- `BotChallengeProvider builtin` (FNV-1a JS PoW, HTTP + HTTPS)
- `BotChallengeProvider altcha` (pure-`std` Rust ALTCHA v1 SHA-256 PoW, HTTPS-only with automatic builtin fallback on HTTP)

Some operators running multi-service edge proxies also evaluate
[Anubis](https://github.com/TecharoHQ/anubis) as an out-of-process HTTP PoW
proxy.

### Proposed Future Design (If Demanded Post-v2.6.0)
1. **No sidecar bundled in RPM**: Anubis remains an optional external service
   managed independently by the operator; LiteHTTPD would only speak HTTP to a
   configured loopback/UDS upstream (`BotChallengeProvider anubis` +
   `BotChallengeUpstream uds:///run/anubis.sock`).
2. **Non-blocking LSIAPI subrequest**: Reuse an async `LSI_HKPT_HTTP_BEGIN`
   forward-auth check (`GET /auth` with original `Host`, `X-Forwarded-Uri`,
   `X-Real-IP`, `Cookie`) with strict connect/read timeouts (<= 500ms) and
   configurable fail-open/fail-closed policy.
3. **Why deferred**:
   - In-process `litehttpd-core` ALTCHA v1 already delivers SHA-256 WebCrypto
     PoW, zero extra network hops, zero daemon orchestration, and shared
     `lhttpd_bot` cookies across OLS workers with sub-millisecond verification.
   - Maintaining an async HTTP forward-auth state machine inside OLS hooks adds
     complexity that is only justified if real user demand emerges beyond
     `builtin` + `altcha`.

## 2. Dynamic Zstd Response Compression

### Context
OpenLiteSpeed 1.9.5 links static `libzstd 1.5.7` (`-DWITH_ZSTD=ON`) and
supports **static file Zstd pre-compression** (`.lzs` cache files when
`enableZstdCompress 1` and `zstdAutoUpdateStatic 1`). Upstream OLS 1.9.5 does
not yet implement streaming Zstd compression for dynamic (PHP/proxy) responses.

### Proposed Future Design
- Track upstream OpenLiteSpeed commits for native `ZstdBuf` streaming support
  in `HttpResp` / `GzipBuf` rather than carrying a large invasive fork patch on
  the OLS hot path.
- Once upstream lands dynamic Zstd or if LiteHTTPD chooses to maintain a
  dedicated patch, verify `Accept-Encoding: zstd` negotiation order
  (`zstd` vs `br` vs `gzip`), `Vary: Accept-Encoding`, streaming flush behavior,
  and zero `DT_NEEDED` on `libzstd.so` (static `libzstd.a` linkage).
