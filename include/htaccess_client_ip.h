/**
 * htaccess_client_ip.h — Unified trusted client IP & multi-hop XFF resolver.
 *
 * Defends against OLS `useClientIpInHeader` overwrite (reads session env
 * PROXY_REMOTE_ADDR first and rejects OS environ PROXY_REMOTE_ADDR poisoning),
 * collects ALL X-Forwarded-For request headers via
 * lsi_session_get_req_headers_all(), splits comma-separated hops, and peels
 * right-to-left while each peer/hop is in the merged trusted_cidrs list,
 * stopping at the first untrusted hop.
 *
 * Also exposes a fail-closed loopback ESI subrequest client-IP verifier hook
 * so dynamic ESI subrequests arriving over 127.0.0.1 / ::1 never inherit
 * localhost privilege (`Require local` / `Require ip 127.0.0.1`) unless
 * authenticated by an internal per-boot HMAC signature.
 */
#ifndef HTACCESS_CLIENT_IP_H
#define HTACCESS_CLIENT_IP_H

#include "htaccess_directive.h"
#include "ls.h"

#include <stddef.h>
#include <sys/uio.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef LHT_INTERNAL
#if defined(__GNUC__) || defined(__clang__)
#define LHT_INTERNAL __attribute__((visibility("hidden")))
#else
#define LHT_INTERNAL
#endif
#endif

/** Distinct error code returned when a loopback ESI subrequest fails HMAC auth. */
#define HTACCESS_CIP_ERR_ESI_FORGED (-3)

/**
 * Callback registered by runtime (htaccess_esi_fetch.c) to verify
 * X-LiteHttpd-Esi-Client-Ip + X-LiteHttpd-Esi-Ts + X-LiteHttpd-Esi-Sig on
 * incoming loopback subrequests carrying X-LiteHttpd-Esi-Subrequest.
 * Returns 0 on valid signature with normalized IP written to out_ip; -1 otherwise.
 */
typedef int (*htaccess_esi_subreq_verify_fn_t)(lsi_session_t *session, char *out_ip,
                                               size_t out_cap);

LHT_INTERNAL void htaccess_esi_subreq_set_verifier(htaccess_esi_subreq_verify_fn_t fn);

/**
 * Optional callback registered by htaccess_req_ctx.c to return a previously
 * latched verified ESI subrequest parent client IP from LSI_DATA_HTTP without
 * requiring standalone binaries to link htaccess_req_ctx.c.
 * Returns 1 if cached IP written to out_ip, 0 if none cached, -1 on buffer error.
 */
LHT_INTERNAL void htaccess_esi_subreq_set_cached_ip_getter(htaccess_esi_subreq_verify_fn_t fn);

/**
 * Guard loopback requests carrying X-LiteHttpd-Esi-Subrequest.
 * Returns:
 *   0 — not a loopback ESI subrequest (caller should use peer_ip normally)
 *   1 — verified signed loopback ESI subrequest (out_ip holds parent client IP)
 *  -1 — missing/invalid signature on loopback ESI subrequest (caller MUST fail closed)
 */
LHT_INTERNAL int htaccess_esi_subreq_guard(lsi_session_t *session, const char *peer_ip,
                                           char *out_ip, size_t out_cap);

/** Returns 1 if ip is IPv4 loopback (127.0.0.0/8), IPv6 ::1, or ::ffff:127.x.x.x. */
LHT_INTERNAL int htaccess_ip_is_loopback(const char *ip);

/** Validate and normalize an IPv4/IPv6 literal (unwraps ::ffff:A.B.C.D). Returns 0 or -1. */
LHT_INTERNAL int htaccess_ip_normalize(const char *raw, char *out, size_t out_cap);

/** Space/comma/tab-separated IPv4 & IPv6 CIDR membership test (with ::ffff: unwrap). */
LHT_INTERNAL int htaccess_ip_in_cidrs(const char *ip, const char *cidr_list);

/**
 * Merge ALL trusted-proxy directives in scope instead of last-one-wins overwriting.
 * Returns 0 on success (out may be empty string if none present), -1 on buffer overflow.
 */
LHT_INTERNAL int htaccess_merge_trusted_proxies(const htaccess_directive_t *directives,
                                                int include_bf, int include_bc, char *out,
                                                size_t out_cap, int *out_xff_explicit_off);

/**
 * Resolve authoritative TCP peer IP (PROXY_REMOTE_ADDR first, falling back to
 * lsi_session_get_client_ip copied strictly by length). Rejects poisoned OS
 * environ PROXY_REMOTE_ADDR. Returns 0 on success, -1 on error/missing/oversized.
 */
LHT_INTERNAL int htaccess_resolve_tcp_peer(lsi_session_t *session, char *out, size_t out_cap,
                                           int *out_env_poisoned);

/**
 * Pure multi-hop right-to-left XFF peeling over an ordered array of XFF header values.
 * Returns 0 on success, -1 if peer_ip is invalid/missing, -2 if hop count exceeds bound.
 */
LHT_INTERNAL int htaccess_pick_effective_ip_multi(const char *peer_ip, const struct iovec *xff_vals,
                                                  size_t xff_count, const char *trusted_cidrs,
                                                  char *out, size_t out_cap, int *out_peer_trusted);

/**
 * Peel ALL X-Forwarded-For headers from session right-to-left while peer/hop is trusted.
 * Returns 0 on success, -1 on invalid peer, -2 if headers/hops exceed bounded cap.
 */
LHT_INTERNAL int htaccess_peel_xff_headers(lsi_session_t *session, const char *tcp_peer,
                                           const char *trusted_cidrs, char *out, size_t out_cap,
                                           int *out_peer_trusted);

/**
 * Full unified resolution:
 *   1) Check loopback TCP peer (PROXY_REMOTE_ADDR > get_client_ip by length)
 *      for ESI subrequest HMAC guard (fails closed with HTACCESS_CIP_ERR_ESI_FORGED
 *      if unsigned/invalid).
 *   2) If use_xff && trusted_cidrs non-empty: peel ALL X-Forwarded-For headers
 *      right-to-left starting from TCP peer (PROXY_REMOTE_ADDR > get_client_ip).
 *   3) If !use_xff (explicitly off): return raw TCP peer (PROXY_REMOTE_ADDR >
 *      get_client_ip).
 *   4) Otherwise (no trusted_cidrs and XFF not explicitly off): preserve OLS's
 *      lsi_session_get_client_ip() (supports local reverse proxy with
 *      useClientIpInHeader without making external users appear as 127.0.0.1).
 * Returns 0 on success, -1 on missing/unparseable/poisoned IP, -2 on header/hop
 * limit overflow, HTACCESS_CIP_ERR_ESI_FORGED (-3) on invalid ESI subrequest.
 */
LHT_INTERNAL int htaccess_resolve_client_ip_ex(lsi_session_t *session, const char *trusted_cidrs,
                                               int use_xff, char *out, size_t out_cap,
                                               int *out_peer_trusted);

/**
 * ESI-aware effective REMOTE_ADDR lookup for IP-dependent paths (Require,
 * expr REMOTE_ADDR / -ipmatch, SetEnvIf Remote_Addr, ESI vars, etc.).
 * Returns pointer to NUL-terminated IP in `buf` (with *out_len set), or NULL
 * on missing IP / poisoned env / forged ESI subrequest (*out_esi_forged = 1).
 */
LHT_INTERNAL const char *htaccess_get_effective_remote_addr(lsi_session_t *session, char *buf,
                                                            size_t buf_cap, int *out_len,
                                                            int *out_esi_forged);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* HTACCESS_CLIENT_IP_H */
