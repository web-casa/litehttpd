/**
 * htaccess_client_ip.c — Unified trusted client IP & multi-hop XFF resolver.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "htaccess_client_ip.h"
#include "htaccess_cidr.h"
#include "htaccess_esi.h"

#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CIP_MAX_REQ_HEADERS 256
#define CIP_MAX_XFF_HOPS 128

static htaccess_esi_subreq_verify_fn_t g_esi_subreq_verify_fn = NULL;
static htaccess_esi_subreq_verify_fn_t g_esi_cached_ip_fn = NULL;

LHT_INTERNAL void htaccess_esi_subreq_set_verifier(htaccess_esi_subreq_verify_fn_t fn)
{
    g_esi_subreq_verify_fn = fn;
}

LHT_INTERNAL void htaccess_esi_subreq_set_cached_ip_getter(htaccess_esi_subreq_verify_fn_t fn)
{
    g_esi_cached_ip_fn = fn;
}

LHT_INTERNAL int htaccess_ip_normalize(const char *raw, char *out, size_t out_cap)
{
    if (!raw || !raw[0] || !out || out_cap < 2)
        return -1;

    uint32_t v4 = 0;
    if (ip_parse(raw, &v4) == 0) {
        size_t len = strlen(raw);
        if (len >= out_cap)
            return -1;
        memcpy(out, raw, len + 1u);
        return 0;
    }

    uint8_t v6[16];
    if (ip_parse_v6(raw, v6) == 0) {
        if (cidr_unwrap_v4_mapped(v6, &v4)) {
            struct in_addr a4;
            a4.s_addr = htonl(v4);
            return inet_ntop(AF_INET, &a4, out, (socklen_t)out_cap) ? 0 : -1;
        }
        return inet_ntop(AF_INET6, v6, out, (socklen_t)out_cap) ? 0 : -1;
    }
    return -1;
}

LHT_INTERNAL int htaccess_ip_is_loopback(const char *ip)
{
    if (!ip || !ip[0])
        return 0;
    uint32_t v4 = 0;
    if (ip_parse(ip, &v4) == 0)
        return ((v4 >> 24) == 127u) ? 1 : 0;
    uint8_t v6[16];
    if (ip_parse_v6(ip, v6) == 0) {
        if (cidr_unwrap_v4_mapped(v6, &v4))
            return ((v4 >> 24) == 127u) ? 1 : 0;
        static const uint8_t k_lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        return (memcmp(v6, k_lo6, 16) == 0) ? 1 : 0;
    }
    return 0;
}

LHT_INTERNAL int htaccess_ip_in_cidrs(const char *ip, const char *cidr_list)
{
    if (!ip || !ip[0] || !cidr_list || !cidr_list[0])
        return 0;

    uint32_t v4_ip = 0;
    int have_v4 = (ip_parse(ip, &v4_ip) == 0);
    uint8_t v6_ip[16];
    int have_v6 = 0;
    if (!have_v4 && ip_parse_v6(ip, v6_ip) == 0) {
        have_v6 = 1;
        if (cidr_unwrap_v4_mapped(v6_ip, &v4_ip))
            have_v4 = 1;
    }
    if (!have_v4 && !have_v6)
        return 0;

    char *copy = strdup(cidr_list);
    if (!copy)
        return 0;

    int hit = 0;
    char *sp = NULL;
    for (char *tok = strtok_r(copy, " ,\t", &sp); tok; tok = strtok_r(NULL, " ,\t", &sp)) {
        if (strchr(tok, ':')) {
            cidr_v6_t c6;
            if (have_v6 && cidr_v6_parse(tok, &c6) == 0 && cidr_v6_match(&c6, v6_ip)) {
                hit = 1;
                break;
            }
        } else {
            cidr_v4_t c4;
            if (have_v4 && cidr_parse(tok, &c4) == 0 && cidr_match(&c4, v4_ip)) {
                hit = 1;
                break;
            }
        }
    }
    free(copy);
    return hit;
}

LHT_INTERNAL int htaccess_merge_trusted_proxies(const htaccess_directive_t *directives,
                                                int include_bf, int include_bc, char *out,
                                                size_t out_cap, int *out_xff_explicit_off)
{
    if (out_xff_explicit_off)
        *out_xff_explicit_off = 0;
    if (!out || out_cap == 0)
        return -1;
    out[0] = '\0';
    if (!directives)
        return 0;

    size_t pos = 0;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (include_bf && d->type == DIR_BRUTE_FORCE_X_FORWARDED_FOR && out_xff_explicit_off)
            *out_xff_explicit_off = (d->data.brute_force.enabled == 0);
        int want = (include_bf && d->type == DIR_BRUTE_FORCE_TRUSTED_PROXY) ||
                   (include_bc && d->type == DIR_BOT_CHALLENGE_TRUSTED_PROXY);
        if (!want || !d->value || !d->value[0])
            continue;
        size_t vlen = strlen(d->value);
        size_t sep = (pos > 0) ? 1u : 0u;
        if (sep + vlen >= out_cap - pos) {
            out[0] = '\0';
            return -1;
        }
        if (sep)
            out[pos++] = ',';
        memcpy(out + pos, d->value, vlen);
        pos += vlen;
        out[pos] = '\0';
    }
    return 0;
}

LHT_INTERNAL int htaccess_resolve_tcp_peer(lsi_session_t *session, char *out, size_t out_cap,
                                           int *out_env_poisoned)
{
    if (out_env_poisoned)
        *out_env_poisoned = 0;
    if (!out || out_cap < 2)
        return -1;
    out[0] = '\0';
    if (!session)
        return -1;

    /* Reject OS environ PROXY_REMOTE_ADDR shadowing (OLS get_req_env falls back
     * to getenv() when unset in RequestVars). */
    if (getenv("PROXY_REMOTE_ADDR") != NULL) {
        if (out_env_poisoned)
            *out_env_poisoned = 1;
        return -1;
    }

    int proxy_len = 0;
    const char *proxy_peer = lsi_session_get_env(session, "PROXY_REMOTE_ADDR", 17, &proxy_len);
    const char *src = NULL;
    int slen = 0;
    if (proxy_peer && proxy_len > 0) {
        src = proxy_peer;
        slen = proxy_len;
    } else {
        src = lsi_session_get_client_ip(session, &slen);
    }
    if (!src || slen <= 0 || (size_t)slen >= out_cap)
        return -1;

    memcpy(out, src, (size_t)slen);
    out[slen] = '\0';
    return 0;
}

LHT_INTERNAL int htaccess_esi_subreq_guard(lsi_session_t *session, const char *peer_ip,
                                           char *out_ip, size_t out_cap)
{
    if (!session || !peer_ip || !peer_ip[0] || !out_ip || out_cap < 2)
        return 0;
    if (!htaccess_ip_is_loopback(peer_ip))
        return 0;

    int mk_len = 0;
    const char *mk = lsi_session_get_req_header_by_name(
        session, ESI_SUBREQ_MARKER, (int)(sizeof(ESI_SUBREQ_MARKER) - 1), &mk_len);
    if (!mk || mk_len <= 0)
        return 0;

    if (g_esi_cached_ip_fn) {
        int crc = g_esi_cached_ip_fn(session, out_ip, out_cap);
        if (crc != 0)
            return crc;
    }

    if (!g_esi_subreq_verify_fn)
        return -1;

    char verified_raw[64] = {0};
    if (g_esi_subreq_verify_fn(session, verified_raw, sizeof(verified_raw)) != 0)
        return -1;
    if (htaccess_ip_normalize(verified_raw, out_ip, out_cap) != 0)
        return -1;
    return 1;
}

typedef struct {
    const char *ptr;
    size_t len;
} cip_hop_t;

LHT_INTERNAL int htaccess_pick_effective_ip_multi(const char *peer_ip, const struct iovec *xff_vals,
                                                  size_t xff_count, const char *trusted_cidrs,
                                                  char *out, size_t out_cap, int *out_peer_trusted)
{
    if (out_peer_trusted)
        *out_peer_trusted = 0;
    if (!out || out_cap < 2)
        return -1;
    out[0] = '\0';

    char cur_ip[64];
    if (htaccess_ip_normalize(peer_ip, cur_ip, sizeof(cur_ip)) != 0)
        return -1;

    if (!trusted_cidrs || !trusted_cidrs[0] || !htaccess_ip_in_cidrs(cur_ip, trusted_cidrs)) {
        size_t len = strlen(cur_ip);
        if (len >= out_cap)
            return -1;
        memcpy(out, cur_ip, len + 1u);
        return 0;
    }

    if (out_peer_trusted)
        *out_peer_trusted = 1;

    if (!xff_vals || xff_count == 0) {
        size_t len = strlen(cur_ip);
        if (len >= out_cap)
            return -1;
        memcpy(out, cur_ip, len + 1u);
        return 0;
    }

    cip_hop_t hops[CIP_MAX_XFF_HOPS];
    size_t nhops = 0;
    for (size_t h = 0; h < xff_count; h++) {
        const char *base = (const char *)xff_vals[h].iov_base;
        size_t vlen = xff_vals[h].iov_len;
        if (!base || vlen == 0)
            continue;
        size_t i = 0;
        while (i < vlen) {
            while (i < vlen && (base[i] == ' ' || base[i] == '\t' || base[i] == ','))
                i++;
            if (i >= vlen)
                break;
            size_t start = i;
            while (i < vlen && base[i] != ',')
                i++;
            size_t end = i;
            while (end > start && (base[end - 1] == ' ' || base[end - 1] == '\t'))
                end--;
            if (end > start) {
                if (nhops >= CIP_MAX_XFF_HOPS)
                    return -2;
                hops[nhops].ptr = base + start;
                hops[nhops].len = end - start;
                nhops++;
            }
        }
    }

    for (size_t idx = nhops; idx > 0; idx--) {
        cip_hop_t hop = hops[idx - 1];
        char hop_raw[64];
        char hop_norm[64];
        if (hop.len == 0 || hop.len >= sizeof(hop_raw))
            break;
        memcpy(hop_raw, hop.ptr, hop.len);
        hop_raw[hop.len] = '\0';
        if (htaccess_ip_normalize(hop_raw, hop_norm, sizeof(hop_norm)) != 0)
            break;
        size_t nlen = strlen(hop_norm);
        if (nlen >= sizeof(cur_ip))
            break;
        memcpy(cur_ip, hop_norm, nlen + 1u);
        if (!htaccess_ip_in_cidrs(cur_ip, trusted_cidrs))
            break;
    }

    size_t flen = strlen(cur_ip);
    if (flen >= out_cap)
        return -1;
    memcpy(out, cur_ip, flen + 1u);
    return 0;
}

LHT_INTERNAL int htaccess_peel_xff_headers(lsi_session_t *session, const char *tcp_peer,
                                           const char *trusted_cidrs, char *out, size_t out_cap,
                                           int *out_peer_trusted)
{
    if (out_peer_trusted)
        *out_peer_trusted = 0;
    if (!out || out_cap < 2)
        return -1;
    out[0] = '\0';

    char norm_peer[64];
    if (htaccess_ip_normalize(tcp_peer, norm_peer, sizeof(norm_peer)) != 0)
        return -1;

    if (!session || !trusted_cidrs || !trusted_cidrs[0] ||
        !htaccess_ip_in_cidrs(norm_peer, trusted_cidrs)) {
        size_t len = strlen(norm_peer);
        if (len >= out_cap)
            return -1;
        memcpy(out, norm_peer, len + 1u);
        return 0;
    }

    if (out_peer_trusted)
        *out_peer_trusted = 1;

    struct iovec *names = (struct iovec *)calloc(CIP_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *vals = (struct iovec *)calloc(CIP_MAX_REQ_HEADERS, sizeof(struct iovec));
    struct iovec *xff_vals = (struct iovec *)calloc(CIP_MAX_REQ_HEADERS, sizeof(struct iovec));
    if (!names || !vals || !xff_vals) {
        free(names);
        free(vals);
        free(xff_vals);
        return -2;
    }

    int hrc = lsi_session_get_req_headers_all(session, names, vals, CIP_MAX_REQ_HEADERS);
    int rc = 0;
    if (hrc < 0) {
        if (hrc == -2) {
            rc = -2;
        } else {
            /* Header-enumeration API unavailable in minimal test shim: fall back to single
             * header lookup. */
            int xff_len = 0;
            const char *xff =
                lsi_session_get_req_header_by_name(session, "X-Forwarded-For", 15, &xff_len);
            if (xff && xff_len > 0) {
                struct iovec one = {.iov_base = (void *)xff, .iov_len = (size_t)xff_len};
                rc = htaccess_pick_effective_ip_multi(norm_peer, &one, 1, trusted_cidrs, out,
                                                      out_cap, out_peer_trusted);
            } else {
                size_t len = strlen(norm_peer);
                if (len < out_cap)
                    memcpy(out, norm_peer, len + 1u);
                else
                    rc = -1;
            }
        }
    } else {
        size_t xff_count = 0;
        for (int i = 0; i < hrc; i++) {
            const char *hn = (const char *)names[i].iov_base;
            if (hn && names[i].iov_len == 15u && strncasecmp(hn, "X-Forwarded-For", 15) == 0) {
                xff_vals[xff_count++] = vals[i];
            }
        }
        rc = htaccess_pick_effective_ip_multi(norm_peer, xff_vals, xff_count, trusted_cidrs, out,
                                              out_cap, out_peer_trusted);
    }

    free(names);
    free(vals);
    free(xff_vals);
    return rc;
}

LHT_INTERNAL int htaccess_resolve_client_ip_ex(lsi_session_t *session, const char *trusted_cidrs,
                                               int use_xff, char *out, size_t out_cap,
                                               int *out_peer_trusted)
{
    if (out_peer_trusted)
        *out_peer_trusted = 0;
    if (!out || out_cap < 2)
        return -1;
    out[0] = '\0';

    char raw_peer[64];
    int poisoned = 0;
    if (htaccess_resolve_tcp_peer(session, raw_peer, sizeof(raw_peer), &poisoned) != 0)
        return -1;

    char norm_peer[64];
    if (htaccess_ip_normalize(raw_peer, norm_peer, sizeof(norm_peer)) != 0)
        return -1;

    int esi_rc = htaccess_esi_subreq_guard(session, norm_peer, out, out_cap);
    if (esi_rc < 0)
        return HTACCESS_CIP_ERR_ESI_FORGED;
    if (esi_rc > 0)
        return 0;

    if (use_xff && trusted_cidrs && trusted_cidrs[0]) {
        return htaccess_peel_xff_headers(session, norm_peer, trusted_cidrs, out, out_cap,
                                         out_peer_trusted);
    }

    /* When trusted_cidrs is empty AND XFF is NOT explicitly turned off, do NOT
     * replace OLS's lsi_session_get_client_ip() with PROXY_REMOTE_ADDR (behind a
     * local reverse proxy with useClientIpInHeader, PROXY_REMOTE_ADDR is 127.0.0.1
     * while get_client_ip() holds the external client IP). */
    if (use_xff) {
        int cip_len = 0;
        const char *cip = lsi_session_get_client_ip(session, &cip_len);
        if (!cip || cip_len <= 0 || (size_t)cip_len >= sizeof(raw_peer))
            return -1;
        memcpy(raw_peer, cip, (size_t)cip_len);
        raw_peer[cip_len] = '\0';
        return htaccess_ip_normalize(raw_peer, out, out_cap);
    }

    size_t len = strlen(norm_peer);
    if (len >= out_cap)
        return -1;
    memcpy(out, norm_peer, len + 1u);
    return 0;
}

LHT_INTERNAL const char *htaccess_get_effective_remote_addr(lsi_session_t *session, char *buf,
                                                            size_t buf_cap, int *out_len,
                                                            int *out_esi_forged)
{
    if (out_len)
        *out_len = 0;
    if (out_esi_forged)
        *out_esi_forged = 0;
    if (!session || !buf || buf_cap < 2)
        return NULL;
    buf[0] = '\0';

    /* Check OS environ poisoning before trusting cached or session values. */
    if (getenv("PROXY_REMOTE_ADDR") != NULL)
        return NULL;

    if (g_esi_cached_ip_fn) {
        int crc = g_esi_cached_ip_fn(session, buf, buf_cap);
        if (crc < 0)
            return NULL;
        if (crc > 0) {
            if (out_len)
                *out_len = (int)strlen(buf);
            return buf;
        }
    }

    char raw_peer[64];
    char norm_peer[64];
    int poisoned = 0;
    if (htaccess_resolve_tcp_peer(session, raw_peer, sizeof(raw_peer), &poisoned) == 0 &&
        htaccess_ip_normalize(raw_peer, norm_peer, sizeof(norm_peer)) == 0) {
        int esi_rc = htaccess_esi_subreq_guard(session, norm_peer, buf, buf_cap);
        if (esi_rc < 0) {
            if (out_esi_forged)
                *out_esi_forged = 1;
            return NULL;
        }
        if (esi_rc > 0) {
            if (out_len)
                *out_len = (int)strlen(buf);
            return buf;
        }
    } else if (poisoned) {
        return NULL;
    }

    int cip_len = 0;
    const char *cip = lsi_session_get_client_ip(session, &cip_len);
    if (!cip || cip_len <= 0 || (size_t)cip_len >= buf_cap)
        return NULL;
    memcpy(buf, cip, (size_t)cip_len);
    buf[cip_len] = '\0';
    if (out_len)
        *out_len = cip_len;
    return buf;
}
