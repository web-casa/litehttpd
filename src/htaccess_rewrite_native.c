/**
 * htaccess_rewrite_native.c — built-in RewriteRule/RewriteCond engine.
 *
 * Design: docs/specs/rewrite-native.md (created with this engine).
 * All regex work goes through the P1 wrapper (htre_*) so tri-state
 * results and resource limits are honoured; an HTRE_HIT_LIMIT aborts the
 * whole chain (fail-closed on ReDoS-shaped patterns).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "htaccess_rewrite_native.h"
#include "htaccess_regex.h"
#include "htaccess_expr.h"
#include "htaccess_exec_env.h"

#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <sys/stat.h>

/* ------------------------------------------------------------------ */
/*  Small dynamic string                                               */
/* ------------------------------------------------------------------ */

typedef struct {
    char *buf;
    size_t len, cap;
    int oom;
} rw_str_t;

static void rws_init(rw_str_t *s, size_t cap)
{
    s->buf = malloc(cap);
    s->len = 0;
    s->cap = s->buf ? cap : 0;
    s->oom = s->buf ? 0 : 1;
}

static void rws_free(rw_str_t *s)
{
    free(s->buf);
    s->buf = NULL;
}

static void rws_append(rw_str_t *s, const char *data, size_t n)
{
    if (s->oom || (!data && n))
        return;
    if (n == 0)
        return;
    if (n > SIZE_MAX - s->len - 1) {
        s->oom = 1;
        return;
    }
    size_t needed = s->len + n + 1;
    if (needed > s->cap) {
        size_t nc = s->cap ? s->cap : 64;
        while (nc < needed) {
            if (nc > SIZE_MAX / 2) {
                nc = needed;
                break;
            }
            nc *= 2;
        }
        char *nb = realloc(s->buf, nc);
        if (!nb) {
            s->oom = 1;
            return;
        }
        s->buf = nb;
        s->cap = nc;
    }
    memcpy(s->buf + s->len, data, n);
    s->len += n;
    s->buf[s->len] = '\0';
}

/* ------------------------------------------------------------------ */
/*  Flag parsing                                                       */
/* ------------------------------------------------------------------ */

#define RW_MAX_ENV_FLAGS 4

typedef struct {
    char name[64];
    char val[128];
} rw_env_assign_t;

typedef struct {
    int redirect; /* 0 none; else 301..308 (default 302 for R) */
    int last;     /* [L] or [END] */
    int nocase;
    int qsa;
    int qsd;       /* [QSD] Query String Discard (Apache 2.4, overrides QSA) */
    int forbidden; /* [F] -> 403 */
    int gone;      /* [G] -> 410 */
    int proxy;     /* [P] -> rejected in .htaccess (SSRF defense) */
    int invalid;   /* malformed or oversized flags_raw -> fail closed */
    int env_count;
    rw_env_assign_t envs[RW_MAX_ENV_FLAGS];
} rw_flags_t;

/* flags_raw is "[L,QSA]" (brackets included) or NULL */
static void parse_flags(const char *flags_raw, rw_flags_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!flags_raw || !flags_raw[0])
        return;

    char tmp[256];
    size_t n = strlen(flags_raw);
    if (n < 2 || flags_raw[0] != '[' || flags_raw[n - 1] != ']' || n >= sizeof(tmp)) {
        out->invalid = 1;
        return;
    }
    /* strip brackets */
    memcpy(tmp, flags_raw + 1, n - 2);
    tmp[n - 2] = '\0';

    char *saveptr = NULL;
    for (char *tok = strtok_r(tmp, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        if (strcasecmp(tok, "L") == 0 || strcasecmp(tok, "END") == 0)
            out->last = 1;
        else if (strcasecmp(tok, "NC") == 0)
            out->nocase = 1;
        else if (strcasecmp(tok, "QSA") == 0)
            out->qsa = 1;
        else if (strcasecmp(tok, "QSD") == 0)
            out->qsd = 1;
        else if (strcasecmp(tok, "F") == 0)
            out->forbidden = 1;
        else if (strcasecmp(tok, "G") == 0)
            out->gone = 1;
        else if (strcasecmp(tok, "P") == 0 || strcasecmp(tok, "proxy") == 0)
            out->proxy = 1;
        else if (strncasecmp(tok, "E=", 2) == 0 || strncasecmp(tok, "env=", 4) == 0) {
            const char *spec = (tok[1] == '=') ? tok + 2 : tok + 4;
            const char *colon = strchr(spec, ':');
            if (colon && colon > spec && out->env_count < RW_MAX_ENV_FLAGS) {
                size_t klen = (size_t)(colon - spec);
                size_t vlen = strlen(colon + 1);
                if (klen < sizeof(out->envs[0].name) && vlen < sizeof(out->envs[0].val)) {
                    rw_env_assign_t *ea = &out->envs[out->env_count++];
                    memcpy(ea->name, spec, klen);
                    ea->name[klen] = '\0';
                    memcpy(ea->val, colon + 1, vlen + 1);
                }
            } else if (!colon && spec[0] != '\0' && spec[0] != '!' &&
                       out->env_count < RW_MAX_ENV_FLAGS) {
                /* Colon-less [E=VAR] assigns "1" (matches Apache mod_rewrite & OLS). */
                size_t klen = strlen(spec);
                if (klen < sizeof(out->envs[0].name)) {
                    rw_env_assign_t *ea = &out->envs[out->env_count++];
                    memcpy(ea->name, spec, klen + 1);
                    ea->val[0] = '1';
                    ea->val[1] = '\0';
                }
            }
        } else if ((tok[0] == 'R' || tok[0] == 'r') && (tok[1] == '\0' || tok[1] == '=')) {
            if (tok[1] == '=') {
                int code = atoi(tok + 2);
                if (code >= 301 && code <= 308)
                    out->redirect = code;
            }
            if (!out->redirect)
                out->redirect = 302;
        }
        /* NE / PT / CO / etc: accepted, no-op in this subset */
    }

    /* Apache 2.4 mod_rewrite: [QSD] takes precedence over [QSA]. */
    if (out->qsd)
        out->qsa = 0;
}

/* ------------------------------------------------------------------ */
/*  RewriteCond evaluation                                             */
/* ------------------------------------------------------------------ */

static int rw_path_within_root(const char *target, const char *real_root, size_t rr_len)
{
    if (!target || !real_root || rr_len == 0)
        return 0;
    if (rr_len == 1 && real_root[0] == '/')
        return target[0] == '/';
    return strncmp(target, real_root, rr_len) == 0 &&
           (target[rr_len] == '\0' || target[rr_len] == '/');
}

/* Evaluate one cond against the expanded test string.
 * Caller provides heap scratch `tmp_subj` (`tmp_cap` bytes) so GCC -O2 inlining
 * keeps rewrite_native_exec() well under 2.5 KB of stack.
 * Returns 1 = cond satisfied, 0 = not, -1 = error/limit (abort chain). */
static int eval_cond(lsi_session_t *session, const htaccess_directive_t *cond, const char *teststr,
                     size_t teststr_len, htre_match_t *cond_m, char *cond_subject, size_t subj_cap,
                     char *tmp_subj, size_t tmp_cap, int *have_cond_match)
{
    const char *cp = cond->data.rewrite_cond.cond_pattern;
    if (!cp)
        return 0;

    int negate = 0;
    if (cp[0] == '!') {
        negate = 1;
        cp++;
    }
    if (!cp[0])
        return 0;

    /* File tests (confined strictly inside realpath(doc_root)) */
    if (strcmp(cp, "-f") == 0 || strcmp(cp, "-d") == 0 || strcmp(cp, "-s") == 0) {
        int dr_len = 0;
        const char *dr = lsi_session_get_doc_root(session, &dr_len);
        if (!dr || dr_len <= 0 || teststr_len == 0)
            return negate ? 1 : 0;

        struct {
            char dr_nul[PATH_MAX];
            char real_root[PATH_MAX];
            char cand[PATH_MAX];
            char real_target[PATH_MAX];
        } *fsc = malloc(sizeof(*fsc));
        if (!fsc)
            return negate ? 1 : 0;

        if ((size_t)dr_len >= sizeof(fsc->dr_nul)) {
            free(fsc);
            return negate ? 1 : 0;
        }
        memcpy(fsc->dr_nul, dr, (size_t)dr_len);
        fsc->dr_nul[dr_len] = '\0';

        if (!realpath(fsc->dr_nul, fsc->real_root)) {
            free(fsc);
            return negate ? 1 : 0;
        }
        size_t rr_len = strlen(fsc->real_root);
        while (rr_len > 1 && fsc->real_root[rr_len - 1] == '/')
            fsc->real_root[--rr_len] = '\0';

        if (teststr[0] == '/') {
            if (teststr_len >= sizeof(fsc->cand)) {
                free(fsc);
                return negate ? 1 : 0;
            }
            memcpy(fsc->cand, teststr, teststr_len);
            fsc->cand[teststr_len] = '\0';
        } else {
            int n = snprintf(fsc->cand, sizeof(fsc->cand), "%s/%.*s", fsc->real_root,
                             (int)teststr_len, teststr);
            if (n <= 0 || (size_t)n >= sizeof(fsc->cand)) {
                free(fsc);
                return negate ? 1 : 0;
            }
        }

        int ok = 0;
        if (realpath(fsc->cand, fsc->real_target) &&
            rw_path_within_root(fsc->real_target, fsc->real_root, rr_len)) {
            struct stat st;
            if (stat(fsc->real_target, &st) == 0) {
                if (cp[1] == 'f')
                    ok = S_ISREG(st.st_mode);
                else if (cp[1] == 'd')
                    ok = S_ISDIR(st.st_mode);
                else if (cp[1] == 's')
                    ok = S_ISREG(st.st_mode) && st.st_size > 0;
            }
        }
        free(fsc);
        return negate ? !ok : ok;
    }

    /* Lexicographic forms (length-bounded, no OOB read) */
    if (cp[0] == '<' || cp[0] == '>' || cp[0] == '=') {
        const char *rhs = cp + 1;
        size_t rhs_len = strlen(rhs);
        size_t min_len = (teststr_len < rhs_len) ? teststr_len : rhs_len;
        int r = (min_len > 0) ? memcmp(teststr, rhs, min_len) : 0;
        if (r == 0) {
            if (teststr_len < rhs_len)
                r = -1;
            else if (teststr_len > rhs_len)
                r = 1;
        }
        int ok;
        if (cp[0] == '<')
            ok = (r < 0);
        else if (cp[0] == '>')
            ok = (r > 0);
        else
            ok = (r == 0);
        return negate ? !ok : ok;
    }

    /* Regex */
    char err[128];
    htre_regex_t *re = htre_get_cached(
        RW_HTRE_TAG, cp, cond->data.rewrite_cond.nocase ? HTRE_ICASE : 0, err, sizeof(err));
    if (!re)
        return -1;

    if (teststr_len >= subj_cap || teststr_len >= tmp_cap)
        return 0;

    memcpy(tmp_subj, teststr, teststr_len);
    tmp_subj[teststr_len] = '\0';

    htre_match_t tmp_m[HTRE_MAX_GROUPS];
    int rc = htre_exec(re, tmp_subj, HTRE_MAX_GROUPS, tmp_m);
    if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR)
        return -1;

    int matched = (rc == HTRE_MATCH);
    if (matched && !negate) {
        memcpy(cond_m, tmp_m, sizeof(tmp_m));
        memcpy(cond_subject, tmp_subj, teststr_len + 1);
        if (have_cond_match)
            *have_cond_match = 1;
    }
    return negate ? !matched : matched;
}

/* Evaluate the cond chain of a rule. Properly groups [OR] chains as
 * disjunctions ANDed together: (C1 || C2) && C3.
 * Returns 1 all satisfied, 0 no, -1 abort. */
static int eval_cond_chain(lsi_session_t *session, const htaccess_directive_t *conds,
                           htre_match_t *cond_m, char *cond_subject, size_t subj_cap,
                           char *expanded, size_t expanded_cap, char *tmp_subj, size_t tmp_cap,
                           int *have_cond_match)
{
    int in_or_group = 0;
    int group_matched = 0;

    if (have_cond_match)
        *have_cond_match = 0;

    for (const htaccess_directive_t *c = conds; c; c = c->next) {
        int this_or = c->data.rewrite_cond.or_next;

        /* Short-circuit remaining members of an already-satisfied [OR] group */
        if (in_or_group && group_matched) {
            if (!this_or) {
                in_or_group = 0;
                group_matched = 0;
            }
            continue;
        }

        /* Build the test string (expand %{VAR}) */
        const char *raw = c->name;
        size_t elen = 0;
        if (raw && expanded_cap > 1) {
            for (const char *p = raw; *p && elen < expanded_cap - 1; p++) {
                if (p[0] == '%' && p[1] == '{') {
                    const char *end = strchr(p + 2, '}');
                    if (end) {
                        char ref[256];
                        size_t n = (size_t)(end - (p + 2));
                        if (n < sizeof(ref)) {
                            memcpy(ref, p + 2, n);
                            ref[n] = '\0';
                            char full[260];
                            snprintf(full, sizeof(full), "%%{%s}", ref);
                            const char *v = expr_expand_var(session, full);
                            if (v) {
                                size_t vl = strlen(v);
                                if (vl > expanded_cap - 1 - elen)
                                    vl = expanded_cap - 1 - elen;
                                memcpy(expanded + elen, v, vl);
                                elen += vl;
                            }
                        }
                        p = end;
                        continue;
                    }
                }
                expanded[elen++] = *p;
            }
        }
        expanded[elen] = '\0';

        int rc = eval_cond(session, c, expanded, elen, cond_m, cond_subject, subj_cap, tmp_subj,
                           tmp_cap, have_cond_match);
        if (rc < 0)
            return -1;

        if (this_or) {
            in_or_group = 1;
            if (rc)
                group_matched = 1;
        } else {
            int ok = in_or_group ? (group_matched || rc) : rc;
            in_or_group = 0;
            group_matched = 0;
            if (!ok)
                return 0;
        }
    }

    if (in_or_group && !group_matched)
        return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Engine entry                                                       */
/* ------------------------------------------------------------------ */

typedef struct {
    char path[4096];
    char query[2048];
    char next_query[2048];
    char withbase[4096];
    char cond_subj[2048];
    char cond_expanded[2048];
    char cond_tmp[2048];
    rw_flags_t fl;
    htre_match_t m[HTRE_MAX_GROUPS];
    htre_match_t cm[HTRE_MAX_GROUPS];
} rw_exec_scratch_t;

int rewrite_native_exec(lsi_session_t *session, const htaccess_directive_t *directives,
                        const char *rewrite_base)
{
    if (!session || !directives)
        return 0;

    int uri_len = 0;
    const char *uri = lsi_session_get_uri(session, &uri_len);
    if (!uri || uri_len <= 0)
        return 0;

    /* Single heap scratch keeps rewrite_native_exec() stack frame < 2.5 KB
     * at both -O0 and -O2 (AGENTS.md §4.3) and avoids per-rule allocations. */
    rw_exec_scratch_t *bufs = malloc(sizeof(*bufs));
    if (!bufs)
        return 0;

    /* current path (mutated across rules), kept NUL-terminated with leading '/'. */
    if ((size_t)uri_len >= sizeof(bufs->path)) {
        free(bufs);
        return 0;
    }
    memcpy(bufs->path, uri, (size_t)uri_len);
    bufs->path[uri_len] = '\0';
    char *init_q = strchr(bufs->path, '?');
    if (init_q)
        *init_q = '\0';

    int qs_len = 0;
    const char *qs = lsi_session_get_query_string(session, &qs_len);
    if (qs && qs_len > 0) {
        if ((size_t)qs_len >= sizeof(bufs->query))
            qs_len = (int)sizeof(bufs->query) - 1;
        memcpy(bufs->query, qs, (size_t)qs_len);
        bufs->query[qs_len] = '\0';
    } else {
        bufs->query[0] = '\0';
    }
    char *path = bufs->path;
    const size_t path_cap = sizeof(bufs->path);
    char *query = bufs->query;
    const size_t query_cap = sizeof(bufs->query);

    int result = 0;       /* 0 none, 1 internal rewrite, 3xx redirect */
    int final_status = 0; /* 403/410 from F/G */
    int stop = 0;

    for (const htaccess_directive_t *d = directives; d && !stop; d = d->next) {
        if (d->type != DIR_REWRITE_RULE)
            continue;
        const char *pat = d->data.rewrite_rule.pattern;
        const char *subst = d->value;
        if (!pat || !subst)
            continue;

        parse_flags(d->data.rewrite_rule.flags_raw, &bufs->fl);

        /* Security: reject [P] proxy rules and malformed/oversized flags */
        if (bufs->fl.proxy || bufs->fl.invalid) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] rewrite: forbidden [P] or invalid/oversized flags in .htaccess, "
                    "rule skipped");
            continue;
        }

        int negate = 0;
        if (pat[0] == '!') {
            negate = 1;
            pat++;
        }
        if (!pat[0])
            continue;

        char err[128];
        htre_regex_t *re =
            htre_get_cached(RW_HTRE_TAG, pat, bufs->fl.nocase ? HTRE_ICASE : 0, err, sizeof(err));
        if (!re)
            continue;

        /* Apache .htaccess per-directory rules match without leading '/'
         * (e.g. ^secret), while OLS/vhost-style rules often anchor on leading
         * '/' (e.g. ^/secret). Match against full path when pattern explicitly
         * starts with '/' or '^/', otherwise against relative path. */
        int use_full_path = (pat[0] == '/' || (pat[0] == '^' && pat[1] == '/'));
        const char *match_subj = (!use_full_path && path[0] == '/') ? (path + 1) : path;

        int rc = htre_exec(re, match_subj, HTRE_MAX_GROUPS, bufs->m);
        if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
            lsi_log(session, LSI_LOG_WARN, "[htaccess] rewrite: pattern '%s' aborted (limit/error)",
                    pat);
            free(bufs);
            return result;
        }

        int matched = (rc == HTRE_MATCH);
        if (negate)
            matched = !matched;
        if (negate)
            memset(bufs->m, -1, sizeof(bufs->m));

        if (matched) {
            memset(bufs->cm, -1, sizeof(bufs->cm));
            bufs->cond_subj[0] = '\0';
            int have_cm = 0;

            if (d->data.rewrite_rule.conditions) {
                int crc = eval_cond_chain(session, d->data.rewrite_rule.conditions, bufs->cm,
                                          bufs->cond_subj, sizeof(bufs->cond_subj),
                                          bufs->cond_expanded, sizeof(bufs->cond_expanded),
                                          bufs->cond_tmp, sizeof(bufs->cond_tmp), &have_cm);
                if (crc < 0) {
                    free(bufs);
                    return result; /* limit — stop chain */
                }
                if (crc == 0)
                    continue; /* rule does not apply */
            }

            /* Apply safe [E=VAR:VAL] assignments (filtered through env blacklist) */
            for (int ei = 0; ei < bufs->fl.env_count; ei++) {
                if (htaccess_env_is_blacklisted(bufs->fl.envs[ei].name)) {
                    lsi_log(session, LSI_LOG_WARN,
                            "[htaccess] rewrite: [E=%s:...] blocked by env blacklist",
                            bufs->fl.envs[ei].name);
                    continue;
                }
                lsi_session_set_env(session, bufs->fl.envs[ei].name,
                                    (int)strlen(bufs->fl.envs[ei].name), bufs->fl.envs[ei].val,
                                    (int)strlen(bufs->fl.envs[ei].val));
            }

            /* F / G short-circuit: set HTTP status and terminate response (C9) */
            if (bufs->fl.forbidden) {
                lsi_session_set_status(session, 403);
                lsi_session_end_resp(session);
                final_status = 403;
                stop = 1;
                break;
            }
            if (bufs->fl.gone) {
                lsi_session_set_status(session, 410);
                lsi_session_end_resp(session);
                final_status = 410;
                stop = 1;
                break;
            }

            /* '-' substitution: URI unchanged (side-effect only) */
            if (strcmp(subst, "-") != 0) {
                rw_str_t out;
                rws_init(&out, 256);
                for (const char *p = subst; *p; p++) {
                    if (*p == '$' && p[1] >= '0' && p[1] <= '9') {
                        int idx = p[1] - '0';
                        p++;
                        if (!negate && bufs->m[idx].so >= 0 && bufs->m[idx].eo >= bufs->m[idx].so)
                            rws_append(&out, match_subj + bufs->m[idx].so,
                                       (size_t)(bufs->m[idx].eo - bufs->m[idx].so));
                        continue;
                    }
                    if (*p == '%' && p[1] >= '1' && p[1] <= '9') {
                        int idx = p[1] - '0';
                        p++;
                        if (have_cm && bufs->cm[idx].so >= 0 &&
                            bufs->cm[idx].eo >= bufs->cm[idx].so)
                            rws_append(&out, bufs->cond_subj + bufs->cm[idx].so,
                                       (size_t)(bufs->cm[idx].eo - bufs->cm[idx].so));
                        continue;
                    }
                    if (p[0] == '%' && p[1] == '{') {
                        const char *end = strchr(p + 2, '}');
                        if (end) {
                            char ref[256];
                            size_t n = (size_t)(end - (p + 2));
                            if (n < sizeof(ref)) {
                                memcpy(ref, p + 2, n);
                                ref[n] = '\0';
                                char full[260];
                                snprintf(full, sizeof(full), "%%{%s}", ref);
                                const char *v = expr_expand_var(session, full);
                                if (v)
                                    rws_append(&out, v, strlen(v));
                            }
                            p = end;
                            continue;
                        }
                    }
                    rws_append(&out, p, 1);
                }

                if (!out.oom && out.len > 0) {
                    out.buf[out.len] = '\0';
                    const char *newuri = out.buf;

                    int is_absolute = (strncasecmp(newuri, "http://", 7) == 0 ||
                                       strncasecmp(newuri, "https://", 8) == 0);

                    if (is_absolute || bufs->fl.redirect) {
                        /* External redirect: preserve https/http and single '/' */
                        rw_str_t loc;
                        rws_init(&loc, 512);
                        if (is_absolute) {
                            rws_append(&loc, newuri, out.len);
                        } else {
                            /* Copy %{HTTP_HOST} before calling expr_expand_var again
                             * because expr_expand_var returns a shared TLS buffer. */
                            const char *host_raw = expr_expand_var(session, "%{HTTP_HOST}");
                            char host_buf[256];
                            size_t host_len = host_raw ? strlen(host_raw) : 0;
                            int host_safe = (host_len > 0 && host_len < sizeof(host_buf));
                            if (host_safe) {
                                memcpy(host_buf, host_raw, host_len + 1);
                                for (size_t hi = 0; hi < host_len; hi++) {
                                    unsigned char c = (unsigned char)host_buf[hi];
                                    if (!(isalnum(c) || c == '.' || c == '-' || c == ':' ||
                                          c == '[' || c == ']')) {
                                        host_safe = 0;
                                        break;
                                    }
                                }
                            }
                            if (host_safe) {
                                const char *https = expr_expand_var(session, "%{HTTPS}");
                                if (https && strcasecmp(https, "on") == 0)
                                    rws_append(&loc, "https://", 8);
                                else
                                    rws_append(&loc, "http://", 7);
                                rws_append(&loc, host_buf, host_len);
                            }

                            /* Ensure single leading '/' between host and path */
                            const char *rel = newuri;
                            size_t rel_len = out.len;
                            if (rel[0] != '/') {
                                if (rewrite_base && rewrite_base[0] &&
                                    !strstr(rewrite_base, "..") && !strchr(rewrite_base, '\r') &&
                                    !strchr(rewrite_base, '\n')) {
                                    if (rewrite_base[0] != '/')
                                        rws_append(&loc, "/", 1);
                                    rws_append(&loc, rewrite_base, strlen(rewrite_base));
                                    if (rewrite_base[strlen(rewrite_base) - 1] != '/')
                                        rws_append(&loc, "/", 1);
                                } else {
                                    rws_append(&loc, "/", 1);
                                }
                            } else {
                                while (rel_len > 1 && (rel[1] == '/' || rel[1] == '\\')) {
                                    rel++;
                                    rel_len--;
                                }
                            }
                            rws_append(&loc, rel, rel_len);
                        }
                        /* Apache 2.4 redirect query-string semantics:
                         * - [QSD] overrides [QSA]: keeps substitution's own ?newq, discards
                         *   original query, strips bare trailing '?'.
                         * - Bare trailing '?' without [QSA]: strips '?' and discards original.
                         * - [QSA] appends original query to substitution's query (or bare '?').
                         * - No '?' in substitution and no [QSD]: preserves original query. */
                        if (!loc.oom && loc.buf) {
                            char *qpos = strchr(loc.buf, '?');
                            if (qpos) {
                                if (qpos[1] == '\0') {
                                    /* Bare trailing '?': strip '?' */
                                    loc.len = (size_t)(qpos - loc.buf);
                                    loc.buf[loc.len] = '\0';
                                    if (!bufs->fl.qsd && bufs->fl.qsa && query[0]) {
                                        rws_append(&loc, "?", 1);
                                        rws_append(&loc, query, strlen(query));
                                    }
                                } else if (!bufs->fl.qsd && bufs->fl.qsa && query[0]) {
                                    rws_append(&loc, "&", 1);
                                    rws_append(&loc, query, strlen(query));
                                }
                            } else if (!bufs->fl.qsd && query[0]) {
                                rws_append(&loc, "?", 1);
                                rws_append(&loc, query, strlen(query));
                            }
                        }
                        if (!loc.oom && loc.len > 0 && !memchr(loc.buf, '\r', loc.len) &&
                            !memchr(loc.buf, '\n', loc.len)) {
                            loc.buf[loc.len] = '\0';
                            int code = bufs->fl.redirect ? bufs->fl.redirect : 302;
                            lsi_session_redirect(session, code, loc.buf, (int)loc.len);
                            result = code;
                            stop = 1;
                        }
                        rws_free(&loc);
                    } else {
                        /* Internal rewrite (reject traversal/CRLF/protocol-relative/oversize
                         * targets) */
                        const char *target = newuri;
                        if (target[0] != '/' && rewrite_base && rewrite_base[0] &&
                            !strstr(rewrite_base, "..") && !strchr(rewrite_base, '\r') &&
                            !strchr(rewrite_base, '\n')) {
                            int wb = snprintf(bufs->withbase, sizeof(bufs->withbase), "%s%s",
                                              rewrite_base, target);
                            if (wb <= 0 || (size_t)wb >= sizeof(bufs->withbase)) {
                                lsi_log(session, LSI_LOG_WARN,
                                        "[htaccess] rewrite: internal target with RewriteBase "
                                        "exceeds buffer limit, rule skipped");
                                rws_free(&out);
                                continue;
                            }
                            target = bufs->withbase;
                        }
                        if (strstr(target, "..") || strchr(target, '\r') || strchr(target, '\n') ||
                            (target[0] == '/' && (target[1] == '/' || target[1] == '\\'))) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: unsafe internal target rejected");
                            rws_free(&out);
                            continue;
                        }

                        const char *qpos = strchr(target, '?');
                        size_t plen = qpos ? (size_t)(qpos - target) : strlen(target);
                        const char *sub_q = qpos ? (qpos + 1) : "";
                        size_t sub_qlen = strlen(sub_q);
                        size_t orig_qlen = strlen(query);

                        /* Compute effective next query strictly into bufs->next_query and
                         * validate BOTH path and query capacities BEFORE mutating session
                         * or local path/query so all three stay atomically identical. */
                        int overflow = (plen == 0 || plen >= path_cap);
                        size_t next_qlen = 0;
                        bufs->next_query[0] = '\0';

                        if (!overflow) {
                            if (bufs->fl.qsd) {
                                /* [QSD] overrides [QSA]: keep target's own ?newq if non-empty,
                                 * strip bare trailing '?' and discard original query. */
                                if (qpos && sub_qlen > 0) {
                                    if (sub_qlen >= query_cap) {
                                        overflow = 1;
                                    } else {
                                        memcpy(bufs->next_query, sub_q, sub_qlen + 1);
                                        next_qlen = sub_qlen;
                                    }
                                }
                            } else if (bufs->fl.qsa) {
                                if (sub_qlen > 0 && orig_qlen > 0) {
                                    if (sub_qlen >= query_cap ||
                                        orig_qlen >= query_cap - 1 - sub_qlen) {
                                        overflow = 1;
                                    } else {
                                        memcpy(bufs->next_query, sub_q, sub_qlen);
                                        bufs->next_query[sub_qlen] = '&';
                                        memcpy(bufs->next_query + sub_qlen + 1, query,
                                               orig_qlen + 1);
                                        next_qlen = sub_qlen + 1 + orig_qlen;
                                    }
                                } else if (sub_qlen > 0) {
                                    if (sub_qlen >= query_cap) {
                                        overflow = 1;
                                    } else {
                                        memcpy(bufs->next_query, sub_q, sub_qlen + 1);
                                        next_qlen = sub_qlen;
                                    }
                                } else if (orig_qlen > 0) {
                                    if (orig_qlen >= query_cap) {
                                        overflow = 1;
                                    } else {
                                        memcpy(bufs->next_query, query, orig_qlen + 1);
                                        next_qlen = orig_qlen;
                                    }
                                }
                            } else if (qpos) {
                                /* Explicit '?' without QSA/QSD: ?newq replaces, bare '?' clears. */
                                if (sub_qlen > 0) {
                                    if (sub_qlen >= query_cap) {
                                        overflow = 1;
                                    } else {
                                        memcpy(bufs->next_query, sub_q, sub_qlen + 1);
                                        next_qlen = sub_qlen;
                                    }
                                }
                            } else if (orig_qlen > 0) {
                                /* No '?' and no [QSD]: preserve original query string. */
                                if (orig_qlen >= query_cap) {
                                    overflow = 1;
                                } else {
                                    memcpy(bufs->next_query, query, orig_qlen + 1);
                                    next_qlen = orig_qlen;
                                }
                            }
                        }

                        if (overflow) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: internal target exceeds path/query buffer "
                                    "limits, rule skipped");
                            rws_free(&out);
                            continue;
                        }

                        if (lsi_session_set_uri_internal_qs(
                                session, target, (int)plen, next_qlen > 0 ? bufs->next_query : NULL,
                                (int)next_qlen, next_qlen == 0 ? 1 : 0) != LSI_OK) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: session internal URI update failed, "
                                    "rule skipped");
                            rws_free(&out);
                            continue;
                        }

                        memcpy(path, target, plen);
                        path[plen] = '\0';
                        memcpy(query, bufs->next_query, next_qlen + 1);
                        result = 1;
                    }
                }
                rws_free(&out);
            }

            if (bufs->fl.last)
                stop = 1;
        }
    }

    free(bufs);
    if (final_status)
        return final_status;
    return result;
}
