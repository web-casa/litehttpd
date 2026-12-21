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
#include "htaccess_exec_cache.h"
#include "htaccess_exec_env.h"
#include "htaccess_exec_rewrite.h"
#include "htaccess_req_ctx.h"
#include "htaccess_exec_dirindex.h"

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

#define RWS_MAX_CAP 65536u

static void rws_append(rw_str_t *s, const char *data, size_t n)
{
    if (s->oom || (!data && n))
        return;
    if (n == 0)
        return;
    if (s->len >= RWS_MAX_CAP || n > RWS_MAX_CAP - s->len - 1) {
        s->oom = 1;
        return;
    }
    size_t needed = s->len + n + 1;
    if (needed > s->cap) {
        size_t nc = s->cap ? s->cap : 64;
        while (nc < needed) {
            if (nc >= RWS_MAX_CAP / 2) {
                nc = RWS_MAX_CAP;
                break;
            }
            nc *= 2;
        }
        if (nc > RWS_MAX_CAP)
            nc = RWS_MAX_CAP;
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

static int rw_has_ctl_char(const char *s, size_t len)
{
    if (!s)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c == 0x7fu)
            return 1;
    }
    return 0;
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
    int redirect;        /* 0 none; else 300..399 (default 302 for R) */
    int status_override; /* 0 none; else 400..599 from [R=4xx/5xx] */
    int last;            /* [L] or [END] */
    int nocase;
    int qsa;
    int qsd;           /* [QSD] Query String Discard (Apache 2.4, overrides QSA) */
    int forbidden;     /* [F] -> 403 */
    int gone;          /* [G] -> 410 */
    int proxy;         /* [P] -> rejected in .htaccess (SSRF defense) */
    int dpi;           /* [DPI] / [discardpath] -> discard PHP PATH_INFO */
    int invalid;       /* malformed or unsupported flags_raw -> fail closed */
    int needs_patched; /* uses flags/bounds only simulated/handled accurately by patched OLS */
    int truncated;     /* E= / T= exceeded capacity or syntax limits */
    int env_count;
    rw_env_assign_t envs[RW_MAX_ENV_FLAGS];
    char mime_type[128]; /* [T=mime/type] / [type=mime/type] forced Content-Type */
} rw_flags_t;

int htaccess_rw_quote_starts_here(const char *start, const char *pos)
{
    if (!start || !pos || pos < start)
        return 0;
    if (pos == start)
        return 1;
    char prev = pos[-1];
    return prev == ',' || prev == ' ' || prev == '\t' || prev == '=' || prev == ':';
}

/* flags_raw is "[L,QSA]" (brackets included) or NULL */
char *htaccess_rw_next_flag_token(char **cursor)
{
    char *p = *cursor;
    if (!p || !*p)
        return NULL;
    char *start = p;
    char in_q = '\0';
    while (*p) {
        if (*p == '\\' && p[1] != '\0') {
            p += 2;
            continue;
        }
        if (in_q) {
            if (*p == in_q)
                in_q = '\0';
        } else if ((*p == '"' || *p == '\'') && htaccess_rw_quote_starts_here(start, p)) {
            in_q = *p;
        } else if (*p == ',') {
            *p = '\0';
            *cursor = p + 1;
            return start;
        }
        p++;
    }
    *cursor = p;
    return start;
}

void htaccess_rw_strip_quotes_inplace(char *s)
{
    if (!s)
        return;
    size_t len = strlen(s);
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') || (s[0] == '\'' && s[len - 1] == '\''))) {
        memmove(s, s + 1, len - 2);
        s[len - 2] = '\0';
    }
}

int htaccess_rw_has_unclosed_quote(const char *s)
{
    if (!s)
        return 0;
    char in_q = '\0';
    for (const char *p = s; *p; p++) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            continue;
        }
        if (in_q) {
            if (*p == in_q)
                in_q = '\0';
        } else if ((*p == '"' || *p == '\'') && htaccess_rw_quote_starts_here(s, p)) {
            in_q = *p;
        }
    }
    return in_q != '\0';
}

static void parse_flags(const char *flags_raw, rw_flags_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!flags_raw || !flags_raw[0])
        return;

    char tmp[512];
    size_t n = strlen(flags_raw);
    if (n < 2 || flags_raw[0] != '[' || flags_raw[n - 1] != ']' || n - 2 >= sizeof(tmp)) {
        out->invalid = 1;
        return;
    }
    /* strip brackets */
    memcpy(tmp, flags_raw + 1, n - 2);
    tmp[n - 2] = '\0';
    if (htaccess_rw_has_unclosed_quote(tmp)) {
        out->invalid = 1;
        return;
    }

    char *cursor = tmp;
    for (char *tok = htaccess_rw_next_flag_token(&cursor); tok;
         tok = htaccess_rw_next_flag_token(&cursor)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        htaccess_rw_strip_quotes_inplace(tok);
        if (strcasecmp(tok, "L") == 0 || strcasecmp(tok, "last") == 0) {
            out->last = 1;
        } else if (strcasecmp(tok, "END") == 0) {
            out->last = 1;
            out->needs_patched = 1;
        } else if (strcasecmp(tok, "NC") == 0 || strcasecmp(tok, "nocase") == 0) {
            out->nocase = 1;
        } else if (strcasecmp(tok, "QSA") == 0 || strcasecmp(tok, "qsappend") == 0) {
            out->qsa = 1;
        } else if (strcasecmp(tok, "QSD") == 0 || strcasecmp(tok, "qsdiscard") == 0) {
            out->qsd = 1;
        } else if (strcasecmp(tok, "F") == 0 || strcasecmp(tok, "forbidden") == 0) {
            out->forbidden = 1;
        } else if (strcasecmp(tok, "G") == 0 || strcasecmp(tok, "gone") == 0) {
            out->gone = 1;
        } else if (strcasecmp(tok, "P") == 0 || strcasecmp(tok, "proxy") == 0) {
            out->proxy = 1;
        } else if (strcasecmp(tok, "DPI") == 0 || strcasecmp(tok, "discardpath") == 0 ||
                   strcasecmp(tok, "discardpathinfo") == 0) {
            out->dpi = 1;
        } else if (strcasecmp(tok, "NE") == 0 || strcasecmp(tok, "noescape") == 0 ||
                   strcasecmp(tok, "PT") == 0 || strcasecmp(tok, "passthrough") == 0) {
            out->needs_patched = 1;
        } else if (strncasecmp(tok, "E=", 2) == 0 || strncasecmp(tok, "env=", 4) == 0) {
            char *spec = (tok[1] == '=') ? tok + 2 : tok + 4;
            htaccess_rw_strip_quotes_inplace(spec);
            char *colon = strchr(spec, ':');
            if (colon && colon > spec) {
                char *val_mut = colon + 1;
                htaccess_rw_strip_quotes_inplace(val_mut);
                if (out->env_count < RW_MAX_ENV_FLAGS) {
                    size_t klen = (size_t)(colon - spec);
                    size_t vlen = strlen(val_mut);
                    if (klen < sizeof(out->envs[0].name) && vlen < sizeof(out->envs[0].val)) {
                        rw_env_assign_t *ea = &out->envs[out->env_count++];
                        memcpy(ea->name, spec, klen);
                        ea->name[klen] = '\0';
                        memcpy(ea->val, val_mut, vlen + 1);
                    } else {
                        out->needs_patched = 1;
                        out->truncated = 1;
                    }
                } else {
                    out->needs_patched = 1;
                    out->truncated = 1;
                }
            } else if (!colon && spec[0] == '!') {
                out->needs_patched = 1;
            } else if (!colon && spec[0] != '\0') {
                /* Colon-less [E=VAR] assigns "1" (matches Apache mod_rewrite & OLS). */
                if (out->env_count < RW_MAX_ENV_FLAGS) {
                    size_t klen = strlen(spec);
                    if (klen < sizeof(out->envs[0].name)) {
                        rw_env_assign_t *ea = &out->envs[out->env_count++];
                        memcpy(ea->name, spec, klen + 1);
                        ea->val[0] = '1';
                        ea->val[1] = '\0';
                    } else {
                        out->needs_patched = 1;
                        out->truncated = 1;
                    }
                } else {
                    out->needs_patched = 1;
                    out->truncated = 1;
                }
            } else {
                out->invalid = 1;
                out->needs_patched = 1;
            }
        } else if (((tok[0] == 'R' || tok[0] == 'r') && (tok[1] == '\0' || tok[1] == '=')) ||
                   (strncasecmp(tok, "redirect", 8) == 0 && (tok[8] == '\0' || tok[8] == '='))) {
            const char *eq = strchr(tok, '=');
            if (eq && eq[1] != '\0') {
                const char *arg = eq + 1;
                if (strcasecmp(arg, "permanent") == 0) {
                    out->redirect = 301;
                } else if (strcasecmp(arg, "temp") == 0) {
                    out->redirect = 302;
                } else if (strcasecmp(arg, "seeother") == 0) {
                    out->redirect = 303;
                } else {
                    char *endp = NULL;
                    long lcode = strtol(arg, &endp, 10);
                    int code =
                        (endp && *endp == '\0' && lcode >= 0 && lcode <= 999) ? (int)lcode : -1;
                    if (code >= 300 && code <= 308) {
                        out->redirect = code;
                    } else if ((code >= 400 && code <= 451) || (code >= 500 && code <= 510)) {
                        out->status_override = code;
                    } else if (code >= 400 && code <= 599) {
                        out->status_override = 500; /* Fail closed on unencodable 4xx/5xx */
                        out->needs_patched = 1;
                    } else {
                        out->redirect = 302;
                        out->needs_patched = 1;
                    }
                }
            } else {
                out->redirect = 302;
            }
        } else if (strncasecmp(tok, "T=", 2) == 0 || strncasecmp(tok, "type=", 5) == 0) {
            const char *mt = (tok[1] == '=') ? (tok + 2) : (tok + 5);
            size_t mlen = strlen(mt);
            int safe = (mlen > 0 && mlen < sizeof(out->mime_type));
            for (size_t mi = 0; safe && mi < mlen; mi++) {
                unsigned char c = (unsigned char)mt[mi];
                if (c < 0x20 || c >= 0x7f)
                    safe = 0;
            }
            if (safe) {
                memcpy(out->mime_type, mt, mlen + 1);
            } else {
                out->invalid = 1;
                out->needs_patched = 1;
                out->truncated = 1;
            }
        } else if (tok[0] != '\0') {
            out->invalid = 1;
            out->needs_patched = 1;
        }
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
    if (strcmp(cp, "-f") == 0 || strcmp(cp, "-d") == 0 || strcmp(cp, "-s") == 0 ||
        strcmp(cp, "-l") == 0 || strcmp(cp, "-L") == 0 || strcmp(cp, "-h") == 0) {
        int dr_len = 0;
        const char *dr = lsi_session_get_doc_root(session, &dr_len);
        if (!dr || dr_len <= 0 || teststr_len == 0)
            return negate ? 1 : 0;

        struct {
            char dr_nul[PATH_MAX];
            char real_root[PATH_MAX];
            char cand[PATH_MAX];
            char real_target[PATH_MAX];
            char lstat_path[PATH_MAX];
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
        if (cp[1] == 'l' || cp[1] == 'L' || cp[1] == 'h') {
            /* Symlink test: resolve parent dir via realpath() and lstat() the leaf so
             * symlinks themselves are detected rather than dereferenced away. */
            size_t clen = strlen(fsc->cand);
            while (clen > 1 && fsc->cand[clen - 1] == '/')
                fsc->cand[--clen] = '\0';
            char *slash = strrchr(fsc->cand, '/');
            if (slash && slash[1] != '\0' && strcmp(slash + 1, ".") != 0 &&
                strcmp(slash + 1, "..") != 0) {
                const char *leaf = slash + 1;
                *slash = '\0';
                const char *parent_arg = (fsc->cand[0] != '\0') ? fsc->cand : "/";
                if (realpath(parent_arg, fsc->real_target) &&
                    rw_path_within_root(fsc->real_target, fsc->real_root, rr_len)) {
                    int ln =
                        snprintf(fsc->lstat_path, sizeof(fsc->lstat_path), "%s/%s",
                                 strcmp(fsc->real_target, "/") == 0 ? "" : fsc->real_target, leaf);
                    struct stat lst;
                    if (ln > 0 && (size_t)ln < sizeof(fsc->lstat_path) &&
                        lstat(fsc->lstat_path, &lst) == 0) {
                        ok = S_ISLNK(lst.st_mode);
                    }
                }
            }
        } else if (realpath(fsc->cand, fsc->real_target) &&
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

typedef struct rw_exec_scratch_s rw_exec_scratch_t;

static const char *rw_resolve_var(lsi_session_t *session, const rw_exec_scratch_t *dry_ctx,
                                  const char *ref, char *var_buf, size_t var_cap);

/* Evaluate the cond chain of a rule. Properly groups [OR] chains as
 * disjunctions ANDed together: (C1 || C2) && C3.
 * Returns 1 all satisfied, 0 no, -1 abort. */
static int eval_cond_chain(lsi_session_t *session, const htaccess_directive_t *conds,
                           const char *rule_subj, const htre_match_t *rule_m, int rule_negate,
                           htre_match_t *cond_m, char *cond_subject, size_t subj_cap,
                           char *expanded, size_t expanded_cap, char *tmp_subj, size_t tmp_cap,
                           int *have_cond_match, const rw_exec_scratch_t *dry_ctx, char *var_buf,
                           size_t var_cap)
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

        /* Build the test string (expand $0..$9 rule captures, %1..%9 prior cond captures, and
         * %{VAR}) */
        const char *raw = c->name;
        size_t elen = 0;
        if (raw && expanded_cap > 1) {
            for (const char *p = raw; *p && elen < expanded_cap - 1; p++) {
                if (p[0] == '\\' && p[1] != '\0') {
                    p++;
                    expanded[elen++] = *p;
                    continue;
                }
                if (p[0] == '$' && p[1] >= '0' && p[1] <= '9') {
                    int idx = p[1] - '0';
                    p++;
                    if (!rule_negate && rule_subj && rule_m && rule_m[idx].so >= 0 &&
                        rule_m[idx].eo >= rule_m[idx].so) {
                        size_t ml = (size_t)(rule_m[idx].eo - rule_m[idx].so);
                        if (ml > expanded_cap - 1 - elen)
                            ml = expanded_cap - 1 - elen;
                        memcpy(expanded + elen, rule_subj + rule_m[idx].so, ml);
                        elen += ml;
                    }
                    continue;
                }
                if (p[0] == '%' && p[1] >= '1' && p[1] <= '9') {
                    int idx = p[1] - '0';
                    p++;
                    if (have_cond_match && *have_cond_match && cond_m[idx].so >= 0 &&
                        cond_m[idx].eo >= cond_m[idx].so) {
                        size_t ml = (size_t)(cond_m[idx].eo - cond_m[idx].so);
                        if (ml > expanded_cap - 1 - elen)
                            ml = expanded_cap - 1 - elen;
                        memcpy(expanded + elen, cond_subject + cond_m[idx].so, ml);
                        elen += ml;
                    }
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
                            const char *v = rw_resolve_var(session, dry_ctx, ref, var_buf, var_cap);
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

#define RW_DRY_ENV_SLOTS 16
#define RW_PATH_CAP 4096
#define RW_QS_INLINE_CAP 2048
#define RW_QS_MAX_ALLOC 131072

struct rw_exec_scratch_s {
    char path[RW_PATH_CAP];
    char inline_q[RW_QS_INLINE_CAP];
    char inline_nq[RW_QS_INLINE_CAP];
    char inline_oq[RW_QS_INLINE_CAP];
    char *query;
    char *next_query;
    char *orig_qs;
    char *ext_qs;
    size_t qs_cap;
    char withbase[RW_PATH_CAP];
    char norm_path[RW_PATH_CAP];
    char alias_strip[1024];
    char cond_subj[2048];
    char cond_expanded[2048];
    char cond_tmp[2048];
    char var_buf[4096];
    rw_flags_t fl;
    htre_match_t m[HTRE_MAX_GROUPS];
    htre_match_t cm[HTRE_MAX_GROUPS];
    rw_env_assign_t dry_envs[RW_DRY_ENV_SLOTS];
    int dry_env_count;
    int dry_env_overflow;
    int is_dry_run;
    int has_live_vary;
    char live_vary[256];
    char orig_uri[RW_PATH_CAP];
    char last_raw_target[RW_PATH_CAP];
    size_t last_raw_len;
    int orig_uri_len;
    int orig_qs_len;
    int init_qs_truncated;
    int session_qs_dirty;
    int php_script_len;
    int has_php_pi;
    int dpi_seen;
    int final_preserve_ok;
    int pi_appended_last;
};

static int rw_is_builtin_var(const char *ref)
{
    return strncmp(ref, "HTTP:", 5) == 0 || strcmp(ref, "REQUEST_METHOD") == 0 ||
           strcmp(ref, "REMOTE_ADDR") == 0 || strcmp(ref, "SERVER_PORT") == 0 ||
           strcmp(ref, "HTTPS") == 0 || strcmp(ref, "HTTP_HOST") == 0 ||
           strcmp(ref, "SERVER_NAME") == 0 || strcmp(ref, "HTTP_USER_AGENT") == 0 ||
           strcmp(ref, "HTTP_REFERER") == 0 || strcmp(ref, "HTTP_COOKIE") == 0 ||
           strcmp(ref, "HTTP_ACCEPT") == 0 || strcmp(ref, "HTTP_ACCEPT_ENCODING") == 0 ||
           strcmp(ref, "HTTP_ACCEPT_LANGUAGE") == 0 || strcmp(ref, "HTTP_FORWARDED") == 0 ||
           strcmp(ref, "HTTP_X_FORWARDED_FOR") == 0 || strcmp(ref, "DOCUMENT_ROOT") == 0 ||
           strcmp(ref, "REQUEST_SCHEME") == 0 || strcmp(ref, "HTTP_AUTHORIZATION") == 0 ||
           strcmp(ref, "THE_REQUEST") == 0 || strcmp(ref, "PATH_INFO") == 0;
}

static const char *rw_resolve_filename_var(lsi_session_t *session, const char *cur_path,
                                           int strip_path_info, char *var_buf, size_t var_cap)
{
    if (!session || !var_buf || var_cap < 2)
        return "";
    int uri_len = 0;
    const char *uri = cur_path;
    if (uri) {
        uri_len = (int)strlen(uri);
    } else {
        uri = lsi_session_get_uri(session, &uri_len);
    }
    if (!uri || uri_len <= 0)
        return "";
    const char *q = (const char *)memchr(uri, '?', (size_t)uri_len);
    if (q)
        uri_len = (int)(q - uri);
    if (uri_len <= 0 || uri[0] != '/' || (size_t)uri_len >= var_cap ||
        memchr(uri, '\0', (size_t)uri_len) != NULL) {
        return "";
    }
    static __thread char rw_uri_tmp[4096];
    if ((size_t)uri_len >= sizeof(rw_uri_tmp))
        return "";
    size_t pos = 0;
    int idx = 0;
    int trailing_slash = (uri[uri_len - 1] == '/');
    while (idx < uri_len) {
        while (idx < uri_len && uri[idx] == '/')
            idx++;
        if (idx >= uri_len)
            break;
        int seg = idx;
        while (idx < uri_len && uri[idx] != '/')
            idx++;
        int slen = idx - seg;
        if (slen == 2 && uri[seg] == '.' && uri[seg + 1] == '.')
            return "";
        if (slen == 1 && uri[seg] == '.') {
            if (idx == uri_len)
                trailing_slash = 1;
            continue;
        }
        if (pos + 1 + (size_t)slen + 1 >= sizeof(rw_uri_tmp))
            return "";
        rw_uri_tmp[pos++] = '/';
        memcpy(rw_uri_tmp + pos, uri + seg, (size_t)slen);
        pos += (size_t)slen;
    }
    if (pos == 0) {
        rw_uri_tmp[0] = '/';
        pos = 1;
    } else if (trailing_slash) {
        if (pos + 2 > sizeof(rw_uri_tmp))
            return "";
        rw_uri_tmp[pos++] = '/';
    }
    rw_uri_tmp[pos] = '\0';
    int norm_len = (int)pos;

    int dr_len = 0;
    const char *dr = lsi_session_get_doc_root(session, &dr_len);
    if (strip_path_info && dr && dr_len > 0) {
        int script_len = 0;
        if (htaccess_uri_resolves_php_path_info(session, dr, dr_len, rw_uri_tmp, norm_len,
                                                &script_len) &&
            script_len > 0 && script_len <= norm_len) {
            norm_len = script_len;
            rw_uri_tmp[norm_len] = '\0';
        }
    }
    int cap_int = (var_cap > (size_t)INT_MAX) ? INT_MAX : (int)var_cap;
    int mlen = lsi_session_get_file_path_by_uri(session, rw_uri_tmp, norm_len, var_buf, cap_int);
    if (mlen == -2) {
        if (strip_path_info) {
            int sflen = lsi_session_get_script_filename(session, var_buf, cap_int);
            if (sflen > 0)
                return var_buf;
            int ev_len = 0;
            const char *ev = lsi_session_get_env(session, "SCRIPT_FILENAME", 15, &ev_len);
            if (ev && ev_len > 0) {
                size_t cp = (size_t)ev_len < var_cap - 1 ? (size_t)ev_len : var_cap - 1;
                memcpy(var_buf, ev, cp);
                var_buf[cp] = '\0';
                return var_buf;
            }
        }
        return "";
    }
    if (mlen > 0 && (size_t)mlen < var_cap) {
        var_buf[mlen] = '\0';
        return var_buf;
    }
    if (dr && dr_len > 0) {
        while (dr_len > 1 && dr[dr_len - 1] == '/')
            dr_len--;
        int n = snprintf(var_buf, var_cap, "%.*s%s", dr_len, dr, rw_uri_tmp);
        if (n > 0 && (size_t)n < var_cap)
            return var_buf;
    }
    return "";
}

static const char *rw_resolve_var(lsi_session_t *session, const rw_exec_scratch_t *dry_ctx,
                                  const char *ref, char *var_buf, size_t var_cap)
{
    if (dry_ctx && dry_ctx->has_php_pi && strcmp(ref, "PATH_INFO") == 0) {
        return dry_ctx->dpi_seen ? "" : (dry_ctx->orig_uri + dry_ctx->php_script_len);
    }
    /* Per Apache 2.4 mod_rewrite.c (hook_fixups), per-directory REQUEST_FILENAME
     * retains PATH_INFO so front-controller `RewriteCond %{REQUEST_FILENAME} !-f`
     * matches `/index.php/extra` identically in dry-run and live-run, while
     * SCRIPT_FILENAME resolves to the mapped script path without PATH_INFO. */
    if (strcmp(ref, "REQUEST_FILENAME") == 0 || strcmp(ref, "SCRIPT_FILENAME") == 0) {
        const char *cur_p = dry_ctx ? dry_ctx->path : NULL;
        return rw_resolve_filename_var(session, cur_p, strcmp(ref, "SCRIPT_FILENAME") == 0, var_buf,
                                       var_cap);
    }
    if (dry_ctx && !dry_ctx->is_dry_run) {
        if (dry_ctx->has_live_vary && (strcasecmp(ref, "ENV:LSCACHE_VARY_VALUE") == 0 ||
                                       strcmp(ref, "LSCACHE_VARY_VALUE") == 0)) {
            return dry_ctx->live_vary;
        }
    } else if (dry_ctx) {
        if (strncmp(ref, "ENV:", 4) == 0) {
            for (int di = dry_ctx->dry_env_count - 1; di >= 0; di--) {
                if (strcasecmp(dry_ctx->dry_envs[di].name, ref + 4) == 0)
                    return dry_ctx->dry_envs[di].val;
            }
        } else if (strcmp(ref, "REQUEST_URI") == 0) {
            return dry_ctx->path;
        } else if (strcmp(ref, "QUERY_STRING") == 0) {
            return dry_ctx->query;
        } else if (!rw_is_builtin_var(ref)) {
            for (int di = dry_ctx->dry_env_count - 1; di >= 0; di--) {
                if (strcasecmp(dry_ctx->dry_envs[di].name, ref) == 0)
                    return dry_ctx->dry_envs[di].val;
            }
        }
    }
    char full[260];
    snprintf(full, sizeof(full), "%%{%s}", ref);
    return expr_expand_var(session, full);
}

static void rw_expand_str(lsi_session_t *session, const char *src, const char *match_subj,
                          const htre_match_t *m, int negate, const char *cond_subj,
                          const htre_match_t *cm, int have_cm, const rw_exec_scratch_t *dry_ctx,
                          char *var_buf, size_t var_cap, rw_str_t *out)
{
    if (!src)
        return;
    for (const char *p = src; *p; p++) {
        if (p[0] == '\\' && p[1] != '\0') {
            p++;
            rws_append(out, p, 1);
            continue;
        }
        if (*p == '$' && p[1] >= '0' && p[1] <= '9') {
            int idx = p[1] - '0';
            p++;
            if (!negate && m && m[idx].so >= 0 && m[idx].eo >= m[idx].so)
                rws_append(out, match_subj + m[idx].so, (size_t)(m[idx].eo - m[idx].so));
            continue;
        }
        if (*p == '%' && p[1] >= '1' && p[1] <= '9') {
            int idx = p[1] - '0';
            p++;
            if (have_cm && cm && cond_subj && cm[idx].so >= 0 && cm[idx].eo >= cm[idx].so)
                rws_append(out, cond_subj + cm[idx].so, (size_t)(cm[idx].eo - cm[idx].so));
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
                    const char *v = rw_resolve_var(session, dry_ctx, ref, var_buf, var_cap);
                    if (v)
                        rws_append(out, v, strlen(v));
                } else {
                    /* Preserve oversized %{...} literally so fail-closed unexpanded-var
                     * checks can detect it cleanly. */
                    rws_append(out, p, (size_t)(end - p + 1));
                }
                p = end;
                continue;
            }
        }
        rws_append(out, p, 1);
    }
}

/* Lexically normalize an internal rewrite URI path (`/pub/static/../static.php`
 * -> `/pub/static.php`), matching Apache ap_getparents() / OLS normalizeDecodedReqPath().
 * Strictly rejects (`-1`) protocol-relative `//`, CR/LF, `\`, or any `..` segment
 * that attempts to climb above `/`. */
static int normalize_internal_uri_path(const char *in, size_t plen, char *out, size_t out_cap,
                                       size_t *out_len)
{
    if (!in || plen == 0 || plen >= out_cap || in[0] != '/')
        return -1;
    if (plen > 1 && (in[1] == '/' || in[1] == '\\'))
        return -1;
    for (size_t i = 0; i < plen; i++) {
        if (in[i] == '\r' || in[i] == '\n' || in[i] == '\\' || in[i] == '\0')
            return -1;
    }

    size_t seg_starts[512];
    size_t depth = 0;
    size_t w = 0;
    out[w++] = '/';

    size_t i = 1;
    while (i < plen) {
        while (i < plen && in[i] == '/')
            i++;
        if (i >= plen)
            break;
        size_t seg_start = i;
        while (i < plen && in[i] != '/')
            i++;
        size_t seg_len = i - seg_start;
        int trailing_slash = (i < plen && in[i] == '/');

        if (seg_len == 1 && in[seg_start] == '.') {
            continue;
        }
        if (seg_len == 2 && in[seg_start] == '.' && in[seg_start + 1] == '.') {
            if (depth == 0)
                return -1; /* Attempted traversal above '/' */
            w = seg_starts[--depth];
            continue;
        }

        if (depth >= sizeof(seg_starts) / sizeof(seg_starts[0]))
            return -1;
        seg_starts[depth++] = w;
        if (w + seg_len + (trailing_slash ? 1 : 0) >= out_cap)
            return -1;
        memcpy(out + w, in + seg_start, seg_len);
        w += seg_len;
        if (trailing_slash)
            out[w++] = '/';
    }

    if (w == 0)
        out[w++] = '/';
    out[w] = '\0';
    *out_len = w;
    return 0;
}

static const char *native_resolve_strip_prefix(lsi_session_t *session, const char *cur_path,
                                               const char *rule_strip, char *alias_buf,
                                               size_t alias_cap)
{
    if (!session || !cur_path || !rule_strip || rule_strip[0] != '/' || rule_strip[1] == '\0' ||
        alias_cap < 4)
        return rule_strip;

    size_t slen = strlen(rule_strip);
    if (strncmp(cur_path, rule_strip, slen) == 0)
        return rule_strip;

    int dr_len = 0;
    const char *dr = lsi_session_get_doc_root(session, &dr_len);
    if (!dr || dr_len <= 0)
        return rule_strip;
    while (dr_len > 1 && dr[dr_len - 1] == '/')
        dr_len--;

    struct {
        char cand_a[PATH_MAX];
        char cand_b[PATH_MAX];
        char real_a[PATH_MAX];
        char real_b[PATH_MAX];
    } *sym = malloc(sizeof(*sym));
    if (!sym)
        return rule_strip;

    int nb = snprintf(sym->cand_b, sizeof(sym->cand_b), "%.*s%.*s", dr_len, dr,
                      (int)(slen > 1 ? slen - 1 : slen), rule_strip);
    if (nb <= 0 || (size_t)nb >= sizeof(sym->cand_b) || !realpath(sym->cand_b, sym->real_b)) {
        free(sym);
        return rule_strip;
    }

    size_t plen = strlen(cur_path);
    const char *matched = rule_strip;
    for (size_t pos = 1; pos < plen && pos + 1 < alias_cap; pos++) {
        if (cur_path[pos] != '/')
            continue;
        int na =
            snprintf(sym->cand_a, sizeof(sym->cand_a), "%.*s%.*s", dr_len, dr, (int)pos, cur_path);
        if (na > 0 && (size_t)na < sizeof(sym->cand_a) && realpath(sym->cand_a, sym->real_a) &&
            strcmp(sym->real_a, sym->real_b) == 0) {
            memcpy(alias_buf, cur_path, pos + 1);
            alias_buf[pos + 1] = '\0';
            matched = alias_buf;
            break;
        }
    }

    free(sym);
    return matched;
}

static int flags_have_cache_env(const char *flags_raw)
{
    if (!flags_raw || !flags_raw[0])
        return 0;
    for (const char *p = flags_raw; *p; p++) {
        if ((*p == 'c' || *p == 'C') && strncasecmp(p, "cache-", 6) == 0) {
            if (strncasecmp(p + 6, "control", 7) == 0 || strncasecmp(p + 6, "ctrl", 4) == 0 ||
                strncasecmp(p + 6, "vary", 4) == 0 || strncasecmp(p + 6, "key-mod", 7) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

int htaccess_dirs_have_cache_rewrite_rules(const htaccess_directive_t *directives)
{
    int engine_on = 0;
    int has_cache_rule = 0;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name)
            engine_on = (strcasecmp(d->name, "On") == 0);
        else if (d->type == DIR_REWRITE_RULE &&
                 flags_have_cache_env(d->data.rewrite_rule.flags_raw))
            has_cache_rule = 1;
    }
    return engine_on && has_cache_rule;
}

int htaccess_dirs_have_internal_rewrite_rules(const htaccess_directive_t *directives)
{
    int engine_on = 0;
    int has_internal = 0;
    rw_flags_t fl;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name) {
            engine_on = (strcasecmp(d->name, "On") == 0);
        } else if (d->type == DIR_REWRITE_RULE && d->value) {
            if (strcmp(d->value, "-") == 0 || strncasecmp(d->value, "http://", 7) == 0 ||
                strncasecmp(d->value, "https://", 8) == 0) {
                continue;
            }
            parse_flags(d->data.rewrite_rule.flags_raw, &fl);
            if (fl.invalid || fl.needs_patched || fl.truncated) {
                has_internal = 1;
            } else if (!fl.proxy && !fl.forbidden && !fl.gone && !fl.redirect &&
                       !(fl.status_override >= 400 && fl.status_override <= 599)) {
                has_internal = 1;
            }
        }
    }
    return engine_on && has_internal;
}

int htaccess_dirs_have_active_rewrite_rules(const htaccess_directive_t *directives)
{
    int engine_on = 0;
    int has_rule = 0;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type == DIR_REWRITE_ENGINE && d->name)
            engine_on = (strcasecmp(d->name, "On") == 0);
        else if (d->type == DIR_REWRITE_RULE)
            has_rule = 1;
    }
    return engine_on && has_rule;
}
static int rw_str_opt_eq(const char *a, const char *b)
{
    if (a == b)
        return 1;
    if (!a || !b)
        return 0;
    return strcmp(a, b) == 0;
}

static int str_has_lookahead_var(const char *s)
{
    if (!s)
        return 0;
    return strcasestr(s, "%{LA-U:") != NULL || strcasestr(s, "%{LA-F:") != NULL;
}

static int cond_flags_need_patched_engine(const char *flags_raw)
{
    if (!flags_raw || !flags_raw[0])
        return 0;
    size_t n = strlen(flags_raw);
    if (n < 2 || flags_raw[0] != '[' || flags_raw[n - 1] != ']')
        return 1;
    char tmp[128];
    if (n - 2 >= sizeof(tmp))
        return 1;
    memcpy(tmp, flags_raw + 1, n - 2);
    tmp[n - 2] = '\0';
    char *cursor = tmp;
    for (char *tok = htaccess_rw_next_flag_token(&cursor); tok;
         tok = htaccess_rw_next_flag_token(&cursor)) {
        while (*tok == ' ' || *tok == '\t')
            tok++;
        size_t tlen = strlen(tok);
        while (tlen > 0 && (tok[tlen - 1] == ' ' || tok[tlen - 1] == '\t'))
            tok[--tlen] = '\0';
        if (tok[0] == '\0')
            continue;
        if (strcasecmp(tok, "NC") != 0 && strcasecmp(tok, "nocase") != 0 &&
            strcasecmp(tok, "OR") != 0 && strcasecmp(tok, "ornext") != 0) {
            return 1;
        }
    }
    return 0;
}

static int cond_pattern_needs_patched_engine(const char *cp)
{
    if (!cp)
        return 0;
    if (cp[0] == '!')
        cp++;
    if (cp[0] == '-' && isalpha((unsigned char)cp[1])) {
        if (strcmp(cp, "-f") != 0 && strcmp(cp, "-d") != 0 && strcmp(cp, "-s") != 0 &&
            strcmp(cp, "-l") != 0 && strcmp(cp, "-L") != 0 && strcmp(cp, "-h") != 0) {
            return 1;
        }
    }
    return 0;
}

int htaccess_rw_directives_need_patched_engine(const htaccess_directive_t *directives)
{
    rw_flags_t fl;
    for (const htaccess_directive_t *d = directives; d; d = d->next) {
        if (d->type != DIR_REWRITE_RULE)
            continue;
        if (str_has_lookahead_var(d->value))
            return 1;
        for (const htaccess_directive_t *c = d->data.rewrite_rule.conditions; c; c = c->next) {
            if (str_has_lookahead_var(c->name) ||
                cond_flags_need_patched_engine(c->data.rewrite_cond.flags_raw) ||
                cond_pattern_needs_patched_engine(c->data.rewrite_cond.cond_pattern)) {
                return 1;
            }
        }
        parse_flags(d->data.rewrite_rule.flags_raw, &fl);
        if (fl.needs_patched || fl.invalid || fl.truncated)
            return 1;
    }
    return 0;
}

static void rw_dry_env_set(rw_exec_scratch_t *bufs, const char *ename, const char *eval,
                           size_t elen)
{
    if (!bufs || !ename || !eval || elen >= sizeof(bufs->dry_envs[0].val) ||
        strlen(ename) >= sizeof(bufs->dry_envs[0].name)) {
        if (bufs)
            bufs->dry_env_overflow = 1;
        return;
    }
    for (int i = 0; i < bufs->dry_env_count; i++) {
        if (strcasecmp(bufs->dry_envs[i].name, ename) == 0) {
            memcpy(bufs->dry_envs[i].val, eval, elen);
            bufs->dry_envs[i].val[elen] = '\0';
            return;
        }
    }
    if (bufs->dry_env_count >= RW_DRY_ENV_SLOTS) {
        bufs->dry_env_overflow = 1;
        return;
    }
    int slot = bufs->dry_env_count++;
    snprintf(bufs->dry_envs[slot].name, sizeof(bufs->dry_envs[slot].name), "%s", ename);
    memcpy(bufs->dry_envs[slot].val, eval, elen);
    bufs->dry_envs[slot].val[elen] = '\0';
}

static const char *rw_canonical_cache_env_name(const char *ename)
{
    if (!ename)
        return "";
    /* Normalize both cache-control and cache-ctrl to the registered OLS
     * env handler name ("cache-control") so max-age, vary=, and no-autoflush reach it. */
    if (strcasecmp(ename, "cache-control") == 0 || strcasecmp(ename, "cache-ctrl") == 0)
        return "cache-control";
    if (strcasecmp(ename, "cache-vary") == 0)
        return "cache-vary";
    if (strcasecmp(ename, "cache-key-mod") == 0)
        return "cache-key-mod";
    return ename;
}

static int rw_is_early_cache_key_env(const char *set_name, const char *eval, size_t elen)
{
    if (!set_name || !eval)
        return 0;
    if (cache_bridge_env_is_cache_key(set_name) && elen > 0)
        return 1;
    if (strcasecmp(set_name, "cache-control") == 0 &&
        ((elen >= 5 && strncasecmp(eval, "vary=", 5) == 0) ||
         cache_bridge_value_has_token(eval, elen, "no-autoflush"))) {
        return 1;
    }
    return 0;
}

static int rw_extract_vary_token(const char *eval, size_t elen, const char **out_val,
                                 size_t *out_len)
{
    if (!eval || elen < 5 || !out_val || !out_len)
        return 0;
    size_t i = 0;
    while (i < elen) {
        while (i < elen && (eval[i] == ',' || eval[i] == ' ' || eval[i] == '\t'))
            i++;
        size_t start = i;
        while (i < elen && eval[i] != ',')
            i++;
        size_t end = i;
        while (end > start && (eval[end - 1] == ' ' || eval[end - 1] == '\t'))
            end--;
        size_t tlen = end - start;
        if (tlen >= 5 && strncasecmp(eval + start, "vary=", 5) == 0) {
            *out_val = eval + start + 5;
            *out_len = tlen - 5;
            return 1;
        }
    }
    return 0;
}

static void rw_snapshot_vary_env(lsi_session_t *session, int *out_has, char *out_buf,
                                 size_t out_cap)
{
    if (!out_has || !out_buf || out_cap == 0)
        return;
    *out_has = 0;
    out_buf[0] = '\0';
    int vlen = 0;
    const char *v = lsi_session_get_env(session, "LSCACHE_VARY_VALUE", 18, &vlen);
    if (v && vlen >= 0) {
        if ((size_t)vlen < out_cap) {
            *out_has = 1;
            if (vlen > 0)
                memcpy(out_buf, v, (size_t)vlen);
            out_buf[vlen] = '\0';
        }
    }
}

static int rw_split_php_path_info(lsi_session_t *session, const char *uri, int uri_len,
                                  int *out_script_len, const char **out_qs, int *out_qs_len)
{
    if (!session || !uri || uri_len <= 0 || !out_script_len || !out_qs || !out_qs_len)
        return 0;
    int dr_len = 0;
    const char *dr = lsi_session_get_doc_root(session, &dr_len);
    int script_len = 0;
    if (!dr || dr_len <= 0 ||
        !htaccess_uri_resolves_php_path_info(session, dr, dr_len, uri, uri_len, &script_len) ||
        script_len <= 0 || script_len >= uri_len || uri[script_len] != '/') {
        return 0;
    }
    int qs_len = 0;
    const char *qs = lsi_session_get_query_string(session, &qs_len);
    if (!qs || qs_len < 0)
        qs_len = 0;
    *out_script_len = script_len;
    *out_qs = qs;
    *out_qs_len = qs_len;
    return 1;
}

static int rw_matches_php_script_and_qs(const char *cur_path, size_t cur_path_len,
                                        const char *cur_qs, size_t cur_qs_len, const char *orig_uri,
                                        int script_len, const char *orig_qs, int orig_qs_len)
{
    if (!cur_path || !orig_uri || script_len <= 0 || orig_qs_len < 0)
        return 0;
    if (cur_path_len != (size_t)script_len || memcmp(cur_path, orig_uri, (size_t)script_len) != 0)
        return 0;
    if (cur_qs_len != (size_t)orig_qs_len)
        return 0;
    if (orig_qs_len > 0 && (!cur_qs || memcmp(cur_qs, orig_qs, (size_t)orig_qs_len) != 0))
        return 0;
    return 1;
}

static int rw_commit_session_uri_qs(lsi_session_t *session, rw_exec_scratch_t *bufs,
                                    const char *target, size_t plen, const char *qstr, size_t qlen)
{
    int qs_same_as_init =
        (!bufs->init_qs_truncated && !bufs->session_qs_dirty && qlen == (size_t)bufs->orig_qs_len &&
         (qlen == 0 || (qstr && memcmp(qstr, bufs->orig_qs, qlen) == 0)));
    if (lsi_session_set_uri_internal_qs(session, target, (int)plen, qlen > 0 ? qstr : NULL,
                                        (int)qlen, qlen == 0 ? 1 : 0) == LSI_OK) {
        if (!qs_same_as_init)
            bufs->session_qs_dirty = 1;
        return LSI_OK;
    }
    if (qs_same_as_init && qlen > 0) {
        if (lsi_session_set_uri_internal(session, target, (int)plen) == LSI_OK)
            return LSI_OK;
    }
    return LSI_ERROR;
}

typedef struct {
    rw_str_t exp_val;
    int valid;
} rw_staged_env_t;

static void rw_free_staged_envs(rw_staged_env_t *staged, int count)
{
    for (int i = 0; i < count; i++) {
        if (staged[i].valid) {
            rws_free(&staged[i].exp_val);
            staged[i].valid = 0;
        }
    }
}

static int rw_apply_rule_side_effects(lsi_session_t *session, rw_exec_scratch_t *bufs,
                                      const rw_staged_env_t *staged_envs, int dry_run,
                                      int dry_apply_cache_keys, int *out_cache_optout)
{
    int env_err = 0;
    htaccess_req_ctx_t *rctx_rw = htaccess_req_ctx_get(session, 0);
    if (bufs->fl.truncated) {
        if (dry_run && out_cache_optout)
            *out_cache_optout = 1;
        if (!dry_run) {
            if (cache_bridge_apply_veto_env(session, 1) != 0)
                env_err = -1;
            if (rctx_rw)
                rctx_rw->rewrite_cache_veto = 1;
        }
    }
    for (int ei = 0; ei < bufs->fl.env_count; ei++) {
        const char *ename = bufs->fl.envs[ei].name;
        if (!staged_envs[ei].valid)
            continue;
        const rw_str_t *ev = &staged_envs[ei].exp_val;
        const char *eval = (!ev->oom && ev->buf) ? ev->buf : "";
        size_t elen = (!ev->oom && ev->buf) ? ev->len : 0;

        const char *set_name = rw_canonical_cache_env_name(ename);
        int is_cctrl = cache_bridge_env_is_cache_control(set_name);
        int is_ckey = cache_bridge_env_is_cache_key(set_name);
        int is_early_key = rw_is_early_cache_key_env(set_name, eval, elen);
        int unexp =
            (is_cctrl || is_ckey) && (ev->oom || cache_bridge_value_has_unexpanded_var(eval, elen));
        int is_optout = (is_cctrl && cache_bridge_value_is_optout(eval, elen)) || unexp;
        const char *vary_val = NULL;
        size_t vary_len = 0;
        int has_vary_val =
            (is_cctrl && !unexp && rw_extract_vary_token(eval, elen, &vary_val, &vary_len));

        if (dry_run) {
            if (is_optout && out_cache_optout)
                *out_cache_optout = 1;
            if (dry_apply_cache_keys && is_early_key && !is_optout) {
                size_t nlen = strlen(set_name);
                if (!rctx_rw || rctx_rw->early_cache_key_count >= HTACCESS_EARLY_CACHE_KEY_SLOTS ||
                    nlen >= sizeof(rctx_rw->early_cache_keys[0].name) ||
                    elen >= sizeof(rctx_rw->early_cache_keys[0].val) ||
                    lsi_session_set_env(session, set_name, (int)nlen, eval, (int)elen) != LSI_OK) {
                    if (out_cache_optout)
                        *out_cache_optout = 1;
                } else {
                    int slot = rctx_rw->early_cache_key_count++;
                    memcpy(rctx_rw->early_cache_keys[slot].name, set_name, nlen + 1);
                    memcpy(rctx_rw->early_cache_keys[slot].val, eval, elen);
                    rctx_rw->early_cache_keys[slot].val[elen] = '\0';
                    rctx_rw->early_cache_key_consumed[slot] = 0;
                    if (has_vary_val) {
                        lsi_session_set_env(session, "LSCACHE_VARY_VALUE", 18, vary_val,
                                            (int)vary_len);
                    }
                }
            }
            if (!ev->oom) {
                rw_dry_env_set(bufs, ename, eval, elen);
                if (has_vary_val)
                    rw_dry_env_set(bufs, "LSCACHE_VARY_VALUE", vary_val, vary_len);
            } else {
                bufs->dry_env_overflow = 1;
            }
            if (bufs->dry_env_overflow && out_cache_optout)
                *out_cache_optout = 1;
        } else if (unexp || is_optout) {
            if (!dry_run && ev->oom)
                env_err = -1;
            if (cache_bridge_apply_veto_env(session, 1) != 0)
                env_err = -1;
            if (rctx_rw)
                rctx_rw->rewrite_cache_veto = 1;
        } else if (is_early_key && rctx_rw && rctx_rw->early_cache_checked) {
            int matched_early = 0;
            for (int k = 0; k < rctx_rw->early_cache_key_count; k++) {
                if (!rctx_rw->early_cache_key_consumed[k] &&
                    strcasecmp(rctx_rw->early_cache_keys[k].name, set_name) == 0 &&
                    strlen(rctx_rw->early_cache_keys[k].val) == elen &&
                    memcmp(rctx_rw->early_cache_keys[k].val, eval, elen) == 0) {
                    rctx_rw->early_cache_key_consumed[k] = 1;
                    htaccess_env_snap_drop(rctx_rw, set_name);
                    matched_early = 1;
                    break;
                }
            }
            if (!dry_run && ev->oom) {
                env_err = -1;
            }
            if (!matched_early) {
                int set_rc =
                    (strcasecmp(set_name, "no-gzip") == 0 || strcasecmp(set_name, "!no-gzip") == 0)
                        ? htaccess_env_write_nogzip(session, rctx_rw, set_name, eval, (int)elen)
                        : lsi_session_set_env(session, set_name, (int)strlen(set_name), eval,
                                              (int)elen);
                if (set_rc != LSI_OK) {
                    env_err = -1;
                } else {
                    htaccess_env_snap_drop(rctx_rw, set_name);
                }
                if (cache_bridge_apply_veto_env(session, 1) != 0)
                    env_err = -1;
                rctx_rw->rewrite_cache_veto = 1;
            }
            if (has_vary_val) {
                if (lsi_session_set_env(session, "LSCACHE_VARY_VALUE", 18, vary_val,
                                        (int)vary_len) != LSI_OK)
                    env_err = -1;
                if (bufs->has_live_vary) {
                    if (vary_len < sizeof(bufs->live_vary)) {
                        memcpy(bufs->live_vary, vary_val, vary_len);
                        bufs->live_vary[vary_len] = '\0';
                    } else {
                        bufs->has_live_vary = 0;
                    }
                }
            }
        } else {
            if (!dry_run && ev->oom)
                env_err = -1;
            int set_rc =
                (strcasecmp(set_name, "no-gzip") == 0 || strcasecmp(set_name, "!no-gzip") == 0)
                    ? htaccess_env_write_nogzip(session, rctx_rw, set_name, eval, (int)elen)
                    : lsi_session_set_env(session, set_name, (int)strlen(set_name), eval,
                                          (int)elen);
            if (set_rc != LSI_OK) {
                env_err = -1;
            } else if (rctx_rw) {
                htaccess_env_snap_drop(rctx_rw, set_name);
            }
            if (has_vary_val) {
                if (lsi_session_set_env(session, "LSCACHE_VARY_VALUE", 18, vary_val,
                                        (int)vary_len) != LSI_OK)
                    env_err = -1;
                if (bufs->has_live_vary) {
                    if (vary_len < sizeof(bufs->live_vary)) {
                        memcpy(bufs->live_vary, vary_val, vary_len);
                        bufs->live_vary[vary_len] = '\0';
                    } else {
                        bufs->has_live_vary = 0;
                    }
                }
            }
        }
    }

    if (!dry_run && bufs->fl.mime_type[0] != '\0') {
        lsi_session_set_resp_content_type(session, bufs->fl.mime_type,
                                          (int)strlen(bufs->fl.mime_type));
    }
    return dry_run ? 0 : env_err;
}

static int rewrite_exec_impl(lsi_session_t *session, const htaccess_directive_t *directives,
                             const char *rewrite_base, int dry_run, int dry_apply_cache_keys,
                             int *out_cache_optout, htaccess_rw_early_sim_t *sim)
{
    if (out_cache_optout)
        *out_cache_optout = 0;
    if (sim) {
        if (sim->out_path && sim->out_path_cap > 0)
            sim->out_path[0] = '\0';
        if (sim->out_qs && sim->out_qs_cap > 0)
            sim->out_qs[0] = '\0';
        if (sim->out_rw_rc)
            *sim->out_rw_rc = 0;
    }
    if (!session || !directives)
        return 0;
    if (dry_run) {
        int has_cache_rw = htaccess_dirs_have_cache_rewrite_rules(directives);
        int has_early_rw = sim ? htaccess_dirs_have_active_rewrite_rules(directives) : 0;
        if (!has_cache_rw && !has_early_rw)
            return 0;
    }
    if (dry_run && lsiapi_has_rewrite_extensions() &&
        htaccess_rw_directives_need_patched_engine(directives)) {
        /* Rules require patched OLS flags/lookahead not simulated by native engine;
         * bypass cache lookup and storage fail-closed rather than diverging. */
        if (out_cache_optout)
            *out_cache_optout = 1;
        return 0;
    }

    int has_rule = 0;
    for (const htaccess_directive_t *rd = directives; rd; rd = rd->next) {
        if (rd->type == DIR_REWRITE_RULE) {
            has_rule = 1;
            break;
        }
    }
    if (!has_rule)
        return 0;

    int uri_len = 0;
    const char *uri = NULL;
    if (dry_run && sim && sim->uri_override) {
        uri = sim->uri_override;
        uri_len = sim->uri_override_len;
    } else {
        uri = lsi_session_get_uri(session, &uri_len);
    }
    if (!uri || uri_len <= 0)
        return 0;
    if ((size_t)uri_len >= RW_PATH_CAP) {
        if (dry_run) {
            if (out_cache_optout)
                *out_cache_optout = 1;
            return 0;
        }
        return 414; /* Fail closed (URI Too Long) rather than bypassing [F] rules */
    }

    int init_qs_len = 0;
    const char *init_qs = NULL;
    if (dry_run && sim && sim->qs_override) {
        init_qs = sim->qs_override;
        init_qs_len = sim->qs_override_len;
    } else {
        init_qs = lsi_session_get_query_string(session, &init_qs_len);
    }
    if (!init_qs || init_qs_len < 0)
        init_qs_len = 0;
    if (init_qs_len > RW_QS_MAX_ALLOC) {
        if (dry_run) {
            if (out_cache_optout)
                *out_cache_optout = 1;
            return 0;
        }
        return 414; /* Fail closed (URI Too Long) rather than bypassing [F] rules */
    }

    /* Single heap scratch keeps rewrite_exec_impl() stack frame < 2.5 KB
     * at both -O0 and -O2 (AGENTS.md §4.3) and avoids per-rule allocations. */
    rw_exec_scratch_t *bufs = malloc(sizeof(*bufs));
    if (!bufs) {
        if (dry_run) {
            if (out_cache_optout)
                *out_cache_optout = 1;
            return 0;
        }
        return 500; /* Fail closed on OOM rather than skipping security RewriteRules */
    }
    size_t qcap = RW_QS_INLINE_CAP;
    if (init_qs_len >= RW_QS_INLINE_CAP)
        qcap = (size_t)init_qs_len + 1024;
    bufs->ext_qs = (qcap > RW_QS_INLINE_CAP) ? malloc(3 * qcap) : NULL;
    if (qcap > RW_QS_INLINE_CAP && !bufs->ext_qs) {
        free(bufs);
        if (dry_run) {
            if (out_cache_optout)
                *out_cache_optout = 1;
            return 0;
        }
        return 500; /* Fail closed on OOM rather than skipping security RewriteRules */
    }
    bufs->qs_cap = qcap;
    bufs->query = bufs->ext_qs ? bufs->ext_qs : bufs->inline_q;
    bufs->next_query = bufs->ext_qs ? bufs->ext_qs + qcap : bufs->inline_nq;
    bufs->orig_qs = bufs->ext_qs ? bufs->ext_qs + 2 * qcap : bufs->inline_oq;

    bufs->dry_env_count = 0;
    bufs->dry_env_overflow = 0;
    bufs->is_dry_run = dry_run ? 1 : 0;
    bufs->has_live_vary = 0;
    bufs->live_vary[0] = '\0';
    bufs->has_php_pi = 0;
    bufs->dpi_seen = 0;
    bufs->final_preserve_ok = 0;
    bufs->pi_appended_last = 0;
    bufs->last_raw_len = 0;
    bufs->php_script_len = 0;
    bufs->orig_uri_len = 0;
    bufs->orig_qs_len = 0;
    bufs->init_qs_truncated = ((size_t)init_qs_len >= bufs->qs_cap) ? 1 : 0;
    bufs->session_qs_dirty = 0;
    bufs->orig_uri[0] = '\0';
    bufs->last_raw_target[0] = '\0';
    if (init_qs && init_qs_len > 0 && !bufs->init_qs_truncated) {
        memcpy(bufs->orig_qs, init_qs, (size_t)init_qs_len);
        bufs->orig_qs[init_qs_len] = '\0';
        bufs->orig_qs_len = init_qs_len;
    } else {
        bufs->orig_qs[0] = '\0';
    }
    {
        int pi_script_len = 0;
        const char *pi_qs = NULL;
        int pi_qs_len = 0;
        if (!bufs->init_qs_truncated &&
            rw_split_php_path_info(session, uri, uri_len, &pi_script_len, &pi_qs, &pi_qs_len) &&
            (size_t)uri_len < sizeof(bufs->orig_uri) && (size_t)init_qs_len < bufs->qs_cap) {
            memcpy(bufs->orig_uri, uri, (size_t)uri_len);
            bufs->orig_uri[uri_len] = '\0';
            bufs->orig_uri_len = uri_len;
            bufs->php_script_len = pi_script_len;
            bufs->has_php_pi = 1;
            bufs->final_preserve_ok = 1;
        }
    }
    {
        htaccess_req_ctx_t *rctx_init = htaccess_req_ctx_get(session, 0);
        if (dry_run && dry_apply_cache_keys) {
            if (rctx_init && !rctx_init->early_vary_snap_valid) {
                rw_snapshot_vary_env(session, &rctx_init->early_vary_had_init,
                                     rctx_init->early_vary_init,
                                     sizeof(rctx_init->early_vary_init));
                rctx_init->early_vary_snap_valid = 1;
                rw_dry_env_set(bufs, "LSCACHE_VARY_VALUE",
                               rctx_init->early_vary_had_init ? rctx_init->early_vary_init : "",
                               rctx_init->early_vary_had_init ? strlen(rctx_init->early_vary_init)
                                                              : 0);
            }
        } else if (!dry_run && rctx_init && rctx_init->early_cache_checked &&
                   rctx_init->early_vary_snap_valid) {
            int cur_has = 0;
            char cur_vary[256];
            rw_snapshot_vary_env(session, &cur_has, cur_vary, sizeof(cur_vary));
            if (cur_has == rctx_init->early_vary_had_post &&
                strcmp(cur_vary, rctx_init->early_vary_post) == 0) {
                bufs->has_live_vary = 1;
                snprintf(bufs->live_vary, sizeof(bufs->live_vary), "%s",
                         rctx_init->early_vary_had_init ? rctx_init->early_vary_init : "");
            }
        }
    }
    if (dry_run) {
        for (const htaccess_directive_t *sd = directives; sd; sd = sd->next) {
            if (sd->type == DIR_SETENV && sd->name) {
                const char *sval = sd->value ? sd->value : "1";
                rw_dry_env_set(bufs, sd->name, sval, strlen(sval));
            }
        }
    }

    /* current path (mutated across rules), kept NUL-terminated with leading '/'. */
    memcpy(bufs->path, uri, (size_t)uri_len);
    bufs->path[uri_len] = '\0';
    int qs_len = init_qs_len;
    const char *qs = init_qs;
    char *init_q = strchr(bufs->path, '?');
    if (init_q && !bufs->has_php_pi && (!qs || qs_len <= 0))
        *init_q = '\0';

    if (qs && qs_len > 0) {
        if ((size_t)qs_len >= bufs->qs_cap)
            qs_len = (int)bufs->qs_cap - 1;
        memcpy(bufs->query, qs, (size_t)qs_len);
        bufs->query[qs_len] = '\0';
    } else {
        bufs->query[0] = '\0';
    }
    char *path = bufs->path;
    const size_t path_cap = sizeof(bufs->path);
    char *query = bufs->query;
    const size_t query_cap = bufs->qs_cap;

    int result = 0;       /* 0 none, 1 internal rewrite, 3xx redirect */
    int final_status = 0; /* 403/410/500 from F/G/error */
    int live_rw_rc = 0;
    int aborted = 0;
    int stop = 0;
    int pi_preserved_hit = 0;
    int have_group = 0;
    const char *cur_g_perdir = NULL;
    const char *cur_g_rbase = NULL;

    for (const htaccess_directive_t *d = directives; d && !stop; d = d->next) {
        if (d->type != DIR_REWRITE_RULE)
            continue;
        if (dry_run && lsiapi_has_rewrite_extensions()) {
            if (!have_group) {
                have_group = 1;
                cur_g_perdir = d->data.rewrite_rule.perdir_prefix;
                cur_g_rbase = d->data.rewrite_rule.rewrite_base;
            } else if (!rw_str_opt_eq(d->data.rewrite_rule.perdir_prefix, cur_g_perdir) ||
                       !rw_str_opt_eq(d->data.rewrite_rule.rewrite_base, cur_g_rbase)) {
                if (result == 1)
                    break;
                cur_g_perdir = d->data.rewrite_rule.perdir_prefix;
                cur_g_rbase = d->data.rewrite_rule.rewrite_base;
            }
        }
        const char *pat = d->data.rewrite_rule.pattern;
        const char *subst = d->value;
        if (!pat || !subst)
            continue;

        parse_flags(d->data.rewrite_rule.flags_raw, &bufs->fl);

        /* Security: reject [P] proxy rules and malformed/unsupported flags */
        if (bufs->fl.proxy || bufs->fl.invalid) {
            lsi_log(session, LSI_LOG_WARN,
                    "[htaccess] rewrite: forbidden [P] or invalid/unsupported flags in .htaccess, "
                    "rule skipped");
            if (dry_run && !bufs->fl.proxy && out_cache_optout)
                *out_cache_optout = 1;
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
        if (!re) {
            if (dry_run) {
                if (out_cache_optout)
                    *out_cache_optout = 1;
            } else {
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                final_status = 500;
            }
            aborted = 1;
            goto cleanup;
        }

        /* Apache .htaccess per-directory rules match without the declaring
         * directory's URI prefix (e.g. "/" for root, "/wp-content/" for
         * wp-content/.htaccess), while OLS/vhost-style rules may anchor on
         * leading '/' (e.g. ^/secret). Use the declaring scope's prefix
         * before any unstamped top-level rewrite_base fallback. */
        const char *raw_strip = d->data.rewrite_rule.perdir_prefix;
        const char *rule_strip =
            raw_strip ? native_resolve_strip_prefix(session, path, raw_strip, bufs->alias_strip,
                                                    sizeof(bufs->alias_strip))
                      : NULL;
        const char *rule_base =
            d->data.rewrite_rule.rewrite_base
                ? d->data.rewrite_rule.rewrite_base
                : (rule_strip ? rule_strip : (rewrite_base ? rewrite_base : "/"));
        int use_full_path = (pat[0] == '/' || (pat[0] == '^' && pat[1] == '/'));
        const char *match_subj = path;
        if (!use_full_path) {
            if (rule_strip && rule_strip[0] == '/' && rule_strip[1] != '\0') {
                size_t slen = strlen(rule_strip);
                if (strncmp(path, rule_strip, slen) != 0)
                    continue;
                match_subj = path + slen;
            } else {
                match_subj = (path[0] == '/') ? (path + 1) : path;
            }
        }

        int rc = htre_exec(re, match_subj, HTRE_MAX_GROUPS, bufs->m);
        if (rc == HTRE_HIT_LIMIT || rc == HTRE_ERROR) {
            lsi_log(session, LSI_LOG_WARN, "[htaccess] rewrite: pattern '%s' aborted (limit/error)",
                    pat);
            if (dry_run) {
                if (out_cache_optout)
                    *out_cache_optout = 1;
            } else {
                lsi_session_set_status(session, 500);
                lsi_session_end_resp(session);
                final_status = 500;
            }
            aborted = 1;
            goto cleanup;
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
                int crc = eval_cond_chain(
                    session, d->data.rewrite_rule.conditions, match_subj, bufs->m, negate, bufs->cm,
                    bufs->cond_subj, sizeof(bufs->cond_subj), bufs->cond_expanded,
                    sizeof(bufs->cond_expanded), bufs->cond_tmp, sizeof(bufs->cond_tmp), &have_cm,
                    bufs, bufs->var_buf, sizeof(bufs->var_buf));
                if (crc < 0) {
                    if (dry_run) {
                        if (out_cache_optout)
                            *out_cache_optout = 1;
                    } else {
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        final_status = 500;
                    }
                    aborted = 1;
                    goto cleanup; /* limit/error — fail closed */
                }
                if (crc == 0)
                    continue; /* rule does not apply */
            }

            /* Stage [E=VAR:VAL] expansions against pre-rule path/query/backrefs,
             * committing them only once the rule's action/substitution succeeds. */
            rw_staged_env_t staged_envs[RW_MAX_ENV_FLAGS];
            memset(staged_envs, 0, sizeof(staged_envs));
            for (int ei = 0; ei < bufs->fl.env_count; ei++) {
                const char *ename = bufs->fl.envs[ei].name;
                if (htaccess_env_is_blacklisted(ename)) {
                    lsi_log(session, LSI_LOG_WARN,
                            "[htaccess] rewrite: [E=%s:...] blocked by env blacklist", ename);
                    continue;
                }
                rws_init(&staged_envs[ei].exp_val, 128);
                staged_envs[ei].valid = 1;
                rw_expand_str(session, bufs->fl.envs[ei].val, match_subj, bufs->m, negate,
                              bufs->cond_subj, bufs->cm, have_cm, bufs, bufs->var_buf,
                              sizeof(bufs->var_buf), &staged_envs[ei].exp_val);
            }

            /* F / G / [R=4xx/5xx] short-circuit: set HTTP status and terminate response (C9) */
            if (bufs->fl.forbidden) {
                rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                           dry_apply_cache_keys, out_cache_optout);
                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                if (!dry_run) {
                    lsi_session_set_status(session, 403);
                    lsi_session_end_resp(session);
                }
                final_status = 403;
                stop = 1;
                break;
            }
            if (bufs->fl.gone) {
                rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                           dry_apply_cache_keys, out_cache_optout);
                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                if (!dry_run) {
                    lsi_session_set_status(session, 410);
                    lsi_session_end_resp(session);
                }
                final_status = 410;
                stop = 1;
                break;
            }
            if (bufs->fl.status_override >= 400 && bufs->fl.status_override <= 599) {
                rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                           dry_apply_cache_keys, out_cache_optout);
                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                if (!dry_run) {
                    lsi_session_set_status(session, bufs->fl.status_override);
                    lsi_session_end_resp(session);
                }
                final_status = bufs->fl.status_override;
                stop = 1;
                break;
            }

            int rule_committed = 0;
            /* '-' substitution: URI unchanged (Apache RULEFLAG_NOSUB returns before DPI) */
            if (strcmp(subst, "-") == 0) {
                if (rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                               dry_apply_cache_keys, out_cache_optout) != 0) {
                    rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                    lsi_session_set_status(session, 500);
                    lsi_session_end_resp(session);
                    final_status = 500;
                    stop = 1;
                    break;
                }
                rule_committed = 1;
            } else {
                rw_str_t out;
                rws_init(&out, 256);
                rw_expand_str(session, subst, match_subj, bufs->m, negate, bufs->cond_subj,
                              bufs->cm, have_cm, bufs, bufs->var_buf, sizeof(bufs->var_buf), &out);

                if (out.oom) {
                    if (dry_run) {
                        if (out_cache_optout)
                            *out_cache_optout = 1;
                    } else {
                        rws_free(&out);
                        rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                        lsi_session_set_status(session, 500);
                        lsi_session_end_resp(session);
                        final_status = 500;
                        stop = 1;
                        break;
                    }
                } else if (out.len > 0) {
                    out.buf[out.len] = '\0';
                    const char *newuri = out.buf;

                    int is_absolute = (strncasecmp(newuri, "http://", 7) == 0 ||
                                       strncasecmp(newuri, "https://", 8) == 0);

                    if (is_absolute || bufs->fl.redirect) {
                        if (dry_run) {
                            rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                                       dry_apply_cache_keys, out_cache_optout);
                            result = bufs->fl.redirect ? bufs->fl.redirect : 302;
                            stop = 1;
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            break;
                        }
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
                                if (rule_base && rule_base[0] && !strstr(rule_base, "..") &&
                                    !rw_has_ctl_char(rule_base, strlen(rule_base))) {
                                    if (rule_base[0] != '/')
                                        rws_append(&loc, "/", 1);
                                    rws_append(&loc, rule_base, strlen(rule_base));
                                    if (rule_base[strlen(rule_base) - 1] != '/')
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
                        if (loc.oom) {
                            rws_free(&loc);
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            lsi_session_set_status(session, 500);
                            lsi_session_end_resp(session);
                            final_status = 500;
                            stop = 1;
                            break;
                        }
                        if (loc.len > 0 && rw_has_ctl_char(loc.buf, loc.len)) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: redirect target contained control "
                                    "character — rejecting (400)");
                            rws_free(&loc);
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            lsi_session_set_status(session, 400);
                            lsi_session_end_resp(session);
                            final_status = 400;
                            stop = 1;
                            break;
                        }
                        if (!loc.oom && loc.len > 0) {
                            loc.buf[loc.len] = '\0';
                            int code = bufs->fl.redirect ? bufs->fl.redirect : 302;
                            if (rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                                           dry_apply_cache_keys,
                                                           out_cache_optout) != 0) {
                                rws_free(&loc);
                                rws_free(&out);
                                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                final_status = 500;
                                stop = 1;
                                break;
                            }
                            if (lsi_session_redirect(session, code, loc.buf, (int)loc.len) == 0) {
                                result = code;
                                stop = 1;
                                rule_committed = 1;
                            }
                        }
                        rws_free(&loc);
                    } else {
                        /* Internal rewrite (reject traversal/CRLF/protocol-relative/oversize
                         * targets) */
                        const char *target = newuri;
                        if (target[0] != '/' && rule_base && rule_base[0] &&
                            !strstr(rule_base, "..") &&
                            !rw_has_ctl_char(rule_base, strlen(rule_base))) {
                            size_t rbl = strlen(rule_base);
                            const char *lead = (rule_base[0] == '/') ? "" : "/";
                            const char *sep = (rbl > 0 && rule_base[rbl - 1] == '/') ? "" : "/";
                            int wb = snprintf(bufs->withbase, sizeof(bufs->withbase), "%s%s%s%s",
                                              lead, rule_base, sep, target);
                            if (wb <= 0 || (size_t)wb >= sizeof(bufs->withbase)) {
                                lsi_log(session, LSI_LOG_WARN,
                                        "[htaccess] rewrite: internal target with RewriteBase "
                                        "exceeds buffer limit, rule skipped");
                                if (dry_run && out_cache_optout)
                                    *out_cache_optout = 1;
                                rws_free(&out);
                                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                continue;
                            }
                            target = bufs->withbase;
                        }
                        const char *qpos = strchr(target, '?');
                        size_t raw_plen = qpos ? (size_t)(qpos - target) : strlen(target);
                        const char *sub_q = qpos ? (qpos + 1) : "";
                        size_t sub_qlen = strlen(sub_q);
                        size_t orig_qlen = strlen(query);

                        if (strchr(sub_q, '\r') || strchr(sub_q, '\n')) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: unsafe internal query rejected");
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            continue;
                        }

                        size_t plen = 0;
                        if (normalize_internal_uri_path(target, raw_plen, bufs->norm_path,
                                                        sizeof(bufs->norm_path), &plen) != 0) {
                            lsi_log(session, LSI_LOG_WARN,
                                    "[htaccess] rewrite: unsafe internal target rejected");
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            continue;
                        }
                        target = bufs->norm_path;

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
                            if (dry_run && out_cache_optout)
                                *out_cache_optout = 1;
                            rws_free(&out);
                            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                            continue;
                        }

                        int rule_dpi = bufs->fl.dpi ? 1 : 0;
                        int will_preserve_final =
                            (bufs->has_php_pi && bufs->final_preserve_ok && !bufs->dpi_seen &&
                             !rule_dpi &&
                             rw_matches_php_script_and_qs(target, plen, bufs->next_query, next_qlen,
                                                          bufs->orig_uri, bufs->php_script_len,
                                                          bufs->orig_qs, bufs->orig_qs_len));
                        if (will_preserve_final) {
                            /* Keep PHP PATH_INFO visible to subsequent rules until a rule with
                             * [DPI], changed target, or changed query discards it (Apache parity).
                             */
                            if (rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                                           dry_apply_cache_keys,
                                                           out_cache_optout) != 0) {
                                rws_free(&out);
                                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                final_status = 500;
                                stop = 1;
                                break;
                            }
                            memcpy(path, bufs->orig_uri, (size_t)bufs->orig_uri_len + 1);
                            memcpy(query, bufs->orig_qs, (size_t)bufs->orig_qs_len + 1);
                            bufs->pi_appended_last = 0;
                            pi_preserved_hit = 1;
                            rule_committed = 1;
                        } else {
                            const char *commit_path = target;
                            size_t commit_plen = plen;
                            int appended_for_match = 0;
                            if (bufs->has_php_pi && !bufs->dpi_seen && !rule_dpi &&
                                !bufs->fl.last) {
                                const char *pi_src = bufs->orig_uri + bufs->php_script_len;
                                size_t pi_len = (size_t)(bufs->orig_uri_len - bufs->php_script_len);
                                if (plen + pi_len >= path_cap) {
                                    lsi_log(session, LSI_LOG_WARN,
                                            "[htaccess] rewrite: internal target exceeds "
                                            "path/query buffer limits, rule skipped");
                                    if (dry_run && out_cache_optout)
                                        *out_cache_optout = 1;
                                    rws_free(&out);
                                    rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                    continue;
                                }
                                memcpy(bufs->withbase, target, plen);
                                if (pi_len > 0)
                                    memcpy(bufs->withbase + plen, pi_src, pi_len);
                                commit_plen = plen + pi_len;
                                bufs->withbase[commit_plen] = '\0';
                                commit_path = bufs->withbase;
                                appended_for_match = (pi_len > 0) ? 1 : 0;
                            }

                            if (!dry_run &&
                                rw_commit_session_uri_qs(session, bufs, commit_path, commit_plen,
                                                         bufs->next_query, next_qlen) != LSI_OK) {
                                lsi_log(session, LSI_LOG_WARN,
                                        "[htaccess] rewrite: session internal URI update failed, "
                                        "rule skipped");
                                rws_free(&out);
                                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                continue;
                            }

                            if (rw_apply_rule_side_effects(session, bufs, staged_envs, dry_run,
                                                           dry_apply_cache_keys,
                                                           out_cache_optout) != 0) {
                                rws_free(&out);
                                rw_free_staged_envs(staged_envs, bufs->fl.env_count);
                                lsi_session_set_status(session, 500);
                                lsi_session_end_resp(session);
                                final_status = 500;
                                stop = 1;
                                break;
                            }
                            if (appended_for_match) {
                                memcpy(bufs->last_raw_target, target, plen + 1);
                                bufs->last_raw_len = plen;
                                bufs->pi_appended_last = 1;
                            } else {
                                bufs->pi_appended_last = 0;
                            }
                            memcpy(path, commit_path, commit_plen + 1);
                            memcpy(query, bufs->next_query, next_qlen + 1);
                            if (rule_dpi)
                                bufs->dpi_seen = 1;
                            bufs->final_preserve_ok = 0;
                            result = 1;
                            rule_committed = 1;
                        }
                    }
                }
                rws_free(&out);
            }

            rw_free_staged_envs(staged_envs, bufs->fl.env_count);
            if (rule_committed && bufs->fl.last)
                stop = 1;
        }
    }

    live_rw_rc = final_status ? final_status : result;
    if (dry_run && !result && pi_preserved_hit)
        result = 1;

cleanup:
    if (!aborted && !final_status && result == 1 && bufs->pi_appended_last &&
        !bufs->final_preserve_ok) {
        size_t cur_qlen = strlen(query);
        if (dry_run || rw_commit_session_uri_qs(session, bufs, bufs->last_raw_target,
                                                bufs->last_raw_len, query, cur_qlen) == LSI_OK) {
            memcpy(path, bufs->last_raw_target, bufs->last_raw_len + 1);
        }
        bufs->pi_appended_last = 0;
    }
    if (dry_run && sim) {
        int out_rc = aborted ? 0 : (final_status ? final_status : live_rw_rc);
        if (sim->out_rw_rc)
            *sim->out_rw_rc = out_rc;
        if (out_rc == 1) {
            size_t plen_out = strlen(path);
            size_t qlen_out = strlen(query);
            if (sim->out_path) {
                if (plen_out < sim->out_path_cap) {
                    memcpy(sim->out_path, path, plen_out + 1);
                } else if (out_cache_optout) {
                    *out_cache_optout = 1;
                }
            }
            if (sim->out_qs) {
                if (qlen_out < sim->out_qs_cap) {
                    memcpy(sim->out_qs, query, qlen_out + 1);
                } else if (out_cache_optout) {
                    *out_cache_optout = 1;
                }
            }
        }
    }
    if (dry_run && dry_apply_cache_keys) {
        htaccess_req_ctx_t *rctx_post = htaccess_req_ctx_get(session, 0);
        if (rctx_post) {
            rw_snapshot_vary_env(session, &rctx_post->early_vary_had_post,
                                 rctx_post->early_vary_post, sizeof(rctx_post->early_vary_post));
        }
    }
    if (dry_run && bufs->dry_env_overflow && out_cache_optout)
        *out_cache_optout = 1;
    free(bufs->ext_qs);
    free(bufs);
    if (final_status)
        return final_status;
    return result;
}

int rewrite_native_exec(lsi_session_t *session, const htaccess_directive_t *directives,
                        const char *rewrite_base)
{
    return rewrite_exec_impl(session, directives, rewrite_base, 0, 0, NULL, NULL);
}

int rewrite_native_prepare_early_cache(lsi_session_t *session,
                                       const htaccess_directive_t *directives,
                                       const char *rewrite_base)
{
    int optout = 0;
    (void)rewrite_exec_impl(session, directives, rewrite_base, 1, 1, &optout, NULL);
    return optout;
}

int rewrite_native_simulate_early(lsi_session_t *session, const htaccess_directive_t *directives,
                                  const char *rewrite_base, htaccess_rw_early_sim_t *sim)
{
    int optout = 0;
    int apply_keys = sim ? sim->apply_cache_keys : 0;
    (void)rewrite_exec_impl(session, directives, rewrite_base, 1, apply_keys, &optout, sim);
    return optout;
}

int rewrite_native_inspect_cache_optout(lsi_session_t *session,
                                        const htaccess_directive_t *directives,
                                        const char *rewrite_base)
{
    int optout = 0;
    (void)rewrite_exec_impl(session, directives, rewrite_base, 1, 0, &optout, NULL);
    return optout;
}
