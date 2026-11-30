/*
 * apacheconf_parser.c -- Apache httpd.conf parser
 *
 * Reads Apache config files and populates ap_config_t structure.
 * Supports Include/IncludeOptional with glob, <VirtualHost>, <Directory>,
 * <Location>, <IfModule> (transparent), <Macro>/Use, and common directives.
 *
 * Hardened against:
 *   - Nested <VirtualHost> slot corruption / out-of-bounds free
 *   - Multi-line ServerAlias / CR-LF configuration injection
 *   - Recursive Include / Macro expansion DoS bombs (cycle + total budgets)
 *   - Include prefix-boundary bypass and realpath/stat/fopen TOCTOU races
 *   - Overlong lines splitting comments into active directives
 *   - Predictable .tmp state file race and missing st_ctim.tv_sec comparison
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "apacheconf_parser.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- Per-parse runtime state (reentrant, zero global mutable state) ---- */

typedef struct ap_parse_ctx {
    dev_t include_devs[AP_MAX_INCLUDE_DEPTH];
    ino_t include_inos[AP_MAX_INCLUDE_DEPTH];
    int include_depth;
    int total_files;
    int total_lines;
    const char *macro_stack[AP_MAX_INCLUDE_DEPTH];
    int macro_depth;
    int total_macro_expansions;
    char base_dir[PATH_MAX]; /* canonical directory of root config file */
} ap_parse_ctx_t;

/* ---- helpers ---- */

static void safe_free(char **p)
{
    if (p && *p) {
        free(*p);
        *p = NULL;
    }
}

/* Reject embedded CR or LF in single-line directive values. */
static int has_crlf(const char *s)
{
    if (!s)
        return 0;
    for (const char *p = s; *p; p++) {
        if (*p == '\r' || *p == '\n')
            return 1;
    }
    return 0;
}

/* Append text to a dynamic string field separated by `sep` (overflow-checked). */
static void str_append_sep(char **dest, const char *text, char sep)
{
    if (!dest || !text || !text[0])
        return;
    if (!*dest) {
        *dest = strdup(text);
        return;
    }
    size_t old_len = strlen(*dest);
    size_t add_len = strlen(text);
    if (add_len > SIZE_MAX - old_len - 2)
        return;
    char *buf = (char *)realloc(*dest, old_len + 1 + add_len + 1);
    if (!buf)
        return;
    buf[old_len] = sep;
    memcpy(buf + old_len + 1, text, add_len + 1);
    *dest = buf;
}

static void str_append(char **dest, const char *text)
{
    str_append_sep(dest, text, '\n');
}

/* Trim leading/trailing whitespace in-place, return pointer into buf. */
static char *trim(char *buf)
{
    while (*buf && isspace((unsigned char)*buf))
        buf++;
    if (!*buf)
        return buf;
    char *end = buf + strlen(buf) - 1;
    while (end > buf && isspace((unsigned char)*end))
        *end-- = '\0';
    return buf;
}

/* Case-insensitive string comparison. */
static int streqi(const char *a, const char *b)
{
    return strcasecmp(a, b) == 0;
}

/* Extract the first whitespace-delimited word from *p, advance *p past it. */
static char *next_word(char **p)
{
    char *s = *p;
    while (*s && isspace((unsigned char)*s))
        s++;
    if (!*s) {
        *p = s;
        return NULL;
    }
    char *start = s;
    while (*s && !isspace((unsigned char)*s))
        s++;
    if (*s)
        *s++ = '\0';
    *p = s;
    return start;
}

/* Get the rest of the line after the current position, trimmed. */
static char *rest_of_line(char *p)
{
    return trim(p);
}

/* Safe fgets wrapper: detects lines exceeding cap-1 bytes, drains through
 * newline so trailing fragments of long comments never become active directives,
 * and enforces the global line budget.
 * Returns: 1 on line read, 0 on EOF, -1 on line budget exceeded. */
static int ap_fgets_line(FILE *fp, char *buf, size_t cap, ap_parse_ctx_t *pctx, int *was_truncated)
{
    if (was_truncated)
        *was_truncated = 0;
    if (!fgets(buf, (int)cap, fp))
        return 0;

    if (pctx) {
        pctx->total_lines++;
        if (pctx->total_lines > AP_MAX_TOTAL_LINES) {
            fprintf(stderr, "litehttpd-confconv: line budget exceeded (max %d)\n",
                    AP_MAX_TOTAL_LINES);
            return -1;
        }
    }

    size_t len = strlen(buf);
    if (len > 0 && buf[len - 1] != '\n' && !feof(fp)) {
        int peek = fgetc(fp);
        if (peek != EOF) {
            fprintf(stderr, "litehttpd-confconv: warning: line too long (>%zu bytes), skipped\n",
                    cap - 1);
            int ch = peek;
            while (ch != EOF && ch != '\n')
                ch = fgetc(fp);
            if (was_truncated)
                *was_truncated = 1;
        }
    }
    return 1;
}

/* Check whether canonical `path` resides strictly inside canonical `dir`
 * (with path-segment boundary check so /etc/httpd_evil does NOT match /etc/httpd). */
static int path_is_under_dir(const char *path, const char *dir)
{
    if (!path || !dir || !dir[0])
        return 0;
    size_t dlen = strlen(dir);
    while (dlen > 1 && dir[dlen - 1] == '/')
        dlen--;
    if (strncmp(path, dir, dlen) != 0)
        return 0;
    if (dlen == 1 && dir[0] == '/')
        return path[0] == '/';
    return path[dlen] == '\0' || path[dlen] == '/';
}

/* ---- Expires duration parser ---- */

long ap_parse_expires_duration(const char *duration)
{
    if (!duration || !duration[0])
        return 0;

    const char *p = duration;
    if (*p == '"')
        p++;

    if (strncasecmp(p, "access", 6) == 0)
        p += 6;
    else if (strncasecmp(p, "modification", 12) == 0)
        p += 12;
    else if (*p == 'A' || *p == 'M')
        p++;

    while (*p && isspace((unsigned char)*p))
        p++;
    if (strncasecmp(p, "plus", 4) == 0)
        p += 4;
    while (*p && isspace((unsigned char)*p))
        p++;

    long total_seconds = 0;
    while (*p && *p != '"') {
        while (*p && isspace((unsigned char)*p))
            p++;
        if (!*p || *p == '"')
            break;

        errno = 0;
        char *endptr = NULL;
        long num = strtol(p, &endptr, 10);
        if (endptr == p || errno == ERANGE || num < 0)
            return 0;
        p = endptr;

        while (*p && isspace((unsigned char)*p))
            p++;

        long mult = 1;
        int stop_after = 0;
        if (strncasecmp(p, "year", 4) == 0) {
            mult = 365L * 86400L;
            p += 4;
        } else if (strncasecmp(p, "month", 5) == 0) {
            mult = 30L * 86400L;
            p += 5;
        } else if (strncasecmp(p, "week", 4) == 0) {
            mult = 7L * 86400L;
            p += 4;
        } else if (strncasecmp(p, "day", 3) == 0) {
            mult = 86400L;
            p += 3;
        } else if (strncasecmp(p, "hour", 4) == 0) {
            mult = 3600L;
            p += 4;
        } else if (strncasecmp(p, "minute", 6) == 0) {
            mult = 60L;
            p += 6;
        } else if (strncasecmp(p, "second", 6) == 0) {
            mult = 1L;
            p += 6;
        } else {
            mult = 1L;
            stop_after = 1;
        }

        if (num > LONG_MAX / mult)
            return 0;
        long add = num * mult;
        if (add > LONG_MAX - total_seconds)
            return 0;
        total_seconds += add;

        if (stop_after)
            break;
        if (*p == 's' || *p == 'S')
            p++;
    }

    return total_seconds;
}

/* ---- Panel detection ---- */

panel_type_t ap_detect_panel(const char *config_path)
{
    struct stat st;
    if (stat("/usr/local/directadmin", &st) == 0 &&
        stat("/etc/httpd/conf/extra/directadmin-vhosts.conf", &st) == 0 &&
        (!config_path || strncmp(config_path, "/etc/httpd/conf/", 16) == 0))
        return CP_DIRECTADMIN;
    if (stat("/usr/local/interworx", &st) == 0 && stat("/etc/httpd/conf.d/iworx.conf", &st) == 0 &&
        (!config_path || strncmp(config_path, "/etc/httpd/conf/", 16) == 0))
        return CP_INTERWORX;
    if (stat("/usr/local/CyberCP", &st) == 0 &&
        (!config_path || strncmp(config_path, "/usr/local/apache/conf/", 23) == 0 ||
         strncmp(config_path, "/etc/apache2/conf/", 18) == 0))
        return CP_CYBERCP;
    return CP_NONE;
}

/* ---- Hot reload state check ---- */

static int check_changed_internal(const char *config_path, const char *state_file)
{
    if (!config_path || !state_file)
        return -1;

    struct stat st;
    if (stat(config_path, &st) != 0)
        return -1;

    unsigned long cur_ino = (unsigned long)st.st_ino;
    long cur_ctime_sec = (long)st.st_ctim.tv_sec;
    long cur_ctime_nsec = (long)st.st_ctim.tv_nsec;
    long cur_blocks = (long)st.st_blocks;
    long cur_size = (long)st.st_size;

    FILE *sf = fopen(state_file, "r");
    if (sf) {
        unsigned long saved_ino = 0;
        long saved_ctime_sec = 0, saved_ctime_nsec = 0;
        long saved_blocks = 0, saved_size = 0;
        int n = fscanf(sf, "%lu %ld %ld %ld %ld", &saved_ino, &saved_ctime_sec, &saved_ctime_nsec,
                       &saved_blocks, &saved_size);
        fclose(sf);
        if (n == 5 && saved_ino == cur_ino && saved_ctime_sec == cur_ctime_sec &&
            saved_ctime_nsec == cur_ctime_nsec && saved_blocks == cur_blocks &&
            saved_size == cur_size) {
            return 0; /* unchanged */
        }
    }

    return 1; /* changed */
}

int ap_save_config_state(const char *config_path, const char *state_file)
{
    if (!config_path || !state_file)
        return -1;

    struct stat st;
    if (stat(config_path, &st) != 0)
        return -1;

    unsigned long cur_ino = (unsigned long)st.st_ino;
    long cur_ctime_sec = (long)st.st_ctim.tv_sec;
    long cur_ctime_nsec = (long)st.st_ctim.tv_nsec;
    long cur_blocks = (long)st.st_blocks;
    long cur_size = (long)st.st_size;

    /* Atomic write via mkstemp (eliminates predictable .tmp symlink race) */
    char tmp_path[PATH_MAX];
    int tlen = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", state_file);
    if (tlen <= 0 || tlen >= (int)sizeof(tmp_path))
        return -1;

    int fd = mkstemp(tmp_path);
    if (fd < 0)
        return -1;
    (void)fchmod(fd, 0640);

    FILE *sf = fdopen(fd, "w");
    if (!sf) {
        close(fd);
        unlink(tmp_path);
        return -1;
    }
    int wrc = fprintf(sf, "%lu %ld %ld %ld %ld\n", cur_ino, cur_ctime_sec, cur_ctime_nsec,
                      cur_blocks, cur_size);
    if (wrc < 0 || fflush(sf) != 0) {
        fclose(sf);
        unlink(tmp_path);
        return -1;
    }
    if (fsync(fileno(sf)) != 0 && errno != EINVAL && errno != EROFS) {
        fclose(sf);
        unlink(tmp_path);
        return -1;
    }
    if (fclose(sf) != 0) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, state_file) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

int ap_check_config_changed_no_save(const char *config_path, const char *state_file)
{
    return check_changed_internal(config_path, state_file);
}

int ap_check_config_changed(const char *config_path, const char *state_file)
{
    int rc = check_changed_internal(config_path, state_file);
    if (rc == 1) {
        if (ap_save_config_state(config_path, state_file) != 0)
            return -1;
    }
    return rc;
}

/* ---- portmap helper ---- */

int ap_apply_portmap(const char *spec, ap_config_t *config)
{
    if (!spec || !config)
        return -1;
    char buf[512];
    size_t slen = strlen(spec);
    if (slen >= sizeof(buf)) {
        fprintf(stderr, "litehttpd-confconv: portmap spec too long\n");
        return -1;
    }
    memcpy(buf, spec, slen + 1);

    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    while (tok) {
        if (config->port_map_count >= AP_MAX_PORTMAP) {
            fprintf(stderr, "litehttpd-confconv: too many portmap entries (max %d)\n",
                    AP_MAX_PORTMAP);
            return -1;
        }
        int from = 0, to = 0, consumed = 0;
        if (sscanf(tok, "%d:%d%n", &from, &to, &consumed) != 2 || tok[consumed] != '\0' ||
            from <= 0 || from > 65535 || to <= 0 || to > 65535) {
            fprintf(stderr, "litehttpd-confconv: invalid portmap entry '%s'\n", tok);
            return -1;
        }
        config->port_from[config->port_map_count] = from;
        config->port_to[config->port_map_count] = to;
        config->port_map_count++;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    return 0;
}

/* ---- forward declarations ---- */

static int ap_parse_stream(FILE *fp, ap_config_t *config, ap_vhost_t *current_vhost,
                           ap_parse_ctx_t *pctx);
static int ap_process_include(const char *pattern, int is_optional, ap_config_t *config,
                              ap_vhost_t *current_vhost, ap_parse_ctx_t *pctx);
static int ap_parse_line(char *line, ap_config_t *config, ap_vhost_t *current_vhost, FILE *fp,
                         ap_parse_ctx_t *pctx);
static int ap_parse_vhost_block(FILE *fp, const char *addr, ap_config_t *config,
                                ap_parse_ctx_t *pctx);
static int ap_parse_directory_block(FILE *fp, const char *type, const char *path, ap_vhost_t *vhost,
                                    ap_parse_ctx_t *pctx);

/* ---- context helpers ---- */

static void ap_context_init(ap_context_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->allow_browse = -1;
    ctx->follow_symlinks = -1;
    ctx->require_all = -1;
    ctx->order = 0;
}

static void ap_context_free(ap_context_t *ctx)
{
    safe_free(&ctx->type);
    safe_free(&ctx->path);
    safe_free(&ctx->options);
    safe_free(&ctx->allow_override);
    safe_free(&ctx->allow_override_list);
    safe_free(&ctx->dir_index);
    safe_free(&ctx->handler);
    safe_free(&ctx->access_allow);
    safe_free(&ctx->access_deny);
}

/* ---- vhost helpers ---- */

static void ap_vhost_init(ap_vhost_t *vh)
{
    memset(vh, 0, sizeof(*vh));
    vh->ssl_session_tickets = -1;
    vh->ssl_verify_depth = 1;
}

static void ap_vhost_free(ap_vhost_t *vh)
{
    safe_free(&vh->server_name);
    safe_free(&vh->server_aliases);
    safe_free(&vh->server_admin);
    safe_free(&vh->doc_root);
    safe_free(&vh->ssl_cert);
    safe_free(&vh->ssl_key);
    safe_free(&vh->ssl_chain);
    safe_free(&vh->php_handler);
    safe_free(&vh->rewrite_rules);
    safe_free(&vh->extra_headers);
    safe_free(&vh->error_pages);
    safe_free(&vh->redirect_rules);
    safe_free(&vh->allow_override);
    safe_free(&vh->allow_override_list);
    safe_free(&vh->dir_index);
    safe_free(&vh->options);
    safe_free(&vh->aliases);
    safe_free(&vh->php_values);
    safe_free(&vh->php_flags);
    safe_free(&vh->php_admin_values);
    safe_free(&vh->php_admin_flags);
    safe_free(&vh->ssl_protocol);
    safe_free(&vh->ssl_cipher_suite);
    safe_free(&vh->proxy_pass);
    safe_free(&vh->proxy_pass_reverse);
    safe_free(&vh->expires_by_type);
    safe_free(&vh->suexec_user);
    safe_free(&vh->suexec_group);
    safe_free(&vh->env_vars);
    safe_free(&vh->ssl_ca_cert_file);
    safe_free(&vh->ssl_ca_cert_path);
    safe_free(&vh->ssl_ca_rev_file);
    safe_free(&vh->ssl_ocsp_responder);
    for (int i = 0; i < vh->context_count && i < AP_MAX_CONTEXTS; i++)
        ap_context_free(&vh->contexts[i]);
}

/* ---- parse Listen directive ---- */

static void ap_parse_listen(const char *value, ap_config_t *config)
{
    if (config->listen_count >= AP_MAX_LISTEN)
        return;
    long port = 0;
    int ssl = 0;
    const char *colon = strrchr(value, ':');
    const char *port_str = colon ? colon + 1 : value;
    char *endptr = NULL;
    port = strtol(port_str, &endptr, 10);
    if (endptr == port_str || (*endptr && !isspace((unsigned char)*endptr)))
        return;
    if (port <= 0 || port > 65535)
        return;
    if (strcasestr(value, "https"))
        ssl = 1;
    if (port == 443)
        ssl = 1;
    for (int i = 0; i < config->listen_count; i++) {
        if (config->listen_ports[i] == (int)port) {
            if (ssl)
                config->listen_ssl[i] = 1;
            return;
        }
    }
    config->listen_ports[config->listen_count] = (int)port;
    config->listen_ssl[config->listen_count] = ssl;
    config->listen_count++;
}

/* ---- parse Options directive ---- */

static void ap_parse_options(const char *value, ap_context_t *ctx)
{
    if (!ctx)
        return;
    safe_free(&ctx->options);
    ctx->options = strdup(value);
    char buf[AP_MAX_LINE];
    strncpy(buf, value, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    char *tok = strtok_r(buf, " \t", &saveptr);
    while (tok) {
        if (streqi(tok, "Indexes") || streqi(tok, "+Indexes"))
            ctx->allow_browse = 1;
        else if (streqi(tok, "-Indexes"))
            ctx->allow_browse = 0;
        else if (streqi(tok, "FollowSymLinks") || streqi(tok, "+FollowSymLinks"))
            ctx->follow_symlinks = 1;
        else if (streqi(tok, "-FollowSymLinks") || streqi(tok, "-SymLinksIfOwnerMatch"))
            ctx->follow_symlinks = 0;
        else if (streqi(tok, "SymLinksIfOwnerMatch") || streqi(tok, "+SymLinksIfOwnerMatch"))
            ctx->follow_symlinks = 2;
        else if (streqi(tok, "None")) {
            ctx->allow_browse = 0;
            ctx->follow_symlinks = 0;
        } else if (streqi(tok, "All")) {
            ctx->allow_browse = 1;
            ctx->follow_symlinks = 1;
        }
        tok = strtok_r(NULL, " \t", &saveptr);
    }
}

static void ap_parse_options_vhost(const char *value, ap_vhost_t *vh)
{
    safe_free(&vh->options);
    vh->options = strdup(value);
}

/* ---- detect PHP from handler string ---- */

static void ap_detect_php(const char *handler, ap_vhost_t *vh)
{
    if (!handler)
        return;
    if (!strcasestr(handler, "php") && !strcasestr(handler, "x-httpd-php") &&
        !strcasestr(handler, "fcgi") && !strcasestr(handler, "proxy:unix:") &&
        !strcasestr(handler, "proxy:fcgi:"))
        return;

    int major = 0, minor = 0;
    const char *p = handler;
    while (*p) {
        if ((p[0] == 'p' || p[0] == 'P') && (p[1] == 'h' || p[1] == 'H') &&
            (p[2] == 'p' || p[2] == 'P')) {
            const char *v = p + 3;
            if (*v == '-')
                v++;
            if (*v >= '5' && *v <= '9') {
                major = *v - '0';
                v++;
                if (*v == '.')
                    v++;
                if (*v >= '0' && *v <= '9') {
                    minor = *v - '0';
                }
                break;
            }
        }
        p++;
    }

    safe_free(&vh->php_handler);
    if (major > 0) {
        char buf[32];
        snprintf(buf, sizeof(buf), "lsphp%d%d", major, minor);
        vh->php_handler = strdup(buf);
    } else {
        vh->php_handler = strdup(handler);
    }
}

/* ---- parse <VirtualHost addr> block ---- */

static int ap_parse_vhost_block(FILE *fp, const char *addr, ap_config_t *config,
                                ap_parse_ctx_t *pctx)
{
    if (config->vhost_count >= AP_MAX_VHOSTS) {
        fprintf(stderr, "litehttpd-confconv: too many VirtualHosts (max %d)\n", AP_MAX_VHOSTS);
        return -1;
    }
    /* Reserve slot immediately on entry so ap_config_free() always owns it
     * and recursive/nested parses can never collide with this slot. */
    ap_vhost_t *vh = &config->vhosts[config->vhost_count++];
    ap_vhost_init(vh);

    /* Extract port from address like *:80 or 1.2.3.4:443 */
    const char *colon = strrchr(addr, ':');
    if (colon) {
        char *endptr = NULL;
        long port = strtol(colon + 1, &endptr, 10);
        if (endptr != colon + 1 && port > 0 && port <= 65535) {
            vh->listen_port = (int)port;
            vh->listen_ssl = (port == 443) ? 1 : 0;
        }
    }

    char line[AP_MAX_LINE];
    int truncated = 0;
    int frc;
    while ((frc = ap_fgets_line(fp, line, sizeof(line), pctx, &truncated)) > 0) {
        if (truncated)
            continue;
        char *trimmed = trim(line);
        if (!trimmed[0] || trimmed[0] == '#')
            continue;

        /* End of VirtualHost block */
        if (trimmed[0] == '<' && trimmed[1] == '/') {
            char close_tag[64] = {0};
            sscanf(trimmed + 2, "%63[^> \t]", close_tag);
            if (strcasecmp(close_tag, "VirtualHost") == 0)
                return 0;
            if (strcasecmp(close_tag, "IfModule") == 0 || strcasecmp(close_tag, "IfDefine") == 0)
                continue;
            fprintf(stderr,
                    "litehttpd-confconv: warning: expected </VirtualHost>, "
                    "got </%s>\n",
                    close_tag);
            continue;
        }

        /* Nested blocks inside VirtualHost */
        if (trimmed[0] == '<' && trimmed[1] != '/') {
            char tag[64] = {0};
            char path[AP_MAX_LINE] = {0};
            if (sscanf(trimmed, "<%63s %4095[^>]>", tag, path) >= 1) {
                char *gt_tag = strchr(tag, '>');
                if (gt_tag)
                    *gt_tag = '\0';
                char *gt = strchr(path, '>');
                if (gt)
                    *gt = '\0';
                char *p = trim(path);
                size_t plen = strlen(p);
                if (plen >= 2 && p[0] == '"' && p[plen - 1] == '"') {
                    p[plen - 1] = '\0';
                    p++;
                }

                if (strcasecmp(tag, "VirtualHost") == 0) {
                    fprintf(stderr,
                            "litehttpd-confconv: error: nested <VirtualHost> is not allowed\n");
                    return -1;
                }
                if (strcasecmp(tag, "Directory") == 0 || strcasecmp(tag, "Location") == 0 ||
                    strcasecmp(tag, "LocationMatch") == 0) {
                    if (ap_parse_directory_block(fp, tag, p, vh, pctx) < 0)
                        return -1;
                    continue;
                }
                if (strcasecmp(tag, "IfModule") == 0 || strcasecmp(tag, "IfDefine") == 0) {
                    continue;
                }
                if (strcasecmp(tag, "Files") == 0 || strcasecmp(tag, "FilesMatch") == 0) {
                    int skip_trunc = 0;
                    while ((frc = ap_fgets_line(fp, line, sizeof(line), pctx, &skip_trunc)) > 0) {
                        if (skip_trunc)
                            continue;
                        trimmed = trim(line);
                        if (trimmed[0] == '<' && trimmed[1] == '/' && strcasestr(trimmed, "Files"))
                            break;
                    }
                    if (frc < 0)
                        return -1;
                    continue;
                }
            }
            continue;
        }

        if (ap_parse_line(trimmed, config, vh, fp, pctx) < 0)
            return -1;
    }

    return (frc < 0) ? -1 : 0;
}

/* ---- parse <Directory>/<Location> block ---- */

static int ap_parse_directory_block(FILE *fp, const char *type, const char *path, ap_vhost_t *vhost,
                                    ap_parse_ctx_t *pctx)
{
    if (!vhost || vhost->context_count >= AP_MAX_CONTEXTS)
        return -1;
    ap_context_t *ctx = &vhost->contexts[vhost->context_count++];
    ap_context_init(ctx);
    ctx->type = strdup(type);
    ctx->path = strdup(path);

    char line[AP_MAX_LINE];
    int truncated = 0;
    int frc;
    while ((frc = ap_fgets_line(fp, line, sizeof(line), pctx, &truncated)) > 0) {
        if (truncated)
            continue;
        char *trimmed = trim(line);
        if (!trimmed[0] || trimmed[0] == '#')
            continue;

        /* End of block */
        if (trimmed[0] == '<' && trimmed[1] == '/') {
            char close_tag[64] = {0};
            sscanf(trimmed + 2, "%63[^> \t]", close_tag);
            if (strcasecmp(close_tag, type) == 0)
                return 0;
            if (strcasecmp(close_tag, "IfModule") == 0 || strcasecmp(close_tag, "IfDefine") == 0)
                continue;
            fprintf(stderr, "litehttpd-confconv: warning: expected </%s>, got </%s>\n", type,
                    close_tag);
            continue;
        }

        /* Nested blocks inside Directory/Location */
        if (trimmed[0] == '<') {
            char tag[64] = {0};
            sscanf(trimmed, "<%63s", tag);
            char *gt = strchr(tag, '>');
            if (gt)
                *gt = '\0';
            if (strcasecmp(tag, "IfModule") == 0 || strcasecmp(tag, "IfDefine") == 0)
                continue;
            if (trimmed[1] == '/')
                continue;
            int skip_trunc = 0;
            while ((frc = ap_fgets_line(fp, line, sizeof(line), pctx, &skip_trunc)) > 0) {
                if (skip_trunc)
                    continue;
                char *t = trim(line);
                if (t[0] == '<' && t[1] == '/')
                    break;
            }
            if (frc < 0)
                return -1;
            continue;
        }

        char *p = trimmed;
        char *directive = next_word(&p);
        if (!directive)
            continue;
        char *value = rest_of_line(p);
        if (has_crlf(value))
            return -1;

        if (streqi(directive, "Options")) {
            ap_parse_options(value, ctx);
        } else if (streqi(directive, "AllowOverride")) {
            safe_free(&ctx->allow_override);
            ctx->allow_override = strdup(value);
        } else if (streqi(directive, "AllowOverrideList")) {
            safe_free(&ctx->allow_override_list);
            ctx->allow_override_list = strdup(value);
        } else if (streqi(directive, "DirectoryIndex")) {
            safe_free(&ctx->dir_index);
            ctx->dir_index = strdup(value);
        } else if (streqi(directive, "SetHandler")) {
            safe_free(&ctx->handler);
            ctx->handler = strdup(value);
            ap_detect_php(value, vhost);
        } else if (streqi(directive, "AddHandler")) {
            ap_detect_php(value, vhost);
        } else if (streqi(directive, "FcgidWrapper")) {
            ap_detect_php(value, vhost);
        } else if (streqi(directive, "Allow")) {
            if (strncasecmp(value, "from ", 5) == 0) {
                safe_free(&ctx->access_allow);
                ctx->access_allow = strdup(value + 5);
            }
        } else if (streqi(directive, "Deny")) {
            if (strncasecmp(value, "from ", 5) == 0) {
                safe_free(&ctx->access_deny);
                ctx->access_deny = strdup(value + 5);
            }
        } else if (streqi(directive, "Order")) {
            ctx->order = strcasestr(value, "deny,allow") ? 1 : 0;
        } else if (streqi(directive, "Require")) {
            if (strcasestr(value, "all granted"))
                ctx->require_all = 1;
            else if (strcasestr(value, "all denied"))
                ctx->require_all = 0;
        } else if (streqi(directive, "RewriteEngine")) {
            if (strcasestr(value, "on"))
                vhost->rewrite_enabled = 1;
        } else if (streqi(directive, "RewriteCond") || streqi(directive, "RewriteRule")) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "%s %s", directive, value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&vhost->rewrite_rules, buf);
        } else if (streqi(directive, "RewriteBase")) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "RewriteBase %s", value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&vhost->rewrite_rules, buf);
        } else if (streqi(directive, "Header") || streqi(directive, "RequestHeader")) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "%s %s", directive, value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&vhost->extra_headers, buf);
        } else if (streqi(directive, "ErrorDocument")) {
            str_append(&vhost->error_pages, value);
        }
    }

    return (frc < 0) ? -1 : 0;
}

/* ---- Include/IncludeOptional with glob + cycle/TOCTOU/budget guards ---- */

static int ap_process_include(const char *pattern, int is_optional, ap_config_t *config,
                              ap_vhost_t *current_vhost, ap_parse_ctx_t *pctx)
{
    if (pctx->include_depth >= AP_MAX_INCLUDE_DEPTH) {
        fprintf(stderr, "litehttpd-confconv: include depth limit reached (%d)\n",
                AP_MAX_INCLUDE_DEPTH);
        return -1;
    }

    glob_t g;
    memset(&g, 0, sizeof(g));
    int flags = GLOB_NOSORT;
    if (is_optional)
        flags |= GLOB_NOCHECK;
    int rc = glob(pattern, flags, NULL, &g);
    if (rc != 0) {
        globfree(&g);
        if (is_optional)
            return 0;
        fprintf(stderr, "litehttpd-confconv: Include glob failed for %s\n", pattern);
        return -1;
    }

    if (!is_optional && g.gl_pathc == 0) {
        globfree(&g);
        fprintf(stderr, "litehttpd-confconv: Include matched no files: %s\n", pattern);
        return -1;
    }

    /* Pre-resolve canonical containment root (ServerRoot, or fallback to root
     * config file's directory so containment NEVER disables when ServerRoot is omitted). */
    char canon_server_root[PATH_MAX];
    int has_canon_sr = 0;
    const char *root_basis = (config->server_root && config->server_root[0])
                                 ? config->server_root
                                 : (pctx->base_dir[0] ? pctx->base_dir : NULL);
    if (root_basis) {
        if (realpath(root_basis, canon_server_root) != NULL) {
            has_canon_sr = 1;
        } else {
            strncpy(canon_server_root, root_basis, sizeof(canon_server_root) - 1);
            canon_server_root[sizeof(canon_server_root) - 1] = '\0';
            has_canon_sr = 1;
        }
    }

    char resolved_pat_dir[PATH_MAX];
    int has_pat_dir = 0;
    {
        char pat_dir[PATH_MAX];
        strncpy(pat_dir, pattern, sizeof(pat_dir) - 1);
        pat_dir[sizeof(pat_dir) - 1] = '\0';
        char *slash = strrchr(pat_dir, '/');
        if (slash) {
            if (slash == pat_dir)
                pat_dir[1] = '\0';
            else
                *slash = '\0';
            if (realpath(pat_dir, resolved_pat_dir) != NULL)
                has_pat_dir = 1;
        }
    }

    int parse_rc = 0;
    for (size_t i = 0; i < g.gl_pathc; i++) {
        if (pctx->total_files >= AP_MAX_TOTAL_FILES) {
            fprintf(stderr, "litehttpd-confconv: total Include file budget exceeded (max %d)\n",
                    AP_MAX_TOTAL_FILES);
            parse_rc = -1;
            break;
        }

        if (strstr(g.gl_pathv[i], "..")) {
            fprintf(stderr, "litehttpd-confconv: rejecting path with '..': %s\n", g.gl_pathv[i]);
            continue;
        }

        char resolved[PATH_MAX];
        if (realpath(g.gl_pathv[i], resolved) == NULL) {
            if (!is_optional)
                fprintf(stderr, "litehttpd-confconv: cannot resolve: %s\n", g.gl_pathv[i]);
            continue;
        }

        if (has_canon_sr) {
            int under_sr = path_is_under_dir(resolved, canon_server_root);
            int under_pat = has_pat_dir && path_is_under_dir(resolved, resolved_pat_dir);
            if (!under_sr && !under_pat) {
                fprintf(stderr, "litehttpd-confconv: Include path outside server root: %s\n",
                        resolved);
                continue;
            }
        }

        /* Open resolved canonical path with O_NOFOLLOW + fstat to close TOCTOU */
        int fd = open(resolved, O_RDONLY | O_NOFOLLOW);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        if (st.st_size > AP_MAX_FILE_SIZE) {
            fprintf(stderr, "litehttpd-confconv: file too large: %s (%ld bytes)\n", resolved,
                    (long)st.st_size);
            close(fd);
            continue;
        }

        /* Cycle detection on active (dev, ino) stack */
        int is_cycle = 0;
        for (int k = 0; k < pctx->include_depth; k++) {
            if (pctx->include_devs[k] == st.st_dev && pctx->include_inos[k] == st.st_ino) {
                is_cycle = 1;
                break;
            }
        }
        if (is_cycle) {
            fprintf(stderr, "litehttpd-confconv: recursive Include cycle detected: %s\n", resolved);
            close(fd);
            parse_rc = -1;
            break;
        }

        FILE *fp = fdopen(fd, "r");
        if (!fp) {
            close(fd);
            continue;
        }

        pctx->include_devs[pctx->include_depth] = st.st_dev;
        pctx->include_inos[pctx->include_depth] = st.st_ino;
        pctx->include_depth++;
        pctx->total_files++;

        int sub_rc = ap_parse_stream(fp, config, current_vhost, pctx);
        fclose(fp);
        pctx->include_depth--;

        if (sub_rc < 0) {
            parse_rc = -1;
            break;
        }
    }

    globfree(&g);
    return parse_rc;
}

/* ---- main line dispatcher ---- */

static int ap_parse_line(char *line, ap_config_t *config, ap_vhost_t *current_vhost, FILE *fp,
                         ap_parse_ctx_t *pctx)
{
    if (has_crlf(line))
        return -1;

    /* ---- Block openers ---- */
    if (line[0] == '<' && line[1] != '/') {
        char tag[64] = {0};
        char args[AP_MAX_LINE] = {0};
        if (sscanf(line, "<%63s %4095[^>]>", tag, args) >= 1) {
            char *gt = strchr(tag, '>');
            if (gt)
                *gt = '\0';
            char *a = trim(args);

            if (strcasecmp(tag, "VirtualHost") == 0) {
                if (current_vhost != NULL) {
                    fprintf(stderr,
                            "litehttpd-confconv: error: nested <VirtualHost> is not allowed\n");
                    return -1;
                }
                return ap_parse_vhost_block(fp, a, config, pctx);
            }
            if (strcasecmp(tag, "Directory") == 0 || strcasecmp(tag, "Location") == 0 ||
                strcasecmp(tag, "LocationMatch") == 0) {
                size_t alen = strlen(a);
                if (alen >= 2 && a[0] == '"' && a[alen - 1] == '"') {
                    a[alen - 1] = '\0';
                    a++;
                }
                if (current_vhost) {
                    return ap_parse_directory_block(fp, tag, a, current_vhost, pctx);
                }
                /* Global Directory/Location block: skip safely with long-line drain */
                char skip_buf[AP_MAX_LINE];
                int skip_trunc = 0;
                int frc;
                while ((frc = ap_fgets_line(fp, skip_buf, sizeof(skip_buf), pctx, &skip_trunc)) >
                       0) {
                    if (skip_trunc)
                        continue;
                    char *t = trim(skip_buf);
                    if (t[0] == '<' && t[1] == '/')
                        break;
                }
                return (frc < 0) ? -1 : 0;
            }
            if (strcasecmp(tag, "IfModule") == 0 || strcasecmp(tag, "IfDefine") == 0) {
                return 0;
            }
            if (strcasecmp(tag, "Macro") == 0) {
                if (config->macro_count >= AP_MAX_MACROS) {
                    fprintf(stderr, "litehttpd-confconv: too many macros (max %d)\n",
                            AP_MAX_MACROS);
                    char skip_buf[AP_MAX_LINE];
                    int skip_trunc = 0;
                    int frc;
                    while ((frc = ap_fgets_line(fp, skip_buf, sizeof(skip_buf), pctx,
                                                &skip_trunc)) > 0) {
                        if (skip_trunc)
                            continue;
                        char *t = trim(skip_buf);
                        if (t[0] == '<' && t[1] == '/' && strcasestr(t, "Macro"))
                            break;
                    }
                    return (frc < 0) ? -1 : 0;
                }
                ap_macro_t *macro = &config->macros[config->macro_count];
                memset(macro, 0, sizeof(*macro));
                char *ap = a;
                char *mname = next_word(&ap);
                if (mname)
                    macro->name = strdup(mname);
                char *param;
                while ((param = next_word(&ap)) != NULL &&
                       macro->param_count < AP_MAX_MACRO_PARAMS) {
                    if (param[0] == '$' || param[0] == '@')
                        macro->params[macro->param_count++] = strdup(param);
                }
                macro->body = (char *)malloc(AP_MAX_MACRO_BODY);
                if (!macro->body) {
                    safe_free(&macro->name);
                    for (int j = 0; j < macro->param_count; j++)
                        safe_free(&macro->params[j]);
                    macro->param_count = 0;
                    return -1;
                }
                macro->body[0] = '\0';
                macro->body_len = 0;
                char mline[AP_MAX_LINE];
                int mtrunc = 0;
                int frc;
                while ((frc = ap_fgets_line(fp, mline, sizeof(mline), pctx, &mtrunc)) > 0) {
                    if (mtrunc)
                        continue;
                    char *mt = trim(mline);
                    if (mt[0] == '<' && mt[1] == '/' && strcasestr(mt, "Macro"))
                        break;
                    int len = (int)strlen(mt);
                    if (macro->body_len + len + 2 < AP_MAX_MACRO_BODY) {
                        if (macro->body_len > 0)
                            macro->body[macro->body_len++] = '\n';
                        memcpy(macro->body + macro->body_len, mt, (size_t)len);
                        macro->body_len += len;
                        macro->body[macro->body_len] = '\0';
                    }
                }
                config->macro_count++;
                return (frc < 0) ? -1 : 0;
            }
            /* Unknown block: skip safely */
            char skip_buf[AP_MAX_LINE];
            int skip_trunc = 0;
            int frc;
            while ((frc = ap_fgets_line(fp, skip_buf, sizeof(skip_buf), pctx, &skip_trunc)) > 0) {
                if (skip_trunc)
                    continue;
                char *t = trim(skip_buf);
                if (t[0] == '<' && t[1] == '/')
                    break;
            }
            return (frc < 0) ? -1 : 0;
        }
        return 0;
    }

    if (line[0] == '<' && line[1] == '/')
        return 0;

    char *p = line;
    char *directive = next_word(&p);
    if (!directive)
        return 0;
    char *value = rest_of_line(p);
    if (has_crlf(value))
        return -1;

    /* ---- Global & VHost directives ---- */

    if (streqi(directive, "ServerName")) {
        if (current_vhost) {
            safe_free(&current_vhost->server_name);
            current_vhost->server_name = strdup(value);
        } else {
            safe_free(&config->server_name);
            config->server_name = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "ServerAlias")) {
        if (current_vhost) {
            /* Space-separated (NEVER newline-separated: prevents OLS config injection) */
            str_append_sep(&current_vhost->server_aliases, value, ' ');
        }
        return 0;
    }

    if (streqi(directive, "ServerAdmin")) {
        if (current_vhost) {
            safe_free(&current_vhost->server_admin);
            current_vhost->server_admin = strdup(value);
        } else {
            safe_free(&config->server_admin);
            config->server_admin = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "DocumentRoot")) {
        size_t vlen = strlen(value);
        if (vlen >= 2 && value[0] == '"' && value[vlen - 1] == '"') {
            value[vlen - 1] = '\0';
            value++;
        }
        if (current_vhost) {
            safe_free(&current_vhost->doc_root);
            current_vhost->doc_root = strdup(value);
        } else {
            safe_free(&config->doc_root);
            config->doc_root = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "Listen")) {
        ap_parse_listen(value, config);
        return 0;
    }

    if (streqi(directive, "ServerRoot")) {
        size_t vlen = strlen(value);
        if (vlen >= 2 && value[0] == '"' && value[vlen - 1] == '"') {
            value[vlen - 1] = '\0';
            value++;
        }
        safe_free(&config->server_root);
        config->server_root = strdup(value);
        return 0;
    }

    if (streqi(directive, "User")) {
        safe_free(&config->user);
        config->user = strdup(value);
        return 0;
    }

    if (streqi(directive, "Group")) {
        safe_free(&config->group);
        config->group = strdup(value);
        return 0;
    }

    /* ---- SSL ---- */

    if (streqi(directive, "SSLEngine")) {
        if (current_vhost)
            current_vhost->listen_ssl = strcasestr(value, "on") ? 1 : 0;
        return 0;
    }

    if (streqi(directive, "SSLCertificateFile")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_cert);
            current_vhost->ssl_cert = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "SSLCertificateKeyFile")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_key);
            current_vhost->ssl_key = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "SSLCertificateChainFile")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_chain);
            current_vhost->ssl_chain = strdup(value);
        }
        return 0;
    }

    /* ---- Rewrite ---- */

    if (streqi(directive, "RewriteEngine")) {
        if (current_vhost)
            current_vhost->rewrite_enabled = strcasestr(value, "on") ? 1 : 0;
        return 0;
    }

    if (streqi(directive, "RewriteCond") || streqi(directive, "RewriteRule")) {
        if (current_vhost) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "%s %s", directive, value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&current_vhost->rewrite_rules, buf);
        }
        return 0;
    }

    if (streqi(directive, "RewriteBase")) {
        if (current_vhost) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "RewriteBase %s", value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&current_vhost->rewrite_rules, buf);
        }
        return 0;
    }

    if (streqi(directive, "DirectoryIndex")) {
        if (current_vhost) {
            safe_free(&current_vhost->dir_index);
            current_vhost->dir_index = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "Options")) {
        if (current_vhost)
            ap_parse_options_vhost(value, current_vhost);
        return 0;
    }

    if (streqi(directive, "AllowOverride")) {
        if (current_vhost) {
            safe_free(&current_vhost->allow_override);
            current_vhost->allow_override = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "AllowOverrideList")) {
        if (current_vhost) {
            safe_free(&current_vhost->allow_override_list);
            current_vhost->allow_override_list = strdup(value);
        }
        return 0;
    }

    if (streqi(directive, "SetHandler") || streqi(directive, "AddHandler") ||
        streqi(directive, "FcgidWrapper")) {
        if (current_vhost)
            ap_detect_php(value, current_vhost);
        return 0;
    }

    if (streqi(directive, "Header") || streqi(directive, "RequestHeader")) {
        if (current_vhost) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "%s %s", directive, value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&current_vhost->extra_headers, buf);
        }
        return 0;
    }

    if (streqi(directive, "ErrorDocument")) {
        if (current_vhost)
            str_append(&current_vhost->error_pages, value);
        return 0;
    }

    if (streqi(directive, "Redirect") || streqi(directive, "RedirectMatch") ||
        streqi(directive, "RedirectPermanent") || streqi(directive, "RedirectTemp")) {
        if (current_vhost) {
            char buf[AP_MAX_LINE];
            int n = snprintf(buf, sizeof(buf), "%s %s", directive, value);
            if (n > 0 && n < (int)sizeof(buf))
                str_append(&current_vhost->redirect_rules, buf);
        }
        return 0;
    }

    if (streqi(directive, "SetEnv")) {
        if (current_vhost)
            str_append(&current_vhost->env_vars, value);
        return 0;
    }

    if (streqi(directive, "SetEnvIf") || streqi(directive, "BrowserMatch")) {
        return 0;
    }

    if (streqi(directive, "php_value")) {
        if (current_vhost)
            str_append(&current_vhost->php_values, value);
        return 0;
    }
    if (streqi(directive, "php_flag")) {
        if (current_vhost)
            str_append(&current_vhost->php_flags, value);
        return 0;
    }
    if (streqi(directive, "php_admin_value")) {
        if (current_vhost)
            str_append(&current_vhost->php_admin_values, value);
        return 0;
    }
    if (streqi(directive, "php_admin_flag")) {
        if (current_vhost)
            str_append(&current_vhost->php_admin_flags, value);
        return 0;
    }

    if (streqi(directive, "SSLProtocol")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_protocol);
            current_vhost->ssl_protocol = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLCipherSuite")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_cipher_suite);
            current_vhost->ssl_cipher_suite = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLUseStapling")) {
        if (current_vhost)
            current_vhost->ssl_stapling = strcasestr(value, "on") ? 1 : 0;
        return 0;
    }
    if (streqi(directive, "SSLStaplingCache")) {
        if (current_vhost && !current_vhost->ssl_stapling)
            current_vhost->ssl_stapling = 1;
        return 0;
    }
    if (streqi(directive, "SSLCACertificateFile")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_ca_cert_file);
            current_vhost->ssl_ca_cert_file = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLCACertificatePath")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_ca_cert_path);
            current_vhost->ssl_ca_cert_path = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLCARevocationFile")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_ca_rev_file);
            current_vhost->ssl_ca_rev_file = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLOCSPDefaultResponder")) {
        if (current_vhost) {
            safe_free(&current_vhost->ssl_ocsp_responder);
            current_vhost->ssl_ocsp_responder = strdup(value);
        }
        return 0;
    }
    if (streqi(directive, "SSLVerifyClient")) {
        if (current_vhost) {
            if (streqi(value, "require"))
                current_vhost->ssl_verify_client = 2;
            else if (streqi(value, "optional") || streqi(value, "optional_no_ca"))
                current_vhost->ssl_verify_client = 1;
            else
                current_vhost->ssl_verify_client = 0;
        }
        return 0;
    }
    if (streqi(directive, "SSLVerifyDepth")) {
        if (current_vhost) {
            char *endp = NULL;
            long v = strtol(value, &endp, 10);
            if (endp != value && v >= 0 && v <= 255)
                current_vhost->ssl_verify_depth = (int)v;
        }
        return 0;
    }
    if (streqi(directive, "SSLSessionTickets")) {
        if (current_vhost)
            current_vhost->ssl_session_tickets = strcasestr(value, "on") ? 1 : 0;
        return 0;
    }

    if (streqi(directive, "ProxyPass")) {
        if (current_vhost) {
            const char *s = value;
            while (*s && isspace((unsigned char)*s))
                s++;
            while (*s && !isspace((unsigned char)*s))
                s++;
            while (*s && isspace((unsigned char)*s))
                s++;
            const char *backend = s;
            if (backend && *backend) {
                if (strncmp(backend, "http://", 7) != 0 && strncmp(backend, "https://", 8) != 0 &&
                    strncmp(backend, "ws://", 5) != 0 && strncmp(backend, "wss://", 6) != 0 &&
                    strncmp(backend, "unix:", 5) != 0 && strncmp(backend, "ajp://", 6) != 0) {
                    fprintf(stderr, "litehttpd-confconv: warning: ProxyPass backend has "
                                    "unrecognized scheme, skipping\n");
                    return 0;
                }
            }
            str_append(&current_vhost->proxy_pass, value);
        }
        return 0;
    }

    if (streqi(directive, "ProxyPassReverse")) {
        if (current_vhost)
            str_append(&current_vhost->proxy_pass_reverse, value);
        return 0;
    }

    if (streqi(directive, "ExpiresActive")) {
        if (current_vhost)
            current_vhost->expires_active = strcasestr(value, "on") ? 1 : 0;
        return 0;
    }

    if (streqi(directive, "ExpiresByType")) {
        if (current_vhost) {
            char *p2 = value;
            char *mime_type = next_word(&p2);
            if (mime_type) {
                char *dur = rest_of_line(p2);
                const char *dp = dur;
                if (*dp == '"')
                    dp++;
                while (*dp && isspace((unsigned char)*dp))
                    dp++;
                char mode = 'A';
                if (strncasecmp(dp, "modification", 12) == 0 || *dp == 'M')
                    mode = 'M';
                long secs = ap_parse_expires_duration(dur);
                if (secs > 0) {
                    char entry[256];
                    int n = snprintf(entry, sizeof(entry), "%s=%c%ld", mime_type, mode, secs);
                    if (n > 0 && n < (int)sizeof(entry))
                        str_append(&current_vhost->expires_by_type, entry);
                }
            }
        }
        return 0;
    }

    if (streqi(directive, "SuexecUserGroup")) {
        if (current_vhost) {
            char *p2 = value;
            char *user = next_word(&p2);
            char *group = next_word(&p2);
            if (user) {
                safe_free(&current_vhost->suexec_user);
                current_vhost->suexec_user = strdup(user);
            }
            if (group) {
                safe_free(&current_vhost->suexec_group);
                current_vhost->suexec_group = strdup(group);
            }
        }
        return 0;
    }

    if (streqi(directive, "SecRuleEngine")) {
        if (current_vhost) {
            if (strcasestr(value, "detectiononly"))
                current_vhost->modsecurity_enabled = 2;
            else if (strcasestr(value, "on"))
                current_vhost->modsecurity_enabled = 1;
            else
                current_vhost->modsecurity_enabled = 0;
        }
        return 0;
    }

    if (streqi(directive, "LimitRequestBody")) {
        if (current_vhost) {
            char *endptr = NULL;
            long val = strtol(value, &endptr, 10);
            if (endptr != value && val >= 0)
                current_vhost->req_body_limit = val;
        }
        return 0;
    }

    if (streqi(directive, "Alias")) {
        if (current_vhost)
            str_append(&current_vhost->aliases, value);
        return 0;
    }

    if (streqi(directive, "Include") || streqi(directive, "IncludeOptional")) {
        int is_optional = streqi(directive, "IncludeOptional");
        size_t vlen = strlen(value);
        if (vlen >= 2 && value[0] == '"' && value[vlen - 1] == '"') {
            value[vlen - 1] = '\0';
            value++;
        }
        char resolved[AP_MAX_LINE];
        const char *rel_base = (config->server_root && config->server_root[0])
                                   ? config->server_root
                                   : (pctx->base_dir[0] ? pctx->base_dir : NULL);
        if (value[0] != '/') {
            if (!rel_base) {
                fprintf(stderr, "litehttpd-confconv: relative Include without ServerRoot: %s\n",
                        value);
                return is_optional ? 0 : -1;
            }
            int n = snprintf(resolved, sizeof(resolved), "%s/%s", rel_base, value);
            if (n <= 0 || n >= (int)sizeof(resolved))
                return -1;
        } else {
            strncpy(resolved, value, sizeof(resolved) - 1);
            resolved[sizeof(resolved) - 1] = '\0';
        }
        return ap_process_include(resolved, is_optional, config, current_vhost, pctx);
    }

    /* ---- Use (macro expansion with cycle + total expansion budget) ---- */

    if (streqi(directive, "Use")) {
        if (pctx->macro_depth >= AP_MAX_INCLUDE_DEPTH) {
            fprintf(stderr,
                    "litehttpd-confconv: macro expansion depth limit "
                    "reached (%d)\n",
                    AP_MAX_INCLUDE_DEPTH);
            return -1;
        }
        if (pctx->total_macro_expansions >= AP_MAX_MACRO_EXPANSIONS) {
            fprintf(stderr,
                    "litehttpd-confconv: macro expansion budget exceeded "
                    "(max %d)\n",
                    AP_MAX_MACRO_EXPANSIONS);
            return -1;
        }
        char *p2 = value;
        char *mname = next_word(&p2);
        if (!mname)
            return 0;

        /* Immediate recursive cycle check on active macro call stack */
        for (int k = 0; k < pctx->macro_depth; k++) {
            if (pctx->macro_stack[k] && strcasecmp(pctx->macro_stack[k], mname) == 0) {
                fprintf(stderr, "litehttpd-confconv: recursive macro call detected: '%s'\n", mname);
                return -1;
            }
        }

        ap_macro_t *macro = NULL;
        for (int i = 0; i < config->macro_count; i++) {
            if (config->macros[i].name && strcasecmp(config->macros[i].name, mname) == 0) {
                macro = &config->macros[i];
                break;
            }
        }
        if (!macro) {
            fprintf(stderr, "litehttpd-confconv: warning: unknown macro '%s'\n", mname);
            return 0;
        }

        char *args[AP_MAX_MACRO_PARAMS];
        int argc = 0;
        {
            char *ap = p2;
            while (*ap && argc < AP_MAX_MACRO_PARAMS) {
                while (*ap && isspace((unsigned char)*ap))
                    ap++;
                if (!*ap)
                    break;
                char *arg_start;
                if (*ap == '"' || *ap == '\'') {
                    char quote = *ap++;
                    arg_start = ap;
                    while (*ap && *ap != quote) {
                        if (*ap == '\\' && ap[1])
                            ap++;
                        ap++;
                    }
                    if (*ap == quote)
                        *ap++ = '\0';
                } else {
                    arg_start = ap;
                    while (*ap && !isspace((unsigned char)*ap))
                        ap++;
                    if (*ap)
                        *ap++ = '\0';
                }
                args[argc++] = arg_start;
            }
        }

        char *expanded = (char *)malloc(AP_MAX_MACRO_BODY);
        if (!expanded)
            return -1;
        const char *src = macro->body ? macro->body : "";
        int elen = 0;
        while (*src && elen < AP_MAX_MACRO_BODY - 1) {
            if (*src == '$' || *src == '@') {
                int matched = 0;
                for (int i = 0; i < macro->param_count; i++) {
                    int plen = (int)strlen(macro->params[i]);
                    if (strncmp(src, macro->params[i], (size_t)plen) == 0 &&
                        (src[plen] == '\0' || src[plen] == '\n' ||
                         isspace((unsigned char)src[plen]) || src[plen] == '/' ||
                         src[plen] == '"' || src[plen] == '>' || src[plen] == ')' ||
                         src[plen] == ',' || src[plen] == ';' || src[plen] == '=')) {
                        const char *replacement = (i < argc) ? args[i] : "";
                        int alen = (int)strlen(replacement);
                        if (elen + alen >= AP_MAX_MACRO_BODY - 1) {
                            fprintf(
                                stderr,
                                "litehttpd-confconv: macro '%s' expansion exceeds max body size\n",
                                mname);
                            free(expanded);
                            return -1;
                        }
                        memcpy(expanded + elen, replacement, (size_t)alen);
                        elen += alen;
                        src += plen;
                        matched = 1;
                        break;
                    }
                }
                if (!matched)
                    expanded[elen++] = *src++;
            } else {
                expanded[elen++] = *src++;
            }
        }
        expanded[elen] = '\0';

        pctx->macro_stack[pctx->macro_depth++] = macro->name;
        pctx->total_macro_expansions++;

        int mrc = 0;
        if (elen > 0) {
            FILE *mem_fp = fmemopen(expanded, (size_t)elen, "r");
            if (mem_fp) {
                mrc = ap_parse_stream(mem_fp, config, current_vhost, pctx);
                fclose(mem_fp);
            } else {
                FILE *tmp_fp = tmpfile();
                if (tmp_fp) {
                    if (fwrite(expanded, 1, (size_t)elen, tmp_fp) == (size_t)elen) {
                        rewind(tmp_fp);
                        mrc = ap_parse_stream(tmp_fp, config, current_vhost, pctx);
                    } else {
                        mrc = -1;
                    }
                    fclose(tmp_fp);
                } else {
                    mrc = -1;
                }
            }
        }

        pctx->macro_depth--;
        free(expanded);
        return mrc;
    }

    if (directive[0] == '<' || streqi(directive, "</IfModule>") || streqi(directive, "</IfDefine>"))
        return 0;

    return 0;
}

/* ---- stream parser ---- */

static int ap_parse_stream(FILE *fp, ap_config_t *config, ap_vhost_t *current_vhost,
                           ap_parse_ctx_t *pctx)
{
    char line[AP_MAX_LINE];
    int error_count = 0;
    int truncated = 0;
    int frc;
    while ((frc = ap_fgets_line(fp, line, sizeof(line), pctx, &truncated)) > 0) {
        if (truncated)
            continue;

        char *trimmed = trim(line);
        if (!trimmed[0] || trimmed[0] == '#')
            continue;
        if (trimmed[0] == '<' && trimmed[1] == '/')
            continue;

        int rc = ap_parse_line(trimmed, config, current_vhost, fp, pctx);
        if (rc < 0) {
            error_count++;
            if (error_count > 100) {
                fprintf(stderr, "litehttpd-confconv: too many parse errors, aborting\n");
                return -1;
            }
        }
    }
    return (frc < 0 || error_count > 0) ? -1 : 0;
}

/* ---- public API ---- */

int ap_parse_config(const char *path, ap_config_t *config)
{
    if (!path || !config)
        return -1;
    memset(config, 0, sizeof(*config));

    config->panel_type = ap_detect_panel(path);

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "litehttpd-confconv: cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "litehttpd-confconv: not a regular file: %s\n", path);
        close(fd);
        return -1;
    }
    if (st.st_size > AP_MAX_FILE_SIZE) {
        fprintf(stderr, "litehttpd-confconv: file too large: %s (%ld bytes)\n", path,
                (long)st.st_size);
        close(fd);
        return -1;
    }

    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }

    ap_parse_ctx_t pctx;
    memset(&pctx, 0, sizeof(pctx));
    pctx.include_devs[0] = st.st_dev;
    pctx.include_inos[0] = st.st_ino;
    pctx.include_depth = 1;
    pctx.total_files = 1;
    {
        char canon_cfg[PATH_MAX];
        if (realpath(path, canon_cfg) != NULL) {
            char *sl = strrchr(canon_cfg, '/');
            if (sl) {
                if (sl == canon_cfg)
                    canon_cfg[1] = '\0';
                else
                    *sl = '\0';
                strncpy(pctx.base_dir, canon_cfg, sizeof(pctx.base_dir) - 1);
                pctx.base_dir[sizeof(pctx.base_dir) - 1] = '\0';
            }
        }
    }

    int rc = ap_parse_stream(fp, config, NULL, &pctx);
    fclose(fp);
    return rc;
}

void ap_config_free(ap_config_t *config)
{
    if (!config)
        return;
    int vc = config->vhost_count;
    if (vc > AP_MAX_VHOSTS)
        vc = AP_MAX_VHOSTS;
    for (int i = 0; i < vc; i++)
        ap_vhost_free(&config->vhosts[i]);
    int mc = config->macro_count;
    if (mc > AP_MAX_MACROS)
        mc = AP_MAX_MACROS;
    for (int i = 0; i < mc; i++) {
        safe_free(&config->macros[i].name);
        int pc = config->macros[i].param_count;
        if (pc > AP_MAX_MACRO_PARAMS)
            pc = AP_MAX_MACRO_PARAMS;
        for (int j = 0; j < pc; j++)
            safe_free(&config->macros[i].params[j]);
        safe_free(&config->macros[i].body);
    }
    safe_free(&config->server_root);
    safe_free(&config->server_name);
    safe_free(&config->server_admin);
    safe_free(&config->doc_root);
    safe_free(&config->user);
    safe_free(&config->group);
}
