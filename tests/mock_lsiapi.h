/**
 * mock_lsiapi.h - LSIAPI Mock Layer for Unit/Property Testing
 *
 * Simulates the LSIAPI interfaces so tests can run without a real OLS instance.
 * All state is stored in memory for test assertions.
 *
 * Validates: Requirements 1.1, 1.3
 */
#ifndef MOCK_LSIAPI_H
#define MOCK_LSIAPI_H

/* Prevent ls.h from redefining the same types when included transitively */
#ifndef LS_H
#define LS_H
#endif

#include <string>
#include <utility>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include <cstddef>
#include <sys/uio.h>

/* ------------------------------------------------------------------ */
/*  Forward-compatible LSIAPI type stubs                               */
/*  These mirror the types that will live in include/ls.h (task 1.3).  */
/*  The mock provides concrete backing storage behind these handles.   */
/* ------------------------------------------------------------------ */

#ifdef __cplusplus
extern "C" {
#endif

/* Hook-point constants — aliases for backward compatibility with test code */
#ifndef LSI_HKPT_RECV_REQ_HEADER
#define LSI_HKPT_RECV_REQ_HEADER LSI_HKPT_RCVD_REQ_HEADER
#endif
#ifndef LSI_HKPT_SEND_RESP_HEADER
#define LSI_HKPT_SEND_RESP_HEADER LSI_HKPT_SEND_RESP_HEADER_VAL
#endif

/* Module signature — must match OLS LSIAPI version 1.2 */
#ifndef LSI_MODULE_SIGNATURE
#define LSIAPI_VERSION_MAJOR 1
#define LSIAPI_VERSION_MINOR 2
#define LSI_MODULE_SIGNATURE                                                                       \
    ((int64_t)0x4C53494D00000000LL + (int64_t)(LSIAPI_VERSION_MAJOR << 16) +                       \
     (int64_t)(LSIAPI_VERSION_MINOR))
#endif

#ifndef LSI_HKPT_TOTAL_COUNT
#define LSI_HKPT_TOTAL_COUNT 23
#endif
#ifndef LSI_DATA_HTTP
enum { LSI_DATA_HTTP = 0, LSI_DATA_FILE, LSI_DATA_IP, LSI_DATA_VHOST, LSI_DATA_L4, LSI_DATA_COUNT };
#endif

#define LSI_MODULE_RESERVED_SIZE                                                                   \
    ((3 * sizeof(void *)) + ((LSI_HKPT_TOTAL_COUNT + 2) * sizeof(int32_t)) +                       \
     (LSI_DATA_COUNT * sizeof(int16_t)))

/* Return codes */
#define LSI_OK 0
#define LSI_ERROR (-1)
#define LSI_DENY (-2)

/* Opaque session handle (points to MockSession in C++ land) */
typedef struct lsi_session_s lsi_session_t;

/* Hook callback signatures */
typedef int (*lsi_hook_cb)(lsi_session_t *session);
typedef int (*lsi_datarelease_pf)(void *);

/* Forward declarations for OLS-compatible types */
typedef struct lsi_param_s lsi_param_t;
typedef int (*lsi_callback_pf)(lsi_param_t *);
typedef struct lsi_serverhook_s lsi_serverhook_t;
typedef struct lsi_reqhdlr_s lsi_reqhdlr_t;
typedef struct lsi_confparser_s lsi_confparser_t;

/* Stream-filter callback flags — mirrors ls.h */
#define LSI_CBFO_BUFFERED 1
#define LSI_CBFI_FLUSH 1
#define LSI_CBFI_EOF 2
#define LSI_CBFI_STATIC 4

/* lsi_param_t — hook callback parameter (matches ls.h) */
struct lsi_param_s {
    const lsi_session_t *session;
    const void *hook_chain;
    const void *cur_hook;
    const void *ptr1;
    int len1;
    int *flag_out;
    int flag_in;
};

/* Server hook entry (matches ls.h) */
struct lsi_serverhook_s {
    int index;
    lsi_callback_pf cb;
    short priority;
    short flag;
};

/* Request handler callbacks (matches OLS ls.h) */
struct lsi_reqhdlr_s {
    int (*begin_process)(const lsi_session_t *pSession);
    int (*on_read_req_body)(const lsi_session_t *pSession);
    int (*on_write_resp)(const lsi_session_t *pSession);
    int (*on_clean_up)(const lsi_session_t *pSession);
    void *ts_hdlr_ctx;
    int (*ts_enqueue_req)(void *ts_hdlr_ctx, const lsi_session_t *pSession);
    int (*ts_cancel_req)(const lsi_session_t *pSession);
};

#define LSI_HOOK_END {0, NULL, 0, 0}
#define LSI_FLAG_ENABLED 8

#ifndef LSI_HOOK_FIRST
#define LSI_HOOK_FIRST (-10)
#define LSI_HOOK_EARLY (0)
#define LSI_HOOK_NORMAL (10)
#define LSI_HOOK_LATE (20)
#define LSI_HOOK_LAST (30)
#endif

/* Hook-point constants matching OLS enum */
#ifndef LSI_HKPT_RCVD_REQ_HEADER
enum {
    LSI_HKPT_L4_BEGINSESSION = 0,
    LSI_HKPT_L4_ENDSESSION,
    LSI_HKPT_L4_RECVING,
    LSI_HKPT_L4_SENDING,
    LSI_HKPT_HTTP_BEGIN,
    LSI_HKPT_RCVD_REQ_HEADER,
    LSI_HKPT_URI_MAP,
    LSI_HKPT_HTTP_AUTH,
    LSI_HKPT_RECV_REQ_BODY,
    LSI_HKPT_RCVD_REQ_BODY,
    LSI_HKPT_RCVD_RESP_HEADER,
    LSI_HKPT_RECV_RESP_BODY,
    LSI_HKPT_RCVD_RESP_BODY,
    LSI_HKPT_HANDLER_RESTART,
    LSI_HKPT_SEND_RESP_HEADER_VAL = 14,
    LSI_HKPT_SEND_RESP_BODY,
    LSI_HKPT_HTTP_END,
    LSI_HKPT_MAIN_INITED,
    LSI_HKPT_MAIN_PREFORK,
    LSI_HKPT_MAIN_POSTFORK,
    LSI_HKPT_WORKER_INIT,
    LSI_HKPT_WORKER_ATEXIT,
    LSI_HKPT_MAIN_ATEXIT
};
#endif

enum LSI_CFG_LEVEL {
    LSI_CFG_SERVER = 1,
    LSI_CFG_LISTENER = 2,
    LSI_CFG_VHOST = 4,
    LSI_CFG_CONTEXT = 8
};

typedef struct lsi_config_key_s {
    const char *config_key;
    uint16_t id;
    uint16_t level;
} lsi_config_key_t;

typedef struct module_param_info_st {
    uint16_t key_index;
    uint16_t val_len;
    char *val;
} module_param_info_t;

struct lsi_confparser_s {
    void *(*parse_config)(module_param_info_t *params, int param_count, void *initial_config,
                          int level, const char *name);
    void (*free_config)(void *config);
    lsi_config_key_t *config_keys;
};

/* Module descriptor — layout must match OLS lsi_module_s exactly */
typedef struct lsi_module_s {
    int64_t signature;
    int (*init_pf)(struct lsi_module_s *module);
    lsi_reqhdlr_t *reqhandler;
    lsi_confparser_t *config_parser;
    const char *about;
    lsi_serverhook_t *serverhook;
    int32_t reserved[(LSI_MODULE_RESERVED_SIZE + 3) / 4];
} lsi_module_t;

/* ------------------------------------------------------------------ */
/*  LSIAPI function stubs (C linkage)                                  */
/*  These are the functions that module source code calls.              */
/* ------------------------------------------------------------------ */

/* Request info */
const char *lsi_session_get_req_header_by_name(lsi_session_t *session, const char *name,
                                               int name_len, int *val_len);
int lsi_session_get_req_headers_all(lsi_session_t *session, struct iovec *names, struct iovec *vals,
                                    int max_count);
int lsi_session_set_req_header(lsi_session_t *session, const char *name, int name_len,
                               const char *val, int val_len);
int lsi_session_remove_req_header(lsi_session_t *session, const char *name, int name_len);
int lsi_session_can_strip_raw_req_headers(void);
void mock_set_can_strip_raw_req_headers(int enabled);
void mock_set_remove_req_header_noop(int noop);

/* Response headers */
const char *lsi_session_get_resp_header_by_name(lsi_session_t *session, const char *name,
                                                int name_len, int *val_len);
int lsi_session_set_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len);
int lsi_session_set_resp_content_type(lsi_session_t *session, const char *val, int val_len);
const char *lsi_session_get_resp_content_type(lsi_session_t *session, int *val_len);
int lsi_session_add_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len);
int lsi_session_append_resp_header(lsi_session_t *session, const char *name, int name_len,
                                   const char *val, int val_len);
int lsi_session_remove_resp_header(lsi_session_t *session, const char *name, int name_len);

/* Get count of response headers with a given name */
int lsi_session_get_resp_header_count(lsi_session_t *session, const char *name, int name_len);
int lsi_session_get_resp_header_lines(lsi_session_t *session, const char *name, int name_len,
                                      struct iovec *lines, int max);

/* Environment variables */
const char *lsi_session_get_env(lsi_session_t *session, const char *name, int name_len,
                                int *val_len);
int lsi_session_set_env(lsi_session_t *session, const char *name, int name_len, const char *val,
                        int val_len);

/* Response status */
int lsi_session_get_status(lsi_session_t *session);
int lsi_session_set_status(lsi_session_t *session, int code);
void lsi_session_end_resp(lsi_session_t *session);

/* Request URI */
const char *lsi_session_get_uri(lsi_session_t *session, int *uri_len);
int lsi_session_get_org_uri(lsi_session_t *session, char *buf, int buf_size);

/* Document root */
const char *lsi_session_get_doc_root(lsi_session_t *session, int *len);

/* Client IP */
const char *lsi_session_get_client_ip(lsi_session_t *session, int *len);

/* Redirect via set_uri_qs (works in URI_MAP phase) */
#ifndef LSI_URL_REDIRECT_INTERNAL
#define LSI_URL_REDIRECT_INTERNAL 2
#define LSI_URL_REDIRECT_301 3
#define LSI_URL_REDIRECT_302 4
#define LSI_URL_REDIRECT_303 5
#define LSI_URL_REDIRECT_307 6
#endif
int lsi_session_redirect(lsi_session_t *session, int status_code, const char *url, int url_len);

/* PHP configuration (type: 0=php_value, 1=php_flag, 2=php_admin_value, 3=php_admin_flag) */
#ifndef PHP_INI_TYPE_VALUE
#define PHP_INI_TYPE_VALUE 0
#define PHP_INI_TYPE_FLAG 1
#define PHP_INI_TYPE_ADMIN_VALUE 2
#define PHP_INI_TYPE_ADMIN_FLAG 3
#endif
int lsi_session_set_php_ini(lsi_session_t *session, const char *name, const char *val, int type);

/* Response body (for ErrorDocument text messages) */
int lsi_session_set_resp_body(lsi_session_t *session, const char *buf, int len);
int lsi_session_suppress_resp_body(lsi_session_t *session, const lsi_module_t *module);

/* Hook registration */
int lsi_register_hook(int hook_point, lsi_hook_cb cb, int priority);

/* Per-session module data (LSI_DATA_HTTP, etc.) */
int lsi_init_module_data(const lsi_module_t *module, lsi_datarelease_pf release_cb, int level);
void *lsi_session_get_module_data(lsi_session_t *session, const lsi_module_t *module, int level);
int lsi_session_set_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                void *data);
void lsi_session_free_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                  lsi_datarelease_pf release_cb);

/* Directory options (v2: Options directive) */
int lsi_session_set_dir_option(lsi_session_t *session, const char *option, int enabled);
int lsi_session_get_dir_option(lsi_session_t *session, const char *option);

/* Internal URI redirect (v2: DirectoryIndex) */
int lsi_session_redirect_uri_qs(lsi_session_t *session, const char *uri, int uri_len,
                                const char *qs, int qs_len, int delete_qs);
int lsi_session_rewrite_uri_qs(lsi_session_t *session, const char *uri, int uri_len, const char *qs,
                               int qs_len, int delete_qs);
int lsi_session_set_uri_internal(lsi_session_t *session, const char *uri, int uri_len);
int lsi_session_set_uri_internal_qs(lsi_session_t *session, const char *uri, int uri_len,
                                    const char *qs, int qs_len, int delete_qs);
int lsiapi_has_custom_extensions(void);
int lsiapi_has_php_config_extensions(void);
int lsiapi_has_rewrite_extensions(void);
void *lsiapi_parse_rewrite_rules(const char *rules_text, int text_len);
int lsiapi_exec_rewrite_rules(lsi_session_t *session, void *handle, const char *base, int base_len);
void lsiapi_free_rewrite_rules(void *handle);

/* File existence check (v2: DirectoryIndex) */
int lsi_session_file_exists(lsi_session_t *session, const char *path);
int lsi_session_probe_regular_file(lsi_session_t *session, const char *path);
int lsi_session_get_file_path_by_uri(lsi_session_t *session, const char *uri, int uri_len,
                                     char *out, int out_cap);
int lsi_session_get_script_filename(lsi_session_t *session, char *out, int out_cap);
int lsi_session_suffix_is_script(lsi_session_t *session, const char *suffix);

/* Request method (v2: Limit/LimitExcept) */
const char *lsi_session_get_method(lsi_session_t *session, int *len);

/* Authorization header (v2: AuthType Basic) */
const char *lsi_session_get_auth_header(lsi_session_t *session, int *len);

/* Query string (v2: SetEnvIf Query_String) */
const char *lsi_session_get_query_string(lsi_session_t *session, int *len);

/* Request handler type ("module", "proxy", "lsapi", "static", etc.) */
const char *lsi_session_get_req_handler_type(lsi_session_t *session);
const char *lsi_session_get_req_file_path(lsi_session_t *session, int *len);

/* WWW-Authenticate header (v2: AuthType Basic) */
int lsi_session_set_www_authenticate(lsi_session_t *session, const char *realm, int realm_len);

/* Logging */
void lsi_log(lsi_session_t *session, int level, const char *fmt, ...);

#define LSI_LOG_DEBUG 0
#define LSI_LOG_INFO 1
#define LSI_LOG_WARN 2
#define LSI_LOG_ERROR 3

#ifdef __cplusplus
} /* extern "C" */
#endif

/* ================================================================== */
/*  C++ Mock Implementation Classes                                    */
/*  Used by test code to set up state and inspect results.             */
/* ================================================================== */

#ifdef __cplusplus

/* Record of a single PHP ini call */
struct PhpIniRecord {
    std::string name;
    std::string value;
    int type;      /* 0=value, 1=flag, 2=admin_value, 3=admin_flag */
    bool is_admin; /* convenience: type >= 2 */
};

/* Record of a hook registration */
struct HookRecord {
    int hook_point;
    lsi_hook_cb callback;
    int priority;
};

/* Record of a log message */
struct LogRecord {
    int level;
    std::string message;
};

/**
 * MockSession — the concrete backing for lsi_session_t.
 *
 * Tests create a MockSession, configure its state (headers, URI, etc.),
 * pass its handle to executor functions, then inspect the resulting state.
 */
class MockSession {
  public:
    MockSession();
    ~MockSession();

    /* ---- Setup helpers (called by test code) ---- */

    void set_request_uri(const std::string &uri);
    void set_org_uri(const std::string &org_uri);
    void set_doc_root(const std::string &root);
    void set_client_ip(const std::string &ip);
    void set_status_code(int code);

    void add_request_header(const std::string &name, const std::string &value);
    void append_request_header(const std::string &name, const std::string &value);
    void add_response_header(const std::string &name, const std::string &value);
    void add_env_var(const std::string &name, const std::string &value);

    /* v2 setup helpers */
    void set_method(const std::string &method);
    void set_auth_header(const std::string &value);
    void add_existing_file(const std::string &path);
    void set_mapped_context(const std::string &uri_prefix, const std::string &fs_dir);
    void set_suffix_mime(const std::string &suffix, const std::string &mime);
    void set_query_string(const std::string &qs);
    void set_max_set_uri_qs_len(size_t cap);
    void set_fail_resp_header_read(bool fail);
    void set_fail_resp_header_write(bool fail);
    void set_req_handler_type(const std::string &handler_type);
    const std::string &get_req_handler_type() const
    {
        return req_handler_type_;
    }
    void set_req_file_path(const std::string &file_path);
    const std::string &get_req_file_path() const
    {
        return req_file_path_;
    }
    int rewrite_calls() const
    {
        return rewrite_called_;
    }
    const std::string &rewrite_qs() const
    {
        return rewrite_qs_;
    }
    int rewrite_deleted_qs() const
    {
        return rewrite_delete_qs_;
    }
    int redirect302_calls() const
    {
        return redirect302_called_;
    }
    const std::string &redirect302_qs() const
    {
        return redirect302_qs_;
    }
    int redirect302_deleted_qs() const
    {
        return redirect302_delete_qs_;
    }

    /* ---- Inspection helpers (called by test assertions) ---- */

    std::string get_request_uri() const;
    std::string get_doc_root() const;
    std::string get_client_ip() const;
    int get_status_code() const;

    /* Request headers */
    bool has_request_header(const std::string &name) const;
    std::string get_request_header(const std::string &name) const;

    /* Response headers — supports multiple values per name */
    bool has_response_header(const std::string &name) const;
    std::string get_response_header(const std::string &name) const;
    std::vector<std::string> get_all_response_headers(const std::string &name) const;
    int count_response_headers(const std::string &name) const;

    /* Environment variables */
    bool has_env_var(const std::string &name) const;
    std::string get_env_var(const std::string &name) const;

    /* PHP ini records */
    const std::vector<PhpIniRecord> &get_php_ini_records() const;

    /* Response body */
    std::string get_resp_body() const;

    /* v2 inspection helpers */
    std::string get_method() const;
    std::string get_query_string() const;
    std::string get_auth_header_value() const;
    int get_dir_option(const std::string &option) const;
    std::string get_internal_uri() const;
    std::string get_www_authenticate() const;
    bool file_exists(const std::string &path) const;
    bool has_module_data(int level) const;

    /* Reset all state */
    void reset();

    /* ---- Opaque handle ---- */
    lsi_session_t *handle();

  private:
    friend const char * ::lsi_session_get_req_header_by_name(lsi_session_t *, const char *, int,
                                                             int *);
    friend int ::lsi_session_get_req_headers_all(lsi_session_t *, struct iovec *, struct iovec *,
                                                 int);
    friend int ::lsi_session_set_req_header(lsi_session_t *, const char *, int, const char *, int);
    friend int ::lsi_session_remove_req_header(lsi_session_t *, const char *, int);
    friend const char * ::lsi_session_get_resp_header_by_name(lsi_session_t *, const char *, int,
                                                              int *);
    friend int ::lsi_session_set_resp_header(lsi_session_t *, const char *, int, const char *, int);
    friend int ::lsi_session_add_resp_header(lsi_session_t *, const char *, int, const char *, int);
    friend int ::lsi_session_append_resp_header(lsi_session_t *, const char *, int, const char *,
                                                int);
    friend int ::lsi_session_remove_resp_header(lsi_session_t *, const char *, int);
    friend int ::lsi_session_get_resp_header_count(lsi_session_t *, const char *, int);
    friend int ::lsi_session_get_resp_header_lines(lsi_session_t *, const char *, int,
                                                   struct iovec *, int);
    friend const char * ::lsi_session_get_env(lsi_session_t *, const char *, int, int *);
    friend int ::lsi_session_set_env(lsi_session_t *, const char *, int, const char *, int);
    friend int ::lsi_session_get_status(lsi_session_t *);
    friend int ::lsi_session_set_status(lsi_session_t *, int);
    friend const char * ::lsi_session_get_uri(lsi_session_t *, int *);
    friend int ::lsi_session_get_org_uri(lsi_session_t *, char *, int);
    friend const char * ::lsi_session_get_doc_root(lsi_session_t *, int *);
    friend const char * ::lsi_session_get_client_ip(lsi_session_t *, int *);
    friend int ::lsi_session_redirect(lsi_session_t *, int, const char *, int);
    friend int ::lsi_session_set_php_ini(lsi_session_t *, const char *, const char *, int);
    friend int ::lsi_session_set_resp_body(lsi_session_t *, const char *, int);
    friend int ::lsi_session_set_dir_option(lsi_session_t *, const char *, int);
    friend int ::lsi_session_get_dir_option(lsi_session_t *, const char *);
    friend int ::lsi_session_set_uri_internal(lsi_session_t *, const char *, int);
    friend int ::lsi_session_set_uri_internal_qs(lsi_session_t *, const char *, int, const char *,
                                                 int, int);
    friend int ::lsi_session_rewrite_uri_qs(lsi_session_t *, const char *, int, const char *, int,
                                            int);
    friend int ::lsi_session_redirect_uri_qs(lsi_session_t *, const char *, int, const char *, int,
                                             int);
    friend int ::lsi_session_file_exists(lsi_session_t *, const char *);
    friend int ::lsi_session_probe_regular_file(lsi_session_t *, const char *);
    friend int ::lsi_session_get_file_path_by_uri(lsi_session_t *, const char *, int, char *, int);
    friend int ::lsi_session_suffix_is_script(lsi_session_t *, const char *);
    friend const char * ::lsi_session_get_method(lsi_session_t *, int *);
    friend const char * ::lsi_session_get_auth_header(lsi_session_t *, int *);
    friend const char * ::lsi_session_get_query_string(lsi_session_t *, int *);
    friend int ::lsi_session_set_www_authenticate(lsi_session_t *, const char *, int);
    friend void * ::lsi_session_get_module_data(lsi_session_t *, const lsi_module_t *, int);
    friend int ::lsi_session_set_module_data(lsi_session_t *, const lsi_module_t *, int, void *);
    friend void ::lsi_session_free_module_data(lsi_session_t *, const lsi_module_t *, int,
                                               lsi_datarelease_pf);

    void release_all_module_data();

    /* Request headers: name → value (plus ordered wire list for multi-header tests) */
    std::unordered_map<std::string, std::string> req_headers_;
    std::vector<std::pair<std::string, std::string>> req_header_list_;

    /* Response headers: name → list of values (supports add/append) */
    std::unordered_map<std::string, std::vector<std::string>> resp_headers_;

    /* Environment variables */
    std::unordered_map<std::string, std::string> env_vars_;

    /* Request metadata */
    std::string request_uri_;
    std::string org_uri_;
    std::string doc_root_;
    std::string client_ip_;
    int status_code_;

    /* PHP ini call log */
    std::vector<PhpIniRecord> php_ini_records_;

    /* Response body */
    std::string resp_body_;

    /* v2: Directory options (option name → enabled flag: 1=on, 0=off) */
    std::unordered_map<std::string, int> dir_options_;

    /* v2: Internal redirect URI */
    std::string internal_uri_;
    std::string rewrite_uri_;
    std::string rewrite_qs_;
    int rewrite_delete_qs_ = 0;
    int rewrite_called_ = 0;
    std::string redirect302_uri_;
    std::string redirect302_qs_;
    int redirect302_delete_qs_ = 0;
    int redirect302_called_ = 0;

    /* v2: Request method */
    std::string method_;

    /* v2: Query string */
    std::string query_string_;

    /* OLS handler type ("module", "proxy", "lsapi", etc.) */
    std::string req_handler_type_;
    std::string req_file_path_;

    /* v2: Authorization header value */
    std::string auth_header_;

    /* v2: WWW-Authenticate realm */
    std::string www_authenticate_;

    /* v2: Set of files that "exist" for file_exists checks */
    std::unordered_map<std::string, bool> existing_files_;

    /* OLS context prefix -> filesystem dir overrides & suffix MIME overrides */
    std::vector<std::pair<std::string, std::string>> mapped_contexts_;
    std::unordered_map<std::string, std::string> suffix_mimes_;
    size_t max_set_uri_qs_len_ = 0;
    bool fail_resp_header_read_ = false;
    bool fail_resp_header_write_ = false;

    /* Per-session OLS module_data slots (LSI_DATA_HTTP, etc.) */
    void *module_data_[LSI_DATA_COUNT] = {nullptr};
};

/* ---- Global hook registry (for testing hook registration) ---- */

namespace mock_lsiapi {

/* Get all registered hooks */
const std::vector<HookRecord> &get_hook_records();

/* Get all log records */
const std::vector<LogRecord> &get_log_records();

/* Clear global state (hooks + logs) — call in test SetUp */
void reset_global_state();

/* Configure patched rewrite-extension stubs for failure-injection unit tests */
void set_rewrite_extensions_mode(int enabled, bool fail_parse, int exec_ret);
int get_rewrite_parse_calls();

} /* namespace mock_lsiapi */

#endif /* __cplusplus */

#endif /* MOCK_LSIAPI_H */
