/**
 * mock_lsiapi.cpp - LSIAPI Mock Layer Implementation
 *
 * Provides in-memory simulation of LSIAPI interfaces for testing.
 * All state is stored in MockSession objects and global registries.
 *
 * Validates: Requirements 1.1, 1.3
 */
#include "mock_lsiapi.h"

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <strings.h>
#include <sys/stat.h>
#include <algorithm>

/* Provide the g_api symbol required by htaccess_exec_rewrite.c.
 * Set to NULL — rewrite exec detects this and returns -1 (unsupported).
 * Type is void* because mock_lsiapi.h blocks ls.h (which defines lsi_api_t).
 * This is safe: g_api is only checked for NULL in test mode, never dereferenced. */
__thread const void *g_api = NULL;

/* ================================================================== */
/*  Internal helpers                                                    */
/* ================================================================== */

static inline MockSession *to_mock(lsi_session_t *s)
{
    return reinterpret_cast<MockSession *>(s);
}

static inline std::string make_str(const char *p, int len)
{
    if (!p || len <= 0)
        return {};
    return std::string(p, static_cast<size_t>(len));
}

/* ================================================================== */
/*  Global registries                                                   */
/* ================================================================== */

static std::vector<HookRecord> g_hook_records;
static std::vector<LogRecord> g_log_records;
static lsi_datarelease_pf g_module_data_release[LSI_DATA_COUNT] = {nullptr};
static int g_rw_ext_enabled = 0;
static bool g_rw_fail_parse = false;
static int g_rw_exec_ret = -1;
static int g_rw_parse_calls = 0;

namespace mock_lsiapi {

const std::vector<HookRecord> &get_hook_records()
{
    return g_hook_records;
}
const std::vector<LogRecord> &get_log_records()
{
    return g_log_records;
}

void reset_global_state()
{
    g_hook_records.clear();
    g_log_records.clear();
    g_rw_ext_enabled = 0;
    g_rw_fail_parse = false;
    g_rw_exec_ret = -1;
    g_rw_parse_calls = 0;
}

void set_rewrite_extensions_mode(int enabled, bool fail_parse, int exec_ret)
{
    g_rw_ext_enabled = enabled;
    g_rw_fail_parse = fail_parse;
    g_rw_exec_ret = exec_ret;
}

int get_rewrite_parse_calls()
{
    return g_rw_parse_calls;
}

} /* namespace mock_lsiapi */

/* ================================================================== */
/*  MockSession implementation                                          */
/* ================================================================== */

MockSession::MockSession() : status_code_(200)
{
    for (int i = 0; i < LSI_DATA_COUNT; i++)
        module_data_[i] = nullptr;
}
MockSession::~MockSession()
{
    release_all_module_data();
}

void MockSession::release_all_module_data()
{
    for (int i = 0; i < LSI_DATA_COUNT; i++) {
        void *p = module_data_[i];
        module_data_[i] = nullptr;
        if (p && g_module_data_release[i]) {
            g_module_data_release[i](p);
        }
    }
}

bool MockSession::has_module_data(int level) const
{
    if (level < 0 || level >= LSI_DATA_COUNT)
        return false;
    return module_data_[level] != nullptr;
}

void MockSession::set_request_uri(const std::string &uri)
{
    request_uri_ = uri;
}
void MockSession::set_org_uri(const std::string &org_uri)
{
    org_uri_ = org_uri;
}
void MockSession::set_doc_root(const std::string &root)
{
    doc_root_ = root;
}
void MockSession::set_client_ip(const std::string &ip)
{
    client_ip_ = ip;
}
void MockSession::set_status_code(int code)
{
    status_code_ = code;
}

void MockSession::add_request_header(const std::string &name, const std::string &value)
{
    req_headers_[name] = value;
    bool replaced = false;
    for (auto it = req_header_list_.begin(); it != req_header_list_.end();) {
        if (strcasecmp(it->first.c_str(), name.c_str()) == 0) {
            if (!replaced) {
                it->first = name;
                it->second = value;
                replaced = true;
                ++it;
            } else {
                it = req_header_list_.erase(it);
            }
        } else {
            ++it;
        }
    }
    if (!replaced)
        req_header_list_.emplace_back(name, value);
}

void MockSession::append_request_header(const std::string &name, const std::string &value)
{
    req_header_list_.emplace_back(name, value);
    auto it = req_headers_.find(name);
    if (it == req_headers_.end())
        req_headers_[name] = value;
    else
        it->second += ", " + value;
}

void MockSession::add_response_header(const std::string &name, const std::string &value)
{
    resp_headers_[name].push_back(value);
}

void MockSession::add_env_var(const std::string &name, const std::string &value)
{
    env_vars_[name] = value;
}

std::string MockSession::get_request_uri() const
{
    return request_uri_;
}
std::string MockSession::get_doc_root() const
{
    return doc_root_;
}
std::string MockSession::get_client_ip() const
{
    return client_ip_;
}
int MockSession::get_status_code() const
{
    return status_code_;
}

bool MockSession::has_request_header(const std::string &name) const
{
    return req_headers_.count(name) > 0;
}

std::string MockSession::get_request_header(const std::string &name) const
{
    auto it = req_headers_.find(name);
    return (it != req_headers_.end()) ? it->second : std::string();
}

bool MockSession::has_response_header(const std::string &name) const
{
    auto it = resp_headers_.find(name);
    return it != resp_headers_.end() && !it->second.empty();
}

std::string MockSession::get_response_header(const std::string &name) const
{
    auto it = resp_headers_.find(name);
    if (it == resp_headers_.end() || it->second.empty())
        return {};
    return it->second.front();
}

std::vector<std::string> MockSession::get_all_response_headers(const std::string &name) const
{
    auto it = resp_headers_.find(name);
    if (it == resp_headers_.end())
        return {};
    return it->second;
}

int MockSession::count_response_headers(const std::string &name) const
{
    auto it = resp_headers_.find(name);
    if (it == resp_headers_.end())
        return 0;
    return static_cast<int>(it->second.size());
}

bool MockSession::has_env_var(const std::string &name) const
{
    return env_vars_.count(name) > 0;
}

std::string MockSession::get_env_var(const std::string &name) const
{
    auto it = env_vars_.find(name);
    return (it != env_vars_.end()) ? it->second : std::string();
}

const std::vector<PhpIniRecord> &MockSession::get_php_ini_records() const
{
    return php_ini_records_;
}

std::string MockSession::get_resp_body() const
{
    return resp_body_;
}

/* v2 setup helpers */
void MockSession::set_method(const std::string &method)
{
    method_ = method;
}
void MockSession::set_auth_header(const std::string &value)
{
    auth_header_ = value;
}
void MockSession::add_existing_file(const std::string &path)
{
    existing_files_[path] = true;
}

void MockSession::set_mapped_context(const std::string &uri_prefix, const std::string &fs_dir)
{
    mapped_contexts_.emplace_back(uri_prefix, fs_dir);
}

void MockSession::set_suffix_mime(const std::string &suffix, const std::string &mime)
{
    suffix_mimes_[suffix] = mime;
}
void MockSession::set_query_string(const std::string &qs)
{
    query_string_ = qs;
}
void MockSession::set_max_set_uri_qs_len(size_t cap)
{
    max_set_uri_qs_len_ = cap;
}
void MockSession::set_fail_resp_header_read(bool fail)
{
    fail_resp_header_read_ = fail;
}
void MockSession::set_fail_resp_header_write(bool fail)
{
    fail_resp_header_write_ = fail;
}
void MockSession::set_req_handler_type(const std::string &handler_type)
{
    req_handler_type_ = handler_type;
}
void MockSession::set_req_file_path(const std::string &file_path)
{
    req_file_path_ = file_path;
}

/* v2 inspection helpers */
std::string MockSession::get_method() const
{
    return method_;
}
std::string MockSession::get_query_string() const
{
    return query_string_;
}
std::string MockSession::get_auth_header_value() const
{
    return auth_header_;
}
std::string MockSession::get_internal_uri() const
{
    return internal_uri_;
}
std::string MockSession::get_www_authenticate() const
{
    return www_authenticate_;
}

int MockSession::get_dir_option(const std::string &option) const
{
    auto it = dir_options_.find(option);
    return (it != dir_options_.end()) ? it->second : -1; /* -1 = not set */
}

bool MockSession::file_exists(const std::string &path) const
{
    return existing_files_.count(path) > 0;
}

void MockSession::reset()
{
    release_all_module_data();
    req_headers_.clear();
    req_header_list_.clear();
    resp_headers_.clear();
    env_vars_.clear();
    request_uri_.clear();
    org_uri_.clear();
    doc_root_.clear();
    client_ip_.clear();
    status_code_ = 200;
    php_ini_records_.clear();
    resp_body_.clear();
    dir_options_.clear();
    internal_uri_.clear();
    method_.clear();
    query_string_.clear();
    req_handler_type_.clear();
    req_file_path_.clear();
    auth_header_.clear();
    www_authenticate_.clear();
    existing_files_.clear();
    mapped_contexts_.clear();
    suffix_mimes_.clear();
    max_set_uri_qs_len_ = 0;
    fail_resp_header_read_ = false;
    fail_resp_header_write_ = false;
}

lsi_session_t *MockSession::handle()
{
    return reinterpret_cast<lsi_session_t *>(this);
}

/* ================================================================== */
/*  C-linkage LSIAPI stub implementations                              */
/* ================================================================== */

extern "C" {

int lsiapi_has_custom_extensions(void)
{
    return 0;
}

int lsiapi_has_php_config_extensions(void)
{
    return 0;
}

int lsiapi_has_rewrite_extensions(void)
{
    return g_rw_ext_enabled;
}

void *lsiapi_parse_rewrite_rules(const char *rules_text, int text_len)
{
    g_rw_parse_calls++;
    if (!g_rw_ext_enabled || g_rw_fail_parse || !rules_text || text_len <= 0)
        return nullptr;
    return new int(text_len);
}

int lsiapi_exec_rewrite_rules(lsi_session_t *session, void *handle, const char *base, int base_len)
{
    (void)session;
    (void)handle;
    (void)base;
    (void)base_len;
    return g_rw_exec_ret;
}

void lsiapi_free_rewrite_rules(void *handle)
{
    delete static_cast<int *>(handle);
}

/* ---- Request headers ---- */

const char *lsi_session_get_req_header_by_name(lsi_session_t *session, const char *name,
                                               int name_len, int *val_len)
{
    auto *m = to_mock(session);
    std::string key = make_str(name, name_len);
    auto it = m->req_headers_.find(key);
    if (it == m->req_headers_.end()) {
        if (val_len)
            *val_len = 0;
        return nullptr;
    }
    if (val_len)
        *val_len = static_cast<int>(it->second.size());
    return it->second.c_str();
}

int lsi_session_get_req_headers_all(lsi_session_t *session, struct iovec *names, struct iovec *vals,
                                    int max_count)
{
    if (!session || !names || !vals || max_count <= 0)
        return -1;
    auto *m = to_mock(session);
    if (static_cast<int>(m->req_header_list_.size()) > max_count)
        return -2;
    int n = static_cast<int>(m->req_header_list_.size());
    for (int i = 0; i < n; i++) {
        names[i].iov_base = const_cast<char *>(m->req_header_list_[i].first.data());
        names[i].iov_len = m->req_header_list_[i].first.size();
        vals[i].iov_base = const_cast<char *>(m->req_header_list_[i].second.data());
        vals[i].iov_len = m->req_header_list_[i].second.size();
    }
    return n;
}

int lsi_session_set_req_header(lsi_session_t *session, const char *name, int name_len,
                               const char *val, int val_len)
{
    auto *m = to_mock(session);
    m->add_request_header(make_str(name, name_len), make_str(val, val_len));
    return LSI_OK;
}

static int g_mock_can_strip_raw_req_headers = 1;
static int g_mock_remove_req_header_noop = 0;

void mock_set_can_strip_raw_req_headers(int enabled)
{
    g_mock_can_strip_raw_req_headers = enabled ? 1 : 0;
}

void mock_set_remove_req_header_noop(int noop)
{
    g_mock_remove_req_header_noop = noop ? 1 : 0;
}

int lsi_session_can_strip_raw_req_headers(void)
{
    return g_mock_can_strip_raw_req_headers;
}

int lsi_session_remove_req_header(lsi_session_t *session, const char *name, int name_len)
{
    if (g_mock_remove_req_header_noop)
        return LSI_OK;
    auto *m = to_mock(session);
    std::string k = make_str(name, name_len);
    for (auto it = m->req_headers_.begin(); it != m->req_headers_.end();) {
        if (strcasecmp(it->first.c_str(), k.c_str()) == 0)
            it = m->req_headers_.erase(it);
        else
            ++it;
    }
    for (auto it = m->req_header_list_.begin(); it != m->req_header_list_.end();) {
        if (strcasecmp(it->first.c_str(), k.c_str()) == 0)
            it = m->req_header_list_.erase(it);
        else
            ++it;
    }
    return LSI_OK;
}

/* ---- Response headers ---- */

const char *lsi_session_get_resp_header_by_name(lsi_session_t *session, const char *name,
                                                int name_len, int *val_len)
{
    if (!session || !name || name_len <= 0) {
        if (val_len)
            *val_len = 0;
        return nullptr;
    }
    auto *m = to_mock(session);
    if (m->fail_resp_header_read_) {
        if (val_len)
            *val_len = -1;
        return nullptr;
    }
    std::string key = make_str(name, name_len);
    auto it = m->resp_headers_.find(key);
    if (it == m->resp_headers_.end() || it->second.empty()) {
        if (val_len)
            *val_len = 0;
        return nullptr;
    }
    if (it->second.size() == 1) {
        const std::string &v = it->second.front();
        if (v.size() > 1024U * 1024U) {
            if (val_len)
                *val_len = -1;
            return nullptr;
        }
        if (val_len)
            *val_len = static_cast<int>(v.size());
        return v.c_str();
    }
    static thread_local std::string joined_buf;
    joined_buf.clear();
    for (const auto &part : it->second) {
        if (part.empty())
            continue;
        size_t sep = joined_buf.empty() ? 0U : 2U;
        if (part.size() > 1024U * 1024U || joined_buf.size() + sep + part.size() > 1024U * 1024U) {
            if (val_len)
                *val_len = -1;
            return nullptr;
        }
        if (sep)
            joined_buf.append(", ", 2);
        joined_buf.append(part);
    }
    if (joined_buf.empty()) {
        if (val_len)
            *val_len = 0;
        return nullptr;
    }
    if (val_len)
        *val_len = static_cast<int>(joined_buf.size());
    return joined_buf.c_str();
}

int lsi_session_set_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    auto *m = to_mock(session);
    if (m->fail_resp_header_write_)
        return -1;
    std::string key = make_str(name, name_len);
    /* "set" replaces all existing values with a single value */
    m->resp_headers_[key].clear();
    m->resp_headers_[key].push_back(make_str(val, val_len));
    return LSI_OK;
}

int lsi_session_set_resp_content_type(lsi_session_t *session, const char *val, int val_len)
{
    /* Mock: delegates to name-based set. In production, this uses
     * LSI_RSPHDR_CONTENT_TYPE (indexed) + remove_resp_header to replace
     * OLS engine-set Content-Type. The mock uses a single header store
     * so name-based set correctly replaces existing values. */
    return lsi_session_set_resp_header(session, "Content-Type", 12, val, val_len);
}

const char *lsi_session_get_resp_content_type(lsi_session_t *session, int *val_len)
{
    /* Mock: delegates to name-based get. In production, this uses
     * LSI_RSPHDR_CONTENT_TYPE (indexed) with fallback to name-based. */
    return lsi_session_get_resp_header_by_name(session, "Content-Type", 12, val_len);
}

int lsi_session_add_resp_header(lsi_session_t *session, const char *name, int name_len,
                                const char *val, int val_len)
{
    auto *m = to_mock(session);
    /* "add" appends a new header entry (even if name already exists) */
    m->resp_headers_[make_str(name, name_len)].push_back(make_str(val, val_len));
    return LSI_OK;
}

int lsi_session_append_resp_header(lsi_session_t *session, const char *name, int name_len,
                                   const char *val, int val_len)
{
    auto *m = to_mock(session);
    std::string key = make_str(name, name_len);
    auto &vec = m->resp_headers_[key];
    std::string append_val = make_str(val, val_len);
    if (vec.empty()) {
        vec.push_back(append_val);
    } else {
        /* Append to the first value, comma-separated */
        vec.front() += ", " + append_val;
    }
    return LSI_OK;
}

int lsi_session_remove_resp_header(lsi_session_t *session, const char *name, int name_len)
{
    auto *m = to_mock(session);
    m->resp_headers_.erase(make_str(name, name_len));
    return LSI_OK;
}

int lsi_session_get_resp_header_count(lsi_session_t *session, const char *name, int name_len)
{
    auto *m = to_mock(session);
    std::string key = make_str(name, name_len);
    auto it = m->resp_headers_.find(key);
    if (it == m->resp_headers_.end())
        return 0;
    return static_cast<int>(it->second.size());
}

int lsi_session_get_resp_header_lines(lsi_session_t *session, const char *name, int name_len,
                                      struct iovec *lines, int max)
{
    auto *m = to_mock(session);
    if (m->fail_resp_header_read_)
        return -1;
    auto it = m->resp_headers_.find(make_str(name, name_len));
    if (it == m->resp_headers_.end())
        return 0;
    int n = 0;
    for (std::string &v : it->second) {
        if (n >= max)
            break;
        lines[n].iov_base = &v[0];
        lines[n].iov_len = v.size();
        n++;
    }
    return n;
}

/* ---- Environment variables ---- */

const char *lsi_session_get_env(lsi_session_t *session, const char *name, int name_len,
                                int *val_len)
{
    auto *m = to_mock(session);
    std::string key = make_str(name, name_len);
    auto it = m->env_vars_.find(key);
    if (it == m->env_vars_.end()) {
        if (val_len)
            *val_len = 0;
        return nullptr;
    }
    if (val_len)
        *val_len = static_cast<int>(it->second.size());
    return it->second.c_str();
}

int lsi_session_set_env(lsi_session_t *session, const char *name, int name_len, const char *val,
                        int val_len)
{
    auto *m = to_mock(session);
    if (name && name_len > 1 && name[0] == '!') {
        m->env_vars_.erase(make_str(name + 1, name_len - 1));
        return LSI_OK;
    }
    m->env_vars_[make_str(name, name_len)] = make_str(val, val_len);
    return LSI_OK;
}

/* ---- Response status ---- */

int lsi_session_get_status(lsi_session_t *session)
{
    return to_mock(session)->status_code_;
}

int lsi_session_set_status(lsi_session_t *session, int code)
{
    to_mock(session)->status_code_ = code;
    return LSI_OK;
}

void lsi_session_end_resp(lsi_session_t *session)
{
    /* No-op in mock — just marks the response as ended */
    (void)session;
}

/* ---- Request URI ---- */

const char *lsi_session_get_uri(lsi_session_t *session, int *uri_len)
{
    auto *m = to_mock(session);
    if (uri_len)
        *uri_len = static_cast<int>(m->request_uri_.size());
    return m->request_uri_.c_str();
}

int lsi_session_get_org_uri(lsi_session_t *session, char *buf, int buf_size)
{
    if (!session || !buf || buf_size <= 1)
        return -1;
    auto *m = to_mock(session);
    std::string full = !m->org_uri_.empty() ? m->org_uri_
                                            : (m->query_string_.empty()
                                                   ? m->request_uri_
                                                   : (m->request_uri_ + "?" + m->query_string_));
    if (full.empty())
        return -1;
    if (static_cast<int>(full.size()) >= buf_size) {
        std::memcpy(buf, full.data(), static_cast<size_t>(buf_size - 1));
        buf[buf_size - 1] = '\0';
        return -2;
    }
    std::memcpy(buf, full.data(), full.size());
    buf[full.size()] = '\0';
    return static_cast<int>(full.size());
}

/* ---- Document root ---- */

const char *lsi_session_get_doc_root(lsi_session_t *session, int *len)
{
    auto *m = to_mock(session);
    if (len)
        *len = static_cast<int>(m->doc_root_.size());
    return m->doc_root_.c_str();
}

/* ---- Client IP ---- */

const char *lsi_session_get_client_ip(lsi_session_t *session, int *len)
{
    auto *m = to_mock(session);
    if (len)
        *len = static_cast<int>(m->client_ip_.size());
    return m->client_ip_.c_str();
}

/* ---- Redirect ---- */

int lsi_session_redirect(lsi_session_t *session, int status_code, const char *url, int url_len)
{
    auto *m = to_mock(session);
    m->status_code_ = status_code;
    if (url && url_len > 0) {
        std::string key = "Location";
        m->resp_headers_[key].clear();
        m->resp_headers_[key].push_back(std::string(url, (size_t)url_len));
    }
    return LSI_OK;
}

/* ---- PHP configuration ---- */

int lsi_session_set_php_ini(lsi_session_t *session, const char *name, const char *val, int type)
{
    auto *m = to_mock(session);
    PhpIniRecord rec;
    rec.name = name ? std::string(name) : std::string();
    rec.value = val ? std::string(val) : std::string();
    rec.type = type;
    rec.is_admin = (type >= PHP_INI_TYPE_ADMIN_VALUE);
    m->php_ini_records_.push_back(std::move(rec));
    return LSI_OK;
}

/* ---- Response body ---- */

int lsi_session_set_resp_body(lsi_session_t *session, const char *buf, int len)
{
    auto *m = to_mock(session);
    m->resp_body_ = make_str(buf, len);
    return LSI_OK;
}

int lsi_session_suppress_resp_body(lsi_session_t *session, const lsi_module_t *module)
{
    if (!session || !module)
        return LSI_ERROR;
    (void)lsi_session_set_resp_body(session, "", 0);
    (void)lsi_session_remove_resp_header(session, "Content-Encoding", 16);
    (void)lsi_session_remove_resp_header(session, "Transfer-Encoding", 17);
    (void)lsi_session_set_resp_header(session, "Content-Length", 14, "0", 1);
    return LSI_OK;
}

/* ---- Hook registration ---- */

int lsi_register_hook(int hook_point, lsi_hook_cb cb, int priority)
{
    HookRecord rec;
    rec.hook_point = hook_point;
    rec.callback = cb;
    rec.priority = priority;
    g_hook_records.push_back(rec);
    return LSI_OK;
}

/* ---- Logging ---- */

void lsi_log(lsi_session_t * /*session*/, int level, const char *fmt, ...)
{
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    LogRecord rec;
    rec.level = level;
    rec.message = buf;
    g_log_records.push_back(std::move(rec));
}

/* ---- v2: Directory options ---- */

int lsi_session_set_dir_option(lsi_session_t *session, const char *option, int enabled)
{
    if (!session || !option)
        return LSI_ERROR;
    auto *m = to_mock(session);
    m->dir_options_[std::string(option)] = enabled;
    return LSI_OK;
}

int lsi_session_get_dir_option(lsi_session_t *session, const char *option)
{
    if (!session || !option)
        return -1;
    auto *m = to_mock(session);
    auto it = m->dir_options_.find(std::string(option));
    return (it != m->dir_options_.end()) ? it->second : -1;
}

/* ---- v2: Internal URI redirect ---- */

int lsi_session_set_uri_internal(lsi_session_t *session, const char *uri, int uri_len)
{
    if (!session || !uri || uri_len <= 0)
        return LSI_ERROR;
    const char *q = static_cast<const char *>(std::memchr(uri, '?', static_cast<size_t>(uri_len)));
    if (q) {
        int plen = static_cast<int>(q - uri);
        if (plen <= 0)
            return LSI_ERROR;
        int qlen = uri_len - plen - 1;
        return lsi_session_set_uri_internal_qs(session, uri, plen, qlen > 0 ? (q + 1) : nullptr,
                                               qlen, qlen == 0 ? 1 : 0);
    }
    auto *m = to_mock(session);
    std::string path(uri, static_cast<size_t>(uri_len));
    if (m->org_uri_.empty() && !m->request_uri_.empty())
        m->org_uri_ = m->request_uri_;
    m->request_uri_ = path;
    m->internal_uri_ = path;
    return LSI_OK;
}

int lsi_session_set_uri_internal_qs(lsi_session_t *session, const char *uri, int uri_len,
                                    const char *qs, int qs_len, int delete_qs)
{
    if (!session || !uri || uri_len <= 0)
        return LSI_ERROR;
    auto *m = to_mock(session);
    if (!delete_qs && qs && qs_len > 0 && m->max_set_uri_qs_len_ > 0 &&
        static_cast<size_t>(uri_len) + 1u + static_cast<size_t>(qs_len) > m->max_set_uri_qs_len_) {
        return LSI_ERROR;
    }
    std::string path(uri, static_cast<size_t>(uri_len));
    if (m->org_uri_.empty() && !m->request_uri_.empty())
        m->org_uri_ = m->request_uri_;
    m->request_uri_ = path;
    if (!delete_qs && qs && qs_len > 0) {
        std::string q(qs, static_cast<size_t>(qs_len));
        m->internal_uri_ = path + "?" + q;
        m->query_string_ = q;
    } else {
        m->internal_uri_ = path;
        if (delete_qs)
            m->query_string_.clear();
    }
    return LSI_OK;
}

/* ---- v2: path + query rewrite (BotChallenge __lhc cleanup) ---- */

int lsi_session_rewrite_uri_qs(lsi_session_t *session, const char *uri, int uri_len, const char *qs,
                               int qs_len, int delete_qs)
{
    if (!session || !uri || uri_len <= 0)
        return LSI_ERROR;
    auto *m = to_mock(session);
    m->rewrite_uri_ = std::string(uri, static_cast<size_t>(uri_len));
    m->rewrite_qs_ = (delete_qs || !qs || qs_len <= 0)
                         ? std::string()
                         : std::string(qs, static_cast<size_t>(qs_len));
    m->rewrite_delete_qs_ = delete_qs ? 1 : 0;
    m->rewrite_called_++;
    return LSI_OK;
}

int lsi_session_redirect_uri_qs(lsi_session_t *session, const char *uri, int uri_len,
                                const char *qs, int qs_len, int delete_qs)
{
    if (!session || !uri || uri_len <= 0)
        return LSI_ERROR;
    auto *m = to_mock(session);
    m->redirect302_uri_ = std::string(uri, static_cast<size_t>(uri_len));
    m->redirect302_qs_ = (delete_qs || !qs || qs_len <= 0)
                             ? std::string()
                             : std::string(qs, static_cast<size_t>(qs_len));
    m->redirect302_delete_qs_ = delete_qs ? 1 : 0;
    m->redirect302_called_++;
    return LSI_OK;
}

/* ---- v2: File existence check ---- */

int lsi_session_file_exists(lsi_session_t *session, const char *path)
{
    if (!session || !path)
        return 0;
    auto *m = to_mock(session);
    return m->existing_files_.count(std::string(path)) > 0 ? 1 : 0;
}

int lsi_session_probe_regular_file(lsi_session_t *session, const char *path)
{
    if (!session || !path || !path[0])
        return -1;
    struct stat st;
    if (stat(path, &st) == 0)
        return S_ISREG(st.st_mode) ? 1 : 0;
    auto *m = to_mock(session);
    std::string p(path);
    auto it = m->existing_files_.find(p);
    if (it != m->existing_files_.end() && it->second)
        return 1;
    std::string prefix = p + "/";
    for (const auto &kv : m->existing_files_) {
        if (kv.second && kv.first.compare(0, prefix.size(), prefix) == 0)
            return 0;
    }
    return -1;
}

int lsi_session_get_file_path_by_uri(lsi_session_t *session, const char *uri, int uri_len,
                                     char *out, int out_cap)
{
    if (!session || !uri || uri_len <= 0 || !out || out_cap <= 0)
        return -1;
    auto *m = to_mock(session);
    std::string u(uri, static_cast<size_t>(uri_len));
    const std::pair<std::string, std::string> *best = nullptr;
    for (const auto &ctx : m->mapped_contexts_) {
        /* Simulate OLS regex context (`exp:...` or non-prefix) -> -2 */
        if (ctx.first.compare(0, 4, "exp:") == 0 || ctx.first.empty() || ctx.first[0] != '/' ||
            ctx.first.back() != '/') {
            return -2;
        }
        if (u.compare(0, ctx.first.size(), ctx.first) == 0 &&
            (!best || ctx.first.size() > best->first.size())) {
            best = &ctx;
        }
    }
    if (!best)
        return -1;
    std::string mapped = best->second + u.substr(best->first.size());
    if (mapped.size() >= static_cast<size_t>(out_cap))
        return -1;
    memcpy(out, mapped.data(), mapped.size());
    out[mapped.size()] = '\0';
    return static_cast<int>(mapped.size());
}

int lsi_session_get_script_filename(lsi_session_t *session, char *out, int out_cap)
{
    (void)session;
    if (!out || out_cap <= 1)
        return -1;
    out[0] = '\0';
    return 0;
}

int lsi_session_suffix_is_script(lsi_session_t *session, const char *suffix)
{
    if (!session || !suffix || !suffix[0])
        return 0;
    auto *m = to_mock(session);
    auto it = m->suffix_mimes_.find(std::string(suffix));
    if (it == m->suffix_mimes_.end())
        return (strcasecmp(suffix, "php") == 0) ? 1 : 0;
    return (strncasecmp(it->second.c_str(), "application/x-httpd-", 20) == 0 &&
            strcasestr(it->second.c_str(), "-source") == nullptr)
               ? 1
               : 0;
}

/* ---- v2: Request method ---- */

const char *lsi_session_get_method(lsi_session_t *session, int *len)
{
    if (!session) {
        if (len)
            *len = 0;
        return nullptr;
    }
    auto *m = to_mock(session);
    if (m->method_.empty()) {
        if (len)
            *len = 0;
        return nullptr;
    }
    if (len)
        *len = static_cast<int>(m->method_.size());
    return m->method_.c_str();
}

/* ---- v2: Query string ---- */

const char *lsi_session_get_query_string(lsi_session_t *session, int *len)
{
    if (!session) {
        if (len)
            *len = 0;
        return nullptr;
    }
    auto *m = to_mock(session);
    if (m->query_string_.empty()) {
        if (len)
            *len = 0;
        return nullptr;
    }
    if (len)
        *len = static_cast<int>(m->query_string_.size());
    return m->query_string_.c_str();
}

/* ---- v2: Authorization header ---- */

const char *lsi_session_get_auth_header(lsi_session_t *session, int *len)
{
    if (!session) {
        if (len)
            *len = 0;
        return nullptr;
    }
    auto *m = to_mock(session);
    if (m->auth_header_.empty()) {
        if (len)
            *len = 0;
        return nullptr;
    }
    if (len)
        *len = static_cast<int>(m->auth_header_.size());
    return m->auth_header_.c_str();
}

/* ---- v2: WWW-Authenticate header ---- */

int lsi_session_set_www_authenticate(lsi_session_t *session, const char *realm, int realm_len)
{
    if (!session || !realm || realm_len <= 0)
        return LSI_ERROR;
    auto *m = to_mock(session);
    m->www_authenticate_ =
        "Basic realm=\"" + std::string(realm, static_cast<size_t>(realm_len)) + "\"";
    return LSI_OK;
}

const char *lsi_session_get_req_handler_type(lsi_session_t *session)
{
    if (!session)
        return nullptr;
    auto *m = to_mock(session);
    const std::string &ht = m->get_req_handler_type();
    return ht.empty() ? nullptr : ht.c_str();
}

const char *lsi_session_get_req_file_path(lsi_session_t *session, int *len)
{
    if (len)
        *len = 0;
    if (!session)
        return nullptr;
    auto *m = to_mock(session);
    const std::string &fp = m->get_req_file_path();
    if (fp.empty())
        return nullptr;
    if (len)
        *len = static_cast<int>(fp.size());
    return fp.c_str();
}

/* ---- Per-session module data (LSI_DATA_HTTP, etc.) ---- */

int lsi_init_module_data(const lsi_module_t *module, lsi_datarelease_pf release_cb, int level)
{
    if (!module || level < 0 || level >= LSI_DATA_COUNT)
        return LSI_ERROR;
    g_module_data_release[level] = release_cb;
    return LSI_OK;
}

void *lsi_session_get_module_data(lsi_session_t *session, const lsi_module_t *module, int level)
{
    if (!session || !module || level < 0 || level >= LSI_DATA_COUNT)
        return nullptr;
    return to_mock(session)->module_data_[level];
}

int lsi_session_set_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                void *data)
{
    if (!session || !module || level < 0 || level >= LSI_DATA_COUNT)
        return LSI_ERROR;
    to_mock(session)->module_data_[level] = data;
    return LSI_OK;
}

void lsi_session_free_module_data(lsi_session_t *session, const lsi_module_t *module, int level,
                                  lsi_datarelease_pf release_cb)
{
    if (!session || !module || level < 0 || level >= LSI_DATA_COUNT)
        return;
    auto *m = to_mock(session);
    void *p = m->module_data_[level];
    m->module_data_[level] = nullptr;
    if (p) {
        lsi_datarelease_pf cb = release_cb ? release_cb : g_module_data_release[level];
        if (cb)
            cb(p);
    }
}

} /* extern "C" */
