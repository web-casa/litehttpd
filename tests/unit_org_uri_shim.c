/**
 * unit_org_uri_shim.c - Minimal real-ls.h helper to test g_api->get_req_org_uri
 * paths in unit_tests without conflicting with mock_lsiapi.h.
 */
#include "ls.h"
#include <string.h>

static lsi_api_t g_fake_api;
static const char *g_fake_org_uri = NULL;
static const lsi_api_t *g_saved_api = NULL;

static int fake_get_req_org_uri(const lsi_session_t *session, char *buf, int max_len)
{
    (void)session;
    if (!g_fake_org_uri || !buf || max_len <= 0)
        return 0;
    size_t n = strlen(g_fake_org_uri);
    if (n >= (size_t)max_len)
        n = (size_t)max_len - 1;
    memcpy(buf, g_fake_org_uri, n);
    buf[n] = '\0';
    return (int)n;
}

void lht_test_set_fake_org_uri(const char *uri)
{
    if (uri) {
        if (!g_saved_api)
            g_saved_api = g_api;
        memset(&g_fake_api, 0, sizeof(g_fake_api));
        g_fake_api.get_req_org_uri = fake_get_req_org_uri;
        g_fake_org_uri = uri;
        g_api = &g_fake_api;
    } else {
        g_api = g_saved_api;
        g_saved_api = NULL;
        g_fake_org_uri = NULL;
    }
}
