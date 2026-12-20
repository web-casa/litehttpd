package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/alerts"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/diag"
	"github.com/web-casa/litehttpd/admin/internal/firewalld"
	"github.com/web-casa/litehttpd/admin/internal/healthmon"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/site"
	"github.com/web-casa/litehttpd/admin/internal/telemetry"
)

func TestV33OpenAPIParityAndRouteCount(t *testing.T) {
	srv, _, _, _ := newV32TestServer(t)
	h := srv.Handler()
	_, tokVal, err := srv.Auth.CreateAPIToken("openapi-v33", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rec := doV32Req(h, http.MethodGet, "/api/v1/openapi.json", nil, nil, "", "Bearer "+tokVal)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/openapi.json failed (%d): %s", rec.Code, rec.Body.String())
	}
	if err := openapi.ValidateParity(rec.Body.Bytes(), srv.RouteDescriptors()); err != nil {
		t.Fatalf("OpenAPI parity failed against live server descriptors: %v", err)
	}
	if err := openapi.ValidateParity(rec.Body.Bytes(), DefaultRouteDescriptors()); err != nil {
		t.Fatalf("OpenAPI parity failed against DefaultRouteDescriptors: %v", err)
	}
	if got := len(srv.RouteDescriptors()); got != 135 {
		t.Fatalf("expected 135 total routes (80 legacy + 39 v3.3.0 + 16 v3.4.0), got %d", got)
	}
}

func TestV33SixScopePermissionMatrix(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Seed a proxy site for site-scoped routes.
	pRec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
		"name":   "v33-px",
		"domain": "v33.example.test",
		"target": "http://127.0.0.1:8088",
	}, cookie, csrf, "")
	if pRec.Code != http.StatusCreated {
		t.Fatalf("seed proxy failed (%d): %s", pRec.Code, pRec.Body.String())
	}

	tokens := make(map[string]string)
	for _, sc := range auth.AllScopes() {
		_, val, err := srv.Auth.CreateAPIToken("v33-"+strings.ReplaceAll(sc, ":", "-"), []string{sc}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		tokens[sc] = "Bearer " + val
	}

	type matrixCase struct {
		method    string
		path      string
		wantScope string
		csrf      bool
		body      any
	}
	cases := []matrixCase{
		// Access Lists
		{http.MethodGet, "/api/v1/access-lists", auth.ScopeRead, false, nil},
		{http.MethodPost, "/api/v1/access-lists", auth.ScopeDefenseWrite, true, map[string]any{"name": "m-al", "ip_mode": "off"}},
		{http.MethodPut, "/api/v1/access-lists/al_000000000000", auth.ScopeDefenseWrite, true, map[string]any{"description": "x"}},
		{http.MethodDelete, "/api/v1/access-lists/al_000000000000", auth.ScopeDefenseWrite, true, nil},
		{http.MethodPost, "/api/v1/access-lists/al_000000000000/users", auth.ScopeDefenseWrite, true, map[string]any{"username": "u1", "password": "pw"}},
		{http.MethodDelete, "/api/v1/access-lists/al_000000000000/users/u1", auth.ScopeDefenseWrite, true, nil},
		{http.MethodPost, "/api/v1/access-lists/al_000000000000/keys", auth.ScopeDefenseWrite, true, map[string]any{"label": "k1"}},
		{http.MethodDelete, "/api/v1/access-lists/al_000000000000/keys/lhtk_00000000", auth.ScopeDefenseWrite, true, nil},
		{http.MethodPut, "/api/v1/sites/v33-px/access-list", auth.ScopeDefenseWrite, true, map[string]any{"access_list_id": ""}},
		// HealthMon
		{http.MethodGet, "/api/v1/healthmon/status", auth.ScopeRead, false, nil},
		{http.MethodGet, "/api/v1/healthmon/history?site=v33-px", auth.ScopeRead, false, nil},
		{http.MethodGet, "/api/v1/healthmon/config/v33-px", auth.ScopeRead, false, nil},
		{http.MethodPut, "/api/v1/healthmon/config/v33-px", auth.ScopeProxyWrite, true, healthmon.DefaultSiteConfig()},
		{http.MethodPost, "/api/v1/healthmon/probe/v33-px", auth.ScopeDiagRead, true, nil},
		// Telemetry / Prometheus
		{http.MethodGet, "/api/v1/telemetry/rtreport", auth.ScopeRead, false, nil},
		{http.MethodGet, "/api/v1/telemetry/series?tier=1h", auth.ScopeRead, false, nil},
		{http.MethodGet, "/api/v1/metrics/prometheus", auth.ScopeRead, false, nil},
		// Access Log SSE (use invalid status filter so authorized check completes immediately without hanging)
		{http.MethodGet, "/api/v1/diag/access-log/stream?status=bad", auth.ScopeDiagRead, false, nil},
		// Firewalld Whitelist
		{http.MethodGet, "/api/v1/firewalld/whitelist", auth.ScopeDiagRead, false, nil},
		{http.MethodPost, "/api/v1/firewalld/whitelist", auth.ScopeDefenseWrite, true, map[string]any{"target": "198.51.100.1"}},
		{http.MethodDelete, "/api/v1/firewalld/whitelist", auth.ScopeDefenseWrite, true, map[string]any{"target": "198.51.100.1"}},
		// Alerts Center
		{http.MethodGet, "/api/v1/alerts/channels", auth.ScopeRead, false, nil},
		{http.MethodPost, "/api/v1/alerts/channels", auth.ScopeAdmin, true, map[string]any{"name": "ch", "type": "telegram"}},
		{http.MethodPut, "/api/v1/alerts/channels/alch_0000000000000000", auth.ScopeAdmin, true, map[string]any{"name": "ch"}},
		{http.MethodDelete, "/api/v1/alerts/channels/alch_0000000000000000", auth.ScopeAdmin, true, nil},
		{http.MethodPost, "/api/v1/alerts/channels/alch_0000000000000000/test", auth.ScopeAdmin, true, nil},
		{http.MethodGet, "/api/v1/alerts/rules", auth.ScopeRead, false, nil},
		{http.MethodPut, "/api/v1/alerts/rules", auth.ScopeAdmin, true, map[string]any{"items": []alerts.Rule{}}},
		{http.MethodGet, "/api/v1/alerts/history?limit=10", auth.ScopeDiagRead, false, nil},
		// Snapshots Diff & Multi-file
		{http.MethodGet, "/api/v1/ols/snapshots/20260101T000000Z-00000000/diff", auth.ScopeDiagRead, false, nil},
		{http.MethodGet, "/api/v1/ols/snapshots/multi", auth.ScopeDiagRead, false, nil},
		{http.MethodGet, "/api/v1/ols/snapshots/multi/20260101T000000Z-00000000/diff", auth.ScopeDiagRead, false, nil},
		{http.MethodPost, "/api/v1/ols/snapshots/multi/20260101T000000Z-00000000/rollback", auth.ScopeAdmin, true, nil},
		// Config Export / Import
		{http.MethodGet, "/api/v1/config/export", auth.ScopeAdmin, false, nil},
		{http.MethodPost, "/api/v1/config/import/preview", auth.ScopeAdmin, true, map[string]any{}},
		{http.MethodPost, "/api/v1/config/import/apply", auth.ScopeAdmin, true, map[string]any{}},
		// Multi-Version LSPHP
		{http.MethodGet, "/api/v1/php/versions", auth.ScopeRead, false, nil},
		{http.MethodPost, "/api/v1/php/pools", auth.ScopeAdmin, true, map[string]any{"name": "p", "version_key": "lsphp83"}},
		{http.MethodPut, "/api/v1/sites/v33-px/php", auth.ScopeAdmin, true, map[string]any{"version_key": "lsphp83"}},
	}

	if len(cases) != 39 {
		t.Fatalf("expected 39 matrix cases for all v3.3.0 routes, got %d", len(cases))
	}

	reqIPSeq := 0
	doMatrixReq := func(method, target string, body any, ck *http.Cookie, csrfTok, authHdr string) *httptest.ResponseRecorder {
		reqIPSeq++
		octet3 := (reqIPSeq / 250) % 250
		octet4 := (reqIPSeq % 250) + 1
		var req *http.Request
		if body != nil {
			raw, _ := json.Marshal(body)
			req = httptest.NewRequest(method, target, strings.NewReader(string(raw)))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(method, target, http.NoBody)
		}
		req.RemoteAddr = fmt.Sprintf("198.51.%d.%d:45678", octet3, octet4)
		if ck != nil {
			req.AddCookie(ck)
		}
		if csrfTok != "" {
			req.Header.Set("X-CSRF-Token", csrfTok)
		}
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			// Unauthenticated -> 401.
			if rec := doMatrixReq(tc.method, tc.path, tc.body, nil, "", ""); rec.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated: got %d, want 401", rec.Code)
			}
			// Invalid Bearer header with valid Session Cookie -> 401 (never falls back).
			if rec := doMatrixReq(tc.method, tc.path, tc.body, cookie, csrf, "Bearer invalid_tok"); rec.Code != http.StatusUnauthorized {
				t.Fatalf("bad bearer with cookie: got %d, want 401", rec.Code)
			}
			// Session write without CSRF -> 403.
			if tc.csrf {
				if rec := doMatrixReq(tc.method, tc.path, tc.body, cookie, "", ""); rec.Code != http.StatusForbidden {
					t.Fatalf("session write without CSRF: got %d, want 403", rec.Code)
				}
			}
			// Every scope check.
			for _, sc := range auth.AllScopes() {
				rec := doMatrixReq(tc.method, tc.path, tc.body, nil, "", tokens[sc])
				allowed := sc == auth.ScopeAdmin || sc == tc.wantScope
				if !allowed {
					if rec.Code != http.StatusForbidden {
						t.Fatalf("scope %q should get 403 (want %q), got %d: %s", sc, tc.wantScope, rec.Code, rec.Body.String())
					}
					continue
				}
				if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
					t.Fatalf("authorized scope %q (want %q) unexpectedly got %d: %s", sc, tc.wantScope, rec.Code, rec.Body.String())
				}
			}
		})
	}
}

func TestV33AccessListsCRUDAndForceUnbind(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Create proxy site.
	pRec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
		"name":   "al-site",
		"domain": "al.example.test",
		"target": "http://127.0.0.1:8081",
	}, cookie, csrf, "")
	if pRec.Code != http.StatusCreated {
		t.Fatalf("create proxy failed (%d): %s", pRec.Code, pRec.Body.String())
	}

	// Create Access List with IP rule, Basic User, and API Key.
	cRec := doV32Req(h, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":           "internal-gate",
		"description":    "gate",
		"ip_mode":        "allow",
		"presets":        []string{accesslist.PresetLoopback},
		"basic_users":    []map[string]any{{"username": "alice", "password": "StrongPassword!1"}},
		"api_key_labels": []string{"ci"},
		"path_prefixes":  []string{"/admin"},
	}, cookie, csrf, "")
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create access list failed (%d): %s", cRec.Code, cRec.Body.String())
	}
	var cResp struct {
		Item           accesslist.AccessList      `json:"item"`
		CreatedAPIKeys []accesslist.CreatedAPIKey `json:"created_api_keys"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &cResp); err != nil {
		t.Fatal(err)
	}
	if cResp.Item.ID == "" || len(cResp.CreatedAPIKeys) != 1 || cResp.CreatedAPIKeys[0].Secret == "" {
		t.Fatalf("unexpected create response: %+v", cResp)
	}
	if strings.Contains(cRec.Body.String(), "StrongPassword!1") || strings.Contains(cRec.Body.String(), "$6$") {
		t.Fatalf("create response leaked password or hash: %s", cRec.Body.String())
	}
	alID := cResp.Item.ID

	// List includes presets.
	lRec := doV32Req(h, http.MethodGet, "/api/v1/access-lists", nil, cookie, "", "")
	if lRec.Code != http.StatusOK || !strings.Contains(lRec.Body.String(), "private_rfc1918") {
		t.Fatalf("list access lists failed (%d): %s", lRec.Code, lRec.Body.String())
	}

	// Bind to site -> writes realm + htpasswd outside docroot.
	bRec := doV32Req(h, http.MethodPut, "/api/v1/sites/al-site/access-list", map[string]any{
		"access_list_id": alID,
	}, cookie, csrf, "")
	if bRec.Code != http.StatusOK {
		t.Fatalf("bind access list failed (%d): %s", bRec.Code, bRec.Body.String())
	}
	htPath := filepath.Join(cfg.OLSVHostsDir(), "al-site", accesslist.HtpasswdFilename)
	if _, err := os.Stat(htPath); err != nil {
		t.Fatalf("expected htpasswd outside docroot at %s: %v", htPath, err)
	}

	// Update triggers OnChange sync to bound site.
	uRec := doV32Req(h, http.MethodPut, "/api/v1/access-lists/"+alID, map[string]any{
		"description": "updated",
	}, cookie, csrf, "")
	if uRec.Code != http.StatusOK || !strings.Contains(uRec.Body.String(), `"al-site"`) {
		t.Fatalf("update access list failed (%d): %s", uRec.Code, uRec.Body.String())
	}

	// Add/delete user + issue/revoke API key.
	if rec := doV32Req(h, http.MethodPost, "/api/v1/access-lists/"+alID+"/users", map[string]any{
		"username": "bob",
		"password": "BobPassword!1",
	}, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("upsert user failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/access-lists/"+alID+"/users/bob", nil, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete user failed (%d): %s", rec.Code, rec.Body.String())
	}
	kRec := doV32Req(h, http.MethodPost, "/api/v1/access-lists/"+alID+"/keys", map[string]any{"label": "bot"}, cookie, csrf, "")
	if kRec.Code != http.StatusCreated {
		t.Fatalf("create key failed (%d): %s", kRec.Code, kRec.Body.String())
	}
	var kResp struct {
		CreatedKey accesslist.CreatedAPIKey `json:"created_key"`
	}
	_ = json.Unmarshal(kRec.Body.Bytes(), &kResp)
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/access-lists/"+alID+"/keys/"+kResp.CreatedKey.Entry.ID, nil, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete key failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Delete without force -> 409 Conflict with referenced_sites.
	dRefRec := doV32Req(h, http.MethodDelete, "/api/v1/access-lists/"+alID, nil, cookie, csrf, "")
	if dRefRec.Code != http.StatusConflict || !strings.Contains(dRefRec.Body.String(), "referenced_sites") || !strings.Contains(dRefRec.Body.String(), "al-site") {
		t.Fatalf("expected 409 with referenced_sites, got %d: %s", dRefRec.Code, dRefRec.Body.String())
	}

	// Delete with force=true -> unbinds site and deletes.
	dForceRec := doV32Req(h, http.MethodDelete, "/api/v1/access-lists/"+alID+"?force=true", nil, cookie, csrf, "")
	if dForceRec.Code != http.StatusOK || !strings.Contains(dForceRec.Body.String(), `"deleted":true`) || !strings.Contains(dForceRec.Body.String(), "al-site") {
		t.Fatalf("expected force delete ok, got %d: %s", dForceRec.Code, dForceRec.Body.String())
	}
	if _, err := os.Stat(htPath); !os.IsNotExist(err) {
		t.Fatalf("expected htpasswd removed after force unbind, err=%v", err)
	}
}

func TestV33HealthMonTelemetryAndPrometheus(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Create proxy with header_preset & clear_header_preset check.
	pRec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
		"name":          "hm-site",
		"domain":        "hm.example.test",
		"target":        "http://127.0.0.1:9091",
		"header_preset": "strict_security",
	}, cookie, csrf, "")
	if pRec.Code != http.StatusCreated || !strings.Contains(pRec.Body.String(), `"header_preset":"strict_security"`) {
		t.Fatalf("create proxy with header_preset failed (%d): %s", pRec.Code, pRec.Body.String())
	}
	uRec := doV32Req(h, http.MethodPut, "/api/v1/proxies/hm-site", map[string]any{
		"domain":              "hm.example.test",
		"clear_header_preset": true,
	}, cookie, csrf, "")
	if uRec.Code != http.StatusOK || strings.Contains(uRec.Body.String(), `"header_preset":"strict_security"`) {
		t.Fatalf("clear_header_preset failed (%d): %s", uRec.Code, uRec.Body.String())
	}

	// HealthMon config/probe/status/history.
	srv.HealthMon.ProbeFunc = func(_ context.Context, _ site.Backend, _ healthmon.SiteConfig) healthmon.ProbeResult {
		return healthmon.ProbeResult{Healthy: true, StatusCode: 200, RTMs: 12}
	}
	cfgPut := healthmon.DefaultSiteConfig()
	cfgPut.HealthPath = "/healthz"
	if rec := doV32Req(h, http.MethodPut, "/api/v1/healthmon/config/hm-site", cfgPut, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("put healthmon config failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/healthmon/config/hm-site", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/healthz") {
		t.Fatalf("get healthmon config failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/healthmon/probe/hm-site", nil, cookie, csrf, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"last_status_code":200`) {
		t.Fatalf("probe site failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/healthmon/status", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hm-site") {
		t.Fatalf("healthmon status failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/healthmon/history?site=hm-site", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"buckets"`) {
		t.Fatalf("healthmon history failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/healthmon/history", nil, cookie, "", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when site query missing, got %d", rec.Code)
	}

	// RTReport fixture in isolated temp dir.
	rtDir := t.TempDir()
	if err := os.Chmod(rtDir, 0o750); err != nil {
		t.Fatal(err)
	}
	rtContent := strings.Join([]string{
		"VERSION: OpenLiteSpeed 1.9.6",
		"UPTIME: 00:05:10",
		"BPS_IN: 100, BPS_OUT: 200, SSL_BPS_IN: 50, SSL_BPS_OUT: 60",
		"MAXCONN: 1000, MAXSSL_CONN: 500, PLAINCONN: 2, AVAILCONN: 998, IDLECONN: 1, SSLCONN: 3, AVAILSSL: 497",
		"REQ_RATE []: REQ_PROCESSING: 1, REQ_PER_SEC: 12.5, TOT_REQS: 42, PUB_CACHE_HITS_PER_SEC: 2.0, TOTAL_PUB_CACHE_HITS: 8, PRIVATE_CACHE_HITS_PER_SEC: 0, TOTAL_PRIVATE_CACHE_HITS: 0, STATIC_HITS_PER_SEC: 1.0, TOTAL_STATIC_HITS: 5",
		"REQ_RATE [hm-site]: REQ_PROCESSING: 1, REQ_PER_SEC: 12.5, TOT_REQS: 42, PUB_CACHE_HITS_PER_SEC: 2.0, TOTAL_PUB_CACHE_HITS: 8, PRIVATE_CACHE_HITS_PER_SEC: 0, TOTAL_PRIVATE_CACHE_HITS: 0, STATIC_HITS_PER_SEC: 1.0, TOTAL_STATIC_HITS: 5",
		"EOF",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(rtDir, ".rtreport"), []byte(rtContent), 0o640); err != nil {
		t.Fatal(err)
	}
	srv.RTReportDir = rtDir
	_ = cfg

	rtRec := doV32Req(h, http.MethodGet, "/api/v1/telemetry/rtreport", nil, cookie, "", "")
	if rtRec.Code != http.StatusOK || !strings.Contains(rtRec.Body.String(), `"tot_reqs":42`) || !strings.Contains(rtRec.Body.String(), `"worker_files":1`) {
		t.Fatalf("rtreport failed (%d): %s", rtRec.Code, rtRec.Body.String())
	}

	// Telemetry series + invalid tier.
	srv.Telemetry.RecordSample(time.Now().Unix(), telemetry.Sample{HasRT: true, RT: shm.RTReportSnapshot{GlobalReqRate: shm.RTReqRate{ReqPerSec: 9.5, TotReqs: 100}}})
	sRec := doV32Req(h, http.MethodGet, "/api/v1/telemetry/series?tier=1h", nil, cookie, "", "")
	if sRec.Code != http.StatusOK || !strings.Contains(sRec.Body.String(), `"rps":9.5`) {
		t.Fatalf("telemetry series failed (%d): %s", sRec.Code, sRec.Body.String())
	}
	if badRec := doV32Req(h, http.MethodGet, "/api/v1/telemetry/series?tier=99d", nil, cookie, "", ""); badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid tier, got %d", badRec.Code)
	}

	// Prometheus exposition format & Content-Type.
	promRec := doV32Req(h, http.MethodGet, "/api/v1/metrics/prometheus", nil, cookie, "", "")
	if promRec.Code != http.StatusOK {
		t.Fatalf("prometheus failed (%d): %s", promRec.Code, promRec.Body.String())
	}
	if ct := promRec.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("unexpected prometheus Content-Type %q", ct)
	}
	body := promRec.Body.String()
	for _, want := range []string{"litehttpd_ols_running", "litehttpd_ols_req_per_sec 12.5", "litehttpd_upstream_healthy", "litehttpd_alerts_sent_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("prometheus output missing %q:\n%s", want, body)
		}
	}
}

func TestV33AccessLogSSEAndFirewalldWhitelist(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)

	// Setup valid access log file under <olsRoot>/logs/access.log.
	logPath := filepath.Join(cfg.OLSRoot, "logs", "access.log")
	if err := os.WriteFile(logPath, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	_, tokVal, err := srv.Auth.CreateAPIToken("sse-diag", []string{auth.ScopeDiagRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/diag/access-log/stream?status=4xx", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tokVal)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE open failed: %d", resp.StatusCode)
	}

	br := bufio.NewReader(resp.Body)
	// First event is stats (after log tailer opened file).
	line1, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line1, "event: stats") {
		t.Fatalf("expected initial event: stats, got %q err=%v", line1, err)
	}
	_, _ = br.ReadString('\n') // data line
	_, _ = br.ReadString('\n') // blank line

	// Append a 200 line (should be filtered out) and a 404 line (should arrive).
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("203.0.113.10 - - [20/Dec/2026:12:00:00 +0000] \"GET /ok HTTP/1.1\" 200 123 \"-\" \"curl\"\n")
	_, _ = f.WriteString("203.0.113.20 - - [20/Dec/2026:12:00:01 +0000] \"GET /secret?token=abc HTTP/1.1\" 404 45 \"-\" \"curl\"\n")
	_ = f.Close()

	evLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(evLine, "event: log") {
		t.Fatalf("expected filtered event: log, got %q err=%v", evLine, err)
	}
	dataLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dataLine, "203.0.113.20") || strings.Contains(dataLine, "token=abc") {
		t.Fatalf("unexpected SSE log payload (must include 404 IP and strip query): %s", dataLine)
	}
	cancel()

	// Concurrency cap returns 429 when exceeded (per-principal cap = 2).
	srv2 := diag.NewAccessLogStreamer(time.Minute)
	c1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	_, _, _, clean1, err1 := srv2.SubscribeWithStats(c1, diag.StreamOptions{BaseRoot: filepath.Join(cfg.OLSRoot, "logs"), RelPath: "access.log", PrincipalKey: "session:admin"})
	if clean1 != nil {
		defer clean1()
	}
	_, _, _, clean2, err2 := srv2.SubscribeWithStats(c1, diag.StreamOptions{BaseRoot: filepath.Join(cfg.OLSRoot, "logs"), RelPath: "access.log", PrincipalKey: "session:admin"})
	if clean2 != nil {
		defer clean2()
	}
	if err1 != nil || err2 != nil {
		t.Fatalf("first two subscriptions should succeed: %v %v", err1, err2)
	}
	srv.AccessLog = srv2
	c3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	capReq := httptest.NewRequest(http.MethodGet, "/api/v1/diag/access-log/stream", http.NoBody).WithContext(c3)
	capReq.AddCookie(cookie)
	capRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(capRec, capReq)
	if capRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd concurrent stream for same principal, got %d: %s", capRec.Code, capRec.Body.String())
	}

	// Mock firewalld UDS server for whitelist tests.
	sockDir, err := os.MkdirTemp("/tmp", "fwv33-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(sockDir) }()
	sockPath := filepath.Join(sockDir, "fw.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				cmd := sc.Text()
				switch {
				case cmd == "wlj":
					_, _ = fmt.Fprintln(c, `{"entries":[{"target":"127.0.0.1","origin":"builtin","added_at":0,"note":""}],"dynamic_count":0,"static_count":1}`)
				case strings.HasPrefix(cmd, "wa,203.0.113.5,") && !strings.HasSuffix(cmd, ",force"):
					_, _ = fmt.Fprintln(c, "err parent_ban_conflict 203.0.113.0/24")
				case strings.HasPrefix(cmd, "wa,") && strings.HasSuffix(cmd, ",force"):
					_, _ = fmt.Fprintln(c, "ok wa 203.0.113.5")
				case cmd == "wd,203.0.113.5":
					_, _ = fmt.Fprintln(c, "ok wd 203.0.113.5")
				case cmd == "wd,127.0.0.1":
					_, _ = fmt.Fprintln(c, "err protected")
				case cmd == "wd,198.51.100.99":
					_, _ = fmt.Fprintln(c, "err not_found")
				default:
					_, _ = fmt.Fprintln(c, "err unknown")
				}
			}(conn)
		}
	}()
	srv.Cfg.FirewalldSock = sockPath
	srv.FWD = newTestFWDClient(sockPath)
	h := srv.Handler()

	if rec := doV32Req(h, http.MethodGet, "/api/v1/firewalld/whitelist", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "builtin") {
		t.Fatalf("whitelist list failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/firewalld/whitelist", map[string]any{"target": "203.0.113.5", "note": "office"}, cookie, csrf, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on parent_ban_conflict, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/firewalld/whitelist", map[string]any{"target": "203.0.113.5", "note": "office", "force": true}, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on force whitelist add, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/firewalld/whitelist", map[string]any{"target": "203.0.113.5"}, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on whitelist delete, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/firewalld/whitelist", map[string]any{"target": "127.0.0.1"}, cookie, csrf, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on protected delete, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/firewalld/whitelist", map[string]any{"target": "198.51.100.99"}, cookie, csrf, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing delete, got %d: %s", rec.Code, rec.Body.String())
	}
}

func newTestFWDClient(sockPath string) *firewalld.Client {
	return firewalld.NewClient(sockPath)
}

func TestV33SnapshotsDiffRollbackAndPathEscape(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Single-file snapshot diff (normal).
	confPath := cfg.OLSConfigPath()
	meta, err := srv.Store.SaveSnapshot(confPath, []byte("httpdWorkers 1\n"), nil, "before")
	if err != nil {
		t.Fatal(err)
	}
	dRec := doV32Req(h, http.MethodGet, "/api/v1/ols/snapshots/"+meta.ID+"/diff", nil, cookie, "", "")
	if dRec.Code != http.StatusOK || !strings.Contains(dRec.Body.String(), "httpdWorkers 2") || !strings.Contains(dRec.Body.String(), "-httpdWorkers 1") {
		t.Fatalf("single snapshot diff failed (%d): %s", dRec.Code, dRec.Body.String())
	}

	// Path traversal / arbitrary file read rejection.
	evilMeta, err := srv.Store.SaveSnapshot("/etc/passwd", []byte("fake"), nil, "evil")
	if err != nil {
		t.Fatal(err)
	}
	evilRec := doV32Req(h, http.MethodGet, "/api/v1/ols/snapshots/"+evilMeta.ID+"/diff", nil, cookie, "", "")
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for arbitrary file snapshot diff, got %d: %s", evilRec.Code, evilRec.Body.String())
	}

	// Install fake lswsctrl + ProbeFn because olsconf.RollbackMulti does not inherit SkipReload.
	lswsctrlPath := filepath.Join(cfg.OLSRoot, "bin", "lswsctrl")
	if merr := os.MkdirAll(filepath.Dir(lswsctrlPath), 0o755); merr != nil {
		t.Fatal(merr)
	}
	if werr := os.WriteFile(lswsctrlPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); werr != nil {
		t.Fatal(werr)
	}
	srv.OLS.ProbeFn = func(context.Context) error { return nil }

	// Multi-file snapshot list, diff, and rollback.
	vhPath := filepath.Join(cfg.OLSVHostsDir(), "demo", "vhconf.conf")
	if merr := os.MkdirAll(filepath.Dir(vhPath), 0o755); merr != nil {
		t.Fatal(merr)
	}
	if werr := os.WriteFile(vhPath, []byte("docRoot /var/www/demo\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	applyRes, err := srv.OLS.ApplyMulti(context.Background(), olsconf.MultiApplyRequest{
		Changes: []olsconf.FileChange{
			{Path: vhPath, Content: []byte("docRoot /var/www/demo-v2\n"), Perm: 0o644},
		},
		Note: "multi-v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	listRec := doV32Req(h, http.MethodGet, "/api/v1/ols/snapshots/multi", nil, cookie, "", "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), applyRes.SnapshotID) {
		t.Fatalf("list multi snapshots failed (%d): %s", listRec.Code, listRec.Body.String())
	}
	mdRec := doV32Req(h, http.MethodGet, "/api/v1/ols/snapshots/multi/"+applyRes.SnapshotID+"/diff", nil, cookie, "", "")
	if mdRec.Code != http.StatusOK || !strings.Contains(mdRec.Body.String(), `"status":"modified"`) {
		t.Fatalf("multi snapshot diff failed (%d): %s", mdRec.Code, mdRec.Body.String())
	}
	rbRec := doV32Req(h, http.MethodPost, "/api/v1/ols/snapshots/multi/"+applyRes.SnapshotID+"/rollback", nil, cookie, csrf, "")
	if rbRec.Code != http.StatusOK || !strings.Contains(rbRec.Body.String(), `"rolled_back":true`) {
		t.Fatalf("multi snapshot rollback failed (%d): %s", rbRec.Code, rbRec.Body.String())
	}
	restored, err := os.ReadFile(vhPath)
	if err != nil || string(restored) != "docRoot /var/www/demo\n" {
		t.Fatalf("unexpected vhconf after rollback: %q err=%v", string(restored), err)
	}
}

func TestV33ConfigBundleExportPreviewApplyAndDrift(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Seed an access list with secret credentials + a proxy site referencing it.
	alRec := doV32Req(h, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":        "exp-al",
		"ip_mode":     "allow",
		"presets":     []string{accesslist.PresetLoopback},
		"basic_users": []map[string]any{{"username": "ops", "password": "SuperSecretExportPassword!"}},
	}, cookie, csrf, "")
	if alRec.Code != http.StatusCreated {
		t.Fatalf("create al failed (%d): %s", alRec.Code, alRec.Body.String())
	}
	var alResp struct {
		Item accesslist.AccessList `json:"item"`
	}
	_ = json.Unmarshal(alRec.Body.Bytes(), &alResp)

	if rec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
		"name":   "exp-site",
		"domain": "exp.example.test",
		"target": "http://127.0.0.1:8082",
	}, cookie, csrf, ""); rec.Code != http.StatusCreated {
		t.Fatalf("create proxy failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Export must contain zero secrets or password hashes.
	expRec := doV32Req(h, http.MethodGet, "/api/v1/config/export", nil, cookie, "", "")
	if expRec.Code != http.StatusOK {
		t.Fatalf("export failed (%d): %s", expRec.Code, expRec.Body.String())
	}
	if !strings.Contains(expRec.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("expected attachment Content-Disposition, got %q", expRec.Header().Get("Content-Disposition"))
	}
	exportedRaw := expRec.Body.Bytes()
	if strings.Contains(string(exportedRaw), "SuperSecretExportPassword!") || strings.Contains(string(exportedRaw), "$6$") || strings.Contains(string(exportedRaw), "ols_configs") {
		t.Fatalf("exported bundle leaked secret or raw OLS config:\n%s", string(exportedRaw))
	}

	// Reject raw ols_configs field on preview.
	badPayload := map[string]any{
		"bundle": map[string]any{
			"schema_version": 1,
			"ols_configs":    map[string]any{"httpd_config.conf": "extprocessor evil {}"},
		},
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/config/import/preview", badPayload, cookie, csrf, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting raw ols_configs, got %d: %s", rec.Code, rec.Body.String())
	}

	// Preview against same server with overwrite_sites=["exp-site"].
	var rawBundle json.RawMessage = exportedRaw
	prevRec := doV32Req(h, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            rawBundle,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"exp-site"},
	}, cookie, csrf, "")
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview failed (%d): %s", prevRec.Code, prevRec.Body.String())
	}
	var prevResp bundle.PreviewResult
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prevResp); err != nil {
		t.Fatal(err)
	}
	if !prevResp.CanApply {
		t.Fatalf("expected CanApply=true, got %+v", prevResp)
	}

	// Tampered preview token -> 409 Conflict.
	tampered := prevResp.PreviewToken
	tampered.Digest = strings.Repeat("a", 64)
	if rec := doV32Req(h, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            rawBundle,
		"preview_token":     tampered,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"exp-site"},
	}, cookie, csrf, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on tampered token, got %d: %s", rec.Code, rec.Body.String())
	}

	// ETag drift -> 409 Conflict.
	origHTTPD, err := os.ReadFile(cfg.OLSConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if werr := os.WriteFile(cfg.OLSConfigPath(), append(origHTTPD, []byte("# drift\n")...), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            rawBundle,
		"preview_token":     prevResp.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"exp-site"},
	}, cookie, csrf, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on ETag drift, got %d: %s", rec.Code, rec.Body.String())
	}

	// Re-preview after drift and apply cleanly.
	prevRec2 := doV32Req(h, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            rawBundle,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"exp-site"},
	}, cookie, csrf, "")
	if prevRec2.Code != http.StatusOK {
		t.Fatalf("re-preview failed (%d): %s", prevRec2.Code, prevRec2.Body.String())
	}
	var prevResp2 bundle.PreviewResult
	_ = json.Unmarshal(prevRec2.Body.Bytes(), &prevResp2)
	appRec := doV32Req(h, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            rawBundle,
		"preview_token":     prevResp2.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"exp-site"},
	}, cookie, csrf, "")
	if appRec.Code != http.StatusOK || !strings.Contains(appRec.Body.String(), `"applied":true`) {
		t.Fatalf("apply failed (%d): %s", appRec.Code, appRec.Body.String())
	}
	// Verify keep_existing preserved BasicUser password hash!
	rawAL, err := srv.AccessLists.GetRaw(alResp.Item.ID)
	if err != nil || len(rawAL.BasicUsers) != 1 || rawAL.BasicUsers[0].PasswordHash == "" {
		t.Fatalf("expected keep_existing to preserve basic user hash, got %+v err=%v", rawAL, err)
	}
}

func TestV33AlertsPHPAndExistingEndpoints(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Alerts channels CRUD (secret masked).
	cRec := doV32Req(h, http.MethodPost, "/api/v1/alerts/channels", map[string]any{
		"name": "ops-tg",
		"type": "telegram",
		"telegram": map[string]any{
			"bot_token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123456",
			"chat_id":   "-10012345",
		},
	}, cookie, csrf, "")
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create alert channel failed (%d): %s", cRec.Code, cRec.Body.String())
	}
	if strings.Contains(cRec.Body.String(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456") {
		t.Fatalf("alert channel response leaked bot_token: %s", cRec.Body.String())
	}
	var chResp struct {
		Item alerts.ChannelView `json:"item"`
	}
	_ = json.Unmarshal(cRec.Body.Bytes(), &chResp)

	if rec := doV32Req(h, http.MethodGet, "/api/v1/alerts/channels", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), chResp.Item.ID) {
		t.Fatalf("list alert channels failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/alerts/channels/"+chResp.Item.ID, map[string]any{"name": "ops-tg-2"}, cookie, csrf, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ops-tg-2") {
		t.Fatalf("update alert channel failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/alerts/rules", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "cert_expiring") {
		t.Fatalf("list alert rules failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/alerts/rules", map[string]any{
		"items": []alerts.Rule{{ID: alerts.RuleCertExpiring, Enabled: true, Severity: "warning", Threshold: 21, CooldownMinutes: 30, Channels: []string{chResp.Item.ID}}},
	}, cookie, csrf, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"threshold":21`) {
		t.Fatalf("put alert rules failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/alerts/history?limit=10", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stats"`) {
		t.Fatalf("alert history failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodDelete, "/api/v1/alerts/channels/"+chResp.Item.ID, nil, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("delete alert channel failed (%d): %s", rec.Code, rec.Body.String())
	}

	// DNS providers: dnspod & route53.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"dnspod", map[string]any{"name": "dp-cn", "type": "dnspod", "dnspod": map[string]any{"secret_id": "AKIDtest123456", "secret_key": "secretKeyTest123456", "region": "cn"}}},
		{"route53", map[string]any{"name": "r53", "type": "route53", "route53": map[string]any{"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "hosted_zone_id": "Z1234567890"}}},
	} {
		rec := doV32Req(h, http.MethodPost, "/api/v1/dns-providers", tc.body, cookie, csrf, "")
		if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), tc.name) {
			t.Fatalf("create dns provider %s failed (%d): %s", tc.name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "secretKeyTest123456") || strings.Contains(rec.Body.String(), "wJalrXUtnFEMI") {
			t.Fatalf("dns provider %s leaked secret: %s", tc.name, rec.Body.String())
		}
	}

	// diag/tls accepts check_ocsp field.
	tlsRec := doV32Req(h, http.MethodPost, "/api/v1/diag/tls", map[string]any{
		"domain":      "example.test",
		"skip_public": true,
		"check_ocsp":  true,
		"local_addr":  "127.0.0.1:1",
	}, cookie, csrf, "")
	if tlsRec.Code != http.StatusOK {
		t.Fatalf("diag/tls with check_ocsp failed (%d): %s", tlsRec.Code, tlsRec.Body.String())
	}

	// Multi-Version LSPHP detection, global pool upsert, and per-site switch.
	phpBin := filepath.Join(cfg.OLSRoot, "lsphp83", "bin", "lsphp")
	if err := os.MkdirAll(filepath.Dir(phpBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(phpBin, []byte("#!/bin/sh\necho 'PHP 8.3.12 (litespeed)'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/php/versions", nil, cookie, "", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "8.3.12") {
		t.Fatalf("php versions failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/php/pools", map[string]any{
		"name":         "pool83",
		"version_key":  "lsphp83",
		"max_conns":    10,
		"persist_conn": true,
	}, cookie, csrf, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "LHT-OLS-001") {
		t.Fatalf("php pool upsert failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":     "php-site",
		"domain":   "php.example.test",
		"template": "static",
	}, cookie, csrf, ""); rec.Code != http.StatusCreated {
		t.Fatalf("create php-site failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/php-site/php", map[string]any{
		"version_key": "lsphp83",
	}, cookie, csrf, ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"php_version":"lsphp83"`) {
		t.Fatalf("set site php version failed (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestV33HealthRecoveryBlockedAndGracefulShutdown(t *testing.T) {
	srv, _, _, _ := newV32TestServer(t)

	// Corrupt multi-tx journal so startup recovery blocks writes and surfaces recovery_blocked in /api/v1/health.
	if err := os.WriteFile(srv.Store.Path("olsconf_tx_journal.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.OLS.IsRecoveryBlocked() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rec := doV32Req(srv.Handler(), http.MethodGet, "/api/v1/health", nil, nil, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recovery_blocked":true`) {
		cancel()
		t.Fatalf("expected recovery_blocked:true in /api/v1/health, got %d: %s", rec.Code, rec.Body.String())
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe returned unexpected error on graceful shutdown: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("ListenAndServe did not shut down within 4s")
	}
}

func TestV33BundleSigningKeyAndMissingAccessListFailClosed(t *testing.T) {
	srv1, _, cookie1, csrf1 := newV32TestServer(t)
	h1 := srv1.Handler()

	// Server persisted a 32-byte 0600 bundle preview signing key.
	keyPath := srv1.Store.Path(bundleSigningKeyFile)
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("expected signing key %s: %v", keyPath, err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() < bundle.MinSigningKeyBytes {
		t.Fatalf("unexpected signing key mode=%04o size=%d", info.Mode().Perm(), info.Size())
	}

	// Seed an AccessList with BasicAuth credentials and export from srv1.
	alRec := doV32Req(h1, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":        "prod-gate",
		"ip_mode":     "allow",
		"presets":     []string{accesslist.PresetLoopback},
		"basic_users": []map[string]any{{"username": "admin", "password": "VeryStrongPassword!1"}},
	}, cookie1, csrf1, "")
	if alRec.Code != http.StatusCreated {
		t.Fatalf("create access list failed (%d): %s", alRec.Code, alRec.Body.String())
	}
	expRec := doV32Req(h1, http.MethodGet, "/api/v1/config/export", nil, cookie1, "", "")
	if expRec.Code != http.StatusOK {
		t.Fatalf("export failed (%d): %s", expRec.Code, expRec.Body.String())
	}
	exportedRaw := json.RawMessage(expRec.Body.Bytes())

	// Preview on srv1 works and produces an HMAC-signed token.
	prevRec := doV32Req(h1, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            exportedRaw,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie1, csrf1, "")
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview on srv1 failed (%d): %s", prevRec.Code, prevRec.Body.String())
	}
	var prev1 bundle.PreviewResult
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prev1); err != nil {
		t.Fatal(err)
	}
	if !prev1.CanApply {
		t.Fatalf("expected CanApply=true on same server, got %+v", prev1)
	}

	// Forged/unsigned PreviewToken (empty Digest) MUST be rejected.
	unsignedTok := prev1.PreviewToken
	unsignedTok.Digest = ""
	if rec := doV32Req(h1, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            exportedRaw,
		"preview_token":     unsignedTok,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie1, csrf1, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on unsigned PreviewToken, got %d: %s", rec.Code, rec.Body.String())
	}

	// On a fresh server lacking that AccessList, keep_existing + redacted credentials MUST fail closed.
	srv2, _, cookie2, csrf2 := newV32TestServer(t)
	h2 := srv2.Handler()

	// Cross-server token signed by srv1's key MUST also be rejected on srv2.
	if rec := doV32Req(h2, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            exportedRaw,
		"preview_token":     prev1.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie2, csrf2, ""); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 on cross-server PreviewToken, got %d: %s", rec.Code, rec.Body.String())
	}

	prev2Rec := doV32Req(h2, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            exportedRaw,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie2, csrf2, "")
	if prev2Rec.Code != http.StatusOK {
		t.Fatalf("preview on srv2 failed (%d): %s", prev2Rec.Code, prev2Rec.Body.String())
	}
	var prev2 bundle.PreviewResult
	if err := json.Unmarshal(prev2Rec.Body.Bytes(), &prev2); err != nil {
		t.Fatal(err)
	}
	if prev2.CanApply || !prev2.RequiresCredentialReentry {
		t.Fatalf("expected CanApply=false & RequiresCredentialReentry=true on fresh server with keep_existing, got %+v", prev2)
	}
	if rec := doV32Req(h2, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            exportedRaw,
		"preview_token":     prev2.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie2, csrf2, ""); rec.Code != http.StatusBadRequest && rec.Code != http.StatusConflict {
		t.Fatalf("expected 400/409 rejecting keep_existing on missing local AccessList, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestV33BundleImportReconstructionUnbindAndRollback(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()

	// Seed AccessList with BasicAuth user and attach to a site.
	alRec := doV32Req(h, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":        "app-auth",
		"ip_mode":     "allow",
		"presets":     []string{accesslist.PresetLoopback},
		"basic_users": []map[string]any{{"username": "bob", "password": "AnotherStrongPassword!2"}},
	}, cookie, csrf, "")
	if alRec.Code != http.StatusCreated {
		t.Fatalf("create access list failed (%d): %s", alRec.Code, alRec.Body.String())
	}
	var alResp struct {
		Item accesslist.AccessList `json:"item"`
	}
	if err := json.Unmarshal(alRec.Body.Bytes(), &alResp); err != nil {
		t.Fatal(err)
	}

	// Pre-create a directory with user sentinel content for a new imported site name.
	preDir := filepath.Join(cfg.SitesRoot, "pre-site", "public")
	if err := os.MkdirAll(preDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinelPath := filepath.Join(preDir, "keep.txt")
	if err := os.WriteFile(sentinelPath, []byte("do-not-delete"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Multi-backend LB + route strip_prefix + header_preset + WS + AccessList import.
	fullBundle := bundle.BundleV1{
		SchemaVersion: bundle.SchemaVersion,
		PanelVersion:  "3.3.0",
		AccessLists: []bundle.ExportedAccessList{{
			ID:                  alResp.Item.ID,
			Name:                "app-auth",
			IPMode:              "allow",
			Presets:             []string{accesslist.PresetLoopback},
			AuthRealmTitle:      "App Gate",
			BasicUsers:          []bundle.ExportedBasicUser{{Username: "bob"}},
			RedactedCredentials: true,
		}},
		Sites: []bundle.ExportedSite{{
			Name:          "lb-site",
			Domains:       []string{"lb.example.test"},
			Template:      site.TemplateProxy,
			Profile:       site.ProfileAPI,
			HeaderPreset:  site.HeaderPresetStrictSecurity,
			WebSocketPath: "/ws",
			AccessListID:  alResp.Item.ID,
			Enabled:       true,
			Backends: []bundle.ExportedBackend{
				{Scheme: "http", Address: "127.0.0.1", Port: 9001, Weight: 2, Enabled: true},
				{Scheme: "http", Address: "127.0.0.1", Port: 9002, Weight: 1, Enabled: true},
			},
			Routes: []bundle.ExportedRoute{
				{ID: "api", MatchType: "prefix", Path: "/api/", Action: "proxy", StripPrefix: true},
			},
		}},
	}
	rawFull, err := json.Marshal(fullBundle)
	if err != nil {
		t.Fatal(err)
	}
	prevRec := doV32Req(h, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            json.RawMessage(rawFull),
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview lb-site failed (%d): %s", prevRec.Code, prevRec.Body.String())
	}
	var prevRes bundle.PreviewResult
	if uerr := json.Unmarshal(prevRec.Body.Bytes(), &prevRes); uerr != nil {
		t.Fatal(uerr)
	}
	appRec := doV32Req(h, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            json.RawMessage(rawFull),
		"preview_token":     prevRes.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	if appRec.Code != http.StatusOK {
		t.Fatalf("apply lb-site failed (%d): %s", appRec.Code, appRec.Body.String())
	}
	vhBytes, err := os.ReadFile(filepath.Join(cfg.OLSVHostsDir(), "lb-site", "vhconf.conf"))
	if err != nil {
		t.Fatal(err)
	}
	vhText := string(vhBytes)
	for _, want := range []string{"type                    loadbalancer", "127.0.0.1:9001", "127.0.0.1:9002", "Strict-Transport-Security", "websocket /ws", "realm " + accesslist.RealmPrefix + alResp.Item.ID, "litehttpd:stripPrefix 1"} {
		if !strings.Contains(vhText, want) {
			t.Fatalf("reconstructed vhconf missing %q:\n%s", want, vhText)
		}
	}
	httpdBytes, err := os.ReadFile(cfg.OLSConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(httpdBytes), "map                     lb-site lb.example.test") && !strings.Contains(string(httpdBytes), "lb-site lb.example.test") {
		t.Fatalf("httpd_config.conf missing listener map for lb-site:\n%s", string(httpdBytes))
	}
	htPath := filepath.Join(cfg.OLSVHostsDir(), "lb-site", accesslist.HtpasswdFilename)
	htInfo, err := os.Stat(htPath)
	if err != nil {
		t.Fatalf("expected htpasswd %s: %v", htPath, err)
	}
	if htInfo.Mode().Perm() != 0o640 {
		t.Fatalf("expected htpasswd perm 0640, got %04o", htInfo.Mode().Perm())
	}

	// 2. Overwrite lb-site with AccessListID="" -> strips realm/accessControl & deletes htpasswd.
	unbindBundle := fullBundle
	unbindBundle.AccessLists = nil
	unbindBundle.Sites = []bundle.ExportedSite{fullBundle.Sites[0]}
	unbindBundle.Sites[0].AccessListID = ""
	rawUnbind, _ := json.Marshal(unbindBundle)
	prevUnbind := doV32Req(h, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            json.RawMessage(rawUnbind),
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"lb-site"},
	}, cookie, csrf, "")
	var prevUnbindRes bundle.PreviewResult
	_ = json.Unmarshal(prevUnbind.Body.Bytes(), &prevUnbindRes)
	appUnbind := doV32Req(h, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            json.RawMessage(rawUnbind),
		"preview_token":     prevUnbindRes.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"lb-site"},
	}, cookie, csrf, "")
	if appUnbind.Code != http.StatusOK {
		t.Fatalf("unbind apply failed (%d): %s", appUnbind.Code, appUnbind.Body.String())
	}
	vhAfter, _ := os.ReadFile(filepath.Join(cfg.OLSVHostsDir(), "lb-site", "vhconf.conf"))
	if strings.Contains(string(vhAfter), accesslist.RealmPrefix) || strings.Contains(string(vhAfter), "accessControl") {
		t.Fatalf("expected realm and accessControl stripped after unbind:\n%s", string(vhAfter))
	}
	if _, serr := os.Stat(htPath); !os.IsNotExist(serr) {
		t.Fatalf("expected htpasswd removed after unbind, stat err=%v", serr)
	}

	// 3. Rollback test: pre-existing site dir MUST NOT be deleted, .htaccess & safe tuning MUST roll back!
	lbHTPath := filepath.Join(cfg.SitesRoot, "lb-site", "public", ".htaccess")
	origHT := "# original user htaccess\n"
	if werr := os.WriteFile(lbHTPath, []byte(origHT), 0o644); werr != nil {
		t.Fatal(werr)
	}
	origHTTPD, err := os.ReadFile(cfg.OLSConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	maxConns := 4321
	failBundle := bundle.BundleV1{
		SchemaVersion: bundle.SchemaVersion,
		PanelVersion:  "3.3.0",
		Sites: []bundle.ExportedSite{
			{Name: "pre-site", Domains: []string{"pre.example.test"}, Template: site.TemplateStatic, Enabled: true},
			{Name: "brand-new", Domains: []string{"new.example.test"}, Template: site.TemplateStatic, Enabled: true},
			{Name: "lb-site", Domains: []string{"lb.example.test"}, Template: site.TemplateProxy, Profile: site.ProfileAPI, Enabled: true, Backends: []bundle.ExportedBackend{{Scheme: "http", Address: "127.0.0.1", Port: 9001, Weight: 1, Enabled: true}}},
		},
		DefensePolicies: []bundle.ExportedDefense{{
			Site:   "lb-site",
			Preset: "monitor",
			Policy: &defense.SitePolicy{RateLimitEnabled: true, RateLimitWindow: 60, RateLimitCount: 100},
		}},
		ServerTuningSafe: &bundle.SafeTuning{MaxConnections: &maxConns},
		AlertRules:       []bundle.ExportedAlertRule{{ID: alerts.RuleCertExpiring, Type: alerts.RuleCertExpiring, Enabled: true, Threshold: 14, CooldownSec: 600, Severity: "warning"}},
	}
	// Force failure in final applyAlertRulesLocked by placing a directory at alert_rules.json.
	if merr := os.MkdirAll(srv.Store.Path(bundleAlertRulesFile), 0o700); merr != nil {
		t.Fatal(merr)
	}
	rawFail, _ := json.Marshal(failBundle)
	key, err := srv.bundleSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	prevFail, err := PreviewConfigBundle(context.Background(), cfg, rawFail, bundle.PreviewOptions{
		CredentialPolicy: bundle.CredentialKeepExisting,
		OverwriteSites:   []string{"lb-site"},
		SigningKey:       key,
	})
	if err != nil {
		t.Fatalf("preview failBundle: %v", err)
	}
	_, applyErr := ApplyConfigBundle(context.Background(), srv.Store, cfg, srv.OLS, srv.Alerts, rawFail, bundle.ApplyOptions{
		CredentialPolicy: bundle.CredentialKeepExisting,
		OverwriteSites:   []string{"lb-site"},
		PreviewToken:     prevFail.PreviewToken,
		SigningKey:       key,
	})
	if applyErr == nil {
		t.Fatal("expected ApplyConfigBundle to fail when alert_rules.json is a directory")
	}
	// Pre-existing directory and sentinel file MUST remain intact.
	if data, rerr := os.ReadFile(sentinelPath); rerr != nil || string(data) != "do-not-delete" {
		t.Fatalf("pre-existing site dir was damaged on rollback: err=%v data=%q", rerr, string(data))
	}
	// Newly created dir MUST be cleaned up.
	if _, serr := os.Stat(filepath.Join(cfg.SitesRoot, "brand-new")); !os.IsNotExist(serr) {
		t.Fatalf("expected newly created brand-new dir removed on rollback, stat err=%v", serr)
	}
	// .htaccess MUST be restored.
	if gotHT, rerr := os.ReadFile(lbHTPath); rerr != nil || string(gotHT) != origHT {
		t.Fatalf("expected .htaccess rolled back to %q, got %q (err=%v)", origHT, string(gotHT), rerr)
	}
	// httpd_config.conf safe tuning MUST be rolled back.
	if gotHTTPD, rerr := os.ReadFile(cfg.OLSConfigPath()); rerr != nil || !bytes.Equal(gotHTTPD, origHTTPD) {
		t.Fatalf("expected httpd_config.conf rolled back:\ngot:\n%s\nwant:\n%s", string(gotHTTPD), string(origHTTPD))
	}
}

type captureURLRoundTripper struct {
	seenURL string
	err     error
}

func (rt *captureURLRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.seenURL = req.URL.String()
	return nil, rt.err
}

func TestV33CertsIssueStagingEmailOverrides(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()
	origDir := srv.ACME.DirectoryURL
	origEmail := srv.ACME.Email

	// Invalid email override -> 400.
	badRec := doV32Req(h, http.MethodPost, "/api/v1/certs/issue", map[string]any{
		"domains": []string{"stage.example.test"},
		"email":   "not-an-email",
	}, cookie, csrf, "")
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid email override, got %d: %s", badRec.Code, badRec.Body.String())
	}

	// Staging + email override reaches staging directory without mutating shared srv.ACME.
	rt := &captureURLRoundTripper{err: fmt.Errorf("stop-after-capture")}
	srv.ACME.HTTPClient = &http.Client{Transport: rt}
	stageRec := doV32Req(h, http.MethodPost, "/api/v1/certs/issue", map[string]any{
		"domains": []string{"stage.example.test"},
		"staging": true,
		"email":   "ops@example.test",
	}, cookie, csrf, "")
	if stageRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 from synthetic transport error, got %d: %s", stageRec.Code, stageRec.Body.String())
	}
	if rt.seenURL != acme.StagingDirectoryURL {
		t.Fatalf("expected ACME request to hit staging URL %s, got %q", acme.StagingDirectoryURL, rt.seenURL)
	}
	if srv.ACME.DirectoryURL != origDir || srv.ACME.Email != origEmail {
		t.Fatalf("shared srv.ACME mutated: dir=%q email=%q (want %q %q)", srv.ACME.DirectoryURL, srv.ACME.Email, origDir, origEmail)
	}
}

func TestV33DashboardStreamConcurrencyCap(t *testing.T) {
	srv, _, _, _ := newV32TestServer(t)
	_, bearerVal, err := srv.Auth.CreateAPIToken("sse-cap", []string{auth.ScopeRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	openStream := func(ctx context.Context) (*http.Response, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/dashboard/stream", http.NoBody)
		if rerr != nil {
			return nil, rerr
		}
		req.Header.Set("Authorization", "Bearer "+bearerVal)
		return ts.Client().Do(req)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	r1, err := openStream(ctx1)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("stream 1 failed: err=%v status=%v", err, r1)
	}
	defer func() { _ = r1.Body.Close() }()

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	r2, err := openStream(ctx2)
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("stream 2 failed: err=%v status=%v", err, r2)
	}
	defer func() { _ = r2.Body.Close() }()

	// 3rd stream for same principal MUST return 429.
	ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	r3, err := openStream(ctx3)
	if err != nil {
		t.Fatalf("stream 3 request failed: %v", err)
	}
	_ = r3.Body.Close()
	if r3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 3rd concurrent dashboard stream, got %d", r3.StatusCode)
	}

	// Closing stream 1 releases its slot so a subsequent stream succeeds.
	cancel1()
	_ = r1.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	var recovered bool
	for time.Now().Before(deadline) {
		ctx4, cancel4 := context.WithCancel(context.Background())
		r4, rerr := openStream(ctx4)
		if rerr == nil && r4.StatusCode == http.StatusOK {
			cancel4()
			_ = r4.Body.Close()
			recovered = true
			break
		}
		cancel4()
		if r4 != nil {
			_ = r4.Body.Close()
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("dashboard stream slot was not released after disconnect")
	}
}
