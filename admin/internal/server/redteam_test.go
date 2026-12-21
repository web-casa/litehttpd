package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func TestMultiTenantRedTeam(t *testing.T) {
	srv, _, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 100

	// Seed two sites: site-a and site-b.
	for _, sc := range []struct {
		name   string
		domain string
		target string
	}{
		{"site-a", "site-a.example.test", "127.0.0.1:3001"},
		{"site-b", "site-b.example.test", "127.0.0.1:3002"},
	} {
		rec := doV32Req(h, http.MethodPost, "/api/v1/proxies", map[string]any{
			"name":   sc.name,
			"domain": sc.domain,
			"target": sc.target,
		}, adminCookie, adminCSRF, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed %s failed (%d): %s", sc.name, rec.Code, rec.Body.String())
		}
	}

	// Seed a global DNS-01 provider owned by admin.
	dpRec := doV32Req(h, http.MethodPost, "/api/v1/dns-providers", map[string]any{
		"name": "global-cf",
		"type": "cloudflare",
		"cloudflare": map[string]any{
			"api_token": "cf-secret-token-value-1234567890",
		},
	}, adminCookie, adminCSRF, "")
	if dpRec.Code != http.StatusCreated {
		t.Fatalf("seed dns provider failed (%d): %s", dpRec.Code, dpRec.Body.String())
	}
	var dpView acme.DNSProviderView
	if err := json.Unmarshal(dpRec.Body.Bytes(), &dpView); err != nil {
		t.Fatal(err)
	}

	// Create site-restricted operator(sites=["site-a"]) and viewer.
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username:      "op-a",
		Password:      "OperatorPass!1234",
		Role:          auth.RoleOperator,
		SiteScopeMode: auth.SiteScopeRestricted,
		AllowedSites:  []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username:      "viewer-a",
		Password:      "ViewerPass!12345",
		Role:          auth.RoleViewer,
		SiteScopeMode: auth.SiteScopeRestricted,
		AllowedSites:  []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	opCookie, opCSRF, _ := loginSessionUser(t, h, &seq, "op-a", "OperatorPass!1234")
	viewerCookie, viewerCSRF, _ := loginSessionUser(t, h, &seq, "viewer-a", "ViewerPass!12345")

	// Fetch site-a detail baseline.
	detRec := doV32Req(h, http.MethodGet, "/api/v1/sites/site-a/detail", nil, opCookie, "", "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("op-a GET site-a detail failed (%d): %s", detRec.Code, detRec.Body.String())
	}
	var det struct {
		Detail olsconf.VHostDetail `json:"detail"`
	}
	if err := json.Unmarshal(detRec.Body.Bytes(), &det); err != nil {
		t.Fatal(err)
	}

	// 1. Restricted operator CANNOT mutate doc_root.
	badDocRoot := det.Detail
	badDocRoot.General.DocRoot = "/etc"
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/site-a/detail", map[string]any{"detail": badDocRoot}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("redteam #1 doc_root expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Restricted operator CANNOT add arbitrary static context /etc (via detail OR proxy route).
	badCtx := det.Detail
	badCtx.Contexts = append(append([]olsconf.VHostContext(nil), badCtx.Contexts...), olsconf.VHostContext{
		URI: "/etc-leak/", Type: "static", Location: "/etc", AllowBrowse: "1",
	})
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/site-a/detail", map[string]any{"detail": badCtx}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("redteam #2a detail static /etc expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, badTarget := range []string{"/etc", "$SERVER_ROOT/conf", "../site-b/public", "$VH_ROOT/../../etc"} {
		rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{
			"routes": []map[string]any{{
				"id": "leak", "match_type": "prefix", "path": "/leak/", "action": "static", "target": badTarget,
			}},
		}, opCookie, opCSRF, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("redteam #2b proxy static target %q expected 400, got %d: %s", badTarget, rec.Code, rec.Body.String())
		}
	}

	// 3. Restricted operator CANNOT mutate domains or listeners on site-a to hijack site-b.
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{
		"domain": "site-b.example.test",
	}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("redteam #3a domain hijack expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{
		"listeners": []string{"HTTP", "SSL"},
	}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("redteam #3b listener hijack expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Restricted operator CANNOT use global dns_provider_id on /certs/issue OR /sites/site-a/ssl.
	if rec := doV32Req(h, http.MethodPost, "/api/v1/certs/issue", map[string]any{
		"domains":         []string{"site-a.example.test"},
		"challenge":       "dns-01",
		"dns_provider_id": dpView.ID,
	}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("redteam #4a /certs/issue dns_provider_id expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doV32Req(h, http.MethodPost, "/api/v1/sites/site-a/ssl", map[string]any{
		"challenge":       "dns-01",
		"dns_provider_id": dpView.ID,
	}, opCookie, opCSRF, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeAdmin) {
		t.Fatalf("redteam #4b /sites/site-a/ssl dns_provider_id expected 403 admin, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Restricted operator CANNOT target admin/firewalld/docker UDS sockets or cloud IMDS.
	for _, badUDS := range []string{
		"uds:///run/litehttpd-admin.sock",
		"uds:///run/litehttpd-firewalld.sock",
		"uds:///var/run/docker.sock",
		"http://169.254.169.254",
		"http://metadata.google.internal",
		"http://[::ffff:169.254.169.254]",
	} {
		rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{
			"target": badUDS,
		}, opCookie, opCSRF, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("redteam #5 target %q expected 400, got %d: %s", badUDS, rec.Code, rec.Body.String())
		}
	}
	// Diag probe must also reject /run/litehttpd-admin.sock.
	diagRec := doV32Req(h, http.MethodPost, "/api/v1/diag/probe", map[string]any{
		"target": "uds:///run/litehttpd-admin.sock",
	}, opCookie, opCSRF, "")
	if diagRec.Code == http.StatusOK && strings.Contains(diagRec.Body.String(), `"reachable":true`) {
		t.Fatalf("redteam #5 diag probe reached admin socket: %s", diagRec.Body.String())
	}

	// 6. BundleV1 with static/spa target /etc, $SERVER_ROOT/conf, or ../etc is strictly rejected.
	for _, badTarget := range []string{"/etc", "$SERVER_ROOT/conf", "../etc", "a/../../etc", `a\b`} {
		rawBundle := fmt.Sprintf(`{"schema_version":1,"sites":[{"name":"b1","domains":["b1.example.test"],"template":"static","enabled":true,"routes":[{"id":"r1","match_type":"prefix","path":"/x/","action":"static","target":%q}]}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`, badTarget)
		if _, err := bundle.ParseStrict([]byte(rawBundle)); !errors.Is(err, bundle.ErrInvalidBundle) {
			t.Fatalf("redteam #6 bundle static target %q expected ErrInvalidBundle, got %v", badTarget, err)
		}
	}

	// 7. Single-line heredoc injection (<<<END_rules) rejected across olsconf and bundle.
	if err := olsconf.ValidateDirectiveValue("1 <<<END_rules"); err == nil {
		t.Fatal("redteam #7a expected ValidateDirectiveValue to reject <<<")
	}
	heredocBundle := `{"schema_version":1,"sites":[{"name":"h1","domains":["h1.example.test"],"template":"static","enabled":true,"routes":[{"id":"r1","match_type":"prefix","path":"/<<<END_rules","action":"deny"}]}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`
	if _, err := bundle.ParseStrict([]byte(heredocBundle)); !errors.Is(err, bundle.ErrInvalidBundle) {
		t.Fatalf("redteam #7b expected bundle ParseStrict to reject <<<, got %v", err)
	}

	// 8. Viewer CANNOT mutate proxies/detail/certs/site-a, and cannot access site-b.
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{"target": "127.0.0.1:9999"}, viewerCookie, viewerCSRF, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("redteam #8a viewer proxy update expected 403, got %d", rec.Code)
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/sites/site-b/detail", nil, opCookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("redteam #8b op-a reading site-b expected 403, got %d", rec.Code)
	}

	// 9. SSL cert path confinement rejects /etc/shadow in UpdateSiteDetail even for cert:write.
	_, certTok, err := srv.Auth.CreateAPIToken("cert-writer", []string{auth.ScopeProxyWrite, auth.ScopeCertWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	badSSL := det.Detail
	badSSL.SSL.CertFile = "/etc/shadow"
	if rec := doV32Req(h, http.MethodPut, "/api/v1/sites/site-a/detail", map[string]any{"detail": badSSL}, nil, "", "Bearer "+certTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("redteam #9 SSL cert_file=/etc/shadow expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// 10. Non-admin proxy:write without defense:write CANNOT change defense_preset.
	_, pwOnlyTok, err := srv.Auth.CreateAPIToken("pw-only-rt", []string{auth.ScopeProxyWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rec := doV32Req(h, http.MethodPut, "/api/v1/proxies/site-a", map[string]any{"defense_preset": "api-protect"}, nil, "", "Bearer "+pwOnlyTok); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.ScopeDefenseWrite) {
		t.Fatalf("redteam #10 defense_preset without defense:write expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// 11. M-13: AllowedRoots remains pinned to <olsRoot>/conf even after EdgeAuth ApplyMulti (verify directly).
	origRoots := srv.OLS.GetAllowedRoots()
	siteDocRoot := filepath.Join(srv.Cfg.SitesRoot, "site-a", "public")
	if err := os.MkdirAll(siteDocRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	_, aerr := srv.OLS.ApplyMulti(context.Background(), olsconf.MultiApplyRequest{
		Changes: []olsconf.FileChange{{
			Path:    filepath.Join(siteDocRoot, ".htaccess"),
			Content: []byte("# test edge auth\n"),
			Perm:    0o644,
		}},
		ExtraAllowedRoots: []string{siteDocRoot},
		SkipReload:        true,
		Note:              "redteam extra root scope test",
	})
	if aerr != nil {
		t.Fatalf("redteam #11 ApplyMulti with ExtraAllowedRoots failed: %v", aerr)
	}
	afterRoots := srv.OLS.GetAllowedRoots()
	if len(afterRoots) != len(origRoots) {
		t.Fatalf("redteam #11 AllowedRoots widened permanently: before=%v after=%v", origRoots, afterRoots)
	}
	if _, rerr := srv.OLS.ApplyMulti(context.Background(), olsconf.MultiApplyRequest{
		Changes: []olsconf.FileChange{{
			Path:    filepath.Join(siteDocRoot, ".htaccess"),
			Content: []byte("# should fail without ExtraAllowedRoots\n"),
			Perm:    0o644,
		}},
		SkipReload: true,
	}); rerr == nil || !strings.Contains(rerr.Error(), "outside allowed transaction roots") {
		t.Fatalf("redteam #11b expected rejection without ExtraAllowedRoots, got %v", rerr)
	}

	// 12. M-16: Viewer session flood MUST NOT evict active admin session (per-user cap = 16).
	for i := 0; i < auth.MaxSessionsPerUser+4; i++ {
		if _, _, serr := srv.Auth.CreateSession("viewer-a", fmt.Sprintf("198.51.100.%d", i+1)); serr != nil {
			t.Fatalf("redteam #12 CreateSession(viewer-a) #%d failed: %v", i, serr)
		}
	}
	if rec := doV32Req(h, http.MethodGet, "/api/v1/auth/me", nil, adminCookie, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("redteam #12 admin session was evicted after viewer session flood (%d): %s", rec.Code, rec.Body.String())
	}
}
