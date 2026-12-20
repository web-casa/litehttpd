package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/openapi"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

func seedTestAdmin(t *testing.T, mgr *auth.Manager, username, password string) {
	t.Helper()
	if _, err := mgr.CreateUser(auth.CreateUserRequest{
		Username:      username,
		Password:      password,
		Role:          auth.RoleAdmin,
		SiteScopeMode: auth.SiteScopeAll,
	}); err != nil {
		t.Fatalf("seedTestAdmin(%s): %v", username, err)
	}
}

func makeV34ReqAtIP(h http.Handler, remoteAddr, method, target string, body any, ck *http.Cookie, csrfTok, authHdr string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != nil {
		raw, _ := json.Marshal(body)
		req = httptest.NewRequest(method, target, strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, http.NoBody)
	}
	req.RemoteAddr = remoteAddr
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

func makeV34UniqueReq(h http.Handler, seq *int, method, target string, body any, ck *http.Cookie, csrfTok, authHdr string) *httptest.ResponseRecorder {
	*seq++
	o3 := (*seq / 250) % 250
	o4 := (*seq % 250) + 1
	return makeV34ReqAtIP(h, fmt.Sprintf("198.51.%d.%d:45678", o3, o4), method, target, body, ck, csrfTok, authHdr)
}

func loginSessionUser(t *testing.T, h http.Handler, seq *int, username, password string) (ck *http.Cookie, csrf string, payload map[string]any) {
	t.Helper()
	rec := makeV34UniqueReq(h, seq, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": username,
		"password": password,
	}, nil, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed (%d): %s", username, rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("login missing Cache-Control: no-store (got %q)", cc)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("login %s returned no session cookie", username)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	csrf, _ = payload["csrf_token"].(string)
	return cookies[0], csrf, payload
}

func writeSelfSignedCertPEM(t *testing.T, domains ...string) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cn := domains[0]
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func concretePathForRoute(path, siteName string) string {
	r := strings.NewReplacer(
		"{name}", siteName,
		"{site}", siteName,
		"{id}", "id00000000",
		"{keyId}", "lhtk_00000000",
		"{username}", "nonexistent-user",
		"{suffix}", "php",
	)
	return r.Replace(path)
}

func TestV34MandatoryRouteAccessPolicyInventory(t *testing.T) {
	srv, cfg, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 1

	descriptors := srv.RouteDescriptors()
	if len(descriptors) != 135 {
		t.Fatalf("expected 135 routes (80 legacy + 39 v3.3.0 + 16 v3.4.0), got %d", len(descriptors))
	}
	// Verify every route has a valid AccessPolicy and matches AuthPublic invariants.
	for _, d := range descriptors {
		if !isValidAccessPolicy(d.AccessPolicy) {
			t.Fatalf("route %s %s has invalid/missing AccessPolicy %q", d.Method, d.Path, d.AccessPolicy)
		}
		if d.AuthMode == openapi.AuthPublic && d.AccessPolicy != PolicyPublic {
			t.Fatalf("public route %s %s must use PolicyPublic, got %q", d.Method, d.Path, d.AccessPolicy)
		}
		if d.AuthMode != openapi.AuthPublic && d.AccessPolicy == PolicyPublic {
			t.Fatalf("non-public route %s %s must not use PolicyPublic", d.Method, d.Path)
		}
	}

	// Verify OpenAPI 3.1.0 parity against both live and offline descriptors.
	specRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/openapi.json", nil, adminCookie, "", "")
	if specRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/openapi.json failed (%d): %s", specRec.Code, specRec.Body.String())
	}
	if err := openapi.ValidateParity(specRec.Body.Bytes(), descriptors); err != nil {
		t.Fatalf("OpenAPI parity failed against live descriptors: %v", err)
	}
	if err := openapi.ValidateParity(specRec.Body.Bytes(), DefaultRouteDescriptors()); err != nil {
		t.Fatalf("OpenAPI parity failed against DefaultRouteDescriptors: %v", err)
	}

	// Seed static sites (site-a, site-b) and proxy sites (proxy-a, proxy-b).
	for _, payload := range []map[string]any{
		{"name": "site-a", "domain": "a.example.test", "template": "static"},
		{"name": "site-b", "domain": "b.example.test", "template": "static"},
	} {
		rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", payload, adminCookie, adminCSRF, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed site %v failed (%d): %s", payload["name"], rec.Code, rec.Body.String())
		}
	}
	for _, payload := range []map[string]any{
		{"name": "proxy-a", "domain": "pa.example.test", "target": "http://127.0.0.1:8081"},
		{"name": "proxy-b", "domain": "pb.example.test", "target": "http://127.0.0.1:8082"},
	} {
		rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/proxies", payload, adminCookie, adminCSRF, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed proxy %v failed (%d): %s", payload["name"], rec.Code, rec.Body.String())
		}
	}

	// Seed TLS certs on site-a and site-b to test cert list filtering.
	certA, keyA := writeSelfSignedCertPEM(t, "a.example.test")
	if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites/site-a/ssl/custom", map[string]string{
		"cert_pem": certA, "key_pem": keyA,
	}, adminCookie, adminCSRF, ""); rec.Code != http.StatusOK {
		t.Fatalf("attach cert site-a failed (%d): %s", rec.Code, rec.Body.String())
	}
	certB, keyB := writeSelfSignedCertPEM(t, "b.example.test")
	if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites/site-b/ssl/custom", map[string]string{
		"cert_pem": certB, "key_pem": keyB,
	}, adminCookie, adminCSRF, ""); rec.Code != http.StatusOK {
		t.Fatalf("attach cert site-b failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Seed an Access List with sensitive fields (CIDRs, basic user) to check restricted minimal ref output.
	alRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":        "global-secret-al",
		"description": "internal secret ACL",
		"ip_mode":     "allow",
		"ip_cidrs":    []string{"203.0.113.5/32"},
		"basic_users": []map[string]any{{"username": "hiddenuser", "password": "VeryStrongPassword!1"}},
	}, adminCookie, adminCSRF, "")
	if alRec.Code != http.StatusCreated {
		t.Fatalf("seed access list failed (%d): %s", alRec.Code, alRec.Body.String())
	}

	// Create operator (all), operator (restricted to site-a/proxy-a), and viewer (restricted to site-a/proxy-a).
	for _, req := range []auth.CreateUserRequest{
		{Username: "op-all", Password: "OperatorAllPassword!1", Role: auth.RoleOperator, SiteScopeMode: auth.SiteScopeAll},
		{Username: "op-a", Password: "OperatorAPassword!123", Role: auth.RoleOperator, SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a", "proxy-a"}},
		{Username: "viewer-a", Password: "ViewerAPassword!1234", Role: auth.RoleViewer, SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a", "proxy-a"}},
		{Username: "viewer-none", Password: "ViewerNonePass!12345", Role: auth.RoleViewer, SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{}},
	} {
		if _, err := srv.Auth.CreateUser(req); err != nil {
			t.Fatalf("create user %s: %v", req.Username, err)
		}
	}

	opAllCookie, opAllCSRF, _ := loginSessionUser(t, h, &seq, "op-all", "OperatorAllPassword!1")
	opACookie, opACSRF, _ := loginSessionUser(t, h, &seq, "op-a", "OperatorAPassword!123")
	viewerACookie, viewerACSRF, _ := loginSessionUser(t, h, &seq, "viewer-a", "ViewerAPassword!1234")
	viewerNoneCookie, _, _ := loginSessionUser(t, h, &seq, "viewer-none", "ViewerNonePass!12345")

	// Create scoped Bearer tokens for every scope to test ALL 135 routes across BOTH auth types.
	tokensByScope := make(map[string]string, len(auth.AllScopes()))
	for _, sc := range auth.AllScopes() {
		_, tok, terr := srv.Auth.CreateAPIToken("tok-"+strings.ReplaceAll(sc, ":", "-"), []string{sc}, time.Hour)
		if terr != nil {
			t.Fatal(terr)
		}
		tokensByScope[sc] = "Bearer " + tok
	}

	// Verify /api/v1/capabilities is readable by all session roles and read Bearer token.
	for _, tc := range []struct {
		label   string
		ck      *http.Cookie
		authHdr string
	}{
		{"op-all", opAllCookie, ""},
		{"op-a", opACookie, ""},
		{"viewer-a", viewerACookie, ""},
		{"tok-read", nil, tokensByScope[auth.ScopeRead]},
	} {
		rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/capabilities", nil, tc.ck, "", tc.authHdr)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /api/v1/capabilities as %s: got %d, want 200 (body=%s)", tc.label, rec.Code, rec.Body.String())
		}
	}

	// Verify PUT /api/v1/htaccess/file publishes HtaccessPutRequest schema in OpenAPI 3.1.0.
	var specDoc map[string]any
	if uerr := json.Unmarshal(specRec.Body.Bytes(), &specDoc); uerr != nil {
		t.Fatal(uerr)
	}
	htPutOp := specDoc["paths"].(map[string]any)["/api/v1/htaccess/file"].(map[string]any)["put"].(map[string]any)
	htRef := htPutOp["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["$ref"]
	if htRef != "#/components/schemas/HtaccessPutRequest" {
		t.Fatalf("PUT /api/v1/htaccess/file request schema = %v, want #/components/schemas/HtaccessPutRequest", htRef)
	}

	// 1. Iterate EVERY route descriptor and verify Cookie Sessions:
	//    - viewer-a is denied (403) on ALL non-GET routes outside PolicyPublic and PolicySessionSelf.
	//    - op-all and op-a are denied (403) on ALL PolicyAdminOnly and PolicyAdminSessionOrScopedToken routes.
	//    - op-a (restricted) is denied (403) on ALL PolicyUnrestrictedOp routes.
	for _, d := range descriptors {
		target := concretePathForRoute(d.Path, "site-a")
		if d.Path == "/api/v1/diag/access-log/stream" {
			target += "?status=bad"
		}
		var body any
		if d.Method == http.MethodPost || d.Method == http.MethodPut || d.Method == http.MethodPatch {
			body = map[string]any{}
		}

		if d.Method != http.MethodGet && d.AccessPolicy != PolicyPublic && d.AccessPolicy != PolicySessionSelf {
			rec := makeV34UniqueReq(h, &seq, d.Method, target, body, viewerACookie, viewerACSRF, "")
			if rec.Code != http.StatusForbidden {
				t.Errorf("viewer-a write %s %s (policy=%s): got %d, want 403 (body=%s)", d.Method, target, d.AccessPolicy, rec.Code, rec.Body.String())
			}
		}

		if d.AccessPolicy == PolicyAdminOnly || d.AccessPolicy == PolicyAdminSessionOrScopedToken {
			recAll := makeV34UniqueReq(h, &seq, d.Method, target, body, opAllCookie, opAllCSRF, "")
			if recAll.Code != http.StatusForbidden {
				t.Errorf("op-all %s %s %s: got %d, want 403 (body=%s)", d.AccessPolicy, d.Method, target, recAll.Code, recAll.Body.String())
			}
			recA := makeV34UniqueReq(h, &seq, d.Method, target, body, opACookie, opACSRF, "")
			if recA.Code != http.StatusForbidden {
				t.Errorf("op-a %s %s %s: got %d, want 403 (body=%s)", d.AccessPolicy, d.Method, target, recA.Code, recA.Body.String())
			}
		}

		if d.AccessPolicy == PolicyUnrestrictedOp {
			recA := makeV34UniqueReq(h, &seq, d.Method, target, body, opACookie, opACSRF, "")
			if recA.Code != http.StatusForbidden {
				t.Errorf("op-a unrestricted_op %s %s: got %d, want 403 (body=%s)", d.Method, target, recA.Code, recA.Body.String())
			}
		}
	}

	// 2. Cross-site denials (site-b / proxy-b / global defense / unowned htaccess / wildcard cert).
	crossSiteDenied := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/sites/site-b/detail", nil},
		{http.MethodPut, "/api/v1/sites/site-b/detail", map[string]any{}},
		{http.MethodDelete, "/api/v1/sites/site-b", nil},
		{http.MethodPut, "/api/v1/proxies/proxy-b", map[string]any{"domain": "pb.example.test", "target": "http://127.0.0.1:8082"}},
		{http.MethodDelete, "/api/v1/proxies/proxy-b", nil},
		{http.MethodPost, "/api/v1/sites/site-b/ssl", map[string]any{}},
		{http.MethodPost, "/api/v1/sites/site-b/ssl/custom", map[string]any{"cert_pem": "x", "key_pem": "y"}},
		{http.MethodPut, "/api/v1/sites/site-b/access-list", map[string]any{"access_list_id": ""}},
		{http.MethodGet, "/api/v1/defense?scope=global", nil},
		{http.MethodGet, "/api/v1/defense?scope=site-b", nil},
		{http.MethodPut, "/api/v1/defense?scope=global", map[string]any{}},
		{http.MethodPut, "/api/v1/defense?scope=site-b", map[string]any{"preset": "monitor"}},
		{http.MethodPost, "/api/v1/defense/preview", map[string]any{"scope": "global"}},
		{http.MethodPost, "/api/v1/defense/preview", map[string]any{"scope": "site-b", "preset": "monitor"}},
		{http.MethodGet, "/api/v1/htaccess/file?site=site-b&path=.htaccess", nil},
		{http.MethodGet, "/api/v1/htaccess/file?path=site-b/public/.htaccess", nil},
		{http.MethodPut, "/api/v1/htaccess/file", map[string]any{"site": "site-b", "path": ".htaccess", "content": "# bad\n"}},
		{http.MethodPut, "/api/v1/htaccess/file", map[string]any{"path": ".htaccess", "content": "# global\n"}},
		{http.MethodPost, "/api/v1/htaccess/audit", map[string]any{"site": "site-b", "path": ".htaccess"}},
		{http.MethodPost, "/api/v1/htaccess/audit", map[string]any{"content": "Options -Indexes\n"}},
		{http.MethodPost, "/api/v1/htaccess/explain", map[string]any{"site": "site-b", "uri": "/"}},
		{http.MethodGet, "/api/v1/healthmon/history?site=site-b", nil},
		{http.MethodGet, "/api/v1/healthmon/config/site-b", nil},
		{http.MethodPut, "/api/v1/healthmon/config/site-b", map[string]any{"enabled": false}},
		{http.MethodPost, "/api/v1/healthmon/probe/site-b", nil},
		{http.MethodPost, "/api/v1/certs/issue", map[string]any{"domains": []string{"b.example.test"}, "challenge": "http-01"}},
		{http.MethodPost, "/api/v1/certs/issue", map[string]any{"domains": []string{"*.a.example.test"}, "challenge": "dns-01"}},
		{http.MethodPost, "/api/v1/sites/site-a/ssl", map[string]any{"challenge": "dns-01", "include_wildcard": true}},
	}
	for _, tc := range crossSiteDenied {
		rec := makeV34UniqueReq(h, &seq, tc.method, tc.path, tc.body, opACookie, opACSRF, "")
		if rec.Code != http.StatusForbidden {
			t.Errorf("op-a cross-site %s %s: got %d, want 403 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// op-all (unrestricted) must also be denied global defense policy (admin_only).
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/defense?scope=global", nil},
		{http.MethodPut, "/api/v1/defense?scope=global", map[string]any{}},
		{http.MethodPost, "/api/v1/defense/preview", map[string]any{"scope": "global"}},
	} {
		rec := makeV34UniqueReq(h, &seq, tc.method, tc.path, tc.body, opAllCookie, opAllCSRF, "")
		if rec.Code != http.StatusForbidden {
			t.Errorf("op-all global defense %s %s: got %d, want 403 (body=%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 3. Allowed site-a access for op-a (canonical .htaccess path resolving to site-a included).
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/sites/site-a/detail", nil, opACookie, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("op-a GET site-a detail failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/htaccess/file", map[string]any{
		"site": "site-a", "path": ".htaccess", "content": "# allowed site-a\n",
	}, opACookie, opACSRF, ""); rec.Code != http.StatusOK {
		t.Fatalf("op-a PUT site-a .htaccess failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Canonical empty-site lookup matching site-a/public/.htaccess succeeds.
	siteA, err := srv.Sites.Get("site-a")
	if err != nil {
		t.Fatal(err)
	}
	relToSitesRoot, err := filepath.Rel(cfg.SitesRoot, filepath.Join(siteA.DocRoot, ".htaccess"))
	if err != nil {
		t.Fatal(err)
	}
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/file?path="+filepath.ToSlash(relToSitesRoot), nil, opACookie, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("op-a GET canonical site-a .htaccess (%s) failed (%d): %s", relToSitesRoot, rec.Code, rec.Body.String())
	}

	// 4. PolicyFilteredList endpoints return ONLY authorized subset for op-a.
	sitesRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/sites", nil, opACookie, "", "")
	if sitesRec.Code != http.StatusOK || !strings.Contains(sitesRec.Body.String(), `"site-a"`) || strings.Contains(sitesRec.Body.String(), `"site-b"`) || strings.Contains(sitesRec.Body.String(), `"proxy-b"`) {
		t.Fatalf("op-a GET /sites leaked unauthorized sites (%d): %s", sitesRec.Code, sitesRec.Body.String())
	}
	proxiesRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/proxies", nil, opACookie, "", "")
	if proxiesRec.Code != http.StatusOK || !strings.Contains(proxiesRec.Body.String(), `"proxy-a"`) || strings.Contains(proxiesRec.Body.String(), `"proxy-b"`) {
		t.Fatalf("op-a GET /proxies leaked unauthorized proxies (%d): %s", proxiesRec.Code, proxiesRec.Body.String())
	}
	htListRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/list", nil, opACookie, "", "")
	if htListRec.Code != http.StatusOK || !strings.Contains(htListRec.Body.String(), `"site-a"`) || strings.Contains(htListRec.Body.String(), `"site-b"`) {
		t.Fatalf("op-a GET /htaccess/list leaked unauthorized sites (%d): %s", htListRec.Code, htListRec.Body.String())
	}
	hmRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/healthmon/status", nil, opACookie, "", "")
	if hmRec.Code != http.StatusOK || strings.Contains(hmRec.Body.String(), `"proxy-b"`) {
		t.Fatalf("op-a GET /healthmon/status leaked proxy-b (%d): %s", hmRec.Code, hmRec.Body.String())
	}
	certsRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/certs", nil, opACookie, "", "")
	if certsRec.Code != http.StatusOK || !strings.Contains(certsRec.Body.String(), `"a.example.test"`) || strings.Contains(certsRec.Body.String(), `"b.example.test"`) {
		t.Fatalf("op-a GET /certs leaked b.example.test (%d): %s", certsRec.Code, certsRec.Body.String())
	}
	aclRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/access-lists", nil, opACookie, "", "")
	if aclRec.Code != http.StatusOK || !strings.Contains(aclRec.Body.String(), `"global-secret-al"`) ||
		strings.Contains(aclRec.Body.String(), `"203.0.113.5/32"`) || strings.Contains(aclRec.Body.String(), `"hiddenuser"`) {
		t.Fatalf("op-a GET /access-lists should return minimal refs without CIDRs/users (%d): %s", aclRec.Code, aclRec.Body.String())
	}

	// 5. Empty AllowedSites with SiteScopeRestricted grants access to ZERO sites!
	noneSitesRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/sites", nil, viewerNoneCookie, "", "")
	if noneSitesRec.Code != http.StatusOK || strings.Contains(noneSitesRec.Body.String(), `"site-a"`) || strings.Contains(noneSitesRec.Body.String(), `"site-b"`) {
		t.Fatalf("viewer-none GET /sites must return zero sites (%d): %s", noneSitesRec.Code, noneSitesRec.Body.String())
	}
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/sites/site-a/detail", nil, viewerNoneCookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer-none GET site-a detail must return 403, got %d", rec.Code)
	}

	// 6. Bearer token matrix across ALL 135 routes (run last so admin DELETE probes cannot remove site-a).
	// Create a second set of tokens so no single token hits its per-token rate limit across 130 routes.
	tokensByScope2 := make(map[string]string, len(auth.AllScopes()))
	for _, sc := range auth.AllScopes() {
		_, tok, terr := srv.Auth.CreateAPIToken("tok2-"+strings.ReplaceAll(sc, ":", "-"), []string{sc}, time.Hour)
		if terr != nil {
			t.Fatal(terr)
		}
		tokensByScope2[sc] = "Bearer " + tok
	}
	for i, d := range descriptors {
		if d.AuthMode == openapi.AuthPublic {
			continue
		}
		target := concretePathForRoute(d.Path, "site-a")
		if d.Path == "/api/v1/diag/access-log/stream" {
			target += "?status=bad"
		}
		var body any
		if d.Method == http.MethodPost || d.Method == http.MethodPut || d.Method == http.MethodPatch {
			body = map[string]any{}
		}
		tokPool := tokensByScope
		if i%2 == 1 {
			tokPool = tokensByScope2
		}
		for _, sc := range auth.AllScopes() {
			hdr := tokPool[sc]
			// Avoid hanging open SSE streams during positive matrix probes.
			if d.Streaming && d.Path == "/api/v1/dashboard/stream" && (sc == auth.ScopeAdmin || sc == d.Scope) {
				continue
			}
			rec := makeV34UniqueReq(h, &seq, d.Method, target, body, nil, "", hdr)
			if d.AuthMode == openapi.AuthSessionOnly {
				if rec.Code != http.StatusForbidden {
					t.Errorf("bearer(%s) session_only %s %s: got %d, want 403", sc, d.Method, target, rec.Code)
				}
				continue
			}
			if d.AccessPolicy == PolicyAdminOnly {
				if sc != auth.ScopeAdmin && rec.Code != http.StatusForbidden {
					t.Errorf("bearer(%s) admin_only %s %s: got %d, want 403 (body=%s)", sc, d.Method, target, rec.Code, rec.Body.String())
				}
				if sc == auth.ScopeAdmin && (rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden) {
					t.Errorf("bearer(admin) admin_only %s %s: got %d (body=%s)", d.Method, target, rec.Code, rec.Body.String())
				}
				continue
			}
			allowed := sc == auth.ScopeAdmin || sc == d.Scope
			if !allowed && rec.Code != http.StatusForbidden {
				t.Errorf("bearer(%s) %s %s (want %s): got %d, want 403 (body=%s)", sc, d.Method, target, d.Scope, rec.Code, rec.Body.String())
			}
			if allowed && (rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden) {
				t.Errorf("bearer(%s) authorized %s %s (policy=%s): got %d (body=%s)", sc, d.Method, target, d.AccessPolicy, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestV34TwoStageTOTP2FAAndRecoveryCodes(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()
	seq := 1000

	// 1. Setup TOTP -> returns secret, otpauth URI, QR SVG, no-store header.
	setupRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/setup", nil, cookie, csrf, "")
	if setupRec.Code != http.StatusOK {
		t.Fatalf("totp setup failed (%d): %s", setupRec.Code, setupRec.Body.String())
	}
	if cc := setupRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("totp setup missing Cache-Control: no-store")
	}
	var setupResp auth.TOTPSetupResponse
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupResp); err != nil {
		t.Fatal(err)
	}
	if setupResp.SecretBase32 == "" || !strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/") || !strings.Contains(setupResp.QRSVG, "<svg") {
		t.Fatalf("unexpected totp setup response: %+v", setupResp)
	}
	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setupResp.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret_base32: %v", err)
	}
	code, err := auth.ComputeTOTP(rawSecret, time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}

	// 2. Confirm TOTP enable -> returns 8 recovery codes + rotated cookie + CSRF.
	enRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/enable", map[string]string{
		"code": code,
	}, cookie, csrf, "")
	if enRec.Code != http.StatusOK {
		t.Fatalf("totp enable failed (%d): %s", enRec.Code, enRec.Body.String())
	}
	if cc := enRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("totp enable missing Cache-Control: no-store")
	}
	var enResp struct {
		Enabled       bool     `json:"enabled"`
		RecoveryCodes []string `json:"recovery_codes"`
		CSRFToken     string   `json:"csrf_token"`
		SessionID     string   `json:"session_id"`
	}
	if err := json.Unmarshal(enRec.Body.Bytes(), &enResp); err != nil {
		t.Fatal(err)
	}
	if !enResp.Enabled || len(enResp.RecoveryCodes) != auth.RecoveryCodeCount || enResp.CSRFToken == "" || !strings.HasPrefix(enResp.SessionID, "sess_") {
		t.Fatalf("unexpected totp enable response: %+v", enResp)
	}
	rotatedCookies := enRec.Result().Cookies()
	if len(rotatedCookies) == 0 {
		t.Fatal("totp enable did not rotate session cookie")
	}
	// Old pre-MFA session MUST be revoked!
	if oldRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, cookie, "", ""); oldRec.Code != http.StatusUnauthorized {
		t.Fatalf("old session cookie should be revoked after TOTP enable, got %d", oldRec.Code)
	}

	// 3. Two-stage login: stage 1 returns mfa_required=true with NO cookie set.
	const mfaClientAddr = "203.0.113.42:45678"
	loginRec := makeV34ReqAtIP(h, mfaClientAddr, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": "admin",
		"password": "StrongV32Passphrase!9",
	}, nil, "", "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("stage-1 login failed (%d): %s", loginRec.Code, loginRec.Body.String())
	}
	if len(loginRec.Result().Cookies()) != 0 {
		t.Fatalf("stage-1 MFA login must NOT set a session cookie, got %+v", loginRec.Result().Cookies())
	}
	var mfaPrompt struct {
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &mfaPrompt); err != nil {
		t.Fatal(err)
	}
	if !mfaPrompt.MFARequired || mfaPrompt.ChallengeToken == "" {
		t.Fatalf("unexpected stage-1 MFA response: %+v", mfaPrompt)
	}

	// 4a. MFA challenge from a different IP MUST be rejected (origin binding).
	wrongOrigin := makeV34ReqAtIP(h, "203.0.113.99:45678", http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            enResp.RecoveryCodes[0],
	}, nil, "", "")
	if wrongOrigin.Code != http.StatusUnauthorized {
		t.Fatalf("MFA verify from mismatched IP should return 401, got %d", wrongOrigin.Code)
	}

	// 4b. Wrong MFA code from the matching IP rejected with 401.
	badMFA := makeV34ReqAtIP(h, mfaClientAddr, http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            "000000",
	}, nil, "", "")
	if badMFA.Code != http.StatusUnauthorized {
		t.Fatalf("bad MFA code should return 401, got %d", badMFA.Code)
	}

	// 5. Valid recovery code from matching IP completes login, decrements remaining to 7, sets session cookie.
	verRec := makeV34ReqAtIP(h, mfaClientAddr, http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            enResp.RecoveryCodes[0],
	}, nil, "", "")
	if verRec.Code != http.StatusOK {
		t.Fatalf("MFA verify with recovery code failed (%d): %s", verRec.Code, verRec.Body.String())
	}
	if cc := verRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("mfa/verify missing Cache-Control: no-store")
	}
	var verResp struct {
		Role                   string `json:"role"`
		TOTPEnabled            bool   `json:"totp_enabled"`
		RecoveryCodesRemaining int    `json:"recovery_codes_remaining"`
		CSRFToken              string `json:"csrf_token"`
		SessionID              string `json:"session_id"`
	}
	if err := json.Unmarshal(verRec.Body.Bytes(), &verResp); err != nil {
		t.Fatal(err)
	}
	if verResp.Role != auth.RoleAdmin || !verResp.TOTPEnabled || verResp.RecoveryCodesRemaining != 7 || verResp.CSRFToken == "" {
		t.Fatalf("unexpected mfa/verify response: %+v", verResp)
	}
	mfaCookie := verRec.Result().Cookies()[0]

	// Challenge replay MUST fail!
	replayRec := makeV34ReqAtIP(h, mfaClientAddr, http.MethodPost, "/api/v1/auth/mfa/verify", map[string]string{
		"challenge_token": mfaPrompt.ChallengeToken,
		"code":            enResp.RecoveryCodes[1],
	}, nil, "", "")
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed MFA challenge should fail with 401, got %d", replayRec.Code)
	}

	// 6. GET /api/v1/auth/me reflects live totp_enabled and remaining recovery codes.
	meRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, mfaCookie, "", "")
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"totp_enabled":true`) || !strings.Contains(meRec.Body.String(), `"recovery_codes_remaining":7`) {
		t.Fatalf("unexpected /auth/me after MFA login (%d): %s", meRec.Code, meRec.Body.String())
	}

	// 7. Recovery regenerate rejects recovery codes (requires fresh TOTP code).
	regenBad := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/recovery/regenerate", map[string]string{
		"password": "StrongV32Passphrase!9",
		"code":     enResp.RecoveryCodes[1],
	}, mfaCookie, verResp.CSRFToken, "")
	if regenBad.Code != http.StatusUnauthorized {
		t.Fatalf("regenerate with recovery code must return 401, got %d", regenBad.Code)
	}

	// 8. Disable TOTP with password + unused recovery code revokes session and returns enabled=false.
	disRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/disable", map[string]string{
		"password": "StrongV32Passphrase!9",
		"code":     enResp.RecoveryCodes[1],
	}, mfaCookie, verResp.CSRFToken, "")
	if disRec.Code != http.StatusOK || !strings.Contains(disRec.Body.String(), `"enabled":false`) {
		t.Fatalf("totp disable failed (%d): %s", disRec.Code, disRec.Body.String())
	}
	if afterRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, mfaCookie, "", ""); afterRec.Code != http.StatusUnauthorized {
		t.Fatalf("session after totp disable should be revoked (401), got %d", afterRec.Code)
	}
}

func TestV34UsersRBACCRUDAndLastAdminGuard(t *testing.T) {
	srv, _, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 2000

	// Create operator (restricted to site-a).
	opCreate := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/users", map[string]any{
		"username":        "alice-op",
		"password":        "AliceOperatorPass!12",
		"role":            "operator",
		"site_scope_mode": "restricted",
		"allowed_sites":   []string{"site-a"},
	}, adminCookie, adminCSRF, "")
	if opCreate.Code != http.StatusCreated {
		t.Fatalf("create alice-op failed (%d): %s", opCreate.Code, opCreate.Body.String())
	}

	// Tri-state PATCH omitting allowed_sites preserves ["site-a"].
	enabledFalse := false
	patchRec := makeV34UniqueReq(h, &seq, http.MethodPatch, "/api/v1/users/alice-op", map[string]any{
		"enabled": enabledFalse,
	}, adminCookie, adminCSRF, "")
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch alice-op failed (%d): %s", patchRec.Code, patchRec.Body.String())
	}
	var patchResp struct {
		Item auth.UserView `json:"item"`
	}
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patchResp); err != nil {
		t.Fatal(err)
	}
	if patchResp.Item.Enabled || len(patchResp.Item.AllowedSites) != 1 || patchResp.Item.AllowedSites[0] != "site-a" {
		t.Fatalf("tri-state patch did not preserve allowed_sites: %+v", patchResp.Item)
	}

	// Reset password preserves role & site scope.
	if rp := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/users/alice-op/reset-password", map[string]string{
		"password": "AliceNewPassword!123",
	}, adminCookie, adminCSRF, ""); rp.Code != http.StatusOK {
		t.Fatalf("reset-password failed (%d): %s", rp.Code, rp.Body.String())
	}
	if rt := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/users/alice-op/reset-totp", nil, adminCookie, adminCSRF, ""); rt.Code != http.StatusOK {
		t.Fatalf("reset-totp failed (%d): %s", rt.Code, rt.Body.String())
	}
	aliceView, err := srv.Auth.GetUser("alice-op")
	if err != nil {
		t.Fatal(err)
	}
	if aliceView.Role != auth.RoleOperator || aliceView.SiteScopeMode != auth.SiteScopeRestricted || len(aliceView.AllowedSites) != 1 {
		t.Fatalf("reset-password/totp corrupted RBAC fields: %+v", aliceView)
	}

	// Last enabled admin protection (409 on DELETE and PATCH disable/demote).
	if delLast := makeV34UniqueReq(h, &seq, http.MethodDelete, "/api/v1/users/admin", nil, adminCookie, adminCSRF, ""); delLast.Code != http.StatusConflict {
		t.Fatalf("deleting last admin should return 409, got %d: %s", delLast.Code, delLast.Body.String())
	}
	if disLast := makeV34UniqueReq(h, &seq, http.MethodPatch, "/api/v1/users/admin", map[string]any{"enabled": false}, adminCookie, adminCSRF, ""); disLast.Code != http.StatusConflict {
		t.Fatalf("disabling last admin should return 409, got %d: %s", disLast.Code, disLast.Body.String())
	}

	// Create second admin -> deleting second admin works.
	if c2 := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/users", map[string]any{
		"username":        "admin2",
		"password":        "AdminTwoPassword!123",
		"role":            "admin",
		"site_scope_mode": "all",
	}, adminCookie, adminCSRF, ""); c2.Code != http.StatusCreated {
		t.Fatalf("create admin2 failed (%d): %s", c2.Code, c2.Body.String())
	}
	if d2 := makeV34UniqueReq(h, &seq, http.MethodDelete, "/api/v1/users/admin2", nil, adminCookie, adminCSRF, ""); d2.Code != http.StatusOK {
		t.Fatalf("delete admin2 failed (%d): %s", d2.Code, d2.Body.String())
	}

	// List users returns admin and alice-op.
	listRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/users", nil, adminCookie, "", "")
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), `"admin"`) || !strings.Contains(listRec.Body.String(), `"alice-op"`) {
		t.Fatalf("unexpected GET /users (%d): %s", listRec.Code, listRec.Body.String())
	}
}

func TestV34ActiveSessionsListRevokeAndRevokeOthers(t *testing.T) {
	srv, _, adminCookie1, adminCSRF1 := newV32TestServer(t)
	h := srv.Handler()
	seq := 3000

	// Second admin session.
	_, _, _ = loginSessionUser(t, h, &seq, "admin", "StrongV32Passphrase!9")

	// Viewer session.
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username:      "bob-view",
		Password:      "BobViewerPass!123456",
		Role:          auth.RoleViewer,
		SiteScopeMode: auth.SiteScopeAll,
	}); err != nil {
		t.Fatal(err)
	}
	bobCookie, bobCSRF, bobLogin := loginSessionUser(t, h, &seq, "bob-view", "BobViewerPass!123456")
	bobSessID, _ := bobLogin["session_id"].(string)

	// Viewer sees only own session (with role="viewer"), even if ?username=admin is passed.
	bobList := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/sessions?username=admin", nil, bobCookie, "", "")
	if bobList.Code != http.StatusOK {
		t.Fatalf("bob GET /sessions failed (%d): %s", bobList.Code, bobList.Body.String())
	}
	var bobResp struct {
		Items []sessionItemResponse `json:"items"`
	}
	if err := json.Unmarshal(bobList.Body.Bytes(), &bobResp); err != nil {
		t.Fatal(err)
	}
	if len(bobResp.Items) != 1 || bobResp.Items[0].Username != "bob-view" || bobResp.Items[0].Role != auth.RoleViewer || !bobResp.Items[0].IsCurrent {
		t.Fatalf("unexpected viewer sessions list: %+v", bobResp.Items)
	}

	// Admin sees all 3 sessions with roles populated.
	adminList := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/sessions", nil, adminCookie1, "", "")
	var adminResp struct {
		Items []sessionItemResponse `json:"items"`
	}
	if err := json.Unmarshal(adminList.Body.Bytes(), &adminResp); err != nil {
		t.Fatal(err)
	}
	if len(adminResp.Items) != 3 {
		t.Fatalf("expected 3 active sessions for admin, got %d: %+v", len(adminResp.Items), adminResp.Items)
	}
	var adminSessID string
	for _, it := range adminResp.Items {
		if it.Username == "admin" && it.IsCurrent {
			adminSessID = it.ID
		}
	}

	// Viewer cannot revoke admin's session (403).
	if deny := makeV34UniqueReq(h, &seq, http.MethodDelete, "/api/v1/auth/sessions/"+adminSessID, nil, bobCookie, bobCSRF, ""); deny.Code != http.StatusForbidden {
		t.Fatalf("viewer revoking admin session should return 403, got %d", deny.Code)
	}

	// Admin revokes bob's session (200) -> bob's session is now 401.
	if rev := makeV34UniqueReq(h, &seq, http.MethodDelete, "/api/v1/auth/sessions/"+bobSessID, nil, adminCookie1, adminCSRF1, ""); rev.Code != http.StatusOK {
		t.Fatalf("admin revoke bob session failed (%d): %s", rev.Code, rev.Body.String())
	}
	if check := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, bobCookie, "", ""); check.Code != http.StatusUnauthorized {
		t.Fatalf("revoked bob session should return 401, got %d", check.Code)
	}

	// Admin revokes own other sessions (should revoke exactly 1 and keep current alive).
	revOthers := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/sessions/revoke-others", nil, adminCookie1, adminCSRF1, "")
	if revOthers.Code != http.StatusOK || !strings.Contains(revOthers.Body.String(), `"revoked":1`) {
		t.Fatalf("unexpected revoke-others response (%d): %s", revOthers.Code, revOthers.Body.String())
	}
	if me := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, adminCookie1, "", ""); me.Code != http.StatusOK {
		t.Fatalf("current admin session should remain valid after revoke-others, got %d", me.Code)
	}
}

func TestV34AccessListEdgeKeysAndThreeNewDNSProviders(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()
	seq := 4000

	// 1. Seed a site and an Access List with native Edge Auth + EdDSA JWT verifier.
	if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "edge-site", "domain": "edge.example.test", "template": "static",
	}, cookie, csrf, ""); rec.Code != http.StatusCreated {
		t.Fatalf("seed edge-site failed (%d): %s", rec.Code, rec.Body.String())
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	alCreate := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":                "edge-acl",
		"edge_auth_mode":      "native",
		"edge_api_key_header": "X-Edge-Key",
		"edge_jwt": map[string]any{
			"enabled":       true,
			"mode":          "eddsa",
			"eddsa_pub_key": pubB64,
			"issuer":        "https://idp.example.test",
			"leeway_sec":    30,
		},
	}, cookie, csrf, "")
	if alCreate.Code != http.StatusCreated {
		t.Fatalf("create edge access list failed (%d): %s", alCreate.Code, alCreate.Body.String())
	}
	var alResp struct {
		Item accesslist.AccessList `json:"item"`
	}
	if uerr := json.Unmarshal(alCreate.Body.Bytes(), &alResp); uerr != nil {
		t.Fatal(uerr)
	}
	alID := alResp.Item.ID

	// Bind to edge-site.
	if bind := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/edge-site/access-list", map[string]string{
		"access_list_id": alID,
	}, cookie, csrf, ""); bind.Code != http.StatusOK {
		t.Fatalf("bind edge-acl failed (%d): %s", bind.Code, bind.Body.String())
	}

	// Add native Edge API key -> 201, Cache-Control: no-store, returns plaintext once, syncs SHA-256 to .htaccess.
	ekRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/access-lists/"+alID+"/edge-keys", map[string]string{
		"label":      "ci-bot",
		"rate_limit": "100/60s",
	}, cookie, csrf, "")
	if ekRec.Code != http.StatusCreated {
		t.Fatalf("create edge key failed (%d): %s", ekRec.Code, ekRec.Body.String())
	}
	if cc := ekRec.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("edge-keys create missing Cache-Control: no-store")
	}
	var ekResp struct {
		Item accesslist.CreatedEdgeAPIKey `json:"item"`
	}
	if uerr := json.Unmarshal(ekRec.Body.Bytes(), &ekResp); uerr != nil {
		t.Fatal(uerr)
	}
	if !strings.HasPrefix(ekResp.Item.Secret, "lhtek_") || ekResp.Item.Entry.SHA256Hex != "" || ekResp.Item.Entry.RateLimit != "100/60s" {
		t.Fatalf("unexpected created edge key: %+v", ekResp.Item)
	}
	wantSum := sha256.Sum256([]byte(ekResp.Item.Secret))
	wantHex := hex.EncodeToString(wantSum[:])
	edgeSite, err := srv.Sites.Get("edge-site")
	if err != nil {
		t.Fatal(err)
	}
	htData, err := os.ReadFile(filepath.Join(edgeSite.DocRoot, ".htaccess"))
	if err != nil {
		t.Fatalf("read edge-site .htaccess: %v", err)
	}
	if !strings.Contains(string(htData), "EdgeApiKey sha256:"+wantHex) || !strings.Contains(string(htData), "EdgeJwtVerify eddsa:pub:"+pubB64) {
		t.Fatalf("expected EdgeApiKey and EdgeJwtVerify directives in .htaccess, got:\n%s", string(htData))
	}

	// GET /api/v1/access-lists never leaks SHA256Hex or plaintext secret.
	listRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/access-lists", nil, cookie, "", "")
	if strings.Contains(listRec.Body.String(), wantHex) || strings.Contains(listRec.Body.String(), ekResp.Item.Secret) {
		t.Fatalf("GET /access-lists leaked edge key hash or secret: %s", listRec.Body.String())
	}

	// Delete native Edge API key -> removes directive from .htaccess.
	delRec := makeV34UniqueReq(h, &seq, http.MethodDelete, "/api/v1/access-lists/"+alID+"/edge-keys/"+ekResp.Item.Entry.ID, nil, cookie, csrf, "")
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete edge key failed (%d): %s", delRec.Code, delRec.Body.String())
	}
	htAfter, err := os.ReadFile(filepath.Join(edgeSite.DocRoot, ".htaccess"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(htAfter), wantHex) {
		t.Fatalf("deleted edge key hash remained in .htaccess:\n%s", string(htAfter))
	}

	// 2. Create all 3 new lossless DNS-01 providers: hetzner, porkbun, digitalocean.
	for _, tc := range []struct {
		name   string
		secret string
		body   map[string]any
	}{
		{
			name:   "hetzner",
			secret: "hz-super-secret-token-123456",
			body: map[string]any{
				"name": "hz-prod",
				"type": "hetzner",
				"hetzner": map[string]any{
					"api_token": "hz-super-secret-token-123456",
					"zone":      "example.test",
				},
			},
		},
		{
			name:   "porkbun",
			secret: "sk1_super_secret_porkbun_key",
			body: map[string]any{
				"name": "pb-prod",
				"type": "porkbun",
				"porkbun": map[string]any{
					"api_key":        "pk1_public_porkbun_key_12345",
					"secret_api_key": "sk1_super_secret_porkbun_key",
					"domain":         "example.test",
				},
			},
		},
		{
			name:   "digitalocean",
			secret: "dop_v1_super_secret_do_token",
			body: map[string]any{
				"name": "do-prod",
				"type": "digitalocean",
				"digitalocean": map[string]any{
					"api_token": "dop_v1_super_secret_do_token",
					"domain":    "example.test",
				},
			},
		},
	} {
		rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/dns-providers", tc.body, cookie, csrf, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("create DNS provider %s failed (%d): %s", tc.name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), tc.secret) {
			t.Fatalf("DNS provider %s leaked secret in create response", tc.name)
		}
	}

	dpList := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/dns-providers", nil, cookie, "", "")
	if dpList.Code != http.StatusOK {
		t.Fatalf("list DNS providers failed (%d): %s", dpList.Code, dpList.Body.String())
	}
	for _, want := range []string{`"hetzner"`, `"porkbun"`, `"digitalocean"`} {
		if !strings.Contains(dpList.Body.String(), want) {
			t.Fatalf("GET /dns-providers missing %s: %s", want, dpList.Body.String())
		}
	}
	for _, secret := range []string{"hz-super-secret-token-123456", "sk1_super_secret_porkbun_key", "dop_v1_super_secret_do_token"} {
		if strings.Contains(dpList.Body.String(), secret) {
			t.Fatalf("GET /dns-providers leaked secret %q", secret)
		}
	}
}

func TestV34ListenerBindingsGuardedForNonAdmin(t *testing.T) {
	srv, _, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 5000

	for _, name := range []string{"site-a", "site-b"} {
		dom := name + ".example.test"
		if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", map[string]any{
			"name": name, "domain": dom, "template": "static",
		}, adminCookie, adminCSRF, ""); rec.Code != http.StatusCreated {
			t.Fatalf("seed %s failed (%d): %s", name, rec.Code, rec.Body.String())
		}
	}
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username: "op-a", Password: "OperatorAPassword!123", Role: auth.RoleOperator,
		SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	opACookie, opACSRF, _ := loginSessionUser(t, h, &seq, "op-a", "OperatorAPassword!123")
	_, proxyTok, err := srv.Auth.CreateAPIToken("proxy-only", []string{auth.ScopeProxyWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	detRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/sites/site-a/detail", nil, adminCookie, "", "")
	if detRec.Code != http.StatusOK {
		t.Fatalf("GET site-a detail failed (%d): %s", detRec.Code, detRec.Body.String())
	}
	var cur site.SiteDetail
	if uerr := json.Unmarshal(detRec.Body.Bytes(), &cur); uerr != nil {
		t.Fatal(uerr)
	}

	// Both restricted operator and proxy:write token MUST be denied (403) when changing listener_bindings.
	for _, attempt := range []struct {
		label    string
		bindings []olsconf.ListenerBinding
	}{
		{"cross-site", []olsconf.ListenerBinding{{ListenerName: "HTTP", Domains: "site-b.example.test"}}},
		{"wildcard", []olsconf.ListenerBinding{{ListenerName: "HTTP", Domains: "*"}}},
		{"clear-bindings", []olsconf.ListenerBinding{}},
	} {
		upd := map[string]any{
			"detail":            cur.Detail,
			"listener_bindings": attempt.bindings,
		}
		recOp := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/site-a/detail", upd, opACookie, opACSRF, "")
		if recOp.Code != http.StatusForbidden || !strings.Contains(recOp.Body.String(), `"required_scope":"admin"`) {
			t.Errorf("op-a %s listener_bindings: got %d (%s), want 403 admin", attempt.label, recOp.Code, recOp.Body.String())
		}
		recTok := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/site-a/detail", upd, nil, "", "Bearer "+proxyTok)
		if recTok.Code != http.StatusForbidden || !strings.Contains(recTok.Body.String(), `"required_scope":"admin"`) {
			t.Errorf("proxy:write %s listener_bindings: got %d (%s), want 403 admin", attempt.label, recTok.Code, recTok.Body.String())
		}
	}

	// Updating non-listener detail with nil OR unchanged listener_bindings succeeds.
	nextDet := cur.Detail
	nextDet.General.EnableGzip = "0"
	recNil := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/site-a/detail", map[string]any{
		"detail": nextDet,
	}, opACookie, opACSRF, "")
	if recNil.Code != http.StatusOK {
		t.Fatalf("op-a update detail with nil listener_bindings failed (%d): %s", recNil.Code, recNil.Body.String())
	}
	recSame := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/site-a/detail", map[string]any{
		"detail":            nextDet,
		"listener_bindings": cur.ListenerBindings,
	}, nil, "", "Bearer "+proxyTok)
	if recSame.Code != http.StatusOK {
		t.Fatalf("proxy:write update detail with unchanged listener_bindings failed (%d): %s", recSame.Code, recSame.Body.String())
	}
}

func TestV34HtaccessNestedAndSymlinkOwnershipFailClosed(t *testing.T) {
	srv, cfg, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 6000

	for _, name := range []string{"site-a", "site-b", "site-dup"} {
		if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", map[string]any{
			"name": name, "domain": name + ".example.test", "template": "static",
		}, adminCookie, adminCSRF, ""); rec.Code != http.StatusCreated {
			t.Fatalf("seed %s failed (%d): %s", name, rec.Code, rec.Body.String())
		}
	}
	siteA, err := srv.Sites.Get("site-a")
	if err != nil {
		t.Fatal(err)
	}
	siteB, err := srv.Sites.Get("site-b")
	if err != nil {
		t.Fatal(err)
	}
	// Nest site-b's DocRoot inside site-a's DocRoot and place a secret .htaccess there.
	nestedDocRoot := filepath.Join(siteA.DocRoot, "nested", "site-b")
	if merr := os.MkdirAll(nestedDocRoot, 0o755); merr != nil {
		t.Fatal(merr)
	}
	nestedHT := filepath.Join(nestedDocRoot, ".htaccess")
	if werr := os.WriteFile(nestedHT, []byte("# secret site-b rules\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	// Also test ambiguous overlapping root (site-dup sharing site-a's exact DocRoot).
	dupDir := filepath.Join(siteA.DocRoot, "shared")
	if merr := os.MkdirAll(dupDir, 0o755); merr != nil {
		t.Fatal(merr)
	}
	var disk struct {
		Sites []map[string]any `json:"sites"`
	}
	if rerr := srv.Store.ReadJSON("sites.json", &disk); rerr != nil {
		t.Fatal(rerr)
	}
	for i, s := range disk.Sites {
		switch s["name"] {
		case "site-b":
			disk.Sites[i]["doc_root"] = nestedDocRoot
		case "site-dup":
			disk.Sites[i]["doc_root"] = siteA.DocRoot
		}
	}
	if werr := srv.Store.WriteJSON("sites.json", disk); werr != nil {
		t.Fatal(werr)
	}
	// Also create a symlink inside site-a pointing outside to a target .htaccess.
	outsideDir := filepath.Join(cfg.SitesRoot, "outside-secret")
	if merr := os.MkdirAll(outsideDir, 0o755); merr != nil {
		t.Fatal(merr)
	}
	outsideHT := filepath.Join(outsideDir, ".htaccess")
	if werr := os.WriteFile(outsideHT, []byte("# outside\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	linkSub := filepath.Join(siteA.DocRoot, "escape-link")
	if serr := os.Symlink(outsideDir, linkSub); serr != nil {
		t.Fatal(serr)
	}
	_ = siteB

	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username: "op-a", Password: "OperatorAPassword!123", Role: auth.RoleOperator,
		SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	opACookie, opACSRF, _ := loginSessionUser(t, h, &seq, "op-a", "OperatorAPassword!123")

	// 1. Named site=site-a attempting to read/write nested site-b .htaccess -> 403.
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/file?site=site-a&path=nested/site-b/.htaccess", nil, opACookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 reading nested site-b via site-a, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/htaccess/file", map[string]any{
		"site": "site-a", "path": "nested/site-b/.htaccess", "content": "# pwned\n",
	}, opACookie, opACSRF, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 writing nested site-b via site-a, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Named site=site-a attempting to read/write symlink escaping site-a -> 403.
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/file?site=site-a&path=escape-link/.htaccess", nil, opACookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 reading symlink escape, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Ambiguous overlapping roots (site-a and site-dup share siteA.DocRoot) -> 403!
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/file?site=site-a&path=.htaccess", nil, opACookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on overlapping site roots (named), got %d: %s", rec.Code, rec.Body.String())
	}
	relRoot, _ := filepath.Rel(cfg.SitesRoot, filepath.Join(siteA.DocRoot, ".htaccess"))
	if rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/htaccess/file?path="+filepath.ToSlash(relRoot), nil, opACookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on overlapping site roots (unscoped), got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. CSRF denial and invalid .htaccess PUT emit audit events.
	if rec := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/htaccess/file", map[string]any{
		"site": "site-a", "path": ".htaccess", "content": "# no csrf\n",
	}, opACookie, "", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF, got %d", rec.Code)
	}
	if rec := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/htaccess/file", map[string]any{
		"site": "site-a", "path": "not-allowed.conf", "content": "bad\n",
	}, adminCookie, adminCSRF, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid htaccess filename, got %d", rec.Code)
	}
	auditRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/audit-log?limit=50", nil, adminCookie, "", "")
	if auditRec.Code != http.StatusOK {
		t.Fatalf("GET /audit-log failed (%d): %s", auditRec.Code, auditRec.Body.String())
	}
	if !strings.Contains(auditRec.Body.String(), `"auth.csrf_denied"`) || !strings.Contains(auditRec.Body.String(), `"htaccess_update"`) {
		t.Fatalf("expected auth.csrf_denied and htaccess_update audit events, got: %s", auditRec.Body.String())
	}
}

func TestV34RestrictedDashboardMetricsAndStreamRedacted(t *testing.T) {
	srv, cfg, _, _ := newV32TestServer(t)
	h := srv.Handler()
	seq := 7000

	if err := os.MkdirAll(filepath.Dir(cfg.OLSErrorLogPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.OLSErrorLogPath(), []byte("SECRET_GLOBAL_ERROR_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username: "viewer-a", Password: "ViewerAPassword!1234", Role: auth.RoleViewer,
		SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	viewerCookie, _, _ := loginSessionUser(t, h, &seq, "viewer-a", "ViewerAPassword!1234")

	// Metrics snapshot must omit shm & system and return restricted=true.
	mRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/dashboard/metrics", nil, viewerCookie, "", "")
	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/metrics failed (%d): %s", mRec.Code, mRec.Body.String())
	}
	mBody := mRec.Body.String()
	if !strings.Contains(mBody, `"restricted":true`) || !strings.Contains(mBody, `"site-a"`) ||
		strings.Contains(mBody, `"shm"`) || strings.Contains(mBody, `"system"`) {
		t.Fatalf("restricted metrics leaked global telemetry: %s", mBody)
	}

	// SSE stream must emit restricted=true with zero shm/system/logs.
	sCtx, sCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer sCancel()
	sReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/stream", http.NoBody).WithContext(sCtx)
	sReq.RemoteAddr = "198.51.100.77:45678"
	sReq.AddCookie(viewerCookie)
	sRec := httptest.NewRecorder()
	h.ServeHTTP(sRec, sReq)
	sBody := sRec.Body.String()
	if sRec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard/stream failed (%d): %s", sRec.Code, sBody)
	}
	if !strings.Contains(sBody, `"restricted":true`) || strings.Contains(sBody, `"shm"`) ||
		strings.Contains(sBody, `"system"`) || strings.Contains(sBody, "event: log") ||
		strings.Contains(sBody, "SECRET_GLOBAL_ERROR_LINE") {
		t.Fatalf("restricted SSE stream leaked global telemetry/logs: %s", sBody)
	}
}

func TestV34SharedCertificateMetadataProjection(t *testing.T) {
	srv, cfg, adminCookie, adminCSRF := newV32TestServer(t)
	h := srv.Handler()
	seq := 8000

	for _, tc := range []struct{ name, dom string }{
		{"site-a", "a.example.test"},
		{"site-b", "b.example.test"},
	} {
		if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", map[string]any{
			"name": tc.name, "domain": tc.dom, "template": "static",
		}, adminCookie, adminCSRF, ""); rec.Code != http.StatusCreated {
			t.Fatalf("seed %s failed (%d): %s", tc.name, rec.Code, rec.Body.String())
		}
	}
	certDir := filepath.Join(cfg.StateDir, "certs", "shared-cert")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	certPEM, keyPEM := writeSelfSignedCertPEM(t, "b.example.test", "a.example.test")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.Store.WriteJSON("acme/cert_meta.json", map[string]any{
		"certs": []acme.CertMeta{{
			CertID:          "cert_shared01",
			Domains:         []string{"b.example.test", "a.example.test"},
			Challenge:       acme.ChallengeDNS01,
			DNSProviderID:   "dns_secret_provider_99",
			CertPath:        certPath,
			KeyPath:         keyPath,
			ReferencedSites: []string{"site-b", "site-a"},
			LastError:       "secret error mentioning /etc/private/key.pem and site-b",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Auth.CreateUser(auth.CreateUserRequest{
		Username: "viewer-a", Password: "ViewerAPassword!1234", Role: auth.RoleViewer,
		SiteScopeMode: auth.SiteScopeRestricted, AllowedSites: []string{"site-a"},
	}); err != nil {
		t.Fatal(err)
	}
	viewerCookie, _, _ := loginSessionUser(t, h, &seq, "viewer-a", "ViewerAPassword!1234")

	rec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/certs", nil, viewerCookie, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/certs failed (%d): %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"a.example.test"`) || !strings.Contains(body, `"site-a"`) {
		t.Fatalf("expected authorized site-a metadata in projection, got: %s", body)
	}
	for _, leaked := range []string{"b.example.test", "site-b", "dns_secret_provider_99", certPath, keyPath, "secret error"} {
		if strings.Contains(body, leaked) {
			t.Fatalf("restricted /api/v1/certs leaked %q: %s", leaked, body)
		}
	}
}

func TestV34TOTPRecoveryRegenerateRotatesSession(t *testing.T) {
	srv, _, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()
	seq := 9000

	setupRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/setup", nil, cookie, csrf, "")
	if setupRec.Code != http.StatusOK {
		t.Fatalf("totp setup failed (%d): %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp auth.TOTPSetupResponse
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupResp); err != nil {
		t.Fatal(err)
	}
	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setupResp.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	// Use previous step for enable and current step for regenerate to avoid replay rejection.
	now := time.Now().UTC().Unix()
	codeEnable, err := auth.ComputeTOTP(rawSecret, now-30)
	if err != nil {
		t.Fatal(err)
	}
	enRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/enable", map[string]string{"code": codeEnable}, cookie, csrf, "")
	if enRec.Code != http.StatusOK {
		t.Fatalf("totp enable failed (%d): %s", enRec.Code, enRec.Body.String())
	}
	var enResp struct {
		CSRFToken string `json:"csrf_token"`
		SessionID string `json:"session_id"`
	}
	if uerr := json.Unmarshal(enRec.Body.Bytes(), &enResp); uerr != nil {
		t.Fatal(uerr)
	}
	enCookie := enRec.Result().Cookies()[0]

	codeRegen, err := auth.ComputeTOTP(rawSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	regenRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/auth/totp/recovery/regenerate", map[string]string{
		"password": "StrongV32Passphrase!9",
		"code":     codeRegen,
	}, enCookie, enResp.CSRFToken, "")
	if regenRec.Code != http.StatusOK {
		t.Fatalf("totp recovery regenerate failed (%d): %s", regenRec.Code, regenRec.Body.String())
	}
	var regenResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
		CSRFToken     string   `json:"csrf_token"`
		SessionID     string   `json:"session_id"`
	}
	if uerr := json.Unmarshal(regenRec.Body.Bytes(), &regenResp); uerr != nil {
		t.Fatal(uerr)
	}
	if len(regenResp.RecoveryCodes) != auth.RecoveryCodeCount || regenResp.CSRFToken == "" || regenResp.SessionID == "" || regenResp.SessionID == enResp.SessionID {
		t.Fatalf("expected rotated session on recovery regenerate, got: %+v (prev=%s)", regenResp, enResp.SessionID)
	}
	if len(regenRec.Result().Cookies()) == 0 {
		t.Fatal("recovery regenerate did not set rotated cookie")
	}
	if oldRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, enCookie, "", ""); oldRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected old session revoked after recovery regenerate, got %d", oldRec.Code)
	}
	newCookie := regenRec.Result().Cookies()[0]
	if meRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/auth/me", nil, newCookie, "", ""); meRec.Code != http.StatusOK {
		t.Fatalf("expected rotated session valid, got %d: %s", meRec.Code, meRec.Body.String())
	}
}

func TestV34BundleNativeEdgeAuthRoundTripAndFailClosed(t *testing.T) {
	srv, cfg, cookie, csrf := newV32TestServer(t)
	h := srv.Handler()
	seq := 10000

	// Seed site with a 5D defense block so we also verify EdgeAuth + Defense merge preservation.
	if rec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "edge-rt", "domain": "edgert.example.test", "template": "static",
	}, cookie, csrf, ""); rec.Code != http.StatusCreated {
		t.Fatalf("seed edge-rt failed (%d): %s", rec.Code, rec.Body.String())
	}
	defPol, _ := defense.Preset("monitor")
	if rec := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/defense?scope=edge-rt", map[string]any{
		"policy": defPol,
	}, cookie, csrf, ""); rec.Code != http.StatusOK {
		t.Fatalf("seed defense failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Prepare HS256 secret file inside <olsRoot>/conf/edge_auth/ and Ed25519 public key.
	hsSecretPath := filepath.Join(cfg.OLSRoot, "conf", "edge_auth", "edge_hs256.key")
	if err := os.MkdirAll(filepath.Dir(hsSecretPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hsSecretPath, []byte("super-secret-hs256-material-32bytes!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	// Create AccessList with native Edge Auth + HS256 secret file JWT.
	alRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/access-lists", map[string]any{
		"name":                "edge-hs256",
		"edge_auth_mode":      accesslist.EdgeAuthModeNative,
		"edge_api_key_header": "X-Edge-Token",
		"edge_jwt": map[string]any{
			"enabled":           true,
			"mode":              accesslist.EdgeJWTModeHS256File,
			"hs256_secret_file": hsSecretPath,
			"issuer":            "https://auth.example.test",
		},
	}, cookie, csrf, "")
	if alRec.Code != http.StatusCreated {
		t.Fatalf("create edge-hs256 access list failed (%d): %s", alRec.Code, alRec.Body.String())
	}
	var alResp struct {
		Item accesslist.AccessList `json:"item"`
	}
	if uerr := json.Unmarshal(alRec.Body.Bytes(), &alResp); uerr != nil {
		t.Fatal(uerr)
	}
	alID := alResp.Item.ID

	// Add an Edge API key and bind to edge-rt.
	ekRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/access-lists/"+alID+"/edge-keys", map[string]string{
		"label": "rt-key",
	}, cookie, csrf, "")
	if ekRec.Code != http.StatusCreated {
		t.Fatalf("create edge key failed (%d): %s", ekRec.Code, ekRec.Body.String())
	}
	var ekResp struct {
		Item accesslist.CreatedEdgeAPIKey `json:"item"`
	}
	_ = json.Unmarshal(ekRec.Body.Bytes(), &ekResp)
	sum := sha256.Sum256([]byte(ekResp.Item.Secret))
	wantHex := hex.EncodeToString(sum[:])

	if bind := makeV34UniqueReq(h, &seq, http.MethodPut, "/api/v1/sites/edge-rt/access-list", map[string]string{
		"access_list_id": alID,
	}, cookie, csrf, ""); bind.Code != http.StatusOK {
		t.Fatalf("bind edge-hs256 failed (%d): %s", bind.Code, bind.Body.String())
	}

	// Export bundle: MUST NOT contain raw hs256_secret_file path!
	expRec := makeV34UniqueReq(h, &seq, http.MethodGet, "/api/v1/config/export", nil, cookie, "", "")
	if expRec.Code != http.StatusOK {
		t.Fatalf("export failed (%d): %s", expRec.Code, expRec.Body.String())
	}
	rawExp := expRec.Body.String()
	if strings.Contains(rawExp, hsSecretPath) {
		t.Fatalf("bundle export leaked raw hs256_secret_file path: %s", rawExp)
	}
	if !strings.Contains(rawExp, `"has_hs256_secret_file": true`) && !strings.Contains(rawExp, `"has_hs256_secret_file":true`) {
		t.Fatalf("bundle export missing has_hs256_secret_file: %s", rawExp)
	}

	// Wipe .htaccess EdgeAuth marker to prove re-import reconstructs it cleanly alongside Defense block.
	edgeSite, err := srv.Sites.Get("edge-rt")
	if err != nil {
		t.Fatal(err)
	}
	htPath := filepath.Join(edgeSite.DocRoot, ".htaccess")
	if werr := os.WriteFile(htPath, []byte(defense.RenderManagedBlock(defPol)), 0o644); werr != nil {
		t.Fatal(werr)
	}

	// Preview + Apply with keep_existing overwrites site and MUST preserve EdgeAuth fields + HS256SecretFile + .htaccess!
	prevRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            json.RawMessage(expRec.Body.Bytes()),
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"edge-rt"},
	}, cookie, csrf, "")
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview round-trip failed (%d): %s", prevRec.Code, prevRec.Body.String())
	}
	var prevRes bundle.PreviewResult
	if uerr := json.Unmarshal(prevRec.Body.Bytes(), &prevRes); uerr != nil {
		t.Fatal(uerr)
	}
	appRec := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            json.RawMessage(expRec.Body.Bytes()),
		"preview_token":     prevRes.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
		"overwrite_sites":   []string{"edge-rt"},
	}, cookie, csrf, "")
	if appRec.Code != http.StatusOK {
		t.Fatalf("apply round-trip failed (%d): %s", appRec.Code, appRec.Body.String())
	}

	// Verify persisted AccessList preserved EdgeAuthMode, EdgeAPIKeys, EdgeJWT.HS256SecretFile.
	storedAL, err := srv.AccessLists.Get(alID)
	if err != nil {
		t.Fatal(err)
	}
	if storedAL.EdgeAuthMode != accesslist.EdgeAuthModeNative || storedAL.EdgeAPIKeyHeader != "X-Edge-Token" ||
		len(storedAL.EdgeAPIKeys) != 1 || storedAL.EdgeJWT == nil || storedAL.EdgeJWT.HS256SecretFile != hsSecretPath {
		t.Fatalf("round-trip lost native Edge Auth fields: %+v (jwt=%+v)", storedAL, storedAL.EdgeJWT)
	}

	// Verify .htaccess contains BOTH Edge Auth and 5D Defense blocks!
	htAfter, err := os.ReadFile(htPath)
	if err != nil {
		t.Fatal(err)
	}
	htText := string(htAfter)
	for _, want := range []string{accesslist.EdgeAuthBlockBegin, "EdgeApiKey sha256:" + wantHex, "EdgeJwtVerify hs256:file:" + hsSecretPath, accesslist.EdgeAuthBlockEnd, "# BEGIN LiteHTTPD 5D Defense"} {
		if !strings.Contains(htText, want) {
			t.Fatalf(".htaccess missing %q after bundle round-trip:\n%s", want, htText)
		}
	}

	// Fail closed (400) when importing HS256 file JWT with redacted empty path onto a NEW list ID.
	newBundle := bundle.BundleV1{
		SchemaVersion: bundle.SchemaVersion,
		PanelVersion:  "3.4.0",
		AccessLists: []bundle.ExportedAccessList{{
			ID:           "al_aabbccdd0011",
			Name:         "new-hs256",
			IPMode:       accesslist.IPModeOff,
			EdgeAuthMode: accesslist.EdgeAuthModeNative,
			EdgeJWT: &bundle.ExportedEdgeJWT{
				Enabled:            true,
				Mode:               accesslist.EdgeJWTModeHS256File,
				HasHS256SecretFile: true,
			},
			RedactedCredentials: true,
		}},
	}
	rawNew, _ := json.Marshal(newBundle)
	prevNew := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            json.RawMessage(rawNew),
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	if prevNew.Code != http.StatusOK {
		t.Fatalf("preview new-hs256 failed (%d): %s", prevNew.Code, prevNew.Body.String())
	}
	var prevNewRes bundle.PreviewResult
	_ = json.Unmarshal(prevNew.Body.Bytes(), &prevNewRes)
	appNew := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            json.RawMessage(rawNew),
		"preview_token":     prevNewRes.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	if appNew.Code != http.StatusBadRequest || !strings.Contains(appNew.Body.String(), "hs256_secret_file") {
		t.Fatalf("expected 400 fail-closed for unbound hs256_secret_file, got %d: %s", appNew.Code, appNew.Body.String())
	}

	// Verify EdDSA JWT round-trip without needing secret file rebinding.
	edBundle := bundle.BundleV1{
		SchemaVersion: bundle.SchemaVersion,
		PanelVersion:  "3.4.0",
		AccessLists: []bundle.ExportedAccessList{{
			ID:           "al_ddeeff001122",
			Name:         "eddsa-rt",
			IPMode:       accesslist.IPModeOff,
			EdgeAuthMode: accesslist.EdgeAuthModeNative,
			EdgeJWT: &bundle.ExportedEdgeJWT{
				Enabled:     true,
				Mode:        accesslist.EdgeJWTModeEdDSA,
				EdDSAPubKey: pubB64,
			},
			RedactedCredentials: true,
		}},
		Sites: []bundle.ExportedSite{{
			Name:         "eddsa-site",
			Domains:      []string{"eddsa.example.test"},
			Template:     site.TemplateStatic,
			AccessListID: "al_ddeeff001122",
			Enabled:      true,
		}},
	}
	rawEd, _ := json.Marshal(edBundle)
	prevEd := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/preview", map[string]any{
		"bundle":            json.RawMessage(rawEd),
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	var prevEdRes bundle.PreviewResult
	_ = json.Unmarshal(prevEd.Body.Bytes(), &prevEdRes)
	appEd := makeV34UniqueReq(h, &seq, http.MethodPost, "/api/v1/config/import/apply", map[string]any{
		"bundle":            json.RawMessage(rawEd),
		"preview_token":     prevEdRes.PreviewToken,
		"credential_policy": bundle.CredentialKeepExisting,
	}, cookie, csrf, "")
	if appEd.Code != http.StatusOK {
		t.Fatalf("apply eddsa bundle failed (%d): %s", appEd.Code, appEd.Body.String())
	}
	edSite, err := srv.Sites.Get("eddsa-site")
	if err != nil {
		t.Fatal(err)
	}
	edHT, err := os.ReadFile(filepath.Join(edSite.DocRoot, ".htaccess"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(edHT), "EdgeJwtVerify eddsa:pub:"+pubB64) {
		t.Fatalf("expected EdDSA EdgeJwtVerify in imported site .htaccess, got:\n%s", string(edHT))
	}
}
