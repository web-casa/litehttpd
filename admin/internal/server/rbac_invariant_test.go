package server

import (
	"reflect"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/bundle"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/site"
)

// fieldPolicy classifies every exported field of security-sensitive API structs.
// Adding a new exported field to VHostDetail, VHostGeneral, VHostRewrite, VHostSSL,
// VHostLogs, VHostExpires, QuickProxyRequest, or bundle.ExportedRoute WITHOUT
// registering its RBAC/confinement policy here MUST fail CI immediately.
type fieldPolicy string

const (
	policyAdminOnly         fieldPolicy = "admin_only"
	policyCertWriteConfined fieldPolicy = "cert_write_confined"
	policyDefenseWrite      fieldPolicy = "defense_write"
	policySiteScopedSafe    fieldPolicy = "site_scoped_safe"
	policyValidatedRoute    fieldPolicy = "validated_route"
)

func assertStructFieldsClassified(t *testing.T, structName string, typ reflect.Type, policy map[string]fieldPolicy) {
	t.Helper()
	seen := make(map[string]bool, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		seen[f.Name] = true
		p, ok := policy[f.Name]
		if !ok || p == "" {
			t.Errorf("unclassified exported field %s.%s — declare its RBAC/confinement policy in rbac_invariant_test.go", structName, f.Name)
		}
	}
	for name := range policy {
		if !seen[name] {
			t.Errorf("stale RBAC policy entry %s.%s — field no longer exists", structName, name)
		}
	}
}

func TestRBACStructFieldClassificationInvariants(t *testing.T) {
	vhostDetailPolicy := map[string]fieldPolicy{
		"General":        policySiteScopedSafe, // Individual sensitive sub-fields guarded below!
		"Rewrite":        policyAdminOnly,
		"Realms":         policyAdminOnly,
		"Contexts":       policyAdminOnly,
		"WebSockets":     policyAdminOnly,
		"Expires":        policyAdminOnly,
		"SSL":            policyCertWriteConfined,
		"AccessControl":  policyDefenseWrite,
		"Logs":           policyAdminOnly,
		"ExtProcessors":  policyAdminOnly,
		"ScriptHandlers": policyAdminOnly,
	}
	vhostGeneralPolicy := map[string]fieldPolicy{
		"DocRoot":        policyAdminOnly,
		"VHDomain":       policyAdminOnly,
		"VHAliases":      policyAdminOnly,
		"AdminEmails":    policyAdminOnly,
		"EnableGzip":     policySiteScopedSafe,
		"EnableBr":       policySiteScopedSafe,
		"EnableZstd":     policySiteScopedSafe,
		"IndexFiles":     policyAdminOnly,
		"UseServerIndex": policyAdminOnly,
		"AutoIndex":      policyAdminOnly,
	}
	quickProxyPolicy := map[string]fieldPolicy{
		"Name":               policySiteScopedSafe, // create is PolicyUnrestrictedOp; update ignores Name
		"Domain":             policyAdminOnly,
		"Domains":            policyAdminOnly,
		"Target":             policySiteScopedSafe, // validated via ParseTarget (UDS allowlist + IMDS block)
		"Backends":           policySiteScopedSafe, // validated via normalizeBackends (UDS allowlist + IMDS block)
		"Profile":            policySiteScopedSafe,
		"StreamingMode":      policySiteScopedSafe,
		"WebSocket":          policySiteScopedSafe,
		"WebSocketPath":      policySiteScopedSafe,
		"ForceHTTPS":         policySiteScopedSafe,
		"Routes":             policyValidatedRoute, // static confined to site root; proxy/ws UDS + IMDS checked
		"Listeners":          policyAdminOnly,
		"DefensePreset":      policyDefenseWrite,
		"ClearDefensePreset": policyDefenseWrite,
		"HeaderPreset":       policySiteScopedSafe,
		"ClearHeaderPreset":  policySiteScopedSafe,
		"AutoSSL":            policySiteScopedSafe, // advisory only during create/update
		"Enabled":            policyAdminOnly,
	}
	bundleRoutePolicy := map[string]fieldPolicy{
		"ID":          policyValidatedRoute,
		"MatchType":   policyValidatedRoute,
		"Path":        policyValidatedRoute,
		"Action":      policyValidatedRoute,
		"Upstream":    policyValidatedRoute,
		"Target":      policyValidatedRoute, // static/spa strictly relative to docRoot
		"StripPrefix": policyValidatedRoute,
		"StatusCode":  policyValidatedRoute,
		"WebSocket":   policyValidatedRoute,
	}

	assertStructFieldsClassified(t, "olsconf.VHostDetail", reflect.TypeOf(olsconf.VHostDetail{}), vhostDetailPolicy)
	assertStructFieldsClassified(t, "olsconf.VHostGeneral", reflect.TypeOf(olsconf.VHostGeneral{}), vhostGeneralPolicy)
	assertStructFieldsClassified(t, "site.QuickProxyRequest", reflect.TypeOf(site.QuickProxyRequest{}), quickProxyPolicy)
	assertStructFieldsClassified(t, "bundle.ExportedRoute", reflect.TypeOf(bundle.ExportedRoute{}), bundleRoutePolicy)
}

func TestRequiredSiteDetailScopeEnforcesEveryPrivilegedSection(t *testing.T) {
	base := olsconf.VHostDetail{
		General: olsconf.VHostGeneral{
			DocRoot:   "/var/www/site-a/public",
			VHDomain:  "a.example.test",
			VHAliases: "www.a.example.test",
		},
		Rewrite: olsconf.VHostRewrite{Enable: "1", Rules: "RewriteEngine On"},
		Realms:  []olsconf.VHostRealm{{Name: "r1", UserDBLocation: "/tmp/h"}},
		Contexts: []olsconf.VHostContext{
			{URI: "/", Type: "static", Location: "/var/www/site-a/public", AllowBrowse: "1"},
		},
		WebSockets:     []olsconf.VHostWebSocket{{URI: "/ws", Address: "127.0.0.1:8080"}},
		Logs:           olsconf.VHostLogs{ErrorLogLevel: "WARN"},
		ExtProcessors:  []olsconf.ExtProcessor{{Name: "p1", Type: "proxy", Address: "http://127.0.0.1:8080"}},
		ScriptHandlers: []olsconf.ScriptHandler{{Suffix: "php", Type: "lsapi", Handler: "lsphp"}},
	}
	nonAdmin := auth.Principal{
		Kind:          auth.PrincipalKindSession,
		ID:            "op",
		Name:          "op",
		Role:          auth.RoleOperator,
		Scopes:        []string{auth.ScopeRead, auth.ScopeProxyWrite},
		SiteScopeMode: auth.SiteScopeRestricted,
		AllowedSites:  []string{"site-a"},
	}

	// Identical payload passes.
	if reqScope, ok := requiredSiteDetailScope(base, nil, base, nil, nonAdmin); !ok {
		t.Fatalf("expected identical detail to pass, got required_scope=%q", reqScope)
	}

	cases := []struct {
		name      string
		mutate    func(*olsconf.VHostDetail)
		wantScope string
	}{
		{"doc_root", func(d *olsconf.VHostDetail) { d.General.DocRoot = "/etc" }, auth.ScopeAdmin},
		{"vh_domain", func(d *olsconf.VHostDetail) { d.General.VHDomain = "b.example.test" }, auth.ScopeAdmin},
		{"vh_aliases", func(d *olsconf.VHostDetail) { d.General.VHAliases = "b.example.test" }, auth.ScopeAdmin},
		{"auto_index", func(d *olsconf.VHostDetail) { d.General.AutoIndex = "1" }, auth.ScopeAdmin},
		{"index_files", func(d *olsconf.VHostDetail) { d.General.IndexFiles = "evil.html" }, auth.ScopeAdmin},
		{"use_server_index", func(d *olsconf.VHostDetail) { d.General.UseServerIndex = "0" }, auth.ScopeAdmin},
		{"admin_emails", func(d *olsconf.VHostDetail) { d.General.AdminEmails = "evil@example.test" }, auth.ScopeAdmin},
		{"expires", func(d *olsconf.VHostDetail) { d.Expires.EnableExpires = "1" }, auth.ScopeAdmin},
		{"rewrite_enable", func(d *olsconf.VHostDetail) { d.Rewrite.Enable = "0" }, auth.ScopeAdmin},
		{"rewrite_rules", func(d *olsconf.VHostDetail) { d.Rewrite.Rules = "RewriteRule ^ /etc/passwd" }, auth.ScopeAdmin},
		{"realms", func(d *olsconf.VHostDetail) {
			d.Realms = []olsconf.VHostRealm{{Name: "evil", UserDBLocation: "/etc/shadow"}}
		}, auth.ScopeAdmin},
		{"contexts", func(d *olsconf.VHostDetail) {
			d.Contexts = []olsconf.VHostContext{{URI: "/etc", Type: "static", Location: "/etc", AllowBrowse: "1"}}
		}, auth.ScopeAdmin},
		{"websockets", func(d *olsconf.VHostDetail) {
			d.WebSockets = []olsconf.VHostWebSocket{{URI: "/ws2", Address: "127.0.0.1:9999"}}
		}, auth.ScopeAdmin},
		{"logs", func(d *olsconf.VHostDetail) { d.Logs.ErrorLogLevel = "DEBUG" }, auth.ScopeAdmin},
		{"ext_processors", func(d *olsconf.VHostDetail) {
			d.ExtProcessors = []olsconf.ExtProcessor{{Name: "evil", Type: "lsapi", Path: "/bin/sh"}}
		}, auth.ScopeAdmin},
		{"script_handlers", func(d *olsconf.VHostDetail) {
			d.ScriptHandlers = []olsconf.ScriptHandler{{Suffix: "sh", Type: "lsapi", Handler: "evil"}}
		}, auth.ScopeAdmin},
		{"ssl", func(d *olsconf.VHostDetail) { d.SSL.CertFile = "/etc/ssl/certs/new.pem" }, auth.ScopeCertWrite},
		{"access_control", func(d *olsconf.VHostDetail) { d.AccessControl.Deny = "10.0.0.1" }, auth.ScopeDefenseWrite},
	}
	for _, tc := range cases {
		next := base
		tc.mutate(&next)
		gotScope, ok := requiredSiteDetailScope(base, nil, next, nil, nonAdmin)
		if ok || gotScope != tc.wantScope {
			t.Errorf("%s: expected deny with scope %q, got ok=%v scope=%q", tc.name, tc.wantScope, ok, gotScope)
		}
	}
}
