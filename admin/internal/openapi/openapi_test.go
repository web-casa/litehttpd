package openapi

import (
	"encoding/json"
	"strings"
	"testing"
)

func sampleRoutes() []RouteDescriptor {
	return []RouteDescriptor{
		{
			Method:         "GET",
			Path:           "/api/v1/health",
			AuthMode:       AuthPublic,
			Summary:        "Health check",
			OperationID:    "getHealth",
			Tags:           []string{"system"},
			ResponseSchema: "HealthResponse",
		},
		{
			Method:         "POST",
			Path:           "/api/v1/auth/password",
			AuthMode:       AuthSessionOnly,
			CSRF:           true,
			Summary:        "Change administrator password",
			OperationID:    "changePassword",
			Tags:           []string{"auth"},
			RequestSchema:  "GenericObject",
			ResponseSchema: "GenericObject",
		},
		{
			Method:         "GET",
			Path:           "/api/v1/sites/{name}",
			AuthMode:       AuthAny,
			Scope:          "read",
			Summary:        "Get site details",
			OperationID:    "getSite",
			Tags:           []string{"sites"},
			ResponseSchema: "Site",
		},
		{
			Method:         "POST",
			Path:           "/api/v1/proxies/quick",
			AuthMode:       AuthAny,
			Scope:          "proxy:write",
			CSRF:           true,
			Summary:        "Create quick reverse proxy",
			OperationID:    "createQuickProxy",
			Tags:           []string{"proxies"},
			RequestSchema:  "QuickProxyRequest",
			ResponseSchema: "Site",
		},
		{
			Method:         "POST",
			Path:           "/api/v1/certs/issue",
			AuthMode:       AuthAny,
			Scope:          "cert:write",
			CSRF:           true,
			Summary:        "Issue TLS certificate",
			OperationID:    "issueCert",
			Tags:           []string{"certs"},
			RequestSchema:  "CertIssueRequest",
			ResponseSchema: "GenericObject",
		},
		{
			Method:         "POST",
			Path:           "/api/v1/diag/tls",
			AuthMode:       AuthAny,
			Scope:          "diag:read",
			CSRF:           true,
			Summary:        "Three-way TLS/PQC audit",
			OperationID:    "auditTLS",
			Tags:           []string{"diag"},
			RequestSchema:  "TLSAuditRequest",
			ResponseSchema: "TLSAuditReport",
		},
		{
			Method:         "POST",
			Path:           "/api/v1/tokens",
			AuthMode:       AuthAny,
			Scope:          "admin",
			CSRF:           true,
			Summary:        "Create scoped API token",
			OperationID:    "createToken",
			Tags:           []string{"tokens"},
			RequestSchema:  "APITokenCreateRequest",
			ResponseSchema: "APITokenCreatedResponse",
		},
		{
			Method:      "GET",
			Path:        "/api/v1/logs/stream/{kind}",
			AuthMode:    AuthAny,
			Scope:       "diag:read",
			Summary:     "Stream logs over SSE",
			OperationID: "streamLogs",
			Tags:        []string{"diag"},
			Streaming:   true,
		},
		{
			Method:         "PUT",
			Path:           "/api/v1/sites/{name}/defense/{section}",
			AuthMode:       AuthAny,
			Scope:          "defense:write",
			CSRF:           true,
			Summary:        "Update defense policy",
			OperationID:    "updateDefense",
			Tags:           []string{"defense"},
			RequestSchema:  "DefensePolicy",
			ResponseSchema: "DefensePolicy",
		},
	}
}

func TestMarshalJSONAndValidateParity(t *testing.T) {
	routes := sampleRoutes()
	data, err := MarshalJSON("3.2.0", routes)
	if err != nil {
		t.Fatalf("MarshalJSON() error = %v", err)
	}
	if err := ValidateParity(data, routes); err != nil {
		t.Fatalf("ValidateParity() unexpected error = %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	if got := doc["openapi"]; got != "3.1.0" {
		t.Fatalf("openapi version = %v, want 3.1.0", got)
	}

	comps := doc["components"].(map[string]any)
	secSchemes := comps["securitySchemes"].(map[string]any)
	bearer := secSchemes["BearerAuth"].(map[string]any)
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" || bearer["bearerFormat"] != "lht_<id>_<secret>" {
		t.Fatalf("unexpected BearerAuth scheme: %#v", bearer)
	}
	cookie := secSchemes["SessionCookie"].(map[string]any)
	if cookie["type"] != "apiKey" || cookie["in"] != "cookie" || cookie["name"] != "litehttpd_admin_session" {
		t.Fatalf("unexpected SessionCookie scheme: %#v", cookie)
	}

	schemas := comps["schemas"].(map[string]any)
	requiredSchemas := []string{
		"ErrorResponse",
		"HealthResponse",
		"Site",
		"QuickProxyRequest",
		"DNSProviderInput",
		"DNSProviderView",
		"CertIssueRequest",
		"TLSAuditRequest",
		"TLSAuditReport",
		"DiscoveredPort",
		"ContainerDiscoveryResult",
		"APITokenCreateRequest",
		"APITokenView",
		"APITokenCreatedResponse",
		"DefensePolicy",
		"ProbeResult",
		"SSETestResult",
		"WSTestResult",
		"GenericObject",
	}
	for _, name := range requiredSchemas {
		if _, ok := schemas[name]; !ok {
			t.Errorf("missing required schema %q", name)
		}
	}

	paths := doc["paths"].(map[string]any)

	// Verify public route security is empty array and create route emits 201.
	healthOp := paths["/api/v1/health"].(map[string]any)["get"].(map[string]any)
	if sec := healthOp["security"].([]any); len(sec) != 0 {
		t.Errorf("public route security = %#v, want empty array", sec)
	}
	if _, ok := healthOp["responses"].(map[string]any)["200"]; !ok {
		t.Errorf("GET /api/v1/health missing 200 response")
	}
	tokenOp := paths["/api/v1/tokens"].(map[string]any)["post"].(map[string]any)
	if _, ok := tokenOp["responses"].(map[string]any)["201"]; !ok {
		t.Errorf("POST /api/v1/tokens missing 201 response: %#v", tokenOp["responses"])
	}

	// Verify aligned schema properties match wire structs.
	healthProps := schemas["HealthResponse"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"ok", "version", "release_ui", "ols_running", "shm_available", "tls_expires_at", "audit_write_errors"} {
		if _, ok := healthProps[f]; !ok {
			t.Errorf("HealthResponse missing field %q", f)
		}
	}
	siteProps := schemas["Site"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"name", "domain", "domains", "doc_root", "template", "profile", "managed_state", "enabled", "ssl_enabled", "cert_path", "key_path", "streaming_mode", "upstreams", "routes"} {
		if _, ok := siteProps[f]; !ok {
			t.Errorf("Site missing field %q", f)
		}
	}
	if _, bad := siteProps["aliases"]; bad {
		t.Errorf("Site must use domains, not aliases")
	}
	qpProps := schemas["QuickProxyRequest"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"domain", "target", "name", "profile", "auto_ssl", "streaming_mode", "websocket", "force_https", "backends", "routes", "listeners", "defense_preset", "clear_defense_preset", "header_preset", "clear_header_preset", "enabled"} {
		if _, ok := qpProps[f]; !ok {
			t.Errorf("QuickProxyRequest missing field %q", f)
		}
	}
	for _, bad := range []string{"upstream", "enable_ssl", "strip_prefix", "dry_run"} {
		if _, exists := qpProps[bad]; exists {
			t.Errorf("QuickProxyRequest must not include unsupported field %q", bad)
		}
	}
	dnsInProps := schemas["DNSProviderInput"].(map[string]any)["properties"].(map[string]any)
	for _, nested := range []string{"cloudflare", "aliyun", "webhook", "dnspod", "route53", "hetzner", "porkbun", "digitalocean"} {
		if _, ok := dnsInProps[nested]; !ok {
			t.Errorf("DNSProviderInput missing nested field %q", nested)
		}
	}
	dnsViewTypeEnum := schemas["DNSProviderView"].(map[string]any)["properties"].(map[string]any)["type"].(map[string]any)["enum"].([]any)
	dnsTypeSet := make(map[string]bool, len(dnsViewTypeEnum))
	for _, v := range dnsViewTypeEnum {
		dnsTypeSet[v.(string)] = true
	}
	for _, want := range []string{"cloudflare", "aliyun", "webhook", "dnspod", "route53", "hetzner", "porkbun", "digitalocean"} {
		if !dnsTypeSet[want] {
			t.Errorf("DNSProviderView.type enum missing %q", want)
		}
	}
	if len(dnsViewTypeEnum) != 8 {
		t.Errorf("DNSProviderView.type enum len = %d, want 8", len(dnsViewTypeEnum))
	}
	dnsViewProps := schemas["DNSProviderView"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"id", "name", "type", "zone_hint", "masked_summary", "allow_loopback", "created_at", "updated_at"} {
		if _, ok := dnsViewProps[f]; !ok {
			t.Errorf("DNSProviderView missing field %q", f)
		}
	}
	certProps := schemas["CertIssueRequest"].(map[string]any)["properties"].(map[string]any)
	for _, want := range []string{"email", "staging"} {
		if _, exists := certProps[want]; !exists {
			t.Errorf("CertIssueRequest missing field %q", want)
		}
	}
	if _, exists := certProps["dry_run"]; exists {
		t.Errorf("CertIssueRequest must not include unsupported field %q", "dry_run")
	}
	tlsReqProps := schemas["TLSAuditRequest"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"site", "domain", "sni", "cert_path", "local_addr", "public_port", "skip_public", "check_hsts", "check_ocsp", "probe_pqc"} {
		if _, ok := tlsReqProps[f]; !ok {
			t.Errorf("TLSAuditRequest missing field %q", f)
		}
	}
	tlsEpProps := schemas["TLSProbeEndpoint"].(map[string]any)["properties"].(map[string]any)
	if _, ok := tlsEpProps["ocsp"]; !ok {
		t.Errorf("TLSProbeEndpoint missing ocsp field")
	}
	for _, v33Schema := range []string{
		"OCSPAuditResult",
		"AccessList",
		"AccessListCreateRequest",
		"AccessListUpdateRequest",
		"HealthMonSiteConfig",
		"RTReportSnapshot",
		"TelemetryPoint",
		"TelemetrySeriesResponse",
		"WhitelistStatus",
		"AlertChannelInput",
		"AlertChannelView",
		"AlertRule",
		"AlertHistoryResponse",
		"SnapshotDiffResponse",
		"MultiSnapshotDiffResponse",
		"ConfigBundleV1",
		"ConfigImportPreviewRequest",
		"ConfigImportApplyRequest",
		"ConfigImportApplyResponse",
		"PHPInventory",
		"PHPPoolRequest",
		"SitePHPUpdateRequest",
		"EdgeJWTConfig",
		"AccessListEdgeKeyCreateRequest",
		"AccessListEdgeKeyCreatedResponse",
		"LoginRequest",
		"MFAVerifyRequest",
		"AuthMeResponse",
		"TOTPSetupResponse",
		"TOTPEnableRequest",
		"TOTPEnableResponse",
		"TOTPDisableRequest",
		"TOTPRecoveryRegenRequest",
		"TOTPRecoveryRegenResponse",
		"HtaccessPutRequest",
		"SessionView",
		"SessionListResponse",
		"SessionRevokeResponse",
		"SessionRevokeOthersResponse",
		"UserView",
		"UserListResponse",
		"UserItemResponse",
		"UserCreateRequest",
		"UserUpdateRequest",
		"UserResetPasswordRequest",
	} {
		if _, ok := schemas[v33Schema]; !ok {
			t.Errorf("missing v3.3.0 schema %q", v33Schema)
		}
	}
	tlsRepProps := schemas["TLSAuditReport"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"domain", "sni", "status", "disk_local_match", "local_public_match", "disk", "disk_error", "local", "public", "diagnosis_zh", "diagnosis_en", "verify_note_zh", "verify_note_en"} {
		if _, ok := tlsRepProps[f]; !ok {
			t.Errorf("TLSAuditReport missing field %q", f)
		}
	}
	tokCreated := schemas["APITokenCreatedResponse"].(map[string]any)["properties"].(map[string]any)
	if _, ok := tokCreated["plaintext"]; !ok {
		t.Errorf("APITokenCreatedResponse missing plaintext field")
	}
	if _, ok := tokCreated["token"].(map[string]any)["$ref"]; !ok {
		t.Errorf("APITokenCreatedResponse.token must $ref APITokenView")
	}
	probeProps := schemas["ProbeResult"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"target", "network", "reachable", "healthy", "dial_ms", "status_code", "error", "diagnosis_zh", "diagnosis_en"} {
		if _, ok := probeProps[f]; !ok {
			t.Errorf("ProbeResult missing field %q", f)
		}
	}
	sseProps := schemas["SSETestResult"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"target", "event_times_ms", "buffered", "healthy", "diagnosis_zh", "diagnosis_en"} {
		if _, ok := sseProps[f]; !ok {
			t.Errorf("SSETestResult missing field %q", f)
		}
	}
	wsProps := schemas["WSTestResult"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"target", "dial_ms", "tls_ms", "upgrade_ms", "accepted", "diagnosis_zh", "diagnosis_en"} {
		if _, ok := wsProps[f]; !ok {
			t.Errorf("WSTestResult missing field %q", f)
		}
	}

	// Verify session-only route security contains only SessionCookie.
	pwOp := paths["/api/v1/auth/password"].(map[string]any)["post"].(map[string]any)
	pwSec := pwOp["security"].([]any)
	if len(pwSec) != 1 {
		t.Fatalf("session_only route security len = %d, want 1", len(pwSec))
	}
	if _, ok := pwSec[0].(map[string]any)["SessionCookie"]; !ok {
		t.Errorf("session_only route missing SessionCookie security: %#v", pwSec)
	}

	// Verify auth route security contains BearerAuth[scope] and SessionCookie.
	proxyOp := paths["/api/v1/proxies/quick"].(map[string]any)["post"].(map[string]any)
	proxySec := proxyOp["security"].([]any)
	if len(proxySec) != 2 {
		t.Fatalf("auth route security len = %d, want 2", len(proxySec))
	}
	bearerScopes := proxySec[0].(map[string]any)["BearerAuth"].([]any)
	if len(bearerScopes) != 1 || bearerScopes[0] != "proxy:write" {
		t.Errorf("BearerAuth scopes = %#v, want [proxy:write]", bearerScopes)
	}
	if _, ok := proxySec[1].(map[string]any)["SessionCookie"]; !ok {
		t.Errorf("auth route missing SessionCookie fallback requirement: %#v", proxySec)
	}

	// Verify path parameters extraction (multiple params).
	defOp := paths["/api/v1/sites/{name}/defense/{section}"].(map[string]any)["put"].(map[string]any)
	params := defOp["parameters"].([]any)
	if len(params) != 2 {
		t.Fatalf("expected 2 path params, got %d: %#v", len(params), params)
	}
	p0 := params[0].(map[string]any)
	p1 := params[1].(map[string]any)
	if p0["name"] != "name" || p0["in"] != "path" || p0["required"] != true {
		t.Errorf("unexpected param[0]: %#v", p0)
	}
	if p1["name"] != "section" || p1["in"] != "path" || p1["required"] != true {
		t.Errorf("unexpected param[1]: %#v", p1)
	}

	// Verify SSE streaming media type.
	sseOp := paths["/api/v1/logs/stream/{kind}"].(map[string]any)["get"].(map[string]any)
	sseContent := sseOp["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)
	if _, ok := sseContent["text/event-stream"]; !ok {
		t.Errorf("streaming route missing text/event-stream content type: %#v", sseContent)
	}
}

func TestBuildDefaultsAndDuplicatePathParams(t *testing.T) {
	routes := []RouteDescriptor{
		{
			Method:   "GET",
			Path:     "/api/v1/items/{id}/sub/{id}",
			AuthMode: "unknown_mode",
		},
		{
			Method: "",
			Path:   "/ignored",
		},
		{
			Method:              "GET",
			Path:                "/api/v1/metrics/prometheus",
			AuthMode:            AuthAny,
			Scope:               "read",
			ResponseContentType: "text/plain; version=0.0.4; charset=utf-8",
		},
		{
			Method:        "POST",
			Path:          "/api/v1/access-lists",
			AuthMode:      AuthAny,
			Scope:         "defense:write",
			CSRF:          true,
			SuccessStatus: 201,
		},
	}
	doc := Build("", routes)
	info := doc["info"].(map[string]any)
	if info["version"] != "dev" {
		t.Fatalf("empty version defaulted to %v, want dev", info["version"])
	}
	paths := doc["paths"].(map[string]map[string]any)
	promOp := paths["/api/v1/metrics/prometheus"]["get"].(map[string]any)
	promContent := promOp["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)
	if _, ok := promContent["text/plain; version=0.0.4; charset=utf-8"]; !ok {
		t.Fatalf("prometheus route missing text/plain media type: %#v", promContent)
	}
	alOp := paths["/api/v1/access-lists"]["post"].(map[string]any)
	if _, ok := alOp["responses"].(map[string]any)["201"]; !ok {
		t.Fatalf("access-lists create route missing 201 response: %#v", alOp["responses"])
	}
	if _, exists := paths["/ignored"]; exists {
		t.Fatalf("expected empty-method route to be skipped")
	}
	op := paths["/api/v1/items/{id}/sub/{id}"]["get"].(map[string]any)
	params := op["parameters"].([]map[string]any)
	if len(params) != 1 || params[0]["name"] != "id" {
		t.Fatalf("expected deduplicated path param [id], got %#v", params)
	}
	sec := op["security"].([]map[string][]string)
	if len(sec) != 1 {
		t.Fatalf("unknown AuthMode must fail closed to SessionCookie, got %#v", sec)
	}
	if _, ok := sec[0]["SessionCookie"]; !ok {
		t.Fatalf("expected SessionCookie requirement, got %#v", sec)
	}
}

func TestValidateParityNegativeCases(t *testing.T) {
	routes := sampleRoutes()
	base, err := MarshalJSON("3.2.0", routes)
	if err != nil {
		t.Fatalf("MarshalJSON() error = %v", err)
	}

	t.Run("missing route in spec", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		delete(doc["paths"].(map[string]any), "/api/v1/health")
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "missing route") {
			t.Fatalf("expected missing route error, got: %v", err)
		}
	})

	t.Run("extra orphan route in spec", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		doc["paths"].(map[string]any)["/api/v1/orphan"] = map[string]any{
			"get": map[string]any{
				"x-litehttpd-auth":  AuthPublic,
				"x-litehttpd-scope": "",
				"x-litehttpd-csrf":  false,
			},
		}
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "orphan route") {
			t.Fatalf("expected orphan route error, got: %v", err)
		}
	})

	t.Run("scope mismatch", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		op := doc["paths"].(map[string]any)["/api/v1/proxies/quick"].(map[string]any)["post"].(map[string]any)
		op["x-litehttpd-scope"] = "read"
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "x-litehttpd-scope") {
			t.Fatalf("expected scope mismatch error, got: %v", err)
		}
	})

	t.Run("auth mode and csrf mismatch", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		op := doc["paths"].(map[string]any)["/api/v1/auth/password"].(map[string]any)["post"].(map[string]any)
		op["x-litehttpd-auth"] = AuthAny
		op["x-litehttpd-csrf"] = false
		raw, _ := json.Marshal(doc)
		err := ValidateParity(raw, routes)
		if err == nil || !strings.Contains(err.Error(), "x-litehttpd-auth") || !strings.Contains(err.Error(), "x-litehttpd-csrf") {
			t.Fatalf("expected auth and csrf mismatch errors, got: %v", err)
		}
	})

	t.Run("broken schema ref", func(t *testing.T) {
		badRoutes := []RouteDescriptor{
			{
				Method:         "GET",
				Path:           "/api/v1/broken",
				AuthMode:       AuthAny,
				Scope:          "read",
				ResponseSchema: "DoesNotExist",
			},
		}
		raw, err := MarshalJSON("3.2.0", badRoutes)
		if err != nil {
			t.Fatalf("MarshalJSON() error = %v", err)
		}
		if err := ValidateParity(raw, badRoutes); err == nil || !strings.Contains(err.Error(), "DoesNotExist") {
			t.Fatalf("expected unresolved $ref error, got: %v", err)
		}
	})

	t.Run("broken securityScheme ref", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		doc["components"].(map[string]any)["schemas"].(map[string]any)["BadRef"] = map[string]any{
			"$ref": "#/components/securitySchemes/MissingScheme",
		}
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "MissingScheme") {
			t.Fatalf("expected unresolved securitySchemes ref error, got: %v", err)
		}
	})

	t.Run("invalid json and bad version", func(t *testing.T) {
		if err := ValidateParity([]byte("{not-json"), routes); err == nil {
			t.Fatal("expected JSON parse error")
		}
		if err := ValidateParity([]byte(`{"openapi":"3.0.3","paths":{},"components":{"schemas":{}}}`), routes); err == nil {
			t.Fatal("expected version mismatch error")
		}
	})

	t.Run("duplicate route descriptor", func(t *testing.T) {
		dups := []RouteDescriptor{
			{Method: "GET", Path: "/api/v1/health", AuthMode: AuthPublic},
			{Method: "get", Path: "/api/v1/health", AuthMode: AuthPublic},
		}
		raw, _ := MarshalJSON("3.2.0", dups)
		if err := ValidateParity(raw, dups); err == nil || !strings.Contains(err.Error(), "duplicate expected route") {
			t.Fatalf("expected duplicate route error, got: %v", err)
		}
	})

	t.Run("missing components or paths", func(t *testing.T) {
		if err := ValidateParity([]byte(`{"openapi":"3.1.0"}`), routes); err == nil {
			t.Fatal("expected missing paths error")
		}
		if err := ValidateParity([]byte(`{"openapi":"3.1.0","paths":{}}`), routes); err == nil {
			t.Fatal("expected missing components error")
		}
		if err := ValidateParity([]byte(`{"openapi":"3.1.0","paths":{},"components":{}}`), routes); err == nil {
			t.Fatal("expected missing components.schemas error")
		}
	})

	t.Run("security mismatch detection", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		healthOp := doc["paths"].(map[string]any)["/api/v1/health"].(map[string]any)["get"].(map[string]any)
		healthOp["security"] = []any{map[string]any{"SessionCookie": []any{}}}
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "security") {
			t.Fatalf("expected public security mismatch error, got: %v", err)
		}

		_ = json.Unmarshal(base, &doc)
		pwOp := doc["paths"].(map[string]any)["/api/v1/auth/password"].(map[string]any)["post"].(map[string]any)
		pwOp["security"] = []any{map[string]any{"BearerAuth": []any{"admin"}}, map[string]any{"SessionCookie": []any{}}}
		raw, _ = json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "security") {
			t.Fatalf("expected session_only security mismatch error, got: %v", err)
		}

		_ = json.Unmarshal(base, &doc)
		proxyOp := doc["paths"].(map[string]any)["/api/v1/proxies/quick"].(map[string]any)["post"].(map[string]any)
		proxyOp["security"] = []any{map[string]any{"BearerAuth": []any{"read"}}, map[string]any{"SessionCookie": []any{}}}
		raw, _ = json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "security") {
			t.Fatalf("expected bearer scope security mismatch error, got: %v", err)
		}

		_ = json.Unmarshal(base, &doc)
		siteOp := doc["paths"].(map[string]any)["/api/v1/sites/{name}"].(map[string]any)["get"].(map[string]any)
		delete(siteOp, "security")
		raw, _ = json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "missing security") {
			t.Fatalf("expected missing security error, got: %v", err)
		}
	})

	t.Run("duplicate operationId detection", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		doc["paths"].(map[string]any)["/api/v1/sites/{name}"].(map[string]any)["get"].(map[string]any)["operationId"] = "getHealth"
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "duplicate operationId") {
			t.Fatalf("expected duplicate operationId error, got: %v", err)
		}
	})

	t.Run("unsupported ref prefix rejection", func(t *testing.T) {
		var doc map[string]any
		_ = json.Unmarshal(base, &doc)
		doc["components"].(map[string]any)["schemas"].(map[string]any)["BadPrefix"] = map[string]any{
			"$ref": "#/components/parameters/Foo",
		}
		raw, _ := json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "unsupported $ref prefix") {
			t.Fatalf("expected unsupported $ref prefix error, got: %v", err)
		}

		_ = json.Unmarshal(base, &doc)
		doc["components"].(map[string]any)["schemas"].(map[string]any)["ExternalRef"] = map[string]any{
			"$ref": "https://attacker.example/evil.json",
		}
		raw, _ = json.Marshal(doc)
		if err := ValidateParity(raw, routes); err == nil || !strings.Contains(err.Error(), "unsupported $ref prefix") {
			t.Fatalf("expected external $ref rejection error, got: %v", err)
		}
	})

	t.Run("access policy validation", func(t *testing.T) {
		badPolicyRoutes := []RouteDescriptor{
			{
				Method:       "GET",
				Path:         "/api/v1/bad-policy",
				AuthMode:     AuthAny,
				AccessPolicy: "bogus_policy",
				Scope:        "read",
			},
		}
		rawBad, err := MarshalJSON("3.4.0", badPolicyRoutes)
		if err != nil {
			t.Fatal(err)
		}
		if perr := ValidateParity(rawBad, badPolicyRoutes); perr == nil || !strings.Contains(perr.Error(), "invalid x-litehttpd-access-policy") {
			t.Fatalf("expected invalid access policy error, got: %v", perr)
		}

		mismatchRoutes := []RouteDescriptor{
			{
				Method:       "GET",
				Path:         "/api/v1/admin-mismatch",
				AuthMode:     AuthAny,
				AccessPolicy: PolicyAdminOnly,
				Scope:        "read",
			},
		}
		rawMismatch, err := MarshalJSON("3.4.0", mismatchRoutes)
		if err != nil {
			t.Fatal(err)
		}
		if perr := ValidateParity(rawMismatch, mismatchRoutes); perr == nil || !strings.Contains(perr.Error(), "requires scope") {
			t.Fatalf("expected admin_only scope invariant error, got: %v", perr)
		}
	})
}
