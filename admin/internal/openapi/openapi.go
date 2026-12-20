// Package openapi generates an OpenAPI 3.1.0 specification from LiteHTTPD Admin
// route descriptors and validates bidirectional parity against the live router.
package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// SpecVersion is the OpenAPI specification version emitted by Build.
const SpecVersion = "3.1.0"

// JSONSchemaDialect is the JSON Schema dialect referenced by the emitted spec.
const JSONSchemaDialect = "https://json-schema.org/draft/2020-12/schema"

// AccessPolicy constants classify authorization requirements for both Cookie Sessions
// and Bearer Tokens on every route descriptor.
const (
	PolicyPublic                    = "public"
	PolicySessionSelf               = "session_self"
	PolicyAdminOnly                 = "admin_only"
	PolicyAdminSessionOrScopedToken = "admin_session_or_scoped_token"
	PolicyUnrestrictedOp            = "unrestricted_op"
	PolicySiteScoped                = "site_scoped"
	PolicyFilteredList              = "filtered_list"
)

// IsValidAccessPolicy reports whether policy is a recognized LiteHTTPD access policy.
func IsValidAccessPolicy(policy string) bool {
	switch policy {
	case PolicyPublic,
		PolicySessionSelf,
		PolicyAdminOnly,
		PolicyAdminSessionOrScopedToken,
		PolicyUnrestrictedOp,
		PolicySiteScoped,
		PolicyFilteredList:
		return true
	default:
		return false
	}
}

// AuthMode constants classify how a route authenticates callers.
const (
	AuthPublic      = "public"
	AuthSessionOnly = "session_only"
	AuthAny         = "auth"
)

const (
	schemaRefPrefix   = "#/components/schemas/"
	securityRefPrefix = "#/components/securitySchemes/"
)

// RouteDescriptor describes a single HTTP API route for OpenAPI generation and
// bidirectional auth/scope parity checking.
type RouteDescriptor struct {
	Method              string   // "GET", "POST", "PUT", "DELETE"
	Path                string   // e.g. "/api/v1/sites/{name}"
	AuthMode            string   // AuthPublic | AuthSessionOnly | AuthAny
	AccessPolicy        string   // PolicyPublic | PolicySessionSelf | PolicyAdminOnly | PolicyAdminSessionOrScopedToken | PolicyUnrestrictedOp | PolicySiteScoped | PolicyFilteredList
	Scope               string   // required Bearer scope, e.g. "read", "diag:read", "proxy:write", "cert:write", "defense:write", "admin"
	CSRF                bool     // true if cookie-authenticated requests must supply X-CSRF-Token
	Summary             string   // short human-readable summary
	OperationID         string   // stable OpenAPI operationId
	Tags                []string // OpenAPI tag groupings
	RequestSchema       string   // optional schema name under components/schemas
	ResponseSchema      string   // optional schema name under components/schemas
	Streaming           bool     // true for SSE endpoints (text/event-stream)
	SuccessStatus       int      // optional HTTP success status code (defaults to 201 for known create routes, else 200)
	ResponseContentType string   // optional non-JSON response media type (e.g. Prometheus text/plain)
}

var httpOperationMethods = map[string]bool{
	"get":     true,
	"put":     true,
	"post":    true,
	"delete":  true,
	"options": true,
	"head":    true,
	"patch":   true,
	"trace":   true,
}

// Build constructs a complete OpenAPI 3.1.0 document from version and routes.
func Build(version string, routes []RouteDescriptor) map[string]any {
	if strings.TrimSpace(version) == "" {
		version = "dev"
	}

	paths := make(map[string]map[string]any)
	for _, r := range routes {
		method := strings.ToLower(strings.TrimSpace(r.Method))
		path := strings.TrimSpace(r.Path)
		if method == "" || path == "" {
			continue
		}
		if paths[path] == nil {
			paths[path] = make(map[string]any)
		}
		paths[path][method] = buildOperation(r)
	}

	return map[string]any{
		"openapi":           SpecVersion,
		"jsonSchemaDialect": JSONSchemaDialect,
		"info": map[string]any{
			"title":       "LiteHTTPD Admin API",
			"version":     version,
			"description": "Zero-PHP standalone HTTPS/UDS control plane API for LiteHTTPD and OpenLiteSpeed. Supports cookie sessions with CSRF protection and least-privilege scoped Bearer tokens. Access policies (x-litehttpd-access-policy): public (unauthenticated), session_self (authenticated self-service/metadata; no admin requirement), admin_only (requires admin scope for both Cookie Sessions and Bearer Tokens), admin_session_or_scoped_token (Cookie Sessions require admin; Bearer Tokens require unrestricted scope matching x-litehttpd-scope), unrestricted_op (requires unrestricted site scope for both Sessions and Tokens), site_scoped (authorized per site), filtered_list (returns authorized subset only).",
			"license": map[string]any{
				"name": "GPL-3.0-or-later",
			},
		},
		"servers": []map[string]any{
			{"url": "/"},
		},
		"paths": paths,
		"components": map[string]any{
			"securitySchemes": buildSecuritySchemes(),
			"schemas":         buildSchemas(),
		},
	}
}

// MarshalJSON builds and pretty-prints the OpenAPI 3.1.0 JSON document.
func MarshalJSON(version string, routes []RouteDescriptor) ([]byte, error) {
	doc := Build(version, routes)
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal openapi spec: %w", err)
	}
	return append(data, '\n'), nil
}

func buildOperation(r RouteDescriptor) map[string]any {
	op := map[string]any{
		"x-litehttpd-auth":  r.AuthMode,
		"x-litehttpd-scope": r.Scope,
		"x-litehttpd-csrf":  r.CSRF,
		"security":          buildSecurity(r.AuthMode, r.Scope),
		"responses":         buildResponses(r),
	}
	if r.AccessPolicy != "" {
		op["x-litehttpd-access-policy"] = r.AccessPolicy
	}
	if r.Summary != "" {
		op["summary"] = r.Summary
	}
	if r.OperationID != "" {
		op["operationId"] = r.OperationID
	}
	if len(r.Tags) > 0 {
		tags := make([]string, len(r.Tags))
		copy(tags, r.Tags)
		op["tags"] = tags
	}
	if params := extractPathParams(r.Path); len(params) > 0 {
		op["parameters"] = params
	}
	if r.RequestSchema != "" {
		op["requestBody"] = map[string]any{
			"required": true,
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": schemaRef(r.RequestSchema),
				},
			},
		}
	}
	return op
}

func buildSecurity(authMode, scope string) []map[string][]string {
	switch authMode {
	case AuthPublic:
		return []map[string][]string{}
	case AuthAny:
		scopes := []string{}
		if scope != "" {
			scopes = []string{scope}
		}
		return []map[string][]string{
			{"BearerAuth": scopes},
			{"SessionCookie": {}},
		}
	case AuthSessionOnly:
		return []map[string][]string{
			{"SessionCookie": {}},
		}
	default:
		// Fail closed in generated security requirements for unrecognized modes.
		return []map[string][]string{
			{"SessionCookie": {}},
		}
	}
}

func effectiveSuccessStatus(r RouteDescriptor) string {
	if r.SuccessStatus > 0 {
		return strconv.Itoa(r.SuccessStatus)
	}
	if strings.EqualFold(strings.TrimSpace(r.Method), "POST") {
		switch strings.TrimSpace(r.Path) {
		case "/api/v1/proxies", "/api/v1/sites", "/api/v1/dns-providers", "/api/v1/tokens":
			return "201"
		}
	}
	return "200"
}

func buildResponses(r RouteDescriptor) map[string]any {
	status := effectiveSuccessStatus(r)
	okDesc := "OK"
	if status == "201" {
		okDesc = "Created"
	}
	var okResponse map[string]any
	switch {
	case r.Streaming:
		streamSchema := map[string]any{"type": "string"}
		if r.ResponseSchema != "" {
			streamSchema = schemaRef(r.ResponseSchema)
		}
		okResponse = map[string]any{
			"description": "Server-Sent Events stream",
			"content": map[string]any{
				"text/event-stream": map[string]any{
					"schema": streamSchema,
				},
			},
		}
	case r.ResponseContentType != "":
		okResponse = map[string]any{
			"description": okDesc,
			"content": map[string]any{
				r.ResponseContentType: map[string]any{
					"schema": map[string]any{"type": "string"},
				},
			},
		}
	default:
		respName := r.ResponseSchema
		if respName == "" {
			respName = "GenericObject"
		}
		okResponse = map[string]any{
			"description": okDesc,
			"content": map[string]any{
				"application/json": map[string]any{
					"schema": schemaRef(respName),
				},
			},
		}
	}

	errContent := map[string]any{
		"application/json": map[string]any{
			"schema": schemaRef("ErrorResponse"),
		},
	}

	return map[string]any{
		status: okResponse,
		"400":  map[string]any{"description": "Bad Request", "content": errContent},
		"401":  map[string]any{"description": "Unauthorized", "content": errContent},
		"403":  map[string]any{"description": "Forbidden", "content": errContent},
		"429":  map[string]any{"description": "Too Many Requests", "content": errContent},
	}
}

func extractPathParams(path string) []map[string]any {
	var params []map[string]any
	seen := make(map[string]bool)
	rest := path
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			break
		}
		rest = rest[start+1:]
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			break
		}
		name := strings.TrimSpace(rest[:end])
		rest = rest[end+1:]
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		params = append(params, map[string]any{
			"name":     name,
			"in":       "path",
			"required": true,
			"schema": map[string]any{
				"type": "string",
			},
		})
	}
	return params
}

func schemaRef(name string) map[string]any {
	return map[string]any{"$ref": schemaRefPrefix + name}
}

func buildSecuritySchemes() map[string]any {
	return map[string]any{
		"BearerAuth": map[string]any{ //nolint:gosec // OpenAPI bearerFormat placeholder, not a hardcoded credential
			"type":         "http",
			"scheme":       "bearer",
			"bearerFormat": "lht_<id>_<secret>",
			"description":  "Scoped API token passed via Authorization: Bearer lht_<8hex>_<43char_base64url>. Presence of Authorization header never falls back to SessionCookie.",
		},
		"SessionCookie": map[string]any{
			"type":        "apiKey",
			"in":          "cookie",
			"name":        "litehttpd_admin_session",
			"description": "Authenticated browser session cookie. Write requests require the matching X-CSRF-Token header.",
		},
	}
}

func buildSchemas() map[string]any {
	return map[string]any{
		"ErrorResponse": map[string]any{
			"type":     "object",
			"required": []string{"error"},
			"properties": map[string]any{
				"error": map[string]any{"type": "string"},
				"code":  map[string]any{"type": "string"},
			},
		},
		"HealthResponse": map[string]any{
			"type":     "object",
			"required": []string{"ok", "version", "release_ui", "ols_running", "shm_available", "tls_expires_at", "audit_write_errors"},
			"properties": map[string]any{
				"ok":                 map[string]any{"type": "boolean"},
				"version":            map[string]any{"type": "string"},
				"release_ui":         map[string]any{"type": "boolean"},
				"ols_running":        map[string]any{"type": "boolean"},
				"shm_available":      map[string]any{"type": "boolean"},
				"recovery_blocked":   map[string]any{"type": "boolean"},
				"tls_expires_at":     map[string]any{"type": "string", "format": "date-time"},
				"audit_write_errors": map[string]any{"type": "integer"},
			},
		},
		"Backend": map[string]any{
			"type":     "object",
			"required": []string{"scheme", "address"},
			"properties": map[string]any{
				"scheme":  map[string]any{"type": "string", "enum": []string{"http", "https", "uds"}},
				"address": map[string]any{"type": "string"},
				"port":    map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
				"weight":  map[string]any{"type": "integer"},
				"enabled": map[string]any{"type": "boolean"},
			},
		},
		"Upstream": map[string]any{
			"type":     "object",
			"required": []string{"name", "backends"},
			"properties": map[string]any{
				"name":         map[string]any{"type": "string"},
				"backends":     map[string]any{"type": "array", "items": schemaRef("Backend")},
				"resp_buffer":  map[string]any{"type": "string"},
				"init_timeout": map[string]any{"type": "integer"},
				"max_conns":    map[string]any{"type": "integer"},
				"persist_conn": map[string]any{"type": "boolean"},
			},
		},
		"Route": map[string]any{
			"type":     "object",
			"required": []string{"id", "match_type", "path", "action"},
			"properties": map[string]any{
				"id":            map[string]any{"type": "string"},
				"match_type":    map[string]any{"type": "string", "enum": []string{"prefix", "exact"}},
				"path":          map[string]any{"type": "string"},
				"action":        map[string]any{"type": "string", "enum": []string{"proxy", "static", "spa", "php", "redirect", "websocket", "deny"}},
				"upstream":      map[string]any{"type": "string"},
				"target":        map[string]any{"type": "string"},
				"strip_prefix":  map[string]any{"type": "boolean"},
				"status_code":   map[string]any{"type": "integer"},
				"websocket":     map[string]any{"type": "boolean"},
				"extra_headers": map[string]any{"type": "string"},
			},
		},
		"Site": map[string]any{
			"type":     "object",
			"required": []string{"name", "domain", "template", "doc_root", "vh_root", "vh_conf_path", "enabled", "ssl_enabled", "created_at"},
			"properties": map[string]any{
				"name":           map[string]any{"type": "string"},
				"domain":         map[string]any{"type": "string"},
				"domains":        stringArraySchema(),
				"template":       map[string]any{"type": "string", "enum": []string{"static", "wordpress", "proxy"}},
				"profile":        map[string]any{"type": "string"},
				"managed_state":  map[string]any{"type": "string", "enum": []string{"managed", "imported", "external"}},
				"enabled":        map[string]any{"type": "boolean"},
				"listeners":      stringArraySchema(),
				"upstreams":      map[string]any{"type": "array", "items": schemaRef("Upstream")},
				"routes":         map[string]any{"type": "array", "items": schemaRef("Route")},
				"streaming_mode": map[string]any{"type": "boolean"},
				"websocket_path": map[string]any{"type": "string"},
				"force_https":    map[string]any{"type": "boolean"},
				"defense_preset": map[string]any{"type": "string"},
				"access_list_id": map[string]any{"type": "string"},
				"header_preset":  map[string]any{"type": "string"},
				"php_version":    map[string]any{"type": "string"},
				"generation":     map[string]any{"type": "integer"},
				"doc_root":       map[string]any{"type": "string"},
				"vh_root":        map[string]any{"type": "string"},
				"vh_conf_path":   map[string]any{"type": "string"},
				"upstream_port":  map[string]any{"type": "integer"},
				"ssl_enabled":    map[string]any{"type": "boolean"},
				"ssl_days_left":  map[string]any{"type": "integer"},
				"cert_path":      map[string]any{"type": "string"},
				"key_path":       map[string]any{"type": "string"},
				"created_at":     map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"QuickProxyRequest": map[string]any{
			"type":     "object",
			"required": []string{"domain"},
			"properties": map[string]any{
				"name":                 map[string]any{"type": "string"},
				"domain":               map[string]any{"type": "string"},
				"domains":              stringArraySchema(),
				"target":               map[string]any{"type": "string"},
				"backends":             map[string]any{"type": "array", "items": schemaRef("Backend")},
				"profile":              map[string]any{"type": "string"},
				"streaming_mode":       map[string]any{"type": "boolean"},
				"websocket":            map[string]any{"type": "boolean"},
				"websocket_path":       map[string]any{"type": "string"},
				"force_https":          map[string]any{"type": "boolean"},
				"routes":               map[string]any{"type": "array", "items": schemaRef("Route")},
				"listeners":            stringArraySchema(),
				"defense_preset":       map[string]any{"type": "string"},
				"clear_defense_preset": map[string]any{"type": "boolean"},
				"header_preset":        map[string]any{"type": "string"},
				"clear_header_preset":  map[string]any{"type": "boolean"},
				"auto_ssl":             map[string]any{"type": "boolean"},
				"enabled":              map[string]any{"type": "boolean"},
			},
		},
		"DNSProviderInput": map[string]any{
			"type":     "object",
			"required": []string{"name", "type"},
			"properties": map[string]any{
				"name": map[string]any{"type": "string"},
				"type": map[string]any{"type": "string", "enum": []string{"cloudflare", "aliyun", "webhook", "dnspod", "route53", "hetzner", "porkbun", "digitalocean"}},
				"cloudflare": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"api_token": map[string]any{"type": "string", "writeOnly": true},
						"zone_id":   map[string]any{"type": "string"},
					},
				},
				"aliyun": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"access_key_id":     map[string]any{"type": "string", "writeOnly": true},
						"access_key_secret": map[string]any{"type": "string", "writeOnly": true},
						"domain_name":       map[string]any{"type": "string"},
					},
				},
				"webhook": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"endpoint_url":   map[string]any{"type": "string", "format": "uri"},
						"allow_loopback": map[string]any{"type": "boolean"},
						"bearer_token":   map[string]any{"type": "string", "writeOnly": true},
						"hmac_secret":    map[string]any{"type": "string", "writeOnly": true},
					},
				},
				"dnspod": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"secret_id":      map[string]any{"type": "string", "writeOnly": true},
						"secret_key":     map[string]any{"type": "string", "writeOnly": true},
						"region":         map[string]any{"type": "string", "enum": []string{"cn", "intl"}},
						"domain_name":    map[string]any{"type": "string"},
						"record_line":    map[string]any{"type": "string"},
						"record_line_id": map[string]any{"type": "string"},
					},
				},
				"route53": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"access_key_id":     map[string]any{"type": "string", "writeOnly": true},
						"secret_access_key": map[string]any{"type": "string", "writeOnly": true},
						"session_token":     map[string]any{"type": "string", "writeOnly": true},
						"hosted_zone_id":    map[string]any{"type": "string"},
					},
				},
				"hetzner": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"api_token": map[string]any{"type": "string", "writeOnly": true},
						"zone":      map[string]any{"type": "string"},
						"endpoint":  map[string]any{"type": "string", "format": "uri"},
					},
				},
				"porkbun": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"api_key":        map[string]any{"type": "string", "writeOnly": true},
						"secret_api_key": map[string]any{"type": "string", "writeOnly": true},
						"domain":         map[string]any{"type": "string"},
						"endpoint":       map[string]any{"type": "string", "format": "uri"},
					},
				},
				"digitalocean": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"api_token": map[string]any{"type": "string", "writeOnly": true},
						"domain":    map[string]any{"type": "string"},
						"endpoint":  map[string]any{"type": "string", "format": "uri"},
					},
				},
			},
		},
		"DNSProviderView": map[string]any{
			"type":     "object",
			"required": []string{"id", "name", "type", "masked_summary", "created_at", "updated_at"},
			"properties": map[string]any{
				"id":             map[string]any{"type": "string"},
				"name":           map[string]any{"type": "string"},
				"type":           map[string]any{"type": "string", "enum": []string{"cloudflare", "aliyun", "webhook", "dnspod", "route53", "hetzner", "porkbun", "digitalocean"}},
				"zone_hint":      map[string]any{"type": "string"},
				"masked_summary": map[string]any{"type": "string"},
				"allow_loopback": map[string]any{"type": "boolean"},
				"created_at":     map[string]any{"type": "string", "format": "date-time"},
				"updated_at":     map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"CertIssueRequest": map[string]any{
			"type": "object",
			"anyOf": []map[string]any{
				{"required": []string{"domains"}},
				{"required": []string{"domain"}},
			},
			"properties": map[string]any{
				"domains":         stringArraySchema(),
				"domain":          map[string]any{"type": "string"},
				"challenge":       map[string]any{"type": "string", "enum": []string{"http-01", "dns-01"}},
				"dns_provider_id": map[string]any{"type": "string"},
				"force":           map[string]any{"type": "boolean"},
				"site":            map[string]any{"type": "string"},
				"staging":         map[string]any{"type": "boolean"},
				"email":           map[string]any{"type": "string", "format": "email"},
			},
		},
		"TLSAuditRequest": map[string]any{
			"type": "object",
			"anyOf": []map[string]any{
				{"required": []string{"domain"}},
				{"required": []string{"site"}},
			},
			"properties": map[string]any{
				"site":        map[string]any{"type": "string"},
				"domain":      map[string]any{"type": "string"},
				"sni":         map[string]any{"type": "string"},
				"cert_path":   map[string]any{"type": "string"},
				"local_addr":  map[string]any{"type": "string"},
				"public_port": map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
				"skip_public": map[string]any{"type": "boolean"},
				"check_hsts":  map[string]any{"type": "boolean"},
				"check_ocsp":  map[string]any{"type": "boolean"},
				"probe_pqc":   map[string]any{"type": "boolean"},
			},
		},
		"TLSCertSnapshot":  tlsCertSnapshotSchema(),
		"TLSProbeEndpoint": tlsEndpointSchema(),
		"TLSAuditReport": map[string]any{
			"type":     "object",
			"required": []string{"domain", "sni", "status", "local", "public", "diagnosis_zh", "diagnosis_en", "verify_note_zh", "verify_note_en"},
			"properties": map[string]any{
				"domain":             map[string]any{"type": "string"},
				"sni":                map[string]any{"type": "string"},
				"status":             map[string]any{"type": "string", "enum": []string{"ok", "warn", "error"}},
				"disk_local_match":   map[string]any{"type": "boolean"},
				"local_public_match": map[string]any{"type": "boolean"},
				"disk":               schemaRef("TLSCertSnapshot"),
				"disk_error":         map[string]any{"type": "string"},
				"local":              schemaRef("TLSProbeEndpoint"),
				"public":             schemaRef("TLSProbeEndpoint"),
				"diagnosis_zh":       map[string]any{"type": "string"},
				"diagnosis_en":       map[string]any{"type": "string"},
				"verify_note_zh":     map[string]any{"type": "string"},
				"verify_note_en":     map[string]any{"type": "string"},
			},
		},
		"DiscoveredPort": map[string]any{
			"type":     "object",
			"required": []string{"port", "addrs", "category", "publish_recommended", "needs_auth_warning"},
			"properties": map[string]any{
				"port":                map[string]any{"type": "integer", "minimum": 1, "maximum": 65535},
				"addrs":               stringArraySchema(),
				"pid":                 map[string]any{"type": "integer"},
				"process":             map[string]any{"type": "string"},
				"cmdline":             map[string]any{"type": "string"},
				"category":            map[string]any{"type": "string", "enum": []string{"app", "ai", "system", "database"}},
				"label":               map[string]any{"type": "string"},
				"publish_recommended": map[string]any{"type": "boolean"},
				"needs_auth_warning":  map[string]any{"type": "boolean"},
				"published_site":      map[string]any{"type": "string"},
				"systemd_unit":        map[string]any{"type": "string"},
				"systemd_candidates":  stringArraySchema(),
				"container_matches": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"container_id":    map[string]any{"type": "string"},
							"container_name":  map[string]any{"type": "string"},
							"image":           map[string]any{"type": "string"},
							"runtime":         map[string]any{"type": "string"},
							"compose_project": map[string]any{"type": "string"},
							"private_port":    map[string]any{"type": "integer"},
							"confidence":      map[string]any{"type": "string", "enum": []string{"exact", "wildcard_bind"}},
							"hint_domain":     map[string]any{"type": "string"},
							"hint_profile":    map[string]any{"type": "string"},
						},
					},
				},
			},
		},
		"ContainerDiscoveryResult": map[string]any{
			"type":     "object",
			"required": []string{"enabled", "runtimes", "containers", "security_notice_zh", "security_notice_en", "drop_in_snippet"},
			"properties": map[string]any{
				"enabled": map[string]any{"type": "boolean"},
				"runtimes": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"runtime":     map[string]any{"type": "string"},
							"socket_path": map[string]any{"type": "string"},
							"available":   map[string]any{"type": "boolean"},
							"count":       map[string]any{"type": "integer"},
							"error":       map[string]any{"type": "string"},
						},
					},
				},
				"containers": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"id":              map[string]any{"type": "string"},
							"name":            map[string]any{"type": "string"},
							"image":           map[string]any{"type": "string"},
							"runtime":         map[string]any{"type": "string"},
							"state":           map[string]any{"type": "string"},
							"compose_project": map[string]any{"type": "string"},
							"ports": map[string]any{
								"type": "array",
								"items": map[string]any{
									"type": "object",
									"properties": map[string]any{
										"host_ip":      map[string]any{"type": "string"},
										"public_port":  map[string]any{"type": "integer"},
										"private_port": map[string]any{"type": "integer"},
										"protocol":     map[string]any{"type": "string"},
									},
								},
							},
							"hint_domain":  map[string]any{"type": "string"},
							"hint_profile": map[string]any{"type": "string"},
						},
					},
				},
				"security_notice_zh": map[string]any{"type": "string"},
				"security_notice_en": map[string]any{"type": "string"},
				"drop_in_snippet":    map[string]any{"type": "string"},
			},
		},
		"APITokenCreateRequest": map[string]any{
			"type":     "object",
			"required": []string{"name", "scopes"},
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
				"scopes": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
						"enum": []string{"read", "diag:read", "proxy:write", "cert:write", "defense:write", "admin"},
					},
					"minItems": 1,
				},
				"ttl_days":  map[string]any{"type": "integer", "minimum": 0, "maximum": 365},
				"ttl_hours": map[string]any{"type": "integer", "minimum": 0, "maximum": 8760},
			},
		},
		"APITokenView": map[string]any{
			"type":     "object",
			"required": []string{"id", "name", "prefix", "scopes", "created_at", "revoked"},
			"properties": map[string]any{
				"id":           map[string]any{"type": "string"},
				"name":         map[string]any{"type": "string"},
				"prefix":       map[string]any{"type": "string"},
				"scopes":       stringArraySchema(),
				"created_at":   map[string]any{"type": "string", "format": "date-time"},
				"expires_at":   map[string]any{"type": "string", "format": "date-time"},
				"last_used_at": map[string]any{"type": "string", "format": "date-time"},
				"revoked_at":   map[string]any{"type": "string", "format": "date-time"},
				"revoked":      map[string]any{"type": "boolean"},
			},
		},
		"APITokenCreatedResponse": map[string]any{
			"type":     "object",
			"required": []string{"token", "plaintext"},
			"properties": map[string]any{
				"token":     schemaRef("APITokenView"),
				"plaintext": map[string]any{"type": "string", "description": "Plaintext bearer token returned once at creation time."},
			},
		},
		"DefensePolicy": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"bot_enabled":              map[string]any{"type": "boolean"},
				"bot_mode":                 map[string]any{"type": "string"},
				"bot_provider":             map[string]any{"type": "string"},
				"bot_difficulty":           map[string]any{"type": "integer"},
				"bot_ttl":                  map[string]any{"type": "integer"},
				"bot_action":               map[string]any{"type": "string"},
				"bot_escalate":             map[string]any{"type": "string"},
				"bot_preset":               map[string]any{"type": "string"},
				"altcha_max_number":        map[string]any{"type": "integer"},
				"altcha_invisible":         map[string]any{"type": "boolean"},
				"rate_limit_enabled":       map[string]any{"type": "boolean"},
				"rate_limit_count":         map[string]any{"type": "integer"},
				"rate_limit_window":        map[string]any{"type": "integer"},
				"rate_limit_burst":         map[string]any{"type": "integer"},
				"rate_limit_action":        map[string]any{"type": "string"},
				"rate_limit_extra":         stringArraySchema(),
				"brute_force_enabled":      map[string]any{"type": "boolean"},
				"brute_force_attempts":     map[string]any{"type": "integer"},
				"brute_force_window":       map[string]any{"type": "integer"},
				"brute_force_action":       map[string]any{"type": "string"},
				"brute_force_protect_path": map[string]any{"type": "string"},
				"ai_policy_enabled":        map[string]any{"type": "boolean"},
				"ai_search":                map[string]any{"type": "string"},
				"ai_train":                 map[string]any{"type": "string"},
				"ai_input":                 map[string]any{"type": "string"},
				"ai_signal":                map[string]any{"type": "boolean"},
				"ai_license":               map[string]any{"type": "string"},
				"ai_verify":                map[string]any{"type": "string"},
				"verified_bot_enabled":     map[string]any{"type": "boolean"},
				"verified_bot_sig_policy":  map[string]any{"type": "string"},
				"sec_rule_engine":          map[string]any{"type": "string"},
				"preserved_lines":          stringArraySchema(),
			},
		},
		"ProbeResult": map[string]any{
			"type":     "object",
			"required": []string{"target", "network", "reachable", "healthy", "dial_ms", "diagnosis_zh", "diagnosis_en"},
			"properties": map[string]any{
				"target":       map[string]any{"type": "string"},
				"network":      map[string]any{"type": "string"},
				"reachable":    map[string]any{"type": "boolean"},
				"healthy":      map[string]any{"type": "boolean"},
				"dial_ms":      map[string]any{"type": "integer"},
				"status_code":  map[string]any{"type": "integer"},
				"error":        map[string]any{"type": "string"},
				"diagnosis_zh": map[string]any{"type": "string"},
				"diagnosis_en": map[string]any{"type": "string"},
			},
		},
		"SSETestResult": map[string]any{
			"type":     "object",
			"required": []string{"target", "event_times_ms", "buffered", "healthy", "diagnosis_zh", "diagnosis_en"},
			"properties": map[string]any{
				"target":         map[string]any{"type": "string"},
				"status_code":    map[string]any{"type": "integer"},
				"content_type":   map[string]any{"type": "string"},
				"event_times_ms": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
				"buffered":       map[string]any{"type": "boolean"},
				"healthy":        map[string]any{"type": "boolean"},
				"error":          map[string]any{"type": "string"},
				"diagnosis_zh":   map[string]any{"type": "string"},
				"diagnosis_en":   map[string]any{"type": "string"},
			},
		},
		"WSTestResult": map[string]any{
			"type":     "object",
			"required": []string{"target", "dial_ms", "tls_ms", "upgrade_ms", "accepted", "diagnosis_zh", "diagnosis_en"},
			"properties": map[string]any{
				"target":       map[string]any{"type": "string"},
				"dial_ms":      map[string]any{"type": "integer"},
				"tls_ms":       map[string]any{"type": "integer"},
				"upgrade_ms":   map[string]any{"type": "integer"},
				"status_code":  map[string]any{"type": "integer"},
				"accepted":     map[string]any{"type": "boolean"},
				"error":        map[string]any{"type": "string"},
				"diagnosis_zh": map[string]any{"type": "string"},
				"diagnosis_en": map[string]any{"type": "string"},
			},
		},
		"GenericObject": map[string]any{
			"type":                 "object",
			"additionalProperties": true,
		},
		"OCSPAuditResult": map[string]any{
			"type":     "object",
			"required": []string{"status", "source"},
			"properties": map[string]any{
				"status":      map[string]any{"type": "string", "enum": []string{"good", "revoked", "unknown", "not_applicable"}},
				"source":      map[string]any{"type": "string", "enum": []string{"stapled", "online", "none"}},
				"responder":   map[string]any{"type": "string"},
				"this_update": map[string]any{"type": "string"},
				"next_update": map[string]any{"type": "string"},
				"produced_at": map[string]any{"type": "string"},
				"revoked_at":  map[string]any{"type": "string"},
				"reason":      map[string]any{"type": "string"},
				"error":       map[string]any{"type": "string"},
			},
		},
		"AccessListBasicUserInput": map[string]any{
			"type":     "object",
			"required": []string{"username"},
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
				"password": map[string]any{"type": "string", "writeOnly": true},
				"enabled":  map[string]any{"type": "boolean"},
				"note":     map[string]any{"type": "string"},
			},
		},
		"AccessList": map[string]any{
			"type":     "object",
			"required": []string{"id", "name", "ip_mode", "updated_at"},
			"properties": map[string]any{
				"id":                  map[string]any{"type": "string"},
				"name":                map[string]any{"type": "string"},
				"description":         map[string]any{"type": "string"},
				"ip_mode":             map[string]any{"type": "string", "enum": []string{"off", "allow", "deny"}},
				"ip_cidrs":            stringArraySchema(),
				"presets":             stringArraySchema(),
				"basic_users":         map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"api_keys":            map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"path_prefixes":       stringArraySchema(),
				"auth_realm_title":    map[string]any{"type": "string"},
				"edge_auth_mode":      map[string]any{"type": "string", "enum": []string{"off", "native"}},
				"edge_api_key_header": map[string]any{"type": "string"},
				"edge_api_keys":       map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"edge_jwt":            schemaRef("EdgeJWTConfig"),
				"updated_at":          map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"EdgeJWTConfig": map[string]any{
			"type":     "object",
			"required": []string{"enabled", "mode"},
			"properties": map[string]any{
				"enabled":           map[string]any{"type": "boolean"},
				"mode":              map[string]any{"type": "string", "enum": []string{"eddsa", "hs256_file"}},
				"eddsa_pub_key":     map[string]any{"type": "string"},
				"hs256_secret_file": map[string]any{"type": "string"},
				"has_hs256_secret":  map[string]any{"type": "boolean"},
				"issuer":            map[string]any{"type": "string"},
				"audience":          map[string]any{"type": "string"},
				"leeway_sec":        map[string]any{"type": "integer", "minimum": 0, "maximum": 300},
				"header":            map[string]any{"type": "string"},
			},
		},
		"AccessListCreateRequest": map[string]any{
			"type":     "object",
			"required": []string{"name"},
			"properties": map[string]any{
				"name":                map[string]any{"type": "string"},
				"description":         map[string]any{"type": "string"},
				"ip_mode":             map[string]any{"type": "string", "enum": []string{"off", "allow", "deny"}},
				"ip_cidrs":            stringArraySchema(),
				"presets":             stringArraySchema(),
				"basic_users":         map[string]any{"type": "array", "items": schemaRef("AccessListBasicUserInput")},
				"api_key_labels":      stringArraySchema(),
				"path_prefixes":       stringArraySchema(),
				"auth_realm_title":    map[string]any{"type": "string"},
				"edge_auth_mode":      map[string]any{"type": "string", "enum": []string{"off", "native"}},
				"edge_api_key_header": map[string]any{"type": "string"},
				"edge_jwt":            schemaRef("EdgeJWTConfig"),
			},
		},
		"AccessListUpdateRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":                map[string]any{"type": "string"},
				"description":         map[string]any{"type": "string"},
				"ip_mode":             map[string]any{"type": "string", "enum": []string{"off", "allow", "deny"}},
				"ip_cidrs":            stringArraySchema(),
				"presets":             stringArraySchema(),
				"basic_users":         map[string]any{"type": "array", "items": schemaRef("AccessListBasicUserInput")},
				"path_prefixes":       stringArraySchema(),
				"auth_realm_title":    map[string]any{"type": "string"},
				"edge_auth_mode":      map[string]any{"type": "string", "enum": []string{"off", "native"}},
				"edge_api_key_header": map[string]any{"type": "string"},
				"edge_jwt":            schemaRef("EdgeJWTConfig"),
			},
		},
		"AccessListEdgeKeyCreateRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label":      map[string]any{"type": "string", "maxLength": 32},
				"rate_limit": map[string]any{"type": "string"},
			},
		},
		"AccessListEdgeKeyCreatedResponse": map[string]any{
			"type":     "object",
			"required": []string{"item"},
			"properties": map[string]any{
				"item": map[string]any{
					"type":     "object",
					"required": []string{"entry", "secret"},
					"properties": map[string]any{
						"entry":  schemaRef("GenericObject"),
						"secret": map[string]any{"type": "string", "description": "Plaintext native Edge API key returned once at creation time."},
					},
				},
			},
		},
		"AccessListKeyCreateRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label": map[string]any{"type": "string"},
			},
		},
		"SiteAccessListBindRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"access_list_id": map[string]any{"type": "string"},
			},
		},
		"HealthMonSiteConfig": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"enabled":           map[string]any{"type": "boolean"},
				"interval_sec":      map[string]any{"type": "integer", "minimum": 10, "maximum": 300},
				"health_path":       map[string]any{"type": "string"},
				"expected_min":      map[string]any{"type": "integer", "minimum": 100, "maximum": 599},
				"expected_max":      map[string]any{"type": "integer", "minimum": 100, "maximum": 599},
				"auto_eject":        map[string]any{"type": "boolean"},
				"fail_threshold":    map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
				"recover_threshold": map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
				"cooldown_sec":      map[string]any{"type": "integer", "minimum": 120, "maximum": 3600},
			},
		},
		"RTReportSnapshot": map[string]any{
			"type":     "object",
			"required": []string{"sampled", "worker_files", "stale_files", "incomplete_files", "collected_at", "vhost_rates", "ext_apps"},
			"properties": map[string]any{
				"sampled":          map[string]any{"type": "boolean"},
				"worker_files":     map[string]any{"type": "integer"},
				"stale_files":      map[string]any{"type": "integer"},
				"incomplete_files": map[string]any{"type": "integer"},
				"collected_at":     map[string]any{"type": "string", "format": "date-time"},
				"version":          map[string]any{"type": "string"},
				"uptime":           map[string]any{"type": "string"},
				"bps_in":           map[string]any{"type": "integer"},
				"bps_out":          map[string]any{"type": "integer"},
				"ssl_bps_in":       map[string]any{"type": "integer"},
				"ssl_bps_out":      map[string]any{"type": "integer"},
				"global_req_rate":  schemaRef("GenericObject"),
				"vhost_rates":      map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"ext_apps":         map[string]any{"type": "array", "items": schemaRef("GenericObject")},
			},
		},
		"TelemetryPoint": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ts":                    map[string]any{"type": "integer"},
				"rps":                   map[string]any{"type": "number"},
				"cache_hit_rate":        map[string]any{"type": "number"},
				"defense_blocked_delta": map[string]any{"type": "integer"},
				"bps_in":                map[string]any{"type": "integer"},
				"bps_out":               map[string]any{"type": "integer"},
				"active_conn":           map[string]any{"type": "integer"},
				"cpu_percent":           map[string]any{"type": "number"},
				"mem_percent":           map[string]any{"type": "number"},
				"max_waitq":             map[string]any{"type": "integer"},
			},
		},
		"TelemetrySeriesResponse": map[string]any{
			"type":     "object",
			"required": []string{"tier", "points"},
			"properties": map[string]any{
				"tier":   map[string]any{"type": "string", "enum": []string{"1h", "24h", "7d"}},
				"points": map[string]any{"type": "array", "items": schemaRef("TelemetryPoint")},
				"latest": map[string]any{"anyOf": []map[string]any{schemaRef("TelemetryPoint"), {"type": "null"}}},
			},
		},
		"WhitelistEntry": map[string]any{
			"type":     "object",
			"required": []string{"target", "origin"},
			"properties": map[string]any{
				"target":   map[string]any{"type": "string"},
				"origin":   map[string]any{"type": "string"},
				"added_at": map[string]any{"type": "integer"},
				"note":     map[string]any{"type": "string"},
			},
		},
		"WhitelistStatus": map[string]any{
			"type":     "object",
			"required": []string{"entries", "dynamic_count", "static_count"},
			"properties": map[string]any{
				"entries":       map[string]any{"type": "array", "items": schemaRef("WhitelistEntry")},
				"dynamic_count": map[string]any{"type": "integer"},
				"static_count":  map[string]any{"type": "integer"},
			},
		},
		"WhitelistAddRequest": map[string]any{
			"type":     "object",
			"required": []string{"target"},
			"properties": map[string]any{
				"target": map[string]any{"type": "string"},
				"note":   map[string]any{"type": "string"},
				"force":  map[string]any{"type": "boolean"},
			},
		},
		"WhitelistDeleteRequest": map[string]any{
			"type":     "object",
			"required": []string{"target"},
			"properties": map[string]any{
				"target": map[string]any{"type": "string"},
			},
		},
		"AlertChannelInput": map[string]any{
			"type":     "object",
			"required": []string{"name", "type"},
			"properties": map[string]any{
				"name":     map[string]any{"type": "string"},
				"type":     map[string]any{"type": "string", "enum": []string{"webhook", "telegram", "slack", "discord", "smtp"}},
				"enabled":  map[string]any{"type": "boolean"},
				"webhook":  schemaRef("GenericObject"),
				"telegram": schemaRef("GenericObject"),
				"slack":    schemaRef("GenericObject"),
				"discord":  schemaRef("GenericObject"),
				"smtp":     schemaRef("GenericObject"),
			},
		},
		"AlertChannelView": map[string]any{
			"type":     "object",
			"required": []string{"id", "name", "type", "enabled", "masked_summary", "created_at", "updated_at"},
			"properties": map[string]any{
				"id":             map[string]any{"type": "string"},
				"name":           map[string]any{"type": "string"},
				"type":           map[string]any{"type": "string", "enum": []string{"webhook", "telegram", "slack", "discord", "smtp"}},
				"enabled":        map[string]any{"type": "boolean"},
				"masked_summary": map[string]any{"type": "string"},
				"allow_loopback": map[string]any{"type": "boolean"},
				"created_at":     map[string]any{"type": "string", "format": "date-time"},
				"updated_at":     map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"AlertRule": map[string]any{
			"type":     "object",
			"required": []string{"id", "enabled", "severity", "threshold", "cooldown_minutes"},
			"properties": map[string]any{
				"id":                   map[string]any{"type": "string", "enum": []string{"cert_expiring", "upstream_down", "ols_unhealthy", "defense_spike", "extapp_waitq"}},
				"enabled":              map[string]any{"type": "boolean"},
				"severity":             map[string]any{"type": "string"},
				"threshold":            map[string]any{"type": "number"},
				"critical_below":       map[string]any{"type": "number"},
				"consecutive_required": map[string]any{"type": "integer"},
				"cooldown_minutes":     map[string]any{"type": "integer"},
				"channels":             stringArraySchema(),
			},
		},
		"AlertRulesUpdateRequest": map[string]any{
			"type":     "object",
			"required": []string{"items"},
			"properties": map[string]any{
				"items": map[string]any{"type": "array", "items": schemaRef("AlertRule")},
			},
		},
		"AlertHistoryResponse": map[string]any{
			"type":     "object",
			"required": []string{"items", "stats"},
			"properties": map[string]any{
				"items": map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"stats": schemaRef("GenericObject"),
			},
		},
		"DiffResult": map[string]any{
			"type":     "object",
			"required": []string{"unified_text", "added_lines", "removed_lines", "changed", "truncated", "summary"},
			"properties": map[string]any{
				"unified_text":  map[string]any{"type": "string"},
				"added_lines":   map[string]any{"type": "integer"},
				"removed_lines": map[string]any{"type": "integer"},
				"changed":       map[string]any{"type": "boolean"},
				"truncated":     map[string]any{"type": "boolean"},
				"summary":       map[string]any{"type": "string"},
			},
		},
		"SnapshotDiffResponse": map[string]any{
			"type":     "object",
			"required": []string{"id", "target_path", "diff"},
			"properties": map[string]any{
				"id":          map[string]any{"type": "string"},
				"target_path": map[string]any{"type": "string"},
				"diff":        schemaRef("DiffResult"),
			},
		},
		"MultiSnapshotDiffResponse": map[string]any{
			"type":     "object",
			"required": []string{"id", "files"},
			"properties": map[string]any{
				"id": map[string]any{"type": "string"},
				"files": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"path", "status", "diff"},
						"properties": map[string]any{
							"path":   map[string]any{"type": "string"},
							"status": map[string]any{"type": "string", "enum": []string{"unchanged", "modified", "added", "deleted"}},
							"diff":   schemaRef("DiffResult"),
						},
					},
				},
			},
		},
		"ConfigBundleV1": map[string]any{
			"type":     "object",
			"required": []string{"schema_version", "panel_version", "exported_at", "sites", "access_lists", "defense_policies", "alert_rules", "placeholders"},
			"properties": map[string]any{
				"schema_version":     map[string]any{"type": "integer", "enum": []int{1}},
				"panel_version":      map[string]any{"type": "string"},
				"exported_at":        map[string]any{"type": "string", "format": "date-time"},
				"sites":              map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"access_lists":       map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"defense_policies":   map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"alert_rules":        map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"server_tuning_safe": schemaRef("GenericObject"),
				"placeholders":       schemaRef("GenericObject"),
			},
		},
		"ConfigImportPreviewRequest": map[string]any{
			"type":     "object",
			"required": []string{"bundle"},
			"properties": map[string]any{
				"bundle":            schemaRef("ConfigBundleV1"),
				"credential_policy": map[string]any{"type": "string", "enum": []string{"keep_existing", "require_reenter", "clear"}},
				"overwrite_sites":   stringArraySchema(),
			},
		},
		"ConfigImportApplyRequest": map[string]any{
			"type":     "object",
			"required": []string{"bundle", "preview_token"},
			"properties": map[string]any{
				"bundle":            schemaRef("ConfigBundleV1"),
				"preview_token":     schemaRef("GenericObject"),
				"credential_policy": map[string]any{"type": "string", "enum": []string{"keep_existing", "require_reenter", "clear"}},
				"overwrite_sites":   stringArraySchema(),
			},
		},
		"ConfigImportApplyResponse": map[string]any{
			"type":     "object",
			"required": []string{"applied", "sites_applied", "access_lists_applied"},
			"properties": map[string]any{
				"applied":              map[string]any{"type": "boolean"},
				"sites_applied":        map[string]any{"type": "integer"},
				"access_lists_applied": map[string]any{"type": "integer"},
			},
		},
		"PHPInventory": map[string]any{
			"type":     "object",
			"required": []string{"ols_root", "versions", "pools"},
			"properties": map[string]any{
				"ols_root": map[string]any{"type": "string"},
				"versions": map[string]any{"type": "array", "items": schemaRef("GenericObject")},
				"pools":    map[string]any{"type": "array", "items": schemaRef("GenericObject")},
			},
		},
		"PHPPoolRequest": map[string]any{
			"type":     "object",
			"required": []string{"name", "version_key"},
			"properties": map[string]any{
				"name":               map[string]any{"type": "string"},
				"version_key":        map[string]any{"type": "string"},
				"socket_path":        map[string]any{"type": "string"},
				"max_conns":          map[string]any{"type": "integer"},
				"instances":          map[string]any{"type": "integer"},
				"persist_conn":       map[string]any{"type": "boolean"},
				"php_lsapi_children": map[string]any{"type": "integer"},
				"mem_soft_limit":     map[string]any{"type": "string"},
				"mem_hard_limit":     map[string]any{"type": "string"},
				"proc_soft_limit":    map[string]any{"type": "string"},
				"proc_hard_limit":    map[string]any{"type": "string"},
			},
		},
		"SitePHPUpdateRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"version_key": map[string]any{"type": "string"},
				"custom_pool": map[string]any{"type": "string"},
			},
		},
		"LoginRequest": map[string]any{
			"type":     "object",
			"required": []string{"username", "password"},
			"properties": map[string]any{
				"username": map[string]any{"type": "string"},
				"password": map[string]any{"type": "string", "writeOnly": true},
			},
		},
		"MFAVerifyRequest": map[string]any{
			"type":     "object",
			"required": []string{"challenge_token", "code"},
			"properties": map[string]any{
				"challenge_token": map[string]any{"type": "string", "writeOnly": true},
				"code":            map[string]any{"type": "string", "writeOnly": true},
			},
		},
		"TOTPSetupResponse": map[string]any{
			"type":     "object",
			"required": []string{"secret_base32", "otpauth_uri", "qr_svg", "expires_at"},
			"properties": map[string]any{
				"secret_base32": map[string]any{"type": "string"},
				"otpauth_uri":   map[string]any{"type": "string"},
				"qr_svg":        map[string]any{"type": "string"},
				"expires_at":    map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"TOTPEnableRequest": map[string]any{
			"type":     "object",
			"required": []string{"code"},
			"properties": map[string]any{
				"code": map[string]any{"type": "string", "writeOnly": true},
			},
		},
		"HtaccessPutRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"site":          map[string]any{"type": "string"},
				"path":          map[string]any{"type": "string"},
				"content":       map[string]any{"type": "string"},
				"expected_etag": map[string]any{"type": "string"},
			},
		},
		"TOTPEnableResponse": map[string]any{
			"type":     "object",
			"required": []string{"enabled", "recovery_codes"},
			"properties": map[string]any{
				"enabled":          map[string]any{"type": "boolean"},
				"recovery_codes":   stringArraySchema(),
				"csrf_token":       map[string]any{"type": "string"},
				"session_id":       map[string]any{"type": "string"},
				"expires_at":       map[string]any{"type": "string", "format": "date-time"},
				"relogin_required": map[string]any{"type": "boolean"},
				"session_rotated":  map[string]any{"type": "boolean"},
			},
		},
		"TOTPDisableRequest": map[string]any{
			"type":     "object",
			"required": []string{"password", "code"},
			"properties": map[string]any{
				"password": map[string]any{"type": "string", "writeOnly": true},
				"code":     map[string]any{"type": "string", "writeOnly": true},
			},
		},
		"TOTPRecoveryRegenRequest": map[string]any{
			"type":     "object",
			"required": []string{"password", "code"},
			"properties": map[string]any{
				"password": map[string]any{"type": "string", "writeOnly": true},
				"code":     map[string]any{"type": "string", "writeOnly": true},
			},
		},
		"TOTPRecoveryRegenResponse": map[string]any{
			"type":     "object",
			"required": []string{"recovery_codes"},
			"properties": map[string]any{
				"recovery_codes":   stringArraySchema(),
				"csrf_token":       map[string]any{"type": "string"},
				"session_id":       map[string]any{"type": "string"},
				"relogin_required": map[string]any{"type": "boolean"},
				"session_rotated":  map[string]any{"type": "boolean"},
			},
		},
		"SessionView": map[string]any{
			"type":     "object",
			"required": []string{"id", "username", "auth_method", "created_at", "last_seen", "expires_at", "is_current"},
			"properties": map[string]any{
				"id":          map[string]any{"type": "string"},
				"username":    map[string]any{"type": "string"},
				"role":        map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer"}},
				"remote_ip":   map[string]any{"type": "string"},
				"user_agent":  map[string]any{"type": "string"},
				"auth_method": map[string]any{"type": "string", "enum": []string{"password", "totp", "recovery_code"}},
				"created_at":  map[string]any{"type": "string", "format": "date-time"},
				"last_seen":   map[string]any{"type": "string", "format": "date-time"},
				"expires_at":  map[string]any{"type": "string", "format": "date-time"},
				"is_current":  map[string]any{"type": "boolean"},
			},
		},
		"SessionListResponse": map[string]any{
			"type":     "object",
			"required": []string{"items"},
			"properties": map[string]any{
				"items": map[string]any{"type": "array", "items": schemaRef("SessionView")},
			},
		},
		"UserView": map[string]any{
			"type":     "object",
			"required": []string{"username", "user_gen", "role", "enabled", "site_scope_mode", "allowed_sites", "totp_enabled", "recovery_codes_remaining", "created_at", "updated_at"},
			"properties": map[string]any{
				"username":                 map[string]any{"type": "string"},
				"user_gen":                 map[string]any{"type": "integer"},
				"role":                     map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer"}},
				"enabled":                  map[string]any{"type": "boolean"},
				"site_scope_mode":          map[string]any{"type": "string", "enum": []string{"all", "restricted"}},
				"allowed_sites":            stringArraySchema(),
				"totp_enabled":             map[string]any{"type": "boolean"},
				"recovery_codes_remaining": map[string]any{"type": "integer"},
				"last_login_at":            map[string]any{"type": "string", "format": "date-time"},
				"created_at":               map[string]any{"type": "string", "format": "date-time"},
				"updated_at":               map[string]any{"type": "string", "format": "date-time"},
			},
		},
		"UserListResponse": map[string]any{
			"type":     "object",
			"required": []string{"items"},
			"properties": map[string]any{
				"items": map[string]any{"type": "array", "items": schemaRef("UserView")},
			},
		},
		"UserItemResponse": map[string]any{
			"type":     "object",
			"required": []string{"item"},
			"properties": map[string]any{
				"item": schemaRef("UserView"),
			},
		},
		"UserCreateRequest": map[string]any{
			"type":     "object",
			"required": []string{"username", "password", "role", "site_scope_mode"},
			"properties": map[string]any{
				"username":        map[string]any{"type": "string"},
				"password":        map[string]any{"type": "string", "writeOnly": true, "minLength": 12, "maxLength": 256},
				"role":            map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer"}},
				"enabled":         map[string]any{"type": "boolean"},
				"site_scope_mode": map[string]any{"type": "string", "enum": []string{"all", "restricted"}},
				"allowed_sites":   stringArraySchema(),
			},
		},
		"UserUpdateRequest": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"role":            map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer"}},
				"enabled":         map[string]any{"type": "boolean"},
				"site_scope_mode": map[string]any{"type": "string", "enum": []string{"all", "restricted"}},
				"allowed_sites":   stringArraySchema(),
			},
		},
		"UserResetPasswordRequest": map[string]any{
			"type":     "object",
			"required": []string{"password"},
			"properties": map[string]any{
				"password": map[string]any{"type": "string", "writeOnly": true, "minLength": 12, "maxLength": 256},
			},
		},
		"AuthMeResponse": map[string]any{
			"type":     "object",
			"required": []string{"username", "auth_kind", "principal_id", "scopes"},
			"properties": map[string]any{
				"username":                 map[string]any{"type": "string"},
				"role":                     map[string]any{"type": "string", "enum": []string{"admin", "operator", "viewer"}},
				"scopes":                   stringArraySchema(),
				"site_scope_mode":          map[string]any{"type": "string", "enum": []string{"all", "restricted"}},
				"allowed_sites":            stringArraySchema(),
				"totp_enabled":             map[string]any{"type": "boolean"},
				"recovery_codes_remaining": map[string]any{"type": "integer"},
				"csrf_token":               map[string]any{"type": "string"},
				"expires_at":               map[string]any{"type": "string", "format": "date-time"},
				"session_id":               map[string]any{"type": "string"},
				"auth_kind":                map[string]any{"type": "string", "enum": []string{"session", "token"}},
				"principal_id":             map[string]any{"type": "string"},
			},
		},
		"SessionRevokeResponse": map[string]any{
			"type":     "object",
			"required": []string{"ok", "id"},
			"properties": map[string]any{
				"ok": map[string]any{"type": "boolean"},
				"id": map[string]any{"type": "string"},
			},
		},
		"SessionRevokeOthersResponse": map[string]any{
			"type":     "object",
			"required": []string{"ok", "revoked"},
			"properties": map[string]any{
				"ok":      map[string]any{"type": "boolean"},
				"revoked": map[string]any{"type": "integer"},
			},
		},
	}
}

func tlsCertSnapshotSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"subject", "issuer", "sans", "not_before", "not_after", "days_left", "sha256", "self_signed", "serial"},
		"properties": map[string]any{
			"subject":     map[string]any{"type": "string"},
			"issuer":      map[string]any{"type": "string"},
			"sans":        stringArraySchema(),
			"not_before":  map[string]any{"type": "string", "format": "date-time"},
			"not_after":   map[string]any{"type": "string", "format": "date-time"},
			"days_left":   map[string]any{"type": "integer"},
			"sha256":      map[string]any{"type": "string"},
			"self_signed": map[string]any{"type": "boolean"},
			"serial":      map[string]any{"type": "string"},
		},
	}
}

func tlsEndpointSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"checked", "reachable", "handshake_ok", "hostname_ok", "chain_trusted", "expired", "self_signed", "pqc_negotiated", "pqc_support", "dial_ms"},
		"properties": map[string]any{
			"checked":        map[string]any{"type": "boolean"},
			"address":        map[string]any{"type": "string"},
			"sni":            map[string]any{"type": "string"},
			"reachable":      map[string]any{"type": "boolean"},
			"handshake_ok":   map[string]any{"type": "boolean"},
			"hostname_ok":    map[string]any{"type": "boolean"},
			"chain_trusted":  map[string]any{"type": "boolean"},
			"expired":        map[string]any{"type": "boolean"},
			"self_signed":    map[string]any{"type": "boolean"},
			"verify_error":   map[string]any{"type": "string"},
			"tls_version":    map[string]any{"type": "string"},
			"alpn":           map[string]any{"type": "string"},
			"cipher_suite":   map[string]any{"type": "string"},
			"curve_id":       map[string]any{"type": "integer"},
			"curve_name":     map[string]any{"type": "string"},
			"pqc_negotiated": map[string]any{"type": "boolean"},
			"pqc_support":    map[string]any{"type": "string", "enum": []string{"negotiated", "supported", "unsupported", "unknown"}},
			"hsts":           map[string]any{"type": "string"},
			"ocsp":           schemaRef("OCSPAuditResult"),
			"dial_ms":        map[string]any{"type": "integer"},
			"error":          map[string]any{"type": "string"},
			"cert":           schemaRef("TLSCertSnapshot"),
		},
	}
}

func stringArraySchema() map[string]any {
	return map[string]any{
		"type":  "array",
		"items": map[string]any{"type": "string"},
	}
}

// ValidateParity parses specBytes and verifies bidirectionally that:
//  1. Every (method, path) in routes exists in paths with matching x-litehttpd-auth,
//     x-litehttpd-scope, x-litehttpd-csrf extensions, and standard OpenAPI security array.
//  2. No extra/orphan (method, path) exists in paths outside routes.
//  3. Every operationId is unique across all operations.
//  4. Every $ref uses #/components/schemas/ or #/components/securitySchemes/ and resolves.
func ValidateParity(specBytes []byte, routes []RouteDescriptor) error {
	var root map[string]any
	if err := json.Unmarshal(specBytes, &root); err != nil {
		return fmt.Errorf("parse openapi JSON: %w", err)
	}
	if ver, _ := root["openapi"].(string); ver != SpecVersion {
		return fmt.Errorf("openapi version = %q, want %q", ver, SpecVersion)
	}

	pathsObj, ok := root["paths"].(map[string]any)
	if !ok {
		return errors.New("openapi spec missing object field \"paths\"")
	}
	schemas, secSchemes, err := extractComponents(root)
	if err != nil {
		return err
	}

	expected, dupProblems := indexExpectedRoutes(routes)
	problems := make([]string, 0, len(dupProblems))
	problems = append(problems, dupProblems...)

	actual := collectActualOperations(pathsObj)
	problems = append(problems, diffOperations(expected, actual)...)
	problems = append(problems, checkUniqueOperationIDs(actual)...)
	problems = append(problems, validateRefs(root, schemas, secSchemes, "$")...)

	if len(problems) > 0 {
		sort.Strings(problems)
		return errors.New("openapi parity check failed: " + strings.Join(problems, "; "))
	}
	return nil
}

func extractComponents(root map[string]any) (schemas, secSchemes map[string]any, err error) {
	comps, ok := root["components"].(map[string]any)
	if !ok {
		return nil, nil, errors.New("openapi spec missing object field \"components\"")
	}
	schemas, ok = comps["schemas"].(map[string]any)
	if !ok {
		return nil, nil, errors.New("openapi spec missing object field \"components.schemas\"")
	}
	if ss, exists := comps["securitySchemes"].(map[string]any); exists {
		secSchemes = ss
	} else {
		secSchemes = map[string]any{}
	}
	return schemas, secSchemes, nil
}

func indexExpectedRoutes(routes []RouteDescriptor) (expected map[string]RouteDescriptor, problems []string) {
	expected = make(map[string]RouteDescriptor, len(routes))
	for _, r := range routes {
		method := strings.ToLower(strings.TrimSpace(r.Method))
		path := strings.TrimSpace(r.Path)
		if method == "" || path == "" {
			problems = append(problems, fmt.Sprintf("route has empty method or path (%q %q)", r.Method, r.Path))
			continue
		}
		key := method + " " + path
		if _, dup := expected[key]; dup {
			problems = append(problems, fmt.Sprintf("duplicate expected route %s", key))
			continue
		}
		expected[key] = r
	}
	return expected, problems
}

func collectActualOperations(pathsObj map[string]any) map[string]map[string]any {
	actual := make(map[string]map[string]any)
	for path, rawItem := range pathsObj {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		for key, rawOp := range item {
			method := strings.ToLower(key)
			if !httpOperationMethods[method] {
				continue
			}
			op, opOK := rawOp.(map[string]any)
			if !opOK {
				actual[method+" "+path] = nil
				continue
			}
			actual[method+" "+path] = op
		}
	}
	return actual
}

func diffOperations(expected map[string]RouteDescriptor, actual map[string]map[string]any) []string {
	var problems []string
	for key, r := range expected {
		op, exists := actual[key]
		if !exists {
			problems = append(problems, fmt.Sprintf("missing route in spec: %s", key))
			continue
		}
		if op == nil {
			problems = append(problems, fmt.Sprintf("operation is not an object: %s", key))
			continue
		}
		problems = append(problems, compareOpExtensions(key, r, op)...)
		problems = append(problems, compareOpSecurity(key, r, op)...)
	}
	for key := range actual {
		if _, exists := expected[key]; !exists {
			problems = append(problems, fmt.Sprintf("extra orphan route in spec: %s", key))
		}
	}
	return problems
}

func checkUniqueOperationIDs(actual map[string]map[string]any) []string {
	var problems []string
	keys := make([]string, 0, len(actual))
	for k := range actual {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	seen := make(map[string]string, len(actual))
	for _, key := range keys {
		op := actual[key]
		if op == nil {
			continue
		}
		rawID, exists := op["operationId"]
		if !exists {
			continue
		}
		id, ok := rawID.(string)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s operationId is not a string", key))
			continue
		}
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if prev, dup := seen[id]; dup {
			problems = append(problems, fmt.Sprintf("duplicate operationId %q used by %s and %s", id, prev, key))
			continue
		}
		seen[id] = key
	}
	return problems
}

func compareOpSecurity(key string, r RouteDescriptor, op map[string]any) []string {
	rawSec, exists := op["security"]
	if !exists {
		return []string{fmt.Sprintf("%s missing security array", key)}
	}
	gotList, ok := rawSec.([]any)
	if !ok {
		return []string{fmt.Sprintf("%s security is not an array", key)}
	}
	gotCanon, err := canonicalizeAnySecurity(gotList)
	if err != nil {
		return []string{fmt.Sprintf("%s invalid security entry: %v", key, err)}
	}
	wantCanon := canonicalizeTypedSecurity(buildSecurity(r.AuthMode, r.Scope))
	if strings.Join(gotCanon, "|") != strings.Join(wantCanon, "|") {
		return []string{fmt.Sprintf("%s security = %v, want %v", key, gotCanon, wantCanon)}
	}
	return nil
}

func canonicalizeTypedSecurity(list []map[string][]string) []string {
	out := make([]string, 0, len(list))
	for _, req := range list {
		out = append(out, formatSecurityRequirement(req))
	}
	sort.Strings(out)
	return out
}

func canonicalizeAnySecurity(list []any) ([]string, error) {
	out := make([]string, 0, len(list))
	for _, raw := range list {
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("requirement must be an object")
		}
		req := make(map[string][]string, len(obj))
		for scheme, rawScopes := range obj {
			arr, arrOK := rawScopes.([]any)
			if !arrOK {
				return nil, fmt.Errorf("scheme %q scopes must be an array", scheme)
			}
			scopes := make([]string, 0, len(arr))
			for _, rs := range arr {
				s, sOK := rs.(string)
				if !sOK {
					return nil, fmt.Errorf("scheme %q scope must be a string", scheme)
				}
				scopes = append(scopes, s)
			}
			req[scheme] = scopes
		}
		out = append(out, formatSecurityRequirement(req))
	}
	sort.Strings(out)
	return out, nil
}

func formatSecurityRequirement(req map[string][]string) string {
	schemes := make([]string, 0, len(req))
	for s := range req {
		schemes = append(schemes, s)
	}
	sort.Strings(schemes)
	parts := make([]string, 0, len(schemes))
	for _, s := range schemes {
		sc := make([]string, len(req[s]))
		copy(sc, req[s])
		sort.Strings(sc)
		parts = append(parts, s+"=["+strings.Join(sc, ",")+"]")
	}
	return "{" + strings.Join(parts, "&") + "}"
}

func compareOpExtensions(key string, r RouteDescriptor, op map[string]any) []string {
	var problems []string
	gotAuth, ok := op["x-litehttpd-auth"].(string)
	if !ok || gotAuth != r.AuthMode {
		problems = append(problems, fmt.Sprintf("%s x-litehttpd-auth = %v (present=%t), want %q", key, op["x-litehttpd-auth"], ok, r.AuthMode))
	}
	gotScope, ok := op["x-litehttpd-scope"].(string)
	if !ok || gotScope != r.Scope {
		problems = append(problems, fmt.Sprintf("%s x-litehttpd-scope = %v (present=%t), want %q", key, op["x-litehttpd-scope"], ok, r.Scope))
	}
	gotCSRF, ok := op["x-litehttpd-csrf"].(bool)
	if !ok || gotCSRF != r.CSRF {
		problems = append(problems, fmt.Sprintf("%s x-litehttpd-csrf = %v (present=%t), want %t", key, op["x-litehttpd-csrf"], ok, r.CSRF))
	}
	if r.AccessPolicy != "" {
		gotPolicy, pOK := op["x-litehttpd-access-policy"].(string)
		switch {
		case !pOK || gotPolicy != r.AccessPolicy:
			problems = append(problems, fmt.Sprintf("%s x-litehttpd-access-policy = %v (present=%t), want %q", key, op["x-litehttpd-access-policy"], pOK, r.AccessPolicy))
		case !IsValidAccessPolicy(gotPolicy):
			problems = append(problems, fmt.Sprintf("%s invalid x-litehttpd-access-policy %q", key, gotPolicy))
		case gotPolicy == PolicyAdminOnly && r.AuthMode == AuthAny && r.Scope != "admin":
			problems = append(problems, fmt.Sprintf("%s access policy %q requires scope %q, got %q", key, PolicyAdminOnly, "admin", r.Scope))
		}
	}
	return problems
}

func validateRefs(node any, schemas, secSchemes map[string]any, loc string) []string {
	var problems []string
	switch v := node.(type) {
	case map[string]any:
		if rawRef, exists := v["$ref"]; exists {
			ref, ok := rawRef.(string)
			switch {
			case !ok:
				problems = append(problems, fmt.Sprintf("%s.$ref is not a string", loc))
			case strings.HasPrefix(ref, schemaRefPrefix):
				name := strings.TrimPrefix(ref, schemaRefPrefix)
				if name == "" {
					problems = append(problems, fmt.Sprintf("%s.$ref has empty schema name", loc))
				} else if _, found := schemas[name]; !found {
					problems = append(problems, fmt.Sprintf("unresolved $ref %q at %s", ref, loc))
				}
			case strings.HasPrefix(ref, securityRefPrefix):
				name := strings.TrimPrefix(ref, securityRefPrefix)
				if _, found := secSchemes[name]; !found {
					problems = append(problems, fmt.Sprintf("unresolved $ref %q at %s", ref, loc))
				}
			default:
				problems = append(problems, fmt.Sprintf("unsupported $ref prefix %q at %s", ref, loc))
			}
		}
		for k, child := range v {
			problems = append(problems, validateRefs(child, schemas, secSchemes, loc+"."+k)...)
		}
	case []any:
		for i, child := range v {
			problems = append(problems, validateRefs(child, schemas, secSchemes, fmt.Sprintf("%s[%d]", loc, i))...)
		}
	}
	return problems
}
