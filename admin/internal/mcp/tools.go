package mcp

import (
	"context"
	"fmt"
	"strings"
)

type toolDef struct {
	Name        string
	Description string
	ReadOnly    bool
	InputSchema map[string]any
	Annotations map[string]any
	Validate    func(args map[string]any) error
	Invoke      func(ctx context.Context, b Backend, args map[string]any) (any, error)
}

type resourceDef struct {
	URI         string
	Name        string
	Description string
	MimeType    string
	Read        func(ctx context.Context, b Backend) (string, error)
}

func buildTools() []toolDef {
	return []toolDef{
		{
			Name:        "litehttpd_doctor",
			Description: "Run read-only environment and health diagnostics for LiteHTTPD and OpenLiteSpeed.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.Doctor(ctx)
			},
		},
		{
			Name:        "litehttpd_list_sites",
			Description: "List all managed, imported, and external virtual host sites.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.ListSites(ctx)
			},
		},
		{
			Name:        "litehttpd_list_proxies",
			Description: "List configured reverse proxy sites and upstream mappings.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.ListProxies(ctx)
			},
		},
		{
			Name:        "litehttpd_discover_ports",
			Description: "Discover local listening ports with systemd cgroup unit correlation when available.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.DiscoverPorts(ctx)
			},
		},
		{
			Name:        "litehttpd_discover_containers",
			Description: "Discover container port mappings when opt-in container socket discovery is enabled (default OFF).",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.DiscoverContainers(ctx)
			},
		},
		{
			Name:        "litehttpd_audit_tls",
			Description: "Perform a 3-way TLS and PQC (e.g. X25519MLKEM768) consistency audit across disk, local OLS, and public DNS.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"domain":     map[string]any{"type": "string", "description": "Domain name to audit (required)."},
				"port":       map[string]any{"type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional target TLS port."},
				"sni":        map[string]any{"type": "string", "description": "Optional explicit SNI hostname (recommended for wildcard sites)."},
				"local_addr": map[string]any{"type": "string", "description": "Optional local OLS endpoint override."},
				"cert_path":  map[string]any{"type": "string", "description": "Optional certificate file path for the disk probe."},
				"check_hsts": map[string]any{"type": "boolean", "description": "Perform an optional HEAD request for HSTS inspection when cert is valid."},
			}, []string{"domain"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				if err := requireNonEmptyString(args, "domain"); err != nil {
					return err
				}
				return validateOptionalBool(args, "check_hsts")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.AuditTLS(ctx, args)
			},
		},
		{
			Name:        "litehttpd_probe_upstream",
			Description: "Probe an upstream URL for reachability, latency, and HTTP status (falls back from HEAD 501 to GET).",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"url":        map[string]any{"type": "string", "description": "Upstream URL (http://, https://, or allowed uds://)."},
				"timeout_ms": map[string]any{"type": "integer", "minimum": 100, "maximum": 30000, "description": "Optional probe timeout in milliseconds."},
			}, []string{"url"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				return requireNonEmptyString(args, "url")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.ProbeUpstream(ctx, args)
			},
		},
		{
			Name:        "litehttpd_test_sse",
			Description: "Verify that an upstream SSE endpoint streams incremental chunks without buffering.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"url":         map[string]any{"type": "string", "description": "SSE endpoint URL to test."},
				"duration_ms": map[string]any{"type": "integer", "minimum": 500, "maximum": 10000, "description": "Optional observation window in milliseconds."},
			}, []string{"url"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				return requireNonEmptyString(args, "url")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.TestSSE(ctx, args)
			},
		},
		{
			Name:        "litehttpd_test_ws",
			Description: "Verify RFC 6455 WebSocket upgrade negotiation against an upstream URL.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"url":        map[string]any{"type": "string", "description": "WebSocket or HTTP(S) upstream URL."},
				"timeout_ms": map[string]any{"type": "integer", "minimum": 100, "maximum": 30000, "description": "Optional handshake timeout in milliseconds."},
			}, []string{"url"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				return requireNonEmptyString(args, "url")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.TestWS(ctx, args)
			},
		},
		{
			Name:        "litehttpd_audit_htaccess",
			Description: "Audit a site's .htaccess rules for LiteHTTPD compatibility and potential issues.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"site": map[string]any{"type": "string", "description": "Target site name."},
			}, []string{"site"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				return requireNonEmptyString(args, "site")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.AuditHtaccess(ctx, args)
			},
		},
		{
			Name:        "litehttpd_tail_logs",
			Description: "Read recent lines from LiteHTTPD/OLS error, access, admin, or audit logs.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"kind":  map[string]any{"type": "string", "enum": []string{"error", "access", "admin", "audit"}, "description": "Log stream to tail."},
				"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum number of trailing lines."},
				"site":  map[string]any{"type": "string", "description": "Optional site name filter."},
			}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.TailLogs(ctx, args)
			},
		},
		{
			Name:        "litehttpd_create_proxy",
			Description: "Create a reverse proxy site (requires --allow-write). Set dry_run=true to preview without modifying state.",
			ReadOnly:    false,
			InputSchema: objectSchema(map[string]any{
				"name":        map[string]any{"type": "string", "description": "Unique site name."},
				"domain":      map[string]any{"type": "string", "description": "Primary domain name."},
				"upstream":    map[string]any{"type": "string", "description": "Upstream URL (e.g. http://127.0.0.1:8080)."},
				"profile":     map[string]any{"type": "string", "description": "Optional proxy profile (e.g. ai-chat, mcp, websocket, default)."},
				"enable_ssl":  map[string]any{"type": "boolean", "description": "Enable SSL binding when certificate is available."},
				"force_https": map[string]any{"type": "boolean", "description": "Redirect HTTP requests to HTTPS."},
				"dry_run":     map[string]any{"type": "boolean", "description": "When true, validate and preview only with zero state mutation."},
			}, []string{"name", "domain", "upstream"}),
			Annotations: writeAnnotations(),
			Validate: func(args map[string]any) error {
				if _, hasStrip := args["strip_prefix"]; hasStrip {
					return fmt.Errorf("strip_prefix is not supported by litehttpd_create_proxy; configure route-level strip_prefix via site detail routes")
				}
				if err := requireNonEmptyString(args, "name"); err != nil {
					return err
				}
				if err := requireNonEmptyString(args, "domain"); err != nil {
					return err
				}
				if err := requireNonEmptyString(args, "upstream"); err != nil {
					return err
				}
				for _, k := range []string{"enable_ssl", "force_https", "dry_run"} {
					if err := validateOptionalBool(args, k); err != nil {
						return err
					}
				}
				return nil
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.CreateProxy(ctx, args)
			},
		},
		{
			Name:        "litehttpd_issue_cert",
			Description: "Issue or renew a TLS certificate via HTTP-01 or DNS-01 (requires --allow-write). Set dry_run=true for preflight_only checks with zero ACME orders or DNS writes.",
			ReadOnly:    false,
			InputSchema: objectSchema(map[string]any{
				"domains":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "description": "Domains to cover (supports wildcard + apex via dns-01)."},
				"challenge":       map[string]any{"type": "string", "enum": []string{"http-01", "dns-01"}, "description": "ACME challenge type."},
				"dns_provider_id": map[string]any{"type": "string", "description": "Configured DNS provider ID (required for dns-01)."},
				"site":            map[string]any{"type": "string", "description": "Optional site name to bind after issuance."},
				"dry_run":         map[string]any{"type": "boolean", "description": "When true, run parameter/provider/certificate preflight only (preflight_only)."},
			}, []string{"domains"}),
			Annotations: writeAnnotations(),
			Validate: func(args map[string]any) error {
				if _, hasStaging := args["staging"]; hasStaging {
					return fmt.Errorf("staging and email overrides are not supported; configure ACME directory/email in admin settings")
				}
				if _, hasEmail := args["email"]; hasEmail {
					return fmt.Errorf("staging and email overrides are not supported; configure ACME directory/email in admin settings")
				}
				if err := requireNonEmptyStringSlice(args, "domains"); err != nil {
					return err
				}
				return validateOptionalBool(args, "dry_run")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.IssueCert(ctx, args)
			},
		},
		{
			Name:        "litehttpd_update_defense",
			Description: "Update a site's 5D edge defense policy (requires --allow-write). Set dry_run=true to preview changes without modifying .htaccess.",
			ReadOnly:    false,
			InputSchema: objectSchema(map[string]any{
				"site":    map[string]any{"type": "string", "description": "Target site name."},
				"preset":  map[string]any{"type": "string", "description": "Optional defense preset name (e.g. monitor, wp-login, ai-strict)."},
				"policy":  map[string]any{"type": "object", "description": "Optional explicit defense policy fields."},
				"dry_run": map[string]any{"type": "boolean", "description": "When true, validate and preview only with zero state mutation."},
			}, []string{"site"}),
			Annotations: writeAnnotations(),
			Validate: func(args map[string]any) error {
				if err := requireNonEmptyString(args, "site"); err != nil {
					return err
				}
				if err := validateOptionalBool(args, "dry_run"); err != nil {
					return err
				}
				if raw, exists := args["policy"]; exists && raw != nil {
					if _, ok := raw.(map[string]any); !ok {
						return fmt.Errorf("argument %q must be an object", "policy")
					}
				}
				return nil
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.UpdateDefense(ctx, args)
			},
		},
	}
}

func buildResources() []resourceDef {
	return []resourceDef{
		{
			URI:         "litehttpd://openapi.json",
			Name:        "OpenAPI 3.1 Specification",
			Description: "Live OpenAPI 3.1.0 JSON schema generated from LiteHTTPD Admin's authoritative route table.",
			MimeType:    "application/json",
			Read: func(ctx context.Context, b Backend) (string, error) {
				data, err := b.OpenAPISpec(ctx)
				if err != nil {
					return "", err
				}
				return string(data), nil
			},
		},
		{
			URI:         "litehttpd://doctor",
			Name:        "LiteHTTPD Doctor Report",
			Description: "Environment and health diagnostic snapshot for LiteHTTPD and OpenLiteSpeed.",
			MimeType:    "application/json",
			Read: func(ctx context.Context, b Backend) (string, error) {
				val, err := b.Doctor(ctx)
				if err != nil {
					return "", err
				}
				return marshalResultJSON(val)
			},
		},
		{
			URI:         "litehttpd://sites",
			Name:        "LiteHTTPD Sites Inventory",
			Description: "Current list of managed, imported, and external virtual host sites.",
			MimeType:    "application/json",
			Read: func(ctx context.Context, b Backend) (string, error) {
				val, err := b.ListSites(ctx)
				if err != nil {
					return "", err
				}
				return marshalResultJSON(val)
			},
		},
	}
}

func objectSchema(props map[string]any, required []string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func readOnlyAnnotations() map[string]any {
	return map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
	}
}

func writeAnnotations() map[string]any {
	return map[string]any{
		"readOnlyHint":    false,
		"destructiveHint": false,
	}
}

func requireNonEmptyString(args map[string]any, key string) error {
	raw, exists := args[key]
	if !exists {
		return fmt.Errorf("missing required argument %q", key)
	}
	val, ok := raw.(string)
	if !ok || strings.TrimSpace(val) == "" {
		return fmt.Errorf("argument %q must be a non-empty string", key)
	}
	return nil
}

func requireNonEmptyStringSlice(args map[string]any, key string) error {
	raw, exists := args[key]
	if !exists {
		return fmt.Errorf("missing required argument %q", key)
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return fmt.Errorf("argument %q must be a non-empty array of strings", key)
	}
	for i, item := range arr {
		s, itemOK := item.(string)
		if !itemOK || strings.TrimSpace(s) == "" {
			return fmt.Errorf("argument %s[%d] must be a non-empty string", key, i)
		}
	}
	return nil
}

func validateOptionalBool(args map[string]any, key string) error {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil
	}
	if _, ok := raw.(bool); !ok {
		return fmt.Errorf("argument %q must be a boolean", key)
	}
	return nil
}
