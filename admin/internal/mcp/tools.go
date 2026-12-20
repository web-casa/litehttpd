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
				"check_ocsp": map[string]any{"type": "boolean", "description": "Perform an optional online RFC 6960 OCSP revocation check when no valid stapled response is present."},
			}, []string{"domain"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				if err := requireNonEmptyString(args, "domain"); err != nil {
					return err
				}
				if err := validateOptionalBool(args, "check_hsts"); err != nil {
					return err
				}
				return validateOptionalBool(args, "check_ocsp")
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
				if err := requireNonEmptyString(args, "url"); err != nil {
					return err
				}
				return validateOptionalIntRange(args, "timeout_ms", 100, 30000)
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
				if err := requireNonEmptyString(args, "url"); err != nil {
					return err
				}
				return validateOptionalIntRange(args, "timeout_ms", 100, 30000)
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
			Description: "Read recent lines from LiteHTTPD/OLS error, access, or stderr logs.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"kind":  map[string]any{"type": "string", "enum": []string{"error", "access", "stderr"}, "description": "Log stream to tail."},
				"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Maximum number of trailing lines."},
			}, nil),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				if raw, exists := args["kind"]; exists && raw != nil {
					val, ok := raw.(string)
					if !ok {
						return fmt.Errorf("argument %q must be a string", "kind")
					}
					switch strings.ToLower(strings.TrimSpace(val)) {
					case "", "error", "access", "stderr":
					default:
						return fmt.Errorf("argument %q must be one of: error, access, stderr", "kind")
					}
				}
				return validateOptionalIntRange(args, "lines", 1, 500)
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.TailLogs(ctx, args)
			},
		},
		{
			Name:        "litehttpd_create_proxy",
			Description: "Create a reverse proxy site (requires --allow-write). Set dry_run=true to preview without modifying state.",
			ReadOnly:    false,
			InputSchema: objectSchema(map[string]any{
				"name":         map[string]any{"type": "string", "description": "Unique site name."},
				"domain":       map[string]any{"type": "string", "description": "Primary domain name."},
				"upstream":     map[string]any{"type": "string", "description": "Upstream URL (e.g. http://127.0.0.1:8080)."},
				"profile":      map[string]any{"type": "string", "description": "Optional proxy profile (e.g. ai-chat, mcp, websocket, default)."},
				"strip_prefix": map[string]any{"type": "string", "description": "Optional top-level URL path prefix to strip before forwarding (e.g. /api)."},
				"routes": map[string]any{
					"type":        "array",
					"description": "Optional route definitions supporting route-level strip_prefix.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"id":           map[string]any{"type": "string"},
							"match_type":   map[string]any{"type": "string"},
							"path":         map[string]any{"type": "string"},
							"action":       map[string]any{"type": "string"},
							"upstream":     map[string]any{"type": "string"},
							"target":       map[string]any{"type": "string"},
							"strip_prefix": map[string]any{"type": "boolean"},
							"status_code":  map[string]any{"type": "integer"},
							"websocket":    map[string]any{"type": "boolean"},
						},
					},
				},
				"enable_ssl":  map[string]any{"type": "boolean", "description": "Enable SSL binding when certificate is available."},
				"force_https": map[string]any{"type": "boolean", "description": "Redirect HTTP requests to HTTPS."},
				"dry_run":     map[string]any{"type": "boolean", "description": "When true, validate and preview only with zero state mutation."},
			}, []string{"name", "domain", "upstream"}),
			Annotations: writeAnnotations(),
			Validate: func(args map[string]any) error {
				if err := requireNonEmptyString(args, "name"); err != nil {
					return err
				}
				if err := requireNonEmptyString(args, "domain"); err != nil {
					return err
				}
				if err := requireNonEmptyString(args, "upstream"); err != nil {
					return err
				}
				if err := validateOptionalStripPrefix(args); err != nil {
					return err
				}
				if err := validateOptionalRoutes(args); err != nil {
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
				"dns_provider_id": map[string]any{"type": "string", "description": "Configured DNS-01 provider ID (required for dns-01; supports cloudflare, aliyun, webhook, dnspod, route53, hetzner, porkbun, digitalocean)."},
				"site":            map[string]any{"type": "string", "description": "Optional site name to bind after issuance."},
				"staging":         map[string]any{"type": "boolean", "description": "Optional override to use the ACME staging directory."},
				"email":           map[string]any{"type": "string", "description": "Optional ACME account contact email override."},
				"dry_run":         map[string]any{"type": "boolean", "description": "When true, run parameter/provider/certificate preflight only (preflight_only)."},
			}, []string{"domains"}),
			Annotations: writeAnnotations(),
			Validate: func(args map[string]any) error {
				if err := requireNonEmptyStringSlice(args, "domains"); err != nil {
					return err
				}
				if err := validateOptionalBool(args, "staging"); err != nil {
					return err
				}
				if err := validateOptionalString(args, "email"); err != nil {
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
		{
			Name:        "litehttpd_rtreport",
			Description: "Read aggregated OpenLiteSpeed native RTReport telemetry across active workers.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.RTReport(ctx)
			},
		},
		{
			Name:        "litehttpd_health_status",
			Description: "Read active upstream health monitoring status and 24-hour availability metrics.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.HealthStatus(ctx)
			},
		},
		{
			Name:        "litehttpd_list_snapshots",
			Description: "List stored OpenLiteSpeed configuration snapshots.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.ListSnapshots(ctx)
			},
		},
		{
			Name:        "litehttpd_diff_snapshot",
			Description: "Compute a bounded unified diff between a stored OLS configuration snapshot and the current file.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{
				"id": map[string]any{"type": "string", "description": "Snapshot ID returned by litehttpd_list_snapshots."},
			}, []string{"id"}),
			Annotations: readOnlyAnnotations(),
			Validate: func(args map[string]any) error {
				return requireNonEmptyString(args, "id")
			},
			Invoke: func(ctx context.Context, b Backend, args map[string]any) (any, error) {
				return b.DiffSnapshot(ctx, args)
			},
		},
		{
			Name:        "litehttpd_list_alerts",
			Description: "List recent redacted alert delivery history entries.",
			ReadOnly:    true,
			InputSchema: objectSchema(map[string]any{}, nil),
			Annotations: readOnlyAnnotations(),
			Invoke: func(ctx context.Context, b Backend, _ map[string]any) (any, error) {
				return b.ListAlerts(ctx)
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

func validateOptionalIntRange(args map[string]any, key string, minVal, maxVal int) error {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil
	}
	var n int
	switch v := raw.(type) {
	case int:
		n = v
	case float64:
		if v != float64(int(v)) {
			return fmt.Errorf("argument %q must be an integer", key)
		}
		n = int(v)
	default:
		return fmt.Errorf("argument %q must be an integer", key)
	}
	if n < minVal || n > maxVal {
		return fmt.Errorf("argument %q must be between %d and %d", key, minVal, maxVal)
	}
	return nil
}

func validateOptionalString(args map[string]any, key string) error {
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil
	}
	val, ok := raw.(string)
	if !ok {
		return fmt.Errorf("argument %q must be a string", key)
	}
	for _, r := range val {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("argument %q must not contain control characters", key)
		}
	}
	return nil
}

func validateOptionalStripPrefix(args map[string]any) error {
	raw, exists := args["strip_prefix"]
	if !exists || raw == nil {
		return nil
	}
	val, ok := raw.(string)
	if !ok {
		return fmt.Errorf("argument %q must be a string", "strip_prefix")
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("argument %q must be a clean path prefix starting with '/'", "strip_prefix")
	}
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("argument %q must not contain control characters", "strip_prefix")
		}
	}
	return nil
}

func validateOptionalRoutes(args map[string]any) error {
	raw, exists := args["routes"]
	if !exists || raw == nil {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return fmt.Errorf("argument %q must be an array of route objects", "routes")
	}
	for i, item := range arr {
		obj, itemOK := item.(map[string]any)
		if !itemOK {
			return fmt.Errorf("argument routes[%d] must be an object", i)
		}
		if sp, hasSP := obj["strip_prefix"]; hasSP && sp != nil {
			if _, spOK := sp.(bool); !spOK {
				return fmt.Errorf("argument routes[%d].strip_prefix must be a boolean", i)
			}
		}
	}
	return nil
}
