package bundle

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/defense"
)

type fakeState struct {
	bundle  BundleV1
	etags   map[string]string
	applied *BundleV1
}

func (f *fakeState) ExportState(_ context.Context) (BundleV1, map[string]string, error) {
	return f.bundle, copyMap(f.etags), nil
}

func (f *fakeState) CurrentETags(_ context.Context) (map[string]string, error) {
	return copyMap(f.etags), nil
}

func (f *fakeState) ApplyBundle(_ context.Context, b BundleV1, _ ApplyOptions) error {
	cp := b
	f.applied = &cp
	return nil
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func sampleBundle() BundleV1 {
	return BundleV1{
		SchemaVersion: SchemaVersion,
		PanelVersion:  "3.3.0",
		Sites: []ExportedSite{
			{
				Name:          "api-gw",
				Domains:       []string{"api.example.com"},
				Template:      "proxy",
				Profile:       "ai-chat",
				Backends:      []ExportedBackend{{Scheme: "http", Address: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
				Routes:        []ExportedRoute{{ID: "r1", MatchType: "prefix", Path: "/api/", Action: "proxy", StripPrefix: true}},
				StreamingMode: true,
				ForceHTTPS:    true,
				HeaderPreset:  "strict_security",
				AccessListID:  "al_0123456789ab",
				PHPVersion:    "lsphp83",
				DefensePreset: "ai-strict",
				Enabled:       true,
			},
		},
		AccessLists: []ExportedAccessList{
			{
				ID:                  "al_0123456789ab",
				Name:                "Admin Gate",
				IPMode:              "allow",
				IPCIDRs:             []string{"10.0.0.0/8", "192.168.1.1"},
				Presets:             []string{"cloudflare_ipv4"},
				PathPrefixes:        []string{"/admin/"},
				AuthRealmTitle:      "Protected Admin",
				BasicUsers:          []ExportedBasicUser{{Username: "ops"}},
				APIKeys:             []ExportedAPIKey{{KeyID: "lhtk_deadbeef", Label: "CI"}},
				RedactedCredentials: true,
			},
		},
		DefensePolicies: []ExportedDefense{
			{
				Site:   "api-gw",
				Preset: "ai-strict",
				Policy: &defense.SitePolicy{
					BotEnabled:     true,
					BotMode:        "on-demand",
					BotProvider:    "altcha",
					PreservedLines: []string{"CustomRawDirective /etc/passwd"},
				},
			},
		},
		AlertRules: []ExportedAlertRule{
			{
				ID:          "rule_cert",
				Type:        "cert_expiring",
				Enabled:     true,
				Threshold:   14,
				WindowSec:   3600,
				CooldownSec: 86400,
				Severity:    "warning",
				ChannelIDs:  []string{"ch_ops"},
			},
		},
		ServerTuningSafe: &SafeTuning{
			EnableGzip:        boolPtr(true),
			GzipCompressLevel: intPtr(6),
			EnableQUIC:        boolPtr(true),
			KeepAliveTimeout:  intPtr(15),
			MaxConnections:    intPtr(10000),
		},
	}
}

func TestExportRedactsAndStripsPreservedLines(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fs := &fakeState{
		bundle: sampleBundle(),
		etags:  map[string]string{"site:api-gw": "etag1"},
	}

	b, raw, err := Export(context.Background(), fs, "3.3.0", now)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if b.SchemaVersion != 1 || b.ExportedAt != "2026-12-20T12:00:00Z" {
		t.Fatalf("unexpected header: %+v", b)
	}
	if !b.Placeholders.HasRedactedAccessCredentials || !b.AccessLists[0].RedactedCredentials {
		t.Fatalf("expected redacted credentials flags set: %+v", b.Placeholders)
	}
	if b.DefensePolicies[0].Policy != nil && len(b.DefensePolicies[0].Policy.PreservedLines) > 0 {
		t.Fatalf("preserved_lines must be stripped on export")
	}
	text := string(raw)
	for _, forbidden := range []string{"CustomRawDirective", "ols_configs", "vhconf", "extprocessor"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("exported JSON must not contain %q:\n%s", forbidden, text)
		}
	}

	// Round-trip through strict parser must succeed.
	if _, perr := ParseStrict(raw); perr != nil {
		t.Fatalf("ParseStrict on exported bundle failed: %v", perr)
	}
}

func TestParseStrictRejectsRawConfigsAndSecrets(t *testing.T) {
	badPayloads := []struct {
		name string
		raw  string
	}{
		{"ols_configs", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{},"ols_configs":{"httpd_config.conf":"foo"}}`},
		{"site_vhconf", `{"schema_version":1,"sites":[{"name":"s1","domains":["a.example.com"],"template":"static","enabled":true,"vhconf":"extprocessor evil {}"}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"site_extprocessor_path", `{"schema_version":1,"sites":[{"name":"s1","domains":["a.example.com"],"template":"static","enabled":true,"path":"/bin/sh"}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"access_list_password", `{"schema_version":1,"sites":[],"access_lists":[{"id":"al_0123456789ab","name":"g","ip_mode":"off","basic_users":[{"username":"ops","password_hash":"$6$secret"}],"redacted_credentials":true}],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"tuning_user", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"server_tuning_safe":{"user":"root"},"placeholders":{}}`},
		{"defense_preserved_lines", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[{"site":"s1","policy":{"preserved_lines":["Include /etc/evil"]}}],"alert_rules":[],"placeholders":{}}`},
		{"unredacted_access_list", `{"schema_version":1,"sites":[],"access_lists":[{"id":"al_0123456789ab","name":"g","ip_mode":"off","basic_users":[{"username":"ops"}],"redacted_credentials":false}],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"placeholder_username", `{"schema_version":1,"sites":[],"access_lists":[{"id":"al_0123456789ab","name":"g","ip_mode":"off","basic_users":[{"username":"[REDACTED]"}],"redacted_credentials":true}],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"trailing_json", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}} {}`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseStrict([]byte(tc.raw)); !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("expected ErrInvalidBundle for %s, got %v", tc.name, err)
			}
		})
	}

	// Oversize payload (> 8 MiB).
	huge := make([]byte, MaxBundleBytes+1)
	if _, err := ParseStrict(huge); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("expected ErrInvalidBundle for oversize payload, got %v", err)
	}
}

func TestPreviewAndApplyStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	signingKey := []byte("0123456789abcdef0123456789abcdef")
	wrongKey := []byte("fedcba9876543210fedcba9876543210")
	fs := &fakeState{
		bundle: sampleBundle(),
		etags: map[string]string{
			"site:api-gw":                 "etag-v1",
			"access_list:al_0123456789ab": "al-etag-v1",
		},
	}
	_, raw, err := Export(context.Background(), fs, "3.3.0", now)
	if err != nil {
		t.Fatalf("export: %v", err)
	}

	// 0. Missing or short signing key must fail closed.
	if _, perr := Preview(context.Background(), raw, fs.bundle, fs.etags, PreviewOptions{Now: now}); !errors.Is(perr, ErrSigningKeyRequired) {
		t.Fatalf("expected ErrSigningKeyRequired on Preview without key, got %v", perr)
	}
	if _, verr := ValidateApplyToken(PreviewToken{}, raw, fs.etags, now); !errors.Is(verr, ErrSigningKeyRequired) {
		t.Fatalf("expected deprecated ValidateApplyToken to fail closed, got %v", verr)
	}

	// 1. Without overwrite_sites, conflict blocks CanApply and ValidateApplyTokenWithKey rejects.
	prev1, err := Preview(context.Background(), raw, fs.bundle, fs.etags, PreviewOptions{SigningKey: signingKey, Now: now})
	if err != nil {
		t.Fatalf("preview without overwrite: %v", err)
	}
	if prev1.CanApply || len(prev1.UnauthorizedConflicts) != 1 || prev1.UnauthorizedConflicts[0] != "api-gw" {
		t.Fatalf("expected unauthorized conflict on api-gw, got %+v", prev1)
	}
	if _, verr := ValidateApplyTokenWithKey(prev1.PreviewToken, raw, fs.etags, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrOverwriteRequired) {
		t.Fatalf("expected ErrOverwriteRequired, got %v", verr)
	}

	// 2. With overwrite_sites, keep_existing, and existing access_list ETag, apply succeeds.
	prev2, err := Preview(context.Background(), raw, fs.bundle, fs.etags, PreviewOptions{
		CredentialPolicy: CredentialKeepExisting,
		OverwriteSites:   []string{"api-gw"},
		SigningKey:       signingKey,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("preview with overwrite: %v", err)
	}
	if !prev2.CanApply {
		t.Fatalf("expected CanApply=true, got %+v", prev2)
	}
	if aerr := Apply(context.Background(), raw, fs, ApplyOptions{
		CredentialPolicy: CredentialKeepExisting,
		OverwriteSites:   []string{"api-gw"},
		PreviewToken:     prev2.PreviewToken,
		SigningKey:       signingKey,
		Now:              now.Add(2 * time.Minute),
	}); aerr != nil {
		t.Fatalf("Apply failed: %v", aerr)
	}
	if fs.applied == nil || len(fs.applied.Sites) != 1 {
		t.Fatalf("expected bundle applied to fakeState")
	}

	// 2b. keep_existing on a new environment without matching access list fails closed.
	prevMissingAL, err := Preview(context.Background(), raw, BundleV1{SchemaVersion: 1}, map[string]string{}, PreviewOptions{
		CredentialPolicy: CredentialKeepExisting,
		SigningKey:       signingKey,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("preview keep_existing missing AL: %v", err)
	}
	if prevMissingAL.CanApply || !prevMissingAL.RequiresCredentialReentry || !prevMissingAL.Diff.Changed {
		t.Fatalf("expected CanApply=false & RequiresCredentialReentry=true for missing AL on keep_existing, got %+v", prevMissingAL)
	}
	if _, verr := ValidateApplyTokenWithKey(prevMissingAL.PreviewToken, raw, map[string]string{}, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrCredentialsRequired) {
		t.Fatalf("expected ErrCredentialsRequired on keep_existing with missing AL, got %v", verr)
	}

	// 3. ETag drift rejects apply.
	if _, verr := ValidateApplyTokenWithKey(prev2.PreviewToken, raw, map[string]string{"site:api-gw": "etag-v2", "access_list:al_0123456789ab": "al-etag-v1"}, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on ETag change, got %v", verr)
	}

	// 4. Bundle mutation rejects apply.
	mutated := strings.Replace(string(raw), "api-gw", "api-gw2", 1)
	if _, verr := ValidateApplyTokenWithKey(prev2.PreviewToken, []byte(mutated), fs.etags, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on mutated bundle, got %v", verr)
	}

	// 5. Expired token rejects apply.
	if _, verr := ValidateApplyTokenWithKey(prev2.PreviewToken, raw, fs.etags, signingKey, now.Add(PreviewTTL+time.Second)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on expired token, got %v", verr)
	}

	// 6. require_reenter blocks blind apply when redacted credentials exist.
	prevReenter, err := Preview(context.Background(), raw, BundleV1{SchemaVersion: 1}, map[string]string{}, PreviewOptions{
		CredentialPolicy: CredentialRequireReenter,
		SigningKey:       signingKey,
		Now:              now,
	})
	if err != nil {
		t.Fatalf("preview require_reenter: %v", err)
	}
	if prevReenter.CanApply || !prevReenter.RequiresCredentialReentry {
		t.Fatalf("expected CanApply=false & RequiresCredentialReentry=true, got %+v", prevReenter)
	}
	if _, verr := ValidateApplyTokenWithKey(prevReenter.PreviewToken, raw, map[string]string{}, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrCredentialsRequired) {
		t.Fatalf("expected ErrCredentialsRequired, got %v", verr)
	}

	// 7. Tampered token digest or wrong signing key rejected.
	badTok := prev2.PreviewToken
	badTok.ExpiresAt = now.Add(5 * time.Minute).UTC().Format(time.RFC3339)
	if _, verr := ValidateApplyTokenWithKey(badTok, raw, fs.etags, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on tampered token, got %v", verr)
	}
	if _, verr := ValidateApplyTokenWithKey(prev2.PreviewToken, raw, fs.etags, wrongKey, now.Add(time.Minute)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on wrong HMAC key, got %v", verr)
	}
	// Duplicate / invalid overwrite_sites in token rejected.
	dupTok := prev2.PreviewToken
	dupTok.OverwriteSites = []string{"api-gw", "api-gw"}
	dupTok.Digest = computePreviewTokenDigest(dupTok, signingKey)
	if _, verr := ValidateApplyTokenWithKey(dupTok, raw, fs.etags, signingKey, now.Add(time.Minute)); !errors.Is(verr, ErrDriftDetected) {
		t.Fatalf("expected ErrDriftDetected on duplicate overwrite_sites, got %v", verr)
	}

	// Ensure json serialization of PreviewResult works cleanly.
	if _, jerr := json.Marshal(prev2); jerr != nil {
		t.Fatalf("marshal preview result: %v", jerr)
	}
}

func TestRouteValidationAndExportQueryStripping(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	b := sampleBundle()
	b.Sites[0].Routes = append(b.Sites[0].Routes, ExportedRoute{
		ID:        "r-redir",
		MatchType: "prefix",
		Path:      "/reset",
		Action:    "redirect",
		Target:    "https://app.example.com/reset?token=supersecret123",
	})
	fs := &fakeState{bundle: b, etags: map[string]string{}}
	exported, raw, err := Export(context.Background(), fs, "3.3.0", now)
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}
	if strings.Contains(string(raw), "supersecret123") || strings.Contains(string(raw), "?token=") {
		t.Fatalf("exported route target leaked query string:\n%s", raw)
	}
	if exported.Sites[0].Routes[1].Target != "https://app.example.com/reset" {
		t.Fatalf("unexpected stripped target: %q", exported.Sites[0].Routes[1].Target)
	}
	// Original caller slice must not be mutated.
	if !strings.Contains(b.Sites[0].Routes[1].Target, "supersecret123") {
		t.Fatalf("Export mutated caller input slice")
	}

	badTargets := []struct {
		action string
		path   string
		target string
	}{
		{"redirect", "/a", "javascript:alert(1)"},
		{"redirect", "/a", "data:text/html,<script>"},
		{"redirect", "/a", "vbscript:msgbox(1)"},
		{"redirect", "/a", "//evil.example.com/p"},
		{"redirect", "/a", `/\evil.example.com/p`},
		{"redirect", "/a", "https://ok.example/a;evil"},
		{"proxy", "/a", "http://127.0.0.1 { }"},
		{"proxy", "/a", "http://127.0.0.1#frag"},
		{"proxy", "/a", `http://127.0.0.1"inj`},
		{"proxy", "/a", "http://127.0.0.1 bad"},
		{"proxy", "/a;bad", "http://127.0.0.1"},
		{"proxy", "/a {b}", ""},
	}
	for _, tc := range badTargets {
		testB := sampleBundle()
		testB.Sites[0].Routes = []ExportedRoute{{ID: "bad", MatchType: "prefix", Path: tc.path, Action: tc.action, Target: tc.target}}
		if err := Validate(testB); !errors.Is(err, ErrInvalidBundle) {
			t.Fatalf("expected ErrInvalidBundle for action=%q path=%q target=%q, got %v", tc.action, tc.path, tc.target, err)
		}
	}
}

func TestBundleV34DNSProvidersAndEdgeAuthMetadata(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	b := sampleBundle()
	b.AccessLists[0].EdgeAuthMode = accesslist.EdgeAuthModeNative
	b.AccessLists[0].EdgeAPIKeyHeader = "X-Edge-Token"
	b.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{
		Enabled:     true,
		Mode:        accesslist.EdgeJWTModeEdDSA,
		EdDSAPubKey: pubB64,
		Issuer:      "https://auth.example.com",
		Audience:    "edge-api",
		LeewaySec:   15,
	}
	b.DNSProviders = []ExportedDNSProvider{
		{ID: "dns_hz", Name: "Hetzner Prod", Provider: "hetzner", Enabled: true},
		{ID: "dns_pb", Name: "Porkbun Main", Provider: "porkbun", Enabled: true},
		{ID: "dns_do", Name: "DigitalOcean", Provider: "digitalocean", Enabled: false},
	}

	fs := &fakeState{bundle: b, etags: map[string]string{}}
	exported, raw, err := Export(context.Background(), fs, "3.4.0", now)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	if len(exported.DNSProviders) != 3 {
		t.Fatalf("expected 3 exported DNS providers, got %+v", exported.DNSProviders)
	}
	if exported.AccessLists[0].EdgeAuthMode != accesslist.EdgeAuthModeNative || exported.AccessLists[0].EdgeJWT == nil {
		t.Fatalf("expected sanitized EdgeAuth metadata exported, got %+v", exported.AccessLists[0])
	}
	if _, perr := ParseStrict(raw); perr != nil {
		t.Fatalf("ParseStrict round-trip failed: %v", perr)
	}

	badPayloads := []struct {
		name string
		raw  string
	}{
		{"unknown_dns_provider", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"dns_providers":[{"id":"p1","name":"Bad","provider":"namecheap","enabled":true}],"placeholders":{}}`},
		{"dns_provider_secret_field", `{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"dns_providers":[{"id":"p1","name":"HZ","provider":"hetzner","enabled":true,"api_token":"secret"}],"placeholders":{}}`},
		{"edge_api_key_hash_field", `{"schema_version":1,"sites":[],"access_lists":[{"id":"al_0123456789ab","name":"g","ip_mode":"off","edge_auth_mode":"native","edge_api_keys":[{"id":"edgk_01020304","sha256_hex":"00"}],"redacted_credentials":true}],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
		{"edge_jwt_inline_hs256", `{"schema_version":1,"sites":[],"access_lists":[{"id":"al_0123456789ab","name":"g","ip_mode":"off","edge_auth_mode":"native","edge_jwt":{"enabled":true,"mode":"hs256","eddsa_pub_key":"secret"},"redacted_credentials":true}],"defense_policies":[],"alert_rules":[],"placeholders":{}}`},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseStrict([]byte(tc.raw)); !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("expected ErrInvalidBundle for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestBundleRedactsEdgeJWTSecretFileAndMatchesAccessListValidation(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	b := sampleBundle()
	b.AccessLists[0].EdgeAuthMode = accesslist.EdgeAuthModeNative
	b.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{
		Enabled:         true,
		Mode:            accesslist.EdgeJWTModeHS256File,
		HS256SecretFile: "/usr/local/lsws/conf/edge_hs256.key",
		Issuer:          "https://auth.example.com",
		Audience:        "edge-api",
		LeewaySec:       10,
	}

	fs := &fakeState{bundle: b, etags: map[string]string{}}
	exported, raw, err := Export(context.Background(), fs, "3.4.0", now)
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}
	text := string(raw)
	for _, leaked := range []string{"/usr/local/lsws", "edge_hs256.key", `"hs256_secret_file"`} {
		if strings.Contains(text, leaked) {
			t.Fatalf("exported bundle leaked raw server filesystem path %q:\n%s", leaked, text)
		}
	}
	ej := exported.AccessLists[0].EdgeJWT
	if ej == nil || ej.HS256SecretFile != "" || !ej.HasHS256SecretFile {
		t.Fatalf("expected redacted HS256SecretFile with HasHS256SecretFile=true, got %+v", ej)
	}
	if len(exported.Placeholders.EdgeJWTSecretFiles) != 1 || exported.Placeholders.EdgeJWTSecretFiles[0] != "al_0123456789ab" {
		t.Fatalf("expected placeholder entry in EdgeJWTSecretFiles, got %+v", exported.Placeholders)
	}
	if _, perr := ParseStrict(raw); perr != nil {
		t.Fatalf("ParseStrict on redacted HS256 export failed: %v", perr)
	}
	// Caller input must not be mutated.
	if b.AccessLists[0].EdgeJWT.HS256SecretFile != "/usr/local/lsws/conf/edge_hs256.key" {
		t.Fatalf("Export mutated caller EdgeJWT.HS256SecretFile")
	}

	// Strict parity with accesslist.ValidateRealmTitle, NormalizePathPrefixes, and EdgeJWT validation.
	badCases := []struct {
		name   string
		mutate func(*BundleV1)
	}{
		{"realm_quote", func(x *BundleV1) { x.AccessLists[0].AuthRealmTitle = `Bad "Realm"` }},
		{"realm_brace", func(x *BundleV1) { x.AccessLists[0].AuthRealmTitle = "Bad {Realm}" }},
		{"realm_hash", func(x *BundleV1) { x.AccessLists[0].AuthRealmTitle = "Bad #Realm" }},
		{"realm_backslash", func(x *BundleV1) { x.AccessLists[0].AuthRealmTitle = `Bad \Realm` }},
		{"prefix_brace", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin{x}"} }},
		{"prefix_hash", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin#frag"} }},
		{"prefix_query", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin?a=1"} }},
		{"prefix_space", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin area"} }},
		{"prefix_double_slash", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin//sub"} }},
		{"prefix_dot_segment", func(x *BundleV1) { x.AccessLists[0].PathPrefixes = []string{"/admin/./sub"} }},
		{"hs256_empty_unredacted", func(x *BundleV1) {
			x.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{Enabled: true, Mode: accesslist.EdgeJWTModeHS256File}
		}},
		{"hs256_redacted_with_eddsa_key", func(x *BundleV1) {
			x.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{Enabled: true, Mode: accesslist.EdgeJWTModeHS256File, HasHS256SecretFile: true, EdDSAPubKey: "extra"}
		}},
		{"hs256_redacted_bad_leeway", func(x *BundleV1) {
			x.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{Enabled: true, Mode: accesslist.EdgeJWTModeHS256File, HasHS256SecretFile: true, LeewaySec: 999}
		}},
		{"hs256_webroot_path", func(x *BundleV1) {
			x.AccessLists[0].EdgeJWT = &ExportedEdgeJWT{Enabled: true, Mode: accesslist.EdgeJWTModeHS256File, HS256SecretFile: "/var/www/html/jwt.key"}
		}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cand := sampleBundle()
			tc.mutate(&cand)
			if err := Validate(cand); !errors.Is(err, ErrInvalidBundle) {
				t.Fatalf("expected ErrInvalidBundle for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestValidateBackendsBlocksMetadataAndObfuscatedIPs(t *testing.T) {
	for _, addr := range []string{
		"169.254.169.254",
		"169.254.170.2",
		"169.254.1.2",
		"100.100.100.200",
		"::ffff:169.254.169.254",
		"::ffff:100.100.100.200",
		"fd00:ec2::254",
		"metadata.google.internal",
		"metadata.goog",
		"metadata",
		"instance-data",
		"instance-data.ec2.internal",
		"2852039166",
		"0xa9fea9fe",
		"0251.0376.0251.0376",
		"169.254.43518",
	} {
		err := validateBackends("s1", []ExportedBackend{{
			Scheme:  "http",
			Address: addr,
			Port:    80,
			Weight:  1,
			Enabled: true,
		}})
		if !errors.Is(err, ErrInvalidBundle) {
			t.Errorf("validateBackends(%q) expected ErrInvalidBundle, got %v", addr, err)
		}
	}
}
