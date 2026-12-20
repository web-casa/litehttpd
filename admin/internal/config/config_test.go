package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDefaultsAndEnvOverrides(t *testing.T) {
	t.Setenv("LITEHTTPD_ADMIN_LISTEN", "127.0.0.1:9443")
	t.Setenv("LITEHTTPD_ADMIN_PREFIX", "/panel-x9a2")
	t.Setenv("LITEHTTPD_ADMIN_ACME_STAGING", "true")

	cfg, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9443" {
		t.Fatalf("unexpected listen_addr: %q", cfg.ListenAddr)
	}
	if cfg.SecretPathPrefix != "/panel-x9a2" {
		t.Fatalf("unexpected prefix: %q", cfg.SecretPathPrefix)
	}
	if !cfg.ACMEStaging {
		t.Fatalf("expected acme_staging=true")
	}
}

func TestValidationRejectsUnsafeConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(p, []byte(`{"secret_path_prefix":"/api"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected reserved prefix error")
	}

	if err := ValidateSecretPrefix("/panel/nested"); err == nil {
		t.Fatal("expected nested slash prefix rejection")
	}
	if err := ValidateDomain("example.com"); err != nil {
		t.Fatalf("valid domain rejected: %v", err)
	}
	if err := ValidateDomain("*.example.com"); err == nil {
		t.Fatal("expected wildcard domain rejection")
	}
	if _, err := ParseAllowlist([]string{"10.0.0.0/8", "2001:db8::1"}); err != nil {
		t.Fatalf("valid allowlist rejected: %v", err)
	}
	if _, err := ParseAllowlist([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected invalid IP error")
	}

	// Default ACME webroot must live outside 0700 state_dir.
	def := Default()
	if got := def.EffectiveACMEWebroot(); got != DefaultACMEWebroot {
		t.Fatalf("expected default ACME webroot %q, got %q", DefaultACMEWebroot, got)
	}
	custom := Default()
	custom.StateDir = filepath.Join(t.TempDir(), "state")
	custom.SitesRoot = filepath.Join(t.TempDir(), "www")
	if got, want := custom.EffectiveACMEWebroot(), filepath.Join(custom.SitesRoot, ".litehttpd-acme-webroot"); got != want {
		t.Fatalf("expected custom SitesRoot ACME webroot %q, got %q", want, got)
	}
	custom.SitesRoot = ""
	if got, want := custom.EffectiveACMEWebroot(), filepath.Join(custom.StateDir, "acme-webroot"); got != want {
		t.Fatalf("expected fallback StateDir ACME webroot %q, got %q", want, got)
	}
	badWebroot := filepath.Join(t.TempDir(), "bad-webroot.json")
	if err := os.WriteFile(badWebroot, []byte(`{"acme_webroot":"relative/path"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badWebroot); err == nil {
		t.Fatal("expected relative acme_webroot rejection")
	}

	// Path helpers and EnsureACMEChallengeDir.
	rootDir := t.TempDir()
	c2 := Default()
	c2.OLSRoot = filepath.Join(rootDir, "lsws")
	c2.StateDir = filepath.Join(rootDir, "state")
	c2.ACMEWebroot = filepath.Join(rootDir, "acme-webroot")
	if c2.OLSConfigPath() != filepath.Join(c2.OLSRoot, "conf", "httpd_config.conf") {
		t.Fatalf("unexpected OLSConfigPath: %s", c2.OLSConfigPath())
	}
	if c2.OLSErrorLogPath() != filepath.Join(c2.OLSRoot, "logs", "error.log") {
		t.Fatalf("unexpected OLSErrorLogPath: %s", c2.OLSErrorLogPath())
	}
	if c2.OLSAdminConfigPath() != filepath.Join(c2.OLSRoot, "admin", "conf", "admin_config.conf") {
		t.Fatalf("unexpected OLSAdminConfigPath: %s", c2.OLSAdminConfigPath())
	}
	if c2.OLSVHostsDir() != filepath.Join(c2.OLSRoot, "conf", "vhosts") {
		t.Fatalf("unexpected OLSVHostsDir: %s", c2.OLSVHostsDir())
	}
	if c2.TLSDir() != filepath.Join(c2.StateDir, "tls") {
		t.Fatalf("unexpected TLSDir: %s", c2.TLSDir())
	}
	if c2.ACMEChallengeDir() != filepath.Join(c2.ACMEWebroot, ".well-known", "acme-challenge") {
		t.Fatalf("unexpected ACMEChallengeDir: %s", c2.ACMEChallengeDir())
	}
	if err := EnsureACMEChallengeDir(c2.ACMEWebroot); err != nil {
		t.Fatalf("EnsureACMEChallengeDir failed: %v", err)
	}
	if info, err := os.Stat(c2.ACMEChallengeDir()); err != nil || !info.IsDir() {
		t.Fatalf("expected challenge dir created, err=%v", err)
	}
}

func TestWildcardDomainAndContainerSocketConfig(t *testing.T) {
	for _, valid := range []string{"example.com", "sub.example.com", "*.example.com", "*.sub.example.com", " *.Example.COM "} {
		if err := ValidateWildcardOrDomain(valid); err != nil {
			t.Errorf("expected %q valid, got %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "*.com", "*.*.example.com", "foo.*.example.com", "*example.com", "*.", "example", "bad_domain.com"} {
		if err := ValidateWildcardOrDomain(invalid); err == nil {
			t.Errorf("expected %q rejected", invalid)
		}
	}
	// PanelDomain must still strictly reject wildcards.
	badPanel := filepath.Join(t.TempDir(), "panel.json")
	if err := os.WriteFile(badPanel, []byte(`{"panel_domain":"*.example.com"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPanel); err == nil {
		t.Fatal("expected wildcard panel_domain rejected")
	}

	// Default ContainerDiscovery is false and sockets are empty.
	def := Default()
	if def.ContainerDiscovery || def.DockerSock != "" || def.PodmanSock != "" {
		t.Fatalf("unexpected container discovery defaults: %+v", def)
	}

	// Valid absolute socket paths load cleanly.
	goodCfg := filepath.Join(t.TempDir(), "good-sock.json")
	if err := os.WriteFile(goodCfg, []byte(`{"container_discovery":true,"docker_sock":"/var/run/docker.sock","podman_sock":"/run/podman/podman.sock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(goodCfg)
	if err != nil {
		t.Fatalf("expected valid socket config, got %v", err)
	}
	if !loaded.ContainerDiscovery || loaded.DockerSock != "/var/run/docker.sock" || loaded.PodmanSock != "/run/podman/podman.sock" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	for _, tc := range []struct {
		name string
		json string
	}{
		{"relative docker_sock", `{"docker_sock":"var/run/docker.sock"}`},
		{"traversal docker_sock", `{"docker_sock":"/var/run/../docker.sock"}`},
		{"control char docker_sock", "{\"docker_sock\":\"/var/run/docker\\n.sock\"}"},
		{"nul char podman_sock", "{\"podman_sock\":\"/run/podman\\u0000.sock\"}"},
		{"del char podman_sock", "{\"podman_sock\":\"/run/podman\\u007f.sock\"}"},
		{"relative podman_sock", `{"podman_sock":"podman.sock"}`},
		{"traversal podman_sock", `{"podman_sock":"/run/../podman.sock"}`},
	} {
		p := filepath.Join(t.TempDir(), "bad-sock.json")
		if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected validation error for %s", tc.name, tc.json)
		}
	}
}
