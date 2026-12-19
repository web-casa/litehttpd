package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/config"
)

func TestSetupURLAndSubcommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "admin.json")
	stateDir := filepath.Join(dir, "state")
	olsRoot := filepath.Join(dir, "lsws")
	rawCfg := `{
  "listen_addr": "127.0.0.1:8443",
  "listen_uds": "",
  "state_dir": "` + stateDir + `",
  "ols_root": "` + olsRoot + `",
  "sites_root": "` + filepath.Join(dir, "www") + `",
  "secret_path_prefix": "/panel-cli",
  "panel_domain": "panel.example.test"
}`
	if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if u := setupURL(cfg); u != "https://panel.example.test:8443/panel-cli/setup" {
		t.Fatalf("unexpected setupURL: %q", u)
	}
	cfgNoHost := cfg
	cfgNoHost.PanelDomain = ""
	if u := setupURL(cfgNoHost); !strings.Contains(u, "<host>:8443") {
		t.Fatalf("expected <host> placeholder, got %q", u)
	}

	printUsage()

	if err = cmdStatus([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("cmdStatus failed: %v", err)
	}
	if err = cmdResetSetup([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("cmdResetSetup failed: %v", err)
	}
	if err = cmdSetupToken([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("cmdSetupToken failed: %v", err)
	}
	if err = cmdTakeover7080([]string{"--config", cfgPath}); err != nil {
		t.Fatalf("cmdTakeover7080 failed (no legacy conf should succeed): %v", err)
	}
}
