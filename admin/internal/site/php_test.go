package site

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/olsconf"
)

func writeFakeLSPHP(t *testing.T, olsRoot, relPath, version string, mode os.FileMode) string {
	t.Helper()
	full := filepath.Join(olsRoot, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"PHP " + version + " (litespeed) (built: Jan  1 2026 00:00:00)\"\n"
	if err := os.WriteFile(full, []byte(script), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
	return full
}

func TestDetectPHPVersionsAndSafetyChecks(t *testing.T) {
	mgr, cfg, _ := newTestManager(t, "httpdWorkers 2\n")
	ctx := context.Background()

	writeFakeLSPHP(t, cfg.OLSRoot, "lsphp83/bin/lsphp", "8.3.14", 0o755)
	// World-writable binary must be marked unsafe and never executed.
	writeFakeLSPHP(t, cfg.OLSRoot, "lsphp82/bin/lsphp", "8.2.26", 0o777)
	// Symlink binary must be marked unsafe and never executed.
	symTarget := filepath.Join(t.TempDir(), "evil-php")
	if err := os.WriteFile(symTarget, []byte("#!/bin/sh\necho PWNED\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(cfg.OLSRoot, "lsphp81", "bin", "lsphp")
	if err := os.MkdirAll(filepath.Dir(symPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, symPath); err != nil {
		t.Fatal(err)
	}

	inv, err := DetectPHPVersions(ctx, cfg.OLSRoot)
	if err != nil {
		t.Fatal(err)
	}
	byKey := make(map[string]PHPVersionInfo, len(inv.Versions))
	for _, v := range inv.Versions {
		byKey[v.Key] = v
	}
	if v := byKey["lsphp83"]; !v.Installed || !v.Safe || v.ExactVersion != "8.3.14" {
		t.Fatalf("expected safe lsphp83 8.3.14, got %+v", v)
	}
	if v := byKey["lsphp82"]; !v.Installed || v.Safe || !strings.Contains(v.UnsafeReason, "world-writable") {
		t.Fatalf("expected unsafe world-writable lsphp82, got %+v", v)
	}
	if v := byKey["lsphp81"]; !v.Installed || v.Safe || !strings.Contains(v.UnsafeReason, "symlink") {
		t.Fatalf("expected unsafe symlink lsphp81, got %+v", v)
	}
	if _, _, err := mgr.SetSitePHPVersion(ctx, "nonexistent", "lsphp83", ""); !errors.Is(err, ErrSiteNotFound) {
		t.Fatalf("expected ErrSiteNotFound, got %v", err)
	}
}

func TestUpsertGlobalPHPPoolAndTargetedSiteSwitchPreservesProxyExtProcessors(t *testing.T) {
	mgr, cfg, _ := newTestManager(t, "httpdWorkers 2\n")
	ctx := context.Background()

	writeFakeLSPHP(t, cfg.OLSRoot, "lsphp83/bin/lsphp", "8.3.14", 0o755)
	writeFakeLSPHP(t, cfg.OLSRoot, "lsphp84/bin/lsphp", "8.4.2", 0o755)

	// sun_path >= 104 bytes must be rejected.
	longSock := "/tmp/" + strings.Repeat("a", 104) + ".sock"
	if _, _, err := mgr.UpsertGlobalPHPPool(ctx, PHPPoolRequest{
		Name:       "pool_long",
		VersionKey: "lsphp83",
		SocketPath: longSock,
	}); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for sun_path >= 104, got %v", err)
	}

	// Create global pool with persistConn=true on 2-worker OLS -> must return LHT-OLS-001 warning + autoStart=1.
	pool, warns, err := mgr.UpsertGlobalPHPPool(ctx, PHPPoolRequest{
		Name:        "php83_shared",
		VersionKey:  "lsphp83",
		MaxConns:    20,
		Children:    10,
		PersistConn: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pool.AutoStart != "1" {
		t.Fatalf("expected autoStart=1, got %q", pool.AutoStart)
	}
	if len(warns) < 2 || !strings.Contains(warns[0], "LHT-OLS-001") {
		t.Fatalf("expected LHT-OLS-001 warnings for persistConn & maxConns mismatch, got %v", warns)
	}

	// Duplicate socket path on a second pool must fail with ErrConflict.
	if _, _, derr := mgr.UpsertGlobalPHPPool(ctx, PHPPoolRequest{
		Name:       "php84_dup",
		VersionKey: "lsphp84",
		SocketPath: pool.Address,
	}); !errors.Is(derr, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate socket path, got %v", derr)
	}

	// Create a proxy site with a proxy extprocessor and then switch PHP version.
	// Proxy extprocessor MUST remain 100% intact!
	proxySite, _, err := mgr.CreateQuickProxy(ctx, QuickProxyRequest{
		Name:   "hybrid",
		Domain: "hybrid.example.test",
		Target: "http://127.0.0.1:4000",
	})
	if err != nil {
		t.Fatal(err)
	}
	origGen := proxySite.Generation

	updated, _, err := mgr.SetSitePHPVersion(ctx, "hybrid", "lsphp84", "")
	if err != nil {
		t.Fatal(err)
	}
	if updated.PHPVersion != "lsphp84" || updated.Generation != origGen+1 {
		t.Fatalf("unexpected updated site metadata: %+v", updated)
	}
	vhBytes, err := os.ReadFile(updated.VHConfPath)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := olsconf.Parse(string(vhBytes))
	if err != nil {
		t.Fatal(err)
	}
	eps := doc.ListExtProcessors()
	hasProxy := false
	hasLSPHP := false
	for _, ep := range eps {
		if ep.Name == "proxy_hybrid" && ep.Type == "proxy" && ep.Address == "http://127.0.0.1:4000" {
			hasProxy = true
		}
		if ep.Name == "lsphp_hybrid" && ep.Type == "lsapi" && ep.AutoStart == "1" && strings.Contains(ep.Path, "lsphp84/bin/lsphp") {
			hasLSPHP = true
		}
	}
	if !hasProxy {
		t.Fatalf("proxy extprocessor was lost after SetSitePHPVersion:\n%s", string(vhBytes))
	}
	if !hasLSPHP {
		t.Fatalf("lsphp_hybrid extprocessor missing or invalid:\n%s", string(vhBytes))
	}
	shs := doc.ListScriptHandlers()
	if len(shs) != 1 || shs[0].Handler != "lsphp_hybrid" || shs[0].Suffix != "php" {
		t.Fatalf("unexpected script handlers: %+v", shs)
	}

	// Switch to custom global pool -> proxy extprocessor still preserved!
	updatedPool, poolWarns, err := mgr.SetSitePHPVersion(ctx, "hybrid", "", "php83_shared")
	if err != nil {
		t.Fatal(err)
	}
	if updatedPool.PHPVersion != "pool:php83_shared" || len(poolWarns) == 0 {
		t.Fatalf("unexpected custom pool result: site=%+v warns=%v", updatedPool, poolWarns)
	}
	vhBytes2, _ := os.ReadFile(updatedPool.VHConfPath)
	doc2, _ := olsconf.Parse(string(vhBytes2))
	stillHasProxy := false
	for _, ep := range doc2.ListExtProcessors() {
		if ep.Name == "proxy_hybrid" && ep.Type == "proxy" {
			stillHasProxy = true
		}
	}
	if !stillHasProxy {
		t.Fatalf("proxy extprocessor lost after switching to custom pool:\n%s", string(vhBytes2))
	}
	shs2 := doc2.ListScriptHandlers()
	if len(shs2) != 1 || shs2[0].Handler != "php83_shared" {
		t.Fatalf("expected scripthandler pointing to php83_shared, got %+v", shs2)
	}
}
