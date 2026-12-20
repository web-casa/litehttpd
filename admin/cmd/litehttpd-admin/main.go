// litehttpd-admin is the standalone, zero-PHP HTTPS/UDS control panel for LiteHTTPD.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	_ "time/tzdata"

	"github.com/web-casa/litehttpd/admin/internal/acme"
	"github.com/web-casa/litehttpd/admin/internal/auth"
	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/server"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
	"github.com/web-casa/litehttpd/admin/internal/webui"
)

// version is injected at build time via -ldflags "-X main.version=3.4.0".
var version = "3.4.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "serve":
		err = cmdServe(args)
	case "setup-token":
		err = cmdSetupToken(args)
	case "reset-setup":
		err = cmdResetSetup(args)
	case "reset-password":
		err = cmdResetPassword(args)
	case "reset-totp":
		err = cmdResetTOTP(args)
	case "takeover-7080":
		err = cmdTakeover7080(args)
	case "status":
		err = cmdStatus(args)
	case "proxy":
		err = cmdProxy(args, os.Stdout)
	case "sites":
		err = cmdSites(args, os.Stdout)
	case "doctor":
		err = cmdDoctor(args, os.Stdout)
	case "cert":
		err = cmdCert(args, os.Stdout)
	case "token":
		err = cmdToken(args, os.Stdout)
	case "config":
		err = cmdConfig(args, os.Stdout)
	case "php":
		err = cmdPHP(args, os.Stdout)
	case "openapi":
		err = cmdOpenAPI(args, os.Stdout)
	case "mcp":
		err = cmdMCP(args, os.Stdin, os.Stdout, os.Stderr)
	case "version", "-v", "--version":
		fmt.Printf("litehttpd-admin %s (%s, release_webui=%v)\n", version, runtime.Version(), webui.IsReleaseUI())
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		var exitErr exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintf(os.Stderr, "error: %s\n", exitErr.msg)
			}
			os.Exit(exitErr.code)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `litehttpd-admin %s

Usage:
  litehttpd-admin serve [--config /etc/litehttpd/admin.json]
  litehttpd-admin setup-token [--config ...]
  litehttpd-admin reset-setup [--config ...]
  litehttpd-admin reset-password [--config ...] [--user admin]
  litehttpd-admin reset-totp --user <username> [--config ...]
  litehttpd-admin takeover-7080 [--config ...] [--revert]
  litehttpd-admin status [--config ...]
  litehttpd-admin proxy add <domain> <target> [--config ...] [--profile ...] [--https auto|off] [--streaming] [--dry-run] [--json]
  litehttpd-admin proxy list [--config ...] [--json]
  litehttpd-admin proxy test <domain-or-target> [--config ...] [--sse] [--ws] [--json]
  litehttpd-admin sites list [--config ...] [--json]
  litehttpd-admin doctor [--config ...] [--json]
  litehttpd-admin cert issue <domain[,domain2]> [--config ...] [--challenge http-01|dns-01] [--dns-provider <id>] [--site <name>] [--force] [--json]
  litehttpd-admin cert audit [<domain>] [--config ...] [--site <name>] [--local-addr <host:port>] [--skip-public] [--probe-pqc] [--check-hsts] [--json]
  litehttpd-admin token create --name <name> --scopes <s1,s2> [--ttl 90d] [--config ...] [--json]
  litehttpd-admin token list [--config ...] [--json]
  litehttpd-admin token revoke <id> [--config ...]
  litehttpd-admin config export [--config ...] [--out <path>]
  litehttpd-admin config import --file <path> [--config ...] [--dry-run] [--credential-policy keep_existing|require_reenter|clear] [--overwrite <site1,site2>] [--json]
  litehttpd-admin php list [--config ...] [--json]
  litehttpd-admin openapi [--out <file>]
  litehttpd-admin mcp [--config ...] [--read-only=true] [--allow-write] [--uds <path> | --url <https> --token-file <path> | --direct]
  litehttpd-admin version
`, version)
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	srv, err := server.New(cfg, version)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := srv.Auth.EnsureSetupToken()
	if err == nil && !st.Consumed && st.Token != "" {
		fmt.Fprintf(os.Stderr, "Initial setup pending: open %s (TLS SHA-256: %s)\n",
			setupURL(cfg), srv.Certs.Fingerprint())
		fmt.Fprintf(os.Stderr, "Run 'sudo litehttpd-admin setup-token' to view the one-time setup token (expires %s).\n", st.ExpiresAt)
	}
	return srv.ListenAndServe(ctx)
}

func cmdSetupToken(args []string) error {
	fs := flag.NewFlagSet("setup-token", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	cm, err := acme.NewCertManager(cfg.TLSDir(), cfg.PanelDomain)
	if err != nil {
		return err
	}
	setup, err := authMgr.EnsureSetupToken()
	if err != nil {
		return err
	}
	if setup.Consumed {
		return errors.New("initial setup is already complete; use 'reset-setup' only to re-enable setup")
	}
	if setup.Locked {
		return errors.New("setup token is locked after failed attempts; run 'litehttpd-admin reset-setup'")
	}
	// Security: NEVER embed setup token in the URL!
	fmt.Printf("Setup URL:   %s\n", setupURL(cfg))
	fmt.Printf("Setup Token: %s\n", setup.Token)
	fmt.Printf("Expires At:  %s\n", setup.ExpiresAt)
	fmt.Printf("TLS SHA-256: %s\n", cm.Fingerprint())
	fmt.Printf("Note: Submit the token via the setup form (POST /api/v1/setup JSON body).\n")
	return nil
}

func cmdResetSetup(args []string) error {
	fs := flag.NewFlagSet("reset-setup", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	setup, err := authMgr.ResetSetup()
	if err != nil {
		return err
	}
	fmt.Printf("Generated fresh setup token.\n")
	fmt.Printf("Setup URL:   %s\n", setupURL(cfg))
	fmt.Printf("Setup Token: %s\n", setup.Token)
	fmt.Printf("Expires At:  %s\n", setup.ExpiresAt)
	return nil
}

func cmdResetPassword(args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	user := fs.String("user", "admin", "existing username whose password to reset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	pw, err := readPasswordNoEcho(fmt.Sprintf("Enter new password for %s (12-256 chars): ", *user))
	if err != nil {
		return err
	}
	if err := authMgr.SetPassword(*user, pw); err != nil {
		return err
	}
	fmt.Printf("Password updated for user %q (RBAC and MFA settings preserved) and existing sessions revoked.\n", *user)
	return nil
}

func cmdResetTOTP(args []string) error {
	fs := flag.NewFlagSet("reset-totp", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	user := fs.String("user", "", "username whose TOTP 2FA and recovery codes to reset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *user == "" {
		return errors.New("--user is required")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	authMgr, err := auth.NewManager(st, nil, cfg.SecretPathPrefix)
	if err != nil {
		return err
	}
	if err := authMgr.AdminResetTOTP(*user); err != nil {
		return err
	}
	fmt.Printf("TOTP 2FA and recovery codes reset for user %q; existing sessions revoked.\n", *user)
	return nil
}

func cmdTakeover7080(args []string) error {
	fs := flag.NewFlagSet("takeover-7080", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	revert := fs.Bool("revert", false, "restore legacy admin_config.conf backup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	st, err := store.New(cfg.StateDir)
	if err != nil {
		return err
	}
	runner := cli.NewRunner(cfg.OLSRoot)
	msg, err := olsconf.Takeover7080(context.Background(), st, runner, cfg.OLSRoot, *revert, !*revert)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to admin.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	sys := shm.NewProcCollector().Collect()
	m, shmErr := shm.ReadMetrics(cfg.MetricsSHMPath)
	fmt.Printf("litehttpd-admin %s (release_webui=%v)\n", version, webui.IsReleaseUI())
	fmt.Printf("OLS Running:    %v (master_pid=%d, workers=%d)\n", sys.OLSRunning, sys.OLSMasterPID, sys.OLSWorkers)
	fmt.Printf("Host Load:      %.2f %.2f %.2f  MemUsed: %.1f%%\n", sys.Load1, sys.Load5, sys.Load15, sys.MemUsedPercent)
	if shmErr != nil {
		fmt.Printf("SHM Metrics:    unavailable (%v)\n", shmErr)
	} else {
		fmt.Printf("SHM Metrics:    ok (gen=%d flags=0x%x cl9=%v policy_epoch=%d requests=%d)\n",
			m.Generation, m.FeatureFlags, m.HasCL9, m.PolicyEpoch, m.RequestsTotal)
	}
	return nil
}

func setupURL(cfg config.Config) string {
	host := cfg.PanelDomain
	if host == "" {
		host = "<host>"
	}
	port := "7080"
	if p := olsconf.ParsePort(cfg.ListenAddr); p > 0 {
		port = fmt.Sprintf("%d", p)
	}
	return fmt.Sprintf("https://%s:%s%s/setup", host, port, cfg.SecretPathPrefix)
}
