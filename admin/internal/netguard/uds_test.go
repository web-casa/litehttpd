package netguard

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestBlockedTransitionPrefixesAndMetadataHost(t *testing.T) {
	blocked := []string{
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::1",
		"2002:a9fe:a9fe::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
		"fd00:ec2::254",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if err := CheckIP(ip, PolicyPublicOnly); err == nil {
			t.Errorf("expected PolicyPublicOnly to block %s", raw)
		}
		if err := CheckIP(ip, PolicyUpstreamProbe); err == nil {
			t.Errorf("expected PolicyUpstreamProbe to block %s", raw)
		}
	}

	for _, host := range []string{
		"169.254.169.254",
		"169.254.169.253",
		"169.254.170.2",
		"169.254.0.1",
		"169.254.255.254",
		"100.100.100.200",
		"::ffff:100.100.100.200",
		"::ffff:169.254.0.5",
		"fd00:ec2::254",
		"[fd00:ec2::254]",
		"::ffff:169.254.169.254",
		"metadata.google.internal",
		"METADATA.GOOGLE.INTERNAL.",
		"metadata.goog",
		"metadata",
		"metadata.",
		"instance-data",
		"instance-data.ec2.internal",
		"INSTANCE-DATA.EC2.INTERNAL.",
		"2852039166",
		"0xa9fea9fe",
		"0X7F000001",
		"0251.0376.0251.0376",
		"169.254.43518",
		"127.1",
	} {
		if !IsCloudMetadataHost(host) {
			t.Errorf("expected IsCloudMetadataHost(%q) == true", host)
		}
	}
	for _, host := range []string{"127.0.0.1", "example.com", "10.0.0.5", "0x.example.com", "api-123.internal"} {
		if IsCloudMetadataHost(host) {
			t.Errorf("expected IsCloudMetadataHost(%q) == false", host)
		}
	}
}

func TestValidateUDSPathsAndSymlinks(t *testing.T) {
	for _, denied := range []string{
		"/run/litehttpd-admin.sock",
		"/var/run/litehttpd-admin/ctl.sock",
		"/run/litehttpd-firewalld.sock",
		"/run/docker.sock",
		"/var/run/docker.sock",
		"/run/systemd/private",
		"/run/dbus/system_bus_socket",
		"/usr/local/lsws/admin/cgid/cgid.sock",
		"/usr/local/lsws/conf/vhosts/evil.sock",
		"/usr/local/lsws/admin.sock",
		"/tmp/arbitrary.sock",
		"relative.sock",
		"/run/php/../litehttpd-admin.sock",
	} {
		if _, err := ValidateUDSPathConfig(denied, nil); !errors.Is(err, ErrUDSNotAllowed) {
			t.Errorf("expected ValidateUDSPathConfig(%q) to fail with ErrUDSNotAllowed, got %v", denied, err)
		}
	}

	for _, allowed := range []string{
		"/run/php/php8.3-fpm.sock",
		"/run/php-fpm/www.sock",
		"/var/run/php/app.sock",
		"/run/lsphp/site.sock",
		"/tmp/lshttpd/lsphp.sock",
		"/run/litehttpd-apps/app.sock",
		"/var/run/litehttpd-apps/app.sock",
		"/usr/local/lsws/fcgi-bin/app.sock",
		"/usr/local/lsws/apps/node.sock",
	} {
		if _, err := ValidateUDSPathConfig(allowed, nil); err != nil {
			t.Errorf("expected ValidateUDSPathConfig(%q) to succeed, got %v", allowed, err)
		}
	}

	// Real socket vs regular file vs escaping symlink.
	allowDir := t.TempDir()
	outsideDir := t.TempDir()
	sockPath := filepath.Join(allowDir, "ok.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	if resolved, verr := ValidateUDSTarget(sockPath, []string{allowDir}); verr != nil || resolved == "" {
		t.Fatalf("expected valid socket, got resolved=%q err=%v", resolved, verr)
	}

	regFile := filepath.Join(allowDir, "plain.txt")
	if werr := os.WriteFile(regFile, []byte("x"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	if _, verr := ValidateUDSTarget(regFile, []string{allowDir}); verr == nil {
		t.Fatal("expected regular file to fail os.ModeSocket check")
	}

	outsideSock := filepath.Join(outsideDir, "outside.sock")
	ln2, err := net.Listen("unix", outsideSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln2.Close() }()

	sym := filepath.Join(allowDir, "escape.sock")
	if serr := os.Symlink(outsideSock, sym); serr != nil {
		t.Fatal(serr)
	}
	if _, verr := ValidateUDSTarget(sym, []string{allowDir}); verr == nil {
		t.Fatal("expected symlink escaping allowed root to fail")
	}
}
