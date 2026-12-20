package firewalld

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirewalldProtocolRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "firewalld.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, rerr := r.ReadString('\n')
					if rerr != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case cmd == "sa":
						_, _ = io.WriteString(c, "{\"backend\":\"nftables\",\"uptime_secs\":12,\"active_count\":1,\"active_cidr_count\":0,\"totals\":{\"bot-challenge\":0,\"brute-force\":0,\"manual\":1,\"rate-limit\":0}}\n")
					case cmd == "sj":
						_, _ = io.WriteString(c, "{\"backend\":\"nftables\",\"uptime_secs\":12,\"active_count\":1,\"active_cidr_count\":0,\"totals\":{\"bot-challenge\":0,\"brute-force\":0,\"manual\":1,\"rate-limit\":0},\"entries\":[{\"ip\":\"203.0.113.9\",\"source\":\"manual\",\"blocked_at\":1700000000,\"ttl\":300,\"remaining_secs\":250}]}\n")
					case strings.HasPrefix(cmd, "b,203.0.113.10,300,manual"):
						_, _ = io.WriteString(c, "ok b 203.0.113.10\n")
					case strings.HasPrefix(cmd, "b,127.0.0.1"):
						_, _ = io.WriteString(c, "err b 127.0.0.1: protected IP address\n")
					case cmd == "u,203.0.113.10":
						_, _ = io.WriteString(c, "ok u 203.0.113.10\n")
					case cmd == "f,source:manual":
						_, _ = io.WriteString(c, "ok f removed=1 failed=0\n")
					case cmd == "q":
						_, _ = io.WriteString(c, "ok q\n")
						return
					default:
						_, _ = io.WriteString(c, "err unknown\n")
					}
				}
			}(conn)
		}
	}()

	c := NewClient(sock)
	ctx := context.Background()

	agg, err := c.Aggregate(ctx)
	if err != nil || agg.ActiveCount != 1 || agg.Backend != "nftables" {
		t.Fatalf("Aggregate unexpected: %+v %v", agg, err)
	}
	st, err := c.Status(ctx)
	if err != nil || len(st.Entries) != 1 || st.Entries[0].IP != "203.0.113.9" {
		t.Fatalf("Status unexpected: %+v %v", st, err)
	}
	if ip, err := c.Ban(ctx, "203.0.113.10", 300, "manual"); err != nil || ip != "203.0.113.10" {
		t.Fatalf("Ban failed: %q %v", ip, err)
	}
	if _, err := c.Ban(ctx, "127.0.0.1", 60, "manual"); !errors.Is(err, ErrRemote) {
		t.Fatalf("expected ErrRemote for protected IP, got %v", err)
	}
	if _, err := c.Ban(ctx, "203.0.113.1,evil", 60, "manual"); !errors.Is(err, ErrBadArgument) {
		t.Fatalf("expected ErrBadArgument for comma injection, got %v", err)
	}
	if ip, err := c.Unban(ctx, "203.0.113.10"); err != nil || ip != "203.0.113.10" {
		t.Fatalf("Unban failed: %q %v", ip, err)
	}
	if msg, err := c.Flush(ctx, "source:manual"); err != nil || msg != "removed=1 failed=0" {
		t.Fatalf("Flush failed: %q %v", msg, err)
	}
}

func TestFirewalldWhitelistRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "firewalld-wl.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, rerr := r.ReadString('\n')
					if rerr != nil {
						return
					}
					cmd := strings.TrimRight(line, "\r\n")
					switch cmd {
					case "wlj":
						_, _ = io.WriteString(c, "{\"entries\":[{\"target\":\"127.0.0.0/8\",\"origin\":\"builtin\",\"added_at\":0,\"note\":\"\"},{\"target\":\"203.0.113.5\",\"origin\":\"dynamic\",\"added_at\":1700000000,\"note\":\"office\"}],\"dynamic_count\":1,\"static_count\":1}\n")
					case "wa,203.0.113.5":
						_, _ = io.WriteString(c, "ok wa 203.0.113.5 unbanned=0\n")
					case "wa,203.0.113.5,office":
						_, _ = io.WriteString(c, "ok wa 203.0.113.5 unbanned=0\n")
					case "wa,203.0.113.5,force,":
						_, _ = io.WriteString(c, "ok wa 203.0.113.5 unbanned=0\n")
					case "wa,203.0.113.5,,force":
						_, _ = io.WriteString(c, "ok wa 203.0.113.5 unbanned=1\n")
					case "wa,203.0.113.5,office,force":
						_, _ = io.WriteString(c, "ok wa 203.0.113.5 unbanned=1\n")
					case "wa,203.0.113.9,conflict":
						_, _ = io.WriteString(c, "err parent_ban_conflict 203.0.113.0/24\n")
					case "wd,203.0.113.5":
						_, _ = io.WriteString(c, "ok wd 203.0.113.5\n")
					case "wd,127.0.0.1":
						_, _ = io.WriteString(c, "err protected\n")
					case "wd,192.0.2.99":
						_, _ = io.WriteString(c, "err not_found\n")
					case "q":
						_, _ = io.WriteString(c, "ok q\n")
						return
					default:
						_, _ = io.WriteString(c, "err unknown: "+cmd+"\n")
					}
				}
			}(conn)
		}
	}()

	c := NewClient(sock)
	ctx := context.Background()

	wl, err := c.WhitelistList(ctx)
	if err != nil || wl.DynamicCount != 1 || wl.StaticCount != 1 || len(wl.Entries) != 2 {
		t.Fatalf("WhitelistList unexpected: %+v %v", wl, err)
	}
	if wl.Entries[1].Target != "203.0.113.5" || wl.Entries[1].Origin != "dynamic" || wl.Entries[1].Note != "office" {
		t.Fatalf("unexpected dynamic entry: %+v", wl.Entries[1])
	}

	if res, err := c.WhitelistAdd(ctx, "203.0.113.5", "", false); err != nil || res != "203.0.113.5 unbanned=0" {
		t.Fatalf("WhitelistAdd plain failed: %q %v", res, err)
	}
	if res, err := c.WhitelistAdd(ctx, "203.0.113.5", "office", false); err != nil || res != "203.0.113.5 unbanned=0" {
		t.Fatalf("WhitelistAdd note failed: %q %v", res, err)
	}
	if res, err := c.WhitelistAdd(ctx, "203.0.113.5", "force", false); err != nil || res != "203.0.113.5 unbanned=0" {
		t.Fatalf("WhitelistAdd literal force note failed: %q %v", res, err)
	}
	if res, err := c.WhitelistAdd(ctx, "203.0.113.5", "", true); err != nil || res != "203.0.113.5 unbanned=1" {
		t.Fatalf("WhitelistAdd force failed: %q %v", res, err)
	}
	if res, err := c.WhitelistAdd(ctx, "203.0.113.5", "office", true); err != nil || res != "203.0.113.5 unbanned=1" {
		t.Fatalf("WhitelistAdd note+force failed: %q %v", res, err)
	}
	if _, err := c.WhitelistAdd(ctx, "203.0.113.9", "conflict", false); !errors.Is(err, ErrRemote) || !strings.Contains(err.Error(), "parent_ban_conflict 203.0.113.0/24") {
		t.Fatalf("expected parent_ban_conflict ErrRemote, got %v", err)
	}

	// Input injection & bounds rejections
	for _, bad := range []struct {
		target string
		note   string
	}{
		{"203.0.113.5,evil", "ok"},
		{"203.0.113.5\nwa,1.2.3.4", "ok"},
		{"203.0.113.5", "bad,note"},
		{"203.0.113.5", "bad\nnote"},
		{"203.0.113.5", "bad\tnote"},
		{"203.0.113.5", "bad\x00note"},
		{"203.0.113.5", strings.Repeat("a", MaxWhitelistNoteBytes+1)},
	} {
		if _, err := c.WhitelistAdd(ctx, bad.target, bad.note, false); !errors.Is(err, ErrBadArgument) {
			t.Fatalf("expected ErrBadArgument for target=%q note=%q, got %v", bad.target, bad.note, err)
		}
	}

	if res, err := c.WhitelistDelete(ctx, "203.0.113.5"); err != nil || res != "203.0.113.5" {
		t.Fatalf("WhitelistDelete failed: %q %v", res, err)
	}
	if _, err := c.WhitelistDelete(ctx, "127.0.0.1"); !errors.Is(err, ErrRemote) || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("expected protected ErrRemote, got %v", err)
	}
	if _, err := c.WhitelistDelete(ctx, "192.0.2.99"); !errors.Is(err, ErrRemote) || !strings.Contains(err.Error(), "not_found") {
		t.Fatalf("expected not_found ErrRemote, got %v", err)
	}
	if _, err := c.WhitelistDelete(ctx, "203.0.113.5,evil"); !errors.Is(err, ErrBadArgument) {
		t.Fatalf("expected ErrBadArgument for comma injection on delete, got %v", err)
	}
}
