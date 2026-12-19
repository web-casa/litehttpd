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
