package bundle

import (
	"strings"
	"testing"
)

func FuzzBundleParseStrict(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"schema_version":1,"panel_version":"2.13.0","sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`),
		[]byte(`{"schema_version":1,"sites":[{"name":"app","domains":["app.example.com"],"template":"static","enabled":true,"routes":[{"id":"r1","match_type":"prefix","path":"/assets/","action":"static","target":"dist"}]}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`),
		[]byte(`{"schema_version":1,"sites":[{"name":"evil","domains":["evil.example.com"],"template":"static","enabled":true,"routes":[{"id":"r1","match_type":"prefix","path":"/","action":"static","target":"/etc"}]}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`),
		[]byte(`{"schema_version":1,"sites":[{"name":"heredoc","domains":["h.example.com"],"template":"static","enabled":true,"routes":[{"id":"r1","match_type":"prefix","path":"/<<<END","action":"deny"}]}],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}`),
		[]byte(`{"schema_version":1,"unknown_field":true}`),
		[]byte(`{"schema_version":1,"sites":[],"access_lists":[],"defense_policies":[],"alert_rules":[],"placeholders":{}}{}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := ParseStrict(raw)
		if err != nil {
			return
		}
		if b.SchemaVersion != SchemaVersion {
			t.Fatalf("accepted unexpected schema_version %d", b.SchemaVersion)
		}
		for _, s := range b.Sites {
			if strings.Contains(s.WebSocketPath, "<<<") {
				t.Fatalf("accepted heredoc opener in websocket_path: %q", s.WebSocketPath)
			}
			for _, rt := range s.Routes {
				if strings.Contains(rt.Path, "<<<") || strings.Contains(rt.Target, "<<<") {
					t.Fatalf("accepted heredoc opener in route: %+v", rt)
				}
				if rt.Action == "static" || rt.Action == "spa" {
					if err := ValidateStaticSubpath(rt.Target); err != nil {
						t.Fatalf("accepted unsafe static/spa target %q: %v", rt.Target, err)
					}
				}
			}
		}
	})
}
