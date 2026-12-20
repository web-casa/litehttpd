package discover

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseCgroupSystemdUnits(t *testing.T) {
	tests := []struct {
		name           string
		content        string
		wantPrimary    string
		wantCandidates []string
	}{
		{
			name:           "cgroup_v2_system_service",
			content:        "0::/system.slice/ollama.service\n",
			wantPrimary:    "ollama.service",
			wantCandidates: []string{"ollama.service"},
		},
		{
			name:           "cgroup_v2_user_nested_service_picks_innermost",
			content:        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/myapp.service\n",
			wantPrimary:    "myapp.service",
			wantCandidates: []string{"myapp.service", "user@1000.service"},
		},
		{
			name:           "cgroup_v1_name_systemd",
			content:        "12:memory:/system.slice/ignored.service\n1:name=systemd:/system.slice/nginx.service\n",
			wantPrimary:    "nginx.service",
			wantCandidates: []string{"nginx.service"},
		},
		{
			name:           "systemd_hex_unescape",
			content:        `0::/system.slice/my\x2dapp\x20api.service` + "\n",
			wantPrimary:    "my-app api.service",
			wantCandidates: []string{"my-app api.service"},
		},
		{
			name:           "scope_skips_generic_init_scope",
			content:        "0::/init.scope\n",
			wantPrimary:    "init.scope",
			wantCandidates: []string{"init.scope"},
		},
		{
			name:           "non_generic_scope_preferred_over_session_scope",
			content:        "0::/user.slice/user-1000.slice/session-12.scope/docker-abc123.scope\n",
			wantPrimary:    "docker-abc123.scope",
			wantCandidates: []string{"docker-abc123.scope", "session-12.scope"},
		},
		{
			name:           "unescaped_control_char_rejected",
			content:        `0::/system.slice/bad\x0aname.service` + "\n",
			wantPrimary:    "",
			wantCandidates: nil,
		},
		{
			name:           "unescaped_slash_rejected",
			content:        `0::/system.slice/bad\x2fname.service` + "\n",
			wantPrimary:    "",
			wantCandidates: nil,
		},
		{
			name:           "empty_or_root_cgroup",
			content:        "0::/\n",
			wantPrimary:    "",
			wantCandidates: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPrimary, gotCands := parseCgroupSystemdUnits(tc.content)
			if gotPrimary != tc.wantPrimary {
				t.Fatalf("primary = %q, want %q (candidates=%v)", gotPrimary, tc.wantPrimary, gotCands)
			}
			if !reflect.DeepEqual(gotCands, tc.wantCandidates) {
				t.Fatalf("candidates = %v, want %v", gotCands, tc.wantCandidates)
			}
		})
	}
}

func TestParseProcStatStartTime(t *testing.T) {
	// comm intentionally contains spaces and closing parens.
	stat := "42 (my (app) proc) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654 12345 10\n"
	st, ok := parseProcStatStartTime(stat)
	if !ok || st != 987654 {
		t.Fatalf("got (%d, %v), want (987654, true)", st, ok)
	}
	if _, ok := parseProcStatStartTime("bad stat"); ok {
		t.Fatal("expected invalid stat to return false")
	}
}

func TestReadSystemdUnitsFromMockProc(t *testing.T) {
	tmp := t.TempDir()
	pidDir := filepath.Join(tmp, "42")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := "42 (myapp) S 1 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 0 0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	cg := "0::/system.slice/my\\x2dsvc.service\n"
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte(cg), 0o644); err != nil {
		t.Fatal(err)
	}

	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // test cleanup

	primary, cands := readSystemdUnits(root, "42")
	if primary != "my-svc.service" || len(cands) != 1 {
		t.Fatalf("got primary=%q cands=%v", primary, cands)
	}

	// Missing cgroup degrades gracefully.
	p2, c2 := readSystemdUnits(root, "999")
	if p2 != "" || len(c2) != 0 {
		t.Fatalf("expected empty result for missing pid, got %q %v", p2, c2)
	}
}
