package discover

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func startMockContainerSocket(t *testing.T, handler http.Handler) (sockPath string, closeFn func()) {
	t.Helper()
	// Use /tmp-backed TempDir with restricted permissions (0700, not world-writable).
	dir, err := os.MkdirTemp("", "lht-cnt-*")
	if err != nil {
		t.Fatalf("mkdir temp: %v", err)
	}
	if cerr := os.Chmod(dir, 0o700); cerr != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("chmod temp: %v", cerr)
	}
	sockPath = filepath.Join(dir, "runtime.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	return sockPath, func() {
		_ = srv.Close()
		<-done
		_ = os.RemoveAll(dir)
	}
}

func TestDiscoverContainersDisabledNeverOpensSocket(t *testing.T) {
	res := DiscoverContainers(context.Background(), ContainerConfig{
		Enabled:    false,
		DockerSock: "/nonexistent/docker.sock",
		PodmanSock: "/nonexistent/podman.sock",
	})
	if res.Enabled || len(res.Runtimes) != 0 || len(res.Containers) != 0 {
		t.Fatalf("expected disabled empty result, got %+v", res)
	}
	if !strings.Contains(res.SecurityNoticeEN, "GET /containers/json") || !strings.Contains(res.SecurityNoticeZH, "GET /containers/json") {
		t.Fatalf("expected honest threat notice even when disabled")
	}
	if res.DropInSnippet == "" {
		t.Fatalf("expected non-empty drop-in snippet")
	}
}

func TestDiscoverContainersMockDockerAndPodman(t *testing.T) {
	var seenPaths []string
	dockerSock, stopDocker := startMockContainerSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"Id":    "abcdef1234567890fedcba",
				"Names": []string{"/web\x00\x1b" + strings.Repeat("x", 200)},
				"Image": "nginx:1.27\r\n",
				"State": "running",
				"Labels": map[string]string{
					"com.docker.compose.project": "my\tstack",
					"litehttpd.domain":           "*.app.example.com",
					"litehttpd.profile":          "SPA-Edge_1",
				},
				"Ports": []map[string]any{
					{"IP": "127.0.0.1", "PublicPort": 8080, "PrivatePort": 80, "Type": "tcp"},
					{"IP": "0.0.0.0", "PublicPort": 53, "PrivatePort": 53, "Type": "udp"},
					{"PrivatePort": 9000, "Type": "tcp"}, // unpublished port ignored
				},
			},
			{
				"Id":    "1122334455667788",
				"Names": []string{"/badlabels"},
				"Image": "busybox",
				"State": "running",
				"Labels": map[string]string{
					"litehttpd.domain":  "not a domain; rm -rf /",
					"litehttpd.profile": "../evil!",
				},
				"Ports": []map[string]any{
					{"IP": "", "PublicPort": 3000, "PrivatePort": 3000, "Type": "tcp"},
				},
			},
		})
	}))
	defer stopDocker()

	// Create symlinked parent directory to mimic /var/run -> /run.
	symBase := t.TempDir()
	symParent := filepath.Join(symBase, "var-run")
	if err := os.Symlink(filepath.Dir(dockerSock), symParent); err != nil {
		t.Fatal(err)
	}
	symDockerSock := filepath.Join(symParent, filepath.Base(dockerSock))

	podmanSock, stopPodman := startMockContainerSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPaths = append(seenPaths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"Id":    "podman9988776655",
				"Names": []string{"/api-pod"},
				"Image": "ghcr.io/org/api:latest",
				"State": "running",
				"Ports": []map[string]any{
					{"IP": "0.0.0.0", "PublicPort": 8080, "PrivatePort": 8080, "Type": "tcp"},
				},
			},
		})
	}))
	defer stopPodman()

	res := DiscoverContainers(context.Background(), ContainerConfig{
		Enabled:    true,
		DockerSock: symDockerSock,
		PodmanSock: podmanSock,
	})
	if !res.Enabled || len(res.Runtimes) != 2 {
		t.Fatalf("unexpected result header: %+v", res)
	}
	if !res.Runtimes[0].Available || res.Runtimes[0].Count != 2 || !res.Runtimes[1].Available || res.Runtimes[1].Count != 1 {
		t.Fatalf("unexpected runtime statuses: %+v", res.Runtimes)
	}
	for _, p := range seenPaths {
		if p != "GET /containers/json" {
			t.Fatalf("unexpected request sent to runtime socket: %q", p)
		}
	}

	c0 := res.Containers[0]
	if c0.ID != "abcdef123456" || len([]rune(c0.Name)) != maxContainerNameLen || strings.ContainsAny(c0.Name, "\x00\x1b") {
		t.Fatalf("sanitization failed for c0: id=%q nameLen=%d", c0.ID, len([]rune(c0.Name)))
	}
	if c0.Image != "nginx:1.27" || c0.ComposeProject != "mystack" {
		t.Fatalf("unexpected sanitized image/project: %+v", c0)
	}
	if c0.HintDomain != "*.app.example.com" || c0.HintProfile != "spa-edge_1" {
		t.Fatalf("unexpected hints: domain=%q profile=%q", c0.HintDomain, c0.HintProfile)
	}
	if len(c0.Ports) != 2 {
		t.Fatalf("expected 2 published ports (ignoring unpublished), got %+v", c0.Ports)
	}

	c1 := res.Containers[1]
	if c1.HintDomain != "" || c1.HintProfile != "" {
		t.Fatalf("expected invalid labels cleared, got domain=%q profile=%q", c1.HintDomain, c1.HintProfile)
	}

	// Verify exact vs wildcard matching with multiple candidates preserved.
	ports := []DiscoveredPort{
		{Port: 8080, Addrs: []string{"127.0.0.1"}},
		{Port: 3000, Addrs: []string{"127.0.0.1", "::1"}},
		{Port: 53, Addrs: []string{"0.0.0.0"}},
		{Port: 9999, Addrs: []string{"127.0.0.1"}},
	}
	merged := MergeContainersIntoPorts(ports, res.Containers)
	if len(merged[0].ContainerMatches) != 2 {
		t.Fatalf("expected 2 candidate matches on port 8080, got %+v", merged[0].ContainerMatches)
	}
	if merged[0].ContainerMatches[0].Confidence != "exact" || merged[0].ContainerMatches[1].Confidence != "wildcard_bind" {
		t.Fatalf("unexpected confidences on port 8080: %+v", merged[0].ContainerMatches)
	}
	if len(merged[1].ContainerMatches) != 1 || merged[1].ContainerMatches[0].Confidence != "wildcard_bind" {
		t.Fatalf("expected single deduped wildcard_bind match on port 3000, got %+v", merged[1].ContainerMatches)
	}
	if len(merged[2].ContainerMatches) != 0 {
		t.Fatalf("expected UDP container port not matched to TCP listener, got %+v", merged[2].ContainerMatches)
	}
	if len(merged[3].ContainerMatches) != 0 {
		t.Fatalf("expected no match on port 9999, got %+v", merged[3].ContainerMatches)
	}
}

func TestValidateTrustedSocketPathRejectsUnsafeTargets(t *testing.T) {
	// 1. World-writable parent directory.
	wwDir := t.TempDir()
	if err := os.Chmod(wwDir, 0o777); err != nil {
		t.Fatal(err)
	}
	wwSock := filepath.Join(wwDir, "d.sock")
	ln, err := net.Listen("unix", wwSock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }() //nolint:errcheck // test cleanup

	if _, verr := validateTrustedSocketPath(wwSock); verr == nil || !strings.Contains(verr.Error(), "world-writable") {
		t.Fatalf("expected world-writable rejection, got %v", verr)
	}

	// 2. Regular file (not a socket).
	safeDir := t.TempDir()
	if err := os.Chmod(safeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	regFile := filepath.Join(safeDir, "not-a-sock")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, verr := validateTrustedSocketPath(regFile); verr == nil || !strings.Contains(verr.Error(), "not a unix domain socket") {
		t.Fatalf("expected non-socket rejection, got %v", verr)
	}

	// 3. Relative path, traversal, control char.
	for _, bad := range []string{"", "docker.sock", "/run/../etc/passwd", "/run/bad\x00.sock"} {
		if _, verr := validateTrustedSocketPath(bad); verr == nil {
			t.Fatalf("expected rejection for %q", bad)
		}
	}
}

func TestQueryRuntimeContainersRedirectAndOversize(t *testing.T) {
	redirSock, stopRedir := startMockContainerSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9999/secret", http.StatusFound)
	}))
	defer stopRedir()

	if _, err := queryRuntimeContainers(context.Background(), "docker", redirSock); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}

	bigSock, stopBig := startMockContainerSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[`))
		chunk := make([]byte, 64*1024)
		for i := range chunk {
			chunk[i] = ' '
		}
		for i := 0; i < 40; i++ {
			_, _ = w.Write(chunk)
		}
		_, _ = w.Write([]byte(`]`))
	}))
	defer stopBig()

	if _, err := queryRuntimeContainers(context.Background(), "docker", bigSock); err == nil || !strings.Contains(err.Error(), "2 MiB") {
		t.Fatalf("expected oversize body rejection, got %v", err)
	}
}
