package discover

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/config"
)

const (
	defaultDockerSock       = "/run/docker.sock"
	defaultPodmanSock       = "/run/podman/podman.sock"
	containerRequestTimeout = 2 * time.Second
	maxContainerBodyBytes   = 2 << 20
	maxContainerNameLen     = 128
	maxContainerImageLen    = 256
	maxComposeProjectLen    = 128
	maxContainerIDLen       = 12
	maxHintProfileLen       = 32

	containerSecurityNoticeZH = "安全提示：直接连接原始 Docker/Podman socket 在内核层等价授予容器引擎管理权限。litehttpd-admin 默认关闭该功能（需在 admin.json 中显式开启），开启后仅在应用层发起只读 GET /containers/json 请求，不读取 Env 或 Mounts，但这不能替代受限只读 socket 代理。"
	containerSecurityNoticeEN = "Security notice: connecting directly to a raw Docker/Podman socket grants daemon-level management capabilities at the OS level. This feature is disabled by default (opt-in via admin.json). When enabled, litehttpd-admin restricts itself to read-only GET /containers/json at the application layer without reading Env or Mounts, which does not replace a restricted read-only socket proxy."
	containerDropInSnippet    = "# Opt in via /etc/litehttpd/admin.json:\n#   \"container_discovery\": true,\n#   \"docker_sock\": \"/run/docker.sock\"\n#\n# Optional systemd drop-in (/etc/systemd/system/litehttpd-admin.service.d/container-discovery.conf):\n# [Service]\n# SupplementaryGroups=docker\n# (Warning: membership in the docker group grants root-equivalent access to the host.)"
)

var profileSlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// ContainerConfig controls opt-in container runtime socket inspection.
type ContainerConfig struct {
	Enabled    bool   `json:"enabled"`
	DockerSock string `json:"docker_sock,omitempty"`
	PodmanSock string `json:"podman_sock,omitempty"`
}

// RuntimeStatus reports the connection outcome for a single container runtime socket.
type RuntimeStatus struct {
	Runtime    string `json:"runtime"`
	SocketPath string `json:"socket_path"`
	Available  bool   `json:"available"`
	Count      int    `json:"count"`
	Error      string `json:"error,omitempty"`
}

// ContainerPort describes a host-published port mapping exposed by a container.
type ContainerPort struct {
	HostIP      string `json:"host_ip,omitempty"`
	PublicPort  int    `json:"public_port"`
	PrivatePort int    `json:"private_port"`
	Protocol    string `json:"protocol"`
}

// DiscoveredContainer holds sanitized read-only metadata for a container.
type DiscoveredContainer struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Image          string          `json:"image"`
	Runtime        string          `json:"runtime"`
	State          string          `json:"state"`
	ComposeProject string          `json:"compose_project,omitempty"`
	Ports          []ContainerPort `json:"ports,omitempty"`
	HintDomain     string          `json:"hint_domain,omitempty"`
	HintProfile    string          `json:"hint_profile,omitempty"`
}

// ContainerMatch links a listening host port to a candidate container mapping.
type ContainerMatch struct {
	ContainerID    string `json:"container_id"`
	ContainerName  string `json:"container_name"`
	Image          string `json:"image"`
	Runtime        string `json:"runtime"`
	ComposeProject string `json:"compose_project,omitempty"`
	PrivatePort    int    `json:"private_port"`
	Confidence     string `json:"confidence"` // "exact" | "wildcard_bind"
	HintDomain     string `json:"hint_domain,omitempty"`
	HintProfile    string `json:"hint_profile,omitempty"`
}

// ContainerDiscoveryResult aggregates runtime status, discovered containers, and
// explicit security disclosure text.
type ContainerDiscoveryResult struct {
	Enabled          bool                  `json:"enabled"`
	Runtimes         []RuntimeStatus       `json:"runtimes"`
	Containers       []DiscoveredContainer `json:"containers"`
	SecurityNoticeZH string                `json:"security_notice_zh"`
	SecurityNoticeEN string                `json:"security_notice_en"`
	DropInSnippet    string                `json:"drop_in_snippet"`
}

type rawContainer struct {
	ID     string             `json:"Id"`
	Names  []string           `json:"Names"`
	Image  string             `json:"Image"`
	State  string             `json:"State"`
	Labels map[string]string  `json:"Labels"`
	Ports  []rawContainerPort `json:"Ports"`
}

type rawContainerPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

// DiscoverContainers performs opt-in, read-only GET /containers/json queries
// against trusted local Docker/Podman Unix sockets. When cfg.Enabled is false,
// no socket path is inspected or opened.
func DiscoverContainers(ctx context.Context, cfg ContainerConfig) ContainerDiscoveryResult {
	res := ContainerDiscoveryResult{
		Enabled:          cfg.Enabled,
		Runtimes:         []RuntimeStatus{},
		Containers:       []DiscoveredContainer{},
		SecurityNoticeZH: containerSecurityNoticeZH,
		SecurityNoticeEN: containerSecurityNoticeEN,
		DropInSnippet:    containerDropInSnippet,
	}
	if !cfg.Enabled {
		return res
	}

	targets := []struct {
		runtime string
		sock    string
	}{
		{runtime: "docker", sock: pickSocketPath(cfg.DockerSock, defaultDockerSock)},
		{runtime: "podman", sock: pickSocketPath(cfg.PodmanSock, defaultPodmanSock)},
	}

	for _, t := range targets {
		st := RuntimeStatus{Runtime: t.runtime, SocketPath: t.sock}
		list, err := queryRuntimeContainers(ctx, t.runtime, t.sock)
		if err != nil {
			st.Error = err.Error()
		} else {
			st.Available = true
			st.Count = len(list)
			res.Containers = append(res.Containers, list...)
		}
		res.Runtimes = append(res.Runtimes, st)
	}
	return res
}

func pickSocketPath(configured, fallback string) string {
	if s := strings.TrimSpace(configured); s != "" {
		return s
	}
	return fallback
}

func validateTrustedSocketPath(rawPath string) (string, error) {
	if rawPath == "" {
		return "", errors.New("socket path is empty")
	}
	if !filepath.IsAbs(rawPath) {
		return "", fmt.Errorf("socket path must be absolute: %q", rawPath)
	}
	for _, r := range rawPath {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("socket path must not contain control characters")
		}
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("socket path must not contain '..': %q", rawPath)
		}
	}
	clean := filepath.Clean(rawPath)
	resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(clean))
	if err != nil {
		return "", err
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return "", err
	}
	if !dirInfo.IsDir() {
		return "", fmt.Errorf("socket parent %q is not a directory", resolvedDir)
	}
	if dirInfo.Mode().Perm()&0o002 != 0 {
		return "", fmt.Errorf("socket parent directory %q is world-writable", resolvedDir)
	}
	resolvedSock := filepath.Join(resolvedDir, filepath.Base(clean))
	sockInfo, err := os.Lstat(resolvedSock)
	if err != nil {
		return "", err
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("path %q is not a unix domain socket", resolvedSock)
	}
	ownerUID, err := socketOwnerUID(sockInfo)
	if err != nil {
		return "", err
	}
	selfUID, err := currentEffectiveUID()
	if err != nil {
		return "", err
	}
	if ownerUID != 0 && ownerUID != selfUID {
		return "", fmt.Errorf("socket %q owner UID %d is not root or current UID %d", resolvedSock, ownerUID, selfUID)
	}
	return resolvedSock, nil
}

func currentEffectiveUID() (uint32, error) {
	euid := os.Geteuid()
	if euid < 0 || int64(euid) > math.MaxUint32 {
		return 0, fmt.Errorf("unexpected effective UID %d", euid)
	}
	return uint32(euid), nil
}

func queryRuntimeContainers(ctx context.Context, runtime, sockPath string) ([]DiscoveredContainer, error) {
	resolved, err := validateTrustedSocketPath(sockPath)
	if err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, containerRequestTimeout)
	defer cancel()

	selfUID, err := currentEffectiveUID()
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: containerRequestTimeout}
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			conn, derr := dialer.DialContext(dctx, "unix", resolved)
			if derr != nil {
				return nil, derr
			}
			uc, ok := conn.(*net.UnixConn)
			if !ok {
				_ = conn.Close() //nolint:errcheck // best-effort close of unexpected non-unix conn
				return nil, errors.New("unexpected non-unix connection")
			}
			if _, perr := verifyUnixPeerUID(uc, 0, selfUID); perr != nil {
				_ = uc.Close() //nolint:errcheck // best-effort close of untrusted peer
				return nil, perr
			}
			return uc, nil
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   containerRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://unix/containers/json", http.NoBody)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // best-effort close after bounded read

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("unexpected redirect HTTP %d refused", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("container runtime returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxContainerBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxContainerBodyBytes {
		return nil, errors.New("container response exceeded 2 MiB limit")
	}

	var rawList []rawContainer
	if err := json.Unmarshal(body, &rawList); err != nil {
		return nil, fmt.Errorf("decode containers json: %w", err)
	}
	out := make([]DiscoveredContainer, 0, len(rawList))
	for _, rc := range rawList {
		out = append(out, normalizeContainer(runtime, rc))
	}
	return out, nil
}

func normalizeContainer(runtime string, rc rawContainer) DiscoveredContainer {
	id := sanitizeBounded(rc.ID, maxContainerIDLen)
	name := ""
	if len(rc.Names) > 0 {
		cleaned := strings.TrimPrefix(sanitizeBounded(rc.Names[0], 0), "/")
		name = sanitizeBounded(cleaned, maxContainerNameLen)
	}
	c := DiscoveredContainer{
		ID:             id,
		Name:           name,
		Image:          sanitizeBounded(rc.Image, maxContainerImageLen),
		Runtime:        runtime,
		State:          sanitizeBounded(rc.State, 32),
		ComposeProject: sanitizeBounded(rc.Labels["com.docker.compose.project"], maxComposeProjectLen),
		HintDomain:     sanitizeDomainHint(rc.Labels["litehttpd.domain"]),
		HintProfile:    sanitizeProfileHint(rc.Labels["litehttpd.profile"]),
	}
	for _, p := range rc.Ports {
		if p.PublicPort < 1 || p.PublicPort > 65535 || p.PrivatePort < 1 || p.PrivatePort > 65535 {
			continue
		}
		proto := strings.ToLower(sanitizeBounded(p.Type, 16))
		if proto == "" {
			proto = "tcp"
		}
		c.Ports = append(c.Ports, ContainerPort{
			HostIP:      sanitizeBounded(p.IP, 64),
			PublicPort:  p.PublicPort,
			PrivatePort: p.PrivatePort,
			Protocol:    proto,
		})
	}
	return c
}

func sanitizeBounded(raw string, maxRunes int) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	if maxRunes > 0 && len([]rune(s)) > maxRunes {
		runes := []rune(s)
		return string(runes[:maxRunes])
	}
	return s
}

func sanitizeDomainHint(raw string) string {
	clean := strings.ToLower(sanitizeBounded(raw, 253))
	if clean == "" {
		return ""
	}
	if err := config.ValidateWildcardOrDomain(clean); err != nil {
		return ""
	}
	return clean
}

func sanitizeProfileHint(raw string) string {
	clean := strings.ToLower(sanitizeBounded(raw, maxHintProfileLen))
	if clean == "" || !profileSlugRE.MatchString(clean) {
		return ""
	}
	return clean
}

// MergeContainersIntoPorts correlates discovered container TCP port mappings
// against host listening ports by (hostIP/family, publicPort), keeping all
// candidate matches per port with confidence "exact" or "wildcard_bind".
func MergeContainersIntoPorts(ports []DiscoveredPort, containers []DiscoveredContainer) []DiscoveredPort {
	for i := range ports {
		ports[i].ContainerMatches = matchContainersForPort(ports[i], containers)
	}
	return ports
}

func matchContainersForPort(port DiscoveredPort, containers []DiscoveredContainer) []ContainerMatch {
	type matchKey struct {
		containerID string
		privatePort int
	}
	idxByKey := make(map[matchKey]int)
	var matches []ContainerMatch

	for _, c := range containers {
		for _, cp := range c.Ports {
			if cp.PublicPort != port.Port {
				continue
			}
			if cp.Protocol != "" && !strings.EqualFold(cp.Protocol, "tcp") {
				continue
			}
			conf, ok := matchHostIPConfidence(port.Addrs, cp.HostIP)
			if !ok {
				continue
			}
			mk := matchKey{containerID: c.ID, privatePort: cp.PrivatePort}
			if idx, exists := idxByKey[mk]; exists {
				if conf == "exact" && matches[idx].Confidence != "exact" {
					matches[idx].Confidence = "exact"
				}
				continue
			}
			idxByKey[mk] = len(matches)
			matches = append(matches, ContainerMatch{
				ContainerID:    c.ID,
				ContainerName:  c.Name,
				Image:          c.Image,
				Runtime:        c.Runtime,
				ComposeProject: c.ComposeProject,
				PrivatePort:    cp.PrivatePort,
				Confidence:     conf,
				HintDomain:     c.HintDomain,
				HintProfile:    c.HintProfile,
			})
		}
	}
	return matches
}

func matchHostIPConfidence(portAddrs []string, containerIPRaw string) (confidence string, ok bool) {
	cIP, cWild, cValid := parseBindIP(containerIPRaw)
	if !cValid {
		return "", false
	}
	matchedWild := false
	for _, rawAddr := range portAddrs {
		pIP, pWild, pValid := parseBindIP(rawAddr)
		if !pValid {
			continue
		}
		if !cWild && !pWild && cIP == pIP {
			return "exact", true
		}
		if cWild || pWild {
			if wildcardCompatible(cIP, cWild, pIP, pWild) {
				matchedWild = true
			}
		}
	}
	if matchedWild {
		return "wildcard_bind", true
	}
	return "", false
}

func parseBindIP(raw string) (addr netip.Addr, wildcard, valid bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, true, true
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false, false
	}
	ip = ip.Unmap()
	return ip, ip.IsUnspecified(), true
}

func wildcardCompatible(cIP netip.Addr, cWild bool, pIP netip.Addr, pWild bool) bool {
	// Empty host IP or IPv6 wildcard "::" can match either IPv4 or IPv6 listeners.
	if cWild && (!cIP.IsValid() || cIP.Is6()) {
		return true
	}
	if pWild && (!pIP.IsValid() || pIP.Is6()) {
		return true
	}
	// IPv4 wildcard "0.0.0.0" matches IPv4 addresses only (or another wildcard).
	if cWild && cIP.Is4() {
		return pIP.Is4()
	}
	if pWild && pIP.Is4() {
		return cIP.Is4()
	}
	return false
}
