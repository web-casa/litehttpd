// Package discover enumerates local TCP listening sockets from /proc/net/tcp*
// and probes LiteHTTPD/OpenLiteSpeed engine capabilities using pure Go stdlib.
package discover

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxCmdlineLen = 256

var sensitiveFlagSubstrings = []string{
	"pass",
	"pwd",
	"secret",
	"token",
	"key",
	"auth",
	"cred",
}

var sensitiveEnvTokens = []string{
	"PASS",
	"PWD",
	"SECRET",
	"TOKEN",
	"KEY",
	"AUTH",
	"CRED",
	"AWS_",
}

var urlCredPattern = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]*@)`)

// ProcSocket is a single parsed listening entry from /proc/net/tcp or /proc/net/tcp6.
type ProcSocket struct {
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	IPv6  bool   `json:"ipv6"`
	Inode uint64 `json:"inode"`
	State string `json:"state"`
}

// DiscoveredPort describes a listening local TCP service with optional process
// metadata and LiteHTTPD reverse-proxy classification.
type DiscoveredPort struct {
	Port               int              `json:"port"`
	Addrs              []string         `json:"addrs"`
	PID                int              `json:"pid,omitempty"`
	Process            string           `json:"process,omitempty"`
	Cmdline            string           `json:"cmdline,omitempty"`
	Category           string           `json:"category"` // "app" | "ai" | "system" | "database"
	Label              string           `json:"label,omitempty"`
	PublishRecommended bool             `json:"publish_recommended"`
	NeedsAuthWarning   bool             `json:"needs_auth_warning"`
	PublishedSite      string           `json:"published_site,omitempty"`
	SystemdUnit        string           `json:"systemd_unit,omitempty"`
	SystemdCandidates  []string         `json:"systemd_candidates,omitempty"`
	ContainerMatches   []ContainerMatch `json:"container_matches,omitempty"`
}

type procInfo struct {
	pid               int
	comm              string
	cmdline           string
	systemdUnit       string
	systemdCandidates []string
}

// ParseProcNetTCP parses /proc/net/tcp or /proc/net/tcp6 and returns entries
// in TCP_LISTEN state ("0A").
func ParseProcNetTCP(r io.Reader, ipv6 bool) ([]ProcSocket, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 256*1024)
	var out []ProcSocket
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			first = false
			if strings.HasPrefix(line, "sl") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		state := strings.ToUpper(fields[3])
		if state != "0A" {
			continue
		}
		addr, port, ok := parseProcAddr(fields[1], ipv6)
		if !ok {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, ProcSocket{
			Addr:  addr,
			Port:  port,
			IPv6:  ipv6,
			Inode: inode,
			State: state,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan proc net tcp: %w", err)
	}
	return out, nil
}

func parseProcAddr(token string, ipv6 bool) (addr string, port int, ok bool) {
	ipHex, portHex, ok := strings.Cut(token, ":")
	if !ok {
		return "", 0, false
	}
	port64, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || port64 == 0 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, false
	}
	if !ipv6 {
		if len(raw) != 4 {
			return "", 0, false
		}
		// /proc/net/tcp stores IPv4 addresses in host (little-endian) byte order on LE hosts.
		ip := netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
		return ip.String(), int(port64), true
	}
	if len(raw) != 16 {
		return "", 0, false
	}
	var b [16]byte
	for word := 0; word < 4; word++ {
		off := word * 4
		b[off] = raw[off+3]
		b[off+1] = raw[off+2]
		b[off+2] = raw[off+1]
		b[off+3] = raw[off]
	}
	ip := netip.AddrFrom16(b).Unmap()
	return ip.String(), int(port64), true
}

// DiscoverPorts reads /proc/net/tcp and /proc/net/tcp6, performs best-effort
// inode-to-process correlation, classifies each listening port, and marks any
// port present in alreadyPublished.
func DiscoverPorts(ctx context.Context, alreadyPublished map[int]string) ([]DiscoveredPort, error) {
	return discoverPortsFromProc(ctx, "/proc", alreadyPublished)
}

func discoverPortsFromProc(ctx context.Context, procRoot string, alreadyPublished map[int]string) ([]DiscoveredPort, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(procRoot)
	if err != nil {
		return nil, fmt.Errorf("open proc root: %w", err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	var sockets []ProcSocket
	var procErrs []string
	succeeded := 0
	for _, spec := range []struct {
		name string
		ipv6 bool
	}{
		{name: "net/tcp", ipv6: false},
		{name: "net/tcp6", ipv6: true},
	} {
		f, oerr := root.Open(spec.name)
		if oerr != nil {
			procErrs = append(procErrs, fmt.Sprintf("%s: %v", spec.name, oerr))
			continue
		}
		parsed, perr := ParseProcNetTCP(f, spec.ipv6)
		_ = f.Close() //nolint:errcheck // best-effort proc file close
		if perr != nil {
			procErrs = append(procErrs, fmt.Sprintf("%s: %v", spec.name, perr))
			continue
		}
		succeeded++
		sockets = append(sockets, parsed...)
	}
	if succeeded == 0 {
		return nil, fmt.Errorf("failed to read /proc/net/tcp and /proc/net/tcp6: %s", strings.Join(procErrs, "; "))
	}

	inodes := buildInodeMap(ctx, root, procRoot)
	return aggregateAndClassify(sockets, inodes, alreadyPublished), nil
}

func buildInodeMap(ctx context.Context, root *os.Root, procRoot string) map[uint64]procInfo {
	out := make(map[uint64]procInfo)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if ctx.Err() != nil {
			break
		}
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		startBefore, okBefore := readProcStartTime(root, ent.Name())
		fdDir := filepath.Join(procRoot, ent.Name(), "fd")
		fds, ferr := os.ReadDir(fdDir)
		if ferr != nil {
			// Unprivileged processes cannot inspect foreign /proc/<pid>/fd; degrade gracefully.
			continue
		}
		var pidInodes []uint64
		for _, fd := range fds {
			link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil {
				continue
			}
			inode, ok := parseSocketInode(link)
			if !ok {
				continue
			}
			pidInodes = append(pidInodes, inode)
		}
		if len(pidInodes) == 0 {
			continue
		}
		info := readProcInfo(root, ent.Name(), pid)
		startAfter, okAfter := readProcStartTime(root, ent.Name())
		if !procStartTimeMatches(startBefore, okBefore, startAfter, okAfter) {
			continue
		}
		for _, inode := range pidInodes {
			if _, exists := out[inode]; !exists {
				out[inode] = info
			}
		}
	}
	return out
}

func parseSocketInode(link string) (uint64, bool) {
	if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
		return 0, false
	}
	numStr := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
	n, err := strconv.ParseUint(numStr, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func readProcInfo(root *os.Root, pidStr string, pid int) procInfo {
	info := procInfo{pid: pid}
	if data, err := readLimitedRootFile(root, pidStr+"/comm", 256); err == nil {
		info.comm = strings.TrimSpace(string(data))
	}
	if data, err := readLimitedRootFile(root, pidStr+"/cmdline", 2048); err == nil {
		raw := strings.ReplaceAll(string(data), "\x00", " ")
		info.cmdline = redactCmdline(strings.TrimSpace(raw))
	}
	info.systemdUnit, info.systemdCandidates = readSystemdUnits(root, pidStr)
	return info
}

func redactCmdline(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	fields := strings.Fields(raw)
	redactNext := false
	for i, tok := range fields {
		if redactNext {
			fields[i] = "[REDACTED]"
			redactNext = false
			continue
		}
		if k, _, hasEq := strings.Cut(tok, "="); hasEq {
			kl := strings.ToLower(k)
			if kl == "-p" || isSensitiveFlagName(kl) || isSensitiveEnvKey(k) {
				fields[i] = k + "=[REDACTED]"
				continue
			}
		}
		if isSensitiveFlagName(strings.ToLower(tok)) {
			redactNext = true
			continue
		}
		fields[i] = urlCredPattern.ReplaceAllString(tok, "${1}***@")
	}
	return truncateRunes(strings.Join(fields, " "), maxCmdlineLen)
}

func isSensitiveFlagName(lower string) bool {
	if !strings.HasPrefix(lower, "-") {
		return false
	}
	name := strings.TrimLeft(lower, "-")
	if name == "" {
		return false
	}
	for _, pat := range sensitiveFlagSubstrings {
		if strings.Contains(name, pat) {
			return true
		}
	}
	return false
}

func isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, pat := range sensitiveEnvTokens {
		if strings.Contains(upper, pat) {
			return true
		}
	}
	return false
}

func truncateRunes(s string, maxLen int) string {
	if maxLen <= 0 || utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}

func readLimitedRootFile(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort proc file close
	return io.ReadAll(io.LimitReader(f, limit))
}

func aggregateAndClassify(sockets []ProcSocket, inodes map[uint64]procInfo, alreadyPublished map[int]string) []DiscoveredPort {
	type key struct {
		port int
		pid  int
		comm string
	}
	grouped := make(map[key]*DiscoveredPort)
	addrSeen := make(map[key]map[string]bool)

	for _, s := range sockets {
		pi := inodes[s.Inode]
		k := key{port: s.Port, pid: pi.pid, comm: pi.comm}
		dp, exists := grouped[k]
		if !exists {
			cat, label, pubRec, authWarn := classifyPort(s.Port, pi.comm, pi.cmdline)
			dp = &DiscoveredPort{
				Port:               s.Port,
				PID:                pi.pid,
				Process:            pi.comm,
				Cmdline:            redactCmdline(pi.cmdline),
				Category:           cat,
				Label:              label,
				PublishRecommended: pubRec,
				NeedsAuthWarning:   authWarn,
				SystemdUnit:        pi.systemdUnit,
				SystemdCandidates:  append([]string(nil), pi.systemdCandidates...),
			}
			if alreadyPublished != nil {
				dp.PublishedSite = alreadyPublished[s.Port]
			}
			grouped[k] = dp
			addrSeen[k] = make(map[string]bool)
		}
		if !addrSeen[k][s.Addr] {
			addrSeen[k][s.Addr] = true
			dp.Addrs = append(dp.Addrs, s.Addr)
		}
	}

	out := make([]DiscoveredPort, 0, len(grouped))
	for _, dp := range grouped {
		sort.Strings(dp.Addrs)
		out = append(out, *dp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].PID < out[j].PID
	})
	return out
}

func classifyPort(port int, comm, cmdline string) (category, label string, publishRec, authWarn bool) {
	hay := strings.ToLower(comm + " " + cmdline)
	if label, auth, ok := classifyDatabase(port, hay); ok {
		return "database", label, false, auth
	}
	if label, ok := classifySystem(port, comm, hay); ok {
		return "system", label, false, false
	}
	if label, ok := classifyAI(port, hay); ok {
		return "ai", label, true, true
	}
	// Ephemeral high ports (>= 32768) and SSH tunnels are still visible when showing all,
	// but not recommended by default for public reverse proxy publishing.
	if port >= 32768 || strings.EqualFold(comm, "ssh") {
		return "app", detectAppLabel(port, comm, hay), false, false
	}
	return "app", detectAppLabel(port, comm, hay), true, false
}

func classifyDatabase(port int, hay string) (label string, authWarn, ok bool) {
	switch port {
	case 3306, 33060:
		return "MySQL / MariaDB", false, true
	case 5432:
		return "PostgreSQL", false, true
	case 6379, 26379:
		return "Redis", false, true
	case 27017, 27018:
		return "MongoDB", false, true
	case 9200, 9300:
		return "Elasticsearch", true, true
	}
	for _, db := range []string{"mysqld", "mariadbd", "postgres", "redis-server", "mongod", "memcached"} {
		if strings.Contains(hay, db) {
			return db, false, true
		}
	}
	return "", false, false
}

func classifySystem(port int, comm, hay string) (label string, ok bool) {
	switch port {
	case 22:
		return "SSH", true
	case 25, 465, 587:
		return "SMTP Mail", true
	case 53:
		return "DNS", true
	case 80, 443:
		return "HTTP/HTTPS Server", true
	case 7080:
		return "OLS WebAdmin", true
	case 9080:
		return "LiteHTTPD Admin", true
	}
	for _, sys := range []string{"sshd", "openlitespeed", "litehttpd-admin", "systemd-resolve"} {
		if strings.Contains(hay, sys) {
			return comm, true
		}
	}
	return "", false
}

func classifyAI(port int, hay string) (label string, ok bool) {
	if port == 11434 || strings.Contains(hay, "ollama") {
		return "Ollama", true
	}
	if port == 1234 && (strings.Contains(hay, "lm") || strings.Contains(hay, "studio")) {
		return "LM Studio", true
	}
	if strings.Contains(hay, "vllm") {
		return "vLLM", true
	}
	if strings.Contains(hay, "open-webui") || strings.Contains(hay, "open_webui") || strings.Contains(hay, "openwebui") {
		return "Open WebUI", true
	}
	if port == 8000 && strings.Contains(hay, "python") {
		return "Python / vLLM API", true
	}
	if (port == 8080 || port == 3000) && strings.Contains(hay, "webui") {
		return "AI WebUI", true
	}
	return "", false
}

func detectAppLabel(port int, comm, hay string) string {
	switch {
	case strings.Contains(hay, "node"):
		return "Node.js"
	case strings.Contains(hay, "bun"):
		return "Bun"
	case strings.Contains(hay, "deno"):
		return "Deno"
	case strings.Contains(hay, "python") || strings.Contains(hay, "uvicorn") || strings.Contains(hay, "gunicorn"):
		return "Python App"
	case strings.Contains(hay, "java"):
		return "Java App"
	case strings.Contains(hay, "docker-proxy"):
		return "Docker Service"
	case strings.Contains(hay, "caddy") || strings.Contains(hay, "nginx"):
		return "HTTP Backend"
	case comm != "":
		return comm
	case port == 3000 || port == 3001 || port == 4000 || port == 5000 || port == 8000 || port == 8080 || port == 8888 || port == 9000:
		return fmt.Sprintf("HTTP Service :%d", port)
	default:
		return fmt.Sprintf("TCP Service :%d", port)
	}
}
