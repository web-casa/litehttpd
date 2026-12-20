package discover

import (
	"os"
	"strconv"
	"strings"
)

const (
	maxProcStatBytes   = 4096
	maxProcCgroupBytes = 16384
)

// readSystemdUnits reads /proc/<pid>/cgroup guarded by /proc/<pid>/stat start
// time checks before and after to reduce PID-reuse misattribution. It degrades
// gracefully to empty results on permission errors or exited processes.
func readSystemdUnits(root *os.Root, pidStr string) (primary string, candidates []string) {
	before, okBefore := readProcStartTime(root, pidStr)
	cgData, err := readLimitedRootFile(root, pidStr+"/cgroup", maxProcCgroupBytes)
	if err != nil {
		return "", nil
	}
	after, okAfter := readProcStartTime(root, pidStr)
	if !procStartTimeMatches(before, okBefore, after, okAfter) {
		return "", nil
	}
	return parseCgroupSystemdUnits(string(cgData))
}

func procStartTimeMatches(before uint64, okBefore bool, after uint64, okAfter bool) bool {
	if !okBefore && !okAfter {
		return true
	}
	return okBefore && okAfter && before == after
}

func readProcStartTime(root *os.Root, pidStr string) (uint64, bool) {
	data, err := readLimitedRootFile(root, pidStr+"/stat", maxProcStatBytes)
	if err != nil {
		return 0, false
	}
	return parseProcStatStartTime(string(data))
}

// parseProcStatStartTime extracts field #22 (starttime) from Linux /proc/<pid>/stat.
// The comm field (#2) is enclosed in parentheses and may contain spaces or ')'.
func parseProcStatStartTime(stat string) (uint64, bool) {
	closeIdx := strings.LastIndexByte(stat, ')')
	if closeIdx < 0 || closeIdx+1 >= len(stat) {
		return 0, false
	}
	fields := strings.Fields(stat[closeIdx+1:])
	// fields[0] is field #3 (state); field #22 (starttime) is index 19.
	if len(fields) <= 19 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseCgroupSystemdUnits(content string) (primary string, candidates []string) {
	lines := strings.Split(content, "\n")
	var systemdPaths []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hierID, controllers, cgPath := parts[0], parts[1], parts[2]
		if (hierID == "0" && controllers == "") || hasCgroupController(controllers, "systemd") {
			systemdPaths = append(systemdPaths, cgPath)
		}
	}

	var services []string
	var scopes []string
	var genericScopes []string
	seen := make(map[string]bool)

	for _, cgPath := range systemdPaths {
		segs := strings.Split(cgPath, "/")
		for i := len(segs) - 1; i >= 0; i-- {
			unit, kind, ok := parseSystemdUnitSegment(segs[i])
			if !ok || seen[unit] {
				continue
			}
			seen[unit] = true
			candidates = append(candidates, unit)
			switch kind {
			case unitKindService:
				services = append(services, unit)
			case unitKindScope:
				scopes = append(scopes, unit)
			case unitKindGenericScope:
				genericScopes = append(genericScopes, unit)
			}
		}
	}

	switch {
	case len(services) > 0:
		primary = services[0]
	case len(scopes) > 0:
		primary = scopes[0]
	case len(genericScopes) > 0:
		primary = genericScopes[0]
	}
	return primary, candidates
}

type unitKind int

const (
	unitKindNone unitKind = iota
	unitKindService
	unitKindScope
	unitKindGenericScope
)

func hasCgroupController(controllers, target string) bool {
	for _, tok := range strings.Split(controllers, ",") {
		if tok == target {
			return true
		}
		if k, v, ok := strings.Cut(tok, "="); ok && k == "name" && v == target {
			return true
		}
	}
	return false
}

func parseSystemdUnitSegment(seg string) (unit string, kind unitKind, ok bool) {
	seg = strings.TrimSpace(seg)
	if seg == "" || seg == "." || seg == ".." {
		return "", unitKindNone, false
	}
	if !strings.HasSuffix(seg, ".service") && !strings.HasSuffix(seg, ".scope") {
		return "", unitKindNone, false
	}
	unescaped := unescapeSystemdUnit(seg)
	if unescaped == "" || strings.ContainsRune(unescaped, '/') {
		return "", unitKindNone, false
	}
	for _, r := range unescaped {
		if r < 0x20 || r == 0x7f {
			return "", unitKindNone, false
		}
	}
	if strings.HasSuffix(unescaped, ".service") {
		if len(unescaped) <= len(".service") {
			return "", unitKindNone, false
		}
		return unescaped, unitKindService, true
	}
	if len(unescaped) <= len(".scope") {
		return "", unitKindNone, false
	}
	if unescaped == "init.scope" || strings.HasPrefix(unescaped, "session-") {
		return unescaped, unitKindGenericScope, true
	}
	return unescaped, unitKindScope, true
}

func unescapeSystemdUnit(s string) string {
	if !strings.Contains(s, `\x`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			val, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err == nil {
				b.WriteByte(byte(val))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
