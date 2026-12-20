package diag

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
)

const (
	maxLogTailBytes = 512 * 1024
	defaultLogLimit = 200
	maxLogLimit     = 1000
)

var (
	allowedLogFiles = map[string]string{
		"error.log":  "logs/error.log",
		"stderr.log": "logs/stderr.log",
		"access.log": "logs/access.log",
	}
	levelPattern          = regexp.MustCompile(`\[(ERROR|WARN|WARNING|NOTICE|INFO|DEBUG)\]`)
	jsonSecretPattern     = regexp.MustCompile(`(?i)"(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|api_key|apikey|api-key|token|access_token|refresh_token|password|passwd|secret|client_secret)"\s*:\s*"(?:\\.|[^"\\])*"`)
	jsonSecretUnclosedPat = regexp.MustCompile(`(?i)"(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|api_key|apikey|api-key|token|access_token|refresh_token|password|passwd|secret|client_secret)"\s*:\s*"(?:\\.|[^"\\])*\\?$`)
	headerSecretPat       = regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n"]+`)
	kvSecretPattern       = regexp.MustCompile(`(?i)\b(api_key|apikey|api-key|token|access_token|refresh_token|password|passwd|secret|client_secret)=([^&\s"',;]+)`)
	bearerSecretPat       = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	prefixSecretPat       = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|AIza[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})`)
)

// LogQuery configures bounded, filtered log reading.
type LogQuery struct {
	File  string `json:"file"`  // "error.log" | "stderr.log" | "access.log"
	Level string `json:"level"` // "" | "ERROR" | "WARN" | "NOTICE" | "INFO"
	Query string `json:"q"`
	Limit int    `json:"limit"`
}

// LogEntry represents a single sanitized log line with an optional hint.
type LogEntry struct {
	Line   int    `json:"line"`
	Level  string `json:"level,omitempty"`
	Text   string `json:"text"`
	HintZH string `json:"hint_zh,omitempty"`
	HintEN string `json:"hint_en,omitempty"`
}

// LogPage returns the filtered tail of an OLS log file.
type LogPage struct {
	File      string     `json:"file"`
	Truncated bool       `json:"truncated"`
	Entries   []LogEntry `json:"entries"`
}

// ReadLogs safely reads the tail of logs/{error,stderr,access}.log under
// olsRoot using os.OpenRoot, filters by level/query, masks secrets, and adds
// deterministic error explanations.
func ReadLogs(olsRoot string, opts LogQuery) (LogPage, error) {
	fileName := strings.TrimSpace(opts.File)
	if fileName == "" {
		fileName = "error.log"
	}
	relPath, ok := allowedLogFiles[fileName]
	if !ok {
		return LogPage{}, fmt.Errorf("unsupported log file %q", fileName)
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = defaultLogLimit
	}
	if limit > maxLogLimit {
		limit = maxLogLimit
	}

	root, err := os.OpenRoot(olsRoot)
	if err != nil {
		return LogPage{}, fmt.Errorf("open ols root: %w", err)
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort root close

	f, err := root.OpenFile(relPath, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return LogPage{}, fmt.Errorf("open %s: %w", relPath, err)
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close

	info, err := f.Stat()
	if err != nil {
		return LogPage{}, fmt.Errorf("stat %s: %w", relPath, err)
	}
	if !info.Mode().IsRegular() {
		return LogPage{}, fmt.Errorf("%s is not a regular file", relPath)
	}

	truncated := false
	if info.Size() > maxLogTailBytes {
		truncated = true
		if _, serr := f.Seek(info.Size()-maxLogTailBytes, io.SeekStart); serr != nil {
			return LogPage{}, fmt.Errorf("seek %s: %w", relPath, serr)
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxLogTailBytes))
	if err != nil {
		return LogPage{}, fmt.Errorf("read %s: %w", relPath, err)
	}

	content := string(raw)
	if truncated {
		if nl := strings.IndexByte(content, '\n'); nl >= 0 {
			content = content[nl+1:]
		}
	}

	wantLevel := strings.ToUpper(strings.TrimSpace(opts.Level))
	wantQuery := strings.ToLower(strings.TrimSpace(opts.Query))

	lines := strings.Split(content, "\n")
	var matched []LogEntry
	for idx, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		lvl := extractLogLevel(line)
		if wantLevel != "" && !levelMatches(lvl, wantLevel) {
			continue
		}
		masked := redactLine(line)
		if wantQuery != "" && !strings.Contains(strings.ToLower(masked), wantQuery) {
			continue
		}
		hintZH, hintEN := explainLogLine(masked)
		matched = append(matched, LogEntry{
			Line:   idx + 1,
			Level:  lvl,
			Text:   masked,
			HintZH: hintZH,
			HintEN: hintEN,
		})
	}

	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
		truncated = true
	}

	return LogPage{
		File:      fileName,
		Truncated: truncated,
		Entries:   matched,
	}, nil
}

func extractLogLevel(line string) string {
	m := levelPattern.FindStringSubmatch(line)
	if len(m) < 2 {
		return ""
	}
	if m[1] == "WARNING" {
		return "WARN"
	}
	return m[1]
}

func levelMatches(lineLevel, want string) bool {
	if want == "WARNING" {
		want = "WARN"
	}
	return lineLevel == want
}

// RedactLogLine masks secrets in a single raw log line before returning it to callers.
func RedactLogLine(line string) string {
	return redactLine(line)
}

func redactLine(line string) string {
	out := jsonSecretPattern.ReplaceAllStringFunc(line, func(m string) string {
		name, _, ok := strings.Cut(m, ":")
		if !ok {
			return "[REDACTED]"
		}
		return name + `: "[REDACTED]"`
	})
	out = jsonSecretUnclosedPat.ReplaceAllStringFunc(out, func(m string) string {
		name, _, ok := strings.Cut(m, ":")
		if !ok {
			return "[REDACTED]"
		}
		return name + `: "[REDACTED]"`
	})
	out = headerSecretPat.ReplaceAllStringFunc(out, func(m string) string {
		name, _, ok := strings.Cut(m, ":")
		if !ok {
			return "[REDACTED]"
		}
		return name + ": [REDACTED]"
	})
	out = kvSecretPattern.ReplaceAllStringFunc(out, func(m string) string {
		name, _, ok := strings.Cut(m, "=")
		if !ok {
			return "[REDACTED]"
		}
		return name + "=[REDACTED]"
	})
	out = bearerSecretPat.ReplaceAllString(out, "Bearer [REDACTED]")
	out = prefixSecretPat.ReplaceAllString(out, "[REDACTED]")
	return out
}

func explainLogLine(line string) (zh, en string) {
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "connection refused"):
		return "上游拒绝连接：检查目标应用是否运行及监听地址/端口是否正确。",
			"Upstream refused connection: verify backend process and listen address/port."
	case strings.Contains(lower, "503"):
		return "HTTP 503 服务不可用：常见于后端崩溃、maxConns 饱和或 initTimeout 超时。",
			"HTTP 503 Service Unavailable: backend may be down, maxConns saturated, or initTimeout exceeded."
	case strings.Contains(lower, "403"):
		return "HTTP 403 拒绝访问：检查 .htaccess Require/ACL、文件权限或 5D Defense 规则。",
			"HTTP 403 Forbidden: check .htaccess ACL/Require rules, file permissions, or 5D Defense policy."
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "timed out"):
		return "请求或连接超时：检查慢查询、防火墙策略或适当调大 extprocessor initTimeout。",
			"Timeout detected: inspect slow backend requests, firewall rules, or raise initTimeout."
	case strings.Contains(lower, "ssl") || strings.Contains(lower, "tls") || strings.Contains(lower, "certificate"):
		return "SSL/TLS 相关告警：检查证书链完整性、有效期与私钥匹配情况。",
			"SSL/TLS issue detected: check certificate chain, expiration, and private key match."
	default:
		return "", ""
	}
}
