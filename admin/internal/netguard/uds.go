package netguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrUDSNotAllowed indicates a unix socket path was rejected by netguard policy
// (outside allowed roots, explicitly denied prefix/path, traversal, or symlink escape).
var ErrUDSNotAllowed = errors.New("unix socket path is not allowed")

// DefaultAllowedUDSRoots lists the approved runtime socket directories for uds://
// proxy targets and health probes.
var DefaultAllowedUDSRoots = []string{
	"/run/php",
	"/run/php-fpm",
	"/var/run/php",
	"/var/run/php-fpm",
	"/run/lsphp",
	"/tmp/lshttpd",
	"/run/litehttpd-apps",
	"/var/run/litehttpd-apps",
	"/usr/local/lsws",
}

// deniedUDSGlobPrefixes explicitly blocks privileged control sockets even if a
// caller overrides allowedUDSRoots.
var deniedUDSGlobPrefixes = []string{
	"/run/litehttpd-admin",
	"/var/run/litehttpd-admin",
	"/run/litehttpd-firewalld",
	"/var/run/litehttpd-firewalld",
	"/run/systemd",
	"/var/run/systemd",
	"/run/dbus",
	"/var/run/dbus",
	"/usr/local/lsws/conf",
	"/usr/local/lsws/admin",
}

var deniedUDSExactPaths = []string{
	"/run/docker.sock",
	"/var/run/docker.sock",
}

func effectiveUDSRoots(allowedRoots []string) []string {
	if len(allowedRoots) == 0 {
		return DefaultAllowedUDSRoots
	}
	out := make([]string, 0, len(allowedRoots))
	for _, r := range allowedRoots {
		trimmed := strings.TrimSpace(r)
		if trimmed != "" && filepath.IsAbs(trimmed) {
			out = append(out, filepath.Clean(trimmed))
		}
	}
	if len(out) == 0 {
		return DefaultAllowedUDSRoots
	}
	return out
}

func isDeniedUDSPath(clean string) bool {
	for _, exact := range deniedUDSExactPaths {
		if clean == exact || strings.HasPrefix(clean, exact+"/") {
			return true
		}
	}
	for _, pfx := range deniedUDSGlobPrefixes {
		if strings.HasPrefix(clean, pfx) {
			return true
		}
	}
	return false
}

func udsPathUnderAnyRoot(target string, roots []string) bool {
	for _, r := range roots {
		cr := filepath.Clean(r)
		rel, err := filepath.Rel(cr, target)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

func expandResolvedRoots(roots []string) []string {
	resolved := make([]string, 0, len(roots)*2)
	for _, r := range roots {
		cr := filepath.Clean(r)
		resolved = append(resolved, cr)
		if rr, err := filepath.EvalSymlinks(cr); err == nil {
			resolved = append(resolved, rr)
		}
	}
	return resolved
}

// ValidateUDSPathConfig checks a uds:// socket path at config-write time (when
// the socket file may not exist yet). It rejects relative paths, '..' traversal,
// NUL bytes, explicitly denied privileged sockets, paths outside allowedRoots,
// and symlinks escaping allowedRoots whenever parent directories or the target
// exist on disk.
func ValidateUDSPathConfig(rawPath string, allowedRoots []string) (string, error) {
	if rawPath == "" || strings.ContainsRune(rawPath, 0) {
		return "", fmt.Errorf("%w: invalid unix socket path", ErrUDSNotAllowed)
	}
	if !filepath.IsAbs(rawPath) {
		return "", fmt.Errorf("%w: unix socket path must be absolute: %q", ErrUDSNotAllowed, rawPath)
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: unix socket path must not contain '..': %q", ErrUDSNotAllowed, rawPath)
		}
	}
	clean := filepath.Clean(rawPath)
	if isDeniedUDSPath(clean) {
		return "", fmt.Errorf("%w: unix socket path %q is explicitly denied", ErrUDSNotAllowed, clean)
	}
	roots := effectiveUDSRoots(allowedRoots)
	if !udsPathUnderAnyRoot(clean, roots) {
		return "", fmt.Errorf("%w: unix socket path %q is outside allowed roots", ErrUDSNotAllowed, clean)
	}
	resolvedRoots := expandResolvedRoots(roots)
	if resolvedTarget, err := filepath.EvalSymlinks(clean); err == nil {
		if isDeniedUDSPath(resolvedTarget) {
			return "", fmt.Errorf("%w: unix socket path %q resolves to explicitly denied target %q", ErrUDSNotAllowed, clean, resolvedTarget)
		}
		if !udsPathUnderAnyRoot(resolvedTarget, resolvedRoots) {
			return "", fmt.Errorf("%w: unix socket path %q escapes allowed roots via symlink", ErrUDSNotAllowed, clean)
		}
	} else if resolvedDir, derr := filepath.EvalSymlinks(filepath.Dir(clean)); derr == nil {
		resolvedPath := filepath.Join(resolvedDir, filepath.Base(clean))
		if isDeniedUDSPath(resolvedPath) {
			return "", fmt.Errorf("%w: unix socket path %q resolves to explicitly denied target %q", ErrUDSNotAllowed, clean, resolvedPath)
		}
		if !udsPathUnderAnyRoot(resolvedPath, resolvedRoots) {
			return "", fmt.Errorf("%w: unix socket path %q escapes allowed roots via symlink", ErrUDSNotAllowed, clean)
		}
	}
	return clean, nil
}

// ValidateUDSTarget validates a unix domain socket at dial time. In addition to
// ValidateUDSPathConfig checks, it verifies the socket exists, resolves symlinks
// and re-checks containment against resolved allowed roots and denied prefixes,
// checks os.ModeSocket, and returns the resolved path for dialing.
func ValidateUDSTarget(rawPath string, allowedRoots []string) (string, error) {
	clean, err := ValidateUDSPathConfig(rawPath, allowedRoots)
	if err != nil {
		return "", err
	}
	if _, lerr := os.Lstat(clean); lerr != nil {
		return "", lerr
	}
	resolved, rerr := filepath.EvalSymlinks(clean)
	if rerr != nil {
		return "", rerr
	}
	if isDeniedUDSPath(resolved) {
		return "", fmt.Errorf("%w: unix socket path %q resolves to explicitly denied target %q", ErrUDSNotAllowed, clean, resolved)
	}
	roots := effectiveUDSRoots(allowedRoots)
	if !udsPathUnderAnyRoot(resolved, expandResolvedRoots(roots)) {
		return "", fmt.Errorf("%w: unix socket path %q escapes allowed roots via symlink", ErrUDSNotAllowed, clean)
	}
	info, serr := os.Stat(resolved)
	if serr != nil {
		return "", serr
	}
	if info.Mode()&os.ModeSocket == 0 {
		return "", fmt.Errorf("target %q is not a unix domain socket", clean)
	}
	return resolved, nil
}
