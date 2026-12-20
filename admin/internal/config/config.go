// Package config loads, validates, and persists litehttpd-admin JSON configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	DefaultConfigPath     = "/etc/litehttpd/admin.json"
	DefaultListenAddr     = ":7080"
	DefaultStateDir       = "/var/lib/litehttpd-admin"
	DefaultOLSRoot        = "/usr/local/lsws"
	DefaultSitesRoot      = "/var/www"
	DefaultACMEWebroot    = "/var/www/.litehttpd-acme-webroot"
	DefaultMetricsSHMPath = "/run/litehttpd/metrics.shm"
	DefaultFirewalldSock  = "/run/litehttpd-firewalld/firewall.sock"
)

var secretPrefixRE = regexp.MustCompile(`^/[A-Za-z0-9._~-]{4,64}$`)

// Config holds runtime settings for litehttpd-admin.
type Config struct {
	ListenAddr         string   `json:"listen_addr"`
	ListenUDS          string   `json:"listen_uds"`
	UDSAllowedUIDs     []uint32 `json:"uds_allowed_uids"`
	StateDir           string   `json:"state_dir"`
	OLSRoot            string   `json:"ols_root"`
	SitesRoot          string   `json:"sites_root"`
	ACMEWebroot        string   `json:"acme_webroot,omitempty"`
	MetricsSHMPath     string   `json:"metrics_shm_path"`
	FirewalldSock      string   `json:"firewalld_sock"`
	SecretPathPrefix   string   `json:"secret_path_prefix"`
	IPAllowlist        []string `json:"ip_allowlist"`
	PanelDomain        string   `json:"panel_domain"`
	ACMEStaging        bool     `json:"acme_staging"`
	ACMEEmail          string   `json:"acme_email,omitempty"`
	ACMEDirectoryURL   string   `json:"acme_directory_url,omitempty"`
	ContainerDiscovery bool     `json:"container_discovery"`
	DockerSock         string   `json:"docker_sock,omitempty"`
	PodmanSock         string   `json:"podman_sock,omitempty"`
}

// Default returns safe baseline configuration values.
func Default() Config {
	return Config{
		ListenAddr:       DefaultListenAddr,
		ListenUDS:        "",
		UDSAllowedUIDs:   []uint32{0},
		StateDir:         DefaultStateDir,
		OLSRoot:          DefaultOLSRoot,
		SitesRoot:        DefaultSitesRoot,
		MetricsSHMPath:   DefaultMetricsSHMPath,
		FirewalldSock:    DefaultFirewalldSock,
		SecretPathPrefix: "",
		IPAllowlist:      []string{},
		PanelDomain:      "",
		ACMEStaging:      false,
	}
}

// ResolvePath selects the config path from an explicit flag, environment, or default.
func ResolvePath(explicit string) string {
	if p := strings.TrimSpace(explicit); p != "" {
		return p
	}
	if p := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_CONFIG")); p != "" {
		return p
	}
	return DefaultConfigPath
}

// Load reads config JSON from path (if it exists), applies env overrides, and validates.
func Load(path string) (Config, error) {
	cfg := Default()
	path = ResolvePath(path)

	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return cfg, fmt.Errorf("read config %s: %w", path, err)
		}
	} else {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	applyEnvOverrides(&cfg)
	if cfg.UDSAllowedUIDs == nil {
		cfg.UDSAllowedUIDs = []uint32{0}
	}
	if cfg.IPAllowlist == nil {
		cfg.IPAllowlist = []string{}
	}
	if cfg.ACMEWebroot == "" && cfg.StateDir == DefaultStateDir && cfg.SitesRoot == DefaultSitesRoot {
		cfg.ACMEWebroot = DefaultACMEWebroot
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) {
	if v, ok := os.LookupEnv("LITEHTTPD_ADMIN_LISTEN"); ok {
		cfg.ListenAddr = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("LITEHTTPD_ADMIN_UDS"); ok {
		cfg.ListenUDS = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_STATE_DIR")); v != "" {
		cfg.StateDir = v
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_OLS_ROOT")); v != "" {
		cfg.OLSRoot = v
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_SITES_ROOT")); v != "" {
		cfg.SitesRoot = v
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_METRICS_PATH")); v != "" {
		cfg.MetricsSHMPath = v
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_FW_SOCK")); v != "" {
		cfg.FirewalldSock = v
	}
	if v, ok := os.LookupEnv("LITEHTTPD_ADMIN_PREFIX"); ok {
		cfg.SecretPathPrefix = strings.TrimSpace(v)
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_PANEL_DOMAIN")); v != "" {
		cfg.PanelDomain = v
	}
	if v := strings.TrimSpace(os.Getenv("LITEHTTPD_ADMIN_ACME_STAGING")); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.ACMEStaging = b
		}
	}
}

// Validate checks config fields for path safety, listener sanity, and valid CIDR/prefix syntax.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" && strings.TrimSpace(c.ListenUDS) == "" {
		return errors.New("at least one of listen_addr or listen_uds must be configured")
	}
	for name, p := range map[string]string{
		"state_dir":        c.StateDir,
		"ols_root":         c.OLSRoot,
		"sites_root":       c.SitesRoot,
		"metrics_shm_path": c.MetricsSHMPath,
		"firewalld_sock":   c.FirewalldSock,
	} {
		if p == "" || !filepath.IsAbs(p) || strings.ContainsRune(p, 0) {
			return fmt.Errorf("invalid %s: must be a non-empty absolute path", name)
		}
	}
	if c.ListenUDS != "" && (!filepath.IsAbs(c.ListenUDS) || strings.ContainsRune(c.ListenUDS, 0)) {
		return errors.New("invalid listen_uds: must be an absolute path")
	}
	if c.ACMEWebroot != "" && (!filepath.IsAbs(c.ACMEWebroot) || strings.ContainsRune(c.ACMEWebroot, 0)) {
		return errors.New("invalid acme_webroot: must be an absolute path")
	}
	if err := ValidateSecretPrefix(c.SecretPathPrefix); err != nil {
		return err
	}
	if _, err := ParseAllowlist(c.IPAllowlist); err != nil {
		return err
	}
	if c.PanelDomain != "" {
		if err := ValidateDomain(c.PanelDomain); err != nil {
			return fmt.Errorf("invalid panel_domain: %w", err)
		}
	}
	if err := validateOptionalSocketPath("docker_sock", c.DockerSock); err != nil {
		return err
	}
	if err := validateOptionalSocketPath("podman_sock", c.PodmanSock); err != nil {
		return err
	}
	return nil
}

func validateOptionalSocketPath(name, p string) error {
	if p == "" {
		return nil
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("invalid %s: must be an absolute path", name)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid %s: must not contain control characters", name)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("invalid %s: must not contain '..' path segments", name)
		}
	}
	return nil
}

// ValidateSecretPrefix ensures the optional hidden panel URL prefix is safe.
func ValidateSecretPrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if !secretPrefixRE.MatchString(prefix) {
		return errors.New("secret_path_prefix must match ^/[A-Za-z0-9._~-]{4,64}$ (no trailing slash)")
	}
	if prefix == "/api" || strings.HasPrefix(prefix, "/api/") || prefix == "/setup" || prefix == "/assets" {
		return errors.New("secret_path_prefix conflicts with reserved route prefix")
	}
	return nil
}

// ParseAllowlist parses IP addresses or CIDR prefixes into netip.Prefix entries.
func ParseAllowlist(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.ContainsRune(s, '/') {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			out = append(out, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP address %q: %w", s, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

var domainLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateDomain checks RFC 1035/1123 style hostnames (no schemes, paths, or wildcards).
func ValidateDomain(d string) error {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" || len(d) > 253 || strings.HasSuffix(d, ".") || strings.HasPrefix(d, ".") {
		return fmt.Errorf("invalid domain length or dots: %q", d)
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain must contain at least one dot: %q", d)
	}
	for _, lbl := range labels {
		if !domainLabelRE.MatchString(lbl) {
			return fmt.Errorf("invalid domain label %q", lbl)
		}
	}
	return nil
}

// ValidateWildcardOrDomain accepts either a standard domain or a single leading
// wildcard ("*.<base>") whose base domain is valid and contains at least one dot.
func ValidateWildcardOrDomain(raw string) error {
	d := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(d, "*.") {
		if len(d) > 253 {
			return fmt.Errorf("invalid wildcard domain length: %q", d)
		}
		base := strings.TrimPrefix(d, "*.")
		if err := ValidateDomain(base); err != nil {
			return fmt.Errorf("invalid wildcard domain %q: %w", d, err)
		}
		return nil
	}
	return ValidateDomain(d)
}

// OLSConfigPath returns the primary httpd_config.conf path under OLSRoot.
func (c Config) OLSConfigPath() string {
	return filepath.Join(c.OLSRoot, "conf", "httpd_config.conf")
}

// OLSErrorLogPath returns the primary OLS error.log path.
func (c Config) OLSErrorLogPath() string {
	return filepath.Join(c.OLSRoot, "logs", "error.log")
}

// OLSAdminConfigPath returns the legacy admin_config.conf path.
func (c Config) OLSAdminConfigPath() string {
	return filepath.Join(c.OLSRoot, "admin", "conf", "admin_config.conf")
}

// OLSVHostsDir returns the vhosts configuration directory.
func (c Config) OLSVHostsDir() string {
	return filepath.Join(c.OLSRoot, "conf", "vhosts")
}

// EffectiveACMEWebroot returns the configured HTTP-01 challenge webroot,
// defaulting outside 0700 state_dir so non-root OLS workers can traverse it.
func (c Config) EffectiveACMEWebroot() string {
	if c.ACMEWebroot != "" {
		return c.ACMEWebroot
	}
	if c.SitesRoot != "" {
		return filepath.Join(c.SitesRoot, ".litehttpd-acme-webroot")
	}
	return filepath.Join(c.StateDir, "acme-webroot")
}

// ACMEChallengeDir returns the .well-known/acme-challenge directory.
func (c Config) ACMEChallengeDir() string {
	return filepath.Join(c.EffectiveACMEWebroot(), ".well-known", "acme-challenge")
}

// EnsureACMEChallengeDir creates webroot/.well-known/acme-challenge with 0755
// without altering permissions on SitesRoot or StateDir.
func EnsureACMEChallengeDir(webroot string) error {
	for _, dir := range []string{
		webroot,
		filepath.Join(webroot, ".well-known"),
		filepath.Join(webroot, ".well-known", "acme-challenge"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301: ACME webroot must be traversable by OLS worker
			return fmt.Errorf("create ACME dir %s: %w", dir, err)
		}
		if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: ACME webroot must be traversable by OLS worker
			return fmt.Errorf("chmod ACME dir %s: %w", dir, err)
		}
	}
	return nil
}

// TLSDir returns the directory storing the panel TLS certificate and key.
func (c Config) TLSDir() string {
	return filepath.Join(c.StateDir, "tls")
}
