// Package site manages LiteHTTPD virtual hosts, reverse proxies, 11 application
// profiles, custom/ACME SSL bindings, and zero-drift OLS vhost discovery using
// Go 1.27.5 os.OpenRoot confinement and atomic multi-file transactions.
package site

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/web-casa/litehttpd/admin/internal/accesslist"
	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/defense"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	TemplateStatic    = "static"
	TemplateWordPress = "wordpress"
	TemplateProxy     = "proxy"

	ManagedStateManaged  = "managed"
	ManagedStateImported = "imported"
	ManagedStateExternal = "external"

	sitesFile        = "sites.json"
	sitesLock        = "sites.lock"
	MaxHtaccessBytes = 4 * 1024 * 1024

	forceHTTPSBegin  = "# BEGIN LiteHTTPD Force HTTPS"
	forceHTTPSEnd    = "# END LiteHTTPD Force HTTPS"
	stripPrefixBegin = "# BEGIN LiteHTTPD StripPrefix"
	stripPrefixEnd   = "# END LiteHTTPD StripPrefix"
)

var (
	ErrValidation   = errors.New("validation error")
	ErrConflict     = errors.New("conflict")
	ErrBadSiteName  = errors.New("site name must match ^[a-z0-9][a-z0-9._-]{1,62}$")
	ErrBadTemplate  = errors.New("template must be static, wordpress, or proxy")
	ErrSiteExists   = errors.New("site already exists")
	ErrSiteNotFound = errors.New("site not found")
	siteNameRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
)

func validationf(format string, args ...any) error {
	all := make([]any, 0, len(args)+1)
	all = append(all, ErrValidation)
	all = append(all, args...)
	return fmt.Errorf("%w: "+format, all...)
}

func isValidSiteName(name string) bool {
	return siteNameRE.MatchString(name) && !strings.Contains(name, "..")
}

func confineVHConfPath(olsRoot, vhConfPath string) (string, error) {
	if strings.TrimSpace(olsRoot) == "" || !filepath.IsAbs(olsRoot) {
		return "", validationf("OLS root must be an absolute path")
	}
	if strings.TrimSpace(vhConfPath) == "" || !filepath.IsAbs(vhConfPath) || strings.ContainsRune(vhConfPath, 0) {
		return "", validationf("vhost config path %q must be absolute", vhConfPath)
	}
	confBase := filepath.Join(filepath.Clean(olsRoot), "conf")
	cleanConf := filepath.Clean(vhConfPath)
	rel, err := filepath.Rel(confBase, cleanConf)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", validationf("vhost config path %q is outside %s", vhConfPath, confBase)
	}
	if baseReal, berr := filepath.EvalSymlinks(confBase); berr == nil {
		if targetReal, terr := filepath.EvalSymlinks(cleanConf); terr == nil {
			rrel, rerr := filepath.Rel(baseReal, targetReal)
			if rerr != nil || rrel == "." || rrel == ".." || strings.HasPrefix(rrel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rrel) {
				return "", validationf("vhost config path %q escapes %s via symlink", vhConfPath, confBase)
			}
		} else if !errors.Is(terr, os.ErrNotExist) {
			return "", fmt.Errorf("resolve vhost config path %q: %w", vhConfPath, terr)
		} else if parentReal, perr := filepath.EvalSymlinks(filepath.Dir(cleanConf)); perr == nil {
			prel, rerr := filepath.Rel(baseReal, parentReal)
			if rerr != nil || prel == ".." || strings.HasPrefix(prel, ".."+string(os.PathSeparator)) || filepath.IsAbs(prel) {
				return "", validationf("vhost config directory %q escapes %s via symlink", filepath.Dir(cleanConf), confBase)
			}
		}
	}
	return cleanConf, nil
}

// Backend represents a single upstream target node in an Upstream pool.
type Backend struct {
	ID      string `json:"id,omitempty"`     // stable identifier (be_<8hex>)
	Scheme  string `json:"scheme"`           // "http" | "https" | "uds"
	Address string `json:"address"`          // host/IP or unix socket path
	Port    int    `json:"port,omitempty"`   // 1..65535 for TCP backends
	Weight  int    `json:"weight,omitempty"` // default 1
	Enabled bool   `json:"enabled"`          // default true when omitted in JSON
}

// UnmarshalJSON defaults Enabled to true when omitted so callers can send
// minimal backend objects such as {"address":"127.0.0.1","port":3000}.
func (b *Backend) UnmarshalJSON(data []byte) error {
	type rawBackend struct {
		ID      string `json:"id,omitempty"`
		Scheme  string `json:"scheme"`
		Address string `json:"address"`
		Port    int    `json:"port,omitempty"`
		Weight  int    `json:"weight,omitempty"`
		Enabled *bool  `json:"enabled,omitempty"`
	}
	var raw rawBackend
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	b.ID = raw.ID
	b.Scheme = raw.Scheme
	b.Address = raw.Address
	b.Port = raw.Port
	b.Weight = raw.Weight
	if raw.Enabled == nil {
		b.Enabled = true
	} else {
		b.Enabled = *raw.Enabled
	}
	return nil
}

// Upstream describes a named proxy upstream pool mapped to OLS extprocessor(s).
type Upstream struct {
	Name        string    `json:"name"`
	Backends    []Backend `json:"backends"`
	RespBuffer  string    `json:"resp_buffer,omitempty"`
	InitTimeout int       `json:"init_timeout,omitempty"`
	MaxConns    int       `json:"max_conns,omitempty"`
	PersistConn bool      `json:"persist_conn,omitempty"`
}

// Route describes a single HTTP path routing rule inside a virtual host.
type Route struct {
	ID           string `json:"id"`
	MatchType    string `json:"match_type"` // "prefix" | "exact"
	Path         string `json:"path"`
	Action       string `json:"action"` // "proxy" | "static" | "spa" | "php" | "redirect" | "websocket" | "deny"
	Upstream     string `json:"upstream,omitempty"`
	Target       string `json:"target,omitempty"`
	StripPrefix  bool   `json:"strip_prefix,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	WebSocket    bool   `json:"websocket,omitempty"`
	ExtraHeaders string `json:"extra_headers,omitempty"`
}

// Site describes a managed or imported LiteHTTPD virtual host.
type Site struct {
	Name          string     `json:"name"`
	Domain        string     `json:"domain"`
	Domains       []string   `json:"domains,omitempty"`
	Template      string     `json:"template"`
	Profile       string     `json:"profile,omitempty"`
	ManagedState  string     `json:"managed_state,omitempty"`
	Enabled       bool       `json:"enabled"`
	Listeners     []string   `json:"listeners,omitempty"`
	Upstreams     []Upstream `json:"upstreams,omitempty"`
	Routes        []Route    `json:"routes,omitempty"`
	StreamingMode bool       `json:"streaming_mode,omitempty"`
	WebSocketPath string     `json:"websocket_path,omitempty"`
	ForceHTTPS    bool       `json:"force_https,omitempty"`
	DefensePreset string     `json:"defense_preset,omitempty"`
	AccessListID  string     `json:"access_list_id,omitempty"`
	HeaderPreset  string     `json:"header_preset,omitempty"`
	PHPVersion    string     `json:"php_version,omitempty"`
	Generation    uint64     `json:"generation,omitempty"`
	DocRoot       string     `json:"doc_root"`
	VHRoot        string     `json:"vh_root"`
	VHConfPath    string     `json:"vh_conf_path"`
	UpstreamPort  int        `json:"upstream_port,omitempty"`
	SSLEnabled    bool       `json:"ssl_enabled"`
	SSLDaysLeft   *int       `json:"ssl_days_left,omitempty"`
	CertPath      string     `json:"cert_path,omitempty"`
	KeyPath       string     `json:"key_path,omitempty"`
	CreatedAt     string     `json:"created_at"`
}

type siteDiskRecord struct {
	Name          string     `json:"name"`
	Domain        string     `json:"domain"`
	Domains       []string   `json:"domains,omitempty"`
	Template      string     `json:"template"`
	Profile       string     `json:"profile,omitempty"`
	ManagedState  string     `json:"managed_state,omitempty"`
	Enabled       *bool      `json:"enabled,omitempty"`
	Listeners     []string   `json:"listeners,omitempty"`
	Upstreams     []Upstream `json:"upstreams,omitempty"`
	Routes        []Route    `json:"routes,omitempty"`
	StreamingMode bool       `json:"streaming_mode,omitempty"`
	WebSocketPath string     `json:"websocket_path,omitempty"`
	ForceHTTPS    bool       `json:"force_https,omitempty"`
	DefensePreset string     `json:"defense_preset,omitempty"`
	AccessListID  string     `json:"access_list_id,omitempty"`
	HeaderPreset  string     `json:"header_preset,omitempty"`
	PHPVersion    string     `json:"php_version,omitempty"`
	Generation    uint64     `json:"generation,omitempty"`
	DocRoot       string     `json:"doc_root"`
	VHRoot        string     `json:"vh_root"`
	VHConfPath    string     `json:"vh_conf_path"`
	UpstreamPort  int        `json:"upstream_port,omitempty"`
	SSLEnabled    bool       `json:"ssl_enabled"`
	CertPath      string     `json:"cert_path,omitempty"`
	KeyPath       string     `json:"key_path,omitempty"`
	CreatedAt     string     `json:"created_at"`
}

type sitesStore struct {
	Sites []Site `json:"sites"`
}

type sitesDiskStore struct {
	Sites []siteDiskRecord `json:"sites"`
}

// CreateRequest defines inputs for creating a site from a template or profile.
type CreateRequest struct {
	Name           string    `json:"name"`
	Domain         string    `json:"domain"`
	Domains        []string  `json:"domains,omitempty"`
	Template       string    `json:"template"`
	Profile        string    `json:"profile,omitempty"`
	UpstreamPort   int       `json:"upstream_port,omitempty"`
	UpstreamTarget string    `json:"upstream_target,omitempty"`
	Backends       []Backend `json:"backends,omitempty"`
	Routes         []Route   `json:"routes,omitempty"`
	StreamingMode  bool      `json:"streaming_mode,omitempty"`
	WebSocket      bool      `json:"websocket,omitempty"`
	WebSocketPath  string    `json:"websocket_path,omitempty"`
	ForceHTTPS     bool      `json:"force_https,omitempty"`
	Listeners      []string  `json:"listeners,omitempty"`
	DefensePreset  string    `json:"defense_preset,omitempty"`
	HeaderPreset   string    `json:"header_preset,omitempty"`
	AutoSSL        bool      `json:"auto_ssl,omitempty"`
	Enabled        *bool     `json:"enabled,omitempty"`
}

// Manager manages site metadata, docroots, .htaccess files, and OLS vhost wiring.
type Manager struct {
	Store              *store.Store
	Cfg                config.Config
	Tx                 *olsconf.Transaction
	AccessListResolver func(id string) (*accesslist.AccessList, error)
}

func (m *Manager) listManaged() ([]Site, error) {
	var ds sitesDiskStore
	if err := m.Store.ReadJSON(sitesFile, &ds); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []Site{}, nil
		}
		return nil, err
	}
	out := make([]Site, 0, len(ds.Sites))
	for _, rec := range ds.Sites {
		enabled := true
		if rec.Enabled != nil {
			enabled = *rec.Enabled
		}
		s := Site{
			Name:          rec.Name,
			Domain:        rec.Domain,
			Domains:       rec.Domains,
			Template:      rec.Template,
			Profile:       rec.Profile,
			ManagedState:  rec.ManagedState,
			Enabled:       enabled,
			Listeners:     rec.Listeners,
			Upstreams:     rec.Upstreams,
			Routes:        rec.Routes,
			StreamingMode: rec.StreamingMode,
			WebSocketPath: rec.WebSocketPath,
			ForceHTTPS:    rec.ForceHTTPS,
			DefensePreset: rec.DefensePreset,
			AccessListID:  rec.AccessListID,
			HeaderPreset:  rec.HeaderPreset,
			PHPVersion:    rec.PHPVersion,
			Generation:    rec.Generation,
			DocRoot:       rec.DocRoot,
			VHRoot:        rec.VHRoot,
			VHConfPath:    rec.VHConfPath,
			UpstreamPort:  rec.UpstreamPort,
			SSLEnabled:    rec.SSLEnabled,
			CertPath:      rec.CertPath,
			KeyPath:       rec.KeyPath,
			CreatedAt:     rec.CreatedAt,
		}
		normalizeSiteFields(&s)
		out = append(out, s)
	}
	return out, nil
}

func normalizeSiteFields(s *Site) {
	if s.Domain == "" && len(s.Domains) > 0 {
		s.Domain = s.Domains[0]
	}
	if len(s.Domains) == 0 && s.Domain != "" {
		s.Domains = []string{s.Domain}
	} else if s.Domain != "" && len(s.Domains) > 0 && !strings.EqualFold(s.Domains[0], s.Domain) {
		dedup := []string{s.Domain}
		for _, d := range s.Domains {
			if !strings.EqualFold(d, s.Domain) {
				dedup = append(dedup, d)
			}
		}
		s.Domains = dedup
	}
	if s.ManagedState == "" {
		s.ManagedState = ManagedStateManaged
	}
	if s.Profile == "" {
		s.Profile = defaultProfileForTemplate(s.Template)
	}
	ensureBackendIDs(s.Name, s.Upstreams)
}

func (m *Manager) saveManaged(sites []Site) error {
	clean := make([]Site, len(sites))
	for i, s := range sites {
		s.SSLDaysLeft = nil
		clean[i] = s
	}
	return m.Store.WriteJSON(sitesFile, sitesStore{Sites: clean})
}

// List returns all sites persisted in sites.json (normalized for v3.1 fields).
func (m *Manager) List() ([]Site, error) {
	return m.listManaged()
}

// ListSites merges sites.json with live virtualhost blocks from httpd_config.conf.
// Native OLS virtualhosts absent from sites.json are returned read-only as ManagedStateImported
// without duplicating them into sites.json.
func (m *Manager) ListSites() ([]Site, error) {
	managed, err := m.listManaged()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]int, len(managed))
	for i := range managed {
		byName[managed[i].Name] = i
		enrichCertDaysLeft(&managed[i])
	}

	httpdBytes, _, _, rerr := olsconf.ReadConfigWithETag(m.Cfg.OLSConfigPath())
	if rerr == nil {
		if doc, perr := olsconf.Parse(string(httpdBytes)); perr == nil {
			listenerMaps := collectVHostListeners(doc)
			for i := range managed {
				if lm := listenerMaps[managed[i].Name]; len(lm.listeners) > 0 {
					managed[i].Listeners = lm.listeners
				}
			}
			for _, vh := range doc.ListAllVHosts() {
				if _, exists := byName[vh.Name]; exists {
					continue
				}
				imp, ok := buildImportedSiteChecked(m.Cfg.OLSRoot, vh, listenerMaps[vh.Name])
				if !ok {
					continue
				}
				enrichCertDaysLeft(&imp)
				managed = append(managed, imp)
			}
		}
	}
	return managed, nil
}

// Get returns a single managed or imported site by name.
func (m *Manager) Get(name string) (Site, error) {
	managed, err := m.listManaged()
	if err != nil {
		return Site{}, err
	}
	for _, s := range managed {
		if s.Name == name {
			enrichCertDaysLeft(&s)
			return s, nil
		}
	}
	all, err := m.ListSites()
	if err != nil {
		return Site{}, err
	}
	for _, s := range all {
		if s.Name == name {
			return s, nil
		}
	}
	return Site{}, ErrSiteNotFound
}

// Create provisions docroot, template .htaccess, vhconf.conf with managed ACME context,
// and registers the vhost + HTTP listener mapping via the atomic multi-file OLS transaction.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (Site, error) {
	st, _, err := m.CreateWithWarnings(ctx, req)
	return st, err
}

// CreateWithWarnings is like Create and also returns non-fatal advisory warnings.
func (m *Manager) CreateWithWarnings(ctx context.Context, req CreateRequest) (Site, []string, error) {
	return m.createWithWarningsOpts(ctx, req, false, false)
}

func (m *Manager) createWithWarningsOpts(ctx context.Context, req CreateRequest, streamingExplicit, wsExplicit bool) (Site, []string, error) {
	siteObj, enableWS, warnings, err := m.prepareCreateSite(req, streamingExplicit, wsExplicit)
	if err != nil {
		return Site{}, nil, err
	}

	var created Site
	err = m.Store.LockFile(sitesLock, func() error {
		existing, lerr := m.listManaged()
		if lerr != nil {
			return lerr
		}
		for _, s := range existing {
			if s.Name == siteObj.Name {
				return ErrSiteExists
			}
		}

		vhRoot := filepath.Join(m.Cfg.SitesRoot, siteObj.Name)
		docRoot := filepath.Join(vhRoot, "public")
		vhConfDir := filepath.Join(m.Cfg.OLSVHostsDir(), siteObj.Name)
		vhConfPath := filepath.Join(vhConfDir, "vhconf.conf")

		for _, checkPath := range []string{vhRoot, docRoot, vhConfDir, vhConfPath} {
			if _, serr := os.Lstat(checkPath); serr == nil {
				return fmt.Errorf("%w: refusing to overwrite existing path %s", ErrConflict, checkPath)
			} else if !errors.Is(serr, os.ErrNotExist) {
				return fmt.Errorf("stat %s: %w", checkPath, serr)
			}
		}
		if derr := config.EnsureACMEChallengeDir(m.Cfg.EffectiveACMEWebroot()); derr != nil {
			return derr
		}

		var createdVHRoot, createdVHConfDir bool
		cleanup := func() {
			if createdVHRoot {
				_ = os.RemoveAll(vhRoot) //nolint:errcheck // best-effort rollback cleanup
			}
			if createdVHConfDir {
				_ = os.RemoveAll(vhConfDir) //nolint:errcheck // best-effort rollback cleanup
			}
		}

		if merr := mkdirAllExact(docRoot, vhRoot, 0o755); merr != nil {
			return fmt.Errorf("create docroot: %w", merr)
		}
		createdVHRoot = true
		if merr := mkdirAllExact(vhConfDir, vhConfDir, 0o755); merr != nil {
			cleanup()
			return fmt.Errorf("create vhost conf dir: %w", merr)
		}
		createdVHConfDir = true

		if werr := writeInitialSiteFiles(siteObj, docRoot); werr != nil {
			cleanup()
			return werr
		}

		siteObj.DocRoot = docRoot
		siteObj.VHRoot = vhRoot
		siteObj.VHConfPath = vhConfPath

		vhConf, berr := buildVHConfFromSite(siteObj, enableWS, siteObj.WebSocketPath, m.Cfg.ACMEChallengeDir(), m.Cfg.OLSRoot)
		if berr != nil {
			cleanup()
			return berr
		}
		if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
			cleanup()
			return fmt.Errorf("generated vhconf failed round-trip: %w", verr)
		}

		httpdConfPath := m.Cfg.OLSConfigPath()
		origBytes, origHTTPDETag, _, rerr := olsconf.ReadConfigWithETag(httpdConfPath)
		httpdMustNotExist := false
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				cleanup()
				return fmt.Errorf("read httpd_config.conf: %w", rerr)
			}
			httpdMustNotExist = true
		}
		doc, perr := olsconf.Parse(string(origBytes))
		if perr != nil {
			cleanup()
			return fmt.Errorf("parse httpd_config.conf: %w", perr)
		}
		if aerr := doc.AddVHostBlockChecked(siteObj.Name, vhRoot, vhConfPath); aerr != nil {
			cleanup()
			return fmt.Errorf("%w: %w", ErrValidation, aerr)
		}
		if lerr := bindSiteListeners(doc, siteObj); lerr != nil {
			cleanup()
			return lerr
		}
		updatedHTTPD := olsconf.Render(doc)

		httpdChange := olsconf.FileChange{
			Path:         httpdConfPath,
			Content:      []byte(updatedHTTPD),
			Perm:         0o644,
			MustNotExist: httpdMustNotExist,
		}
		if !httpdMustNotExist {
			httpdChange.ExpectedSHA256 = origHTTPDETag
		}

		var applyRes olsconf.MultiApplyResult
		if m.Tx != nil {
			var aerr error
			applyRes, aerr = m.Tx.ApplyMulti(ctx, olsconf.MultiApplyRequest{
				Changes: []olsconf.FileChange{
					{Path: vhConfPath, Content: []byte(vhConf), Perm: 0o644, MustNotExist: true},
					httpdChange,
				},
				Note:       "create site " + siteObj.Name,
				SkipReload: m.Tx.SkipReload,
			})
			if aerr != nil {
				if applyRes.RolledBack || applyRes.SnapshotID == "" {
					cleanup()
				}
				return aerr
			}
		} else {
			if werr := store.AtomicWrite(vhConfPath, []byte(vhConf), 0o644); werr != nil {
				cleanup()
				return fmt.Errorf("write vhconf.conf: %w", werr)
			}
		}

		siteObj.CreatedAt = time.Now().UTC().Format(time.RFC3339)
		if siteObj.Generation == 0 {
			siteObj.Generation = 1
		}
		existing = append(existing, siteObj)
		if werr := m.saveManaged(existing); werr != nil {
			if m.Tx != nil && applyRes.SnapshotID != "" {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if rbRes, rbErr := m.Tx.RollbackMulti(rbCtx, applyRes.SnapshotID); rbErr != nil {
					return fmt.Errorf("persist %s: %w (compensating rollback of snapshot %s failed: %w; rolled_back=%v)",
						sitesFile, werr, applyRes.SnapshotID, rbErr, rbRes.RolledBack)
				}
				cleanup()
				return fmt.Errorf("persist %s (rolled back httpd_config.conf): %w", sitesFile, werr)
			}
			cleanup()
			return fmt.Errorf("persist %s (no snapshot available to roll back httpd_config.conf): %w", sitesFile, werr)
		}
		created = siteObj
		return nil
	})
	if err != nil {
		return Site{}, nil, err
	}
	return created, warnings, nil
}

func (m *Manager) prepareCreateSite(req CreateRequest, streamingExplicit, wsExplicit bool) (siteObj Site, enableWS bool, warnings []string, err error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !isValidSiteName(name) {
		return Site{}, false, nil, ErrBadSiteName
	}
	domains, derr := normalizeDomains(req.Domain, req.Domains)
	if derr != nil {
		return Site{}, false, nil, derr
	}
	profile, perr := ValidateProfile(req.Profile)
	if perr != nil {
		return Site{}, false, nil, perr
	}
	tpl := strings.ToLower(strings.TrimSpace(req.Template))
	if tpl == "" && profile != "" {
		if spec, ok := LookupProfileSpec(profile); ok {
			tpl = spec.Template
			if profile == ProfileCustom && (req.UpstreamPort > 0 || strings.TrimSpace(req.UpstreamTarget) != "" || len(req.Backends) > 0) {
				tpl = TemplateProxy
			}
		}
	}
	if tpl != TemplateStatic && tpl != TemplateWordPress && tpl != TemplateProxy {
		return Site{}, false, nil, ErrBadTemplate
	}
	if req.DefensePreset != "" {
		if _, ok := defense.Preset(req.DefensePreset); !ok {
			return Site{}, false, nil, validationf("unknown defense preset %q", req.DefensePreset)
		}
	}
	headerPreset, herr := ValidateHeaderPreset(req.HeaderPreset)
	if herr != nil {
		return Site{}, false, nil, herr
	}
	if werr := validateWebSocketPath(req.WebSocketPath); werr != nil {
		return Site{}, false, nil, werr
	}
	var expectedVHRoot, expectedDocRoot string
	if strings.TrimSpace(m.Cfg.SitesRoot) != "" {
		expectedVHRoot = filepath.Join(m.Cfg.SitesRoot, name)
		expectedDocRoot = filepath.Join(expectedVHRoot, "public")
	}
	routes, rerr := validateRoutesForSite(req.Routes, expectedVHRoot, expectedDocRoot)
	if rerr != nil {
		return Site{}, false, nil, rerr
	}
	listeners, lerr := normalizeListenerNamesStrict(req.Listeners)
	if lerr != nil {
		return Site{}, false, nil, lerr
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	s := Site{
		Name:          name,
		Domain:        domains[0],
		Domains:       domains,
		Template:      tpl,
		Profile:       profile,
		ManagedState:  ManagedStateManaged,
		Enabled:       enabled,
		Listeners:     listeners,
		StreamingMode: req.StreamingMode,
		WebSocketPath: req.WebSocketPath,
		ForceHTTPS:    req.ForceHTTPS,
		DefensePreset: strings.ToLower(strings.TrimSpace(req.DefensePreset)),
		HeaderPreset:  headerPreset,
		Generation:    1,
		UpstreamPort:  req.UpstreamPort,
		Routes:        routes,
	}

	if tpl == TemplateProxy || len(req.Backends) > 0 || strings.TrimSpace(req.UpstreamTarget) != "" {
		up, upPort, uerr := buildPrimaryUpstream(name, req.UpstreamTarget, req.UpstreamPort, req.Backends)
		if uerr != nil {
			return Site{}, false, nil, uerr
		}
		s.Upstreams = []Upstream{up}
		if upPort > 0 {
			s.UpstreamPort = upPort
		}
		if len(s.Routes) == 0 {
			s.Routes = []Route{{
				ID:        "root",
				MatchType: "prefix",
				Path:      "/",
				Action:    "proxy",
				Upstream:  up.Name,
				WebSocket: req.WebSocket,
			}}
		}
	}
	warnings = applyProfileDefaultsOpts(&s, streamingExplicit)

	enableWS = req.WebSocket
	if !wsExplicit && !enableWS {
		if spec, ok := LookupProfileSpec(s.Profile); ok && spec.EnableWebSocket {
			enableWS = true
		}
	}
	if enableWS && s.WebSocketPath == "" {
		s.WebSocketPath = "/ws"
	}
	return s, enableWS, warnings, nil
}

func buildPrimaryUpstream(siteName, target string, port int, backends []Backend) (Upstream, int, error) {
	var bes []Backend
	switch {
	case len(backends) > 0:
		norm, err := normalizeBackends(backends)
		if err != nil {
			return Upstream{}, 0, err
		}
		enabled := make([]Backend, 0, len(norm))
		for _, be := range norm {
			if be.Enabled {
				enabled = append(enabled, be)
			}
		}
		if len(enabled) == 0 {
			return Upstream{}, 0, validationf("proxy site requires at least one enabled backend")
		}
		if len(enabled) > 1 {
			if _, serr := normalizeLoadBalancerSlots(enabled); serr != nil {
				return Upstream{}, 0, serr
			}
		}
		bes = norm
	case strings.TrimSpace(target) != "":
		be, err := ParseTarget(target)
		if err != nil {
			return Upstream{}, 0, err
		}
		id, ierr := newBackendID()
		if ierr != nil {
			return Upstream{}, 0, ierr
		}
		be.ID = id
		bes = []Backend{be}
	case port >= 1 && port <= 65535:
		id, ierr := newBackendID()
		if ierr != nil {
			return Upstream{}, 0, ierr
		}
		bes = []Backend{{ID: id, Scheme: "http", Address: "127.0.0.1", Port: port, Weight: 1, Enabled: true}}
	default:
		return Upstream{}, 0, validationf("proxy template requires upstream_port between 1 and 65535")
	}
	firstPort := port
	if firstPort == 0 && len(bes) > 0 && bes[0].Scheme != "uds" {
		firstPort = bes[0].Port
	}
	return Upstream{
		Name:     "proxy_" + siteName,
		Backends: bes,
	}, firstPort, nil
}

func normalizeDomains(primary string, extras []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) error {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			return nil
		}
		if err := config.ValidateWildcardOrDomain(d); err != nil {
			return fmt.Errorf("%w: %w", ErrValidation, err)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
		return nil
	}
	if err := add(primary); err != nil {
		return nil, err
	}
	for _, ex := range extras {
		if err := add(ex); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, validationf("at least one valid domain is required")
	}
	return out, nil
}

func normalizeListenerNamesStrict(names []string) ([]string, error) {
	if names == nil {
		return nil, nil
	}
	seen := make(map[string]bool, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		if raw == "" {
			continue
		}
		if hasUnsafeConfigChars(raw) {
			return nil, validationf("invalid listener name %q", raw)
		}
		if err := validateSafeOLSName(raw); err != nil {
			return nil, validationf("invalid listener name %q", raw)
		}
		key := strings.ToLower(raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, raw)
	}
	return out, nil
}

func canonicalBuiltinListener(name string) (canonName, address, secure string, ok bool) {
	switch strings.ToLower(name) {
	case "http":
		return "HTTP", "*:80", "0", true
	case "ssl":
		return "SSL", "*:443", "1", true
	case "default":
		return "Default", "*:8088", "0", true
	default:
		return "", "", "", false
	}
}

func bindSiteListeners(doc *olsconf.Document, s Site) error {
	if !s.Enabled {
		if err := doc.SetVHostListenerMappings(s.Name, nil); err != nil {
			return fmt.Errorf("%w: %w", ErrValidation, err)
		}
		return nil
	}
	doms := strings.Join(s.Domains, ", ")
	if len(s.Listeners) == 0 {
		if err := doc.EnsureListenerMapChecked("HTTP", "*:80", "0", s.Name, doms); err != nil {
			return fmt.Errorf("%w: %w", ErrValidation, err)
		}
		return nil
	}

	// Pre-validate every requested listener before mutating doc.
	type resolvedListener struct {
		name      string
		create    bool
		address   string
		secure    string
		canonName string
	}
	resolved := make([]resolvedListener, 0, len(s.Listeners))
	for _, raw := range s.Listeners {
		lnName := strings.TrimSpace(raw)
		if lnName == "" || hasUnsafeConfigChars(raw) {
			return validationf("invalid listener name %q", raw)
		}
		if err := validateSafeOLSName(lnName); err != nil {
			return err
		}
		if blk := doc.FindBlock("listener", lnName); blk != nil {
			resolved = append(resolved, resolvedListener{name: blk.Value})
			continue
		}
		canon, addr, sec, ok := canonicalBuiltinListener(lnName)
		if !ok {
			return validationf("listener %q does not exist", lnName)
		}
		resolved = append(resolved, resolvedListener{
			name:      canon,
			create:    true,
			address:   addr,
			secure:    sec,
			canonName: canon,
		})
	}

	bindings := make([]olsconf.ListenerBinding, 0, len(resolved))
	for _, rl := range resolved {
		if rl.create && doc.FindBlock("listener", rl.canonName) == nil {
			if err := doc.UpsertListener(olsconf.ListenerConfig{
				Name:    rl.canonName,
				Address: rl.address,
				Secure:  rl.secure,
			}); err != nil {
				return fmt.Errorf("%w: %w", ErrValidation, err)
			}
		}
		bindings = append(bindings, olsconf.ListenerBinding{
			ListenerName: rl.name,
			Domains:      doms,
		})
	}
	if err := doc.SetVHostListenerMappings(s.Name, bindings); err != nil {
		return fmt.Errorf("%w: %w", ErrValidation, err)
	}
	return nil
}

func writeInitialSiteFiles(s Site, docRoot string) error {
	htContent := renderInitialHtaccess(s)
	if werr := writeConfinedFile(docRoot, ".htaccess", []byte(htContent)); werr != nil {
		return fmt.Errorf("write .htaccess: %w", werr)
	}
	if s.Template == TemplateStatic {
		escapedDomain := html.EscapeString(s.Domain)
		indexHTML := fmt.Sprintf("<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1></body></html>\n", escapedDomain, escapedDomain)
		if werr := writeConfinedFile(docRoot, "index.html", []byte(indexHTML)); werr != nil {
			return fmt.Errorf("write index.html: %w", werr)
		}
	}
	if s.Template == TemplateWordPress {
		if _, serr := os.Lstat(filepath.Join(docRoot, "index.php")); errors.Is(serr, os.ErrNotExist) {
			escapedDomain := html.EscapeString(s.Domain)
			label := "WordPress PHP/LSPHP ready — upload WordPress core to begin."
			if s.Profile == ProfilePHP {
				label = "PHP/LSPHP site ready — upload your application files to begin."
			}
			indexPHP := fmt.Sprintf("<?php header('Content-Type: text/html; charset=utf-8'); ?><!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>%s</p></body></html>\n", escapedDomain, escapedDomain, label)
			if werr := writeConfinedFile(docRoot, "index.php", []byte(indexPHP)); werr != nil {
				return fmt.Errorf("write index.php: %w", werr)
			}
		}
		if s.Profile != ProfilePHP {
			uploadsDir := filepath.Join(docRoot, "wp-content", "uploads")
			if merr := mkdirAllExact(uploadsDir, filepath.Join(docRoot, "wp-content"), 0o755); merr != nil {
				return fmt.Errorf("create wp uploads dir: %w", merr)
			}
			if werr := writeConfinedFile(uploadsDir, ".htaccess", []byte(wpUploadsHtaccess)); werr != nil {
				return fmt.Errorf("write wp uploads .htaccess: %w", werr)
			}
		}
	}
	return nil
}

func renderInitialHtaccess(s Site) string {
	var base string
	switch s.Profile {
	case ProfilePHP:
		base = "# Managed by litehttpd-admin (PHP template)\nOptions -Indexes\nDirectoryIndex index.php index.html\n"
	case ProfileSPA:
		base = templateHtaccess(TemplateStatic)
	case ProfileStatic:
		base = "# Managed by litehttpd-admin (Static template)\nOptions -Indexes\n"
	default:
		base = templateHtaccess(s.Template)
	}
	if spec, ok := LookupProfileSpec(s.Profile); ok && spec.DisableDynCache {
		base += "\n<IfModule LiteSpeed>\n  CacheLookup off\n</IfModule>\nCacheDisable /\nHeader always set Cache-Control \"no-cache, no-transform\"\n"
	}
	if s.ForceHTTPS {
		base += "\n" + renderForceHTTPSBlock()
	}
	if s.DefensePreset != "" {
		if pol, ok := defense.Preset(s.DefensePreset); ok {
			base = defense.MergeManagedBlock(base, pol)
		}
	}
	return base
}

// Delete removes the site's vhost registration, managed proxy extprocessors, and metadata
// (preserving user docroot files).
func (m *Manager) Delete(ctx context.Context, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	return m.Store.LockFile(sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i, s := range sites {
			if s.Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}

		httpdConfPath := m.Cfg.OLSConfigPath()
		origBytes, origETag, _, rerr := olsconf.ReadConfigWithETag(httpdConfPath)
		var applyRes olsconf.ApplyResult
		applied := false
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("read httpd_config.conf: %w", rerr)
			}
		} else {
			doc, perr := olsconf.Parse(string(origBytes))
			if perr != nil {
				return perr
			}
			removed := doc.RemoveVHostBlock(name)
			// Clean up any matching top-level proxy extprocessors if present.
			if doc.DeleteExtProcessor("proxy_" + name) {
				removed = true
			}
			for _, ep := range doc.ListExtProcessors() {
				if strings.HasPrefix(ep.Name, "proxy_"+name+"_b") {
					if doc.DeleteExtProcessor(ep.Name) {
						removed = true
					}
				}
			}
			if removed && m.Tx != nil {
				var aerr error
				applyRes, aerr = m.Tx.Apply(ctx, olsconf.ApplyRequest{
					TargetPath:   httpdConfPath,
					Candidate:    olsconf.Render(doc),
					ExpectedETag: origETag,
					Note:         "delete site " + name,
				})
				if aerr != nil {
					return aerr
				}
				applied = true
			}
		}

		sites = append(sites[:idx], sites[idx+1:]...)
		if werr := m.saveManaged(sites); werr != nil {
			if applied && applyRes.SnapshotID != "" {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if rbRes, rbErr := m.Tx.Rollback(rbCtx, applyRes.SnapshotID, applyRes.NewETag); rbErr != nil {
					return fmt.Errorf("persist %s: %w (compensating rollback of snapshot %s failed: %w; rolled_back=%v; rollback_err=%s)",
						sitesFile, werr, applyRes.SnapshotID, rbErr, rbRes.RolledBack, rbRes.RollbackErr)
				}
				return fmt.Errorf("persist %s (rolled back httpd_config.conf): %w", sitesFile, werr)
			}
			return werr
		}
		return nil
	})
}

// AttachSSL updates a site's vhconf.conf with issued certificate paths and maps port 443.
func (m *Manager) AttachSSL(ctx context.Context, name, certPath, keyPath string) (Site, error) {
	var out Site
	err := m.Store.LockFile(sitesLock, func() error {
		sites, err := m.listManaged()
		if err != nil {
			return err
		}
		idx := -1
		for i, s := range sites {
			if s.Name == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return ErrSiteNotFound
		}
		s := sites[idx]
		vhBytes, vhETag, _, err := olsconf.ReadConfigWithETag(s.VHConfPath)
		if err != nil {
			return err
		}
		vhDoc, err := olsconf.Parse(string(vhBytes))
		if err != nil {
			return err
		}
		if err := vhDoc.EnsureACMEContext(m.Cfg.ACMEChallengeDir()); err != nil {
			return err
		}
		if err := vhDoc.UpdateVHostSSL(certPath, keyPath); err != nil {
			return err
		}
		var vhRes olsconf.ApplyResult
		if m.Tx != nil {
			var aerr error
			vhRes, aerr = m.Tx.Apply(ctx, olsconf.ApplyRequest{
				TargetPath:   s.VHConfPath,
				Candidate:    olsconf.Render(vhDoc),
				ExpectedETag: vhETag,
				Note:         "attach SSL " + s.Domain,
			})
			if aerr != nil {
				return aerr
			}
		}

		rollbackVH := func() error {
			if m.Tx == nil || vhRes.SnapshotID == "" {
				return nil
			}
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			rbRes, rbErr := m.Tx.Rollback(rbCtx, vhRes.SnapshotID, vhRes.NewETag)
			if rbErr != nil {
				return fmt.Errorf("rollback vhconf snapshot %s failed: %w (rolled_back=%v; rollback_err=%s)",
					vhRes.SnapshotID, rbErr, rbRes.RolledBack, rbRes.RollbackErr)
			}
			return nil
		}

		httpdConfPath := m.Cfg.OLSConfigPath()
		hBytes, hETag, _, hErr := olsconf.ReadConfigWithETag(httpdConfPath)
		if hErr != nil {
			if rbErr := rollbackVH(); rbErr != nil {
				return fmt.Errorf("read httpd_config.conf for 443 listener map: %w (%w)", hErr, rbErr)
			}
			return fmt.Errorf("read httpd_config.conf for 443 listener map: %w", hErr)
		}
		hDoc, perr := olsconf.Parse(string(hBytes))
		if perr != nil {
			if rbErr := rollbackVH(); rbErr != nil {
				return fmt.Errorf("parse httpd_config.conf for 443 listener map: %w (%w)", perr, rbErr)
			}
			return fmt.Errorf("parse httpd_config.conf for 443 listener map: %w", perr)
		}
		doms := strings.Join(s.Domains, ", ")
		if doms == "" {
			doms = s.Domain
		}
		if err := hDoc.EnsureListenerMapChecked("SSL", "*:443", "1", s.Name, doms); err != nil {
			if rbErr := rollbackVH(); rbErr != nil {
				return fmt.Errorf("%w: map 443 SSL listener: %w (%w)", ErrValidation, err, rbErr)
			}
			return fmt.Errorf("%w: map 443 SSL listener: %w", ErrValidation, err)
		}
		if err := hDoc.EnsureListenerDefaultSSL(443, certPath, keyPath); err != nil {
			if rbErr := rollbackVH(); rbErr != nil {
				return fmt.Errorf("%w: default 443 SSL cert: %w (%w)", ErrValidation, err, rbErr)
			}
			return fmt.Errorf("%w: default 443 SSL cert: %w", ErrValidation, err)
		}
		var httpdRes olsconf.ApplyResult
		if m.Tx != nil {
			var aerr error
			httpdRes, aerr = m.Tx.Apply(ctx, olsconf.ApplyRequest{
				TargetPath:   httpdConfPath,
				Candidate:    olsconf.Render(hDoc),
				ExpectedETag: hETag,
				Note:         "map 443 SSL " + s.Domain,
			})
			if aerr != nil {
				if httpdRes.RolledBack || (httpdRes.SnapshotID == "" && httpdRes.RollbackErr == "") {
					if rbErr := rollbackVH(); rbErr != nil {
						return fmt.Errorf("map 443 SSL listener: %w (%w)", aerr, rbErr)
					}
				}
				return fmt.Errorf("map 443 SSL listener: %w", aerr)
			}
		}

		s.SSLEnabled = true
		s.CertPath = certPath
		s.KeyPath = keyPath
		s.Generation++
		sites[idx] = s
		if err := m.saveManaged(sites); err != nil {
			var rbErrs []string
			httpdRolledBack := true
			if m.Tx != nil && httpdRes.SnapshotID != "" {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if rbRes, rbErr := m.Tx.Rollback(rbCtx, httpdRes.SnapshotID, httpdRes.NewETag); rbErr != nil {
					httpdRolledBack = false
					rbErrs = append(rbErrs, fmt.Sprintf("rollback httpd_config.conf snapshot %s: %v (rolled_back=%v; rollback_err=%s)",
						httpdRes.SnapshotID, rbErr, rbRes.RolledBack, rbRes.RollbackErr))
				}
			}
			if httpdRolledBack {
				if rbErr := rollbackVH(); rbErr != nil {
					rbErrs = append(rbErrs, rbErr.Error())
				}
			} else if vhRes.SnapshotID != "" {
				rbErrs = append(rbErrs, fmt.Sprintf("kept vhconf snapshot %s because httpd_config.conf rollback failed", vhRes.SnapshotID))
			}
			if len(rbErrs) > 0 {
				return fmt.Errorf("persist %s: %w (compensating rollback errors: %s)", sitesFile, err, strings.Join(rbErrs, "; "))
			}
			return err
		}
		enrichCertDaysLeft(&s)
		out = s
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	return out, nil
}

// ReadConfinedFile reads relPath inside rootDir via os.OpenRoot + Lstat/regular/nlink checks.
func ReadConfinedFile(rootDir, relPath string, maxBytes int64) ([]byte, error) {
	if err := ValidateRelPath(relPath); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	linfo, err := root.Lstat(relPath)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", relPath)
	}
	if st, ok := linfo.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, fmt.Errorf("%s has unexpected link count %d", relPath, st.Nlink)
	}

	f, err := root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // best-effort file close
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", relPath)
	}
	if !os.SameFile(linfo, info) {
		return nil, fmt.Errorf("%s changed during open", relPath)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		return nil, fmt.Errorf("%s has unexpected link count %d", relPath, st.Nlink)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds max size %d", relPath, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s grew past max size %d", relPath, maxBytes)
	}
	return data, nil
}

// WriteConfinedHtaccess writes .htaccess safely inside rootDir using os.OpenRoot + regular/nlink checks.
func WriteConfinedHtaccess(rootDir, relPath string, content []byte) error {
	if err := ValidateRelPath(relPath); err != nil {
		return err
	}
	if filepath.Base(relPath) != ".htaccess" {
		return errors.New("only .htaccess files may be edited here")
	}
	if int64(len(content)) > MaxHtaccessBytes {
		return fmt.Errorf("file exceeds max size %d", MaxHtaccessBytes)
	}
	return writeConfinedFile(rootDir, relPath, content)
}

func writeConfinedFile(rootDir, relPath string, content []byte) error {
	const perm = 0o644
	if err := ValidateRelPath(relPath); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() //nolint:errcheck // best-effort dir handle close

	if info, lerr := root.Lstat(relPath); lerr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", relPath)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
			return fmt.Errorf("%s has unexpected link count %d", relPath, st.Nlink)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}

	tmpName := filepath.Join(filepath.Dir(relPath), fmt.Sprintf(".%s.tmp-%d", filepath.Base(relPath), time.Now().UnixNano()))
	if filepath.Dir(relPath) == "." {
		tmpName = fmt.Sprintf(".%s.tmp-%d", filepath.Base(relPath), time.Now().UnixNano())
	}
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName) //nolint:errcheck // best-effort temp cleanup
		}
	}()
	if _, err := f.Write(content); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	if err := f.Chmod(perm); err != nil { //nolint:gosec // G302: site files (.htaccess, index.html, fullchain.pem) require caller-specified mode under UMask=0077
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close() //nolint:errcheck // best-effort close on error path
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpName, relPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// mkdirAllExact creates targetDir and ensures dirs from chmodFrom..targetDir
// have explicit mode perm even under restrictive systemd UMask=0077.
func mkdirAllExact(targetDir, chmodFrom string, perm os.FileMode) error {
	if err := os.MkdirAll(targetDir, perm); err != nil {
		return err
	}
	for cur := targetDir; ; cur = filepath.Dir(cur) {
		if err := os.Chmod(cur, perm); err != nil { //nolint:gosec // G302: site dir must be traversable by OLS worker under UMask=0077
			return err
		}
		if cur == chmodFrom || filepath.Dir(cur) == cur {
			break
		}
	}
	return nil
}

// ValidateRelPath rejects empty, absolute, NUL-containing, or parent-traversing relative paths.
func ValidateRelPath(rel string) error {
	if rel == "" || filepath.IsAbs(rel) || strings.ContainsRune(rel, 0) {
		return errors.New("path must be relative and non-empty")
	}
	clean := filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return errors.New("path traversal rejected")
	}
	return nil
}

func templateHtaccess(tpl string) string {
	switch tpl {
	case TemplateWordPress:
		return `# Managed by litehttpd-admin (WordPress template)
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]

# Exclude search queries from LSCache
<IfModule LiteSpeed>
  CacheLookup on
  RewriteCond %{QUERY_STRING} (^|&)s= [NC]
  RewriteRule .* - [E=Cache-Control:no-cache]
</IfModule>

Options -Indexes
`
	case TemplateProxy:
		// Do NOT emit `Options -Indexes` on Reverse Proxy sites: the empty local
		// docRoot has no index.html, and mod_htaccess evaluates Options -Indexes
		// at URI_MAP before OLS hands `/` off to `context / { type proxy }`,
		// which would turn every reverse-proxy homepage into HTTP 403.
		return "# Managed by litehttpd-admin (Reverse Proxy template)\n"
	default:
		return `# Managed by litehttpd-admin (Static / SPA template)
Options -Indexes
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ /index.html [L]
`
	}
}

const wpUploadsHtaccess = `# Block PHP execution inside wp-content/uploads/
<FilesMatch "\.(php|phtml|php[0-9])$">
  Require all denied
</FilesMatch>
`

func detectLSPHPPath(olsRoot string) string {
	if olsRoot == "" {
		return "$SERVER_ROOT/fcgi-bin/lsphp"
	}
	candidates := []string{
		filepath.Join(olsRoot, "lsphp84", "bin", "lsphp"),
		filepath.Join(olsRoot, "lsphp83", "bin", "lsphp"),
		filepath.Join(olsRoot, "lsphp82", "bin", "lsphp"),
		filepath.Join(olsRoot, "lsphp81", "bin", "lsphp"),
		filepath.Join(olsRoot, "fcgi-bin", "lsphp"),
	}
	for _, cand := range candidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return "$SERVER_ROOT/fcgi-bin/lsphp"
}

func buildVHConfFromSite(s Site, enableWS bool, wsPath, acmeChallengeDir, olsRoot string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "docRoot                   %s\n", s.DocRoot)
	b.WriteString("enableGzip                1\n")
	b.WriteString("enableBr                  1\n")

	var proxyBuf strings.Builder
	var stripRules []string
	if len(s.Upstreams) > 0 {
		var err error
		stripRules, err = writeProxyBlocks(&proxyBuf, s, enableWS, wsPath)
		if err != nil {
			return "", err
		}
	}

	b.WriteString("\nrewrite {\n")
	b.WriteString("  enable                  1\n")
	b.WriteString("  autoLoadHtaccess        0\n")
	if len(stripRules) > 0 {
		rulesBody := renderStripPrefixBlock(stripRules)
		writeHeredocOrSingle(&b, "rules", "END_rules", rulesBody)
	}
	b.WriteString("}\n")
	b.WriteString("\nallowOverride             255\n")
	b.WriteString("\ncontext /.well-known/acme-challenge/ {\n")
	b.WriteString("  type                    static\n")
	fmt.Fprintf(&b, "  location                %s\n", acmeChallengeDir)
	b.WriteString("  allowBrowse             1\n")
	b.WriteString("  enableRewrite           0\n")
	b.WriteString("  autoLoadHtaccess        0\n")
	b.WriteString("  allowOverride           0\n")
	b.WriteString("}\n")

	if s.Template == TemplateWordPress {
		lsphpPath := detectLSPHPPath(olsRoot)
		fmt.Fprintf(&b, "\nextprocessor lsphp_%s {\n", s.Name)
		b.WriteString("  type                    lsapi\n")
		fmt.Fprintf(&b, "  address                 uds://tmp/lshttpd/lsphp_%s.sock\n", s.Name)
		fmt.Fprintf(&b, "  path                    %s\n", lsphpPath)
		b.WriteString("  autoStart               1\n")
		b.WriteString("  maxConns                35\n")
		b.WriteString("  instances               1\n")
		b.WriteString("  persistConn             0\n")
		b.WriteString("  env                     PHP_LSAPI_CHILDREN=35\n")
		b.WriteString("}\n")
		b.WriteString("\nscripthandler {\n")
		fmt.Fprintf(&b, "  add                     lsapi:lsphp_%s php\n", s.Name)
		b.WriteString("}\n")
	}

	if proxyBuf.Len() > 0 {
		b.WriteString(proxyBuf.String())
	}
	return b.String(), nil
}

func renderStripPrefixBlock(rules []string) string {
	return stripPrefixBegin + "\n" + strings.Join(rules, "\n") + "\n" + stripPrefixEnd
}

func renderForceHTTPSBlock() string {
	return forceHTTPSBegin + "\nRewriteEngine On\nRewriteCond %{HTTPS} !=on\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n" + forceHTTPSEnd + "\n"
}

func writeHeredocOrSingle(b *strings.Builder, key, baseMarker, value string) {
	if !strings.Contains(value, "\n") {
		fmt.Fprintf(b, "  %-23s %s\n", key, value)
		return
	}
	marker := olsconf.SafeHeredocMarker(baseMarker, value)
	fmt.Fprintf(b, "  %-23s <<<%s\n", key, marker)
	b.WriteString(value)
	fmt.Fprintf(b, "\n  %s\n", marker)
}

func resolveRouteProxyHandler(s Site, idx int, rt Route) (handlerName string, extraUp *Upstream, err error) {
	primaryHandler := ""
	var primaryUp *Upstream
	if len(s.Upstreams) > 0 {
		primaryUp = &s.Upstreams[0]
		primaryHandler = primaryUp.Name
	}
	handler := rt.Upstream
	if handler == "" {
		handler = primaryHandler
	}
	target := rt.Target
	if target == "" {
		return handler, nil, nil
	}
	be, perr := ParseTarget(target)
	if perr != nil {
		return "", nil, perr
	}
	targetURL := FormatBackendURL(be)
	// Reuse matching upstream if it has a single backend with the exact same URL.
	for i := range s.Upstreams {
		up := &s.Upstreams[i]
		if (rt.Upstream == "" || up.Name == rt.Upstream) && len(up.Backends) == 1 && FormatBackendURL(up.Backends[0]) == targetURL {
			return up.Name, nil, nil
		}
	}
	name := fmt.Sprintf("ext_%s_r%d", s.Name, idx)
	up := &Upstream{
		Name:     name,
		Backends: []Backend{be},
	}
	if primaryUp != nil {
		up.RespBuffer = primaryUp.RespBuffer
		up.InitTimeout = primaryUp.InitTimeout
		up.MaxConns = primaryUp.MaxConns
		up.PersistConn = primaryUp.PersistConn
	}
	return name, up, nil
}

func buildStripPrefixRule(routePath, handler string) string {
	prefix := strings.TrimRight(routePath, "/")
	if prefix == "" || handler == "" {
		return ""
	}
	return fmt.Sprintf("RewriteRule ^%s/?(.*)$ http://%s/$1 [P,L]", regexp.QuoteMeta(prefix), handler)
}

func writeProxyBlocks(b *strings.Builder, s Site, enableWS bool, wsPath string) ([]string, error) {
	return writeProxyBlocksFiltered(b, s, enableWS, wsPath, nil)
}

func writeProxyBlocksFiltered(b *strings.Builder, s Site, enableWS bool, wsPath string, ejected map[string]bool) ([]string, error) {
	spec, _ := LookupProfileSpec(s.Profile)
	lbHandlers := make(map[string]bool, len(s.Upstreams))
	for _, up := range s.Upstreams {
		isLB, err := writeUpstreamExtProcessorsFiltered(b, up, ejected)
		if err != nil {
			return nil, err
		}
		if isLB {
			lbHandlers[up.Name] = true
		}
	}
	routes := s.Routes
	if len(routes) == 0 && len(s.Upstreams) > 0 {
		routes = []Route{{ID: "root", MatchType: "prefix", Path: "/", Action: "proxy", Upstream: s.Upstreams[0].Name}}
	}
	var routeBuf strings.Builder
	var stripRules []string
	for i, rt := range routes {
		action := strings.ToLower(rt.Action)
		if action == "" {
			action = "proxy"
		}
		var handlerOverride string
		if action == "proxy" && rt.Target != "" {
			h, extraUp, err := resolveRouteProxyHandler(s, i, rt)
			if err != nil {
				return nil, err
			}
			handlerOverride = h
			if extraUp != nil {
				if isLB, err := writeUpstreamExtProcessorsFiltered(b, *extraUp, nil); err != nil {
					return nil, err
				} else if isLB {
					lbHandlers[extraUp.Name] = true
				}
			}
		}
		stripRule, err := writeRouteBlock(&routeBuf, s, rt, spec, handlerOverride, lbHandlers)
		if err != nil {
			return nil, err
		}
		if stripRule != "" {
			stripRules = append(stripRules, stripRule)
		}
	}
	b.WriteString(routeBuf.String())

	if enableWS && len(s.Upstreams) > 0 {
		firstEnabled := firstEnabledBackendFiltered(s.Upstreams[0], ejected)
		if firstEnabled != nil {
			path := wsPath
			if path == "" {
				path = s.WebSocketPath
			}
			if path == "" {
				path = "/ws"
			}
			if err := validateWebSocketPath(path); err != nil {
				return nil, err
			}
			fmt.Fprintf(b, "\nwebsocket %s {\n", path)
			fmt.Fprintf(b, "  address                 %s\n", FormatWebSocketAddress(*firstEnabled))
			b.WriteString("}\n")
		}
	} else if len(s.Upstreams) > 0 {
		for _, rt := range routes {
			if !rt.WebSocket || strings.EqualFold(rt.Action, "websocket") {
				continue
			}
			if be := firstEnabledBackendFiltered(s.Upstreams[0], ejected); be != nil {
				path := rt.Path
				if path == "" {
					path = "/ws"
				}
				if err := validateWebSocketPath(path); err != nil {
					return nil, err
				}
				fmt.Fprintf(b, "\nwebsocket %s {\n", path)
				fmt.Fprintf(b, "  address                 %s\n", FormatWebSocketAddress(*be))
				b.WriteString("}\n")
			}
		}
	}
	return stripRules, nil
}

func writeUpstreamExtProcessorsFiltered(b *strings.Builder, up Upstream, ejected map[string]bool) (bool, error) {
	enabled := make([]Backend, 0, len(up.Backends))
	for _, be := range up.Backends {
		if !be.Enabled {
			continue
		}
		if len(ejected) > 0 && be.ID != "" && ejected[be.ID] {
			continue
		}
		enabled = append(enabled, be)
	}
	if len(enabled) == 0 {
		return false, validationf("upstream %q has no surviving enabled backends", up.Name)
	}
	respBuf := up.RespBuffer
	if respBuf == "" {
		respBuf = "0"
	}
	initTO := up.InitTimeout
	if initTO <= 0 {
		initTO = 60
	}
	maxConns := up.MaxConns
	if maxConns <= 0 {
		maxConns = 100
	}
	persist := "0"
	if up.PersistConn {
		persist = "1"
	}
	if len(enabled) == 1 {
		fmt.Fprintf(b, "\nextprocessor %s {\n", up.Name)
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(b, "  address                 %s\n", FormatBackendURL(enabled[0]))
		fmt.Fprintf(b, "  maxConns                %d\n", maxConns)
		fmt.Fprintf(b, "  initTimeout             %d\n", initTO)
		b.WriteString("  retryTimeout            0\n")
		fmt.Fprintf(b, "  persistConn             %s\n", persist)
		fmt.Fprintf(b, "  respBuffer              %s\n", respBuf)
		b.WriteString("}\n")
		return false, nil
	}

	slots, err := normalizeLoadBalancerSlots(enabled)
	if err != nil {
		return false, err
	}
	workers := make([]string, 0, MaxLoadBalancerSlots)
	for i, be := range enabled {
		nodeName := fmt.Sprintf("%s_b%d", up.Name, i+1)
		fmt.Fprintf(b, "\nextprocessor %s {\n", nodeName)
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(b, "  address                 %s\n", FormatBackendURL(be))
		fmt.Fprintf(b, "  maxConns                %d\n", maxConns)
		fmt.Fprintf(b, "  initTimeout             %d\n", initTO)
		b.WriteString("  retryTimeout            0\n")
		fmt.Fprintf(b, "  persistConn             %s\n", persist)
		fmt.Fprintf(b, "  respBuffer              %s\n", respBuf)
		b.WriteString("}\n")
		for r := 0; r < slots[i]; r++ {
			workers = append(workers, "proxy::"+nodeName)
		}
	}
	fmt.Fprintf(b, "\nextprocessor %s {\n", up.Name)
	b.WriteString("  type                    loadbalancer\n")
	fmt.Fprintf(b, "  workers                 %s\n", strings.Join(workers, ","))
	b.WriteString("}\n")
	return true, nil
}

func writeRouteBlock(b *strings.Builder, s Site, rt Route, spec ProfileSpec, handlerOverride string, lbHandlers map[string]bool) (string, error) {
	path := rt.Path
	if path == "" {
		path = "/"
	}
	action := strings.ToLower(rt.Action)
	if action == "" {
		action = "proxy"
	}
	switch action {
	case "websocket":
		addr := rt.Target
		if addr == "" && len(s.Upstreams) > 0 {
			if be := firstEnabledBackend(s.Upstreams[0]); be != nil {
				addr = FormatWebSocketAddress(*be)
			}
		} else if addr != "" {
			be, err := parseWSTarget(addr)
			if err != nil {
				return "", err
			}
			addr = FormatWebSocketAddress(be)
		}
		if addr != "" {
			fmt.Fprintf(b, "\nwebsocket %s {\n", path)
			fmt.Fprintf(b, "  address                 %s\n", addr)
			b.WriteString("}\n")
		}
		return "", nil
	case "redirect":
		code := rt.StatusCode
		if code == 0 {
			code = 301
		}
		fmt.Fprintf(b, "\ncontext %s {\n", path)
		b.WriteString("  type                    redirect\n")
		fmt.Fprintf(b, "  statusCode              %d\n", code)
		if rt.Target != "" {
			fmt.Fprintf(b, "  location                %s\n", rt.Target)
		}
		if err := writeRouteExtraHeaders(b, rt.ExtraHeaders); err != nil {
			return "", err
		}
		b.WriteString("}\n")
		return "", nil
	case "static":
		loc, err := resolveStaticRouteLocation(rt.Target, s.VHRoot, s.DocRoot)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(b, "\ncontext %s {\n", path)
		b.WriteString("  type                    static\n")
		fmt.Fprintf(b, "  location                %s\n", loc)
		b.WriteString("  allowBrowse             1\n")
		if err := writeRouteExtraHeaders(b, rt.ExtraHeaders); err != nil {
			return "", err
		}
		b.WriteString("}\n")
		return "", nil
	case "deny":
		fmt.Fprintf(b, "\ncontext %s {\n", path)
		b.WriteString("  type                    static\n")
		fmt.Fprintf(b, "  location                %s\n", s.DocRoot)
		b.WriteString("  allowBrowse             0\n")
		b.WriteString("}\n")
		return "", nil
	default:
		handler := handlerOverride
		if handler == "" {
			handler = rt.Upstream
		}
		if handler == "" && len(s.Upstreams) > 0 {
			handler = s.Upstreams[0].Name
		}
		ctxType := "proxy"
		if lbHandlers[handler] {
			ctxType = "loadbalancer"
		}
		fmt.Fprintf(b, "\ncontext %s {\n", path)
		fmt.Fprintf(b, "  type                    %s\n", ctxType)
		fmt.Fprintf(b, "  handler                 %s\n", handler)
		charset := "off"
		if spec.AddDefaultCharset != "" {
			charset = spec.AddDefaultCharset
		}
		fmt.Fprintf(b, "  addDefaultCharset       %s\n", charset)
		stripRule := ""
		if rt.StripPrefix {
			b.WriteString("  # litehttpd:stripPrefix 1\n")
			stripRule = buildStripPrefixRule(path, handler)
		}
		if err := writeRouteExtraHeaders(b, mergePresetExtraHeaders(s.HeaderPreset, rt.ExtraHeaders)); err != nil {
			return "", err
		}
		b.WriteString("}\n")
		return stripRule, nil
	}
}

func writeRouteExtraHeaders(b *strings.Builder, extra string) error {
	if err := validateExtraHeaders(extra); err != nil {
		return err
	}
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return nil
	}
	writeHeredocOrSingle(b, "extraHeaders", "END_extraHeaders", extra)
	return nil
}

func firstEnabledBackend(up Upstream) *Backend {
	return firstEnabledBackendFiltered(up, nil)
}

func firstEnabledBackendFiltered(up Upstream, ejected map[string]bool) *Backend {
	for i := range up.Backends {
		if !up.Backends[i].Enabled {
			continue
		}
		if len(ejected) > 0 && up.Backends[i].ID != "" && ejected[up.Backends[i].ID] {
			continue
		}
		return &up.Backends[i]
	}
	return nil
}

// bumpPolicyEpochQuietly triggers CL9 policy epoch invalidation when SHM is available.
func (m *Manager) bumpPolicyEpochQuietly() {
	if m.Cfg.MetricsSHMPath == "" {
		return
	}
	_, _ = shm.BumpPolicyEpoch(m.Cfg.MetricsSHMPath) //nolint:errcheck // best-effort CL9 epoch bump
}
