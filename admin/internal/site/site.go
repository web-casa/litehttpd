// Package site manages lightweight single-server site creation using 3 templates
// (static, wordpress, proxy) with Go 1.27.5 os.OpenRoot confinement and automatic
// /.well-known/acme-challenge/ context injection.
package site

import (
	"context"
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

	"github.com/web-casa/litehttpd/admin/internal/config"
	"github.com/web-casa/litehttpd/admin/internal/olsconf"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const (
	TemplateStatic    = "static"
	TemplateWordPress = "wordpress"
	TemplateProxy     = "proxy"
	sitesFile         = "sites.json"
	sitesLock         = "sites.lock"
	MaxHtaccessBytes  = 4 * 1024 * 1024
)

var (
	ErrBadSiteName  = errors.New("site name must match ^[a-z0-9][a-z0-9._-]{1,62}$")
	ErrBadTemplate  = errors.New("template must be static, wordpress, or proxy")
	ErrSiteExists   = errors.New("site already exists")
	ErrSiteNotFound = errors.New("site not found")
	siteNameRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)
)

// Site describes a managed LiteHTTPD virtual host.
type Site struct {
	Name         string `json:"name"`
	Domain       string `json:"domain"`
	Template     string `json:"template"`
	DocRoot      string `json:"doc_root"`
	VHRoot       string `json:"vh_root"`
	VHConfPath   string `json:"vh_conf_path"`
	UpstreamPort int    `json:"upstream_port,omitempty"`
	SSLEnabled   bool   `json:"ssl_enabled"`
	CertPath     string `json:"cert_path,omitempty"`
	KeyPath      string `json:"key_path,omitempty"`
	CreatedAt    string `json:"created_at"`
}

type sitesStore struct {
	Sites []Site `json:"sites"`
}

// CreateRequest defines inputs for creating a site from a template.
type CreateRequest struct {
	Name         string `json:"name"`
	Domain       string `json:"domain"`
	Template     string `json:"template"`
	UpstreamPort int    `json:"upstream_port,omitempty"`
}

// Manager manages site metadata, docroots, .htaccess files, and OLS vhost wiring.
type Manager struct {
	Store *store.Store
	Cfg   config.Config
	Tx    *olsconf.Transaction
}

// List returns all managed sites.
func (m *Manager) List() ([]Site, error) {
	var ss sitesStore
	if err := m.Store.ReadJSON(sitesFile, &ss); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []Site{}, nil
		}
		return nil, err
	}
	if ss.Sites == nil {
		return []Site{}, nil
	}
	return ss.Sites, nil
}

// Get returns a single site by name.
func (m *Manager) Get(name string) (Site, error) {
	sites, err := m.List()
	if err != nil {
		return Site{}, err
	}
	for _, s := range sites {
		if s.Name == name {
			return s, nil
		}
	}
	return Site{}, ErrSiteNotFound
}

// Create provisions docroot, template .htaccess, vhconf.conf with managed ACME context,
// and registers the vhost + HTTP listener mapping via the atomic OLS transaction.
func (m *Manager) Create(ctx context.Context, req CreateRequest) (Site, error) {
	req.Name = strings.ToLower(strings.TrimSpace(req.Name))
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	req.Template = strings.ToLower(strings.TrimSpace(req.Template))

	if !siteNameRE.MatchString(req.Name) {
		return Site{}, ErrBadSiteName
	}
	if err := config.ValidateDomain(req.Domain); err != nil {
		return Site{}, err
	}
	switch req.Template {
	case TemplateStatic, TemplateWordPress:
	case TemplateProxy:
		if req.UpstreamPort < 1 || req.UpstreamPort > 65535 {
			return Site{}, errors.New("proxy template requires upstream_port between 1 and 65535")
		}
	default:
		return Site{}, ErrBadTemplate
	}

	var created Site
	err := m.Store.LockFile(sitesLock, func() error {
		existing, err := m.List()
		if err != nil {
			return err
		}
		for _, s := range existing {
			if s.Name == req.Name {
				return ErrSiteExists
			}
		}

		vhRoot := filepath.Join(m.Cfg.SitesRoot, req.Name)
		docRoot := filepath.Join(vhRoot, "public")
		vhConfDir := filepath.Join(m.Cfg.OLSVHostsDir(), req.Name)
		vhConfPath := filepath.Join(vhConfDir, "vhconf.conf")

		// Refuse to clobber untracked existing site dirs/files.
		for _, checkPath := range []string{vhRoot, docRoot, vhConfDir, vhConfPath} {
			if _, serr := os.Lstat(checkPath); serr == nil {
				return fmt.Errorf("refusing to overwrite existing path %s", checkPath)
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

		// Write template files strictly inside docRoot via os.OpenRoot.
		if werr := writeConfinedFile(docRoot, ".htaccess", []byte(templateHtaccess(req.Template)), 0o644); werr != nil {
			cleanup()
			return fmt.Errorf("write .htaccess: %w", werr)
		}
		if req.Template == TemplateStatic {
			indexHTML := fmt.Sprintf("<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1></body></html>\n", req.Domain, req.Domain)
			if werr := writeConfinedFile(docRoot, "index.html", []byte(indexHTML), 0o644); werr != nil {
				cleanup()
				return fmt.Errorf("write index.html: %w", werr)
			}
		}
		if req.Template == TemplateWordPress {
			if _, serr := os.Lstat(filepath.Join(docRoot, "index.php")); errors.Is(serr, os.ErrNotExist) {
				escapedDomain := html.EscapeString(req.Domain)
				indexPHP := fmt.Sprintf("<?php header('Content-Type: text/html; charset=utf-8'); ?><!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>WordPress PHP/LSPHP ready — upload WordPress core to begin.</p></body></html>\n", escapedDomain, escapedDomain)
				if werr := writeConfinedFile(docRoot, "index.php", []byte(indexPHP), 0o644); werr != nil {
					cleanup()
					return fmt.Errorf("write index.php: %w", werr)
				}
			}
			uploadsDir := filepath.Join(docRoot, "wp-content", "uploads")
			if merr := mkdirAllExact(uploadsDir, filepath.Join(docRoot, "wp-content"), 0o755); merr != nil {
				cleanup()
				return fmt.Errorf("create wp uploads dir: %w", merr)
			}
			if werr := writeConfinedFile(uploadsDir, ".htaccess", []byte(wpUploadsHtaccess), 0o644); werr != nil {
				cleanup()
				return fmt.Errorf("write wp uploads .htaccess: %w", werr)
			}
		}

		vhConf := buildVHConf(req, docRoot, m.Cfg.ACMEChallengeDir(), m.Cfg.OLSRoot)
		if _, verr := olsconf.VerifyRoundTrip(vhConf); verr != nil {
			cleanup()
			return fmt.Errorf("generated vhconf failed round-trip: %w", verr)
		}
		if werr := store.AtomicWrite(vhConfPath, []byte(vhConf), 0o644); werr != nil {
			cleanup()
			return fmt.Errorf("write vhconf.conf: %w", werr)
		}

		// Register vhost in httpd_config.conf via atomic 6-step transaction.
		httpdConfPath := m.Cfg.OLSConfigPath()
		origBytes, origETag, _, rerr := olsconf.ReadConfigWithETag(httpdConfPath)
		if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			cleanup()
			return fmt.Errorf("read httpd_config.conf: %w", rerr)
		}
		doc, err := olsconf.Parse(string(origBytes))
		if err != nil {
			cleanup()
			return fmt.Errorf("parse httpd_config.conf: %w", err)
		}
		doc.AddVHostBlock(req.Name, vhRoot, vhConfPath)
		doc.EnsureListenerMap("HTTP", "*:80", "0", req.Name, req.Domain)
		updated := olsconf.Render(doc)

		var applyRes olsconf.ApplyResult
		if m.Tx != nil {
			var aerr error
			applyRes, aerr = m.Tx.Apply(ctx, olsconf.ApplyRequest{
				TargetPath:   httpdConfPath,
				Candidate:    updated,
				ExpectedETag: origETag,
				Note:         "create site " + req.Name,
			})
			if aerr != nil {
				if applyRes.RolledBack || (applyRes.SnapshotID == "" && applyRes.RollbackErr == "") {
					cleanup()
				}
				return aerr
			}
		}

		s := Site{
			Name:         req.Name,
			Domain:       req.Domain,
			Template:     req.Template,
			DocRoot:      docRoot,
			VHRoot:       vhRoot,
			VHConfPath:   vhConfPath,
			UpstreamPort: req.UpstreamPort,
			CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		}
		existing = append(existing, s)
		if err := m.Store.WriteJSON(sitesFile, sitesStore{Sites: existing}); err != nil {
			if m.Tx != nil && applyRes.SnapshotID != "" {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if rbRes, rbErr := m.Tx.Rollback(rbCtx, applyRes.SnapshotID, applyRes.NewETag); rbErr != nil {
					return fmt.Errorf("persist %s: %w (compensating rollback of snapshot %s failed: %w; rolled_back=%v; rollback_err=%s)",
						sitesFile, err, applyRes.SnapshotID, rbErr, rbRes.RolledBack, rbRes.RollbackErr)
				}
				cleanup()
				return fmt.Errorf("persist %s (rolled back httpd_config.conf): %w", sitesFile, err)
			}
			if m.Tx == nil {
				cleanup()
				return err
			}
			return fmt.Errorf("persist %s (no snapshot available to roll back httpd_config.conf): %w", sitesFile, err)
		}
		created = s
		return nil
	})
	if err != nil {
		return Site{}, err
	}
	return created, nil
}

// Delete removes the site's vhost registration and metadata (preserving user docroot files).
func (m *Manager) Delete(ctx context.Context, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	return m.Store.LockFile(sitesLock, func() error {
		sites, err := m.List()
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
		if rerr == nil {
			doc, perr := olsconf.Parse(string(origBytes))
			if perr != nil {
				return perr
			}
			if doc.RemoveVHostBlock(name) && m.Tx != nil {
				if _, err := m.Tx.Apply(ctx, olsconf.ApplyRequest{
					TargetPath:   httpdConfPath,
					Candidate:    olsconf.Render(doc),
					ExpectedETag: origETag,
					Note:         "delete site " + name,
				}); err != nil {
					return err
				}
			}
		}

		sites = append(sites[:idx], sites[idx+1:]...)
		return m.Store.WriteJSON(sitesFile, sitesStore{Sites: sites})
	})
}

// AttachSSL updates a site's vhconf.conf with issued certificate paths and maps port 443.
func (m *Manager) AttachSSL(ctx context.Context, name, certPath, keyPath string) (Site, error) {
	var out Site
	err := m.Store.LockFile(sitesLock, func() error {
		sites, err := m.List()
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
		hDoc.EnsureListenerMap("SSL", "*:443", "1", s.Name, s.Domain)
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
		sites[idx] = s
		if err := m.Store.WriteJSON(sitesFile, sitesStore{Sites: sites}); err != nil {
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
	return writeConfinedFile(rootDir, relPath, content, 0o644)
}

func writeConfinedFile(rootDir, relPath string, content []byte, perm os.FileMode) error { //nolint:unparam // explicit mode documents caller intent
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
	if err := f.Chmod(perm); err != nil { //nolint:gosec // G302: site files (.htaccess, index.html) must be readable by OLS worker under UMask=0077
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
		return `# Managed by litehttpd-admin (Reverse Proxy template)
Options -Indexes
`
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

func buildVHConf(req CreateRequest, docRoot, acmeChallengeDir, olsRoot string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "docRoot                   %s\n", docRoot)
	b.WriteString("enableGzip                1\n")
	b.WriteString("enableBr                  1\n")
	b.WriteString("\nrewrite {\n")
	b.WriteString("  enable                  1\n")
	b.WriteString("  autoLoadHtaccess        0\n")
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

	if req.Template == TemplateWordPress {
		lsphpPath := detectLSPHPPath(olsRoot)
		fmt.Fprintf(&b, "\nextprocessor lsphp_%s {\n", req.Name)
		b.WriteString("  type                    lsapi\n")
		fmt.Fprintf(&b, "  address                 uds://tmp/lshttpd/lsphp_%s.sock\n", req.Name)
		fmt.Fprintf(&b, "  path                    %s\n", lsphpPath)
		b.WriteString("  autoStart               1\n")
		b.WriteString("  maxConns                35\n")
		b.WriteString("  instances               1\n")
		b.WriteString("  persistConn             0\n")
		b.WriteString("  env                     PHP_LSAPI_CHILDREN=35\n")
		b.WriteString("}\n")
		b.WriteString("\nscripthandler {\n")
		fmt.Fprintf(&b, "  add                     lsapi:lsphp_%s php\n", req.Name)
		b.WriteString("}\n")
	}
	if req.Template == TemplateProxy {
		fmt.Fprintf(&b, "\nextprocessor proxy_%s {\n", req.Name)
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(&b, "  address                 http://127.0.0.1:%d\n", req.UpstreamPort)
		b.WriteString("  maxConns                100\n")
		b.WriteString("  initTimeout             60\n")
		b.WriteString("  retryTimeout            0\n")
		b.WriteString("  respBuffer              0\n")
		b.WriteString("}\n")
		b.WriteString("\ncontext / {\n")
		b.WriteString("  type                    proxy\n")
		fmt.Fprintf(&b, "  handler                 proxy_%s\n", req.Name)
		b.WriteString("  addDefaultCharset       off\n")
		b.WriteString("}\n")
	}
	return b.String()
}
