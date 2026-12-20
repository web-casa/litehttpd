package olsconf

import (
	"errors"
	"fmt"
	"strings"
)

const stripPrefixMetaComment = "# litehttpd:stripPrefix 1"

// VHostInfo summarizes a virtualhost block in httpd_config.conf.
type VHostInfo struct {
	Name   string `json:"name"`
	VHRoot string `json:"vh_root"`
	Config string `json:"config_file"`
}

// VHostBlock represents the full editable `virtualhost <name> {}` block in httpd_config.conf.
type VHostBlock struct {
	Name            string `json:"name"`
	VHRoot          string `json:"vh_root"`
	ConfigFile      string `json:"config_file"`
	AllowSymbolLink string `json:"allow_symbol_link,omitempty"`
	EnableScript    string `json:"enable_script,omitempty"`
	Restrained      string `json:"restrained,omitempty"`
	SetUIDMode      string `json:"set_uid_mode,omitempty"`
}

// VHostGeneral captures general and index settings in vhconf.conf.
type VHostGeneral struct {
	DocRoot        string `json:"doc_root"`
	VHDomain       string `json:"vh_domain"`
	VHAliases      string `json:"vh_aliases"`
	AdminEmails    string `json:"admin_emails"`
	EnableGzip     string `json:"enable_gzip"`
	EnableBr       string `json:"enable_br"`
	EnableZstd     string `json:"enable_zstd"`
	IndexFiles     string `json:"index_files"`
	UseServerIndex string `json:"use_server_index"`
	AutoIndex      string `json:"auto_index"`
}

// VHostRewrite captures the `rewrite {}` block in vhconf.conf.
type VHostRewrite struct {
	Enable           string `json:"enable"`
	AutoLoadHtaccess string `json:"auto_load_htaccess"`
	LogLevel         string `json:"log_level"`
	Rules            string `json:"rules"`
}

// VHostRealm represents a `realm <name> { userDB { ... } }` block in vhconf.conf.
type VHostRealm struct {
	Name           string `json:"name"`
	UserDBLocation string `json:"user_db_location"`
	MaxCacheSize   string `json:"max_cache_size,omitempty"`
	CacheTimeout   string `json:"cache_timeout,omitempty"`
}

// VHostContext represents a `context <uri> {}` block in vhconf.conf.
type VHostContext struct {
	URI               string         `json:"uri"`
	Type              string         `json:"type"`
	Location          string         `json:"location,omitempty"`
	Handler           string         `json:"handler,omitempty"`
	AllowBrowse       string         `json:"allow_browse,omitempty"`
	AddDefaultCharset string         `json:"add_default_charset,omitempty"`
	ExtraHeaders      string         `json:"extra_headers,omitempty"`
	EnableExpires     string         `json:"enable_expires,omitempty"`
	ExpiresDefault    string         `json:"expires_default,omitempty"`
	StatusCode        string         `json:"status_code,omitempty"`
	StripPrefix       bool           `json:"strip_prefix,omitempty"`
	Realm             string         `json:"realm,omitempty"`
	AuthName          string         `json:"auth_name,omitempty"`
	AccessControl     *AccessControl `json:"access_control,omitempty"`
}

// VHostWebSocket represents a `websocket <uri> {}` block in vhconf.conf.
type VHostWebSocket struct {
	URI     string `json:"uri"`
	Address string `json:"address"`
}

// VHostExpires captures the `expires {}` block in vhconf.conf.
type VHostExpires struct {
	EnableExpires  string `json:"enable_expires"`
	ExpiresDefault string `json:"expires_default"`
	ExpiresByType  string `json:"expires_by_type"`
}

// VHostSSL captures the `vhssl {}` block in vhconf.conf.
type VHostSSL struct {
	KeyFile     string `json:"key_file"`
	CertFile    string `json:"cert_file"`
	CertChain   string `json:"cert_chain"`
	SSLProtocol string `json:"ssl_protocol"`
	Ciphers     string `json:"ciphers"`
	EnableSpdy  string `json:"enable_spdy"`
	EnableOcsp  string `json:"enable_ocsp"`
}

// VHostLogs captures VHost-level `errorlog` and `accesslog` settings in vhconf.conf.
type VHostLogs struct {
	ErrorLogPath    string `json:"error_log_path"`
	ErrorLogLevel   string `json:"error_log_level"`
	AccessLogPath   string `json:"access_log_path"`
	AccessLogFormat string `json:"access_log_format"`
}

// VHostDetail represents the full editable model of an OLS vhconf.conf document.
type VHostDetail struct {
	General        VHostGeneral     `json:"general"`
	Rewrite        VHostRewrite     `json:"rewrite"`
	Realms         []VHostRealm     `json:"realms"`
	Contexts       []VHostContext   `json:"contexts"`
	WebSockets     []VHostWebSocket `json:"websockets"`
	Expires        VHostExpires     `json:"expires"`
	SSL            VHostSSL         `json:"ssl"`
	AccessControl  AccessControl    `json:"access_control"`
	Logs           VHostLogs        `json:"logs"`
	ExtProcessors  []ExtProcessor   `json:"ext_processors"`
	ScriptHandlers []ScriptHandler  `json:"script_handlers"`
}

var validContextTypes = map[string]bool{
	"static":       true,
	"proxy":        true,
	"loadbalancer": true,
	"redirect":     true,
	"lsapi":        true,
	"fcgi":         true,
}

// ListVHosts lists all virtualhost blocks.
func (d *Document) ListVHosts() []VHostInfo {
	var out []VHostInfo
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "virtualhost") {
			continue
		}
		vi := VHostInfo{Name: n.Value}
		vi.VHRoot, _ = GetDirective(n.Children, "vhRoot")
		vi.Config, _ = GetDirective(n.Children, "configFile")
		out = append(out, vi)
	}
	return out
}

// ListAllVHosts returns detailed virtualhost blocks from httpd_config.conf.
func (d *Document) ListAllVHosts() []VHostBlock {
	out := make([]VHostBlock, 0)
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "virtualhost") {
			continue
		}
		get := func(k string) string { v, _ := GetDirective(n.Children, k); return v }
		out = append(out, VHostBlock{
			Name:            n.Value,
			VHRoot:          get("vhRoot"),
			ConfigFile:      get("configFile"),
			AllowSymbolLink: get("allowSymbolLink"),
			EnableScript:    get("enableScript"),
			Restrained:      get("restrained"),
			SetUIDMode:      get("setUIDMode"),
		})
	}
	return out
}

// UpdateVHostBlock updates an existing `virtualhost <name> {}` block in place.
func (d *Document) UpdateVHostBlock(vh VHostBlock) error {
	if !isSafeOLSName(vh.Name) {
		return fmt.Errorf("invalid virtualhost name %q", vh.Name)
	}
	blk := d.FindBlock("virtualhost", vh.Name)
	if blk == nil {
		return fmt.Errorf("virtualhost %q not found", vh.Name)
	}
	return setBlockDirectives(blk, [][2]string{
		{"vhRoot", vh.VHRoot},
		{"configFile", vh.ConfigFile},
		{"allowSymbolLink", vh.AllowSymbolLink},
		{"enableScript", vh.EnableScript},
		{"restrained", vh.Restrained},
		{"setUIDMode", vh.SetUIDMode},
	})
}

// AddVHostBlock registers a virtualhost block if absent. Unsafe inputs are rejected.
func (d *Document) AddVHostBlock(name, vhRoot, confFile string) {
	_ = d.AddVHostBlockChecked(name, vhRoot, confFile) //nolint:errcheck // void wrapper; prefer AddVHostBlockChecked
}

// AddVHostBlockChecked validates inputs and registers a virtualhost block if absent.
func (d *Document) AddVHostBlockChecked(name, vhRoot, confFile string) error {
	name = strings.TrimSpace(name)
	if !isSafeOLSName(name) {
		return fmt.Errorf("invalid virtualhost name %q", name)
	}
	if err := ValidateDirectiveValue(vhRoot); err != nil {
		return err
	}
	if err := ValidateDirectiveValue(confFile); err != nil {
		return err
	}
	if d.FindBlock("virtualhost", name) != nil {
		return nil
	}
	ensureLastNodeNewline(d.Nodes)
	d.Nodes = append(d.Nodes, &Node{
		Kind:      NodeBlock,
		Key:       "virtualhost",
		Value:     name,
		OpenLine:  fmt.Sprintf("\nvirtualhost %s {\n", name),
		CloseLine: "}\n",
		Newline:   "\n",
		Children: []*Node{
			{Kind: NodeDirective, Indent: "  ", Key: "vhRoot", Value: vhRoot, Raw: "  vhRoot " + vhRoot + "\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "configFile", Value: confFile, Raw: "  configFile " + confFile + "\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "allowSymbolLink", Value: "0", Raw: "  allowSymbolLink 0\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "enableScript", Value: "1", Raw: "  enableScript 1\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "restrained", Value: "1", Raw: "  restrained 1\n", Newline: "\n"},
			{Kind: NodeDirective, Indent: "  ", Key: "setUIDMode", Value: "2", Raw: "  setUIDMode 2\n", Newline: "\n"},
		},
	})
	return nil
}

// RemoveVHostBlock removes a virtualhost block and any listener maps targeting it.
func (d *Document) RemoveVHostBlock(name string) bool {
	if strings.TrimSpace(name) == "" {
		return false
	}
	removed := false
	kept := make([]*Node, 0, len(d.Nodes))
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "virtualhost") && n.Value == name {
			removed = true
			continue
		}
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "listener") {
			keptChildren := make([]*Node, 0, len(n.Children))
			changed := false
			for _, ch := range n.Children {
				if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "map") {
					vk, _ := splitKV(ch.Value)
					if vk == name {
						changed = true
						continue
					}
				}
				keptChildren = append(keptChildren, ch)
			}
			if changed {
				n.Children = keptChildren
				n.Dirty = true
			}
		}
		kept = append(kept, n)
	}
	d.Nodes = kept
	return removed
}

// EnsureACMEContext injects the managed HTTP-01 static context bypassing .htaccess and rewrites.
func (d *Document) EnsureACMEContext(challengeDir string) error {
	ctxPath := "/.well-known/acme-challenge/"
	ctxBlk := d.FindBlock("context", ctxPath)
	if ctxBlk == nil {
		ctxBlk = &Node{
			Kind:      NodeBlock,
			Key:       "context",
			Value:     ctxPath,
			OpenLine:  fmt.Sprintf("\ncontext %s {\n", ctxPath),
			CloseLine: "}\n",
			Newline:   "\n",
		}
		ensureLastNodeNewline(d.Nodes)
		d.Nodes = append(d.Nodes, ctxBlk)
	}
	return setBlockDirectives(ctxBlk, [][2]string{
		{"type", "static"},
		{"location", challengeDir},
		{"allowBrowse", "1"},
		{"enableRewrite", "0"},
		{"autoLoadHtaccess", "0"},
		{"allowOverride", "0"},
	})
}

// UpdateVHostSSL configures vhssl certificate paths inside a vhconf.conf document.
func (d *Document) UpdateVHostSSL(certPath, keyPath string) error {
	sslBlk := ensureTopBlock(d, "vhssl", "")
	return setBlockDirectives(sslBlk, [][2]string{
		{"keyFile", keyPath},
		{"certFile", certPath},
		{"certChain", "1"},
	})
}

// ExtractVHostDetail reads all supported sections of a vhconf.conf document.
func ExtractVHostDetail(doc *Document) VHostDetail {
	getTop := func(k string) string { v, _ := GetDirective(doc.Nodes, k); return v }
	detail := VHostDetail{
		General: VHostGeneral{
			DocRoot:     getTop("docRoot"),
			VHDomain:    getTop("vhDomain"),
			VHAliases:   getTop("vhAliases"),
			AdminEmails: getTop("adminEmails"),
			EnableGzip:  getTop("enableGzip"),
			EnableBr:    getTop("enableBr"),
			EnableZstd:  getTop("enableZstd"),
		},
		Realms:         []VHostRealm{},
		Contexts:       []VHostContext{},
		WebSockets:     []VHostWebSocket{},
		ExtProcessors:  listExtProcessorsInNodes(doc.Nodes),
		ScriptHandlers: listScriptHandlersInNodes(doc.Nodes),
	}
	if idxBlk := doc.FindBlock("index", ""); idxBlk != nil {
		detail.General.IndexFiles, _ = GetDirective(idxBlk.Children, "indexFiles")
		detail.General.UseServerIndex, _ = GetDirective(idxBlk.Children, "useServer")
		detail.General.AutoIndex, _ = GetDirective(idxBlk.Children, "autoIndex")
	}
	if rw := doc.FindBlock("rewrite", ""); rw != nil {
		detail.Rewrite.Enable, _ = GetDirective(rw.Children, "enable")
		detail.Rewrite.AutoLoadHtaccess, _ = GetDirective(rw.Children, "autoLoadHtaccess")
		detail.Rewrite.LogLevel, _ = GetDirective(rw.Children, "logLevel")
		rawRules, _ := GetDirective(rw.Children, "rules")
		detail.Rewrite.Rules = unwrapHeredocOrPlain(rawRules)
	}
	for _, n := range doc.Nodes {
		if n.Kind != NodeBlock {
			continue
		}
		switch {
		case strings.EqualFold(n.Key, "realm"):
			detail.Realms = append(detail.Realms, extractVHostRealm(n))
		case strings.EqualFold(n.Key, "context"):
			detail.Contexts = append(detail.Contexts, extractVHostContext(n))
		case strings.EqualFold(n.Key, "websocket"):
			addr, _ := GetDirective(n.Children, "address")
			detail.WebSockets = append(detail.WebSockets, VHostWebSocket{URI: n.Value, Address: addr})
		}
	}
	if ex := doc.FindBlock("expires", ""); ex != nil {
		detail.Expires.EnableExpires, _ = GetDirective(ex.Children, "enableExpires")
		detail.Expires.ExpiresDefault, _ = GetDirective(ex.Children, "expiresDefault")
		detail.Expires.ExpiresByType, _ = GetDirective(ex.Children, "expiresByType")
	}
	if ssl := doc.FindBlock("vhssl", ""); ssl != nil {
		get := func(k string) string { v, _ := GetDirective(ssl.Children, k); return v }
		detail.SSL = VHostSSL{
			KeyFile:     get("keyFile"),
			CertFile:    get("certFile"),
			CertChain:   get("certChain"),
			SSLProtocol: get("sslProtocol"),
			Ciphers:     get("ciphers"),
			EnableSpdy:  get("enableSpdy"),
			EnableOcsp:  get("enableOcsp"),
		}
	}
	if ac := doc.FindBlock("accessControl", ""); ac != nil {
		detail.AccessControl.Allow, _ = GetDirective(ac.Children, "allow")
		detail.AccessControl.Deny, _ = GetDirective(ac.Children, "deny")
	}
	if el := doc.FindBlock("errorlog", ""); el != nil {
		detail.Logs.ErrorLogPath = el.Value
		detail.Logs.ErrorLogLevel, _ = GetDirective(el.Children, "logLevel")
	}
	if al := doc.FindBlock("accesslog", ""); al != nil {
		detail.Logs.AccessLogPath = al.Value
		detail.Logs.AccessLogFormat, _ = GetDirective(al.Children, "logFormat")
	}
	return detail
}

func extractVHostRealm(n *Node) VHostRealm {
	r := VHostRealm{Name: n.Value}
	if db := FindChildBlock(n, "userDB", ""); db != nil {
		r.UserDBLocation, _ = GetDirective(db.Children, "location")
		r.MaxCacheSize, _ = GetDirective(db.Children, "maxCacheSize")
		r.CacheTimeout, _ = GetDirective(db.Children, "cacheTimeout")
	}
	return r
}

func extractVHostContext(n *Node) VHostContext {
	get := func(k string) string { v, _ := GetDirective(n.Children, k); return v }
	ctx := VHostContext{
		URI:               n.Value,
		Type:              get("type"),
		Location:          get("location"),
		Handler:           get("handler"),
		AllowBrowse:       get("allowBrowse"),
		AddDefaultCharset: get("addDefaultCharset"),
		ExtraHeaders:      unwrapHeredocOrPlain(get("extraHeaders")),
		EnableExpires:     get("enableExpires"),
		ExpiresDefault:    get("expiresDefault"),
		StatusCode:        get("statusCode"),
		Realm:             get("realm"),
		AuthName:          get("authName"),
	}
	if ac := FindChildBlock(n, "accessControl", ""); ac != nil {
		allow, _ := GetDirective(ac.Children, "allow")
		deny, _ := GetDirective(ac.Children, "deny")
		ctx.AccessControl = &AccessControl{Allow: allow, Deny: deny}
	}
	for _, ch := range n.Children {
		if ch.Kind == NodeRaw && strings.TrimSpace(ch.Raw) == stripPrefixMetaComment {
			ctx.StripPrefix = true
			break
		}
	}
	return ctx
}

// UpsertRealm validates and creates or updates a `realm <name> { userDB { ... } }` block atomically.
func (d *Document) UpsertRealm(r VHostRealm) error {
	if d == nil {
		return errors.New("vhost document is nil")
	}
	name := strings.TrimSpace(r.Name)
	if !isSafeOLSName(name) {
		return fmt.Errorf("invalid realm name %q", r.Name)
	}
	if strings.TrimSpace(r.UserDBLocation) == "" {
		return fmt.Errorf("realm %q user_db_location is required", name)
	}
	work := d.clone()
	blk := ensureTopBlock(work, "realm", name)
	if err := applyVHostRealmToBlock(blk, VHostRealm{
		Name:           name,
		UserDBLocation: r.UserDBLocation,
		MaxCacheSize:   r.MaxCacheSize,
		CacheTimeout:   r.CacheTimeout,
	}); err != nil {
		return err
	}
	d.Nodes = work.Nodes
	return nil
}

// DeleteRealm removes a `realm <name>` block from the document.
func (d *Document) DeleteRealm(name string) bool {
	if d == nil {
		return false
	}
	return removeBlock(&d.Nodes, "realm", strings.TrimSpace(name))
}

// UpsertContext validates and creates or updates a `context <uri> {}` block atomically.
// Passing a non-nil AccessControl with empty Allow and Deny removes the child accessControl block.
func (d *Document) UpsertContext(ctx VHostContext) error {
	if d == nil {
		return errors.New("vhost document is nil")
	}
	uri := strings.TrimSpace(ctx.URI)
	if uri == "" {
		return errors.New("context URI is required")
	}
	if err := ValidateDirectiveValue(uri); err != nil {
		return err
	}
	work := d.clone()
	blk := findTopBlockExact(work, "context", uri)
	if blk == nil {
		blk = &Node{
			Kind:      NodeBlock,
			Key:       "context",
			Value:     uri,
			OpenLine:  "\ncontext " + uri + " {\n",
			CloseLine: "}\n",
			Newline:   "\n",
		}
		ensureLastNodeNewline(work.Nodes)
		work.Nodes = append(work.Nodes, blk)
	}
	if err := applyVHostContextToBlock(blk, ctx, uri); err != nil {
		return err
	}
	d.Nodes = work.Nodes
	return nil
}

// DeleteContext removes the `context <uri>` block matching uri exactly.
func (d *Document) DeleteContext(uri string) bool {
	if d == nil {
		return false
	}
	target := strings.TrimSpace(uri)
	if target == "" {
		return false
	}
	kept := make([]*Node, 0, len(d.Nodes))
	removed := false
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "context") && n.Value == target {
			removed = true
			continue
		}
		kept = append(kept, n)
	}
	d.Nodes = kept
	return removed
}

func findTopBlockExact(d *Document, key, val string) *Node {
	for _, n := range d.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, key) && n.Value == val {
			return n
		}
	}
	return nil
}

func ensureChildBlock(parent *Node, key, val string) *Node {
	if blk := FindChildBlock(parent, key, val); blk != nil {
		return blk
	}
	indent := parent.Indent + "  "
	open := indent + key + " {\n"
	if val != "" {
		open = indent + key + " " + val + " {\n"
	}
	blk := &Node{
		Kind:      NodeBlock,
		Indent:    indent,
		Key:       key,
		Value:     val,
		OpenLine:  open,
		CloseLine: indent + "}\n",
		Newline:   "\n",
	}
	ensureLastNodeNewline(parent.Children)
	parent.Children = append(parent.Children, blk)
	parent.Dirty = true
	return blk
}

func removeChildBlock(parent *Node, key string) {
	kept := make([]*Node, 0, len(parent.Children))
	removed := false
	for _, ch := range parent.Children {
		if ch.Kind == NodeBlock && strings.EqualFold(ch.Key, key) {
			removed = true
			continue
		}
		kept = append(kept, ch)
	}
	if removed {
		parent.Children = kept
		parent.Dirty = true
	}
}

func removeDirective(nodes *[]*Node, key string) {
	kept := make([]*Node, 0, len(*nodes))
	for _, n := range *nodes {
		if n.Kind == NodeDirective && strings.EqualFold(n.Key, key) {
			continue
		}
		kept = append(kept, n)
	}
	*nodes = kept
}

func setNestedBlockDirectives(blk *Node, pairs [][2]string) error {
	indent := blk.Indent + "  "
	for _, kv := range pairs {
		if kv[1] == "" {
			continue
		}
		if err := SetDirective(&blk.Children, indent, kv[0], kv[1]); err != nil {
			return err
		}
		blk.Dirty = true
	}
	return nil
}

func applyVHostRealmToBlock(blk *Node, r VHostRealm) error {
	pairs := [][2]string{
		{"location", r.UserDBLocation},
		{"maxCacheSize", r.MaxCacheSize},
		{"cacheTimeout", r.CacheTimeout},
	}
	if !anyNonEmpty(pairs) {
		return nil
	}
	db := ensureChildBlock(blk, "userDB", "")
	if err := setNestedBlockDirectives(db, pairs); err != nil {
		return err
	}
	blk.Dirty = true
	return nil
}

func applyVHostRealms(doc *Document, realms []VHostRealm) error {
	existing := make(map[string]*Node)
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "realm") {
			existing[strings.ToLower(n.Value)] = n
		}
	}
	desired := make(map[string]bool, len(realms))
	for _, r := range realms {
		name := strings.TrimSpace(r.Name)
		if !isSafeOLSName(name) {
			return fmt.Errorf("invalid realm name %q", r.Name)
		}
		key := strings.ToLower(name)
		desired[key] = true
		blk := existing[key]
		if blk == nil {
			blk = ensureTopBlock(doc, "realm", name)
		}
		if err := applyVHostRealmToBlock(blk, r); err != nil {
			return err
		}
	}
	kept := make([]*Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "realm") && !desired[strings.ToLower(n.Value)] {
			continue
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
	return nil
}

// ApplyVHostDetail updates a vhconf.conf document losslessly and atomically:
// any validation error leaves doc completely unmodified.
// Nil slices (Contexts, WebSockets, ExtProcessors, ScriptHandlers) preserve existing blocks.
func ApplyVHostDetail(doc *Document, detail VHostDetail) error {
	if doc == nil {
		return errors.New("vhost document is nil")
	}
	work := doc.clone()
	if err := applyVHostGeneral(work, detail.General); err != nil {
		return err
	}
	if err := applyVHostRewrite(work, detail.Rewrite); err != nil {
		return err
	}
	if detail.Realms != nil {
		if err := applyVHostRealms(work, detail.Realms); err != nil {
			return err
		}
	}
	if detail.Contexts != nil {
		if err := applyVHostContexts(work, detail.Contexts); err != nil {
			return err
		}
	}
	if detail.WebSockets != nil {
		if err := applyVHostWebSockets(work, detail.WebSockets); err != nil {
			return err
		}
	}
	if err := applyVHostExpiresSSLACL(work, detail.Expires, detail.SSL, detail.AccessControl); err != nil {
		return err
	}
	if err := applyVHostLogs(work, detail.Logs); err != nil {
		return err
	}
	if detail.ExtProcessors != nil {
		if err := syncVHostExtProcessors(work, detail.ExtProcessors); err != nil {
			return err
		}
	}
	if detail.ScriptHandlers != nil {
		if err := syncVHostScriptHandlers(work, detail.ScriptHandlers); err != nil {
			return err
		}
	}
	doc.Nodes = work.Nodes
	return nil
}

func applyVHostGeneral(doc *Document, g VHostGeneral) error {
	for _, kv := range [][2]string{
		{"docRoot", g.DocRoot},
		{"vhDomain", g.VHDomain},
		{"vhAliases", g.VHAliases},
		{"adminEmails", g.AdminEmails},
		{"enableGzip", g.EnableGzip},
		{"enableBr", g.EnableBr},
		{"enableZstd", g.EnableZstd},
	} {
		if kv[1] == "" {
			continue
		}
		if err := SetDirective(&doc.Nodes, "", kv[0], kv[1]); err != nil {
			return err
		}
	}
	idxPairs := [][2]string{
		{"indexFiles", g.IndexFiles},
		{"useServer", g.UseServerIndex},
		{"autoIndex", g.AutoIndex},
	}
	if anyNonEmpty(idxPairs) {
		return setBlockDirectives(ensureTopBlock(doc, "index", ""), idxPairs)
	}
	return nil
}

func applyVHostRewrite(doc *Document, rw VHostRewrite) error {
	pairs := [][2]string{
		{"enable", rw.Enable},
		{"autoLoadHtaccess", rw.AutoLoadHtaccess},
		{"logLevel", rw.LogLevel},
	}
	if !anyNonEmpty(pairs) && rw.Rules == "" {
		return nil
	}
	blk := ensureTopBlock(doc, "rewrite", "")
	if err := setBlockDirectives(blk, pairs); err != nil {
		return err
	}
	if rw.Rules != "" {
		return setBlockMaybeHeredoc(blk, "rules", "END_rules", rw.Rules)
	}
	return nil
}

func applyVHostContextToBlock(blk *Node, c VHostContext, uri string) error {
	if c.Type != "" && !validContextTypes[strings.ToLower(strings.TrimSpace(c.Type))] {
		return fmt.Errorf("invalid context type %q for %q", c.Type, uri)
	}
	if realm := strings.TrimSpace(c.Realm); realm != "" && !isSafeOLSName(realm) {
		return fmt.Errorf("invalid context realm %q for %q", c.Realm, uri)
	}
	if err := setBlockDirectives(blk, [][2]string{
		{"type", strings.ToLower(strings.TrimSpace(c.Type))},
		{"location", c.Location},
		{"handler", c.Handler},
		{"allowBrowse", c.AllowBrowse},
		{"addDefaultCharset", c.AddDefaultCharset},
		{"enableExpires", c.EnableExpires},
		{"expiresDefault", c.ExpiresDefault},
		{"statusCode", c.StatusCode},
		{"realm", strings.TrimSpace(c.Realm)},
		{"authName", c.AuthName},
	}); err != nil {
		return err
	}
	if c.AccessControl != nil {
		if c.AccessControl.Allow == "" && c.AccessControl.Deny == "" {
			removeChildBlock(blk, "accessControl")
		} else {
			if err := ValidateDirectiveValue(c.AccessControl.Allow); err != nil {
				return err
			}
			if err := ValidateDirectiveValue(c.AccessControl.Deny); err != nil {
				return err
			}
			acBlk := ensureChildBlock(blk, "accessControl", "")
			if c.AccessControl.Allow == "" {
				removeDirective(&acBlk.Children, "allow")
			}
			if c.AccessControl.Deny == "" {
				removeDirective(&acBlk.Children, "deny")
			}
			if err := setNestedBlockDirectives(acBlk, [][2]string{
				{"allow", c.AccessControl.Allow},
				{"deny", c.AccessControl.Deny},
			}); err != nil {
				return err
			}
			blk.Dirty = true
		}
	}
	if c.ExtraHeaders != "" {
		if err := setBlockMaybeHeredoc(blk, "extraHeaders", "END_extraHeaders", c.ExtraHeaders); err != nil {
			return err
		}
	}
	syncStripPrefixMeta(blk, c.StripPrefix)
	return nil
}

func applyVHostContexts(doc *Document, contexts []VHostContext) error {
	existing := make(map[string]*Node)
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "context") {
			existing[n.Value] = n
		}
	}
	desired := make(map[string]bool, len(contexts))
	for _, c := range contexts {
		uri := strings.TrimSpace(c.URI)
		if uri == "" {
			return errors.New("context URI is required")
		}
		if err := ValidateDirectiveValue(uri); err != nil {
			return err
		}
		desired[uri] = true
		blk := existing[uri]
		if blk == nil {
			blk = ensureTopBlock(doc, "context", uri)
		}
		if err := applyVHostContextToBlock(blk, c, uri); err != nil {
			return err
		}
	}
	kept := make([]*Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "context") && !desired[n.Value] {
			continue
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
	return nil
}

func syncStripPrefixMeta(blk *Node, enabled bool) {
	kept := make([]*Node, 0, len(blk.Children)+1)
	had := false
	for _, ch := range blk.Children {
		if ch.Kind == NodeRaw && strings.TrimSpace(ch.Raw) == stripPrefixMetaComment {
			had = true
			if enabled {
				kept = append(kept, ch)
			}
			continue
		}
		kept = append(kept, ch)
	}
	if enabled && !had {
		ensureLastNodeNewline(kept)
		kept = append(kept, &Node{
			Kind:    NodeRaw,
			Indent:  "  ",
			Raw:     "  " + stripPrefixMetaComment + "\n",
			Newline: "\n",
		})
		blk.Dirty = true
	} else if !enabled && had {
		blk.Dirty = true
	}
	blk.Children = kept
}

func applyVHostWebSockets(doc *Document, websockets []VHostWebSocket) error {
	existing := make(map[string]*Node)
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "websocket") {
			existing[n.Value] = n
		}
	}
	desired := make(map[string]bool, len(websockets))
	for _, ws := range websockets {
		uri := strings.TrimSpace(ws.URI)
		if uri == "" {
			return errors.New("websocket URI is required")
		}
		if err := ValidateDirectiveValue(uri); err != nil {
			return err
		}
		if strings.TrimSpace(ws.Address) == "" {
			return fmt.Errorf("websocket %q address is required", uri)
		}
		desired[uri] = true
		blk := existing[uri]
		if blk == nil {
			blk = ensureTopBlock(doc, "websocket", uri)
		}
		if err := setBlockDirective(blk, "address", ws.Address); err != nil {
			return err
		}
	}
	kept := make([]*Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "websocket") && !desired[n.Value] {
			continue
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
	return nil
}

func applyVHostExpiresSSLACL(doc *Document, ex VHostExpires, ssl VHostSSL, ac AccessControl) error {
	exPairs := [][2]string{
		{"enableExpires", ex.EnableExpires},
		{"expiresDefault", ex.ExpiresDefault},
		{"expiresByType", ex.ExpiresByType},
	}
	if anyNonEmpty(exPairs) {
		if err := setBlockDirectives(ensureTopBlock(doc, "expires", ""), exPairs); err != nil {
			return err
		}
	}
	sslPairs := [][2]string{
		{"keyFile", ssl.KeyFile},
		{"certFile", ssl.CertFile},
		{"certChain", ssl.CertChain},
		{"sslProtocol", ssl.SSLProtocol},
		{"ciphers", ssl.Ciphers},
		{"enableSpdy", ssl.EnableSpdy},
		{"enableOcsp", ssl.EnableOcsp},
	}
	if anyNonEmpty(sslPairs) {
		if err := setBlockDirectives(ensureTopBlock(doc, "vhssl", ""), sslPairs); err != nil {
			return err
		}
	}
	acPairs := [][2]string{
		{"allow", ac.Allow},
		{"deny", ac.Deny},
	}
	if anyNonEmpty(acPairs) {
		if err := setBlockDirectives(ensureTopBlock(doc, "accessControl", ""), acPairs); err != nil {
			return err
		}
	}
	return nil
}

func applyVHostLogs(doc *Document, logs VHostLogs) error {
	if logs.ErrorLogPath != "" || logs.ErrorLogLevel != "" {
		el := doc.FindBlock("errorlog", "")
		if el == nil {
			path := logs.ErrorLogPath
			if path == "" {
				path = "$VH_ROOT/logs/error.log"
			}
			if err := ValidateDirectiveValue(path); err != nil {
				return err
			}
			el = ensureTopBlock(doc, "errorlog", path)
		} else if logs.ErrorLogPath != "" {
			if err := updateBlockHeaderValue(el, logs.ErrorLogPath); err != nil {
				return err
			}
		}
		if err := setBlockDirectives(el, [][2]string{{"logLevel", logs.ErrorLogLevel}}); err != nil {
			return err
		}
	}
	if logs.AccessLogPath != "" || logs.AccessLogFormat != "" {
		al := doc.FindBlock("accesslog", "")
		if al == nil {
			path := logs.AccessLogPath
			if path == "" {
				path = "$VH_ROOT/logs/access.log"
			}
			if err := ValidateDirectiveValue(path); err != nil {
				return err
			}
			al = ensureTopBlock(doc, "accesslog", path)
		} else if logs.AccessLogPath != "" {
			if err := updateBlockHeaderValue(al, logs.AccessLogPath); err != nil {
				return err
			}
		}
		if err := setBlockDirectives(al, [][2]string{{"logFormat", logs.AccessLogFormat}}); err != nil {
			return err
		}
	}
	return nil
}

func syncVHostExtProcessors(doc *Document, eps []ExtProcessor) error {
	desired := make(map[string]bool, len(eps))
	for _, ep := range eps {
		if err := upsertExtProcessorInNodes(&doc.Nodes, ep); err != nil {
			return err
		}
		desired[strings.ToLower(ep.Name)] = true
	}
	kept := make([]*Node, 0, len(doc.Nodes))
	for _, n := range doc.Nodes {
		if n.Kind == NodeBlock && strings.EqualFold(n.Key, "extprocessor") && !desired[strings.ToLower(n.Value)] {
			continue
		}
		kept = append(kept, n)
	}
	doc.Nodes = kept
	return nil
}

func syncVHostScriptHandlers(doc *Document, handlers []ScriptHandler) error {
	blk := findScriptHandlerBlock(doc.Nodes)
	if blk == nil && len(handlers) == 0 {
		return nil
	}
	desired := make(map[string]bool, len(handlers))
	for _, sh := range handlers {
		if err := upsertScriptHandlerInNodes(&doc.Nodes, sh); err != nil {
			return err
		}
		desired[strings.ToLower(strings.TrimSpace(sh.Suffix))] = true
	}
	blk = findScriptHandlerBlock(doc.Nodes)
	if blk == nil {
		return nil
	}
	kept := make([]*Node, 0, len(blk.Children))
	for _, ch := range blk.Children {
		if ch.Kind == NodeDirective && strings.EqualFold(ch.Key, "add") {
			_, suf := splitKV(ch.Value)
			if !desired[strings.ToLower(suf)] {
				blk.Dirty = true
				continue
			}
		}
		kept = append(kept, ch)
	}
	blk.Children = kept
	return nil
}

func unwrapHeredocOrPlain(raw string) string {
	if _, body, ok := parseHeredoc(raw); ok {
		return body
	}
	return raw
}

func setBlockMaybeHeredoc(blk *Node, key, markerBase, val string) error {
	if !strings.Contains(val, "\n") {
		if err := setBlockDirective(blk, key, val); err != nil {
			return err
		}
		return nil
	}
	valStr, rawStr, err := formatHeredocDirective("  ", key, markerBase, val, "\n")
	if err != nil {
		return err
	}
	for _, ch := range blk.Children {
		if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, key) {
			continue
		}
		nl := ch.Newline
		if nl == "" {
			nl = "\n"
		}
		v, r, ferr := formatHeredocDirective(ch.Indent, ch.Key, markerBase, val, nl)
		if ferr != nil {
			return ferr
		}
		ch.Value = v
		ch.Raw = r
		blk.Dirty = true
		return nil
	}
	ensureLastNodeNewline(blk.Children)
	blk.Children = append(blk.Children, &Node{
		Kind:    NodeDirective,
		Indent:  "  ",
		Key:     key,
		Value:   valStr,
		Raw:     rawStr,
		Newline: "\n",
	})
	blk.Dirty = true
	return nil
}
