package olsconf

import (
	"fmt"
	"strings"
)

// ServerGeneral captures top-level OpenLiteSpeed server identity and process settings.
type ServerGeneral struct {
	ServerName             string `json:"server_name"`
	HTTPDWorkers           string `json:"httpd_workers"`
	User                   string `json:"user"`
	Group                  string `json:"group"`
	Priority               string `json:"priority"`
	AutoRestart            string `json:"auto_restart"`
	AutoFix503             string `json:"auto_fix_503"`
	GracefulRestartTimeout string `json:"graceful_restart_timeout"`
	InMemBufSize           string `json:"in_mem_buf_size"`
	SwappingDir            string `json:"swapping_dir"`
	ShowVersionNumber      string `json:"show_version_number"`
	UseIPInProxyHeader     string `json:"use_ip_in_proxy_header"`
	AdminEmails            string `json:"admin_emails"`
	WorkerVault            string `json:"worker_vault"`
}

// CompressionConfig captures gzip, Brotli, and Zstd settings inside `tuning {}`.
type CompressionConfig struct {
	EnableGzipCompress      string `json:"enable_gzip_compress"`
	EnableDynGzipCompress   string `json:"enable_dyn_gzip_compress"`
	GzipCompressLevel       string `json:"gzip_compress_level"`
	GzipAutoUpdateStatic    string `json:"gzip_auto_update_static"`
	GzipStaticCompressLevel string `json:"gzip_static_compress_level"`
	GzipMinFileSize         string `json:"gzip_min_file_size"`
	GzipMaxFileSize         string `json:"gzip_max_file_size"`
	EnableBrCompress        string `json:"enable_br_compress"`
	BrStaticCompressLevel   string `json:"br_static_compress_level"`
	EnableZstdCompress      string `json:"enable_zstd_compress"`
	ZstdCompressLevel       string `json:"zstd_compress_level"`
	ZstdAutoUpdateStatic    string `json:"zstd_auto_update_static"`
	ZstdStaticCompressLevel string `json:"zstd_static_compress_level"`
	CompressibleTypes       string `json:"compressible_types"`
}

// ServerTuning represents OLS performance, connection, buffer, cache, and QUIC tuning directives.
type ServerTuning struct {
	HTTPDWorkers         string `json:"httpd_workers"`
	MaxConnections       string `json:"max_connections"`
	MaxSSLConnections    string `json:"max_ssl_connections"`
	EnableGzipCompress   string `json:"enable_gzip_compress"`
	EnableBrCompress     string `json:"enable_br_compress"`
	ConnTimeout          string `json:"conn_timeout,omitempty"`
	MaxKeepAliveReq      string `json:"max_keep_alive_req,omitempty"`
	KeepAliveTimeout     string `json:"keep_alive_timeout,omitempty"`
	SmartKeepAlive       string `json:"smart_keep_alive,omitempty"`
	SndBufSize           string `json:"snd_buf_size,omitempty"`
	RcvBufSize           string `json:"rcv_buf_size,omitempty"`
	MaxReqURLLen         string `json:"max_req_url_len,omitempty"`
	MaxReqHeaderSize     string `json:"max_req_header_size,omitempty"`
	MaxReqBodySize       string `json:"max_req_body_size,omitempty"`
	MaxDynRespHeaderSize string `json:"max_dyn_resp_header_size,omitempty"`
	MaxDynRespSize       string `json:"max_dyn_resp_size,omitempty"`
	UseSendfile          string `json:"use_sendfile,omitempty"`
	EnableMMAP           string `json:"enable_mmap,omitempty"`
	TotalInMemCacheSize  string `json:"total_in_mem_cache_size,omitempty"`
	TotalMMapCacheSize   string `json:"total_mmap_cache_size,omitempty"`
	QUICEnable           string `json:"quic_enable,omitempty"`
	QUICShmDir           string `json:"quic_shm_dir,omitempty"`
	QUICVersions         string `json:"quic_versions,omitempty"`
	QUICMaxStreams       string `json:"quic_max_streams,omitempty"`
	QUICHandshakeTimeout string `json:"quic_handshake_timeout,omitempty"`
	QUICIdleTimeout      string `json:"quic_idle_timeout,omitempty"`
}

// AccessControl represents OLS `accessControl {}` allow/deny rules.
type AccessControl struct {
	Allow string `json:"allow"`
	Deny  string `json:"deny"`
}

// PerClientConnLimit represents OLS `perClientConnLimit {}` throttling settings.
type PerClientConnLimit struct {
	StaticReqPerSec string `json:"static_req_per_sec"`
	DynReqPerSec    string `json:"dyn_req_per_sec"`
	OutBandwidth    string `json:"out_bandwidth"`
	InBandwidth     string `json:"in_bandwidth"`
	SoftLimit       string `json:"soft_limit"`
	HardLimit       string `json:"hard_limit"`
	GracePeriod     string `json:"grace_period"`
	BanPeriod       string `json:"ban_period"`
}

// FileAccessControl represents OLS `fileAccessControl {}` symlink and permission masks.
type FileAccessControl struct {
	FollowSymbolLink         string `json:"follow_symbol_link"`
	CheckSymbolLink          string `json:"check_symbol_link"`
	RequiredPermissionMask   string `json:"required_permission_mask"`
	RestrictedPermissionMask string `json:"restricted_permission_mask"`
}

// ServerSecurity groups server-wide access control, connection throttling, and file permissions.
type ServerSecurity struct {
	AccessControl      AccessControl      `json:"access_control"`
	PerClientConnLimit PerClientConnLimit `json:"per_client_conn_limit"`
	FileAccessControl  FileAccessControl  `json:"file_access_control"`
}

// ErrorLogConfig represents an OLS `errorlog <path> {}` block.
type ErrorLogConfig struct {
	Path        string `json:"path"`
	LogLevel    string `json:"log_level"`
	DebugLevel  string `json:"debug_level"`
	RollingSize string `json:"rolling_size"`
	KeepDays    string `json:"keep_days"`
}

// AccessLogConfig represents an OLS `accesslog <path> {}` block.
type AccessLogConfig struct {
	Path        string `json:"path"`
	LogFormat   string `json:"log_format"`
	RollingSize string `json:"rolling_size"`
	KeepDays    string `json:"keep_days"`
}

// ServerLogs groups server-level error and access log settings.
type ServerLogs struct {
	ErrorLog  ErrorLogConfig  `json:"error_log"`
	AccessLog AccessLogConfig `json:"access_log"`
}

// ModuleConfig represents an OLS `module <name> {}` block.
type ModuleConfig struct {
	Name        string            `json:"name"`
	Enabled     string            `json:"ls_enabled"`
	Params      map[string]string `json:"params,omitempty"`
	ClearParams []string          `json:"clear_params,omitempty"`
}

func (d *Document) tuningScope() []*Node {
	if tb := d.FindBlock("tuning", ""); tb != nil {
		out := make([]*Node, 0, len(tb.Children)+len(d.Nodes))
		out = append(out, tb.Children...)
		out = append(out, d.Nodes...)
		return out
	}
	return d.Nodes
}

func (d *Document) setTuningDirective(key, val string) error {
	if val == "" {
		return nil
	}
	if _, ok := GetDirective(d.Nodes, key); ok {
		return SetDirective(&d.Nodes, "", key, val)
	}
	if tb := d.FindBlock("tuning", ""); tb != nil {
		return setBlockDirective(tb, key, val)
	}
	return SetDirective(&d.Nodes, "", key, val)
}

// GetServerGeneral extracts top-level OLS general directives.
func (d *Document) GetServerGeneral() ServerGeneral {
	get := func(k string) string { v, _ := GetDirective(d.Nodes, k); return v }
	workers := get("httpdWorkers")
	if workers == "" {
		workers = get("workerProcesses")
	}
	return ServerGeneral{
		ServerName:             get("serverName"),
		HTTPDWorkers:           workers,
		User:                   get("user"),
		Group:                  get("group"),
		Priority:               get("priority"),
		AutoRestart:            get("autoRestart"),
		AutoFix503:             get("autoFix503"),
		GracefulRestartTimeout: get("gracefulRestartTimeout"),
		InMemBufSize:           get("inMemBufSize"),
		SwappingDir:            get("swappingDir"),
		ShowVersionNumber:      get("showVersionNumber"),
		UseIPInProxyHeader:     get("useIpInProxyHeader"),
		AdminEmails:            get("adminEmails"),
		WorkerVault:            get("workerVault"),
	}
}

// SetServerGeneral updates non-empty top-level OLS general directives safely.
func (d *Document) SetServerGeneral(g ServerGeneral) error {
	if g.HTTPDWorkers != "" {
		if err := d.setWorkers(g.HTTPDWorkers); err != nil {
			return err
		}
	}
	for _, kv := range [][2]string{
		{"serverName", g.ServerName},
		{"user", g.User},
		{"group", g.Group},
		{"priority", g.Priority},
		{"autoRestart", g.AutoRestart},
		{"autoFix503", g.AutoFix503},
		{"gracefulRestartTimeout", g.GracefulRestartTimeout},
		{"inMemBufSize", g.InMemBufSize},
		{"swappingDir", g.SwappingDir},
		{"showVersionNumber", g.ShowVersionNumber},
		{"useIpInProxyHeader", g.UseIPInProxyHeader},
		{"adminEmails", g.AdminEmails},
		{"workerVault", g.WorkerVault},
	} {
		if kv[1] == "" {
			continue
		}
		if err := SetDirective(&d.Nodes, "", kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

func (d *Document) setWorkers(workers string) error {
	if err := SetDirective(&d.Nodes, "", "httpdWorkers", workers); err != nil {
		return err
	}
	if _, ok := GetDirective(d.Nodes, "workerProcesses"); ok {
		if err := SetDirective(&d.Nodes, "", "workerProcesses", workers); err != nil {
			return err
		}
	}
	return nil
}

// GetCompressionConfig reads gzip, Brotli, and Zstd settings from `tuning {}` or top level.
func (d *Document) GetCompressionConfig() CompressionConfig {
	scope := d.tuningScope()
	get := func(k string) string { v, _ := GetDirective(scope, k); return v }
	return CompressionConfig{
		EnableGzipCompress:      get("enableGzipCompress"),
		EnableDynGzipCompress:   get("enableDynGzipCompress"),
		GzipCompressLevel:       get("gzipCompressLevel"),
		GzipAutoUpdateStatic:    get("gzipAutoUpdateStatic"),
		GzipStaticCompressLevel: get("gzipStaticCompressLevel"),
		GzipMinFileSize:         get("gzipMinFileSize"),
		GzipMaxFileSize:         get("gzipMaxFileSize"),
		EnableBrCompress:        get("enableBrCompress"),
		BrStaticCompressLevel:   get("brStaticCompressLevel"),
		EnableZstdCompress:      get("enableZstdCompress"),
		ZstdCompressLevel:       get("zstdCompressLevel"),
		ZstdAutoUpdateStatic:    get("zstdAutoUpdateStatic"),
		ZstdStaticCompressLevel: get("zstdStaticCompressLevel"),
		CompressibleTypes:       get("compressibleTypes"),
	}
}

// SetCompressionConfig writes non-empty compression fields into `tuning {}` (creating it if absent).
func (d *Document) SetCompressionConfig(c CompressionConfig) error {
	pairs := [][2]string{
		{"enableGzipCompress", c.EnableGzipCompress},
		{"enableDynGzipCompress", c.EnableDynGzipCompress},
		{"gzipCompressLevel", c.GzipCompressLevel},
		{"gzipAutoUpdateStatic", c.GzipAutoUpdateStatic},
		{"gzipStaticCompressLevel", c.GzipStaticCompressLevel},
		{"gzipMinFileSize", c.GzipMinFileSize},
		{"gzipMaxFileSize", c.GzipMaxFileSize},
		{"enableBrCompress", c.EnableBrCompress},
		{"brStaticCompressLevel", c.BrStaticCompressLevel},
		{"enableZstdCompress", c.EnableZstdCompress},
		{"zstdCompressLevel", c.ZstdCompressLevel},
		{"zstdAutoUpdateStatic", c.ZstdAutoUpdateStatic},
		{"zstdStaticCompressLevel", c.ZstdStaticCompressLevel},
		{"compressibleTypes", c.CompressibleTypes},
	}
	hasAny := false
	for _, kv := range pairs {
		if kv[1] != "" {
			hasAny = true
			break
		}
	}
	if !hasAny {
		return nil
	}
	tb := ensureTopBlock(d, "tuning", "")
	return setBlockDirectives(tb, pairs)
}

// GetServerTuning reads tuning fields from httpd_config.conf `tuning {}` block or top level.
func (d *Document) GetServerTuning() ServerTuning {
	scope := d.tuningScope()
	get := func(k string) string { v, _ := GetDirective(scope, k); return v }
	workers, _ := GetDirective(d.Nodes, "httpdWorkers")
	if workers == "" {
		workers, _ = GetDirective(d.Nodes, "workerProcesses")
	}
	quicEnable := get("quicEnable")
	if quicEnable == "" {
		quicEnable = get("enableQuic")
	}
	return ServerTuning{
		HTTPDWorkers:         workers,
		MaxConnections:       get("maxConnections"),
		MaxSSLConnections:    get("maxSSLConnections"),
		EnableGzipCompress:   get("enableGzipCompress"),
		EnableBrCompress:     get("enableBrCompress"),
		ConnTimeout:          get("connTimeout"),
		MaxKeepAliveReq:      get("maxKeepAliveReq"),
		KeepAliveTimeout:     get("keepAliveTimeout"),
		SmartKeepAlive:       get("smartKeepAlive"),
		SndBufSize:           get("sndBufSize"),
		RcvBufSize:           get("rcvBufSize"),
		MaxReqURLLen:         get("maxReqURLLen"),
		MaxReqHeaderSize:     get("maxReqHeaderSize"),
		MaxReqBodySize:       get("maxReqBodySize"),
		MaxDynRespHeaderSize: get("maxDynRespHeaderSize"),
		MaxDynRespSize:       get("maxDynRespSize"),
		UseSendfile:          get("useSendfile"),
		EnableMMAP:           get("enableMMAP"),
		TotalInMemCacheSize:  get("totalInMemCacheSize"),
		TotalMMapCacheSize:   get("totalMMapCacheSize"),
		QUICEnable:           quicEnable,
		QUICShmDir:           get("quicShmDir"),
		QUICVersions:         get("quicVersions"),
		QUICMaxStreams:       get("quicMaxStreams"),
		QUICHandshakeTimeout: get("quicHandshakeTimeout"),
		QUICIdleTimeout:      get("quicIdleTimeout"),
	}
}

// SetServerTuning writes non-empty tuning fields safely.
func (d *Document) SetServerTuning(t ServerTuning) error {
	if t.HTTPDWorkers != "" {
		if err := d.setWorkers(t.HTTPDWorkers); err != nil {
			return err
		}
	}
	for _, kv := range [][2]string{
		{"maxConnections", t.MaxConnections},
		{"maxSSLConnections", t.MaxSSLConnections},
		{"enableGzipCompress", t.EnableGzipCompress},
		{"enableBrCompress", t.EnableBrCompress},
		{"connTimeout", t.ConnTimeout},
		{"maxKeepAliveReq", t.MaxKeepAliveReq},
		{"keepAliveTimeout", t.KeepAliveTimeout},
		{"smartKeepAlive", t.SmartKeepAlive},
		{"sndBufSize", t.SndBufSize},
		{"rcvBufSize", t.RcvBufSize},
		{"maxReqURLLen", t.MaxReqURLLen},
		{"maxReqHeaderSize", t.MaxReqHeaderSize},
		{"maxReqBodySize", t.MaxReqBodySize},
		{"maxDynRespHeaderSize", t.MaxDynRespHeaderSize},
		{"maxDynRespSize", t.MaxDynRespSize},
		{"useSendfile", t.UseSendfile},
		{"enableMMAP", t.EnableMMAP},
		{"totalInMemCacheSize", t.TotalInMemCacheSize},
		{"totalMMapCacheSize", t.TotalMMapCacheSize},
		{"quicEnable", t.QUICEnable},
		{"quicShmDir", t.QUICShmDir},
		{"quicVersions", t.QUICVersions},
		{"quicMaxStreams", t.QUICMaxStreams},
		{"quicHandshakeTimeout", t.QUICHandshakeTimeout},
		{"quicIdleTimeout", t.QUICIdleTimeout},
	} {
		if err := d.setTuningDirective(kv[0], kv[1]); err != nil {
			return err
		}
	}
	if t.QUICEnable != "" {
		scope := d.tuningScope()
		if _, ok := GetDirective(scope, "enableQuic"); ok {
			if err := d.setTuningDirective("enableQuic", t.QUICEnable); err != nil {
				return err
			}
		}
	}
	return nil
}

// GetServerSecurity reads accessControl, perClientConnLimit, and fileAccessControl blocks.
func (d *Document) GetServerSecurity() ServerSecurity {
	var sec ServerSecurity
	if ac := d.FindBlock("accessControl", ""); ac != nil {
		sec.AccessControl.Allow, _ = GetDirective(ac.Children, "allow")
		sec.AccessControl.Deny, _ = GetDirective(ac.Children, "deny")
	}
	if pc := d.FindBlock("perClientConnLimit", ""); pc != nil {
		get := func(k string) string { v, _ := GetDirective(pc.Children, k); return v }
		sec.PerClientConnLimit = PerClientConnLimit{
			StaticReqPerSec: get("staticReqPerSec"),
			DynReqPerSec:    get("dynReqPerSec"),
			OutBandwidth:    get("outBandwidth"),
			InBandwidth:     get("inBandwidth"),
			SoftLimit:       get("softLimit"),
			HardLimit:       get("hardLimit"),
			GracePeriod:     get("gracePeriod"),
			BanPeriod:       get("banPeriod"),
		}
	}
	facScope := d.Nodes
	if fac := d.FindBlock("fileAccessControl", ""); fac != nil {
		out := make([]*Node, 0, len(fac.Children)+len(d.Nodes))
		out = append(out, fac.Children...)
		out = append(out, d.Nodes...)
		facScope = out
	}
	getFAC := func(k string) string { v, _ := GetDirective(facScope, k); return v }
	sec.FileAccessControl = FileAccessControl{
		FollowSymbolLink:         getFAC("followSymbolLink"),
		CheckSymbolLink:          getFAC("checkSymbolLink"),
		RequiredPermissionMask:   getFAC("requiredPermissionMask"),
		RestrictedPermissionMask: getFAC("restrictedPermissionMask"),
	}
	return sec
}

// SetServerSecurity updates non-empty security directives inside their canonical OLS blocks.
func (d *Document) SetServerSecurity(s ServerSecurity) error {
	acPairs := [][2]string{{"allow", s.AccessControl.Allow}, {"deny", s.AccessControl.Deny}}
	if anyNonEmpty(acPairs) {
		if err := setBlockDirectives(ensureTopBlock(d, "accessControl", ""), acPairs); err != nil {
			return err
		}
	}
	pcPairs := [][2]string{
		{"staticReqPerSec", s.PerClientConnLimit.StaticReqPerSec},
		{"dynReqPerSec", s.PerClientConnLimit.DynReqPerSec},
		{"outBandwidth", s.PerClientConnLimit.OutBandwidth},
		{"inBandwidth", s.PerClientConnLimit.InBandwidth},
		{"softLimit", s.PerClientConnLimit.SoftLimit},
		{"hardLimit", s.PerClientConnLimit.HardLimit},
		{"gracePeriod", s.PerClientConnLimit.GracePeriod},
		{"banPeriod", s.PerClientConnLimit.BanPeriod},
	}
	if anyNonEmpty(pcPairs) {
		if err := setBlockDirectives(ensureTopBlock(d, "perClientConnLimit", ""), pcPairs); err != nil {
			return err
		}
	}
	facPairs := [][2]string{
		{"followSymbolLink", s.FileAccessControl.FollowSymbolLink},
		{"checkSymbolLink", s.FileAccessControl.CheckSymbolLink},
		{"requiredPermissionMask", s.FileAccessControl.RequiredPermissionMask},
		{"restrictedPermissionMask", s.FileAccessControl.RestrictedPermissionMask},
	}
	if anyNonEmpty(facPairs) {
		if err := setBlockDirectives(ensureTopBlock(d, "fileAccessControl", ""), facPairs); err != nil {
			return err
		}
	}
	return nil
}

// GetServerLogs reads server-level `errorlog` and `accesslog` blocks.
func (d *Document) GetServerLogs() ServerLogs {
	var logs ServerLogs
	if el := d.FindBlock("errorlog", ""); el != nil {
		logs.ErrorLog.Path = el.Value
		logs.ErrorLog.LogLevel, _ = GetDirective(el.Children, "logLevel")
		logs.ErrorLog.DebugLevel, _ = GetDirective(el.Children, "debugLevel")
		logs.ErrorLog.RollingSize, _ = GetDirective(el.Children, "rollingSize")
		logs.ErrorLog.KeepDays, _ = GetDirective(el.Children, "keepDays")
	}
	if al := d.FindBlock("accesslog", ""); al != nil {
		logs.AccessLog.Path = al.Value
		logs.AccessLog.LogFormat, _ = GetDirective(al.Children, "logFormat")
		logs.AccessLog.RollingSize, _ = GetDirective(al.Children, "rollingSize")
		logs.AccessLog.KeepDays, _ = GetDirective(al.Children, "keepDays")
	}
	return logs
}

// SetServerLogs updates server-level `errorlog` and `accesslog` blocks safely.
func (d *Document) SetServerLogs(l ServerLogs) error {
	elPairs := [][2]string{
		{"logLevel", l.ErrorLog.LogLevel},
		{"debugLevel", l.ErrorLog.DebugLevel},
		{"rollingSize", l.ErrorLog.RollingSize},
		{"keepDays", l.ErrorLog.KeepDays},
	}
	if l.ErrorLog.Path != "" || anyNonEmpty(elPairs) {
		el := d.FindBlock("errorlog", "")
		if el == nil {
			path := l.ErrorLog.Path
			if path == "" {
				path = "logs/error.log"
			}
			if err := ValidateDirectiveValue(path); err != nil {
				return err
			}
			el = ensureTopBlock(d, "errorlog", path)
		} else if l.ErrorLog.Path != "" {
			if err := updateBlockHeaderValue(el, l.ErrorLog.Path); err != nil {
				return err
			}
		}
		if err := setBlockDirectives(el, elPairs); err != nil {
			return err
		}
	}
	alPairs := [][2]string{
		{"logFormat", l.AccessLog.LogFormat},
		{"rollingSize", l.AccessLog.RollingSize},
		{"keepDays", l.AccessLog.KeepDays},
	}
	if l.AccessLog.Path != "" || anyNonEmpty(alPairs) {
		al := d.FindBlock("accesslog", "")
		if al == nil {
			path := l.AccessLog.Path
			if path == "" {
				path = "logs/access.log"
			}
			if err := ValidateDirectiveValue(path); err != nil {
				return err
			}
			al = ensureTopBlock(d, "accesslog", path)
		} else if l.AccessLog.Path != "" {
			if err := updateBlockHeaderValue(al, l.AccessLog.Path); err != nil {
				return err
			}
		}
		if err := setBlockDirectives(al, alPairs); err != nil {
			return err
		}
	}
	return nil
}

// ListModules enumerates all `module <name> {}` blocks in httpd_config.conf.
func (d *Document) ListModules() []ModuleConfig {
	out := make([]ModuleConfig, 0)
	for _, n := range d.Nodes {
		if n.Kind != NodeBlock || !strings.EqualFold(n.Key, "module") {
			continue
		}
		mc := ModuleConfig{Name: n.Value, Params: map[string]string{}}
		mc.Enabled, _ = GetDirective(n.Children, "ls_enabled")
		for _, ch := range n.Children {
			if ch.Kind != NodeDirective || !strings.EqualFold(ch.Key, "param") {
				continue
			}
			readModuleParamEntries(ch.Value, func(k, v string) {
				mc.Params[k] = v
			})
		}
		out = append(out, mc)
	}
	return out
}

// UpsertModule creates or updates a `module <name> {}` block preserving untouched params.
func (d *Document) UpsertModule(m ModuleConfig) error {
	if !isSafeOLSName(m.Name) {
		return fmt.Errorf("invalid module name %q", m.Name)
	}
	mod := ensureTopBlock(d, "module", m.Name)
	if m.Enabled != "" {
		if err := setBlockDirective(mod, "ls_enabled", m.Enabled); err != nil {
			return err
		}
	}
	for _, key := range m.ClearParams {
		if err := ValidateDirectiveValue(key); err != nil {
			return err
		}
		removeModuleParam(mod, key)
	}
	for k, v := range m.Params {
		if err := setModuleParam(mod, k, v); err != nil {
			return err
		}
	}
	return nil
}

// DeleteModule removes the named `module <name> {}` block if present.
func (d *Document) DeleteModule(name string) bool {
	return removeBlock(&d.Nodes, "module", name)
}

func anyNonEmpty(pairs [][2]string) bool {
	for _, kv := range pairs {
		if kv[1] != "" {
			return true
		}
	}
	return false
}
