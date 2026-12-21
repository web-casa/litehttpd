package olsconf

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/web-casa/litehttpd/admin/internal/cli"
	"github.com/web-casa/litehttpd/admin/internal/shm"
	"github.com/web-casa/litehttpd/admin/internal/store"
)

const fullSampleHTTPD = `# Server header
serverName                litehttpd-test
httpdWorkers              2
workerProcesses           2
user                      nobody
group                     nogroup
priority                  0
autoRestart               1
autoFix503                1
gracefulRestartTimeout    300
inMemBufSize              60M
swappingDir               /tmp/lshttpd/swap
showVersionNumber         0
useIpInProxyHeader        2
adminEmails               admin@example.com
workerVault               1

errorlog logs/error.log {
  logLevel                WARN
  debugLevel              0
  rollingSize             10M
  keepDays                30
}

accesslog logs/access.log {
  logFormat               "%h %l %u %t \"%r\" %>s %b"
  rollingSize             10M
  keepDays                14
}

tuning {
  maxConnections          10000
  maxSSLConnections       10000
  connTimeout             300
  maxKeepAliveReq         1000
  keepAliveTimeout        5
  smartKeepAlive          0
  sndBufSize              0
  rcvBufSize              0
  maxReqURLLen            32768
  maxReqHeaderSize        65536
  maxReqBodySize          2047M
  maxDynRespHeaderSize    32768
  maxDynRespSize          2047M
  useSendfile             1
  enableMMAP              1
  totalInMemCacheSize     20M
  totalMMapCacheSize      40M
  enableQuic              1
  quicShmDir              /dev/shm
  quicVersions            Q050,h3
  quicMaxStreams          100
  quicHandshakeTimeout    10
  quicIdleTimeout         30
  enableGzipCompress      1
  enableDynGzipCompress   1
  gzipCompressLevel       6
  gzipAutoUpdateStatic    1
  gzipStaticCompressLevel 6
  gzipMinFileSize         300
  gzipMaxFileSize         10M
  enableBrCompress        4
  brStaticCompressLevel   5
  enableZstdCompress      1
  zstdCompressLevel       3
  zstdAutoUpdateStatic    1
  zstdStaticCompressLevel 6
  compressibleTypes       default
}

accessControl {
  allow                   ALL
  deny                    10.0.0.1
}

perClientConnLimit {
  staticReqPerSec         0
  dynReqPerSec            0
  outBandwidth            0
  inBandwidth             0
  softLimit               10000
  hardLimit               10000
  gracePeriod             15
  banPeriod               300
}

fileAccessControl {
  followSymbolLink        1
  checkSymbolLink         0
  requiredPermissionMask  000
  restrictedPermissionMask 000
}

extprocessor lsphp {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp.sock
  maxConns                10
  instances               1
  persistConn             1
  backlog                 50
  respBuffer              0
  initTimeout             60
  retryTimeout            0
  path                    /usr/local/lsws/lsphp83/bin/lsphp
  env                     PHP_LSAPI_CHILDREN=10
  env                     LSAPI_AVOID_FORK=200M
  memSoftLimit            2047M
  memHardLimit            2047M
  procSoftLimit           1400
  procHardLimit           1500
}

scripthandler {
  add                     lsapi:lsphp php
}

module litehttpd_htaccess {
  ls_enabled              1
  param                   <<<END_param
HTACCESS_STAT_CACHE_TTL_MS 750
BotChallenge On
BotChallengeMode active
BotChallengeDifficulty 4
# inner comment preserved
CustomHeredoc keepval
  END_param
  param ALTCHA Off
}

listener HTTP {
  address                 *:80
  secure                  0
  notes                   primary http
  map                     Example *
}

listener HTTPS {
  address                 *:443
  secure                  1
  keyFile                 /etc/ssl/site.key
  certFile                /etc/ssl/site.crt
  certChain               1
  sslProtocol             24
  ciphers                 HIGH:!aNULL
  enableECDHE             1
  renegProtection         1
  enableSpdy              15
  enableOcsp              1
}

virtualhost Example {
  vhRoot                  /var/www/example
  configFile              $SERVER_ROOT/conf/vhosts/Example/vhconf.conf
  allowSymbolLink         0
  enableScript            1
  restrained              1
  setUIDMode              2
}
`

func TestServerConfigFullRoundTripAndCRUD(t *testing.T) {
	doc, err := VerifyRoundTrip(fullSampleHTTPD)
	if err != nil {
		t.Fatalf("VerifyRoundTrip failed: %v", err)
	}

	// ServerGeneral
	gen := doc.GetServerGeneral()
	if gen.ServerName != "litehttpd-test" || gen.HTTPDWorkers != "2" || gen.WorkerVault != "1" || gen.UseIPInProxyHeader != "2" {
		t.Fatalf("unexpected ServerGeneral: %+v", gen)
	}
	gen.ServerName = "litehttpd-prod"
	gen.HTTPDWorkers = "4"
	gen.AdminEmails = "ops@example.com"
	if err := doc.SetServerGeneral(gen); err != nil {
		t.Fatalf("SetServerGeneral failed: %v", err)
	}
	if got := doc.GetServerGeneral(); got.ServerName != "litehttpd-prod" || got.HTTPDWorkers != "4" {
		t.Fatalf("updated ServerGeneral mismatch: %+v", got)
	}
	if wp, _ := GetDirective(doc.Nodes, "workerProcesses"); wp != "4" {
		t.Fatalf("expected workerProcesses synced to 4, got %q", wp)
	}

	// CompressionConfig
	comp := doc.GetCompressionConfig()
	if comp.EnableZstdCompress != "1" || comp.GzipMinFileSize != "300" || comp.CompressibleTypes != "default" {
		t.Fatalf("unexpected CompressionConfig: %+v", comp)
	}
	if err := doc.SetCompressionConfig(CompressionConfig{ZstdCompressLevel: "9", BrStaticCompressLevel: "11"}); err != nil {
		t.Fatalf("SetCompressionConfig failed: %v", err)
	}
	if got := doc.GetCompressionConfig(); got.ZstdCompressLevel != "9" || got.BrStaticCompressLevel != "11" {
		t.Fatalf("updated CompressionConfig mismatch: %+v", got)
	}

	// ServerTuning (including enableQuic fallback + sync)
	tun := doc.GetServerTuning()
	if tun.QUICEnable != "1" || tun.ConnTimeout != "300" || tun.TotalMMapCacheSize != "40M" || tun.QUICIdleTimeout != "30" {
		t.Fatalf("unexpected ServerTuning: %+v", tun)
	}
	if err := doc.SetServerTuning(ServerTuning{QUICEnable: "0", KeepAliveTimeout: "10", MaxReqBodySize: "512M"}); err != nil {
		t.Fatalf("SetServerTuning failed: %v", err)
	}
	if got := doc.GetServerTuning(); got.QUICEnable != "0" || got.KeepAliveTimeout != "10" || got.MaxReqBodySize != "512M" {
		t.Fatalf("updated ServerTuning mismatch: %+v", got)
	}
	tb := doc.FindBlock("tuning", "")
	if eq, _ := GetDirective(tb.Children, "enableQuic"); eq != "0" {
		t.Fatalf("expected enableQuic synced to 0, got %q", eq)
	}

	// ServerSecurity
	sec := doc.GetServerSecurity()
	if sec.AccessControl.Allow != "ALL" || sec.PerClientConnLimit.BanPeriod != "300" || sec.FileAccessControl.FollowSymbolLink != "1" {
		t.Fatalf("unexpected ServerSecurity: %+v", sec)
	}
	if err := doc.SetServerSecurity(ServerSecurity{
		AccessControl:      AccessControl{Deny: "192.0.2.1"},
		PerClientConnLimit: PerClientConnLimit{StaticReqPerSec: "50", SoftLimit: "200"},
		FileAccessControl:  FileAccessControl{CheckSymbolLink: "1", RestrictedPermissionMask: "022"},
	}); err != nil {
		t.Fatalf("SetServerSecurity failed: %v", err)
	}
	gotSec := doc.GetServerSecurity()
	if gotSec.AccessControl.Deny != "192.0.2.1" || gotSec.PerClientConnLimit.StaticReqPerSec != "50" || gotSec.FileAccessControl.CheckSymbolLink != "1" {
		t.Fatalf("updated ServerSecurity mismatch: %+v", gotSec)
	}

	// ServerLogs
	logs := doc.GetServerLogs()
	if logs.ErrorLog.Path != "logs/error.log" || logs.AccessLog.KeepDays != "14" {
		t.Fatalf("unexpected ServerLogs: %+v", logs)
	}
	if err := doc.SetServerLogs(ServerLogs{
		ErrorLog:  ErrorLogConfig{Path: "/var/log/ols/error.log", LogLevel: "INFO", KeepDays: "60"},
		AccessLog: AccessLogConfig{Path: "/var/log/ols/access.log", RollingSize: "50M"},
	}); err != nil {
		t.Fatalf("SetServerLogs failed: %v", err)
	}
	gotLogs := doc.GetServerLogs()
	if gotLogs.ErrorLog.Path != "/var/log/ols/error.log" || gotLogs.ErrorLog.LogLevel != "INFO" || gotLogs.AccessLog.RollingSize != "50M" {
		t.Fatalf("updated ServerLogs mismatch: %+v", gotLogs)
	}

	// Module CRUD
	mods := doc.ListModules()
	if len(mods) != 1 || mods[0].Name != "litehttpd_htaccess" || mods[0].Params["CustomHeredoc"] != "keepval" {
		t.Fatalf("unexpected ListModules: %+v", mods)
	}
	if err := doc.UpsertModule(ModuleConfig{
		Name:    "cache",
		Enabled: "1",
		Params:  map[string]string{"checkPrivateCache": "1"},
	}); err != nil {
		t.Fatalf("UpsertModule failed: %v", err)
	}
	if err := doc.UpsertModule(ModuleConfig{
		Name:        "cache",
		ClearParams: []string{"checkPrivateCache"},
	}); err != nil {
		t.Fatalf("UpsertModule clear failed: %v", err)
	}
	if !doc.DeleteModule("cache") || doc.DeleteModule("missing") {
		t.Fatal("unexpected DeleteModule results")
	}
	if err := doc.UpsertModule(ModuleConfig{Name: "bad module!"}); err == nil {
		t.Fatal("expected error for invalid module name")
	}

	rendered := Render(doc)
	if _, err := VerifyRoundTrip(rendered); err != nil {
		t.Fatalf("rendered config failed VerifyRoundTrip: %v\n%s", err, rendered)
	}

	// Empty document creates missing blocks cleanly for compression, logs, security.
	emptyDoc, _ := Parse("")
	if err := emptyDoc.SetCompressionConfig(CompressionConfig{EnableZstdCompress: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := emptyDoc.SetServerLogs(ServerLogs{
		ErrorLog:  ErrorLogConfig{LogLevel: "WARN"},
		AccessLog: AccessLogConfig{RollingSize: "20M"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := emptyDoc.SetServerGeneral(ServerGeneral{ServerName: "fresh"}); err != nil {
		t.Fatal(err)
	}
	if err := emptyDoc.SetServerSecurity(ServerSecurity{}); err != nil {
		t.Fatal(err)
	}
	if err := emptyDoc.SetCompressionConfig(CompressionConfig{}); err != nil {
		t.Fatal(err)
	}
	if got := emptyDoc.GetServerGeneral(); got.ServerName != "fresh" {
		t.Fatalf("expected fresh serverName, got %+v", got)
	}
	if got := emptyDoc.GetServerLogs(); got.ErrorLog.Path != "logs/error.log" || got.AccessLog.Path != "logs/access.log" {
		t.Fatalf("expected default log paths, got %+v", got)
	}
	if _, err := VerifyRoundTrip(Render(emptyDoc)); err != nil {
		t.Fatalf("emptyDoc round-trip failed: %v", err)
	}
}

func TestListenersCRUDAndSSLProtocolMasks(t *testing.T) {
	if got := ParseSSLProtocolMask("24"); !reflect.DeepEqual(got, []string{"TLSv1.2", "TLSv1.3"}) {
		t.Fatalf("unexpected ParseSSLProtocolMask(24): %v", got)
	}
	if got := ParseSSLProtocolMask("bad"); got != nil {
		t.Fatalf("expected nil for invalid mask, got %v", got)
	}
	mask, err := BuildSSLProtocolMask([]string{"tlsv1.2", "TLSv1.3", "TLSv1.1", "TLSv1.0", "SSLv3"})
	if err != nil || mask != "31" {
		t.Fatalf("expected mask 31, got %q err=%v", mask, err)
	}
	if _, berr := BuildSSLProtocolMask(nil); berr == nil {
		t.Fatal("expected error for empty protocol slice")
	}
	if _, berr := BuildSSLProtocolMask([]string{"TLSv9"}); berr == nil {
		t.Fatal("expected error for unknown protocol")
	}

	doc, err := VerifyRoundTrip(fullSampleHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	lcs := doc.ListListenerConfigs()
	if len(lcs) != 2 {
		t.Fatalf("expected 2 listeners, got %+v", lcs)
	}
	https, ok := doc.GetListenerConfig("HTTPS")
	if !ok || https.SSLProtocol != "24" || https.EnableSpdy != "15" {
		t.Fatalf("unexpected HTTPS listener: ok=%v %+v", ok, https)
	}
	if _, ok := doc.GetListenerConfig("NOPE"); ok {
		t.Fatal("expected missing listener")
	}

	// Duplicate address detection (canonical *:80 == 0.0.0.0:80 == ANY:80), while [::]:80 is allowed.
	if err := doc.UpsertListener(ListenerConfig{Name: "Dup", Address: "0.0.0.0:80", Secure: "0"}); err == nil {
		t.Fatal("expected duplicate address conflict for 0.0.0.0:80")
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "HTTP6", Address: "[::]:80", Secure: "0"}); err != nil {
		t.Fatalf("IPv6 [::]:80 should coexist with *:80: %v", err)
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "Bad", Address: "not-an-addr"}); err == nil {
		t.Fatal("expected error for invalid address")
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "BadPort", Address: "*:99999"}); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "BadSec", Address: "*:9090", Secure: "2"}); err == nil {
		t.Fatal("expected error for invalid secure flag")
	}

	// Update existing listener preserving maps when Maps == nil.
	if err := doc.UpsertListener(ListenerConfig{
		Name:    "HTTP",
		Address: "*:80",
		Secure:  "0",
		Notes:   "updated note",
	}); err != nil {
		t.Fatal(err)
	}
	httpAfter, _ := doc.GetListenerConfig("HTTP")
	if len(httpAfter.Maps) != 1 || httpAfter.Maps[0].VHost != "Example" || httpAfter.Notes != "updated note" {
		t.Fatalf("expected existing maps preserved, got %+v", httpAfter)
	}

	// SetVHostListenerMappings inserts before wildcard map Example *.
	if err := doc.SetVHostListenerMappings("blog", []ListenerBinding{
		{ListenerName: "HTTP", Domains: "blog.example.com"},
		{ListenerName: "HTTPS", Domains: "blog.example.com, www.blog.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetVHostListenerMappings("blog", []ListenerBinding{
		{ListenerName: "Missing", Domains: "x.test"},
	}); err == nil {
		t.Fatal("expected error for missing listener")
	}
	// Detach blog from HTTP, keep on HTTPS.
	if err := doc.SetVHostListenerMappings("blog", []ListenerBinding{
		{ListenerName: "HTTPS", Domains: "blog.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	httpAfter, _ = doc.GetListenerConfig("HTTP")
	for _, m := range httpAfter.Maps {
		if m.VHost == "blog" {
			t.Fatalf("expected blog removed from HTTP listener, got %+v", httpAfter.Maps)
		}
	}
	httpsAfter, _ := doc.GetListenerConfig("HTTPS")
	if len(httpsAfter.Maps) != 1 || httpsAfter.Maps[0].VHost != "blog" {
		t.Fatalf("expected blog kept on HTTPS listener, got %+v", httpsAfter.Maps)
	}
	if err := doc.UpsertListener(ListenerConfig{
		Name: "HTTP", Address: "*:80", Secure: "0",
		Maps: []ListenerMapping{{VHost: "Example", Domains: "*"}},
	}); err != nil {
		t.Fatal(err)
	}
	// Additional validation and DeleteListener coverage.
	if err := doc.SetVHostListenerMappings("bad name!", nil); err == nil {
		t.Fatal("expected error for invalid vhost name")
	}
	if err := doc.SetVHostListenerMappings("blog", []ListenerBinding{{ListenerName: "HTTP", Domains: ""}}); err == nil {
		t.Fatal("expected error for empty domains")
	}
	if !doc.DeleteListener("HTTP6") || doc.DeleteListener("HTTP6") {
		t.Fatal("unexpected DeleteListener result")
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "BadMap", Address: "*:8081", Maps: []ListenerMapping{{VHost: "bad!", Domains: "x"}}}); err == nil {
		t.Fatal("expected error for invalid mapping vhost")
	}
	if err := doc.UpsertListener(ListenerConfig{Name: "BadName!", Address: "*:8081"}); err == nil {
		t.Fatal("expected error for invalid listener name")
	}
	if _, err := VerifyRoundTrip(Render(doc)); err != nil {
		t.Fatalf("listeners round-trip failed: %v", err)
	}
}

func TestExtProcessorsAndScriptHandlersCRUD(t *testing.T) {
	doc, err := VerifyRoundTrip(fullSampleHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	eps := doc.ListExtProcessors()
	if len(eps) != 1 || eps[0].RespBuffer != "0" || eps[0].MemSoftLimit != "2047M" || len(eps[0].Env) != 2 {
		t.Fatalf("unexpected extprocessors: %+v", eps)
	}
	// Backlog guard (>100 rejected) and type validation.
	if err := doc.UpsertExtProcessor(ExtProcessor{Name: "api", Type: "proxy", Address: "127.0.0.1:3000", Backlog: "101"}); err == nil {
		t.Fatal("expected backlog > 100 rejected")
	}
	if err := doc.UpsertExtProcessor(ExtProcessor{Name: "api", Type: "bogus", Address: "127.0.0.1:3000"}); err == nil {
		t.Fatal("expected invalid extprocessor type rejected")
	}
	if err := doc.UpsertExtProcessor(ExtProcessor{Name: "api", Backlog: "abc"}); err == nil {
		t.Fatal("expected non-numeric backlog rejected")
	}
	if err := doc.UpsertExtProcessor(ExtProcessor{Name: "noType"}); err == nil {
		t.Fatal("expected missing type rejected on create")
	}
	if err := doc.UpsertExtProcessor(ExtProcessor{
		Name:          "lb_pool",
		Type:          "loadbalancer",
		Address:       "127.0.0.1:3000",
		Workers:       "proxy:api1,proxy:api2",
		MaxConns:      "100",
		Backlog:       "100",
		InitTimeout:   "30",
		RetryTimeout:  "5",
		Env:           []string{"APP_ENV=prod"},
		ChildrenEnv:   "12",
		ProcHardLimit: "500",
	}); err != nil {
		t.Fatalf("UpsertExtProcessor lb_pool failed: %v", err)
	}
	if !doc.DeleteExtProcessor("lb_pool") || doc.DeleteExtProcessor("lb_pool") {
		t.Fatal("unexpected DeleteExtProcessor result")
	}

	shs := doc.ListScriptHandlers()
	if len(shs) != 1 || shs[0].Suffix != "php" || shs[0].Type != "lsapi" || shs[0].Handler != "lsphp" {
		t.Fatalf("unexpected script handlers: %+v", shs)
	}
	if err := doc.UpsertScriptHandler(ScriptHandler{Suffix: "py", Type: "fcgi", Handler: "pyapp"}); err != nil {
		t.Fatal(err)
	}
	if err := doc.UpsertScriptHandler(ScriptHandler{Suffix: "php", Type: "lsapi", Handler: "lsphp83"}); err != nil {
		t.Fatal(err)
	}
	if err := doc.UpsertScriptHandler(ScriptHandler{Suffix: "", Type: "lsapi", Handler: "lsphp"}); err == nil {
		t.Fatal("expected empty suffix rejected")
	}
	if err := doc.UpsertScriptHandler(ScriptHandler{Suffix: "rb", Type: "invalid", Handler: "ruby"}); err == nil {
		t.Fatal("expected invalid script handler type rejected")
	}
	if !doc.DeleteScriptHandler("py") || doc.DeleteScriptHandler("py") {
		t.Fatal("unexpected DeleteScriptHandler result")
	}
	if _, err := VerifyRoundTrip(Render(doc)); err != nil {
		t.Fatalf("extapps round-trip failed: %v", err)
	}
}

func TestDefenseConfig5DAndHeredocClear(t *testing.T) {
	doc, err := VerifyRoundTrip(fullSampleHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	def := doc.GetDefenseConfig()
	if def.StatCacheTTLMS != "750" || def.BotChallenge != "On" || def.BotChallengeMode != "active" ||
		def.BotChallengeDifficulty != "4" || def.ALTCHA != "Off" || def.ExtraParams["CustomHeredoc"] != "keepval" {
		t.Fatalf("unexpected GetDefenseConfig: %+v", def)
	}
	err = doc.SetDefenseConfig(DefenseConfig{
		Enabled:                   "1",
		StatCacheTTLMS:            "1500",
		BotChallenge:              "Off",
		BotChallengeProvider:      "altcha",
		BotChallengeTTL:           "3600",
		BotChallengeAction:        "challenge",
		BotChallengeEscalate:      "block",
		BotChallengePreset:        "strict",
		ALTCHA:                    "On",
		ALTCHAMaxNumber:           "50000",
		ALTCHAInvisible:           "1",
		BruteForceProtection:      "On",
		BruteForceAllowedAttempts: "5",
		BruteForceWindow:          "300",
		BruteForceAction:          "throttle",
		AIPolicySignal:            "allow",
		AIPolicyVerify:            "spoof-deny",
		VerifiedBotSigPolicy:      "required",
		ClearKeys:                 []string{"BotChallengeMode", "BotChallengeDifficulty"},
		ExtraParams:               map[string]string{"CustomAdded": "1"},
	})
	if err != nil {
		t.Fatalf("SetDefenseConfig failed: %v", err)
	}
	out := Render(doc)
	if _, verr := VerifyRoundTrip(out); verr != nil {
		t.Fatalf("defense heredoc round-trip failed: %v\n%s", verr, out)
	}
	after := doc.GetDefenseConfig()
	if after.BotChallengeMode != "" || after.BotChallengeDifficulty != "" {
		t.Fatalf("expected cleared keys absent, got %+v", after)
	}
	if after.StatCacheTTLMS != "1500" || after.BotChallenge != "Off" || after.BruteForceAllowedAttempts != "5" ||
		after.ALTCHAMaxNumber != "50000" || after.AIPolicyVerify != "spoof-deny" || after.VerifiedBotSigPolicy != "required" ||
		after.ExtraParams["CustomHeredoc"] != "keepval" || after.ExtraParams["CustomAdded"] != "1" {
		t.Fatalf("unexpected post-update DefenseConfig: %+v", after)
	}

	// Clearing every entry in a heredoc removes the empty param node cleanly.
	singleHeredoc := "module litehttpd_htaccess {\n  ls_enabled 1\n  param <<<END_p\nBotChallenge On\n  END_p\n}\n"
	hd, err := VerifyRoundTrip(singleHeredoc)
	if err != nil {
		t.Fatal(err)
	}
	if err := hd.SetDefenseConfig(DefenseConfig{ClearKeys: []string{"BotChallenge"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(Render(hd), "END_p") {
		t.Fatalf("expected emptied heredoc removed:\n%s", Render(hd))
	}
	if _, err := Parse("module x {\n  param <<<UNTERM\nabc\n}\n"); !errors.Is(err, ErrUnbalancedBraces) {
		t.Fatalf("expected ErrUnbalancedBraces for unterminated heredoc, got %v", err)
	}
	if _, _, err := formatHeredocDirective("  ", "rules", "END_r", "bad\x00data", "\n"); err == nil {
		t.Fatal("expected NUL rejected in heredoc body")
	}
	if m := safeHeredocMarker("END_r", "foo\nEND_r\nbar"); m != "END_r_2" {
		t.Fatalf("expected collision-safe marker END_r_2, got %q", m)
	}
}

func TestVHostDetailAndAllVHosts(t *testing.T) {
	httpdDoc, err := VerifyRoundTrip(fullSampleHTTPD)
	if err != nil {
		t.Fatal(err)
	}
	allVH := httpdDoc.ListAllVHosts()
	if len(allVH) != 1 || allVH[0].Restrained != "1" || allVH[0].SetUIDMode != "2" {
		t.Fatalf("unexpected ListAllVHosts: %+v", allVH)
	}
	if uerr := httpdDoc.UpdateVHostBlock(VHostBlock{Name: "Example", EnableScript: "0", Restrained: "0"}); uerr != nil {
		t.Fatal(uerr)
	}
	if uerr := httpdDoc.UpdateVHostBlock(VHostBlock{Name: "Missing"}); uerr == nil {
		t.Fatal("expected error updating missing virtualhost")
	}

	const sampleVH = `docRoot                   $VH_ROOT/public_html
vhDomain                  example.com
vhAliases                 www.example.com
adminEmails               webmaster@example.com
enableGzip                1
enableBr                  1
enableZstd                1

index {
  useServer               0
  indexFiles              index.php, index.html
  autoIndex               0
}

errorlog $VH_ROOT/logs/error.log {
  logLevel                WARN
}

accesslog $VH_ROOT/logs/access.log {
  logFormat               "%h %r %s"
}

rewrite {
  enable                  1
  autoLoadHtaccess        1
  logLevel                0
  rules                   <<<END_rules
RewriteEngine On
RewriteRule ^old$ /new [R=301,L]
  END_rules
}

context /api/ {
  type                    proxy
  handler                 api_backend
  allowBrowse             1
  extraHeaders            <<<END_extraHeaders
X-Frame-Options SAMEORIGIN
X-Content-Type-Options nosniff
  END_extraHeaders
  # litehttpd:stripPrefix 1
}

websocket /ws {
  address                 127.0.0.1:8081
}

expires {
  enableExpires           1
  expiresDefault          A86400
  expiresByType           image/*=A2592000
}

vhssl {
  keyFile                 /etc/ssl/example.key
  certFile                /etc/ssl/example.crt
  certChain               1
  sslProtocol             24
  ciphers                 HIGH:!aNULL
  enableSpdy              15
  enableOcsp              1
}

accessControl {
  allow                   ALL
}

extprocessor api_backend {
  type                    proxy
  address                 127.0.0.1:3000
  maxConns                50
}

scripthandler {
  add                     lsapi:lsphp php
}
`
	vhDoc, err := VerifyRoundTrip(sampleVH)
	if err != nil {
		t.Fatalf("vhconf VerifyRoundTrip failed: %v", err)
	}
	detail := ExtractVHostDetail(vhDoc)
	if detail.General.DocRoot != "$VH_ROOT/public_html" || detail.General.IndexFiles != "index.php, index.html" {
		t.Fatalf("unexpected General: %+v", detail.General)
	}
	if !strings.Contains(detail.Rewrite.Rules, "RewriteRule ^old$ /new") {
		t.Fatalf("unexpected Rewrite.Rules: %q", detail.Rewrite.Rules)
	}
	if len(detail.Contexts) != 1 || !detail.Contexts[0].StripPrefix || !strings.Contains(detail.Contexts[0].ExtraHeaders, "X-Frame-Options") {
		t.Fatalf("unexpected Contexts: %+v", detail.Contexts)
	}
	if len(detail.WebSockets) != 1 || detail.WebSockets[0].Address != "127.0.0.1:8081" {
		t.Fatalf("unexpected WebSockets: %+v", detail.WebSockets)
	}
	if detail.Expires.ExpiresDefault != "A86400" || detail.SSL.EnableOcsp != "1" || detail.AccessControl.Allow != "ALL" {
		t.Fatalf("unexpected Expires/SSL/ACL: %+v %+v %+v", detail.Expires, detail.SSL, detail.AccessControl)
	}
	if detail.Logs.ErrorLogLevel != "WARN" || len(detail.ExtProcessors) != 1 || len(detail.ScriptHandlers) != 1 {
		t.Fatalf("unexpected Logs/ExtProcessors/ScriptHandlers: %+v %+v %+v", detail.Logs, detail.ExtProcessors, detail.ScriptHandlers)
	}

	// Mutate detail and verify round-trip.
	detail.Rewrite.Rules = "RewriteEngine On\nRewriteRule ^a$ /b [L]\nEND_rules"
	detail.Contexts = append(detail.Contexts, VHostContext{
		URI:        "/old/",
		Type:       "redirect",
		Location:   "https://example.com/new/",
		StatusCode: "301",
	})
	detail.Contexts[0].StripPrefix = false
	detail.Contexts[0].ExtraHeaders = "HeaderA 1\nHeaderB 2"
	detail.WebSockets = []VHostWebSocket{{URI: "/chat", Address: "127.0.0.1:9090"}}
	detail.ExtProcessors = append(detail.ExtProcessors, ExtProcessor{Name: "ws_up", Type: "proxy", Address: "127.0.0.1:9090"})
	detail.ScriptHandlers = []ScriptHandler{{Suffix: "php83", Type: "lsapi", Handler: "lsphp"}}
	detail.Logs.ErrorLogPath = "$VH_ROOT/logs/err2.log"
	detail.Logs.AccessLogPath = "$VH_ROOT/logs/acc2.log"
	if aerr := ApplyVHostDetail(vhDoc, detail); aerr != nil {
		t.Fatalf("ApplyVHostDetail failed: %v", aerr)
	}
	out := Render(vhDoc)
	reParsed, err := VerifyRoundTrip(out)
	if err != nil {
		t.Fatalf("updated vhconf round-trip failed: %v\n%s", err, out)
	}
	after := ExtractVHostDetail(reParsed)
	if len(after.Contexts) != 2 || after.Contexts[0].StripPrefix || len(after.WebSockets) != 1 || after.WebSockets[0].URI != "/chat" {
		t.Fatalf("post-apply vhost detail mismatch: %+v", after)
	}
	if !strings.Contains(out, "END_rules_2") {
		t.Fatalf("expected non-colliding END_rules_2 marker in output:\n%s", out)
	}
	if len(after.ExtProcessors) != 2 || len(after.ScriptHandlers) != 1 || after.ScriptHandlers[0].Suffix != "php83" {
		t.Fatalf("expected synced vhost extprocessors/scripthandlers, got %+v %+v", after.ExtProcessors, after.ScriptHandlers)
	}

	// Validation errors.
	if err := ApplyVHostDetail(nil, VHostDetail{}); err == nil {
		t.Fatal("expected error for nil doc")
	}
	if err := ApplyVHostDetail(vhDoc, VHostDetail{Contexts: []VHostContext{{URI: "/bad", Type: "unknown"}}}); err == nil {
		t.Fatal("expected error for invalid context type")
	}
	if err := ApplyVHostDetail(vhDoc, VHostDetail{WebSockets: []VHostWebSocket{{URI: "/ws", Address: ""}}}); err == nil {
		t.Fatal("expected error for empty websocket address")
	}
}

func TestMultiFileTransactionApplyRollbackAndDecoupledProbe(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	httpdPath := filepath.Join(dir, "conf", "httpd_config.conf")
	vhPath := filepath.Join(dir, "conf", "vhosts", "app", "vhconf.conf")
	_ = os.MkdirAll(filepath.Dir(httpdPath), 0o755)
	_ = os.WriteFile(httpdPath, []byte(sampleOLSConf), 0o644)

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	olsBin := filepath.Join(binDir, "openlitespeed")
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	auditBin := filepath.Join(binDir, "litehttpd-audit")
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[WARN] minor'\nexit 1\n"), 0o755)
	_ = os.WriteFile(auditBin, []byte("#!/bin/sh\necho '{\"version\":\"1\",\"summary\":{\"errors\":0},\"files\":[]}'\nexit 0\n"), 0o755)

	shmPath := filepath.Join(dir, "metrics.shm")
	var page [shm.MetricsStructSize]byte
	binary.LittleEndian.PutUint32(page[0:4], shm.MetricsMagic)
	binary.LittleEndian.PutUint32(page[4:8], shm.MetricsVersion)
	binary.LittleEndian.PutUint32(page[8:12], shm.MetricsStructSize)
	binary.LittleEndian.PutUint32(page[24:28], shm.FeatCL9)
	_ = os.WriteFile(shmPath, page[:], 0o600)

	tx := &Transaction{
		Store:      st,
		OLSRoot:    dir,
		CLI:        cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: auditBin}),
		MetricsSHM: shmPath,
		ProbeFn:    func(context.Context) error { return nil },
	}

	// 1. Validation errors.
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{}); aerr == nil {
		t.Fatal("expected error for empty changes")
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: "relative.conf"}},
	}); aerr == nil {
		t.Fatal("expected error for relative path")
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: httpdPath}, {Path: httpdPath}},
	}); aerr == nil {
		t.Fatal("expected error for duplicate paths")
	}

	// 2. Malformed .conf rejected before touching disk.
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: httpdPath, Content: []byte("listener Bad {\n")}},
	}); !errors.Is(aerr, ErrUnbalancedBraces) {
		t.Fatalf("expected ErrUnbalancedBraces, got %v", aerr)
	}

	// 3. Config test [ERROR] rolls back BOTH updated httpd_config.conf and newly created vhconf.conf.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[ERROR] syntax bad'\nexit 1\n"), 0o755)
	newVH := "docRoot /var/www/app\ncontext / {\n  type proxy\n  handler backend_3000\n}\n"
	res, err := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: httpdPath, Content: []byte(sampleOLSConf + "# multi-bad\n")},
			{Path: vhPath, Content: []byte(newVH), Perm: 0o644},
		},
		Note: "should rollback",
	})
	if err == nil || !res.RolledBack || res.SnapshotID != "" {
		t.Fatalf("expected clean multi rollback, got res=%+v err=%v", res, err)
	}
	afterHTTPD, _ := os.ReadFile(httpdPath)
	if string(afterHTTPD) != sampleOLSConf {
		t.Fatal("httpd_config.conf not restored after multi rollback")
	}
	if _, serr := os.Stat(vhPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("new vhconf.conf should be removed on rollback, err=%v", serr)
	}

	// 4. Reload failure rolls back all files.
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\necho '[WARN] minor'\nexit 1\n"), 0o755)
	failCtrl := filepath.Join(binDir, "lswsctrl-fail")
	_ = os.WriteFile(failCtrl, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: failCtrl, AuditBin: auditBin})
	res, err = tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: httpdPath, Content: []byte(sampleOLSConf + "# reload-fail\n")},
			{Path: vhPath, Content: []byte(newVH)},
		},
	})
	if err == nil || res.RolledBack || !strings.Contains(err.Error(), "rollback FAILED") {
		t.Fatalf("expected rollback failure report when reload binary fails, got res=%+v err=%v", res, err)
	}
	if !tx.IsRecoveryBlocked() {
		t.Fatal("expected txRecoveryBlocked=true after rollback failure")
	}

	// 5. Recover with healthy control binary, then probe failure rolls back cleanly and keeps original bytes.
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: auditBin})
	if rep, rerr := tx.RecoverPendingMultiTx(); rerr != nil || !rep.Recovered || tx.IsRecoveryBlocked() {
		t.Fatalf("expected RecoverPendingMultiTx to unblock tx, got rep=%+v err=%v blocked=%v", rep, rerr, tx.IsRecoveryBlocked())
	}
	tx.ProbeFn = func(context.Context) error { return errors.New("listener down") }
	res, err = tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: httpdPath, Content: []byte(sampleOLSConf + "# probe-fail\n")},
			{Path: vhPath, Content: []byte(newVH)},
		},
	})
	if err == nil || !res.RolledBack || res.Reloaded {
		t.Fatalf("expected rollback on probe failure, got res=%+v err=%v", res, err)
	}

	// 6. StrictAudit blocks cleanly before writing.
	badAudit := filepath.Join(binDir, "audit-bad")
	_ = os.WriteFile(badAudit, []byte("#!/bin/sh\necho '{\"version\":\"1\",\"summary\":{\"errors\":2},\"files\":[]}'\nexit 2\n"), 0o755)
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: badAudit})
	res, err = tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes:     []FileChange{{Path: httpdPath, Content: []byte(sampleOLSConf + "# audit-fail\n")}},
		StrictAudit: true,
	})
	if !errors.Is(err, ErrAuditBlocked) {
		t.Fatalf("expected ErrAuditBlocked, got res=%+v err=%v", res, err)
	}

	// 7. Happy apply (proxy backend :3000 is stopped, ProbeFn succeeds) + ListMultiSnapshots + RollbackMulti.
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: auditBin})
	tx.ProbeFn = func(context.Context) error { return nil }
	res, err = tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: httpdPath, Content: []byte(sampleOLSConf + "# happy\n")},
			{Path: vhPath, Content: []byte(newVH), Perm: 0o644},
		},
		Note: "deploy app",
	})
	if err != nil || !res.Reloaded || res.SnapshotID == "" || len(res.Warnings) == 0 {
		t.Fatalf("expected clean multi apply with warning captured, got res=%+v err=%v", res, err)
	}
	snaps, err := tx.ListMultiSnapshots()
	if err != nil || len(snaps) == 0 {
		t.Fatalf("expected multi snapshot listed, got %+v err=%v", snaps, err)
	}
	if _, rerr := tx.RollbackMulti(context.Background(), "bad-id"); !errors.Is(rerr, store.ErrBadID) {
		t.Fatalf("expected ErrBadID, got %v", rerr)
	}
	rbRes, err := tx.RollbackMulti(context.Background(), res.SnapshotID)
	if err != nil || !rbRes.Reloaded {
		t.Fatalf("RollbackMulti failed: %+v err=%v", rbRes, err)
	}
	restoredHTTPD, _ := os.ReadFile(httpdPath)
	if string(restoredHTTPD) != sampleOLSConf {
		t.Fatal("RollbackMulti did not restore httpd_config.conf")
	}
	if _, serr := os.Stat(vhPath); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("RollbackMulti did not delete newly created vhconf.conf: %v", serr)
	}

	// Verify httpdConfigForProbe extracts candidate or OLSRoot httpd_config.conf without touching backends.
	if got := tx.httpdConfigForProbe([]FileChange{{Path: httpdPath, Content: []byte("listener X {\n  address *:80\n}\n")}}); !strings.Contains(got, "listener X") {
		t.Fatalf("unexpected candidate httpdConfigForProbe: %q", got)
	}
	if got := tx.httpdConfigForProbe(nil); !strings.Contains(got, "listener Default") {
		t.Fatalf("unexpected disk httpdConfigForProbe: %q", got)
	}

	// 8. Delete change + SkipTest/SkipReload + non-strict audit warning + probeLocalPort.
	extraFile := filepath.Join(dir, "conf", "extra.conf")
	_ = os.WriteFile(extraFile, []byte("foo bar\n"), 0o644)
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: badAudit})
	tx.SkipTest = true
	delRes, err := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes:    []FileChange{{Path: extraFile, Delete: true}},
		SkipReload: true,
	})
	if err != nil || delRes.Reloaded {
		t.Fatalf("expected delete with SkipReload to succeed, got res=%+v err=%v", delRes, err)
	}
	if _, serr := os.Stat(extraFile); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected extra.conf deleted, err=%v", serr)
	}
	// Non-strict audit failure records warning and succeeds.
	tx.CLI = cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin, AuditBin: filepath.Join(binDir, "missing-audit")})
	warnRes, err := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes:    []FileChange{{Path: extraFile, Content: []byte("foo baz\n")}},
		SkipReload: true,
	})
	if err != nil || len(warnRes.Warnings) == 0 {
		t.Fatalf("expected warning on non-strict missing audit bin, got res=%+v err=%v", warnRes, err)
	}
	// Checksum mismatch on corrupted multi snapshot bundle.
	snapFile := filepath.Join(st.Dir(), multiSnapSubdir, delRes.SnapshotID+".json")
	rawSnap, _ := os.ReadFile(snapFile)
	origB64 := base64.StdEncoding.EncodeToString([]byte("foo bar\n"))
	badB64 := base64.StdEncoding.EncodeToString([]byte("corrupt\n"))
	_ = os.WriteFile(snapFile, []byte(strings.Replace(string(rawSnap), origB64, badB64, 1)), 0o600)
	if _, err := tx.RollbackMulti(context.Background(), delRes.SnapshotID); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %v", err)
	}
	// Real loopback probe helper.
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	defer ln.Close()
	if perr := probeLocalPort(ln.Addr().String()); perr != nil {
		t.Fatalf("expected probeLocalPort to succeed: %v", perr)
	}
	_ = ln.Close()
	if perr := probeLocalPort(ln.Addr().String()); perr == nil {
		t.Fatal("expected probeLocalPort to fail on closed listener")
	}
}

func TestAdditionalEdgeCases(t *testing.T) {
	// Empty vhconf logs & single-line rules & heredoc conversion.
	emptyVH, _ := Parse("")
	if err := ApplyVHostDetail(emptyVH, VHostDetail{
		Rewrite: VHostRewrite{Enable: "1", Rules: "RewriteEngine On"},
		Logs:    VHostLogs{ErrorLogLevel: "WARN", AccessLogFormat: "combined"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyVHostDetail(emptyVH, VHostDetail{
		Rewrite: VHostRewrite{Rules: "RewriteEngine On\nRewriteRule ^x$ /y [L]"},
	}); err != nil {
		t.Fatal(err)
	}
	if got := ExtractVHostDetail(emptyVH); got.Logs.ErrorLogPath == "" || got.Logs.AccessLogPath == "" || !strings.Contains(got.Rewrite.Rules, "RewriteRule") {
		t.Fatalf("unexpected emptyVH detail: %+v", got)
	}
	if _, err := VerifyRoundTrip(Render(emptyVH)); err != nil {
		t.Fatalf("emptyVH round-trip failed: %v", err)
	}

	// Flat httpd_config without tuning block + dual-key stat cache TTL + inline clear.
	flat, err := Parse("maxConnections 500\nmodule litehttpd_htaccess {\n  ls_enabled 1\n  param HTAccessStatCacheTTL 100\n  param HTACCESS_STAT_CACHE_TTL_MS 200\n  param RateLimit 10/60\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := flat.SetServerTuning(ServerTuning{MaxConnections: "900", ConnTimeout: "60", QUICEnable: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := flat.SetDefenseConfig(DefenseConfig{StatCacheTTLMS: "400", ClearKeys: []string{"RateLimit"}}); err != nil {
		t.Fatal(err)
	}
	def := flat.GetDefenseConfig()
	if def.StatCacheTTLMS != "400" || def.RateLimit != "" {
		t.Fatalf("unexpected flat defense config: %+v", def)
	}
	if err := flat.UpdateExtProcessor(ExtProcessor{Name: "nonexistent"}); err == nil {
		t.Fatal("expected error for missing extprocessor")
	}
	// Empty heredoc round-trip + invalid ParsePort + CRLF lines.
	crlf := "serverName test\r\nmodule litehttpd_htaccess {\r\n  ls_enabled 1\r\n  param <<<END_e\r\n  END_e\r\n}\r\n"
	if _, err := VerifyRoundTrip(crlf); err != nil {
		t.Fatalf("CRLF empty heredoc round-trip failed: %v", err)
	}
	if ParsePort("invalid") != 0 {
		t.Fatal("expected ParsePort(invalid) == 0")
	}
}

func TestCrossReviewHardening(t *testing.T) {
	// 1. AllowedRoots confinement, EnsureAllowedRoot, symlink escape, ETag/MustNotExist, IsRollback, limits, staged write.
	dir := t.TempDir()
	outsideDir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confDir := filepath.Join(dir, "conf")
	certsDir := filepath.Join(dir, "certs")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(certsDir, 0o755)
	httpdPath := filepath.Join(confDir, "httpd_config.conf")
	_ = os.WriteFile(httpdPath, []byte(sampleOLSConf), 0o644)
	outsideFile := filepath.Join(outsideDir, "escape.conf")
	_ = os.WriteFile(outsideFile, []byte("secret 1\n"), 0o644)
	symPath := filepath.Join(confDir, "sym.conf")
	if serr := os.Symlink(outsideFile, symPath); serr != nil {
		t.Fatal(serr)
	}

	tx := &Transaction{
		Store:      st,
		OLSRoot:    dir,
		SkipTest:   true,
		SkipReload: true,
	}
	if rerr := tx.EnsureAllowedRoot("relative/root"); rerr == nil {
		t.Fatal("expected error for relative allowed root")
	}
	// Reject path outside default OLSRoot/conf.
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: outsideFile, Content: []byte("x 1\n")}},
	}); aerr == nil || !strings.Contains(aerr.Error(), "outside allowed transaction roots") {
		t.Fatalf("expected outside root rejection, got %v", aerr)
	}
	// Register extra trusted root via EnsureAllowedRoot.
	certFile := filepath.Join(certsDir, "site.pem")
	if rerr := tx.EnsureAllowedRoot(certsDir); rerr == nil {
		// tx.AllowedRoots was empty; ensure OLSRoot/conf is also added when overriding AllowedRoots.
		_ = tx.EnsureAllowedRoot(confDir)
	} else {
		t.Fatal(rerr)
	}
	if rerr := tx.EnsureAllowedRoot(certsDir); rerr != nil {
		t.Fatal(rerr)
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: certFile, Content: []byte("PEM"), Perm: 0o600}},
	}); aerr != nil {
		t.Fatalf("expected ApplyMulti under registered AllowedRoots to succeed: %v", aerr)
	}
	// Reject symlink escape inside trusted root.
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: symPath, Content: []byte("overwrite\n")}},
	}); aerr == nil {
		t.Fatal("expected symlink escape to be rejected")
	}
	// Max file count rejection (33 > 32).
	tooMany := make([]FileChange, maxMultiFiles+1)
	for i := range tooMany {
		tooMany[i] = FileChange{Path: filepath.Join(confDir, "f"+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+".conf"), Content: []byte("a 1\n")}
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{Changes: tooMany}); aerr == nil || !strings.Contains(aerr.Error(), "too many files") {
		t.Fatalf("expected maxMultiFiles rejection, got %v", aerr)
	}
	// Max encoded snapshot size rejection (5 x 8 MiB raw -> ~53 MiB base64 okay, 7 x 8 MiB -> >64 MiB base64).
	big := make([]byte, MaxConfigBytes)
	bigChanges := make([]FileChange, 7)
	for i := range bigChanges {
		bigChanges[i] = FileChange{Path: filepath.Join(confDir, "big"+string(rune('0'+i))+".txt"), Content: big}
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{Changes: bigChanges}); aerr == nil || !strings.Contains(aerr.Error(), "max encoded snapshot size") {
		t.Fatalf("expected max encoded snapshot size rejection, got %v", aerr)
	}
	// Lock-inside ExpectedSHA256 & MustNotExist checks.
	origHTTPD, origETag, _, rerr := ReadConfigWithETag(httpdPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: httpdPath, Content: origHTTPD, ExpectedSHA256: "deadbeef"}},
	}); !errors.Is(aerr, ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict on SHA256 mismatch, got %v", aerr)
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: httpdPath, Content: origHTTPD, MustNotExist: true}},
	}); !errors.Is(aerr, ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict on MustNotExist for existing file, got %v", aerr)
	}
	newFile := filepath.Join(confDir, "new.conf")
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: newFile, Content: []byte("ok 1\n"), ExpectedSHA256: origETag}},
	}); !errors.Is(aerr, ErrETagConflict) {
		t.Fatalf("expected ErrETagConflict when ExpectedSHA256 set on missing file, got %v", aerr)
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: newFile, Delete: true, MustNotExist: true}},
	}); aerr == nil {
		t.Fatal("expected error when both Delete and MustNotExist set")
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: httpdPath, Content: origHTTPD, ExpectedSHA256: origETag},
			{Path: newFile, Content: []byte("ok 1\n"), MustNotExist: true},
		},
	}); aerr != nil {
		t.Fatalf("expected matching ETag + MustNotExist apply to succeed: %v", aerr)
	}
	// Staged install failure leaves first file completely untouched.
	hlTarget := filepath.Join(confDir, "hl.conf")
	hlTwin := filepath.Join(confDir, "hl-twin.conf")
	_ = os.WriteFile(hlTarget, []byte("a 1\n"), 0o644)
	_ = os.Link(hlTarget, hlTwin)
	firstPath := filepath.Join(confDir, "first.conf")
	_ = os.WriteFile(firstPath, []byte("orig 1\n"), 0o644)
	if res, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: firstPath, Content: []byte("changed 2\n")},
			{Path: hlTarget, Content: []byte("bad 2\n")},
		},
	}); aerr == nil || res.RolledBack {
		t.Fatalf("expected stage failure without touching first file, got res=%+v err=%v", res, aerr)
	}
	if got, _ := os.ReadFile(firstPath); string(got) != "orig 1\n" {
		t.Fatalf("first file was mutated despite stage failure: %q", string(got))
	}
	// RollbackMulti skips VerifyRoundTrip and rejects snapshot targeting outside AllowedRoots.
	badContent := []byte("listener Unclosed {\n")
	badSnapID := "20261220T000000Z-abcdef01"
	badBundle := MultiSnapshotBundle{
		Meta: MultiSnapshotMeta{ID: badSnapID, CreatedAt: "2026-12-20T00:00:00Z", Files: []string{newFile}},
		Files: []MultiSnapshotFile{{
			Path: newFile, Existed: true, Content: badContent, SHA256: store.SHA256Hex(badContent), Perm: 0o640, UID: 1000, GID: 1000,
		}},
	}
	rawBad, _ := json.Marshal(badBundle)
	snapDir := filepath.Join(st.Dir(), multiSnapSubdir)
	_ = os.MkdirAll(snapDir, 0o700)
	_ = os.WriteFile(filepath.Join(snapDir, badSnapID+".json"), rawBad, 0o600)
	if _, rbErr := tx.RollbackMulti(context.Background(), badSnapID); rbErr != nil {
		t.Fatalf("expected RollbackMulti to skip VerifyRoundTrip for pre-existing bad config, got %v", rbErr)
	}
	if got, _ := os.ReadFile(newFile); !bytes.Equal(got, badContent) {
		t.Fatalf("expected rolled-back content verbatim, got %q", string(got))
	}
	escSnapID := "20261220T000001Z-abcdef02"
	escBundle := MultiSnapshotBundle{
		Meta:  MultiSnapshotMeta{ID: escSnapID, CreatedAt: "2026-12-20T00:00:01Z", Files: []string{outsideFile}},
		Files: []MultiSnapshotFile{{Path: outsideFile, Existed: true, Content: []byte("x"), SHA256: store.SHA256Hex([]byte("x")), Perm: 0o644, UID: -1, GID: -1}},
	}
	rawEsc, _ := json.Marshal(escBundle)
	_ = os.WriteFile(filepath.Join(snapDir, escSnapID+".json"), rawEsc, 0o600)
	if _, rbErr := tx.RollbackMulti(context.Background(), escSnapID); rbErr == nil || !strings.Contains(rbErr.Error(), "rejected path") {
		t.Fatalf("expected RollbackMulti to reject outside root path, got %v", rbErr)
	}
	// HasOwnership override in resolveWriteOwnership.
	if _, u, g := resolveWriteOwnership(FileChange{UID: 42, GID: 43, HasOwnership: true}, MultiSnapshotFile{UID: -1, GID: -1}); u != 42 || g != 43 {
		t.Fatalf("expected HasOwnership to apply ch.UID/GID, got %d:%d", u, g)
	}

	// 2. CRLF heredoc extraction & write-back.
	crlfVH := "rewrite {\r\n  enable 1\r\n  rules <<<END_rules\r\nRewriteEngine On\r\nRewriteRule ^a$ /b [L]\r\nEND_rules\r\n}\r\ncontext / {\r\n  extraHeaders <<<END_hdr\r\nX-A: 1\r\nX-B: 2\r\nEND_hdr\r\n}\r\n"
	vhDoc, verr := VerifyRoundTrip(crlfVH)
	if verr != nil {
		t.Fatalf("CRLF heredoc VerifyRoundTrip failed: %v", verr)
	}
	det := ExtractVHostDetail(vhDoc)
	if strings.ContainsRune(det.Rewrite.Rules, '\r') || strings.ContainsRune(det.Contexts[0].ExtraHeaders, '\r') {
		t.Fatalf("expected stripped CR in extracted heredoc bodies: %+v", det)
	}
	if aerr := ApplyVHostDetail(vhDoc, det); aerr != nil {
		t.Fatalf("CRLF heredoc write-back failed: %v", aerr)
	}

	// 3. Unterminated last line appends newline before new directive/block.
	noNLDoc, _ := Parse("httpdWorkers 2")
	if serr := SetDirective(&noNLDoc.Nodes, "", "serverName", "demo"); serr != nil {
		t.Fatal(serr)
	}
	if got := Render(noNLDoc); got != "httpdWorkers 2\nserverName demo\n" {
		t.Fatalf("expected newline before appended directive, got %q", got)
	}
	noNLBlk, _ := Parse("httpdWorkers 2")
	if aerr := noNLBlk.AddVHostBlockChecked("app", "/srv/app", "/srv/lsws/conf/vhosts/app/vhconf.conf"); aerr != nil {
		t.Fatal(aerr)
	}
	if strings.Contains(Render(noNLBlk), "2virtualhost") {
		t.Fatalf("block concatenated onto unterminated line: %q", Render(noNLBlk))
	}

	// 4. Quoted braces in header and single-line block + SafeHeredocMarker.
	qb := "context \"/a{b\" {\n  location /var/www\n}\nmodule test { param \"x{y}z\" }\n"
	qbDoc, qerr := VerifyRoundTrip(qb)
	if qerr != nil {
		t.Fatalf("quoted braces round-trip failed: %v", qerr)
	}
	if qbDoc.FindBlock("context", "\"/a{b\"") == nil || qbDoc.FindBlock("module", "test") == nil {
		t.Fatalf("unexpected quoted-brace AST: %+v", qbDoc.Nodes)
	}
	if m := SafeHeredocMarker("END_h", "a\nEND_h\nb"); m != "END_h_2" {
		t.Fatalf("unexpected SafeHeredocMarker: %q", m)
	}

	// 5. Validation on UpdateExtProcessor, empty names, AddVHostBlockChecked, EnsureListenerMapChecked.
	d, _ := Parse("extprocessor p1 {\n  type proxy\n  address 127.0.0.1:3000\n}\nlistener L1 {\n  address *:80\n  secure 0\n}\nvirtualhost v1 {\n  vhRoot /srv/v1\n}\nmodule m1 {\n  ls_enabled 1\n}\n")
	if uerr := d.UpdateExtProcessor(ExtProcessor{Name: ""}); uerr == nil {
		t.Fatal("expected empty name rejected in UpdateExtProcessor")
	}
	if uerr := d.UpdateExtProcessor(ExtProcessor{Name: "p1", Type: "bogus"}); uerr == nil {
		t.Fatal("expected bad type rejected in UpdateExtProcessor")
	}
	if uerr := d.UpdateExtProcessor(ExtProcessor{Name: "p1", Backlog: "999"}); uerr == nil {
		t.Fatal("expected bad backlog rejected in UpdateExtProcessor")
	}
	if d.DeleteExtProcessor("") || d.DeleteListener("") || d.DeleteModule("") || d.RemoveVHostBlock("") {
		t.Fatal("empty name deletes must return false")
	}
	if _, ok := d.GetListenerConfig(""); ok {
		t.Fatal("GetListenerConfig empty name must return false")
	}
	if uerr := d.UpdateVHostBlock(VHostBlock{Name: ""}); uerr == nil {
		t.Fatal("UpdateVHostBlock empty name must error")
	}
	if serr := d.SetVHostListenerMappings("v1", []ListenerBinding{{ListenerName: "", Domains: "a.com"}}); serr == nil {
		t.Fatal("SetVHostListenerMappings empty listener name must error")
	}
	beforeUnsafe := Render(d)
	if aerr := d.AddVHostBlockChecked("bad\nname", "/srv", "/conf"); aerr == nil {
		t.Fatal("expected AddVHostBlockChecked injection error")
	}
	if aerr := d.AddVHostBlockChecked("okvh", "/srv\n{inject}", "/conf"); aerr == nil {
		t.Fatal("expected AddVHostBlockChecked value error")
	}
	d.AddVHostBlock("bad name", "/srv", "/conf")
	if eerr := d.EnsureListenerMapChecked("HTTP", "badaddr", "0", "v1", "a.com"); eerr == nil {
		t.Fatal("expected EnsureListenerMapChecked address error")
	}
	if eerr := d.EnsureListenerMapChecked("HTTP", "*:80", "2", "v1", "a.com"); eerr == nil {
		t.Fatal("expected EnsureListenerMapChecked secure error")
	}
	if eerr := d.EnsureListenerMapChecked("HTTP", "*:80", "0", "v1", "a.com\n#inj"); eerr == nil {
		t.Fatal("expected EnsureListenerMapChecked domains error")
	}
	d.EnsureListenerMap("HTTP", "*:80", "0", "v1", "a.com{bad}")
	if Render(d) != beforeUnsafe {
		t.Fatalf("unsafe calls mutated document:\n%s", Render(d))
	}

	// 6. ApplyVHostDetail atomicity on mid-way validation error.
	origVHStr := "docRoot /orig\n"
	atomicDoc, _ := Parse(origVHStr)
	if aerr := ApplyVHostDetail(atomicDoc, VHostDetail{
		General:    VHostGeneral{DocRoot: "/new"},
		Rewrite:    VHostRewrite{Enable: "1"},
		WebSockets: []VHostWebSocket{{URI: "/ws", Address: ""}}, // fails mid-way!
	}); aerr == nil {
		t.Fatal("expected mid-way validation error")
	}
	if Render(atomicDoc) != origVHStr {
		t.Fatalf("ApplyVHostDetail partially mutated doc on error: %q", Render(atomicDoc))
	}
}

func TestEnsureListenerDefaultSSL(t *testing.T) {
	raw := `listener SSL {
  address                 *:443
  secure                  1
  map                     Example example.com
}
`
	doc, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	certPath := "/var/lib/litehttpd-admin/certs/default/fullchain.pem"
	keyPath := "/var/lib/litehttpd-admin/certs/default/privkey.pem"
	if err = doc.EnsureListenerDefaultSSL(443, certPath, keyPath); err != nil {
		t.Fatalf("EnsureListenerDefaultSSL failed: %v", err)
	}
	rendered := Render(doc)
	for _, want := range []string{
		"  keyFile " + keyPath,
		"  certFile " + certPath,
		"  certChain 1",
		"  sslProtocol 24",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("expected rendered listener to contain %q, got:\n%s", want, rendered)
		}
	}

	// Preserve existing keyFile/certFile when already configured.
	existingCert := "/etc/ssl/existing/fullchain.pem"
	existingKey := "/etc/ssl/existing/privkey.pem"
	rawExisting := "listener SSL {\n" +
		"  address                 *:443\n" +
		"  secure                  1\n" +
		"  keyFile                 " + existingKey + "\n" +
		"  certFile                " + existingCert + "\n" +
		"  map                     Example example.com\n" +
		"}\n"
	existingDoc, err := Parse(rawExisting)
	if err != nil {
		t.Fatalf("Parse existing failed: %v", err)
	}
	if err := existingDoc.EnsureListenerDefaultSSL(443, certPath, keyPath); err != nil {
		t.Fatalf("EnsureListenerDefaultSSL existing failed: %v", err)
	}
	existingRendered := Render(existingDoc)
	if existingRendered != rawExisting {
		t.Fatalf("expected existing listener SSL config preserved unchanged:\nwant:\n%s\ngot:\n%s", rawExisting, existingRendered)
	}
	if strings.Contains(existingRendered, certPath) || strings.Contains(existingRendered, keyPath) {
		t.Fatalf("existing listener keyFile/certFile should not be overwritten:\n%s", existingRendered)
	}
}

func TestExtProcessorAutoStartRoundTrip(t *testing.T) {
	raw := `extprocessor lsphp83 {
  type                    lsapi
  address                 uds://tmp/lshttpd/lsphp83.sock
  maxConns                20
  autoStart               1
  initTimeout             60
}
`
	doc, err := VerifyRoundTrip(raw)
	if err != nil {
		t.Fatalf("VerifyRoundTrip failed: %v", err)
	}
	eps := doc.ListExtProcessors()
	if len(eps) != 1 || eps[0].AutoStart != "1" {
		t.Fatalf("expected AutoStart=1, got %+v", eps)
	}
	eps[0].AutoStart = "2"
	if uerr := doc.UpdateExtProcessor(eps[0]); uerr != nil {
		t.Fatalf("UpdateExtProcessor failed: %v", uerr)
	}
	if !strings.Contains(Render(doc), "autoStart               2") {
		t.Fatalf("expected updated autoStart in rendered config:\n%s", Render(doc))
	}
	if uerr := doc.UpsertExtProcessor(ExtProcessor{
		Name:      "lsphp84",
		Type:      "lsapi",
		Address:   "uds://tmp/lshttpd/lsphp84.sock",
		AutoStart: "1",
	}); uerr != nil {
		t.Fatalf("UpsertExtProcessor failed: %v", uerr)
	}
	reParsed, err := Parse(Render(doc))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ep := range reParsed.ListExtProcessors() {
		if ep.Name == "lsphp84" && ep.AutoStart == "1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected lsphp84 with AutoStart=1, got %+v", reParsed.ListExtProcessors())
	}
}

func TestVHostRealmContextAndHelpersRoundTrip(t *testing.T) {
	raw := `docRoot $VH_ROOT/html

realm lht_al_abc123 {
  userDB {
    location              $SERVER_ROOT/conf/vhosts/$VH_NAME/lht_access.htpasswd
    maxCacheSize          200
    cacheTimeout          60
  }
}

context /api/ {
  type                    proxy
  handler                 api_be
  realm                   lht_al_abc123
  authName                "Protected API"
  accessControl {
    allow                 10.0.0.0/8, 127.0.0.1
    deny                  ALL
  }
}
`
	doc, err := VerifyRoundTrip(raw)
	if err != nil {
		t.Fatalf("VerifyRoundTrip failed: %v", err)
	}
	detail := ExtractVHostDetail(doc)
	if len(detail.Realms) != 1 || detail.Realms[0].Name != "lht_al_abc123" || detail.Realms[0].MaxCacheSize != "200" || detail.Realms[0].CacheTimeout != "60" {
		t.Fatalf("unexpected realms: %+v", detail.Realms)
	}
	if len(detail.Contexts) != 1 || detail.Contexts[0].Realm != "lht_al_abc123" || detail.Contexts[0].AuthName != `"Protected API"` {
		t.Fatalf("unexpected contexts: %+v", detail.Contexts)
	}
	if detail.Contexts[0].AccessControl == nil || detail.Contexts[0].AccessControl.Deny != "ALL" {
		t.Fatalf("unexpected context accessControl: %+v", detail.Contexts[0].AccessControl)
	}
	// Lossless ApplyVHostDetail round-trip.
	if aerr := ApplyVHostDetail(doc, detail); aerr != nil {
		t.Fatalf("ApplyVHostDetail failed: %v", aerr)
	}
	if got := Render(doc); got != raw {
		t.Fatalf("expected lossless round-trip:\nwant:\n%s\ngot:\n%s", raw, got)
	}

	// Helpers: UpsertRealm, UpsertContext, injection rejections, DeleteContext, DeleteRealm.
	if uerr := doc.UpsertRealm(VHostRealm{
		Name:           "bad name { inject }",
		UserDBLocation: "/etc/passwd",
	}); uerr == nil {
		t.Fatal("expected unsafe realm name rejected")
	}
	if uerr := doc.UpsertRealm(VHostRealm{
		Name:           "lht_al_def456",
		UserDBLocation: "/tmp/a\ninclude /etc/evil",
	}); uerr == nil {
		t.Fatal("expected newline injection in userDB location rejected")
	}
	if uerr := doc.UpsertRealm(VHostRealm{
		Name:           "lht_al_def456",
		UserDBLocation: "$SERVER_ROOT/conf/vhosts/$VH_NAME/lht_access.htpasswd",
		MaxCacheSize:   "100",
		CacheTimeout:   "30",
	}); uerr != nil {
		t.Fatalf("UpsertRealm failed: %v", uerr)
	}
	if uerr := doc.UpsertContext(VHostContext{
		URI:           "/admin/",
		Type:          "proxy",
		Handler:       "admin_be",
		Realm:         "lht_al_def456",
		AuthName:      `"Admin"`,
		AccessControl: &AccessControl{Allow: "127.0.0.1", Deny: "ALL"},
	}); uerr != nil {
		t.Fatalf("UpsertContext failed: %v", uerr)
	}
	if uerr := doc.UpsertContext(VHostContext{
		URI:     "/bad/\n{",
		Type:    "proxy",
		Handler: "admin_be",
	}); uerr == nil {
		t.Fatal("expected brace/newline injection in context URI rejected")
	}
	if uerr := doc.UpsertContext(VHostContext{
		URI:           "/admin/",
		AccessControl: &AccessControl{Allow: "192.168.0.0/16"},
	}); uerr != nil {
		t.Fatalf("UpsertContext allow-only update failed: %v", uerr)
	}
	reparsed, err := Parse(Render(doc))
	if err != nil {
		t.Fatal(err)
	}
	det2 := ExtractVHostDetail(reparsed)
	if len(det2.Realms) != 2 || len(det2.Contexts) != 2 {
		t.Fatalf("expected 2 realms and 2 contexts, got realms=%d contexts=%d", len(det2.Realms), len(det2.Contexts))
	}
	for _, c := range det2.Contexts {
		if c.URI == "/admin/" && (c.AccessControl == nil || c.AccessControl.Allow != "192.168.0.0/16" || c.AccessControl.Deny != "") {
			t.Fatalf("expected stale deny removed on /admin/, got %+v", c.AccessControl)
		}
	}
	// Empty non-nil AccessControl removes child block.
	if uerr := reparsed.UpsertContext(VHostContext{URI: "/admin/", AccessControl: &AccessControl{}}); uerr != nil {
		t.Fatal(uerr)
	}
	det3 := ExtractVHostDetail(reparsed)
	for _, c := range det3.Contexts {
		if c.URI == "/admin/" && c.AccessControl != nil {
			t.Fatalf("expected accessControl block removed, got %+v", c.AccessControl)
		}
	}
	if !reparsed.DeleteContext("/admin/") || reparsed.DeleteContext("/ADMIN/") {
		t.Fatal("expected exact-case DeleteContext behavior")
	}
	if !reparsed.DeleteRealm("lht_al_def456") || reparsed.DeleteRealm("lht_al_def456") {
		t.Fatal("expected DeleteRealm to succeed once")
	}
}

func TestMultiTxJournalCrashRecoveryAndLoadMultiSnapshot(t *testing.T) {
	olsRoot := t.TempDir()
	confDir := filepath.Join(olsRoot, "conf")
	_ = os.MkdirAll(confDir, 0o755)
	stateDir := t.TempDir()
	st, err := store.New(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	tx := &Transaction{
		Store:        st,
		OLSRoot:      olsRoot,
		AllowedRoots: []string{confDir},
		SkipTest:     true,
		SkipReload:   true,
	}

	// Empty recovery is a no-op.
	if rep, rerr := tx.RecoverPendingMultiTx(); rerr != nil || rep.Recovered || rep.Blocked {
		t.Fatalf("expected clean empty recovery, got rep=%+v err=%v", rep, rerr)
	}

	fileA := filepath.Join(confDir, "a.conf")
	fileB := filepath.Join(confDir, "b.conf")
	origA := []byte("httpdWorkers 2\n")
	if werr := os.WriteFile(fileA, origA, 0o644); werr != nil {
		t.Fatal(werr)
	}

	// Normal ApplyMulti writes journal ending in "done" and LoadMultiSnapshot verifies it.
	res, err := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{
			{Path: fileA, Content: []byte("httpdWorkers 4\n")},
			{Path: fileB, Content: []byte("serverName demo\n")},
		},
		Note: "journal-test",
	})
	if err != nil {
		t.Fatalf("ApplyMulti failed: %v", err)
	}
	var j MultiTxJournal
	if rerr := st.ReadJSON(multiTxJournalFile, &j); rerr != nil || j.State != txStateDone {
		t.Fatalf("expected journal state=done, got %+v err=%v", j, rerr)
	}
	bundle, err := tx.LoadMultiSnapshot(res.SnapshotID)
	if err != nil || len(bundle.Files) != 2 {
		t.Fatalf("LoadMultiSnapshot failed: len=%d err=%v", len(bundle.Files), err)
	}
	if _, berr := tx.LoadMultiSnapshot("../evil"); !errors.Is(berr, store.ErrBadID) {
		t.Fatalf("expected ErrBadID, got %v", berr)
	}

	// Simulate crash mid-commit: fileA overwritten, fileB newly created, journal left in "committing".
	snapID := "20261220T120000Z-deadbeef"
	snap := MultiSnapshotBundle{
		Meta: MultiSnapshotMeta{ID: snapID, CreatedAt: "2026-12-20T12:00:00Z", Files: []string{fileA, fileB}},
		Files: []MultiSnapshotFile{
			{Path: fileA, Existed: true, Content: origA, SHA256: store.SHA256Hex(origA), Perm: 0o644, UID: -1, GID: -1},
			{Path: fileB, Existed: false, Perm: 0o644, UID: -1, GID: -1},
		},
	}
	if werr := st.WriteJSON(filepath.Join(multiSnapSubdir, snapID+".json"), snap); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(fileA, []byte("httpdWorkers 9\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if werr := os.WriteFile(fileB, []byte("serverName partial\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	if werr := tx.writeMultiTxJournal("tx-crash-1", snapID, txStateCommitting, []string{fileA, fileB}); werr != nil {
		t.Fatal(werr)
	}

	rep, err := tx.RecoverPendingMultiTx()
	if err != nil || !rep.Recovered || rep.Blocked || rep.PrevState != txStateCommitting {
		t.Fatalf("expected committing recovery success, got rep=%+v err=%v", rep, err)
	}
	if got, _ := os.ReadFile(fileA); !bytes.Equal(got, origA) {
		t.Fatalf("expected fileA restored to origA, got %q", got)
	}
	if _, serr := os.Stat(fileB); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("expected newly created fileB removed during recovery, stat err=%v", serr)
	}
	if rerr := st.ReadJSON(multiTxJournalFile, &j); rerr != nil || j.State != txStateDone {
		t.Fatalf("expected journal finalized as done, got %+v err=%v", j, rerr)
	}

	// Simulate unrecoverable "verifying" journal (missing snapshot) -> fail-closed blocking Apply & ApplyMulti.
	missingSnap := "20261220T120001Z-bad00001"
	if werr := tx.writeMultiTxJournal("tx-fail-1", missingSnap, txStateVerifying, []string{fileA}); werr != nil {
		t.Fatal(werr)
	}
	if rep, rerr := tx.RecoverPendingMultiTx(); rerr == nil || !rep.Blocked || !tx.IsRecoveryBlocked() {
		t.Fatalf("expected blocked recovery on missing snapshot, got rep=%+v err=%v blocked=%v", rep, rerr, tx.IsRecoveryBlocked())
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: fileA, Content: []byte("httpdWorkers 3\n")}},
	}); !errors.Is(aerr, ErrRecoveryBlocked) {
		t.Fatalf("expected ApplyMulti blocked with ErrRecoveryBlocked, got %v", aerr)
	}
	if _, aerr := tx.Apply(context.Background(), ApplyRequest{
		TargetPath: fileA,
		Candidate:  "httpdWorkers 3\n",
	}); !errors.Is(aerr, ErrRecoveryBlocked) {
		t.Fatalf("expected Apply blocked with ErrRecoveryBlocked, got %v", aerr)
	}

	// Supply valid snapshot and re-run RecoverPendingMultiTx -> unblocks writes.
	snap2 := MultiSnapshotBundle{
		Meta:  MultiSnapshotMeta{ID: missingSnap, CreatedAt: "2026-12-20T12:00:01Z", Files: []string{fileA}},
		Files: []MultiSnapshotFile{{Path: fileA, Existed: true, Content: origA, SHA256: store.SHA256Hex(origA), Perm: 0o644, UID: -1, GID: -1}},
	}
	if werr := st.WriteJSON(filepath.Join(multiSnapSubdir, missingSnap+".json"), snap2); werr != nil {
		t.Fatal(werr)
	}
	if rep, rerr := tx.RecoverPendingMultiTx(); rerr != nil || !rep.Recovered || rep.Blocked || tx.IsRecoveryBlocked() {
		t.Fatalf("expected recovery unblock to succeed, got rep=%+v err=%v blocked=%v", rep, rerr, tx.IsRecoveryBlocked())
	}
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: fileA, Content: []byte("httpdWorkers 3\n")}},
	}); aerr != nil {
		t.Fatalf("expected ApplyMulti allowed after recovery, got %v", aerr)
	}
}

func TestMultiTxRollbackInheritsSkipReloadAndKeepsSnapshotOnJournalFail(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	confDir := filepath.Join(dir, "conf")
	_ = os.MkdirAll(confDir, 0o755)
	fileA := filepath.Join(confDir, "httpd_config.conf")
	origA := []byte("httpdWorkers 1\n")
	if werr := os.WriteFile(fileA, origA, 0o644); werr != nil {
		t.Fatal(werr)
	}

	binDir := filepath.Join(dir, "bin")
	_ = os.MkdirAll(binDir, 0o755)
	// lswsctrl fails unconditionally to prove RollbackMulti honors SkipReload=true.
	ctrlBin := filepath.Join(binDir, "lswsctrl")
	olsBin := filepath.Join(binDir, "openlitespeed")
	_ = os.WriteFile(ctrlBin, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	_ = os.WriteFile(olsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755)

	tx := &Transaction{
		Store:      st,
		OLSRoot:    dir,
		SkipReload: true,
		CLI:        cli.NewRunnerWithBins(cli.Binaries{OLSRoot: dir, OLSBin: olsBin, LSWSCtrlBin: ctrlBin}),
	}
	res, err := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes:    []FileChange{{Path: fileA, Content: []byte("httpdWorkers 2\n")}},
		SkipReload: true,
	})
	if err != nil {
		t.Fatalf("ApplyMulti failed: %v", err)
	}
	rbRes, rbErr := tx.RollbackMulti(context.Background(), res.SnapshotID)
	if rbErr != nil || rbRes.Reloaded {
		t.Fatalf("expected RollbackMulti to inherit SkipReload=true without invoking lswsctrl, got res=%+v err=%v", rbRes, rbErr)
	}
	gotA, _ := os.ReadFile(fileA)
	if !bytes.Equal(gotA, origA) {
		t.Fatalf("expected fileA restored, got %q", string(gotA))
	}

	// Simulate journal write failure during finishMultiRollback: snapshot MUST be preserved
	// and txRecoveryBlocked MUST be set true.
	snapID := "20261220T120002Z-deadbeef"
	snapDir := filepath.Join(st.Dir(), multiSnapSubdir)
	_ = os.MkdirAll(snapDir, 0o700)
	snapPath := filepath.Join(snapDir, snapID+".json")
	if werr := os.WriteFile(snapPath, []byte("{}"), 0o600); werr != nil {
		t.Fatal(werr)
	}
	journalPath := st.Path(multiTxJournalFile)
	_ = os.Remove(journalPath)
	if merr := os.Mkdir(journalPath, 0o700); merr != nil {
		t.Fatal(merr)
	}
	defer func() { _ = os.Remove(journalPath) }()

	failRes := MultiApplyResult{SnapshotID: snapID, Files: []string{fileA}}
	if ferr := tx.finishMultiRollback("tx-rb-jfail", snapID, &failRes, "config_test failed", nil); ferr == nil {
		t.Fatal("expected finishMultiRollback to return error when txStateDone write fails")
	}
	if !tx.IsRecoveryBlocked() {
		t.Fatal("expected txRecoveryBlocked=true when txStateDone write fails")
	}
	if _, serr := os.Stat(snapPath); serr != nil {
		t.Fatalf("expected snapshot preserved when txStateDone write fails, got %v", serr)
	}

	// Same contract for finishMultiWriteError (both untouched and rolled back).
	tx.txRecoveryBlocked.Store(false)
	failRes2 := MultiApplyResult{SnapshotID: snapID, Files: []string{fileA}}
	if ferr := tx.finishMultiWriteError("tx-wr-jfail", snapID, &failRes2, errors.New("write boom"), nil, false); ferr == nil {
		t.Fatal("expected finishMultiWriteError to return error")
	}
	if !tx.IsRecoveryBlocked() {
		t.Fatal("expected txRecoveryBlocked=true after finishMultiWriteError journal failure")
	}
	if _, serr := os.Stat(snapPath); serr != nil {
		t.Fatalf("expected snapshot preserved after finishMultiWriteError journal failure, got %v", serr)
	}
}

func TestExtraAllowedRootsJSONTagSystemRejectionAndProviderRecovery(t *testing.T) {
	// 1. ExtraAllowedRoots MUST NOT bind from external JSON.
	var areq ApplyRequest
	if err := json.Unmarshal([]byte(`{"ExtraAllowedRoots":["/tmp/evil"]}`), &areq); err != nil {
		t.Fatal(err)
	}
	if len(areq.ExtraAllowedRoots) != 0 {
		t.Fatalf("ApplyRequest.ExtraAllowedRoots bound from JSON: %v", areq.ExtraAllowedRoots)
	}
	var mreq MultiApplyRequest
	if err := json.Unmarshal([]byte(`{"extra_allowed_roots":["/tmp/evil"],"ExtraAllowedRoots":["/tmp/evil"]}`), &mreq); err != nil {
		t.Fatal(err)
	}
	if len(mreq.ExtraAllowedRoots) != 0 {
		t.Fatalf("MultiApplyRequest.ExtraAllowedRoots bound from JSON: %v", mreq.ExtraAllowedRoots)
	}

	// 2. Reject "/" and sensitive system roots in allowedRootsWithExtra.
	olsRoot := t.TempDir()
	confDir := filepath.Join(olsRoot, "conf")
	siteDocRoot := filepath.Join(t.TempDir(), "site-a", "public")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siteDocRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tx := &Transaction{
		Store:        st,
		OLSRoot:      olsRoot,
		AllowedRoots: []string{confDir},
		SkipTest:     true,
		SkipReload:   true,
	}
	for _, badRoot := range []string{"/", "/etc", "/etc/nginx", "/usr", "/bin", "/sbin", "/root", "/proc", "/sys", "/dev"} {
		if _, rerr := tx.allowedRootsWithExtra([]string{badRoot}); rerr == nil {
			t.Errorf("expected allowedRootsWithExtra(%q) to fail", badRoot)
		}
	}

	// 3. ExtraRootsProvider allows crash recovery, LoadMultiSnapshot, and RollbackMulti
	//    for a site's .htaccess WITHOUT widening AllowedRoots for normal ApplyMulti.
	htPath := filepath.Join(siteDocRoot, ".htaccess")
	if werr := os.WriteFile(htPath, []byte("# original\n"), 0o644); werr != nil {
		t.Fatal(werr)
	}
	tx.ExtraRootsProvider = func() []string { return []string{siteDocRoot, "/etc"} }

	// Normal ApplyMulti without explicit ExtraAllowedRoots MUST still reject siteDocRoot.
	if _, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes: []FileChange{{Path: htPath, Content: []byte("# blocked\n"), Perm: 0o644}},
	}); aerr == nil {
		t.Fatal("expected ApplyMulti without explicit ExtraAllowedRoots to reject siteDocRoot")
	}

	// Explicit ExtraAllowedRoots succeeds and saves snapshot.
	res, aerr := tx.ApplyMulti(context.Background(), MultiApplyRequest{
		Changes:           []FileChange{{Path: htPath, Content: []byte("# updated\n"), Perm: 0o644}},
		ExtraAllowedRoots: []string{siteDocRoot},
		SkipReload:        true,
	})
	if aerr != nil {
		t.Fatalf("ApplyMulti with ExtraAllowedRoots failed: %v", aerr)
	}
	if len(tx.GetAllowedRoots()) != 1 {
		t.Fatalf("AllowedRoots widened: %v", tx.GetAllowedRoots())
	}

	// LoadMultiSnapshot and RollbackMulti succeed via ExtraRootsProvider.
	if _, lerr := tx.LoadMultiSnapshot(res.SnapshotID); lerr != nil {
		t.Fatalf("LoadMultiSnapshot failed: %v", lerr)
	}
	// Simulate crash mid-commit and verify RecoverPendingMultiTx succeeds via ExtraRootsProvider.
	if jerr := tx.writeMultiTxJournal("tx-crash-ht", res.SnapshotID, txStateVerifying, []string{htPath}); jerr != nil {
		t.Fatal(jerr)
	}
	rep, rerr := tx.RecoverPendingMultiTx()
	if rerr != nil || !rep.Recovered || rep.Blocked {
		t.Fatalf("RecoverPendingMultiTx failed: rep=%+v err=%v", rep, rerr)
	}
	got, _ := os.ReadFile(htPath)
	if string(got) != "# original\n" {
		t.Fatalf("expected restored .htaccess content, got %q", string(got))
	}
	// Provider's forbidden "/etc" must have been filtered out.
	for _, r := range tx.SnapshotAllowedRoots() {
		if r == "/etc" {
			t.Fatal("forbidden /etc leaked into SnapshotAllowedRoots")
		}
	}
}
