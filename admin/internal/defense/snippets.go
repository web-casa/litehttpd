package defense

// DirectiveSnippet represents a curated, copy-ready .htaccess template.
type DirectiveSnippet struct {
	ID       string   `json:"id"`
	Category string   `json:"category"` // wordpress | proxy-security | headers | redirects | caching | defense-5d | access-control | php
	TitleZH  string   `json:"title_zh"`
	TitleEN  string   `json:"title_en"`
	DescZH   string   `json:"desc_zh"`
	DescEN   string   `json:"desc_en"`
	Code     string   `json:"code"`
	Tags     []string `json:"tags,omitempty"`
}

// Snippets returns a categorized catalog of common LiteHTTPD .htaccess templates
// covering WordPress, reverse proxy hardening, headers, redirects, caching,
// 5D Defense, access control, and PHP configuration directives.
func Snippets() []DirectiveSnippet {
	return []DirectiveSnippet{
		{
			ID:       "wp-permalinks",
			Category: "wordpress",
			TitleZH:  "WordPress 固定链接重写",
			TitleEN:  "WordPress Permalinks",
			DescZH:   "标准的 WordPress 前端控制器 RewriteRule 规则。",
			DescEN:   "Standard WordPress front-controller RewriteRule set.",
			Code: `<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
`,
			Tags: []string{"RewriteEngine", "RewriteBase", "RewriteCond", "RewriteRule", "IfModule"},
		},
		{
			ID:       "wp-protect-config",
			Category: "wordpress",
			TitleZH:  "保护 wp-config.php 与 xmlrpc.php",
			TitleEN:  "Protect wp-config & xmlrpc",
			DescZH:   "拒绝外部直接访问 wp-config.php 与 xmlrpc.php，减少暴力爆破攻击面。",
			DescEN:   "Blocks direct public access to wp-config.php and xmlrpc.php.",
			Code: `<Files "wp-config.php">
    Require all denied
</Files>
<Files "xmlrpc.php">
    Require all denied
</Files>
`,
			Tags: []string{"Files", "Require all denied"},
		},
		{
			ID:       "wp-lscache",
			Category: "wordpress",
			TitleZH:  "LSCache / LiteMage 页面缓存",
			TitleEN:  "LSCache / LiteMage Toggle",
			DescZH:   "启用 LiteSpeed/LiteHTTPD 兼容的 CacheLookup 页面缓存。",
			DescEN:   "Enables LSCache-compatible public page lookup directives.",
			Code: `CacheLookup on
CacheDefaultExpire 3600
CacheMaxExpire 86400
`,
			Tags: []string{"CacheLookup", "CacheDefaultExpire", "CacheMaxExpire"},
		},
		{
			ID:       "proxy-block-dotfiles",
			Category: "proxy-security",
			TitleZH:  "拦截敏感点文件与备份文件",
			TitleEN:  "Block Dotfiles & Backups",
			DescZH:   "拒绝访问 .env、.git、.sql、.bak 等敏感文件。",
			DescEN:   "Denies access to .env, .git, SQL dumps, and backup files.",
			Code: `<FilesMatch "^(\.env|\.git|\.htaccess|\.htpasswd)|\.(bak|sql|swp|log)$">
    Require all denied
</FilesMatch>
`,
			Tags: []string{"FilesMatch", "Require all denied"},
		},
		{
			ID:       "proxy-method-limit",
			Category: "proxy-security",
			TitleZH:  "限制危险 HTTP 方法",
			TitleEN:  "Restrict HTTP Methods",
			DescZH:   "仅允许常见业务 HTTP 方法，拒绝 TRACE/TRACK 等调试方法。",
			DescEN:   "Allows standard HTTP methods while blocking TRACE and other unsafe verbs.",
			Code: `<LimitExcept GET POST HEAD PUT PATCH DELETE OPTIONS>
    Require all denied
</LimitExcept>
`,
			Tags: []string{"LimitExcept", "Require all denied"},
		},
		{
			ID:       "proxy-cors-api",
			Category: "proxy-security",
			TitleZH:  "API CORS 安全响应头",
			TitleEN:  "API CORS Headers",
			DescZH:   "为反代 API 配置受限来源跨域头（请将域名替换为实际前端地址）。",
			DescEN:   "Sets explicit CORS headers for proxied APIs.",
			Code: `Header always set Access-Control-Allow-Origin "https://app.example.com"
Header always set Access-Control-Allow-Methods "GET, POST, PUT, DELETE, OPTIONS"
Header always set Access-Control-Allow-Headers "Authorization, Content-Type"
`,
			Tags: []string{"Header always set"},
		},
		{
			ID:       "headers-security-baseline",
			Category: "headers",
			TitleZH:  "现代安全响应头基线",
			TitleEN:  "Security Headers Baseline",
			DescZH:   "添加 HSTS、nosniff、Referrer-Policy 与 X-Frame-Options。",
			DescEN:   "Adds HSTS, X-Content-Type-Options, Referrer-Policy, and X-Frame-Options.",
			Code: `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header unset X-Powered-By
`,
			Tags: []string{"Header always set", "Header unset"},
		},
		{
			ID:       "headers-charset-csp",
			Category: "headers",
			TitleZH:  "CSP 与默认 UTF-8 字符集",
			TitleEN:  "CSP & Default UTF-8",
			DescZH:   "启用基础 Content-Security-Policy 与 UTF-8 默认编码。",
			DescEN:   "Configures default UTF-8 charset and a baseline Content-Security-Policy.",
			Code: `AddDefaultCharset UTF-8
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self';"
`,
			Tags: []string{"AddDefaultCharset", "Header always set"},
		},
		{
			ID:       "redirect-force-https",
			Category: "redirects",
			TitleZH:  "强制 HTTP 跳转 HTTPS",
			TitleEN:  "Force HTTPS Redirect",
			DescZH:   "将所有 HTTP 请求 301 永久重定向至 HTTPS。",
			DescEN:   "Permanently redirects all HTTP traffic to HTTPS.",
			Code: `RewriteEngine On
RewriteCond %{HTTPS} !=on
RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
`,
			Tags: []string{"RewriteEngine", "RewriteCond", "RewriteRule"},
		},
		{
			ID:       "redirect-spa-fallback",
			Category: "redirects",
			TitleZH:  "SPA 单页应用回退",
			TitleEN:  "SPA FallbackResource",
			DescZH:   "未命中静态文件时统一回退至 /index.html。",
			DescEN:   "Routes unknown paths to /index.html for single-page applications.",
			Code: `FallbackResource /index.html
`,
			Tags: []string{"FallbackResource"},
		},
		{
			ID:       "redirect-legacy-url",
			Category: "redirects",
			TitleZH:  "旧路径 301 重定向",
			TitleEN:  "Legacy Path 301 Redirect",
			DescZH:   "使用 Redirect / RedirectMatch 迁移旧 URL 结构。",
			DescEN:   "Maps legacy URLs to new paths with HTTP 301.",
			Code: `Redirect 301 /old-blog /blog
RedirectMatch 301 ^/docs/v1/(.*)$ /docs/v2/$1
`,
			Tags: []string{"Redirect", "RedirectMatch"},
		},
		{
			ID:       "cache-static-expires",
			Category: "caching",
			TitleZH:  "静态资源长期缓存",
			TitleEN:  "Static Asset Expires",
			DescZH:   "通过 ExpiresByType 为图片、CSS、JS 设置浏览器缓存策略。",
			DescEN:   "Applies browser caching TTLs to static images, CSS, JS, and fonts.",
			Code: `ExpiresActive On
ExpiresDefault "access plus 1 day"
ExpiresByType image/webp "access plus 1 year"
ExpiresByType image/svg+xml "access plus 1 year"
ExpiresByType text/css "access plus 1 month"
ExpiresByType application/javascript "access plus 1 month"
`,
			Tags: []string{"ExpiresActive", "ExpiresDefault", "ExpiresByType"},
		},
		{
			ID:       "cache-disable-dynamic",
			Category: "caching",
			TitleZH:  "禁用敏感路径缓存",
			TitleEN:  "Disable Caching on Dynamic Paths",
			DescZH:   "防止后台或 API 接口被错误缓存。",
			DescEN:   "Disables proxy and browser caching for authenticated or dynamic endpoints.",
			Code: `CacheDisable /api/
Header always set Cache-Control "no-store, private"
`,
			Tags: []string{"CacheDisable", "Header always set"},
		},
		{
			ID:       "defense-bot-altcha",
			Category: "defense-5d",
			TitleZH:  "5D 挑战 + ALTCHA 无感验证",
			TitleEN:  "5D Bot Challenge + ALTCHA",
			DescZH:   "按需触发自托管 ALTCHA v1 PoW 验证，无需任何第三方验证码。",
			DescEN:   "Enables self-hosted ALTCHA v1 proof-of-work bot challenges on demand.",
			Code: `BotChallenge On
BotChallengeMode on-demand
BotChallengeProvider altcha
BotChallengeDifficulty 16
AltchaMaxNumber 50000
AltchaInvisible On
BotChallengeTTL 3600
`,
			Tags: []string{"BotChallenge", "BotChallengeMode", "BotChallengeProvider", "AltchaMaxNumber", "AltchaInvisible"},
		},
		{
			ID:       "defense-ai-verified",
			Category: "defense-5d",
			TitleZH:  "AI 爬虫策略与签名核验",
			TitleEN:  "AI Policy & VerifiedBot",
			DescZH:   "允许搜索索引，拒绝未授权训练与输入爬取，并校验伪造 UA。",
			DescEN:   "Allows search bots, blocks training/input scrapers, and rejects spoofed UAs.",
			Code: `AIPolicy search=allow ai-train=deny ai-input=deny
AIPolicySignal On
AIPolicyVerify spoof-deny
VerifiedBot On
VerifiedBotSigPolicy strict
VerifiedBotNonceReplay On
`,
			Tags: []string{"AIPolicy", "AIPolicySignal", "AIPolicyVerify", "VerifiedBot", "VerifiedBotSigPolicy", "VerifiedBotNonceReplay"},
		},
		{
			ID:       "defense-ratelimit-bruteforce",
			Category: "defense-5d",
			TitleZH:  "IP 限速与暴力破解防护",
			TitleEN:  "Rate Limit & Brute Force",
			DescZH:   "在共享内存层限制单 IP 速率并保护登录接口。",
			DescEN:   "Applies SHM-backed rate limits and login brute-force protection.",
			Code: `RateLimit 120/60
BruteForceProtection On
BruteForceAllowedAttempts 5
BruteForceWindow 300
BruteForceAction challenge
BruteForceProtectPath /login
SecRuleEngine On
`,
			Tags: []string{"RateLimit", "BruteForceProtection", "BruteForceAllowedAttempts", "BruteForceWindow", "BruteForceAction", "BruteForceProtectPath", "SecRuleEngine"},
		},
		{
			ID:       "acl-ip-allowlist",
			Category: "access-control",
			TitleZH:  "仅允许指定 IP 访问",
			TitleEN:  "IP Allowlist",
			DescZH:   "限制管理后台仅对内网或固定公网 IP 开放。",
			DescEN:   "Restricts sensitive paths to internal or trusted admin IP ranges.",
			Code: `<RequireAny>
    Require ip 127.0.0.1
    Require ip 10.0.0.0/8
    Require ip 192.168.0.0/16
</RequireAny>
`,
			Tags: []string{"RequireAny", "Require ip"},
		},
		{
			ID:       "acl-basic-auth",
			Category: "access-control",
			TitleZH:  "Basic 基础认证",
			TitleEN:  "HTTP Basic Auth",
			DescZH:   "使用 htpasswd 文件为目录添加账号密码保护。",
			DescEN:   "Protects a directory with HTTP Basic authentication.",
			Code: `AuthType Basic
AuthName "Restricted Area"
AuthUserFile /path/to/.htpasswd
Require valid-user
`,
			Tags: []string{"AuthType", "AuthName", "AuthUserFile", "Require valid-user"},
		},
		{
			ID:       "acl-options-directory",
			Category: "access-control",
			TitleZH:  "禁止目录浏览与自定义错误页",
			TitleEN:  "Disable Indexes & ErrorDocument",
			DescZH:   "关闭自动目录列表并指定自定义 404/403 页面。",
			DescEN:   "Disables directory listing and maps custom 403/404 error pages.",
			Code: `Options -Indexes
DirectoryIndex index.html index.php
ErrorDocument 403 /errors/403.html
ErrorDocument 404 /errors/404.html
`,
			Tags: []string{"Options", "DirectoryIndex", "ErrorDocument"},
		},
		{
			ID:       "php-limits",
			Category: "php",
			TitleZH:  "PHP 上传与执行限制",
			TitleEN:  "PHP Upload & Memory Limits",
			DescZH:   "调整单个站点的 PHP 上传上限、内存限制与超时时间。",
			DescEN:   "Tunes per-site PHP upload limits, memory cap, and execution timeout.",
			Code: `php_value upload_max_filesize 64M
php_value post_max_size 64M
php_value memory_limit 256M
php_value max_execution_time 120
php_flag display_errors Off
`,
			Tags: []string{"php_value", "php_flag"},
		},
		{
			ID:       "php-disable-exec-in-uploads",
			Category: "php",
			TitleZH:  "禁止 uploads 目录执行 PHP",
			TitleEN:  "Block PHP Execution in Uploads",
			DescZH:   "防止上传漏洞导致木马脚本被执行。",
			DescEN:   "Prevents uploaded files from being executed as PHP scripts.",
			Code: `<FilesMatch "\.(php|phtml|php[0-9])$">
    Require all denied
</FilesMatch>
`,
			Tags: []string{"FilesMatch", "Require all denied"},
		},
	}
}
