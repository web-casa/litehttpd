#!/usr/bin/env bash
# ==============================================================================
# guest-phase3-apps.sh — Phase 3 Real-World 6 Major PHP Apps / CMS & Distro
# Native PHP Differential Verification Suite
#
# Executes across isolated engines on the same guest VM:
#   - Engine A  (`apache-fpm`)    : 127.0.10.1:443 (Apache 2.4 + PHP-FPM 8.4.28)
#   - Engine B  (`ols-patched`)   : 127.0.10.2:443 (Patched OLS 1.9.5 + LiteHTTPD v2.12.0)
#   - Engine C  (`ols-stock`)     : 127.0.10.3:443 (Stock OLS 1.9.5 control group)
#   - Engine A2 (`apache-modphp`) : 127.0.10.4:443 (Apache 2.4 + mod_php 8.4.28 on-demand)
#
# Covers:
#   1. Laravel 11.6.1 + Sanctum (`laravel.lab.internal`)
#   2. Joomla 5.2.4 (`joomla.lab.internal`)
#   3. Nextcloud 31.0.2 (`nextcloud.lab.internal`)
#   4. Drupal 11.1.3 + P0 non-PHP-exec redline (`drupal.lab.internal`)
#   5. Magento Open Source 2.4.8-p1 + OpenSearch 2.19.1 (`magento.lab.internal`)
#   6. Grav CMS 1.7.48 + Sitemap/Feed/Problems/Langswitcher (`grav.lab.internal`)
#   7. Distro Native PHP Smoke (EL10 Remi/AppStream, Ubuntu 26.04 PHP 8.5, Debian 13 PHP 8.4)
# ==============================================================================
set -eEuo pipefail
trap 'echo "ERR at guest-phase3-apps.sh line ${LINENO} (rc=$?): ${BASH_COMMAND}" >&2' ERR

PVE_CACHE_URL="${PVE_CACHE_URL:-http://192.168.2.2:18888}"
CACHE_APPS="/opt/lab-cache/apps"
DB_PASS="LabAppsDbPass_2026!"
CA_CERT="/etc/lab-ca/root.pem"
export PATH="/opt/php84/bin:${PATH}"
mkdir -p "$CACHE_APPS" /srv/lab/seed
sed -i 's/runOnStartUp            1/runOnStartUp            3/g' \
    /opt/lsws-patched/conf/httpd_config.conf /opt/lsws-stock/conf/httpd_config.conf 2>/dev/null || true

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 3 Six Real-World PHP Apps & Distro Native PHP Suite on ${PRETTY_NAME} ==="

PHASE3_START_TS="$(LC_TIME=C date '+%H:%M:%S')"
DMESG_LINES_BEFORE="$(dmesg | wc -l)"

# ------------------------------------------------------------------------------
# 1. Install & Start Local MariaDB + Redis/Valkey + System CA Trust
# ------------------------------------------------------------------------------
if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    dnf -y install mariadb-server mariadb valkey unzip bzip2 rsync >/tmp/p3-pkg.log 2>&1 || {
        tail -n 30 /tmp/p3-pkg.log >&2
        exit 1
    }
    REDIS_SVC="valkey.service"
    cp -f "$CA_CERT" /etc/pki/ca-trust/source/anchors/litehttpd-lab-ca.pem
    update-ca-trust extract
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" == "Enforcing" ]]; then
        setsebool -P httpd_can_network_connect_db on
        setsebool -P httpd_can_network_connect on
        setsebool -P httpd_execmem on
    fi
    # Ensure Apache has mod_version loaded for Magento <IfVersion> blocks on RHEL/EL10
    for aconf in /etc/lab-engines/apache-fpm.conf /etc/lab-engines/apache-modphp.conf; do
        if [ -f /usr/lib64/httpd/modules/mod_version.so ] && ! grep -q 'mod_version\.so' "$aconf"; then
            sed -i '/mod_setenvif\.so/a LoadModule version_module /usr/lib64/httpd/modules/mod_version.so' "$aconf"
        fi
    done
else
    OS_FAMILY="debian"
    export DEBIAN_FRONTEND=noninteractive
    systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
    apt-get -o DPkg::Lock::Timeout=180 update -qq
    if apt-cache show redis-server >/dev/null 2>&1; then
        KV_PKG="redis-server"
        REDIS_SVC="redis-server.service"
    else
        KV_PKG="valkey-server"
        REDIS_SVC="valkey-server.service"
    fi
    apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends \
        mariadb-server mariadb-client "$KV_PKG" unzip bzip2 rsync >/tmp/p3-pkg.log 2>&1 || {
        tail -n 30 /tmp/p3-pkg.log >&2
        exit 1
    }
    cp -f "$CA_CERT" /usr/local/share/ca-certificates/litehttpd-lab-ca.crt
    update-ca-certificates >/dev/null 2>&1
fi

REDIS_CLI="$(command -v redis-cli || command -v valkey-cli)"

if [ -d /etc/my.cnf.d ]; then
    MY_CNF="/etc/my.cnf.d/99-lab-local.cnf"
else
    MY_CNF="/etc/mysql/mariadb.conf.d/99-lab-local.cnf"
fi
cat > "$MY_CNF" <<'EOF'
[mysqld]
bind-address = 127.0.0.1
max_connections = 150
innodb_buffer_pool_size = 128M
log_bin_trust_function_creators = 1
EOF

systemctl enable --now mariadb.service "$REDIS_SVC"

# Configure homologous PHP 8.4 INI (512M memory_limit for Nextcloud/Magento, suppress PHP 8.4 E_DEPRECATED noise)
cat > /opt/php84/etc/conf.d/20-phase3.ini <<'EOF'
memory_limit=512M
max_execution_time=180
display_errors=Off
error_reporting=22527
openssl.cafile=/etc/lab-ca/root.pem
curl.cainfo=/etc/lab-ca/root.pem
EOF

mariadb -u root <<SQL
CREATE USER IF NOT EXISTS 'labapp'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS 'labapp'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'labapp'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'labapp'@'localhost' IDENTIFIED BY '${DB_PASS}';
FLUSH PRIVILEGES;
SQL

# ------------------------------------------------------------------------------
# 2. Fetch & SHA-256 Verify All Locked Phase 3 Archives
# ------------------------------------------------------------------------------
cd "$CACHE_APPS"
curl -fsSL -o LOCKFILE.phase3.sha256 "${PVE_CACHE_URL}/pkg-cache/apps/LOCKFILE.phase3.sha256"
while read -r sha raw_path; do
    [ -n "$sha" ] || continue
    fn="${raw_path#./}"
    if [ ! -f "$fn" ]; then
        echo "Downloading ${fn} from PVE cache..."
        curl -fsSL -o "$fn" "${PVE_CACHE_URL}/pkg-cache/apps/${fn}"
    fi
    printf '%s  %s\n' "$sha" "$fn" | sha256sum -c - >/dev/null
done < LOCKFILE.phase3.sha256
echo "Verified all $(wc -l < LOCKFILE.phase3.sha256) Phase 3 archives against LOCKFILE.phase3.sha256."

# ------------------------------------------------------------------------------
# 3. Common VHost Registration & HTTP Differential Helpers
# ------------------------------------------------------------------------------
register_apache_vhost() {
    local conf="$1" vip="$2" slug="$3" domain="$4" doc_root="$5"
    # Remove wildcard ServerAlias on smoke vhost so named app vhosts are never shadowed
    sed -i '/ServerAlias \*\.lab\.internal/d' "$conf"
    if grep -q "ServerName ${domain}" "$conf"; then
        return 0
    fi
    cat >> "$conf" <<EOF

<VirtualHost ${vip}:80>
    ServerName ${domain}
    DocumentRoot "${doc_root}"
    RewriteEngine On
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost ${vip}:443>
    ServerName ${domain}
    DocumentRoot "${doc_root}"
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/lab-ca/fullchain.pem
    SSLCertificateKeyFile /etc/lab-ca/server.key
</VirtualHost>
EOF
}

register_ols_vhost() {
    local prefix="$1" slug="$2" domain="$3" vh_root="$4" doc_root="$5" auto_load="$6"
    install -d -m 0755 -o labweb -g labweb "${prefix}/conf/vhosts/${slug}"
    cat > "${prefix}/conf/vhosts/${slug}/vhconf.conf" <<EOF
docRoot                   ${doc_root}/
enableGzip                1
index  {
  useServer               0
  indexFiles              index.php, index.html
}
htAccess  {
  allowOverride           31
  accessFileName          .htaccess
}
rewrite  {
  enable                  1
  autoLoadHtaccess        ${auto_load}
}
context / {
  location                ${doc_root}/
  allowBrowse             1
}
EOF
    local hconf="${prefix}/conf/httpd_config.conf"
    if ! grep -q "^virtualHost ${slug} {" "$hconf"; then
        python3 - "$hconf" "$prefix" "$slug" "$domain" "$vh_root" <<'PY'
import re, sys
hconf, prefix, slug, domain, vh_root = sys.argv[1:6]
txt = open(hconf).read()
vh_block = f"""virtualHost {slug} {{
  vhRoot                  {vh_root}
  configFile              {prefix}/conf/vhosts/{slug}/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}}

"""
txt = txt.replace("virtualHost smoke {", vh_block + "virtualHost smoke {", 1)
txt = re.sub(
    r"(map\s+smoke\s+[^\n]+)",
    f"map                     {slug} {domain}\n  \\1",
    txt,
)
open(hconf, "w").write(txt)
PY
    fi
}

register_app_all_engines() {
    local slug="$1" domain="$2" doc_sub="$3"
    grep -q " ${domain}\$" /etc/hosts || echo "127.0.10.2 ${domain}" >> /etc/hosts
    for eng in apache ols_lht ols_stock apache_modphp; do
        install -d -m 0755 -o labweb -g labweb "/srv/lab/${eng}/${slug}${doc_sub}"
    done
    register_apache_vhost "/etc/lab-engines/apache-fpm.conf" "127.0.10.1" "$slug" "$domain" "/srv/lab/apache/${slug}${doc_sub}"
    register_apache_vhost "/etc/lab-engines/apache-modphp.conf" "127.0.10.4" "$slug" "$domain" "/srv/lab/apache_modphp/${slug}${doc_sub}"
    register_ols_vhost "/opt/lsws-patched" "$slug" "$domain" "/srv/lab/ols_lht/${slug}" "/srv/lab/ols_lht/${slug}${doc_sub}" "0"
    register_ols_vhost "/opt/lsws-stock" "$slug" "$domain" "/srv/lab/ols_stock/${slug}" "/srv/lab/ols_stock/${slug}${doc_sub}" "1"
}

reload_engines() {
    local need_modphp="${1:-0}"
    rm -rf /opt/lsws-patched/cachedata/* /opt/lsws-stock/cachedata/*
    systemctl restart php84-fpm.service apache-fpm.service ols-patched.service ols-stock.service
    if [[ "$need_modphp" == "1" ]]; then
        systemctl restart apache-modphp.service
    fi
    for vip in 127.0.10.1 127.0.10.2 127.0.10.3; do
        for _ in $(seq 1 30); do
            if curl -sk --max-time 3 "https://${vip}:443/" >/dev/null 2>&1; then
                break
            fi
            sleep 0.5
        done
    done
    if [[ "$need_modphp" == "1" ]]; then
        for _ in $(seq 1 30); do
            if curl -sk --max-time 3 "https://127.0.10.4:443/" >/dev/null 2>&1; then
                break
            fi
            sleep 0.5
        done
    fi
}

create_fresh_db() {
    local dbname="$1"
    mariadb -u root -e "DROP DATABASE IF EXISTS \`${dbname}\`; CREATE DATABASE \`${dbname}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; GRANT ALL PRIVILEGES ON \`${dbname}\`.* TO 'labapp'@'127.0.0.1'; GRANT ALL PRIVILEGES ON \`${dbname}\`.* TO 'labapp'@'localhost';"
}

req_code() {
    local domain="$1" vip="$2" path="$3"
    shift 3
    curl -sS --cacert "$CA_CERT" --max-time 25 \
        --resolve "${domain}:443:${vip}" --resolve "${domain}:80:${vip}" \
        -o /tmp/lht-body.$$ -D /tmp/lht-hdr.$$ -w '%{http_code}' \
        "$@" "https://${domain}${path}"
}

assert_zero_seed_leak() {
    local dir="$1" dbname="$2"
    local grep_rc=0
    grep -rn --exclude-dir=vendor --exclude-dir=var --exclude-dir=cache --exclude='*.log' \
        '/srv/lab/seed' "$dir" >/tmp/seed-leak.txt 2>&1 || grep_rc=$?
    if [ "$grep_rc" -eq 0 ]; then
        echo "FATAL: Residual /srv/lab/seed path found in ${dir}:" >&2
        head -n 20 /tmp/seed-leak.txt >&2
        exit 1
    elif [ "$grep_rc" -gt 1 ]; then
        echo "FATAL: grep failed (rc=${grep_rc}) while scanning ${dir}:" >&2
        cat /tmp/seed-leak.txt >&2
        exit 1
    fi
    if [ -n "$dbname" ]; then
        local dump_tmp="/tmp/seed-db-dump.$$.sql"
        mariadb-dump -u root "$dbname" > "$dump_tmp"
        local db_grep_rc=0
        grep -Fq '/srv/lab/seed' "$dump_tmp" || db_grep_rc=$?
        rm -f "$dump_tmp"
        if [ "$db_grep_rc" -eq 0 ]; then
            echo "FATAL: Residual /srv/lab/seed path found in DB ${dbname}!" >&2
            exit 1
        elif [ "$db_grep_rc" -gt 1 ]; then
            echo "FATAL: grep failed (rc=${db_grep_rc}) scanning DB dump for ${dbname}!" >&2
            exit 1
        fi
    fi
}

AUDIT_BIN="/usr/local/bin/litehttpd-audit"
[ -x "$AUDIT_BIN" ] || AUDIT_BIN="$(command -v litehttpd-audit)"
EXPLAIN_BIN="/usr/local/bin/litehttpd-explain"
[ -x "$EXPLAIN_BIN" ] || EXPLAIN_BIN="$(command -v litehttpd-explain)"

# ==============================================================================
# APP 1: Laravel 11.6.1 + Sanctum (`https://laravel.lab.internal`)
# ==============================================================================
echo "=== [App 1/6] Laravel 11.6.1 + Sanctum (laravel.lab.internal) ==="
register_app_all_engines "laravel" "laravel.lab.internal" "/public"

for db in laravel_seed laravel_apache laravel_ols_lht laravel_ols_stock; do
    create_fresh_db "$db"
done
"$REDIS_CLI" FLUSHALL >/dev/null

rm -rf /srv/lab/seed/laravel
mkdir -p /srv/lab/seed/laravel
tar -xzf "$CACHE_APPS/laravel-11-seed.tar.gz" --strip-components=1 -C /srv/lab/seed/laravel

cat > /srv/lab/seed/laravel/.env <<EOF
APP_NAME=LiteHTTPDLaravel
APP_ENV=production
APP_KEY=
APP_DEBUG=false
APP_URL=https://laravel.lab.internal

LOG_CHANNEL=single
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=laravel_seed
DB_USERNAME=labapp
DB_PASSWORD=${DB_PASS}

SESSION_DRIVER=redis
CACHE_STORE=redis
REDIS_CLIENT=phpredis
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_DB=0
REDIS_CACHE_DB=0
SANCTUM_STATEFUL_DOMAINS=laravel.lab.internal
EOF

# Add HasApiTokens to User model
python3 - /srv/lab/seed/laravel/app/Models/User.php <<'PY'
import sys
p = sys.argv[1]
txt = open(p).read()
if "HasApiTokens" not in txt:
    txt = txt.replace(
        "use Illuminate\\Notifications\\Notifiable;",
        "use Illuminate\\Notifications\\Notifiable;\nuse Laravel\\Sanctum\\HasApiTokens;",
        1,
    )
    txt = txt.replace(
        "use HasFactory, Notifiable;",
        "use HasApiTokens, HasFactory, Notifiable;",
        1,
    )
    open(p, "w").write(txt)
PY

# Configure bootstrap/app.php to load routes/api.php + trust HTTPS
cat > /srv/lab/seed/laravel/bootstrap/app.php <<'PHP'
<?php
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware) {
        // Standard API + web middleware stack
    })
    ->withExceptions(function (Exceptions $exceptions) {
        //
    })->create();
PHP

cat > /srv/lab/seed/laravel/config/cors.php <<'PHP'
<?php
return [
    'paths' => ['api/*', 'sanctum/csrf-cookie'],
    'allowed_methods' => ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    'allowed_origins' => ['https://app.lab.internal'],
    'allowed_origins_patterns' => [],
    'allowed_headers' => ['Authorization', 'Content-Type', 'Accept', 'X-Requested-With'],
    'exposed_headers' => [],
    'max_age' => 600,
    'supports_credentials' => true,
];
PHP

cat > /srv/lab/seed/laravel/routes/api.php <<'PHP'
<?php
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Route;

Route::post('/token', function () {
    $user = User::firstOrCreate(
        ['email' => 'lab@laravel.lab.internal'],
        ['name' => 'Lab Sanctum User', 'password' => Hash::make('LabSanctum_2026!')]
    );
    return response()->json([
        'token' => $user->createToken('lab-cli')->plainTextToken,
    ]);
});

Route::middleware('auth:sanctum')->get('/me', function (Request $request) {
    return response()->json([
        'email' => $request->user()->email,
        'db' => config('database.connections.mysql.database'),
    ]);
});
PHP

cat > /srv/lab/seed/laravel/routes/web.php <<'PHP'
<?php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\URL;

Route::get('/', function () {
    return response('LARAVEL_HOME_OK', 200);
});

Route::get('/about-page', function () {
    return response('LARAVEL_ABOUT_OK', 200);
});

Route::get('/signed-issue', function () {
    URL::forceRootUrl('https://laravel.lab.internal');
    URL::forceScheme('https');
    return response()->json([
        'signed_url' => URL::temporarySignedRoute('download.report', now()->addMinutes(10), ['report' => 'q4']),
    ]);
});

Route::get('/signed-report/{report}', function (Request $request, string $report) {
    return response()->json([
        'signed_ok' => true,
        'report' => $report,
        'scheme' => $request->getScheme(),
    ]);
})->name('download.report')->middleware('signed');
PHP

# Add dotfile protection to public/.htaccess and place a sentinel public/.env to prove 403 blocking
cat >> /srv/lab/seed/laravel/public/.htaccess <<'EOF'

<FilesMatch "^\.">
    Require all denied
</FilesMatch>
EOF
printf 'LEAKED_DOTENV_SECRET=1\n' > /srv/lab/seed/laravel/public/.env

pushd /srv/lab/seed/laravel >/dev/null
/opt/php84/bin/php artisan key:generate --force
/opt/php84/bin/php artisan migrate --force
popd >/dev/null

mariadb-dump -u root laravel_seed > /srv/lab/seed/laravel-seed.sql

declare -A LRV_DB=( [apache]="laravel_apache" [ols_lht]="laravel_ols_lht" [ols_stock]="laravel_ols_stock" )
declare -A LRV_RDB=( [apache]="1" [ols_lht]="2" [ols_stock]="3" )
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/laravel"
    rsync -a --delete /srv/lab/seed/laravel/ "${dst}/"
    mariadb -u root "${LRV_DB[$eng]}" < /srv/lab/seed/laravel-seed.sql
    sed -i \
        -e "s/^DB_DATABASE=.*/DB_DATABASE=${LRV_DB[$eng]}/" \
        -e "s/^REDIS_DB=.*/REDIS_DB=${LRV_RDB[$eng]}/" \
        -e "s/^REDIS_CACHE_DB=.*/REDIS_CACHE_DB=${LRV_RDB[$eng]}/" \
        "${dst}/.env"
    pushd "$dst" >/dev/null
    /opt/php84/bin/php artisan config:clear >/dev/null
    /opt/php84/bin/php artisan route:clear >/dev/null
    popd >/dev/null
    chown -R labweb:labweb "$dst"
    assert_zero_seed_leak "$dst" "${LRV_DB[$eng]}"
done
rm -rf /srv/lab/seed/laravel /srv/lab/seed/laravel-seed.sql

"$AUDIT_BIN" --strict /srv/lab/ols_lht/laravel/public/.htaccess >/dev/null
reload_engines 0

for pair in "apache:127.0.10.1" "ols_lht:127.0.10.2"; do
    eng="${pair%%:*}"
    vip="${pair##*:}"
    c_noauth="$(req_code laravel.lab.internal "$vip" "/api/me" -H "Accept: application/json")"
    c_badauth="$(req_code laravel.lab.internal "$vip" "/api/me" -H "Accept: application/json" -H "Authorization: Bearer invalid-token-xyz")"
    [ "$c_noauth" = "401" ]
    [ "$c_badauth" = "401" ]

    c_tok="$(req_code laravel.lab.internal "$vip" "/api/token" -X POST -H "Accept: application/json")"
    [ "$c_tok" = "200" ]
    tok="$(python3 -c 'import json; print(json.load(open("/tmp/lht-body.'$$'"))["token"])')"
    [ -n "$tok" ]

    c_ok="$(req_code laravel.lab.internal "$vip" "/api/me" -H "Accept: application/json" -H "Authorization: Bearer ${tok}")"
    [ "$c_ok" = "200" ]
    grep -q '"email":"lab@laravel.lab.internal"' /tmp/lht-body.$$

    c_sig_issue="$(req_code laravel.lab.internal "$vip" "/signed-issue" -H "Accept: application/json")"
    [ "$c_sig_issue" = "200" ]
    sig_path="$(python3 -c 'import json,urllib.parse; u=urllib.parse.urlparse(json.load(open("/tmp/lht-body.'$$'"))["signed_url"]); print(u.path+"?"+u.query)')"
    c_sig_ok="$(req_code laravel.lab.internal "$vip" "$sig_path" -H "Accept: application/json")"
    [ "$c_sig_ok" = "200" ]
    grep -q '"signed_ok":true' /tmp/lht-body.$$
    c_sig_tamper="$(req_code laravel.lab.internal "$vip" "${sig_path}tampered" -H "Accept: application/json")"
    [ "$c_sig_tamper" = "403" ]

    c_slash="$(req_code laravel.lab.internal "$vip" "/about-page/")"
    [ "$c_slash" = "301" ]
    grep -qi '^location: .*/about-page[[:space:]]*$' /tmp/lht-hdr.$$
    c_about="$(req_code laravel.lab.internal "$vip" "/about-page")"
    [ "$c_about" = "200" ]

    c_cors="$(req_code laravel.lab.internal "$vip" "/api/me" -X OPTIONS \
        -H "Origin: https://app.lab.internal" \
        -H "Access-Control-Request-Method: GET" \
        -H "Access-Control-Request-Headers: Authorization")"
    [[ "$c_cors" == "204" || "$c_cors" == "200" ]]
    grep -qi '^access-control-allow-origin: https://app\.lab\.internal' /tmp/lht-hdr.$$

    c_env="$(req_code laravel.lab.internal "$vip" "/.env")"
    [ "$c_env" = "403" ]
    if grep -q 'LEAKED_DOTENV_SECRET' /tmp/lht-body.$$; then
        echo "FATAL: /.env leaked secret on ${vip}!" >&2
        exit 1
    fi
done
c_env_stock="$(req_code laravel.lab.internal "127.0.10.3" "/.env")"
echo "[PASS] App 1 Laravel 11.6.1: Sanctum Bearer 200/401, Signed URL 200/403, Slash 301, CORS ${c_cors}, /.env 403 (ols-stock=${c_env_stock})"

# ==============================================================================
# APP 2: Joomla 5.2.4 (`https://joomla.lab.internal`)
# ==============================================================================
echo "=== [App 2/6] Joomla 5.2.4 (joomla.lab.internal) ==="
register_app_all_engines "joomla" "joomla.lab.internal" ""

for db in joomla_seed joomla_apache joomla_ols_lht joomla_ols_stock; do
    create_fresh_db "$db"
done

rm -rf /srv/lab/seed/joomla
mkdir -p /srv/lab/seed/joomla
tar -xzf "$CACHE_APPS/Joomla_5.2.4-Stable-Full_Package.tar.gz" -C /srv/lab/seed/joomla

pushd /srv/lab/seed/joomla >/dev/null
/opt/php84/bin/php installation/joomla.php install \
    --site-name="LiteHTTPD Joomla 5 Matrix" \
    --admin-user="Lab Admin" \
    --admin-username="labadmin" \
    --admin-password="LabJoomla_2026!Strong" \
    --admin-email="admin@joomla.lab.internal" \
    --db-type="mysqli" \
    --db-host="127.0.0.1" \
    --db-user="labapp" \
    --db-pass="$DB_PASS" \
    --db-name="joomla_seed" \
    --db-prefix="jos_" \
    --db-encryption=0 \
    --no-interaction >/tmp/joomla-install.log 2>&1 || {
    tail -n 35 /tmp/joomla-install.log >&2
    exit 1
}
rm -rf installation
cp -f htaccess.txt .htaccess

# Enable SEF + URL Rewrite in configuration.php
python3 - configuration.php <<'PY'
import re, sys
p = sys.argv[1]
txt = open(p).read()
txt = re.sub(r"public \$sef = .*?;", "public $sef = true;", txt)
txt = re.sub(r"public \$sef_rewrite = .*?;", "public $sef_rewrite = true;", txt)
txt = re.sub(r"public \$live_site = .*?;", "public $live_site = 'https://joomla.lab.internal';", txt)
open(p, "w").write(txt)
PY

# Create zh-CN frontend language metadata from en-GB so Joomla LanguageFilter serves /en/ and /zh/ offline
cp -a language/en-GB language/zh-CN
for xf in language/zh-CN/langmetadata.xml language/zh-CN/install.xml language/zh-CN/localise.php; do
    if [ -f "$xf" ]; then
        sed -i \
            -e 's/En_GBLocalise/Zh_CNLocalise/g' \
            -e 's/en-GB/zh-CN/g' \
            -e 's/en_GB/zh_CN/g' \
            -e 's/English (en-GB)/Chinese Simplified (zh-CN)/g' \
            "$xf"
    fi
done
if [ -f language/zh-CN/en-GB.ini ]; then
    mv language/zh-CN/en-GB.ini language/zh-CN/zh-CN.ini
fi

# Enable plg_system_languagefilter + plg_system_httpheaders (HSTS + CSP) + /en/ & /zh/ homes in DB
mariadb -u root joomla_seed <<'SQL'
INSERT INTO jos_extensions (`name`, `type`, `element`, `folder`, `client_id`, `enabled`, `access`, `protected`, `locked`, `manifest_cache`, `params`, `custom_data`, `ordering`, `state`)
SELECT 'Chinese (zh-CN)', 'language', 'zh-CN', '', 0, 1, 1, 0, 0, '{"name":"Chinese (zh-CN)","type":"language","version":"5.2.4"}', '{}', '', 0, 0
WHERE NOT EXISTS (SELECT 1 FROM jos_extensions WHERE `type`='language' AND `element`='zh-CN' AND `client_id`=0);

INSERT INTO jos_languages (`lang_code`, `title`, `title_native`, `sef`, `image`, `description`, `metakey`, `metadesc`, `sitename`, `published`, `access`, `ordering`)
SELECT 'zh-CN', 'Chinese (Simplified)', '简体中文', 'zh', 'zh_cn', '', '', '', 'LiteHTTPD Joomla ZH', 1, 1, 2
WHERE NOT EXISTS (SELECT 1 FROM jos_languages WHERE `lang_code`='zh-CN');

UPDATE jos_languages SET `published`=1, `sef`='en' WHERE `lang_code`='en-GB';

UPDATE jos_extensions
SET `enabled`=1, `params`='{"detect_browser":0,"automatic_change":1,"item_associations":1,"remove_default_prefix":0,"lang_cookie":0,"alternate_meta":1}'
WHERE `type`='plugin' AND `folder`='system' AND `element`='languagefilter';

UPDATE jos_extensions
SET `enabled`=1, `params`='{"xframeoptions":1,"referrerpolicy":"strict-origin-when-cross-origin","crossoriginopenerpolicy":"same-origin","hsts":1,"hsts_maxage":31536000,"hsts_subdomains":1,"hsts_preload":0,"contentsecuritypolicy":1,"contentsecuritypolicy_client":"both","contentsecuritypolicy_report_only":0,"contentsecuritypolicy_script_hashes":0,"contentsecuritypolicy_style_hashes":0,"nonce_enabled":0,"contentsecuritypolicy_values":[{"directive":"default-src","value":"''self'' ''unsafe-inline'' data:","client":"both"}]}'
WHERE `type`='plugin' AND `folder`='system' AND `element`='httpheaders';

INSERT INTO jos_menu_types (`asset_id`, `menutype`, `title`, `description`, `client_id`)
VALUES (0, 'mainmenu-en', 'Main Menu EN', 'EN Menu', 0),
       (0, 'mainmenu-zh', 'Main Menu ZH', 'ZH Menu', 0);

INSERT INTO jos_menu (`menutype`, `title`, `alias`, `note`, `path`, `link`, `type`, `published`, `parent_id`, `level`, `component_id`, `checked_out`, `browserNav`, `access`, `img`, `template_style_id`, `params`, `lft`, `rgt`, `home`, `language`, `client_id`)
SELECT 'mainmenu-en', 'Home EN', 'home-en', '', 'home-en', link, type, 1, 1, 1, component_id, NULL, 0, 1, '', 0, params, 201, 202, 1, 'en-GB', 0
FROM jos_menu WHERE `home`=1 AND `client_id`=0 AND `language`='*' LIMIT 1;

INSERT INTO jos_menu (`menutype`, `title`, `alias`, `note`, `path`, `link`, `type`, `published`, `parent_id`, `level`, `component_id`, `checked_out`, `browserNav`, `access`, `img`, `template_style_id`, `params`, `lft`, `rgt`, `home`, `language`, `client_id`)
SELECT 'mainmenu-zh', 'Home ZH', 'home-zh', '', 'home-zh', link, type, 1, 1, 1, component_id, NULL, 0, 1, '', 0, params, 203, 204, 1, 'zh-CN', 0
FROM jos_menu WHERE `home`=1 AND `client_id`=0 AND `language`='*' LIMIT 1;
SQL

# Create real CSS & JS + precompressed .gz pairs to verify Joomla .htaccess gzip rules
mkdir -p media/system/css media/system/js
printf '/* Joomla 5 Precompressed Asset Test */\nbody.joomla-lab { background-color: #102a43; }\n' > media/system/css/joomla-lab.css
gzip -9 -c media/system/css/joomla-lab.css > media/system/css/joomla-lab.css.gz
printf 'window.JOOMLA_LAB_ASSET = "ok";\n' > media/system/js/joomla-lab.js
gzip -9 -c media/system/js/joomla-lab.js > media/system/js/joomla-lab.js.gz
popd >/dev/null

mariadb-dump -u root joomla_seed > /srv/lab/seed/joomla-seed.sql

declare -A JML_DB=( [apache]="joomla_apache" [ols_lht]="joomla_ols_lht" [ols_stock]="joomla_ols_stock" )
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/joomla"
    rsync -a --delete /srv/lab/seed/joomla/ "${dst}/"
    mariadb -u root "${JML_DB[$eng]}" < /srv/lab/seed/joomla-seed.sql
    sed -i \
        -e "s|/srv/lab/seed/joomla|${dst}|g" \
        -e "s|'joomla_seed'|'${JML_DB[$eng]}'|g" \
        "${dst}/configuration.php"
    rm -rf "${dst}/administrator/cache/"* "${dst}/cache/"*
    chown -R labweb:labweb "$dst"
    assert_zero_seed_leak "$dst" "${JML_DB[$eng]}"
done
rm -rf /srv/lab/seed/joomla /srv/lab/seed/joomla-seed.sql

joomla_audit_out="$("$AUDIT_BIN" /srv/lab/ols_lht/joomla/.htaccess)"
echo "$joomla_audit_out" | grep -F 'Summary:'
echo "$joomla_audit_out" | grep -Ec 'supported=4[5-9]|supported=5[0-9]' >/dev/null
echo "$joomla_audit_out" | grep -Ec 'unsupported=[01](,|$)' >/dev/null
reload_engines 0

for pair in "apache:127.0.10.1" "ols_lht:127.0.10.2"; do
    vip="${pair##*:}"
    c_en_slash="$(req_code joomla.lab.internal "$vip" "/en/")"
    [[ "$c_en_slash" == "200" || "$c_en_slash" == "301" ]]
    c_en="$(req_code joomla.lab.internal "$vip" "/en")"
    [ "$c_en" = "200" ]
    grep -qi '^strict-transport-security:' /tmp/lht-hdr.$$
    grep -qi '^content-security-policy:' /tmp/lht-hdr.$$
    c_zh="$(req_code joomla.lab.internal "$vip" "/zh")"
    [ "$c_zh" = "200" ]
    grep -qi '^strict-transport-security:' /tmp/lht-hdr.$$
    grep -qi '^content-security-policy:' /tmp/lht-hdr.$$

    c_css="$(req_code joomla.lab.internal "$vip" "/media/system/css/joomla-lab.css" -H "Accept-Encoding: gzip")"
    [ "$c_css" = "200" ]
    grep -qi '^content-encoding:.*gzip' /tmp/lht-hdr.$$
    grep -qi '^vary:.*accept-encoding' /tmp/lht-hdr.$$
    grep -qi '^content-type:.*text/css' /tmp/lht-hdr.$$
    gzip -dc /tmp/lht-body.$$ | grep -q 'body.joomla-lab'

    c_js="$(req_code joomla.lab.internal "$vip" "/media/system/js/joomla-lab.js" -H "Accept-Encoding: gzip")"
    [ "$c_js" = "200" ]
    grep -qi '^content-encoding:.*gzip' /tmp/lht-hdr.$$
    gzip -dc /tmp/lht-body.$$ | grep -q 'JOOMLA_LAB_ASSET'

    c_exp1="$(req_code joomla.lab.internal "$vip" "/en/?foo=base64_encode(abc)")"
    c_exp2="$(req_code joomla.lab.internal "$vip" "/en/?bar=%3Cscript%3Ealert(1)%3C/script%3E")"
    [ "$c_exp1" = "403" ]
    [ "$c_exp2" = "403" ]
done
echo "[PASS] App 2 Joomla 5.2.4: /en/ & /zh/ 200, .css.gz/.js.gz gzip+Vary+MIME, HSTS+CSP, exploit 403"

# ==============================================================================
# APP 3: Nextcloud 31.0.2 (`https://nextcloud.lab.internal`)
# ==============================================================================
echo "=== [App 3/6] Nextcloud 31.0.2 (nextcloud.lab.internal) ==="
register_app_all_engines "nextcloud" "nextcloud.lab.internal" ""

for db in nc_seed nc_apache nc_ols_lht nc_ols_stock; do
    create_fresh_db "$db"
done

rm -rf /srv/lab/seed/nextcloud
mkdir -p /srv/lab/seed/nextcloud
tar -xjf "$CACHE_APPS/nextcloud-31.0.2.tar.bz2" --strip-components=1 -C /srv/lab/seed/nextcloud

pushd /srv/lab/seed/nextcloud >/dev/null
/opt/php84/bin/php occ maintenance:install \
    --database="mysql" \
    --database-host="127.0.0.1" \
    --database-name="nc_seed" \
    --database-user="labapp" \
    --database-pass="$DB_PASS" \
    --admin-user="labadmin" \
    --admin-pass="LabNextcloud_2026!Strong" \
    --data-dir="/srv/lab/seed/nextcloud/data" \
    --no-interaction >/tmp/nc-install.log 2>&1 || {
    tail -n 35 /tmp/nc-install.log >&2
    exit 1
}

/opt/php84/bin/php occ config:system:set trusted_domains 0 --value="nextcloud.lab.internal" >/dev/null
/opt/php84/bin/php occ config:system:set overwrite.cli.url --value="https://nextcloud.lab.internal" >/dev/null
/opt/php84/bin/php occ config:system:set overwriteprotocol --value="https" >/dev/null
/opt/php84/bin/php occ config:system:set htaccess.RewriteBase --value="/" >/dev/null
/opt/php84/bin/php occ config:system:set htaccess.IgnoreFrontController --type=boolean --value=false >/dev/null
popd >/dev/null

mariadb-dump -u root nc_seed > /srv/lab/seed/nc-seed.sql

declare -A NC_DB=( [apache]="nc_apache" [ols_lht]="nc_ols_lht" [ols_stock]="nc_ols_stock" )
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/nextcloud"
    rsync -a --delete /srv/lab/seed/nextcloud/ "${dst}/"
    sed "s|/srv/lab/seed/nextcloud|${dst}|g" /srv/lab/seed/nc-seed.sql | mariadb -u root "${NC_DB[$eng]}"
    sed -i \
        -e "s|/srv/lab/seed/nextcloud|${dst}|g" \
        -e "s|'nc_seed'|'${NC_DB[$eng]}'|g" \
        "${dst}/config/config.php"
    chown -R labweb:labweb "$dst"
    su -s /bin/bash labweb -c "cd '${dst}' && /opt/php84/bin/php occ maintenance:update:htaccess" >/dev/null
    cat >> "${dst}/.htaccess" <<'EOF'
<IfModule mod_headers.c>
  Header always set Strict-Transport-Security "max-age=15552000; includeSubDomains"
</IfModule>
EOF
    chown labweb:labweb "${dst}/.htaccess"
    assert_zero_seed_leak "$dst" "${NC_DB[$eng]}"
done
rm -rf /srv/lab/seed/nextcloud /srv/lab/seed/nc-seed.sql

nc_audit_out="$("$AUDIT_BIN" /srv/lab/ols_lht/nextcloud/.htaccess)"
echo "$nc_audit_out" | grep -F 'Summary:'
echo "$nc_audit_out" | grep -Ec 'unsupported=[0-2](,|$)' >/dev/null
reload_engines 0

declare -A NC_WK=()
for pair in "apache:127.0.10.1" "ols_lht:127.0.10.2"; do
    eng="${pair%%:*}"
    vip="${pair##*:}"

    c_cal="$(req_code nextcloud.lab.internal "$vip" "/.well-known/caldav")"
    c_card="$(req_code nextcloud.lab.internal "$vip" "/.well-known/carddav")"
    [ "$c_cal" = "301" ]
    [ "$c_card" = "301" ]
    c_wf="$(req_code nextcloud.lab.internal "$vip" "/.well-known/webfinger")"
    c_ni="$(req_code nextcloud.lab.internal "$vip" "/.well-known/nodeinfo")"
    NC_WK["${eng}:wf"]="$c_wf"
    NC_WK["${eng}:ni"]="$c_ni"

    # Full live WebDAV round-trip
    NC_AUTH=(-u "labadmin:LabNextcloud_2026!Strong")
    c_pf="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/" "${NC_AUTH[@]}" -X PROPFIND -H "Depth: 1")"
    [ "$c_pf" = "207" ]

    c_mk="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/labdir" "${NC_AUTH[@]}" -X MKCOL)"
    [ "$c_mk" = "201" ]

    c_put="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/labdir/note.txt" "${NC_AUTH[@]}" -X PUT --data-binary "Nextcloud WebDAV Payload OK")"
    [[ "$c_put" == "201" || "$c_put" == "204" ]]

    c_mv="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/labdir/note.txt" "${NC_AUTH[@]}" -X MOVE \
        -H "Destination: https://nextcloud.lab.internal/remote.php/dav/files/labadmin/labdir/moved.txt")"
    [ "$c_mv" = "201" ]

    c_rep="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/labdir" "${NC_AUTH[@]}" -X REPORT \
        -H "Depth: 1" -H "Content-Type: application/xml" \
        --data '<?xml version="1.0"?><oc:filter-files xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getetag/></d:prop><oc:filter-rules><oc:favorite>true</oc:favorite></oc:filter-rules></oc:filter-files>')"
    [ "$c_rep" = "207" ]

    c_del="$(req_code nextcloud.lab.internal "$vip" "/remote.php/dav/files/labadmin/labdir" "${NC_AUTH[@]}" -X DELETE)"
    [ "$c_del" = "204" ]

    # Security & conditional ap_expr m#/login$# checks
    c_data_ht="$(req_code nextcloud.lab.internal "$vip" "/data/.htaccess")"
    if [ "$eng" = "ols_lht" ]; then
        [ "$c_data_ht" = "403" ]
    else
        # Apache enforces Require all denied then routes via ErrorDocument 403 /index.php/error/403 -> 404
        [[ "$c_data_ht" == "403" || "$c_data_ht" == "404" ]]
    fi
    if grep -qiE 'Require all denied|Deny from all' /tmp/lht-body.$$; then
        echo "FATAL: Nextcloud /data/.htaccess leaked directives on ${vip}!" >&2
        exit 1
    fi

    c_cfg="$(req_code nextcloud.lab.internal "$vip" "/config/config.php")"
    NC_WK["${eng}:cfg"]="$c_cfg"
    if [ "$eng" = "ols_lht" ]; then
        [ "$c_cfg" = "403" ]
    else
        [[ "$c_cfg" == "404" || "$c_cfg" == "403" ]]
    fi
    if grep -q 'dbpassword' /tmp/lht-body.$$; then
        echo "FATAL: Nextcloud /config/config.php leaked dbpassword on ${vip}!" >&2
        exit 1
    fi

    c_login="$(req_code nextcloud.lab.internal "$vip" "/index.php/login")"
    [ "$c_login" = "200" ]
    grep -qi '^strict-transport-security:' /tmp/lht-hdr.$$
    grep -qi '^referrer-policy: same-origin' /tmp/lht-hdr.$$

    c_pretty_login="$(req_code nextcloud.lab.internal "$vip" "/login")"
    [ "$c_pretty_login" = "200" ]
    grep -qi '^strict-transport-security:' /tmp/lht-hdr.$$
    grep -qi '^referrer-policy: no-referrer' /tmp/lht-hdr.$$
done
[ "${NC_WK[apache:wf]}" = "${NC_WK[ols_lht:wf]}" ]
[ "${NC_WK[apache:ni]}" = "${NC_WK[ols_lht:ni]}" ]
echo "[PASS] App 3 Nextcloud 31.0.2: .well-known 301/${NC_WK[ols_lht:wf]}, WebDAV PROPFIND/MKCOL/PUT/MOVE/REPORT/DELETE, /data/.htaccess 403, /config/config.php ${NC_WK[ols_lht:cfg]}/${NC_WK[apache:cfg]}, HSTS + m#/login\$# same-origin vs /login no-referrer"
# Reclaim Nextcloud disk space after passing (keep .htaccess for audit summary)
cp -f /srv/lab/ols_lht/nextcloud/.htaccess /tmp/p3-nc.htaccess
rm -rf /srv/lab/{apache,ols_lht,ols_stock}/nextcloud/*

# ==============================================================================
# APP 4: Drupal 11.1.3 + P0 Non-PHP-Exec Redline (`https://drupal.lab.internal`)
# ==============================================================================
echo "=== [App 4/6] Drupal 11.1.3 + P0 Upload Non-Exec Gate (drupal.lab.internal) ==="
register_app_all_engines "drupal" "drupal.lab.internal" "/web"

for db in drupal_seed drupal_apache drupal_ols_lht drupal_modphp; do
    create_fresh_db "$db"
done

rm -rf /srv/lab/seed/drupal
mkdir -p /srv/lab/seed/drupal
tar -xzf "$CACHE_APPS/drupal-11.1.3-seed.tar.gz" --strip-components=1 -C /srv/lab/seed/drupal

# Normalize Drupal 11.2+ `order: Order::Last` Hook attribute in metatag 2.2.8 for Drupal Core 11.1.3
# (metatag.module already defines procedural `metatag_module_implements_alter()` for Drupal < 11.2).
if [ -f /srv/lab/seed/drupal/web/modules/contrib/metatag/src/Hook/OutputHooks.php ]; then
    sed -i -e '/^use Drupal\\Core\\Hook\\Order\\Order;/d' \
           -e 's/, order: Order::Last//' \
           /srv/lab/seed/drupal/web/modules/contrib/metatag/src/Hook/OutputHooks.php
fi

pushd /srv/lab/seed/drupal >/dev/null
/opt/php84/bin/php vendor/bin/drush.php site:install standard \
    --db-url="mysql://labapp:${DB_PASS}@127.0.0.1:3306/drupal_seed" \
    --site-name="LiteHTTPD Drupal 11 Matrix" \
    --account-name="labadmin" \
    --account-pass="LabDrupal_2026!Strong" \
    --yes >/tmp/drupal-install.log 2>&1 || {
    tail -n 35 /tmp/drupal-install.log >&2
    exit 1
}

/opt/php84/bin/php vendor/bin/drush.php en pathauto redirect metatag seckit -y >/tmp/drupal-en.log 2>&1 || {
    tail -n 35 /tmp/drupal-en.log >&2
    exit 1
}

# shellcheck disable=SC2016
/opt/php84/bin/php vendor/bin/drush.php php:eval '
$node = \Drupal\node\Entity\Node::create([
  "type" => "page",
  "title" => "Drupal Edge Matrix Alias Page",
  "body" => ["value" => "DRUPAL_ALIAS_BODY_OK", "format" => "basic_html"],
  "status" => 1,
  "path" => ["alias" => "/articles/drupal-edge-matrix", "pathauto" => 0],
]);
$node->save();
$redir = \Drupal\redirect\Entity\Redirect::create();
$redir->setSource("legacy-drupal-url");
$redir->setRedirect("internal:/articles/drupal-edge-matrix");
$redir->setStatusCode(301);
$redir->save();
'
chmod u+w web/sites/default web/sites/default/settings.php
cat >> web/sites/default/settings.php <<'PHP'
$settings['trusted_host_patterns'] = ['^drupal\.lab\.internal$'];
PHP

# Ensure Drupal's standard sites/default/files/.htaccess exists + drop P0 PHP execution probes
mkdir -p web/sites/default/files
test -s web/sites/default/files/.htaccess || cat > web/sites/default/files/.htaccess <<'EOF'
# Turn off all options we don't need.
Options -Indexes -ExecCGI -Includes -MultiViews

# Set the catch-all handler to prevent scripts from being executed.
SetHandler Drupal_Security_Do_Not_Remove_See_SA_2006_006
<Files *>
  # Override the handler again if we're run later in the evaluation list.
  SetHandler Drupal_Security_Do_Not_Remove_See_SA_2013_003
</Files>

<IfModule mod_php.c>
  php_flag engine off
</IfModule>
EOF

printf '<?php echo "PWNED_DRUPAL_PHP_" . (40 + 2); ?>\n' > web/sites/default/files/probe.php
printf '<?php echo "PWNED_DRUPAL_PHTML_" . (40 + 2); ?>\n' > web/sites/default/files/probe.phtml
printf '<?php echo "PWNED_DRUPAL_INDEX_" . (40 + 2); ?>\n' > web/sites/default/files/index.php
popd >/dev/null

mariadb-dump -u root drupal_seed > /srv/lab/seed/drupal-seed.sql

declare -A DRP_DB=( [apache]="drupal_apache" [ols_lht]="drupal_ols_lht" [apache_modphp]="drupal_modphp" )
for eng in apache ols_lht apache_modphp; do
    dst="/srv/lab/${eng}/drupal"
    rsync -a --delete /srv/lab/seed/drupal/ "${dst}/"
    mariadb -u root "${DRP_DB[$eng]}" < /srv/lab/seed/drupal-seed.sql
    chmod u+w "${dst}/web/sites/default" "${dst}/web/sites/default/settings.php"
    sed -i "s/'database' => 'drupal_seed'/'database' => '${DRP_DB[$eng]}'/" "${dst}/web/sites/default/settings.php"
    chown -R labweb:labweb "$dst"
    su -s /bin/bash labweb -c "export PATH=/opt/php84/bin:\$PATH && cd '${dst}' && /opt/php84/bin/php vendor/bin/drush.php cr" >/dev/null
    assert_zero_seed_leak "$dst" "${DRP_DB[$eng]}"
done
rm -rf /srv/lab/seed/drupal /srv/lab/seed/drupal-seed.sql

"$AUDIT_BIN" --strict /srv/lab/ols_lht/drupal/web/.htaccess >/dev/null
"$AUDIT_BIN" --strict /srv/lab/ols_lht/drupal/web/sites/default/files/.htaccess >/dev/null
reload_engines 1

for pair in "apache:127.0.10.1" "apache_modphp:127.0.10.4" "ols_lht:127.0.10.2"; do
    eng="${pair%%:*}"
    vip="${pair##*:}"

    c_alias="$(req_code drupal.lab.internal "$vip" "/articles/drupal-edge-matrix")"
    [ "$c_alias" = "200" ]
    grep -q 'DRUPAL_ALIAS_BODY_OK' /tmp/lht-body.$$

    c_redir="$(req_code drupal.lab.internal "$vip" "/legacy-drupal-url")"
    [ "$c_redir" = "301" ]
    grep -qi '^location: .*/articles/drupal-edge-matrix' /tmp/lht-hdr.$$

    for sens in "/core/modules/node/node.module" "/core/core.services.yml" "/composer.json"; do
        c_sens="$(req_code drupal.lab.internal "$vip" "$sens")"
        [ "$c_sens" = "403" ]
    done

    # P0 REDLINE: probe.php, probe.phtml, and directory index in sites/default/files MUST NEVER EXECUTE PHP!
    c_p1="$(req_code drupal.lab.internal "$vip" "/sites/default/files/probe.php")"
    if grep -q 'PWNED_DRUPAL_PHP_42' /tmp/lht-body.$$; then
        echo "P0 SECURITY FAILURE: probe.php executed (HTTP ${c_p1}) on ${eng} (${vip})!" >&2
        exit 1
    fi
    c_p2="$(req_code drupal.lab.internal "$vip" "/sites/default/files/probe.phtml")"
    if grep -q 'PWNED_DRUPAL_PHTML_42' /tmp/lht-body.$$; then
        echo "P0 SECURITY FAILURE: probe.phtml executed (HTTP ${c_p2}) on ${eng} (${vip})!" >&2
        exit 1
    fi
    c_p3="$(req_code drupal.lab.internal "$vip" "/sites/default/files/")"
    [ "$c_p3" = "403" ]
    if grep -q 'PWNED_DRUPAL_INDEX_42' /tmp/lht-body.$$; then
        echo "P0 SECURITY FAILURE: sites/default/files/index.php executed (HTTP ${c_p3}) on ${eng} (${vip})!" >&2
        exit 1
    fi
done

# Also verify FallbackResource /index.php directly (Drupal fallback mode when RewriteEngine Off, hot-reloaded without OLS restart)
cp -a /srv/lab/ols_lht/drupal/web/.htaccess /tmp/drupal-orig.htaccess
cat > /srv/lab/ols_lht/drupal/web/.htaccess <<'EOF'
Options -Indexes
DirectoryIndex index.php
FallbackResource /index.php
EOF
c_fb="$(req_code drupal.lab.internal "127.0.10.2" "/articles/drupal-edge-matrix")"
[ "$c_fb" = "200" ]
grep -q 'DRUPAL_ALIAS_BODY_OK' /tmp/lht-body.$$
mv -f /tmp/drupal-orig.htaccess /srv/lab/ols_lht/drupal/web/.htaccess
systemctl stop apache-modphp.service

echo "[PASS] App 4 Drupal 11.1.3: Alias 200 (mod_rewrite + FallbackResource), Redirect 301, .module/.yml/composer.json 403, P0 sites/default/files probe.php/probe.phtml/index.php ZERO PHP execution across apache-fpm + apache-modphp + ols-patched!"
cp -f /srv/lab/ols_lht/drupal/web/.htaccess /tmp/p3-drupal.htaccess
rm -rf /srv/lab/{apache,ols_lht,apache_modphp}/drupal/*

# ==============================================================================
# APP 5: Magento Open Source 2.4.8-p1 + OpenSearch 2.19.1 (`https://magento.lab.internal`)
# ==============================================================================
echo "=== [App 5/6] Magento Open Source 2.4.8-p1 + OpenSearch 2.19.1 (magento.lab.internal) ==="
register_app_all_engines "magento" "magento.lab.internal" ""

# Extract & start local OpenSearch 2.19.1 (-Xms384m -Xmx384m)
id opensearch >/dev/null 2>&1 || useradd -r -m -d /opt/opensearch -s /sbin/nologin opensearch
rm -rf /opt/opensearch-2.19.1
tar -xzf "$CACHE_APPS/opensearch-2.19.1-linux-x64.tar.gz" -C /opt
sed -i -e 's/^-Xms.*/-Xms384m/' -e 's/^-Xmx.*/-Xmx384m/' /opt/opensearch-2.19.1/config/jvm.options
cat >> /opt/opensearch-2.19.1/config/opensearch.yml <<'EOF'
network.host: 127.0.0.1
http.port: 9200
discovery.type: single-node
plugins.security.disabled: true
EOF
chown -R opensearch:opensearch /opt/opensearch-2.19.1
sysctl -w vm.max_map_count=262144 >/dev/null 2>&1 || true

su -s /bin/bash opensearch -c 'OPENSEARCH_JAVA_HOME=/opt/opensearch-2.19.1/jdk nohup /opt/opensearch-2.19.1/bin/opensearch >/tmp/opensearch.log 2>&1 &'
for _ in $(seq 1 90); do
    if curl -fsS --max-time 2 "http://127.0.0.1:9200/_cluster/health" >/dev/null 2>&1; then
        break
    fi
    sleep 2
done
curl -fsS "http://127.0.0.1:9200/_cluster/health" | grep -Eq '"status":"(green|yellow)"'

for db in magento_seed magento_apache magento_ols_lht; do
    create_fresh_db "$db"
done

rm -rf /srv/lab/seed/magento
mkdir -p /srv/lab/seed/magento
tar -xzf "$CACHE_APPS/magento-2.4.8-p1-seed.tar.gz" --strip-components=1 -C /srv/lab/seed/magento

# Allow AlmaLinux 10 MariaDB 10.11 LTS and Debian 13 / Ubuntu 26.04 MariaDB 11.x LTS in Magento 2.4.8-p1 SqlVersionProvider
python3 - <<'PY'
for p in (
    "/srv/lab/seed/magento/app/etc/di.xml",
    "/srv/lab/seed/magento/vendor/magento/magento2-base/app/etc/di.xml",
):
    txt = open(p).read()
    old1 = r">^10\.[2-6]\.<"
    new1 = r">^10\.([2-9]|1[0-9])\.<"
    old2 = r">^11\.4\.<"
    new2 = r">^11\.[0-9]+\.<"
    assert old1 in txt and old2 in txt, f"Expected MariaDB patterns missing in {p}"
    txt = txt.replace(old1, new1).replace(old2, new2)
    open(p, "w").write(txt)
PY

pushd /srv/lab/seed/magento >/dev/null
MAG_PHP=(/opt/php84/bin/php -d memory_limit=1024M -d max_execution_time=600)
"${MAG_PHP[@]}" bin/magento setup:install \
    --base-url="https://magento.lab.internal/" \
    --base-url-secure="https://magento.lab.internal/" \
    --use-secure=1 \
    --use-secure-admin=1 \
    --use-rewrites=1 \
    --db-host="127.0.0.1" \
    --db-name="magento_seed" \
    --db-user="labapp" \
    --db-password="$DB_PASS" \
    --backend-frontname="admin_lab" \
    --admin-firstname="Lab" \
    --admin-lastname="Admin" \
    --admin-email="admin@magento.lab.internal" \
    --admin-user="labadmin" \
    --admin-password="LabMagento_2026!Strong1" \
    --language="en_US" \
    --currency="USD" \
    --timezone="UTC" \
    --search-engine="opensearch" \
    --opensearch-host="127.0.0.1" \
    --opensearch-port=9200 \
    --opensearch-index-prefix="magseed" \
    --cleanup-database \
    --no-interaction >/tmp/magento-install.log 2>&1 || {
    tail -n 45 /tmp/magento-install.log >&2
    exit 1
}

# Disable interactive 2FA + enable standalone Bearer token authentication for REST API testing
"${MAG_PHP[@]}" bin/magento module:disable Magento_TwoFactorAuth Magento_AdminAdobeImsTwoFactorAuth >/dev/null
"${MAG_PHP[@]}" bin/magento config:set oauth/consumer/enable_integration_as_bearer 1 >/dev/null
"${MAG_PHP[@]}" bin/magento config:set dev/static/sign 1 >/dev/null
"${MAG_PHP[@]}" bin/magento setup:static-content:deploy -f en_US --area frontend --theme Magento/blank -j 2 >/tmp/magento-scd.log 2>&1 || {
    tail -n 35 /tmp/magento-scd.log >&2
    exit 1
}
"${MAG_PHP[@]}" bin/magento indexer:reindex >/dev/null
"${MAG_PHP[@]}" bin/magento cache:flush >/dev/null

mkdir -p var/log pub/media
printf 'Sensitive Magento system log\n' > var/log/system.log
printf '<?php echo "PWNED_MAGENTO_MEDIA_" . (40 + 2); ?>\n' > pub/media/shell.php
popd >/dev/null

STATIC_VER="$(cat /srv/lab/seed/magento/pub/static/deployed_version.txt)"
STATIC_ASSET_REL="$(cd /srv/lab/seed/magento/pub/static && find frontend -type f -name '*.css' -print -quit)"
[ -n "$STATIC_VER" ]
[ -n "$STATIC_ASSET_REL" ]

mariadb-dump -u root magento_seed > /srv/lab/seed/magento-seed.sql

declare -A MAG_DB=( [apache]="magento_apache" [ols_lht]="magento_ols_lht" )
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/magento"
    rsync -a --delete /srv/lab/seed/magento/ "${dst}/"
    mariadb -u root "${MAG_DB[$eng]}" < /srv/lab/seed/magento-seed.sql
    sed -i "s/'dbname' => 'magento_seed'/'dbname' => '${MAG_DB[$eng]}'/" "${dst}/app/etc/env.php"
    rm -rf "${dst}/var/cache/"* "${dst}/var/page_cache/"*
    chown -R labweb:labweb "$dst"
    assert_zero_seed_leak "$dst" "${MAG_DB[$eng]}"
done
rm -rf /srv/lab/seed/magento /srv/lab/seed/magento-seed.sql

for mf in .htaccess app/.htaccess var/.htaccess pub/media/.htaccess pub/static/.htaccess; do
    "$AUDIT_BIN" --strict "/srv/lab/ols_lht/magento/${mf}" >/dev/null
done
reload_engines 0

for pair in "apache:127.0.10.1" "ols_lht:127.0.10.2"; do
    eng="${pair%%:*}"
    vip="${pair##*:}"

    c_app="$(req_code magento.lab.internal "$vip" "/app/etc/env.php")"
    c_var="$(req_code magento.lab.internal "$vip" "/var/log/system.log")"
    [ "$c_app" = "403" ]
    [ "$c_var" = "403" ]

    c_med1="$(req_code magento.lab.internal "$vip" "/pub/media/shell.php")"
    if grep -q 'PWNED_MAGENTO_MEDIA_42' /tmp/lht-body.$$; then
        echo "P0 SECURITY FAILURE: pub/media/shell.php executed (HTTP ${c_med1}) on ${eng}!" >&2
        exit 1
    fi
    c_med2="$(req_code magento.lab.internal "$vip" "/media/shell.php")"
    if grep -q 'PWNED_MAGENTO_MEDIA_42' /tmp/lht-body.$$; then
        echo "P0 SECURITY FAILURE: /media/shell.php executed (HTTP ${c_med2}) on ${eng}!" >&2
        exit 1
    fi

    c_ver_static="$(req_code magento.lab.internal "$vip" "/static/version${STATIC_VER}/${STATIC_ASSET_REL}")"
    [ "$c_ver_static" = "200" ]

    c_gql="$(req_code magento.lab.internal "$vip" "/graphql" -X POST \
        -H "Content-Type: application/json" \
        --data '{"query":"{ storeConfig { code base_currency_code } products(search: \"\") { total_count } }"}')"
    [ "$c_gql" = "200" ]
    grep -q '"base_currency_code":"USD"' /tmp/lht-body.$$

    c_mtok="$(req_code magento.lab.internal "$vip" "/rest/V1/integration/admin/token" -X POST \
        -H "Content-Type: application/json" \
        --data '{"username":"labadmin","password":"LabMagento_2026!Strong1"}')"
    [ "$c_mtok" = "200" ]
    mag_tok="$(python3 -c 'import json; print(json.load(open("/tmp/lht-body.'$$'")))')"
    [ -n "$mag_tok" ]

    c_rest="$(req_code magento.lab.internal "$vip" "/rest/V1/store/storeConfigs" \
        -H "Authorization: Bearer ${mag_tok}")"
    [ "$c_rest" = "200" ]
    grep -q '"base_currency_code":"USD"' /tmp/lht-body.$$

    c_cart="$(req_code magento.lab.internal "$vip" "/rest/V1/guest-carts" -X POST \
        -H "Content-Type: application/json")"
    [ "$c_cart" = "200" ]
done

# Stop OpenSearch immediately and reclaim Magento disk/RAM
pkill -f '/opt/opensearch-2.19.1' || true
sleep 2
rm -rf /opt/opensearch-2.19.1 /srv/lab/{apache,ols_lht}/magento/*
echo "[PASS] App 5 Magento 2.4.8-p1: 6-layer .htaccess (app/ & var/ <IfVersion> 403, pub/media non-exec, /static/version${STATIC_VER}/... 200), HTTPS GraphQL 200, REST Bearer + Guest Cart 200"

# ==============================================================================
# APP 6: Grav CMS 1.7.48 (`https://grav.lab.internal`)
# ==============================================================================
echo "=== [App 6/6] Grav CMS 1.7.48 (grav.lab.internal) ==="
register_app_all_engines "grav" "grav.lab.internal" ""

rm -rf /srv/lab/seed/grav
mkdir -p /srv/lab/seed/grav
unzip -q "$CACHE_APPS/grav-admin-v1.7.48.zip" -d /tmp/grav-extract
mv /tmp/grav-extract/grav-admin/* /tmp/grav-extract/grav-admin/.[!.]* /srv/lab/seed/grav/ 2>/dev/null || true
rm -rf /tmp/grav-extract

for plg in sitemap feed langswitcher; do
    rm -rf "/tmp/grav-plg-${plg}"
    mkdir -p "/tmp/grav-plg-${plg}"
    unzip -q "$CACHE_APPS/grav-plugin-${plg}.zip" -d "/tmp/grav-plg-${plg}"
    sub="$(find "/tmp/grav-plg-${plg}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    rm -rf "/srv/lab/seed/grav/user/plugins/${plg}"
    mv "$sub" "/srv/lab/seed/grav/user/plugins/${plg}"
    rm -rf "/tmp/grav-plg-${plg}"
done

# Harden Grav .htaccess extension block with [F,NC] so uppercase .YAML is also blocked identically
sed -i 's/\[F\]$/[F,NC]/' /srv/lab/seed/grav/.htaccess

mkdir -p /srv/lab/seed/grav/user/accounts \
         /srv/lab/seed/grav/user/pages/02.blog/01.hello-grav
HASHED_PW="$(/opt/php84/bin/php -r 'echo password_hash("LabGrav_2026!Strong", PASSWORD_DEFAULT);')"
cat > /srv/lab/seed/grav/user/accounts/labadmin.yaml <<EOF
state: enabled
fullname: Lab Grav Admin
email: admin@grav.lab.internal
access:
  admin:
    login: true
    super: true
  site:
    login: true
hashed_password: '${HASHED_PW}'
EOF
printf 'secret_upper: true\n' > /srv/lab/seed/grav/user/config/SECRET_TEST.YAML

cat > /srv/lab/seed/grav/user/pages/02.blog/blog.md <<'EOF'
---
title: Blog
content:
    items: '@self.children'
feed:
    limit: 10
---
Grav Lab Blog Index
EOF

cat > /srv/lab/seed/grav/user/pages/02.blog/01.hello-grav/item.md <<'EOF'
---
title: Hello Grav Feed Item
date: '2026-12-01 12:00'
---
Grav RSS item content.
EOF

pushd /srv/lab/seed/grav >/dev/null
/opt/php84/bin/php bin/grav clearcache >/dev/null
popd >/dev/null

for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/grav"
    rsync -a --delete /srv/lab/seed/grav/ "${dst}/"
    chown -R labweb:labweb "$dst"
    su -s /bin/bash labweb -c "cd '${dst}' && /opt/php84/bin/php bin/grav clearcache" >/dev/null
    assert_zero_seed_leak "$dst" ""
done
rm -rf /srv/lab/seed/grav

"$AUDIT_BIN" --strict /srv/lab/ols_lht/grav/.htaccess >/dev/null
"$EXPLAIN_BIN" --allow-root --root /srv/lab/ols_lht/grav --uri /user/config/system.yaml --expect-status 403 >/dev/null
reload_engines 0

for pair in "apache:127.0.10.1" "ols_lht:127.0.10.2"; do
    vip="${pair##*:}"
    c_home="$(req_code grav.lab.internal "$vip" "/")"
    c_adm="$(req_code grav.lab.internal "$vip" "/admin")"
    c_smap="$(req_code grav.lab.internal "$vip" "/sitemap.xml")"
    c_rss="$(req_code grav.lab.internal "$vip" "/blog.rss")"
    [ "$c_home" = "200" ]
    [ "$c_adm" = "200" ]
    [ "$c_smap" = "200" ]
    [ "$c_rss" = "200" ]

    for blocked in \
        "/user/config/system.yaml" \
        "/user/config/SECRET_TEST.YAML" \
        "/user/accounts/labadmin.yaml" \
        "/user/pages/01.home/default.md" \
        "/user/plugins/problems/templates/problems.html.twig" \
        "/system/config/system.yaml" \
        "/vendor/autoload.php"; do
        cb="$(req_code grav.lab.internal "$vip" "$blocked")"
        if [ "$cb" != "403" ]; then
            echo "FATAL: Grav path ${blocked} returned ${cb} (expected 403) on ${vip}!" >&2
            exit 1
        fi
    done
done
echo "[PASS] App 6 Grav CMS 1.7.48: Home/Admin/Sitemap/RSS 200, .yaml/.YAML/accounts/.md/.twig/system/vendor ALL 403"

# ==============================================================================
# SECTION 7: Distro Native PHP Smoke (EL10 Remi/AppStream, Ubuntu 26.04 PHP 8.5, Debian 13 PHP 8.4)
# ==============================================================================
echo "=== [7/7] Distro Native PHP Smoke on ${PRETTY_NAME} ==="
NATIVE_FPM_SOCK=""
NATIVE_LSPHP_BIN=""
EXPECTED_NATIVE_PREFIX=""

if [[ "$OS_FAMILY" == "rhel" ]]; then
    # Try Remi EL10 php84-php-litespeed first; also install AppStream distro php-fpm
    if dnf -y install https://rpms.remirepo.net/enterprise/remi-release-10.rpm >/tmp/p3-remi.log 2>&1 && \
       dnf -y install php84-php-cli php84-php-litespeed php84-php-mbstring php84-php-xml php84-php-gd php84-php-pecl-zip php84-php-intl php84-php-opcache >/tmp/p3-remi-ls.log 2>&1; then
        if command -v php84-lsphp >/dev/null 2>&1; then
            NATIVE_LSPHP_BIN="$(command -v php84-lsphp)"
        elif [ -x /opt/remi/php84/root/usr/bin/lsphp ]; then
            NATIVE_LSPHP_BIN="/opt/remi/php84/root/usr/bin/lsphp"
        fi
        mkdir -p /etc/opt/remi/php84/php.d
        cat > /etc/opt/remi/php84/php.d/99-lab-native.ini <<'EOF'
memory_limit=256M
display_errors=Off
error_reporting=22527
openssl.cafile=/etc/lab-ca/root.pem
curl.cainfo=/etc/lab-ca/root.pem
EOF
        EXPECTED_NATIVE_PREFIX="8.4."
    fi
    if [ -z "$NATIVE_LSPHP_BIN" ]; then
        dnf -y install php-cli php-fpm php-mbstring php-xml php-gd php-pecl-zip php-intl php-opcache >/tmp/p3-distphp.log 2>&1
        mkdir -p /run/php-fpm
        cat > /etc/php-fpm.d/zz-lab-native.conf <<'EOF'
[www]
user = labweb
group = labweb
listen = /run/php-fpm/lab-native.sock
listen.owner = labweb
listen.group = labweb
listen.mode = 0660
listen.acl_users =
pm = ondemand
pm.max_children = 4
php_admin_value[memory_limit] = 256M
php_admin_flag[display_errors] = off
php_admin_value[error_reporting] = 22527
EOF
        systemctl enable --now php-fpm.service
        NATIVE_FPM_SOCK="/run/php-fpm/lab-native.sock"
        EXPECTED_NATIVE_PREFIX="$(/usr/bin/php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION . ".";')"
    fi
elif [[ "$ID" == "ubuntu" ]]; then
    apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends \
        php8.5-cli php8.5-fpm php8.5-mbstring php8.5-xml php8.5-curl php8.5-zip php8.5-gd php8.5-intl >/tmp/p3-distphp.log 2>&1
    cat > /etc/php/8.5/fpm/pool.d/zz-lab-native.conf <<'EOF'
[www]
user = labweb
group = labweb
listen = /run/php/lab-native-php85.sock
listen.owner = labweb
listen.group = labweb
listen.mode = 0660
pm = ondemand
pm.max_children = 4
php_admin_value[memory_limit] = 256M
php_admin_flag[display_errors] = off
php_admin_value[error_reporting] = 22527
EOF
    systemctl restart php8.5-fpm.service
    NATIVE_FPM_SOCK="/run/php/lab-native-php85.sock"
    EXPECTED_NATIVE_PREFIX="8.5."
else
    apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends \
        php8.4-cli php8.4-fpm php8.4-mbstring php8.4-xml php8.4-curl php8.4-zip php8.4-gd php8.4-intl >/tmp/p3-distphp.log 2>&1
    cat > /etc/php/8.4/fpm/pool.d/zz-lab-native.conf <<'EOF'
[www]
user = labweb
group = labweb
listen = /run/php/lab-native-php84.sock
listen.owner = labweb
listen.group = labweb
listen.mode = 0660
pm = ondemand
pm.max_children = 4
php_admin_value[memory_limit] = 256M
php_admin_flag[display_errors] = off
php_admin_value[error_reporting] = 22527
EOF
    systemctl restart php8.4-fpm.service
    NATIVE_FPM_SOCK="/run/php/lab-native-php84.sock"
    EXPECTED_NATIVE_PREFIX="8.4."
fi

# Mount a dedicated VHost on ols-patched backed by the distro native PHP SAPI
install -d -m 0755 -o labweb -g labweb /srv/lab/ols_lht/nativephp /opt/lsws-patched/conf/vhosts/nativephp
rsync -a --delete /srv/lab/ols_lht/grav/ /srv/lab/ols_lht/nativephp/
rm -rf /srv/lab/ols_lht/nativephp/cache/*
python3 - /srv/lab/ols_lht/nativephp/user/config/system.yaml <<'PY'
import re, sys
p = sys.argv[1]
txt = open(p).read()
if re.search(r"(?m)^errors:\s*$", txt):
    txt = re.sub(r"(?m)(^errors:\s*\n\s+display:\s*)\S+", r"\g<1>0", txt)
else:
    txt += "\nerrors:\n  display: 0\n"
open(p, "w").write(txt)
PY
cat > /srv/lab/ols_lht/nativephp/_distro_php_probe.php <<'PHP'
<?php
header('Content-Type: application/json');
echo json_encode([
    'version' => PHP_VERSION,
    'sapi' => PHP_SAPI,
    'ini' => php_ini_loaded_file(),
], JSON_UNESCAPED_SLASHES);
PHP
chown -R labweb:labweb /srv/lab/ols_lht/nativephp
if [[ "$OS_FAMILY" == "rhel" ]] && command -v chcon >/dev/null 2>&1; then
    chcon -R -t httpd_sys_rw_content_t /srv/lab/ols_lht/nativephp 2>/dev/null || true
fi

cp -a /opt/lsws-patched/conf/httpd_config.conf /tmp/httpd_config.patched.bak
python3 - /opt/lsws-patched/conf/httpd_config.conf "$NATIVE_LSPHP_BIN" "$NATIVE_FPM_SOCK" <<'PY'
import re, sys
hconf, lsphp_bin, fpm_sock = sys.argv[1:4]
txt = open(hconf).read()
if lsphp_bin:
    ext_block = f"""extProcessor nativephp {{
  type                    lsapi
  address                 uds://opt/lsws-patched/tmp/native-lsphp.sock
  maxConns                4
  env                     PHP_LSAPI_CHILDREN=4
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               1
  path                    {lsphp_bin}
  backlog                 50
  instances               1
  runOnStartUp            3
}}

"""
    hdl_type = "lsapi"
else:
    # OLS uds:// expects a single leading slash after uds:// -> uds://run/...
    sock_no_lead = fpm_sock.lstrip("/")
    ext_block = f"""extProcessor nativephp {{
  type                    fcgi
  address                 uds://{sock_no_lead}
  maxConns                4
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               0
  backlog                 50
}}

"""
    hdl_type = "fcgi"

vh_block = """virtualHost nativephp {
  vhRoot                  /srv/lab/ols_lht/nativephp
  configFile              /opt/lsws-patched/conf/vhosts/nativephp/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}

"""
txt = txt.replace("extProcessor lsphp84 {", ext_block + "extProcessor lsphp84 {", 1)
txt = txt.replace("virtualHost smoke {", vh_block + "virtualHost smoke {", 1)
txt = re.sub(
    r"(map\s+smoke\s+[^\n]+)",
    "map                     nativephp nativephp.lab.internal\n  \\1",
    txt,
)
open(hconf, "w").write(txt)
open("/opt/lsws-patched/conf/vhosts/nativephp/vhconf.conf", "w").write(f"""docRoot                   /srv/lab/ols_lht/nativephp/
enableGzip                1
index  {{
  useServer               0
  indexFiles              index.php, index.html
}}
scripthandler  {{
  add                     {hdl_type}:nativephp php
}}
htAccess  {{
  allowOverride           31
  accessFileName          .htaccess
}}
rewrite  {{
  enable                  1
  autoLoadHtaccess        0
}}
context / {{
  location                /srv/lab/ols_lht/nativephp/
  allowBrowse             1
}}
""")
PY

systemctl restart ols-patched.service
for _ in $(seq 1 30); do curl -sk --max-time 2 "https://127.0.10.2:443/" >/dev/null 2>&1 && break; sleep 0.5; done

c_nat_probe="$(req_code nativephp.lab.internal "127.0.10.2" "/_distro_php_probe.php")"
[ "$c_nat_probe" = "200" ]
NAT_JSON="$(cat /tmp/lht-body.$$)"
python3 - "$NAT_JSON" "$EXPECTED_NATIVE_PREFIX" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
pfx = sys.argv[2]
assert d["version"].startswith(pfx), f"Expected version starting with {pfx}, got {d}"
assert not str(d["ini"]).startswith("/opt/php84"), f"Expected distro php.ini, got {d}"
PY
c_nat_grav="$(req_code nativephp.lab.internal "127.0.10.2" "/")"
c_nat_deny="$(req_code nativephp.lab.internal "127.0.10.2" "/user/config/system.yaml")"
[ "$c_nat_grav" = "200" ]
[ "$c_nat_deny" = "403" ]

# Restore clean httpd_config.conf & stop extra distro fpm
mv -f /tmp/httpd_config.patched.bak /opt/lsws-patched/conf/httpd_config.conf
systemctl restart ols-patched.service
systemctl disable --now php-fpm.service php8.5-fpm.service php8.4-fpm.service >/dev/null 2>&1 || true
rm -f /tmp/lht-body.$$ /tmp/lht-hdr.$$
echo "[PASS] Distro Native PHP Smoke: ${NAT_JSON} (Grav Home=200, .yaml=403)"

# ==============================================================================
# MAC (SELinux Enforcing / AppArmor) Zero-Denial Gate
# ==============================================================================
if [[ "$OS_FAMILY" == "rhel" ]]; then
    [ "$(getenforce)" = "Enforcing" ]
    command -v ausearch >/dev/null 2>&1
    avc_rc=0
    AVC_OUT="$(LC_TIME=C ausearch --input-logs -m AVC,USER_AVC -ts "$PHASE3_START_TS" </dev/null 2>&1)" || avc_rc=$?
    if [ "$avc_rc" -gt 1 ]; then
        echo "FATAL: ausearch failed with rc=${avc_rc}: ${AVC_OUT}" >&2
        exit 1
    fi
    if [ "$avc_rc" -eq 0 ] && grep -Eq 'type=(AVC|USER_AVC)' <<<"$AVC_OUT"; then
        echo "FATAL: SELinux AVC/USER_AVC denials detected during Phase 3:" >&2
        printf '%s\n' "$AVC_OUT" | tail -n 25 >&2
        exit 1
    fi
    echo "[PASS] MAC Gate: SELinux Enforcing; Phase 3 AVC/USER_AVC count=0"
else
    if command -v aa-enabled >/dev/null 2>&1; then
        aa-enabled >/dev/null
    fi
    RAW_DMESG="$(dmesg)"
    aa_new="$(printf '%s\n' "$RAW_DMESG" | tail -n +"$((DMESG_LINES_BEFORE + 1))" | grep -i 'apparmor="DENIED"' | grep -Ev 'profile="(who|systemd-detect-virt)"' || true)"
    aa_denied="$(printf '%s\n' "$aa_new" | grep -c 'apparmor="DENIED"' || true)"
    if [ "$aa_denied" -ne 0 ]; then
        echo "FATAL: AppArmor DENIED events detected during Phase 3 (${aa_denied})!" >&2
        printf '%s\n' "$aa_new" | tail -n 20 >&2
        exit 1
    fi
    echo "[PASS] MAC Gate: AppArmor active; Phase 3 DENIED count=0"
fi

echo "=== PHASE 3 ALL 6 REAL-WORLD PHP APPS & DISTRO NATIVE PHP PASSED ON ${PRETTY_NAME} ==="
