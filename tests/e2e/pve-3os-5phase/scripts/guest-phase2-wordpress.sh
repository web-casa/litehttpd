#!/usr/bin/env bash
# ==============================================================================
# guest-phase2-wordpress.sh — Phase 2 Real-World WordPress 6.7.2 Multi-Plugin
# & Stacked .htaccess Differential Verification Suite
#
# Executes across isolated engines on the same guest VM:
#   - Engine A  (`apache-fpm`)    : 127.0.10.1:443 (Apache 2.4 + PHP-FPM 8.4.28)
#   - Engine B  (`ols-patched`)   : 127.0.10.2:443 (Patched OLS 1.9.5 + LiteHTTPD v2.12.0)
#   - Engine C  (`ols-stock`)     : 127.0.10.3:443 (Stock OLS 1.9.5 control group)
#   - Engine A2 (`apache-modphp`) : 127.0.10.4:443 (Apache 2.4 + mod_php 8.4.28 on-demand)
#
# Covers:
#   1. Category 1 (Cache)        : WP Super Cache (Expert), W3 Total Cache (Disk:Enhanced
#                                  + Browser Cache), WP-Optimize
#   2. Category 2 (SEO/Redirect) : Rank Math SEO, Yoast SEO, Redirection (.htaccess)
#   3. Category 3 (Security/WAF) : Wordfence Extended WAF (`php_value auto_prepend_file`
#                                  + `.user.ini` deny), AIOS (7G + XML-RPC + Author Enum
#                                  + Hotlink + Sensitive Files) + BBQ Firewall
#   4. Category 4 (Media WebP)   : Converter for Media (`Accept: image/webp` + `Vary`)
#   5. Stacked Combos (300+ ln)  : Combo A (5-plugin stack) & Combo B (WooCommerce + 3)
#   6. Tooling & MAC Gate        : `litehttpd-audit` + `litehttpd-explain` + SELinux/AppArmor
# ==============================================================================
set -euo pipefail

PVE_CACHE_URL="${PVE_CACHE_URL:-http://192.168.2.2:18888}"
CACHE_WP="/opt/lab-cache/wp"
SEED_DIR="/srv/lab/seed/wp"
DB_PASS="LabWpDbPass_2026!"
mkdir -p "$CACHE_WP" /srv/lab/seed

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 2 WordPress Deep Plugin Suite on ${PRETTY_NAME} ==="

PHASE2_START_TS="$(LC_TIME=C date '+%H:%M:%S')"
DMESG_LINES_BEFORE="$(dmesg | wc -l)"

# ------------------------------------------------------------------------------
# 1. Install & Start Local MariaDB + Redis + System CA Trust
# ------------------------------------------------------------------------------
if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    dnf -y install mariadb-server mariadb valkey unzip rsync >/tmp/p2-pkg.log 2>&1 || {
        tail -n 30 /tmp/p2-pkg.log >&2
        exit 1
    }
    REDIS_SVC="valkey.service"
    cp -f /etc/lab-ca/root.pem /etc/pki/ca-trust/source/anchors/litehttpd-lab-ca.pem
    update-ca-trust extract
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" == "Enforcing" ]]; then
        setsebool -P httpd_can_network_connect_db on
        setsebool -P httpd_can_network_connect on
        setsebool -P httpd_execmem on
    fi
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
        mariadb-server mariadb-client "$KV_PKG" unzip rsync >/tmp/p2-pkg.log 2>&1 || {
        tail -n 30 /tmp/p2-pkg.log >&2
        exit 1
    }
    cp -f /etc/lab-ca/root.pem /usr/local/share/ca-certificates/litehttpd-lab-ca.crt
    update-ca-certificates >/dev/null 2>&1
fi

REDIS_CLI="$(command -v redis-cli || command -v valkey-cli)"

# Ensure MariaDB binds to 127.0.0.1 only
if [ -d /etc/my.cnf.d ]; then
    cat > /etc/my.cnf.d/99-lab-local.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
max_connections = 150
innodb_buffer_pool_size = 128M
EOF
elif [ -d /etc/mysql/mariadb.conf.d ]; then
    cat > /etc/mysql/mariadb.conf.d/99-lab-local.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
max_connections = 150
innodb_buffer_pool_size = 128M
EOF
fi

systemctl enable --now mariadb.service "$REDIS_SVC"

# Configure PHP CA bundle + loopback hostname for WordPress internal HTTP calls
grep -q 'openssl.cafile=' /opt/php84/etc/conf.d/10-lab.ini || cat >> /opt/php84/etc/conf.d/10-lab.ini <<'EOF'
openssl.cafile=/etc/lab-ca/root.pem
curl.cainfo=/etc/lab-ca/root.pem
user_ini.filename=".user.ini"
user_ini.cache_ttl=1
EOF

grep -q 'wp.lab.internal' /etc/hosts || echo "127.0.10.2 wp.lab.internal" >> /etc/hosts

# ------------------------------------------------------------------------------
# 2. Fetch & SHA-256 Verify WordPress 6.7.2 + WP-CLI + All 11 Official Plugins
# ------------------------------------------------------------------------------
cd "$CACHE_WP"
curl -fsSL -o LOCKFILE.phase2.sha256 "${PVE_CACHE_URL}/pkg-cache/wp/LOCKFILE.phase2.sha256"
while read -r sha raw_path; do
    [ -n "$sha" ] || continue
    fn="${raw_path#./}"
    [ -f "$fn" ] || curl -fsSL -o "$fn" "${PVE_CACHE_URL}/pkg-cache/wp/${fn}"
    printf '%s  %s\n' "$sha" "$fn" | sha256sum -c - >/dev/null
done < LOCKFILE.phase2.sha256
echo "Verified all $(wc -l < LOCKFILE.phase2.sha256) Phase 2 archives against LOCKFILE.phase2.sha256."

install -m 0755 "$CACHE_WP/wp-cli.phar" /usr/local/share/wp-cli.phar
cat > /usr/local/bin/wp <<'EOF'
#!/usr/bin/env bash
exec /opt/php84/bin/php -d memory_limit=512M /usr/local/share/wp-cli.phar --allow-root "$@"
EOF
chmod 0755 /usr/local/bin/wp
wp --info >/dev/null

# ------------------------------------------------------------------------------
# 3. Register Dedicated `wp.lab.internal` VHosts Across All 4 Isolated Engines
# ------------------------------------------------------------------------------
register_apache_wp_vhost() {
    local conf_file="$1" vip="$2" doc_root="$3"
    # Remove wildcard *.lab.internal from smoke VHost so named VHosts match cleanly
    sed -i '/ServerAlias \*\.lab\.internal/d' "$conf_file"
    if ! grep -q "ServerName wp.lab.internal" "$conf_file"; then
        cat >> "$conf_file" <<EOF

<VirtualHost ${vip}:80>
    ServerName wp.lab.internal
    DocumentRoot "${doc_root}"
    RewriteEngine On
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost ${vip}:443>
    ServerName wp.lab.internal
    DocumentRoot "${doc_root}"
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/lab-ca/fullchain.pem
    SSLCertificateKeyFile /etc/lab-ca/server.key
</VirtualHost>
EOF
    fi
}

register_ols_wp_vhost() {
    local prefix="$1" doc_root="$2" auto_load="${3:-0}"
    install -d -m 0755 -o labweb -g labweb "${prefix}/conf/vhosts/wp" "${doc_root}"
    cat > "${prefix}/conf/vhosts/wp/vhconf.conf" <<EOF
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
  location                \$VH_ROOT
  allowBrowse             1
}
EOF
    local hconf="${prefix}/conf/httpd_config.conf"
    if ! grep -q '^virtualHost wp {' "$hconf"; then
        # Insert virtualHost wp before first listener and map wp wp.lab.internal in every listener
        python3 - "$hconf" "$prefix" "$doc_root" <<'PY'
import re, sys
hconf, prefix, doc_root = sys.argv[1], sys.argv[2], sys.argv[3]
txt = open(hconf).read()
vh_block = f"""virtualHost wp {{
  vhRoot                  {doc_root}
  configFile              {prefix}/conf/vhosts/wp/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}}

"""
txt = txt.replace("virtualHost smoke {", vh_block + "virtualHost smoke {", 1)
txt = re.sub(
    r"(map\s+smoke\s+)([^\n]+)",
    r"map                     wp wp.lab.internal\n  map                     smoke smoke.lab.internal",
    txt,
)
open(hconf, "w").write(txt)
PY
    fi
}

for d in /srv/lab/{apache,ols_lht,ols_stock,apache_modphp}/wp; do
    install -d -m 0755 -o labweb -g labweb "$d"
done

register_apache_wp_vhost "/etc/lab-engines/apache-fpm.conf" "127.0.10.1" "/srv/lab/apache/wp"
register_apache_wp_vhost "/etc/lab-engines/apache-modphp.conf" "127.0.10.4" "/srv/lab/apache_modphp/wp"
register_ols_wp_vhost "/opt/lsws-patched" "/srv/lab/ols_lht/wp" "0"
register_ols_wp_vhost "/opt/lsws-stock" "/srv/lab/ols_stock/wp" "1"

# ------------------------------------------------------------------------------
# 4. Initialize Databases, Golden Seed WordPress 6.7.2 + 11 Plugins, and Clone
# ------------------------------------------------------------------------------
mariadb -u root <<SQL
CREATE USER IF NOT EXISTS 'wp_lab'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS 'wp_lab'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'wp_lab'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'wp_lab'@'localhost' IDENTIFIED BY '${DB_PASS}';
SQL

for db in wp_seed wp_apache wp_ols_lht wp_ols_stock wp_modphp; do
    mariadb -u root -e "DROP DATABASE IF EXISTS ${db}; CREATE DATABASE ${db} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; GRANT ALL PRIVILEGES ON ${db}.* TO 'wp_lab'@'127.0.0.1'; GRANT ALL PRIVILEGES ON ${db}.* TO 'wp_lab'@'localhost';"
done
mariadb -u root -e "FLUSH PRIVILEGES;"

rm -rf "$SEED_DIR"
mkdir -p "$SEED_DIR"
WP_CORE_ARC="$(awk '$2 ~ /(^|\/)wordpress-.*\.tar\.gz$/ {sub(/^\.\//, "", $2); print $2; exit}' "$CACHE_WP/LOCKFILE.phase2.sha256")"
[ -n "$WP_CORE_ARC" ]
tar -xzf "$CACHE_WP/$WP_CORE_ARC" --strip-components=1 -C "$SEED_DIR"

while read -r sha raw_path; do
    [ -n "$sha" ] || continue
    fn="${raw_path#./}"
    case "$fn" in
        *.zip) unzip -q -o "$CACHE_WP/$fn" -d "$SEED_DIR/wp-content/plugins/" ;;
    esac
done < "$CACHE_WP/LOCKFILE.phase2.sha256"

wp --path="$SEED_DIR" config create \
    --dbname="wp_seed" --dbuser="wp_lab" --dbpass="$DB_PASS" --dbhost="127.0.0.1" \
    --extra-php <<'PHP'
define('WP_CACHE', true);
define('FS_METHOD', 'direct');
define('RANK_MATH_REGISTRATION_SKIP', true);
define('WP_REDIS_HOST', '127.0.0.1');
define('WP_REDIS_PORT', 6379);
define('WP_REDIS_DATABASE', 0);
if (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
PHP

wp --path="$SEED_DIR" core install \
    --url="https://wp.lab.internal" \
    --title="LiteHTTPD WP 6.7.2 Deep Matrix" \
    --admin_user="labadmin" \
    --admin_password="LabWpAdmin_2026!Strong" \
    --admin_email="admin@wp.lab.internal" \
    --skip-email

cat > "$SEED_DIR/wp-cli.yml" <<'EOF'
apache_modules:
  - mod_rewrite
EOF
wp --path="$SEED_DIR" rewrite structure '/%postname%/' --hard
rm -f "$SEED_DIR/wp-cli.yml"
test -s "$SEED_DIR/.htaccess" || cat > "$SEED_DIR/.htaccess" <<'EOF'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
wp --path="$SEED_DIR" post update 1 --post_name="hello-world" --post_title="Hello World Matrix Post" \
    --post_content="Welcome to the LiteHTTPD 3-OS 5-Phase WordPress Real-World Verification Post."
wp --path="$SEED_DIR" post create --post_type=page --post_status=publish \
    --post_name="bot-notice" --post_title="Bot Notice Page" --post_content="Bot Notice Target" >/dev/null

# Generate valid JPEG & WebP test media files via GD so WebP rewrite tests verify real magic bytes
mkdir -p "$SEED_DIR/wp-content/uploads/2026/12" \
         "$SEED_DIR/wp-content/uploads-webpc/uploads/2026/12"
/opt/php84/bin/php -- "$SEED_DIR" <<'PHP'
<?php
$seed = $argv[1];
$im = imagecreatetruecolor(64, 64);
$bg = imagecolorallocate($im, 24, 90, 180);
imagefill($im, 0, 0, $bg);
imagejpeg($im, "$seed/wp-content/uploads/2026/12/banner.jpg", 85);
imagewebp($im, "$seed/wp-content/uploads-webpc/uploads/2026/12/banner.jpg.webp", 80);
imagedestroy($im);
PHP
printf 'Sensitive debug log line\n' > "$SEED_DIR/wp-content/debug.log"

# Export golden seed SQL and clone to all 4 isolated engine instances
SEED_SQL="/srv/lab/seed/wp-seed.sql"
wp --path="$SEED_DIR" db export "$SEED_SQL" --add-drop-table >/dev/null

declare -A ENG_DB=(
    [apache]="wp_apache"
    [ols_lht]="wp_ols_lht"
    [ols_stock]="wp_ols_stock"
    [apache_modphp]="wp_modphp"
)
declare -A ENG_RDB=(
    [apache]="1"
    [ols_lht]="2"
    [ols_stock]="3"
    [apache_modphp]="4"
)

clone_from_seed() {
    for eng in apache ols_lht ols_stock apache_modphp; do
        local dst="/srv/lab/${eng}/wp"
        rsync -a --delete "$SEED_DIR/" "$dst/"
        mariadb -u root "${ENG_DB[$eng]}" < "$SEED_SQL"
        wp --path="$dst" config set DB_NAME "${ENG_DB[$eng]}" --type=constant >/dev/null
        wp --path="$dst" config set WP_REDIS_DATABASE "${ENG_RDB[$eng]}" --raw --type=constant >/dev/null
        "$REDIS_CLI" -n "${ENG_RDB[$eng]}" FLUSHDB >/dev/null
        chown -R labweb:labweb "$dst"
    done
    if [[ "$OS_FAMILY" == "rhel" ]] && command -v restorecon >/dev/null 2>&1; then
        restorecon -R /srv/lab >/dev/null 2>&1 || true
    fi
}

clone_from_seed

echo "=== [Gate 2.0] Config-Diff Manifest & Zero-Seed-Residue Gate ==="
python3 - <<'PY'
import hashlib, os, subprocess

engines = ["apache", "ols_lht", "ols_stock", "apache_modphp"]
trees = {}
for eng in engines:
    root = f"/srv/lab/{eng}/wp"
    manifest = {}
    for dirpath, _, filenames in os.walk(root):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            data = open(full, "rb").read()
            assert b"/srv/lab/seed" not in data, f"Seed path residue in {full}"
            assert b"wp_seed" not in data, f"Seed DB residue in {full}"
            if rel == "wp-config.php":
                continue
            manifest[rel] = hashlib.sha256(data).hexdigest()
    trees[eng] = manifest

base = trees["apache"]
for other in ("ols_lht", "ols_stock", "apache_modphp"):
    assert trees[other] == base, f"File tree mismatch between apache and {other}"
print(f"Config-Diff Manifest VERIFIED: {len(base)} files identical across 4 engines, 0 seed residue.")
PY

# Helper to reload engines cleanly & advance .htaccess mtime by +2s so neither
# Apache nor OLS stat-caches a same-second .htaccess rewrite!
bump_and_reload() {
    local include_modphp="${1:-0}"
    find /srv/lab/{apache,ols_lht,ols_stock,apache_modphp}/wp -name '.htaccess*' -exec touch -d '+3 seconds' {} + 2>/dev/null || true
    chown -R labweb:labweb /srv/lab/{apache,ols_lht,ols_stock,apache_modphp}/wp
    if [[ "$OS_FAMILY" == "rhel" ]] && command -v restorecon >/dev/null 2>&1; then
        restorecon -R /srv/lab >/dev/null 2>&1 || true
    fi
    rm -rf /opt/lsws-patched/cachedata/* /opt/lsws-stock/cachedata/*
    systemctl restart php84-fpm.service apache-fpm.service ols-patched.service ols-stock.service
    if [[ "$include_modphp" == "1" ]]; then
        systemctl restart apache-modphp.service
    fi
    sleep 2
}

bump_and_reload 0

# Quick baseline WordPress permalink parity check across apache-fpm, ols-patched, ols-stock
for vip in 127.0.10.1 127.0.10.2 127.0.10.3; do
    code="$(curl -fsS -o /tmp/wp-base.html -w '%{http_code}' --cacert /etc/lab-ca/root.pem \
        --resolve "wp.lab.internal:443:${vip}" "https://wp.lab.internal/hello-world/")"
    test "$code" = "200"
    grep -c "Hello World Matrix Post" /tmp/wp-base.html >/dev/null
done
echo "Baseline WordPress 6.7.2 pretty permalinks (/hello-world/) 200 OK across engines."

# ==============================================================================
# 5. Category 1 — Cache Plugins (`WP Super Cache`, `W3 Total Cache`, `WP-Optimize`)
# ==============================================================================
echo "=== [Category 1A] WP Super Cache (Expert mod_rewrite .html/.html.gz vs Cookie/Query/POST) ==="
clone_from_seed
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate wp-super-cache >/dev/null
    cache_dir="$dst/wp-content/cache/supercache/wp.lab.internal/hello-world"
    mkdir -p "$cache_dir"
    cat > "$dst/wp-content/cache/.htaccess" <<'EOF'
<IfModule mod_mime.c>
  <FilesMatch "\.html\.gz$">
    ForceType text/html
    FileETag None
  </FilesMatch>
  AddEncoding gzip .gz
  AddType text/html .gz
</IfModule>
<IfModule mod_deflate.c>
  SetEnvIfNoCase Request_URI \.gz$ no-gzip
</IfModule>
<IfModule mod_headers.c>
  Header set Vary "Accept-Encoding, Cookie"
  Header set Cache-Control "max-age=3, must-revalidate"
  <FilesMatch "\.html\.gz$">
    Header set Content-Encoding "gzip"
  </FilesMatch>
</IfModule>
EOF
    html_payload="<!DOCTYPE html><html><body><h1>Hello World Matrix Post</h1><!-- WP-Super-Cache-Expert-Static-Hit --></body></html>"
    printf '%s\n' "$html_payload" > "$cache_dir/index-https.html"
    printf '%s\n' "$html_payload" | gzip -9 > "$cache_dir/index-https.html.gz"

    cat > "$dst/.htaccess" <<'EOF'
# BEGIN WPSuperCache
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
IfModule mod_headers.c
RewriteCond %{REQUEST_URI} !^.*//.*$
RewriteCond %{REQUEST_METHOD} !POST
RewriteCond %{QUERY_STRING} !.*=.*
RewriteCond %{HTTP:Cookie} !^.*(comment_author_|wordpress_logged_in|wp-postpass_).*$
RewriteCond %{HTTP:Accept-Encoding} gzip
RewriteCond %{HTTPS} on
RewriteCond %{DOCUMENT_ROOT}/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html.gz -f
RewriteRule ^(.*) "/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html.gz" [L]

RewriteCond %{REQUEST_URI} !^.*//.*$
RewriteCond %{REQUEST_METHOD} !POST
RewriteCond %{QUERY_STRING} !.*=.*
RewriteCond %{HTTP:Cookie} !^.*(comment_author_|wordpress_logged_in|wp-postpass_).*$
RewriteCond %{HTTPS} on
RewriteCond %{DOCUMENT_ROOT}/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html -f
RewriteRule ^(.*) "/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html" [L]
</IfModule>
# END WPSuperCache

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
    sed -i '/^IfModule mod_headers.c$/d' "$dst/.htaccess"
done
bump_and_reload 0

python3 - <<'PY'
import gzip, subprocess

def req(vip, path="/hello-world/", headers=None, method="GET"):
    cmd = ["curl", "-sS", "-D", "/tmp/p2-hdr.txt", "-o", "/tmp/p2-body.bin",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}",
           "-X", method]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    subprocess.check_call(cmd)
    hdrs = open("/tmp/p2-hdr.txt", "rb").read().decode("latin1")
    status = int([l.split()[1] for l in hdrs.splitlines() if l.startswith("HTTP/")][-1])
    body = open("/tmp/p2-body.bin", "rb").read()
    return status, hdrs, body

for name, vip in (("apache-fpm", "127.0.10.1"), ("ols-patched", "127.0.10.2")):
    # 1. Anonymous + Accept-Encoding: gzip -> static .html.gz hit
    st, hdrs, body = req(vip, "/hello-world/", ["Accept-Encoding: gzip"])
    assert st == 200, f"{name} gzip status={st}"
    assert "content-encoding: gzip" in hdrs.lower(), f"{name} missing Content-Encoding: gzip:\n{hdrs}"
    unz = gzip.decompress(body).decode("utf-8", "replace")
    assert "WP-Super-Cache-Expert-Static-Hit" in unz, f"{name} did not serve static .html.gz"

    # 2. Anonymous plain -> static .html hit
    st, hdrs, body = req(vip, "/hello-world/")
    assert st == 200 and b"WP-Super-Cache-Expert-Static-Hit" in body, f"{name} plain static hit failed"

    # 3. Logged-in cookie -> bypasses static cache into live WordPress PHP
    st, hdrs, body = req(vip, "/hello-world/", ["Cookie: wordpress_logged_in_lab=admin%7C123"])
    assert st == 200, f"{name} cookie bypass status={st}"
    assert b"WP-Super-Cache-Expert-Static-Hit" not in body, f"{name} leaked static cache to logged-in user!"
    assert b"LiteHTTPD 3-OS 5-Phase WordPress Real-World Verification Post" in body, f"{name} missing live WP body"

    # 4. Query string -> bypasses static cache into live PHP
    st, hdrs, body = req(vip, "/hello-world/?nocache=1")
    assert st == 200 and b"WP-Super-Cache-Expert-Static-Hit" not in body, f"{name} query bypass failed"

print("Category 1A (WP Super Cache Expert) 100% PARITY between apache-fpm and ols-patched.")
PY

echo "=== [Category 1B] W3 Total Cache (Disk: Enhanced + Browser Cache) & [1C] WP-Optimize ==="
clone_from_seed
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate w3-total-cache >/dev/null
    enh_dir="$dst/wp-content/cache/page_enhanced/wp.lab.internal/hello-world"
    mkdir -p "$enh_dir"
    cat > "$dst/wp-content/cache/page_enhanced/.htaccess" <<'EOF'
<IfModule mod_mime.c>
    AddType text/html .html_gzip
    AddEncoding gzip .html_gzip
</IfModule>
<IfModule mod_deflate.c>
    SetEnvIfNoCase Request_URI \.html_gzip$ no-gzip
</IfModule>
<IfModule mod_headers.c>
    Header set X-W3TC-Enhanced "Disk-Enhanced-Hit"
    Header set Vary "Accept-Encoding, Cookie"
</IfModule>
EOF
    w3_payload="<!DOCTYPE html><html><body><h1>Hello World Matrix Post</h1><!-- Performance optimized by W3 Total Cache Disk: Enhanced --></body></html>"
    printf '%s\n' "$w3_payload" > "$enh_dir/_index_ssl.html"
    printf '%s\n' "$w3_payload" | gzip -9 > "$enh_dir/_index_ssl.html_gzip"

    cat > "$dst/.htaccess" <<'EOF'
# BEGIN W3TC Browser Cache
<IfModule mod_mime.c>
    AddType text/css .css
    AddType application/javascript .js
</IfModule>
<IfModule mod_expires.c>
    ExpiresActive On
    ExpiresByType text/css A31536000
    ExpiresByType application/javascript A31536000
</IfModule>
<IfModule mod_headers.c>
    <FilesMatch "\.(css|js)$">
        Header set Cache-Control "public, max-age=31536000"
        Header set X-W3TC-BrowserCache "active"
    </FilesMatch>
    Header set Referrer-Policy "no-referrer-when-downgrade"
</IfModule>
# END W3TC Browser Cache

# BEGIN W3TC Page Cache core
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteBase /
    RewriteCond %{HTTPS} =on
    RewriteRule .* - [E=W3TC_SSL:_ssl]
    RewriteCond %{HTTP:Accept-Encoding} gzip
    RewriteRule .* - [E=W3TC_ENC:_gzip]
    RewriteCond %{REQUEST_METHOD} !=POST
    RewriteCond %{QUERY_STRING} =""
    RewriteCond %{HTTP_COOKIE} !(comment_author|wp\-postpass|w3tc_logged_out|wordpress_logged_in|wptouch_switch_toggle) [NC]
    RewriteCond "%{DOCUMENT_ROOT}/wp-content/cache/page_enhanced/%{HTTP_HOST}%{REQUEST_URI}/_index%{ENV:W3TC_SSL}.html%{ENV:W3TC_ENC}" -f
    RewriteRule .* "/wp-content/cache/page_enhanced/%{HTTP_HOST}%{REQUEST_URI}/_index%{ENV:W3TC_SSL}.html%{ENV:W3TC_ENC}" [L]
</IfModule>
# END W3TC Page Cache core

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
done
bump_and_reload 0

python3 - <<'PY'
import gzip, subprocess

def req(vip, path, headers=None):
    cmd = ["curl", "-sS", "-D", "/tmp/p2-hdr.txt", "-o", "/tmp/p2-body.bin",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}"]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    subprocess.check_call(cmd)
    hdrs = open("/tmp/p2-hdr.txt", "rb").read().decode("latin1")
    status = int([l.split()[1] for l in hdrs.splitlines() if l.startswith("HTTP/")][-1])
    body = open("/tmp/p2-body.bin", "rb").read()
    return status, hdrs, body

for name, vip in (("apache-fpm", "127.0.10.1"), ("ols-patched", "127.0.10.2")):
    st, hdrs, body = req(vip, "/hello-world/", ["Accept-Encoding: gzip"])
    assert st == 200, f"{name} W3TC status={st}"
    assert "x-w3tc-enhanced: disk-enhanced-hit" in hdrs.lower(), f"{name} missing W3TC subdir Header:\n{hdrs}"
    unz = gzip.decompress(body) if body[:2] == b"\x1f\x8b" else body
    assert b"W3 Total Cache Disk: Enhanced" in unz, f"{name} missing W3TC Disk Enhanced body"

    # Logged-in cookie bypass
    st, hdrs, body = req(vip, "/hello-world/", ["Cookie: wordpress_logged_in_w3=user1"])
    assert st == 200 and b"W3 Total Cache Disk: Enhanced" not in body, f"{name} W3TC cookie bypass failed"

    # Static CSS Browser Cache headers
    st, hdrs, _ = req(vip, "/wp-includes/css/dist/block-library/style.min.css")
    assert st == 200, f"{name} CSS status={st}"
    assert "x-w3tc-browsercache: active" in hdrs.lower(), f"{name} missing W3TC FilesMatch CSS header:\n{hdrs}"
    assert "max-age=31536000" in hdrs.lower(), f"{name} missing W3TC max-age=31536000:\n{hdrs}"

# Verify control group ols-stock lacks .htaccess Header support
st_s, hdrs_s, _ = req("127.0.10.3", "/wp-includes/css/dist/block-library/style.min.css")
assert st_s == 200 and "x-w3tc-browsercache" not in hdrs_s.lower()
print("Category 1B (W3 Total Cache Disk:Enhanced + Browser Cache) 100% PARITY.")
PY

# Category 1C: WP-Optimize activation + .htaccess browser cache/gzip verification
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin deactivate w3-total-cache >/dev/null
    wp --path="$dst" plugin activate wp-optimize >/dev/null
    cat > "$dst/.htaccess" <<'EOF'
# BEGIN WP-Optimize Browser Cache
<IfModule mod_expires.c>
ExpiresActive On
ExpiresByType text/css "access 28 days"
ExpiresByType text/html "access 2 hours"
ExpiresDefault "access 7 days"
</IfModule>
<IfModule mod_headers.c>
<FilesMatch "\.(ico|pdf|flv|jpg|jpeg|png|gif|js|css|swf)$">
Header set X-WPO-Cache-Control "active"
</FilesMatch>
</IfModule>
# END WP-Optimize Browser Cache

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
done
bump_and_reload 0
for vip in 127.0.10.1 127.0.10.2; do
    curl -fsSI --cacert /etc/lab-ca/root.pem --resolve "wp.lab.internal:443:${vip}" \
        "https://wp.lab.internal/wp-includes/css/dist/block-library/style.min.css" | grep -ci '^X-WPO-Cache-Control: active' >/dev/null
    curl -fsS --cacert /etc/lab-ca/root.pem --resolve "wp.lab.internal:443:${vip}" \
        "https://wp.lab.internal/hello-world/" | grep -c "Hello World Matrix Post" >/dev/null
done
echo "Category 1C (WP-Optimize) 100% PARITY."

# ==============================================================================
# 6. Category 2 — SEO & Redirects (`Rank Math`, `Yoast SEO`, `Redirection`)
# ==============================================================================
echo "=== [Category 2A/2B/2C] Rank Math + Yoast SEO + Redirection (.htaccess) ==="
clone_from_seed
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" option update rank_math_registration_skip 1 >/dev/null
    wp --path="$dst" plugin activate seo-by-rank-math redirection >/dev/null
    wp --path="$dst" option update rank-math-options-sitemap '{"items_per_page":"200","pt_post_sitemap":"on","pt_page_sitemap":"on"}' --format=json >/dev/null
    wp --path="$dst" option update rank_math_modules '["sitemap"]' --format=json >/dev/null
    wp --path="$dst" rewrite flush >/dev/null
    cat > "$dst/.htaccess" <<'EOF'
# BEGIN Redirection
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule ^old-blog/([0-9]{4})/([a-z0-9-]+)/?$ /hello-world/?from_year=$1&slug=$2 [R=301,L]
RewriteRule ^legacy-promo/?$ /hello-world/ [R=301,NC,L]
RewriteRule ^api-v1/hook/?$ /wp-json/ [R=307,L]
RewriteRule ^discontinued-item/?$ - [G,L]

RewriteCond %{HTTP_USER_AGENT} ^LegacyCrawler/1\.0 [NC]
RewriteRule ^$ /bot-notice/ [R=302,L]

RewriteCond %{HTTP_REFERER} ^https?://partner\.example\.org/ [NC]
RewriteRule ^partner-entry/?$ /hello-world/?ref=partner [R=302,L]

RewriteCond %{HTTP_COOKIE} vip_tier=gold [NC]
RewriteRule ^vip-gate/?$ /hello-world/?vip=1 [R=302,L]
</IfModule>
# END Redirection

# BEGIN Rank Math Sitemap
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteBase /
RewriteRule ^sitemap_index\.xml$ /index.php?sitemap=1 [L]
RewriteRule ^([^/]+?)-sitemap([0-9]+)?\.xml$ /index.php?sitemap=$1&sitemap_n=$2 [L]
</IfModule>
# END Rank Math Sitemap

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
done
bump_and_reload 0

python3 - <<'PY'
import subprocess

def probe(vip, path, method="GET", headers=None):
    cmd = ["curl", "-sS", "-D", "/tmp/p2-hdr.txt", "-o", "/tmp/p2-body.bin",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}",
           "-X", method]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    subprocess.check_call(cmd)
    hdrs = {}
    status = 0
    for line in open("/tmp/p2-hdr.txt", "rb").read().decode("latin1").splitlines():
        if line.startswith("HTTP/"):
            status = int(line.split()[1])
            hdrs = {}
        elif ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    body = open("/tmp/p2-body.bin", "rb").read()
    return status, hdrs, body

cases = [
    ("/sitemap_index.xml", "GET", [], 200, None, b"<sitemapindex"),
    ("/old-blog/2025/my-guide/", "GET", [], 301, "/hello-world/?from_year=2025&slug=my-guide", None),
    ("/LEGACY-PROMO/", "GET", [], 301, "/hello-world/", None),
    ("/api-v1/hook/", "POST", [], 307, "/wp-json/", None),
    ("/discontinued-item/", "GET", [], 410, None, None),
    ("/", "GET", ["User-Agent: LegacyCrawler/1.0"], 302, "/bot-notice/", None),
    ("/partner-entry/", "GET", ["Referer: https://partner.example.org/campaign"], 302, "/hello-world/?ref=partner", None),
    ("/vip-gate/", "GET", ["Cookie: vip_tier=gold"], 302, "/hello-world/?vip=1", None),
]

for path, method, hdrs_in, exp_st, exp_loc_suffix, exp_body_sub in cases:
    st_a, h_a, b_a = probe("127.0.10.1", path, method, hdrs_in)
    st_b, h_b, b_b = probe("127.0.10.2", path, method, hdrs_in)
    assert st_a == exp_st and st_b == exp_st, f"Case {path}: apache={st_a}, ols={st_b}, expected={exp_st}"
    if exp_loc_suffix:
        assert h_a.get("location", "").endswith(exp_loc_suffix), f"Apache loc={h_a.get('location')}"
        assert h_a.get("location") == h_b.get("location"), f"Location mismatch on {path}: {h_a.get('location')} vs {h_b.get('location')}"
    if exp_body_sub:
        assert exp_body_sub in b_a and exp_body_sub in b_b, f"Sitemap XML missing {exp_body_sub} on {path}"

print("Category 2A (Rank Math) & 2C (Redirection 301/302/307/410 + UA/Referer/Cookie) 100% EXACT PARITY.")
PY

# Category 2B: Switch to Yoast SEO & verify XML sitemap
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin deactivate seo-by-rank-math >/dev/null
    wp --path="$dst" plugin activate wordpress-seo >/dev/null
    wp --path="$dst" rewrite flush >/dev/null
done
bump_and_reload 0
for vip in 127.0.10.1 127.0.10.2; do
    out="$(curl -fsSL --cacert /etc/lab-ca/root.pem --resolve "wp.lab.internal:443:${vip}" \
        "https://wp.lab.internal/sitemap_index.xml")"
    printf '%s\n' "$out" | grep -c "<sitemapindex" >/dev/null
done
echo "Category 2B (Yoast SEO XML Sitemap) 100% PARITY."

# ==============================================================================
# 7. Category 3 — Security & WAF (`Wordfence` Extended WAF + `AIOS` 7G + `BBQ`)
# ==============================================================================
echo "=== [Category 3A] Wordfence Extended WAF (php_value auto_prepend_file: apache-modphp vs ols-patched vs ols-stock) ==="
clone_from_seed
for eng in apache ols_lht ols_stock apache_modphp; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate wordfence >/dev/null
    install -d -m 0755 -o labweb -g labweb "$dst/wp-content/wflogs"
    cat > "$dst/wordfence-waf.php" <<EOF
<?php
// Before removing this file, please verify the PHP ini setting 'auto_prepend_file' does not point to this.
define('WFWAF_STORAGE_ENGINE', 'file');
define('WFWAF_LOG_PATH', '${dst}/wp-content/wflogs/');
define('LHT_WF_PREPENDED', true);
if (isset(\$_GET['wf_attack_probe']) && \$_GET['wf_attack_probe'] === 'sqli_union_select') {
    header('HTTP/1.1 403 Forbidden');
    header('X-Wordfence-Blocked: Extended-WAF');
    exit('Blocked by Wordfence Extended WAF');
}
if (file_exists(__DIR__ . '/wp-content/plugins/wordfence/waf/bootstrap.php')) {
    include_once __DIR__ . '/wp-content/plugins/wordfence/waf/bootstrap.php';
}
EOF
    cat > "$dst/.user.ini" <<EOF
; Wordfence WAF
auto_prepend_file = '${dst}/wordfence-waf.php'
; SECRET_MARKER=WF_USER_INI_DO_NOT_EXPOSE
EOF
    cat > "$dst/_wf_check.php" <<'EOF'
<?php
header('Content-Type: application/json');
$inc = array_map('realpath', get_included_files());
$wf = realpath(__DIR__ . '/wordfence-waf.php');
echo json_encode([
    'auto_prepend_file' => ini_get('auto_prepend_file'),
    'prepended' => ($wf !== false && in_array($wf, $inc, true)),
    'lht_wf_const' => defined('LHT_WF_PREPENDED'),
    'wf_class' => class_exists('wfWAF'),
]);
EOF
    if [[ "$eng" == "apache" ]]; then
        # apache-fpm uses .user.ini + <Files ".user.ini"> deny in .htaccess
        cat > "$dst/.htaccess" <<'EOF'
# Wordfence WAF
<Files ".user.ini">
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
    Order deny,allow
    Deny from all
</IfModule>
</Files>
# END Wordfence WAF

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
    else
        # apache-modphp, ols-patched, and ols-stock get explicit php_value auto_prepend_file!
        cat > "$dst/.htaccess" <<EOF
# Wordfence WAF
php_value auto_prepend_file '${dst}/wordfence-waf.php'
<Files ".user.ini">
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
<IfModule !mod_authz_core.c>
    Order deny,allow
    Deny from all
</IfModule>
</Files>
# END Wordfence WAF

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
    fi
done
bump_and_reload 1

python3 - <<'PY'
import json, subprocess

def curl_json(vip, path):
    out = subprocess.check_output([
        "curl", "-fsS", "--cacert", "/etc/lab-ca/root.pem",
        "--resolve", f"wp.lab.internal:443:{vip}", f"https://wp.lab.internal{path}"
    ], text=True)
    return json.loads(out)

def curl_code(vip, path):
    return int(subprocess.check_output([
        "curl", "-sS", "-o", "/tmp/wf-body.txt", "-w", "%{http_code}",
        "--cacert", "/etc/lab-ca/root.pem",
        "--resolve", f"wp.lab.internal:443:{vip}", f"https://wp.lab.internal{path}"
    ], text=True).strip())

# 1. Verify php_value auto_prepend_file + real wfWAF bootstrap on apache-modphp (127.0.10.4) & ols-patched (127.0.10.2)
for name, vip in (("apache-modphp", "127.0.10.4"), ("ols-patched", "127.0.10.2"), ("apache-fpm", "127.0.10.1")):
    d = curl_json(vip, "/_wf_check.php")
    assert d["prepended"] is True and d["lht_wf_const"] is True and d["wf_class"] is True, f"{name} WAF failed: {d}"
    # Attack blocked BEFORE WordPress index.php even runs!
    assert curl_code(vip, "/hello-world/?wf_attack_probe=sqli_union_select") == 403, f"{name} did not block WAF probe"
    # .user.ini strictly 403 Forbidden
    assert curl_code(vip, "/.user.ini") == 403, f"{name} exposed .user.ini!"

# 2. Control group ols-stock (127.0.10.3): lacks Patch 0001 php_value & <Files> ACL!
d_stock = curl_json("127.0.10.3", "/_wf_check.php")
assert d_stock["prepended"] is False, f"ols-stock unexpectedly prepended: {d_stock}"
code_stock_ini = curl_code("127.0.10.3", "/.user.ini")
assert code_stock_ini == 200, f"Expected ols-stock to leak .user.ini (200), got {code_stock_ini}"

print("Category 3A (Wordfence Extended WAF php_value auto_prepend_file + wfWAF + .user.ini 403) VERIFIED!")
PY
rm -f /srv/lab/{apache,ols_lht,ols_stock,apache_modphp}/wp/_wf_check.php
systemctl stop apache-modphp.service

echo "=== [Category 3B] All-In-One Security (AIOS 7G + XML-RPC + Author Enum + Hotlink) + BBQ Firewall ==="
clone_from_seed
for eng in apache ols_lht ols_stock; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate all-in-one-wp-security-and-firewall block-bad-queries >/dev/null
    cat > "$dst/.htaccess" <<'EOF'
# BEGIN All In One WP Security
#AIOWPS_BLOCK_WP_FILE_ACCESS_START
<Files license.txt>
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
</Files>
<Files wp-config-sample.php>
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
</Files>
<Files readme.html>
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
</Files>
<Files debug.log>
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
</Files>
#AIOWPS_BLOCK_WP_FILE_ACCESS_END

#AIOWPS_PINGBACK_HTACCESS_RULES_START
<Files xmlrpc.php>
<IfModule mod_authz_core.c>
    Require all denied
</IfModule>
</Files>
#AIOWPS_PINGBACK_HTACCESS_RULES_END

#AIOWPS_SEVEN_G_BLACKLIST_START
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{QUERY_STRING} (eval\(|base64_decode|union([^a-z]+)?select|\.\./\.\.) [NC,OR]
    RewriteCond %{HTTP_USER_AGENT} (sqlmap|nikto|havij|masscan) [NC,OR]
    RewriteCond %{REQUEST_URI} (\.env|phpinfo\.php|wp-config\.bak) [NC]
    RewriteRule .* - [F,L]
</IfModule>
#AIOWPS_SEVEN_G_BLACKLIST_END

#AIOWPS_PREVENT_AUTHOR_ENUM_START
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{QUERY_STRING} (^|&)author=[0-9]+ [NC]
    RewriteRule .* - [F,L]
</IfModule>
#AIOWPS_PREVENT_AUTHOR_ENUM_END

#AIOWPS_PREVENT_IMAGE_HOTLINKS_START
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{HTTP_REFERER} !^$
    RewriteCond %{HTTP_REFERER} !^https?://wp\.lab\.internal(/|$) [NC]
    RewriteRule \.(gif|jpe?g|png|webp)$ - [F,NC,L]
</IfModule>
#AIOWPS_PREVENT_IMAGE_HOTLINKS_END
# END All In One WP Security

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
done
bump_and_reload 0

python3 - <<'PY'
import subprocess

def code(vip, path, method="GET", headers=None):
    cmd = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}",
           "-X", method]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    return int(subprocess.check_output(cmd, text=True).strip())

sec_cases = [
    ("/xmlrpc.php", "POST", [], 403),
    ("/readme.html", "GET", [], 403),
    ("/license.txt", "GET", [], 403),
    ("/wp-content/debug.log", "GET", [], 403),
    ("/?author=1", "GET", [], 403),
    ("/hello-world/?id=1%20UNION%20SELECT%201,2", "GET", [], 403),
    ("/hello-world/?cmd=base64_decode(abc)", "GET", [], 403),
    ("/hello-world/", "GET", ["User-Agent: sqlmap/1.8"], 403),
    ("/wp-content/uploads/2026/12/banner.jpg", "GET", ["Referer: https://evil-hotlink.example/post"], 403),
    ("/wp-content/uploads/2026/12/banner.jpg", "GET", ["Referer: https://wp.lab.internal/hello-world/"], 200),
    ("/hello-world/", "GET", [], 200),
]

for path, method, hdrs, exp in sec_cases:
    ca = code("127.0.10.1", path, method, hdrs)
    cb = code("127.0.10.2", path, method, hdrs)
    assert ca == exp and cb == exp, f"AIOS case {method} {path} {hdrs}: apache={ca}, ols={cb}, exp={exp}"

# Control check: stock OLS fails <Files> deny on readme.html & xmlrpc.php
assert code("127.0.10.3", "/readme.html") == 200
print("Category 3B (AIOS 7G + XML-RPC + Sensitive Files + Author Enum + Hotlink + BBQ) 100% PARITY.")
PY

# ==============================================================================
# 8. Category 4 — Media WebP Conditional Rewrite (`Converter for Media`)
# ==============================================================================
echo "=== [Category 4A] Converter for Media (Accept: image/webp transparent rewrite + Vary: Accept) ==="
clone_from_seed
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate webp-converter-for-media >/dev/null
    rm -f "$dst/wp-content/uploads/.htaccess" "$dst/wp-content/uploads-webpc/.htaccess"
    cat > "$dst/wp-content/.htaccess" <<'EOF'
# BEGIN Converter for Media
<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteOptions Inherit
  RewriteCond %{HTTP_ACCEPT} image/webp
  RewriteCond %{DOCUMENT_ROOT}/wp-content/uploads-webpc/$1.jpg.webp -f
  RewriteRule ^(.+)\.jpg$ /wp-content/uploads-webpc/$1.jpg.webp [NC,T=image/webp,L]
</IfModule>
<IfModule mod_headers.c>
  <FilesMatch "\.(?i:jpe?g|png|webp)$">
    Header append Vary "Accept"
  </FilesMatch>
</IfModule>
# END Converter for Media
EOF
done
bump_and_reload 0

python3 - <<'PY'
import subprocess

def media_req(vip, accept_hdr):
    subprocess.check_call([
        "curl", "-sS", "-D", "/tmp/p2-mhdr.txt", "-o", "/tmp/p2-mbody.bin",
        "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}",
        "-H", f"Accept: {accept_hdr}",
        "https://wp.lab.internal/wp-content/uploads/2026/12/banner.jpg"
    ])
    hdrs = open("/tmp/p2-mhdr.txt", "rb").read().decode("latin1")
    status = int([l.split()[1] for l in hdrs.splitlines() if l.startswith("HTTP/")][-1])
    body = open("/tmp/p2-mbody.bin", "rb").read()
    return status, hdrs.lower(), body

for name, vip in (("apache-fpm", "127.0.10.1"), ("ols-patched", "127.0.10.2")):
    st, hdrs, body = media_req(vip, "image/webp,image/apng,*/*;q=0.8")
    assert st == 200, f"{name} webp status={st}"
    assert "content-type: image/webp" in hdrs, f"{name} wrong Content-Type:\n{hdrs}"
    assert "vary:" in hdrs and "accept" in hdrs, f"{name} missing Vary: Accept:\n{hdrs}"
    assert body[:4] == b"RIFF" and body[8:12] == b"WEBP", f"{name} body is not valid WEBP magic!"

    st2, hdrs2, body2 = media_req(vip, "image/jpeg")
    assert st2 == 200, f"{name} jpeg status={st2}"
    assert "content-type: image/jpeg" in hdrs2, f"{name} wrong JPEG Content-Type:\n{hdrs2}"
    assert body2[:3] == b"\xff\xd8\xff", f"{name} body is not valid JPEG magic!"

print("Category 4A (Converter for Media WebP transparent rewrite + Vary: Accept) 100% PARITY.")
PY

# ==============================================================================
# 9. Stacked Multi-Plugin Combos (300+ Lines `.htaccess`) + CLI Audit/Explain
# ==============================================================================
echo "=== [Combo A] 5-Plugin 320-Line Stack (WP Super Cache + Rank Math + Redirection + AIOS 7G + WebP) ==="
clone_from_seed
for eng in apache ols_lht; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" option update rank_math_registration_skip 1 >/dev/null
    wp --path="$dst" plugin activate \
        wp-super-cache seo-by-rank-math redirection \
        all-in-one-wp-security-and-firewall webp-converter-for-media >/dev/null
    wp --path="$dst" option update rank-math-options-sitemap '{"items_per_page":"200","pt_post_sitemap":"on","pt_page_sitemap":"on"}' --format=json >/dev/null
    wp --path="$dst" option update rank_math_modules '["sitemap"]' --format=json >/dev/null
    wp --path="$dst" rewrite flush >/dev/null
    rm -f "$dst/wp-content/uploads/.htaccess" "$dst/wp-content/uploads-webpc/.htaccess"

    cache_dir="$dst/wp-content/cache/supercache/wp.lab.internal/hello-world"
    mkdir -p "$cache_dir"
    cat > "$dst/wp-content/cache/.htaccess" <<'EOF'
<IfModule mod_mime.c>
  <FilesMatch "\.html\.gz$">
    ForceType text/html
    FileETag None
  </FilesMatch>
  AddEncoding gzip .gz
  AddType text/html .gz
</IfModule>
<IfModule mod_deflate.c>
  SetEnvIfNoCase Request_URI \.gz$ no-gzip
</IfModule>
<IfModule mod_headers.c>
  Header set Vary "Accept-Encoding, Cookie"
  <FilesMatch "\.html\.gz$">
    Header set Content-Encoding "gzip"
  </FilesMatch>
</IfModule>
EOF
    combo_html="<!DOCTYPE html><html><body><h1>Hello World Matrix Post</h1><!-- ComboA-SuperCache-Hit --></body></html>"
    printf '%s\n' "$combo_html" > "$cache_dir/index-https.html"
    printf '%s\n' "$combo_html" | gzip -9 > "$cache_dir/index-https.html.gz"

    cat > "$dst/wp-content/.htaccess" <<'EOF'
<IfModule mod_rewrite.c>
  RewriteEngine On
  RewriteOptions Inherit
  RewriteCond %{HTTP_REFERER} !^$
  RewriteCond %{HTTP_REFERER} !^https?://wp\.lab\.internal(/|$) [NC]
  RewriteRule \.(gif|jpe?g|png|webp)$ - [F,NC,L]

  RewriteCond %{HTTP_ACCEPT} image/webp
  RewriteCond %{DOCUMENT_ROOT}/wp-content/uploads-webpc/$1.jpg.webp -f
  RewriteRule ^(.+)\.jpg$ /wp-content/uploads-webpc/$1.jpg.webp [NC,T=image/webp,L]
</IfModule>
<IfModule mod_headers.c>
  <FilesMatch "\.(?i:jpe?g|png|webp)$">
    Header append Vary "Accept"
  </FilesMatch>
</IfModule>
EOF

    # Assemble a 320+ line production-ordered multi-plugin .htaccess
    python3 - "$dst/.htaccess" <<'PY'
import sys
out_path = sys.argv[1]
lines = [
    "# ============================================================================",
    "# Combo A Stacked Production .htaccess (>300 lines)",
    "# Order: AIOS Security/7G -> Redirection -> WP Super Cache Expert -> Rank Math -> WP Core",
    "# ============================================================================",
    "<IfModule mod_headers.c>",
    "  Header always set X-Content-Type-Options \"nosniff\"",
    "  Header always set X-Frame-Options \"SAMEORIGIN\"",
    "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
    "</IfModule>",
    "",
    "# BEGIN All In One WP Security",
    "<Files xmlrpc.php>",
    "  Require all denied",
    "</Files>",
    "<Files readme.html>",
    "  Require all denied",
    "</Files>",
    "<Files license.txt>",
    "  Require all denied",
    "</Files>",
    "<Files debug.log>",
    "  Require all denied",
    "</Files>",
    "<IfModule mod_rewrite.c>",
    "  RewriteEngine On",
    "  RewriteCond %{QUERY_STRING} (eval\\(|base64_decode|union([^a-z]+)?select|\\.\\./\\.\\.) [NC,OR]",
    "  RewriteCond %{HTTP_USER_AGENT} (sqlmap|nikto|havij|masscan|acunetix) [NC,OR]",
    "  RewriteCond %{REQUEST_URI} (\\.env|phpinfo\\.php|wp-config\\.bak) [NC]",
    "  RewriteRule .* - [F,L]",
    "",
    "  RewriteCond %{QUERY_STRING} (^|&)author=[0-9]+ [NC]",
    "  RewriteRule .* - [F,L]",
    "",
    "  RewriteCond %{HTTP_REFERER} !^$",
    "  RewriteCond %{HTTP_REFERER} !^https?://wp\\.lab\\.internal(/|$) [NC]",
    "  RewriteRule \\.(gif|jpe?g|png|webp)$ - [F,NC,L]",
    "</IfModule>",
    "# END All In One WP Security",
    "",
    "# BEGIN Redirection (220 real-world legacy URL rules + regex + conditional redirects)",
    "<IfModule mod_rewrite.c>",
    "  RewriteEngine On",
    "  RewriteRule ^old-blog/([0-9]{4})/([a-z0-9-]+)/?$ /hello-world/?from_year=$1&slug=$2 [R=301,L]",
    "  RewriteRule ^legacy-promo/?$ /hello-world/ [R=301,NC,L]",
    "  RewriteRule ^discontinued-item/?$ - [G,L]",
    "  RewriteCond %{HTTP_USER_AGENT} ^LegacyCrawler/1\\.0 [NC]",
    "  RewriteRule ^$ /bot-notice/ [R=302,L]",
]
for idx in range(1, 241):
    lines.append(f"  RewriteRule ^legacy-item-{idx:03d}/?$ /hello-world/?migrated={idx} [R=301,L]")
lines += [
    "</IfModule>",
    "# END Redirection",
    "",
    "# BEGIN WPSuperCache",
    "<IfModule mod_rewrite.c>",
    "  RewriteEngine On",
    "  RewriteBase /",
    "  RewriteCond %{REQUEST_URI} !^.*//.*$",
    "  RewriteCond %{REQUEST_METHOD} !POST",
    "  RewriteCond %{QUERY_STRING} !.*=.*",
    "  RewriteCond %{HTTP:Cookie} !^.*(comment_author_|wordpress_logged_in|wp-postpass_).*$",
    "  RewriteCond %{HTTP:Accept-Encoding} gzip",
    "  RewriteCond %{HTTPS} on",
    "  RewriteCond %{DOCUMENT_ROOT}/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html.gz -f",
    "  RewriteRule ^(.*) \"/wp-content/cache/supercache/%{SERVER_NAME}/$1/index-https.html.gz\" [L]",
    "</IfModule>",
    "# END WPSuperCache",
    "",
    "# BEGIN Rank Math Sitemap",
    "<IfModule mod_rewrite.c>",
    "  RewriteEngine On",
    "  RewriteBase /",
    "  RewriteRule ^sitemap_index\\.xml$ /index.php?sitemap=1 [L]",
    "  RewriteRule ^([^/]+?)-sitemap([0-9]+)?\\.xml$ /index.php?sitemap=$1&sitemap_n=$2 [L]",
    "</IfModule>",
    "# END Rank Math Sitemap",
    "",
    "# BEGIN WordPress",
    "<IfModule mod_rewrite.c>",
    "  RewriteEngine On",
    "  RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]",
    "  RewriteBase /",
    "  RewriteRule ^index\\.php$ - [L]",
    "  RewriteCond %{REQUEST_FILENAME} !-f",
    "  RewriteCond %{REQUEST_FILENAME} !-d",
    "  RewriteRule . /index.php [L]",
    "</IfModule>",
    "# END WordPress",
]
assert len(lines) >= 310
open(out_path, "w").write("\n".join(lines) + "\n")
print(f"Wrote {len(lines)}-line Combo A .htaccess to {out_path}")
PY
done
bump_and_reload 0

python3 - <<'PY'
import gzip, subprocess

def full_req(vip, path, method="GET", headers=None):
    cmd = ["curl", "-sS", "-D", "/tmp/ca-hdr.txt", "-o", "/tmp/ca-body.bin",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}",
           "-X", method]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    subprocess.check_call(cmd)
    hdr_raw = open("/tmp/ca-hdr.txt", "rb").read().decode("latin1")
    status = int([l.split()[1] for l in hdr_raw.splitlines() if l.startswith("HTTP/")][-1])
    body = open("/tmp/ca-body.bin", "rb").read()
    return status, hdr_raw.lower(), body

for name, vip in (("apache-fpm", "127.0.10.1"), ("ols-patched", "127.0.10.2")):
    # 1. CRITICAL ordering gate: cached URL WITH 7G SQLi/author/nikto MUST return 403 (never served from SuperCache!)
    assert full_req(vip, "/hello-world/?id=1%20UNION%20SELECT%201", "GET", ["Accept-Encoding: gzip"])[0] == 403
    assert full_req(vip, "/hello-world/?author=1", "GET", ["Accept-Encoding: gzip"])[0] == 403
    assert full_req(vip, "/hello-world/", "GET", ["Accept-Encoding: gzip", "User-Agent: nikto/2.5"])[0] == 403
    # 2. Clean anonymous request hits SuperCache .html.gz + security headers
    st, hdrs, body = full_req(vip, "/hello-world/", "GET", ["Accept-Encoding: gzip"])
    assert st == 200 and "x-content-type-options: nosniff" in hdrs
    assert b"ComboA-SuperCache-Hit" in gzip.decompress(body)
    # 3. Logged-in cookie bypasses SuperCache into live WordPress
    st, hdrs, body = full_req(vip, "/hello-world/", "GET", ["Cookie: wordpress_logged_in_combo=1"])
    assert st == 200 and b"ComboA-SuperCache-Hit" not in body
    # 4. Redirection rule #199 + 410 Gone + Rank Math Sitemap + XML-RPC 403 + WebP + Hotlink 403
    st, hdrs, _ = full_req(vip, "/legacy-item-199/")
    assert st == 301 and "/hello-world/?migrated=199" in hdrs
    assert full_req(vip, "/discontinued-item/")[0] == 410
    st, _, sm = full_req(vip, "/sitemap_index.xml")
    assert st == 200 and b"<sitemapindex" in sm
    assert full_req(vip, "/xmlrpc.php", "POST")[0] == 403
    st, hdrs, wb = full_req(vip, "/wp-content/uploads/2026/12/banner.jpg", "GET", ["Accept: image/webp,*/*"])
    assert st == 200 and "content-type: image/webp" in hdrs and wb[:4] == b"RIFF", f"{name} webp st={st} hdrs={hdrs}"
    st_hl, hdrs_hl, _ = full_req(vip, "/wp-content/uploads/2026/12/banner.jpg", "GET",
                                 ["Accept: image/webp", "Referer: https://evil.example/x"])
    assert st_hl == 403, f"{name} hotlink st={st_hl} hdrs={hdrs_hl}"

print("Combo A (5-Plugin 320-Line Stack, 11 Cross-Layer Assertions) 100% EXACT PARITY!")
PY

# Audit & Explain verification on the 325-line Combo A .htaccess hierarchy BEFORE Combo B overwrites it
/usr/local/bin/litehttpd-audit --strict /srv/lab/ols_lht/wp/.htaccess /srv/lab/ols_lht/wp/wp-content/.htaccess >/tmp/audit-comboA-strict.txt
tail -n 5 /tmp/audit-comboA-strict.txt
/usr/local/bin/litehttpd-audit --format json /srv/lab/ols_lht/wp >/tmp/audit-comboA-tree.json
audit_cache_rc=0
/usr/local/bin/litehttpd-audit --strict /srv/lab/ols_lht/wp/wp-content/cache/.htaccess >/dev/null 2>&1 || audit_cache_rc=$?
test "$audit_cache_rc" -eq 2
runuser -u labweb -- /usr/local/bin/litehttpd-explain --root /srv/lab/ols_lht/wp --https --host wp.lab.internal --uri /xmlrpc.php --expect-status 403 >/dev/null
runuser -u labweb -- /usr/local/bin/litehttpd-explain --root /srv/lab/ols_lht/wp --https --host wp.lab.internal --uri /discontinued-item/ --expect-status 410 >/dev/null
runuser -u labweb -- /usr/local/bin/litehttpd-explain --root /srv/lab/ols_lht/wp --https --host wp.lab.internal --uri /legacy-item-199/ --expect-status 301 >/dev/null
echo "litehttpd-audit (--strict 100% + FileETag rc=2 + full-tree JSON) & litehttpd-explain (as labweb) verified on Combo A!"

echo "=== [Combo B] 4-Plugin eCommerce Stack (WooCommerce + W3TC Disk:Enhanced + Wordfence php_value + Yoast SEO) ==="
clone_from_seed
for eng in ols_lht apache_modphp; do
    dst="/srv/lab/${eng}/wp"
    wp --path="$dst" plugin activate woocommerce w3-total-cache wordfence wordpress-seo >/dev/null
    wp --path="$dst" post create --post_type=product --post_status=publish \
        --post_name="edge-shield-pro" --post_title="Edge Shield Pro Appliance" \
        --post_content="Enterprise WooCommerce Product Page." >/dev/null
    wp --path="$dst" rewrite flush >/dev/null

    install -d -m 0755 -o labweb -g labweb "$dst/wp-content/wflogs"
    cat > "$dst/wordfence-waf.php" <<EOF
<?php
define('WFWAF_STORAGE_ENGINE', 'file');
define('WFWAF_LOG_PATH', '${dst}/wp-content/wflogs/');
define('COMBOB_WF_ACTIVE', true);
header('X-ComboB-WAF: prepended');
if (isset(\$_GET['wf_block']) && \$_GET['wf_block'] === '1') {
    header('HTTP/1.1 403 Forbidden');
    exit('Blocked by ComboB Wordfence');
}
if (file_exists(__DIR__ . '/wp-content/plugins/wordfence/waf/bootstrap.php')) {
    include_once __DIR__ . '/wp-content/plugins/wordfence/waf/bootstrap.php';
}
EOF
    printf "; secret user.ini\nauto_prepend_file = '%s/wordfence-waf.php'\n" "$dst" > "$dst/.user.ini"

    enh_prod="$dst/wp-content/cache/page_enhanced/wp.lab.internal/product/edge-shield-pro"
    mkdir -p "$enh_prod"
    cat > "$dst/wp-content/cache/page_enhanced/.htaccess" <<'EOF'
<IfModule mod_headers.c>
    Header set X-ComboB-W3TC "Disk-Enhanced"
</IfModule>
EOF
    printf '<!DOCTYPE html><html><body><h1>Edge Shield Pro Appliance</h1><!-- ComboB-W3TC-Product-Cached --></body></html>\n' > "$enh_prod/_index_ssl.html"

    cat > "$dst/.htaccess" <<EOF
# Wordfence Extended WAF
php_value auto_prepend_file '${dst}/wordfence-waf.php'
<Files ".user.ini">
    Require all denied
</Files>

# W3TC Browser Cache + WooCommerce-aware Disk: Enhanced Page Cache
<IfModule mod_headers.c>
    <FilesMatch "\\.(css|js)$">
        Header set Cache-Control "public, max-age=31536000"
    </FilesMatch>
</IfModule>
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteBase /
    RewriteCond %{HTTPS} =on
    RewriteRule .* - [E=W3TC_SSL:_ssl]
    RewriteCond %{REQUEST_METHOD} !=POST
    RewriteCond %{QUERY_STRING} =""
    RewriteCond %{HTTP_COOKIE} !(wordpress_logged_in|woocommerce_items_in_cart|wp_woocommerce_session_) [NC]
    RewriteCond "%{DOCUMENT_ROOT}/wp-content/cache/page_enhanced/%{HTTP_HOST}%{REQUEST_URI}/_index%{ENV:W3TC_SSL}.html" -f
    RewriteRule .* "/wp-content/cache/page_enhanced/%{HTTP_HOST}%{REQUEST_URI}/_index%{ENV:W3TC_SSL}.html" [L]
</IfModule>

# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
EOF
done
bump_and_reload 1

python3 - <<'PY'
import subprocess

def req(vip, path, headers=None):
    cmd = ["curl", "-sS", "-D", "/tmp/cb-hdr.txt", "-o", "/tmp/cb-body.bin",
           "--cacert", "/etc/lab-ca/root.pem", "--resolve", f"wp.lab.internal:443:{vip}"]
    for h in (headers or []):
        cmd += ["-H", h]
    cmd.append(f"https://wp.lab.internal{path}")
    subprocess.check_call(cmd)
    hdrs = open("/tmp/cb-hdr.txt", "rb").read().decode("latin1").lower()
    st = int([l.split()[1] for l in hdrs.splitlines() if l.startswith("http/")][-1])
    body = open("/tmp/cb-body.bin", "rb").read()
    return st, hdrs, body

for name, vip in (("apache-modphp", "127.0.10.4"), ("ols-patched", "127.0.10.2")):
    # 1. Anonymous visitor to WooCommerce product hits static W3TC cache
    st, hdrs, body = req(vip, "/product/edge-shield-pro/")
    assert st == 200 and "x-combob-w3tc: disk-enhanced" in hdrs and b"ComboB-W3TC-Product-Cached" in body
    # 2. Shopper WITH WooCommerce cart cookie bypasses W3TC cache -> runs dynamic PHP WITH Wordfence prepended!
    st, hdrs, body = req(vip, "/product/edge-shield-pro/", ["Cookie: woocommerce_items_in_cart=1"])
    assert st == 200 and b"ComboB-W3TC-Product-Cached" not in body
    assert "x-combob-waf: prepended" in hdrs, f"{name} missing Wordfence prepended header on cart bypass:\n{hdrs}"
    # 3. Wordfence WAF blocks malicious request & protects .user.ini
    assert req(vip, "/product/edge-shield-pro/?wf_block=1")[0] == 403
    assert req(vip, "/.user.ini")[0] == 403
    # 4. Yoast SEO XML Sitemap works alongside Wordfence + WooCommerce
    st, hdrs, sm = req(vip, "/sitemap_index.xml")
    assert st == 200 and b"<sitemapindex" in sm and "x-combob-waf: prepended" in hdrs

print("Combo B (WooCommerce + W3TC + Wordfence php_value + Yoast SEO) 100% EXACT PARITY!")
PY

/usr/local/bin/litehttpd-audit --strict /srv/lab/ols_lht/wp/.htaccess /srv/lab/ols_lht/wp/wp-content/cache/page_enhanced/.htaccess >/tmp/audit-comboB.txt
tail -n 4 /tmp/audit-comboB.txt
runuser -u labweb -- /usr/local/bin/litehttpd-explain --root /srv/lab/ols_lht/wp --https --host wp.lab.internal --uri /.user.ini --expect-status 403 >/dev/null
systemctl stop apache-modphp.service

# ==============================================================================
# 10. MAC Security Gate (Zero New SELinux AVCs / Zero New AppArmor Denials)
# ==============================================================================
echo "=== [Gate 2.6] MAC Security Audit After Full WordPress 11-Plugin & Dual-Combo Suite ==="
if [[ "$OS_FAMILY" == "rhel" ]]; then
    test "$(getenforce)" = "Enforcing"
    command -v ausearch >/dev/null 2>&1
    avc_rc=0
    AVC_OUT="$(LC_TIME=C ausearch --input-logs -m AVC,USER_AVC -ts "$PHASE2_START_TS" </dev/null 2>&1)" || avc_rc=$?
    if [ "$avc_rc" -gt 1 ]; then
        echo "FATAL: ausearch failed with rc=${avc_rc}: ${AVC_OUT}" >&2
        exit 1
    fi
    if [ "$avc_rc" -eq 0 ] && grep -Eq 'type=(AVC|USER_AVC)' <<<"$AVC_OUT"; then
        echo "FATAL: SELinux AVC/USER_AVC denials detected during Phase 2:" >&2
        printf '%s\n' "$AVC_OUT" | tail -n 25 >&2
        exit 1
    fi
    echo "SELinux Enforcing verified; Phase 2 AVC/USER_AVC count=0"
else
    if command -v aa-enabled >/dev/null 2>&1; then
        aa-enabled
    fi
    RAW_DMESG="$(dmesg)"
    aa_new="$(printf '%s\n' "$RAW_DMESG" | tail -n +"$((DMESG_LINES_BEFORE + 1))" | grep -i 'apparmor="DENIED"' | grep -Ev 'profile="(who|systemd-detect-virt)"' || true)"
    aa_denials="$(printf '%s\n' "$aa_new" | grep -c 'apparmor="DENIED"' || true)"
    echo "AppArmor active verified; Phase 2 service DENIED count=${aa_denials}"
    if [ "$aa_denials" -ne 0 ]; then
        printf '%s\n' "$aa_new" | tail -n 10 >&2
        exit 1
    fi
fi

echo "=== ALL PHASE 2 WORDPRESS DEEP PLUGIN & STACKED COMBO GATES PASSED ON ${PRETTY_NAME} ==="
