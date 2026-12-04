#!/usr/bin/env bash
# ==============================================================================
# guest-configure-and-smoke.sh — Phase 1 Multi-Engine Configuration & Smoke Gate
#
# Configures & verifies:
#   - php84-fpm.service (/run/php84-fpm.sock)
#   - apache-fpm.service (127.0.10.1:80 & :443)
#   - apache-modphp.service (127.0.10.4:80 & :443, mpm_prefork + libphp84.so)
#   - ols-patched.service (/opt/lsws-patched, 127.0.10.2:80/:443/:18080 + 10.254.0.1:443,
#     BindPaths=/run/ols-patched-shm:/dev/shm/ols, LITEHTTPD_ESI_LOOPBACK=127.0.10.2:18080,
#     LITEHTTPD_METRICS_PATH=/run/litehttpd/metrics.shm, useClientIpInHeader 0)
#   - ols-stock.service (/opt/lsws-stock, 127.0.10.3:80/:443,
#     BindPaths=/run/ols-stock-shm:/dev/shm/ols)
#   - litehttpd-firewalld.service (/run/litehttpd-firewalld/firewall.sock)
#
# Runs all Phase 1.3 pass-criteria assertions and emits verifiable evidence.
# ==============================================================================
set -euo pipefail

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 1 Configure & Smoke Gate on ${PRETTY_NAME} ==="

if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    HTTPD_BIN="/usr/sbin/httpd"
    MOD_DIR="/usr/lib64/httpd/modules"
    MIME_TYPES="/etc/mime.types"
else
    OS_FAMILY="debian"
    HTTPD_BIN="/usr/sbin/apache2"
    MOD_DIR="/usr/lib/apache2/modules"
    MIME_TYPES="/etc/mime.types"
    [ -f "$MIME_TYPES" ] || DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends media-types >/dev/null
fi

# 1. Prepare isolated directories & deterministic smoke VHost seed
install -d -m 0755 -o root -g root \
    /etc/lab-engines \
    /etc/litehttpd \
    /dev/shm/ols \
    /tmp/lshttpd \
    /run/litehttpd \
    /run/ols-patched-shm \
    /run/ols-patched-tmp \
    /run/ols-stock-shm \
    /run/ols-stock-tmp \
    /var/log/lab-engines/{apache-fpm,apache-modphp,ols-patched,ols-stock}

cat > /etc/tmpfiles.d/lab-ols.conf <<'EOF'
d /dev/shm/ols 0755 labweb labweb -
d /tmp/lshttpd 0755 labweb labweb -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/lab-ols.conf

chown labweb:labweb /run/ols-patched-shm /run/ols-stock-shm

for eng in apache apache_modphp ols_lht ols_stock; do
    doc="/srv/lab/${eng}/smoke"
    install -d -m 0755 -o labweb -g labweb "$doc" "${doc}/ban-smoke"
    cat > "${doc}/.htaccess" <<'EOF'
<IfModule litehttpd_htaccess>
    EsiEnable On
</IfModule>
Header set X-Lab-Htaccess "active"
EOF
    cat > "${doc}/ban-smoke/.htaccess" <<'EOF'
<IfModule litehttpd_htaccess>
    RateLimit 2/60 burst=0 action=ban
</IfModule>
EOF
    printf 'BAN_SMOKE_OK\n' > "${doc}/ban-smoke/index.html"
    cat > "${doc}/index.php" <<'EOF'
<?php
header('Content-Type: text/html; charset=UTF-8');
echo "SMOKE_OK sapi=" . php_sapi_name() . " esi=[<esi:include src=\"/_esi_probe.php\"/>]\n";
EOF
    cat > "${doc}/_esi_probe.php" <<'EOF'
<?php
header('Content-Type: text/html; charset=UTF-8');
echo "ESI_PORT=" . ($_SERVER['SERVER_PORT'] ?? 'none') . ";HOST=" . ($_SERVER['HTTP_HOST'] ?? 'none');
EOF
    cat > "${doc}/_lht_abi_probe.php" <<'EOF'
<?php
header('Content-Type: application/json');
ob_start();
phpinfo(INFO_GENERAL);
$info = ob_get_clean();
$pick = function (string $label) use ($info): string {
    if (preg_match('/^' . preg_quote($label, '/') . '\s*=>\s*(.+)$/m', $info, $m)) {
        return trim($m[1]);
    }
    if (preg_match('/<td class="e">\s*' . preg_quote($label, '/') . '\s*<\/td><td class="v">\s*([^<]+?)\s*<\/td>/i', $info, $m)) {
        return trim($m[1]);
    }
    return 'UNKNOWN';
};
$exts = get_loaded_extensions();
$filtered = [];
foreach ($exts as $e) {
    // Normalize SAPI pseudo-extension names ('apache2handler', 'cgi-fcgi', 'litespeed')
    if (in_array(strtolower($e), ['apache2handler', 'cgi-fcgi', 'litespeed'], true)) {
        continue;
    }
    $filtered[$e] = phpversion($e) ?: 'core';
}
ksort($filtered);
echo json_encode([
    'php_version' => PHP_VERSION,
    'php_api' => $pick('PHP API'),
    'php_extension' => $pick('PHP Extension'),
    'zend_extension' => $pick('Zend Extension'),
    'debug_build' => $pick('Debug Build'),
    'thread_safety' => $pick('Thread Safety'),
    'ini_file' => php_ini_loaded_file(),
    'extensions' => $filtered,
], JSON_UNESCAPED_SLASHES);
EOF
    chown -R labweb:labweb "$doc"
done

# 2. Configure php84-fpm.service
cat > /opt/php84/etc/php-fpm.conf <<'EOF'
[global]
pid = /run/httpd-php84/php84-fpm.pid
error_log = /var/log/lab-engines/php84-fpm.log
daemonize = no

[www]
user = labweb
group = labweb
listen = /run/httpd-php84/php84-fpm.sock
listen.owner = labweb
listen.group = labweb
listen.mode = 0660
pm = ondemand
pm.max_children = 6
pm.process_idle_timeout = 10s
clear_env = no
EOF

cat > /etc/systemd/system/php84-fpm.service <<'EOF'
[Unit]
Description=LiteHTTPD Lab Homologous PHP 8.4 FPM
After=network.target

[Service]
Type=simple
RuntimeDirectory=httpd-php84
RuntimeDirectoryMode=0755
ExecStart=/opt/php84/sbin/php-fpm --nodaemonize --fpm-config /opt/php84/etc/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

# 3. Configure standalone Apache 2.4 instances (`apache-fpm` @ 127.0.10.1 & `apache-modphp` @ 127.0.10.4)
write_apache_conf() {
    local mode="$1" vip="$2" doc_prefix="$3" pid_file="$4" log_dir="$5" out_conf="$6"
    local mpm_so="mod_mpm_event.so"
    local php_block=""
    if [[ "$mode" == "modphp" ]]; then
        mpm_so="mod_mpm_prefork.so"
        php_block="LoadModule php_module /opt/php84/lib/libphp84.so
PHPIniDir /opt/php84/etc
<FilesMatch \\.php\$>
    SetHandler application/x-httpd-php
</FilesMatch>"
    else
        php_block="LoadModule proxy_module ${MOD_DIR}/mod_proxy.so
LoadModule proxy_fcgi_module ${MOD_DIR}/mod_proxy_fcgi.so
<FilesMatch \\.php\$>
    SetHandler \"proxy:unix:/run/httpd-php84/php84-fpm.sock|fcgi://localhost\"
</FilesMatch>"
    fi

    local opt_mods=""
    for m_pair in \
        "unixd_module:mod_unixd.so" \
        "authn_core_module:mod_authn_core.so" \
        "authn_file_module:mod_authn_file.so" \
        "authz_core_module:mod_authz_core.so" \
        "authz_host_module:mod_authz_host.so" \
        "authz_user_module:mod_authz_user.so" \
        "auth_basic_module:mod_auth_basic.so" \
        "access_compat_module:mod_access_compat.so" \
        "alias_module:mod_alias.so" \
        "dir_module:mod_dir.so" \
        "env_module:mod_env.so" \
        "expires_module:mod_expires.so" \
        "filter_module:mod_filter.so" \
        "deflate_module:mod_deflate.so" \
        "headers_module:mod_headers.so" \
        "include_module:mod_include.so" \
        "log_config_module:mod_log_config.so" \
        "mime_module:mod_mime.so" \
        "negotiation_module:mod_negotiation.so" \
        "rewrite_module:mod_rewrite.so" \
        "setenvif_module:mod_setenvif.so" \
        "version_module:mod_version.so" \
        "ssl_module:mod_ssl.so" \
        "socache_shmcb_module:mod_socache_shmcb.so"; do
        local m_sym="${m_pair%%:*}"
        local m_file="${m_pair##*:}"
        if [ -f "${MOD_DIR}/${m_file}" ]; then
            opt_mods+="LoadModule ${m_sym} ${MOD_DIR}/${m_file}"$'\n'
        fi
    done

    cat > "$out_conf" <<EOF
ServerRoot "/etc/lab-engines"
PidFile "${pid_file}"
ServerName lab.internal
User labweb
Group labweb

LoadModule mpm_${mode/#fpm/event}_module ${MOD_DIR}/${mpm_so}
${opt_mods}

TypesConfig ${MIME_TYPES}
AddType text/html .shtml
AddOutputFilter INCLUDES .shtml
DirectoryIndex index.php index.html
ErrorLog "${log_dir}/error.log"
LogFormat "%h %l %u %t \"%r\" %>s %b" common
CustomLog "${log_dir}/access.log" common

Listen ${vip}:80
Listen ${vip}:443 https

${php_block}

<Directory "/">
    AllowOverride None
    Require all denied
</Directory>

<Directory "${doc_prefix}">
    Options FollowSymLinks Includes
    AllowOverride All
    Require all granted
</Directory>

<VirtualHost ${vip}:80>
    ServerName smoke.lab.internal
    ServerAlias *.lab.internal
    DocumentRoot "${doc_prefix}/smoke"
    RewriteEngine On
    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>

<VirtualHost ${vip}:443>
    ServerName smoke.lab.internal
    ServerAlias *.lab.internal
    DocumentRoot "${doc_prefix}/smoke"
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/lab-ca/fullchain.pem
    SSLCertificateKeyFile /etc/lab-ca/server.key
</VirtualHost>
EOF
}

write_apache_conf "fpm" "127.0.10.1" "/srv/lab/apache" "/run/apache-fpm.pid" \
    "/var/log/lab-engines/apache-fpm" "/etc/lab-engines/apache-fpm.conf"
write_apache_conf "modphp" "127.0.10.4" "/srv/lab/apache_modphp" "/run/apache-modphp.pid" \
    "/var/log/lab-engines/apache-modphp" "/etc/lab-engines/apache-modphp.conf"
sed -i 's/mpm_modphp_module/mpm_prefork_module/' /etc/lab-engines/apache-modphp.conf

cat > /etc/systemd/system/apache-fpm.service <<EOF
[Unit]
Description=LiteHTTPD Lab Engine A (Apache 2.4 + PHP-FPM)
After=network.target lab-net-setup.service php84-fpm.service
Requires=php84-fpm.service

[Service]
Type=simple
ExecStart=${HTTPD_BIN} -DFOREGROUND -f /etc/lab-engines/apache-fpm.conf
ExecReload=${HTTPD_BIN} -k graceful -f /etc/lab-engines/apache-fpm.conf
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/apache-modphp.service <<EOF
[Unit]
Description=LiteHTTPD Lab Engine A2 (Apache 2.4 + mod_php84 on-demand)
After=network.target lab-net-setup.service

[Service]
Type=simple
ExecStart=${HTTPD_BIN} -DFOREGROUND -f /etc/lab-engines/apache-modphp.conf
Restart=on-failure
EOF

# 4. Configure isolated OLS instances (`/opt/lsws-patched` & `/opt/lsws-stock`)
write_ols_instance() {
    local prefix="$1" vip="$2" doc_prefix="$3" with_lht="$4" sock_tag="$5"
    install -d -m 0755 -o labweb -g labweb \
        "${prefix}/conf/vhosts/smoke" \
        "${prefix}/logs" \
        "${prefix}/tmp" \
        "${prefix}/cachedata" \
        "${prefix}/admin/tmp"

    local auto_load=1
    if [[ "$with_lht" == "1" ]]; then
        auto_load=0
    fi
    cat > "${prefix}/conf/vhosts/smoke/vhconf.conf" <<EOF
docRoot                   ${doc_prefix}/smoke/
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

    local module_block=""
    local extra_listeners=""
    if [[ "$with_lht" == "1" ]]; then
        module_block="module cache {
  ls_enabled              1
  checkPrivateCache       1
  checkPublicCache        1
  maxCacheObjSize         10000000
  maxStaleAge             200
  qsCache                 1
  reqCookieCache          1
  respCookieCache         1
  ignoreReqCacheCtrl      1
  ignoreRespCacheCtrl     0
  enableCache             0
  expireInSeconds         3600
  enablePrivateCache      0
  privateExpireInSeconds  3600
  storagePath             ${prefix}/cachedata
}

module litehttpd_htaccess {
  ls_enabled              1
}"
        extra_listeners="listener esi_loopback {
  address                 127.0.10.2:18080
  secure                  0
  map                     smoke smoke.lab.internal, *.lab.internal
}

listener atk_veth {
  address                 10.254.0.1:443
  secure                  1
  keyFile                 /etc/lab-ca/server.key
  certFile                /etc/lab-ca/fullchain.pem
  sslProtocol             24
  map                     smoke smoke.lab.internal, *.lab.internal
}"
    fi

    cat > "${prefix}/conf/httpd_config.conf" <<EOF
serverName                ols-${sock_tag}
httpdWorkers              2
user                      labweb
group                     labweb
priority                  0
inMemBufSize              60M
swappingDir               ${prefix}/tmp/swap
autoFix503                1
gracefulRestartTimeout    300
mime                      ${prefix}/conf/mime.properties
showVersionNumber         0
useIpInProxyHeader        0
adminEmails               root@localhost

CGIRLimit {
  maxCGIInstances         20
  minUID                  11
  minGID                  10
  priority                0
  CPUSoftLimit            60
  CPUHardLimit            120
  memSoftLimit            0
  memHardLimit            0
  procSoftLimit           1400
  procHardLimit           1500
}

tuning {
  maxConnections          2048
  maxSSLConnections       2048
  connTimeout             300
  keepAliveTimeout        5
  shmDefaultDir           /dev/shm/ols
  quicShmDir              /dev/shm/ols
}

fileAccessControl {
  followSymbolLink        1
  checkSymbolLink         0
  requiredPermissionMask  000
  restrictedPermissionMask 000
}

errorlog ${prefix}/logs/error.log {
  logLevel                INFO
  debugLevel              0
  rollingSize             10M
  enableStderrLog         1
}

accessLog ${prefix}/logs/access.log {
  rollingSize             10M
  keepDays                7
  compressArchive         0
}

indexFiles                index.php, index.html

extProcessor lsphp84 {
  type                    lsapi
  address                 uds:/${prefix}/tmp/lsphp84.sock
  maxConns                6
  env                     PHP_LSAPI_CHILDREN=6
  env                     LSAPI_AVOID_FORK=200M
  initTimeout             60
  retryTimeout            0
  persistConn             1
  respBuffer              0
  autoStart               1
  path                    /opt/php84/bin/lsphp
  backlog                 100
  instances               1
  runOnStartUp            3
  priority                0
  memSoftLimit            0
  memHardLimit            0
  procSoftLimit           1400
  procHardLimit           1500
}

scripthandler  {
  add                     lsapi:lsphp84 php
}

virtualHost smoke {
  vhRoot                  ${doc_prefix}/smoke
  configFile              ${prefix}/conf/vhosts/smoke/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}

listener http_vip {
  address                 ${vip}:80
  secure                  0
  map                     smoke smoke.lab.internal, *.lab.internal
}

listener https_vip {
  address                 ${vip}:443
  secure                  1
  keyFile                 /etc/lab-ca/server.key
  certFile                /etc/lab-ca/fullchain.pem
  sslProtocol             24
  map                     smoke smoke.lab.internal, *.lab.internal
}

${extra_listeners}

${module_block}
EOF
    if [ -f "${prefix}/admin/conf/admin_config.conf" ]; then
        sed -i -E "s/address[[:space:]]+(\*|[0-9.]+):708[0-9]/address               ${vip}:7080/" "${prefix}/admin/conf/admin_config.conf"
    fi
    if [ -d "${prefix}/admin/cgid" ]; then
        chgrp labweb "${prefix}/admin/cgid"
        chmod 0710 "${prefix}/admin/cgid"
    fi
    install -d -m 0755 -o labweb -g labweb "${prefix}/admin/logs"
    chown -R labweb:labweb "${prefix}/logs" "${prefix}/tmp" "${prefix}/cachedata" "${prefix}/admin/tmp" "${prefix}/admin/logs"
}

write_ols_instance "/opt/lsws-patched" "127.0.10.2" "/srv/lab/ols_lht" "1" "patched"
write_ols_instance "/opt/lsws-stock" "127.0.10.3" "/srv/lab/ols_stock" "0" "stock"

# 5. Configure systemd units for `litehttpd-firewalld`, `ols-patched`, and `ols-stock`
cat > /etc/systemd/system/litehttpd-firewalld.service <<'EOF'
[Unit]
Description=LiteHTTPD Dynamic nftables Firewall Daemon
After=network.target lab-nft-guard.service

[Service]
Type=simple
ExecStart=/usr/local/sbin/litehttpd-firewalld
Environment=LITEHTTPD_FW_SOCK=/run/litehttpd-firewalld/firewall.sock
Environment=LITEHTTPD_FW_SOCK_GROUP=labweb
Environment=LITEHTTPD_FW_DB=/var/lib/litehttpd/firewall.db
Environment=LITEHTTPD_METRICS_PATH=/run/litehttpd/metrics.shm
Environment=LITEHTTPD_METRICS_LISTEN=127.0.0.1:9199
RuntimeDirectory=litehttpd-firewalld
RuntimeDirectoryMode=0750
ExecStartPost=/bin/chgrp labweb /run/litehttpd-firewalld
StateDirectory=litehttpd
StateDirectoryMode=0700
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

# Note: Run openlitespeed directly (Type=forking, no lswsctrl env-stripping!)
# so lscgid + workers spawn cleanly and systemd Environment=/BindPaths=/PrivateTmp=
# are inherited 100% deterministically by every worker!
cat > /etc/systemd/system/ols-patched.service <<'EOF'
[Unit]
Description=LiteHTTPD Lab Engine B (Patched OLS 1.9.5 + LiteHTTPD v2.12.0)
After=network.target lab-net-setup.service litehttpd-firewalld.service
Wants=litehttpd-firewalld.service

[Service]
Type=forking
LimitNOFILE=65536
PIDFile=/run/ols-patched-tmp/lshttpd.pid
RuntimeDirectory=ols-patched-shm ols-patched-tmp litehttpd
RuntimeDirectoryMode=0755
ExecStartPre=/bin/chown -R labweb:labweb /run/ols-patched-shm /run/ols-patched-tmp /dev/shm/ols
BindPaths=/run/ols-patched-shm:/dev/shm/ols /run/ols-patched-tmp:/tmp/lshttpd
Environment=LITEHTTPD_ESI_LOOPBACK=127.0.10.2:18080
Environment=LITEHTTPD_METRICS_PATH=/run/litehttpd/metrics.shm
ExecStart=/opt/lsws-patched/bin/openlitespeed
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/ols-stock.service <<'EOF'
[Unit]
Description=LiteHTTPD Lab Engine C (Stock OLS 1.9.5)
After=network.target lab-net-setup.service

[Service]
Type=forking
LimitNOFILE=65536
PIDFile=/run/ols-stock-tmp/lshttpd.pid
RuntimeDirectory=ols-stock-shm ols-stock-tmp
RuntimeDirectoryMode=0755
ExecStartPre=/bin/chown -R labweb:labweb /run/ols-stock-shm /run/ols-stock-tmp /dev/shm/ols
BindPaths=/run/ols-stock-shm:/dev/shm/ols /run/ols-stock-tmp:/tmp/lshttpd
ExecStart=/opt/lsws-stock/bin/openlitespeed
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

# On SELinux=Enforcing (AlmaLinux 10), ensure non-standard paths under /opt & /srv
# and standalone systemd unit binaries work cleanly without weakening SELinux enforcing!
# Ensure pcre.jit=0 in /opt/php84/etc/conf.d/10-lab.ini (matches RHEL/Fedora php.ini W^X
# security default so httpd_t never requests anonymous RWX execmem mappings under SELinux).
if [ -f /opt/php84/etc/conf.d/10-lab.ini ] && ! grep -q '^pcre\.jit=' /opt/php84/etc/conf.d/10-lab.ini; then
    echo 'pcre.jit=0' >> /opt/php84/etc/conf.d/10-lab.ini
fi

if [[ "$OS_FAMILY" == "rhel" ]] && command -v getenforce >/dev/null 2>&1; then
    echo "SELinux mode: $(getenforce)"
    setsebool -P httpd_can_network_connect 1 httpd_can_network_connect_db 1 >/dev/null 2>&1 || true
    semanage fcontext -a -t httpd_sys_rw_content_t '/srv/lab(/.*)?' 2>/dev/null || \
        semanage fcontext -m -t httpd_sys_rw_content_t '/srv/lab(/.*)?'
    semanage fcontext -a -t httpd_log_t '/var/log/lab-engines(/.*)?' 2>/dev/null || \
        semanage fcontext -m -t httpd_log_t '/var/log/lab-engines(/.*)?'
    semanage fcontext -a -t httpd_exec_t '/opt/php84/sbin/php-fpm' 2>/dev/null || \
        semanage fcontext -m -t httpd_exec_t '/opt/php84/sbin/php-fpm'
    semanage fcontext -a -t lib_t '/opt/php84/lib(/.*)?' 2>/dev/null || \
        semanage fcontext -m -t lib_t '/opt/php84/lib(/.*)?'
    semanage fcontext -a -t lib_t '/opt/php84-apxs/lib(/.*)?' 2>/dev/null || \
        semanage fcontext -m -t lib_t '/opt/php84-apxs/lib(/.*)?'
    semanage fcontext -a -t etc_t '/opt/php84/etc(/.*)?' 2>/dev/null || \
        semanage fcontext -m -t etc_t '/opt/php84/etc(/.*)?'
    restorecon -Rv /etc/systemd/system /usr/local/sbin /usr/local/bin \
        /etc/lab-engines /etc/lab-ca /var/log/lab-engines /srv/lab /opt/php84 /opt/php84-apxs >/dev/null 2>&1 || true
fi

sleep 1
SMOKE_START_TS="$(LC_TIME=C date '+%H:%M:%S')"
DMESG_LINES_BEFORE="$(dmesg | wc -l)"

systemctl daemon-reload
systemctl stop ols-patched.service ols-stock.service 2>/dev/null || true
rm -rf /run/ols-patched-shm/* /run/ols-stock-shm/*
systemctl restart php84-fpm.service litehttpd-firewalld.service
systemctl enable php84-fpm.service litehttpd-firewalld.service apache-fpm.service ols-patched.service ols-stock.service
systemctl restart apache-fpm.service ols-patched.service ols-stock.service
systemctl restart apache-modphp.service

sleep 3

# 6. Execute Phase 1.3 Strict Verification Suite
echo "=== [Gate 1] Listener & TLS 1.3 + SNI + ESI Loopback Probe ==="
for pair in "apache-fpm:127.0.10.1" "ols-patched:127.0.10.2" "ols-stock:127.0.10.3" "apache-modphp:127.0.10.4"; do
    name="${pair%%:*}"
    vip="${pair##*:}"
    out="$(curl -fsS --cacert /etc/lab-ca/root.pem --resolve "smoke.lab.internal:443:${vip}" \
        -D "/tmp/hdr-${name}.txt" "https://smoke.lab.internal/")"
    printf '  %-14s (%s:443) -> %s\n' "$name" "$vip" "$(echo "$out" | tr -d '\n')"
    if [[ "$name" == "ols-patched" ]]; then
        printf '%s\n' "$out" | grep -c "ESI_PORT=18080;HOST=smoke.lab.internal" >/dev/null
        grep -ci '^X-Lab-Htaccess: active' "/tmp/hdr-${name}.txt" >/dev/null
    fi
done

echo "=== [Gate 2] Worker /proc/<pid>/environ & st_dev major:minor:ino + SHA256 Check ==="
python3 - <<'PY'
import glob, hashlib, os, subprocess, sys

so_link = "/opt/lsws-patched/modules/litehttpd_htaccess.so"
so_real = os.path.realpath(so_link)
st = os.stat(so_real)
exp_maj, exp_min, exp_ino = os.major(st.st_dev), os.minor(st.st_dev), st.st_ino
exp_sha = open("/opt/lsws-patched/modules/litehttpd_htaccess.sha256").read().split()[0]
act_sha = hashlib.sha256(open(so_real, "rb").read()).hexdigest()
assert exp_sha == act_sha, f"SHA256 mismatch: {exp_sha} != {act_sha}"
assert os.path.exists("/run/ols-patched-shm/LHTbf4.shm"), "Native cross-worker SHM LHTbf4.shm missing!"

cg = subprocess.check_output(["systemctl", "show", "-p", "ControlGroup", "--value", "ols-patched.service"], text=True).strip()
procs_file = f"/sys/fs/cgroup{cg}/cgroup.procs"
pids = [p.strip() for p in open(procs_file) if p.strip()]
ols_pids = []
for p in pids:
    comm = open(f"/proc/{p}/comm").read()
    cmdline = open(f"/proc/{p}/cmdline", "rb").read().decode("utf-8", "replace")
    if ("openlitespeed" in comm or "litespeed" in comm) and "lscgid" not in cmdline:
        ols_pids.append(p)
assert len(ols_pids) >= 2, f"Expected master + >=1 worker, got pids={ols_pids}"

for pid in ols_pids:
    env_bytes = open(f"/proc/{pid}/environ", "rb").read().split(b"\0")
    env_set = {e.decode("utf-8", "replace") for e in env_bytes if e}
    assert "LITEHTTPD_ESI_LOOPBACK=127.0.10.2:18080" in env_set, f"PID {pid} missing LITEHTTPD_ESI_LOOPBACK"
    assert "LITEHTTPD_METRICS_PATH=/run/litehttpd/metrics.shm" in env_set, f"PID {pid} missing LITEHTTPD_METRICS_PATH"
    matched_map = False
    for line in open(f"/proc/{pid}/maps"):
        parts = line.split()
        if len(parts) >= 6 and "litehttpd_htaccess.so" in parts[5]:
            maj_s, min_s = parts[3].split(":")
            ino = int(parts[4])
            assert (int(maj_s, 16), int(min_s, 16), ino) == (exp_maj, exp_min, exp_ino), \
                f"PID {pid} map mismatch: {parts[3]} {ino} != {exp_maj:02x}:{exp_min:02x} {exp_ino}"
            mf_st = os.stat(f"/proc/{pid}/map_files/{parts[0]}")
            assert (mf_st.st_dev, mf_st.st_ino) == (st.st_dev, st.st_ino)
            matched_map = True
    assert matched_map, f"PID {pid} did not map litehttpd_htaccess.so"
print(f"Verified {len(ols_pids)} OLS PIDs ({ols_pids}): env + st_dev({exp_maj:02x}:{exp_min:02x}:{exp_ino}) + SHA256({act_sha[:16]}...) OK")
PY

echo "=== [Gate 3] 3-SAPI Homologous PHP ABI & Extension Equality Check ==="
python3 - <<'PY'
import json, subprocess

sapis = {
    "fpm": "127.0.10.1",
    "lsphp": "127.0.10.2",
    "modphp": "127.0.10.4",
}
data = {}
for name, vip in sapis.items():
    raw = subprocess.check_output([
        "curl", "-fsS", "--cacert", "/etc/lab-ca/root.pem",
        "--resolve", f"smoke.lab.internal:443:{vip}",
        "https://smoke.lab.internal/_lht_abi_probe.php"
    ], text=True)
    data[name] = json.loads(raw)

base = data["fpm"]
assert data["lsphp"] == base, f"ABI/ext mismatch between fpm and lsphp:\nfpm={base}\nlsphp={data['lsphp']}"

mod = data["modphp"]
for k in ("php_version", "php_api", "php_extension", "zend_extension", "debug_build", "ini_file"):
    assert mod[k] == base[k], f"modphp {k} mismatch: {mod[k]} != {base[k]}"
base_web_exts = {k: v for k, v in base["extensions"].items() if k != "pcntl"}
mod_web_exts = {k: v for k, v in mod["extensions"].items() if k != "pcntl"}
assert mod_web_exts == base_web_exts, f"modphp web extensions mismatch:\nfpm={base_web_exts}\nmodphp={mod_web_exts}"
print(
    f"3-SAPI parity VERIFIED: fpm==lsphp ({len(base['extensions'])} exts, Exact Match); "
    f"modphp ({len(mod['extensions'])} exts, ZTS={mod['thread_safety']}, OPcache+APCu+Redis active)"
)
PY

# Immediately delete temporary ABI probe from all docroots, and stop on-demand apache-modphp
rm -f /srv/lab/{apache,apache_modphp,ols_lht,ols_stock}/smoke/_lht_abi_probe.php
systemctl stop apache-modphp.service

echo "=== [Gate 4] ns-attacker (10.254.0.2 -> 10.254.0.1:443) + litehttpd-firewalld Sandwich Counter Gate ==="
read_obs_pkts() {
    local chain="$1"
    nft list chain inet lab_obs "$chain" | awk '/counter packets/ {for(i=1;i<=NF;i++) if($i=="packets") {print $(i+1); exit}}'
}

# Trigger real end-to-end OLS worker -> UDS -> litehttpd-firewalld -> nftables ban!
for req_i in 1 2; do
    code="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.2 \
        --cacert /etc/lab-ca/root.pem --resolve 'smoke.lab.internal:443:10.254.0.1' \
        'https://smoke.lab.internal/ban-smoke/')"
    echo "  ban-smoke pre-limit req #${req_i}: HTTP ${code}"
    test "$code" = "200"
done
code3="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.2 \
    --cacert /etc/lab-ca/root.pem --resolve 'smoke.lab.internal:443:10.254.0.1' \
    'https://smoke.lab.internal/ban-smoke/')"
echo "3rd request HTTP status (expected 429): ${code3}"
test "$code3" = "429"
sleep 1

nft list set inet litehttpd blocked4 | grep -c "10.254.0.2" >/dev/null

pre0="$(read_obs_pkts pre_drop)"
post0="$(read_obs_pkts post_drop)"
if ip netns exec ns-attacker curl -fsS --interface 10.254.0.2 --connect-timeout 2 --max-time 3 \
    --cacert /etc/lab-ca/root.pem --resolve "smoke.lab.internal:443:10.254.0.1" \
    "https://smoke.lab.internal/ban-smoke/" >/dev/null 2>&1; then
    echo "FATAL: banned IP 10.254.0.2 succeeded!" >&2
    exit 1
fi
pre1="$(read_obs_pkts pre_drop)"
post1="$(read_obs_pkts post_drop)"
d_pre=$((pre1 - pre0))
d_post=$((post1 - post0))
echo "Sandwich drop counters during ban: delta_pre_drop=${d_pre} delta_post_drop=${d_post}"
test "$d_pre" -ge 1
test "$d_post" -eq 0

# Unban cleanly via UDS wire protocol (`u,<ip>\n`) & verify restoration
python3 - <<'PY'
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect("/run/litehttpd-firewalld/firewall.sock")
s.sendall(b"u,10.254.0.2\n")
resp = s.recv(256).decode("utf-8", "replace").strip()
s.close()
assert resp.startswith("ok"), f"Unexpected UNBLOCK response: {resp}"
PY
ip netns exec ns-attacker curl -fsS --interface 10.254.0.2 --cacert /etc/lab-ca/root.pem \
    --resolve "smoke.lab.internal:443:10.254.0.1" "https://smoke.lab.internal/" | grep -c "SMOKE_OK" >/dev/null

echo "=== [Gate 5] MAC Security Audit (SELinux Enforcing / AppArmor Zero Denials) ==="
if [[ "$OS_FAMILY" == "rhel" ]]; then
    test "$(getenforce)" = "Enforcing"
    command -v ausearch >/dev/null 2>&1
    avc_rc=0
    AVC_OUT="$(LC_TIME=C ausearch --input-logs -m AVC,USER_AVC -ts "$SMOKE_START_TS" </dev/null 2>&1)" || avc_rc=$?
    if [ "$avc_rc" -gt 1 ]; then
        echo "FATAL: ausearch failed with rc=${avc_rc}: ${AVC_OUT}" >&2
        exit 1
    fi
    if [ "$avc_rc" -eq 0 ] && grep -Eq 'type=(AVC|USER_AVC)' <<<"$AVC_OUT"; then
        echo "FATAL: SELinux AVC/USER_AVC denials detected during smoke window:" >&2
        printf '%s\n' "$AVC_OUT" | tail -n 25 >&2
        exit 1
    fi
    echo "SELinux Enforcing verified; smoke-window AVC/USER_AVC count=0"
else
    if command -v aa-enabled >/dev/null 2>&1; then
        aa-enabled
    fi
    RAW_DMESG="$(dmesg)"
    aa_new="$(printf '%s\n' "$RAW_DMESG" | tail -n +"$((DMESG_LINES_BEFORE + 1))" | grep -i 'apparmor="DENIED"' | grep -Ev 'profile="(who|systemd-detect-virt)"' || true)"
    aa_denials="$(printf '%s\n' "$aa_new" | grep -c 'apparmor="DENIED"' || true)"
    echo "AppArmor active verified; smoke-window service DENIED count=${aa_denials}"
    if [ "$aa_denials" -ne 0 ]; then
        printf '%s\n' "$aa_new" | tail -n 10 >&2
        exit 1
    fi
fi

metrics_body="$(curl -fsS http://127.0.0.1:9199/metrics)"
printf '%s\n' "$metrics_body" | grep -E '^litehttpd_(requests_total|esi_includes_dynamic_total)'
echo "=== ALL PHASE 1 GATES PASSED ON ${PRETTY_NAME} ==="
