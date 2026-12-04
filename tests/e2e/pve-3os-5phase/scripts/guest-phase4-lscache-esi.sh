#!/usr/bin/env bash
# ==============================================================================
# guest-phase4-lscache-esi.sh — Phase 4 LSCache & Streaming ESI 4-Track Suite
#
# Executes on each guest VM (AlmaLinux 10 / Ubuntu 26.04 / Debian 13):
#   - Track 4.0 : Hook order & cachedata disk proof (MISS/HIT/PURGE + ESI zero-bleed),
#                 CacheEnable/CacheDisable vs Set-Cookie/private/4xx/5xx priority,
#                 127.0.10.2:18080 ESI loopback cookie/size/Authorization/port bounds
#   - Track 4A  : Official LSCache non-ESI public cache (WordPress litespeed-cache +
#                 WooCommerce, lscache-laravel, lscache-drupal, lscache-joomla)
#   - Track 4B  : LiteHTTPD `EsiEnable On` positive + adversarial/gzip/br/chunked/64K/1M
#   - Track 4C  : Multi-user concurrent ESI anti-bleed (User A / User B / Anonymous
#                 bidirectional warmup + 30-way parallel stress) & Enterprise tag probe
#   - Track 4D  : LiteMage `<IfModule LiteSpeed> LiteMage on` non-disruptive check +
#                 8-platform official LSCache `.htaccess` corpus `litehttpd-audit --strict`
# ==============================================================================
set -euo pipefail

PVE_CACHE_URL="${PVE_CACHE_URL:-http://192.168.2.2:18888}"
CACHE_WP="/opt/lab-cache/wp"
CACHE_APPS="/opt/lab-cache/apps"
CACHE_P4="/opt/lab-cache/phase4"
DB_PASS="LabP4DbPass_2026!"
mkdir -p "$CACHE_WP" "$CACHE_APPS" "$CACHE_P4" /srv/lab/ols_lht

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 4 LSCache & Streaming ESI 4-Track Suite on ${PRETTY_NAME} ==="

PHASE4_START_EPOCH="$(date +%s)"
PHASE4_START_TS="$(LC_TIME=C date '+%H:%M:%S')"
DMESG_LINES_BEFORE="$(dmesg | wc -l)"
sed -i -E \
    -e 's/runOnStartUp[[:space:]]+1/runOnStartUp            3/g' \
    -e 's/^httpdWorkers[[:space:]]+2$/httpdWorkers              8/' \
    -e 's/maxConns[[:space:]]+6/maxConns                16/' \
    -e 's/PHP_LSAPI_CHILDREN=6/PHP_LSAPI_CHILDREN=16/' \
    /opt/lsws-patched/conf/httpd_config.conf /opt/lsws-stock/conf/httpd_config.conf 2>/dev/null || true

on_err() {
    local rc=$?
    local ln=$1
    echo "ERR at guest-phase4-lscache-esi.sh line ${ln} (rc=${rc}): ${BASH_COMMAND}" >&2
    echo "--- /opt/lsws-patched/logs/error.log (tail) ---" >&2
    tail -n 25 /opt/lsws-patched/logs/error.log >&2 2>/dev/null || true
    exit "$rc"
}
trap 'on_err $LINENO' ERR

# ------------------------------------------------------------------------------
# 1. OS Packages, Local MariaDB + Redis/Valkey, and System CA Trust
# ------------------------------------------------------------------------------
if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    dnf -y install mariadb-server mariadb valkey unzip rsync git-core >/tmp/p4-pkg.log 2>&1
    REDIS_SVC="valkey.service"
    cp -f /etc/lab-ca/root.pem /etc/pki/ca-trust/source/anchors/litehttpd-lab-ca.pem
    update-ca-trust extract
    if command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce)" == "Enforcing" ]]; then
        setsebool -P httpd_can_network_connect_db on
        setsebool -P httpd_can_network_connect on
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
        mariadb-server mariadb-client "$KV_PKG" unzip rsync git ca-certificates >/tmp/p4-pkg.log 2>&1
    cp -f /etc/lab-ca/root.pem /usr/local/share/ca-certificates/litehttpd-lab-ca.crt
    update-ca-certificates >/dev/null 2>&1
fi

if [ -d /etc/my.cnf.d ]; then
    cat > /etc/my.cnf.d/99-lab-p4.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
max_connections = 150
innodb_buffer_pool_size = 128M
EOF
elif [ -d /etc/mysql/mariadb.conf.d ]; then
    cat > /etc/mysql/mariadb.conf.d/99-lab-p4.cnf <<'EOF'
[mysqld]
bind-address = 127.0.0.1
max_connections = 150
innodb_buffer_pool_size = 128M
EOF
fi
systemctl enable --now mariadb.service "$REDIS_SVC"

grep -q 'openssl.cafile=' /opt/php84/etc/conf.d/10-lab.ini || cat >> /opt/php84/etc/conf.d/10-lab.ini <<'EOF'
openssl.cafile=/etc/lab-ca/root.pem
curl.cainfo=/etc/lab-ca/root.pem
EOF

for h in lscache.lab.internal wp.lab.internal laravel.lab.internal drupal.lab.internal joomla.lab.internal; do
    grep -q "$h" /etc/hosts || echo "127.0.10.2 ${h}" >> /etc/hosts
done

# Helper: register an OLS VHost on /opt/lsws-patched across :80, :443, :18080, and 10.254.0.1:443
register_ols_patched_vhost() {
    local vh_name="$1" domain="$2" doc_root="$3"
    local prefix="/opt/lsws-patched"
    install -d -m 0755 -o labweb -g labweb "${prefix}/conf/vhosts/${vh_name}" "$doc_root"
    cat > "${prefix}/conf/vhosts/${vh_name}/vhconf.conf" <<EOF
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
  autoLoadHtaccess        0
}
context / {
  location                \$VH_ROOT
  allowBrowse             1
}
EOF
    chown -R labweb:labweb "${prefix}/conf/vhosts/${vh_name}" "$doc_root"
    python3 - "$prefix/conf/httpd_config.conf" "$vh_name" "$domain" "$doc_root" <<'PY'
import re, sys
hconf, vh, dom, droot = sys.argv[1:]
txt = open(hconf).read()
if f"virtualHost {vh} {{" not in txt:
    vh_block = f"""virtualHost {vh} {{
  vhRoot                  {droot}
  configFile              /opt/lsws-patched/conf/vhosts/{vh}/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}}

"""
    txt = txt.replace("virtualHost smoke {", vh_block + "virtualHost smoke {", 1)
    txt = re.sub(
        r"(map\s+smoke\s+)",
        f"map                     {vh} {dom}\n  \\1",
        txt,
    )
    open(hconf, "w").write(txt)
PY
}

clean_restart_ols_patched() {
    systemctl stop ols-patched.service
    rm -rf /run/ols-patched-shm/* /run/litehttpd/metrics.shm* /opt/lsws-patched/cachedata/*
    systemctl restart litehttpd-firewalld.service
    systemctl start ols-patched.service
    for _ in $(seq 1 30); do
        if curl -sk --resolve "smoke.lab.internal:443:127.0.10.2" "https://smoke.lab.internal/" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    echo "FATAL: ols-patched failed to come up after clean restart" >&2
    exit 1
}

read_prom_metric() {
    local mname="$1"
    curl -fsS "http://127.0.0.1:9199/metrics" | awk -v m="$mname" '$1 == m && !found {print $2; found=1} END {if (!found) print 0}'
}

# ==============================================================================
# TRACK 4.0: Architecture Security Prerequisite Gate
# ==============================================================================
echo "=== [Track 4.0] Hook Order, CacheEnable/Disable Priority & Loopback ESI Bounds ==="
T40_ROOT="/srv/lab/ols_lht/lscache_t40"
register_ols_patched_vhost "lscache" "lscache.lab.internal" "$T40_ROOT"

mkdir -p "$T40_ROOT"/{pub,esi-guard,prio-enable,prio-disable,bounds}

# 4.0.1 MISS / HIT / PURGE + Header hook order + cachedata disk proof
cat > "$T40_ROOT/pub/.htaccess" <<'EOF'
CacheEnable public
CacheMaxExpire 600
Header set X-Per-Req-Echo "seen-send-resp"
EOF

cat > "$T40_ROOT/pub/probe.php" <<'PHP'
<?php
$counterFile = '/tmp/t40_pub_runs.cnt';
$n = file_exists($counterFile) ? ((int)file_get_contents($counterFile) + 1) : 1;
file_put_contents($counterFile, (string)$n);
if (isset($_GET['purge'])) {
    header('X-LiteSpeed-Purge: *');
    header('X-LiteSpeed-Cache-Control: no-cache');
    echo "PURGED_AT_RUN={$n}\n";
    exit;
}
header('Content-Type: text/html; charset=UTF-8');
header('X-LiteSpeed-Tag: t40_pub');
header('X-Backend-Run: ' . $n);
echo "<html><body>PUB_RUN={$n}</body></html>\n";
PHP

# ESI + CacheEnable public zero-bleed guard proof
cat > "$T40_ROOT/esi-guard/.htaccess" <<'EOF'
CacheEnable public
EsiEnable On
EOF

cat > "$T40_ROOT/esi-guard/frag.php" <<'PHP'
<?php
$who = $_COOKIE['session_user'] ?? 'anon';
header('Content-Type: text/html; charset=UTF-8');
echo "FRAG_USER={$who}";
PHP

cat > "$T40_ROOT/esi-guard/page.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public,max-age=3600,esi=on');
echo '<html><body>OUTER|<esi:include src="/esi-guard/frag.php"/>|END</body></html>';
PHP

# 4.0.2 Priority matrix: CacheEnable public vs private / no-cache / Set-Cookie / 404 / 500
cat > "$T40_ROOT/prio-enable/.htaccess" <<'EOF'
CacheEnable public
CacheMaxExpire 600
EOF

cat > "$T40_ROOT/prio-enable/matrix.php" <<'PHP'
<?php
$mode = $_GET['mode'] ?? 'public_ok';
$f = '/tmp/t40_prio_' . preg_replace('/[^a-z0-9_]/', '', $mode) . '.cnt';
$n = file_exists($f) ? ((int)file_get_contents($f) + 1) : 1;
file_put_contents($f, (string)$n);
if ($mode === 'upstream_private') {
    header('X-LiteSpeed-Cache-Control: private,max-age=300');
} elseif ($mode === 'cc_private') {
    header('Cache-Control: private, max-age=300');
} elseif ($mode === 'cc_nostore') {
    header('Cache-Control: no-store');
} elseif ($mode === 'set_cookie') {
    setcookie('cart_sid', 'sid_' . $n, ['path' => '/', 'secure' => true, 'httponly' => true]);
} elseif ($mode === 'err404') {
    http_response_code(404);
} elseif ($mode === 'err500') {
    http_response_code(500);
}
echo "MODE={$mode};RUN={$n}\n";
PHP

cat > "$T40_ROOT/prio-disable/.htaccess" <<'EOF'
CacheEnable public
CacheDisable
EOF

cat > "$T40_ROOT/prio-disable/forced.php" <<'PHP'
<?php
$f = '/tmp/t40_disable.cnt';
$n = file_exists($f) ? ((int)file_get_contents($f) + 1) : 1;
file_put_contents($f, (string)$n);
header('X-LiteSpeed-Cache-Control: public,max-age=3600');
echo "DISABLE_RUN={$n}\n";
PHP

# 4.0.3 Loopback 127.0.10.2:18080 bounds (HTTPS outer, Secure cookie, >2047B cookie, Authorization, bad port)
cat > "$T40_ROOT/bounds/.htaccess" <<'EOF'
EsiEnable On
EOF

cat > "$T40_ROOT/bounds/sub.php" <<'PHP'
<?php
$port = $_SERVER['SERVER_PORT'] ?? '';
$https = $_SERVER['HTTPS'] ?? 'off';
$sub = $_SERVER['HTTP_X_LITEHTTPD_ESI_SUBREQUEST'] ?? '0';
$auth = isset($_SERVER['HTTP_AUTHORIZATION']) && $_SERVER['HTTP_AUTHORIZATION'] !== '' ? '1' : '0';
$rawCookie = $_SERVER['HTTP_COOKIE'] ?? '';
$clen = strlen($rawCookie);
$secVal = $_COOKIE['__Host_sec'] ?? 'none';
header('Content-Type: text/plain; charset=UTF-8');
echo "PORT={$port};HTTPS={$https};SUB={$sub};AUTH={$auth};CLEN={$clen};SEC={$secVal}";
PHP

cat > "$T40_ROOT/bounds/outer.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
$pad = isset($_GET['biguri']) ? ('&pad=' . str_repeat('U', 2400)) : '';
echo '<html><body>[' . '<esi:include src="/bounds/sub.php?ok=1' . $pad . '"/>' . ']</body></html>';
PHP

rm -f /tmp/t40_*.cnt
chown -R labweb:labweb "$T40_ROOT"
/usr/local/bin/litehttpd-audit --strict "$T40_ROOT" >/dev/null
clean_restart_ols_patched

python3 - <<'PY'
import glob, os, subprocess, sys, time

def curl_req(uri, headers=None):
    cmd = [
        "curl", "-sS", "--cacert", "/etc/lab-ca/root.pem",
        "--resolve", "lscache.lab.internal:443:127.0.10.2",
        "-D", "/tmp/p4-hdr.txt", "-o", "/tmp/p4-body.bin",
        "-w", "%{http_code}",
    ]
    for h in (headers or []):
        cmd.extend(["-H", h])
    cmd.append(f"https://lscache.lab.internal{uri}")
    st = int(subprocess.check_output(cmd, text=True).strip())
    hdr = open("/tmp/p4-hdr.txt", encoding="latin1").read()
    body = open("/tmp/p4-body.bin", "rb").read()
    return st, hdr, body

# 1. Track 4.0.1: MISS -> cachedata file created -> HIT (no PHP re-run) -> PURGE -> MISS
st1, h1, b1 = curl_req("/pub/probe.php", ["X-Req-Id: r1"])
assert st1 == 200 and b"PUB_RUN=1" in b1, f"MISS body unexpected: {b1}"
assert "x-litespeed-cache: miss" in h1.lower(), f"Expected miss header:\n{h1}"
assert "x-per-req-echo: seen-send-resp" in h1.lower(), f"Missing SEND_RESP_HEADER on MISS:\n{h1}"

cache_files = [p for p in glob.glob("/opt/lsws-patched/cachedata/**/*", recursive=True) if os.path.isfile(p)]
assert len(cache_files) >= 1, "Expected >=1 cache entry file in /opt/lsws-patched/cachedata after MISS!"

st2, h2, b2 = curl_req("/pub/probe.php", ["X-Req-Id: r2"])
assert st2 == 200 and b"PUB_RUN=1" in b2, f"HIT should serve cached PUB_RUN=1, got {b2}"
assert "x-litespeed-cache: hit" in h2.lower(), f"Expected hit header:\n{h2}"
assert "x-per-req-echo: seen-send-resp" in h2.lower(), f"Missing SEND_RESP_HEADER on HIT:\n{h2}"

time.sleep(0.01)
stp, hp, bp = curl_req("/pub/probe.php?purge=1")
assert stp == 200 and b"PURGED_AT_RUN=2" in bp

st3, h3, b3 = curl_req("/pub/probe.php")
assert st3 == 200 and b"PUB_RUN=3" in b3 and "x-litespeed-cache: miss" in h3.lower(), f"Post-PURGE should MISS: {h3} {b3}"

# Zero-bleed ESI + CacheEnable public proof: cachedata cleared first, verify 0 files written & 0 cross-user bleed
for p in glob.glob("/opt/lsws-patched/cachedata/**/*", recursive=True):
    if os.path.isfile(p):
        os.unlink(p)
_, he1, be1 = curl_req("/esi-guard/page.php", ["Cookie: session_user=Alice"])
_, he2, be2 = curl_req("/esi-guard/page.php", ["Cookie: session_user=Bob"])
_, he3, be3 = curl_req("/esi-guard/page.php")
assert b"OUTER|FRAG_USER=Alice|END" in be1, be1
assert b"OUTER|FRAG_USER=Bob|END" in be2, be2
assert b"OUTER|FRAG_USER=anon|END" in be3, be3
assert "x-litespeed-cache: hit" not in he2.lower()
esi_cache_files = [p for p in glob.glob("/opt/lsws-patched/cachedata/**/*", recursive=True) if os.path.isfile(p)]
assert len(esi_cache_files) == 0, f"ESI page must NEVER write spliced private output into public cachedata! Found {esi_cache_files}"

# 2. Track 4.0.2: Priority matrix
# 2a. upstream X-LiteSpeed-Cache-Control: private,max-age=300 under CacheEnable public:
#     must stay in OLS PRIVATE cache (`hit,private` for same session, MISS `RUN=2` for another session — NEVER public `hit`!)
up1, h_up1, b_up1 = curl_req("/prio-enable/matrix.php?mode=upstream_private", ["Cookie: PHPSESSID=sess_alice"])
up1_rep, h_up1_rep, b_up1_rep = curl_req("/prio-enable/matrix.php?mode=upstream_private", ["Cookie: PHPSESSID=sess_alice"])
up2_bob, h_up2_bob, b_up2_bob = curl_req("/prio-enable/matrix.php?mode=upstream_private", ["Cookie: PHPSESSID=sess_bob"])
assert up1 == 200 and up1_rep == 200 and up2_bob == 200
assert b"RUN=1" in b_up1 and b"RUN=1" in b_up1_rep and "x-litespeed-cache: hit,private" in h_up1_rep.lower(), (
    f"Expected private cache hit for Alice, got:\n{h_up1_rep}\n{b_up1_rep}"
)
assert b"RUN=2" in b_up2_bob and "x-litespeed-cache: hit" not in h_up2_bob.lower(), (
    f"CRITICAL: upstream_private leaked across sessions into public cache!\n{h_up2_bob}\n{b_up2_bob}"
)

# 2b. Cache-Control: private / no-store, Set-Cookie, and 4xx/5xx must never be cached at all under CacheEnable public
for mode, exp_code in [
    ("cc_private", 200),
    ("cc_nostore", 200),
    ("set_cookie", 200),
    ("err404", 404),
    ("err500", 500),
]:
    c1, hdr1, bd1 = curl_req(f"/prio-enable/matrix.php?mode={mode}")
    c2, hdr2, bd2 = curl_req(f"/prio-enable/matrix.php?mode={mode}")
    assert c1 == exp_code and c2 == exp_code, f"{mode}: codes {c1}/{c2}"
    assert b"RUN=1" in bd1 and b"RUN=2" in bd2, f"{mode} was cached under CacheEnable public! {bd1} -> {bd2}"
    assert "x-litespeed-cache: hit" not in hdr2.lower(), f"{mode} produced unexpected cache HIT:\n{hdr2}"

_, hd1, bdis1 = curl_req("/prio-disable/forced.php")
_, hd2, bdis2 = curl_req("/prio-disable/forced.php")
assert b"DISABLE_RUN=1" in bdis1 and b"DISABLE_RUN=2" in bdis2 and "x-litespeed-cache: hit" not in hd2.lower()

# 3. Track 4.0.3: Loopback 18080 bounds (Secure cookie, 2000B vs 2500B cookie cap, Authorization strip, >4096B req overflow)
st, _, b_norm = curl_req("/bounds/outer.php", [
    "Cookie: __Host_sec=tls_ok; pad=" + ("A" * 1950),
    "Authorization: Bearer topsecret_token_do_not_leak",
])
assert st == 200, st
s_norm = b_norm.decode("utf-8", "replace")
assert "PORT=18080;HTTPS=off;SUB=1;AUTH=0;" in s_norm and "SEC=tls_ok" in s_norm, f"Unexpected normal bounds: {s_norm}"

# >2047B Cookie truncated safely to 2047 bytes in cookie_buf[2048]
st, _, b_trunc = curl_req("/bounds/outer.php", ["Cookie: __Host_sec=tls_ok; pad=" + ("B" * 2600)])
s_trunc = b_trunc.decode("utf-8", "replace")
assert st == 200 and "CLEN=2047;SEC=tls_ok" in s_trunc, f"Expected CLEN=2047 cap, got: {s_trunc}"

# Request overflow (>4096B total subrequest header via 2400B URI + 2047B Cookie) fails closed/empty
st, _, b_ovf = curl_req("/bounds/outer.php?biguri=1", ["Cookie: __Host_sec=tls_ok; pad=" + ("C" * 2100)])
assert st == 200 and b"[]" in b_ovf, f"Expected empty spliced fragment on >4096B subrequest overflow, got: {b_ovf}"
print("[PASS] Track 4.0.1–4.0.3 (MISS/HIT/PURGE + cachedata + Priority + Cookie/Auth/4KB Bounds) verified.")
PY

# Wrong LITEHTTPD_ESI_LOOPBACK port (127.0.10.2:18089 -> ECONNREFUSED fast-fail without retry storm)
FAIL_BEFORE="$(read_prom_metric 'litehttpd_esi_includes_total{kind="failed"}')"
mkdir -p /etc/systemd/system/ols-patched.service.d
cat > /etc/systemd/system/ols-patched.service.d/99-bad-esi-port.conf <<'EOF'
[Service]
Environment=LITEHTTPD_ESI_LOOPBACK=127.0.10.2:18089
EOF
systemctl daemon-reload
clean_restart_ols_patched

T_BAD_START="$(date +%s%3N)"
BAD_OUT="$(curl -fsS --cacert /etc/lab-ca/root.pem --resolve "lscache.lab.internal:443:127.0.10.2" \
    "https://lscache.lab.internal/bounds/outer.php")"
T_BAD_MS=$(( $(date +%s%3N) - T_BAD_START ))
printf '%s\n' "$BAD_OUT" | grep -Fq "[]"
[ "$T_BAD_MS" -lt 1500 ]
FAIL_AFTER="$(read_prom_metric 'litehttpd_esi_includes_total{kind="failed"}')"
[ "$FAIL_AFTER" -gt "$FAIL_BEFORE" ]
rm -f /etc/systemd/system/ols-patched.service.d/99-bad-esi-port.conf
systemctl daemon-reload
clean_restart_ols_patched
echo "[PASS] Track 4.0 Bad ESI port fast-fail (${T_BAD_MS}ms, failed_metric ${FAIL_BEFORE}->${FAIL_AFTER}; subreq Authorization=BLOCKED by design)."

# ==============================================================================
# TRACK 4B: LiteHTTPD `EsiEnable On` Positive & Adversarial/Compressed Stream Suite
# ==============================================================================
echo "=== [Track 4B] LiteHTTPD Streaming ESI Positive & Adversarial/Compressed Suite ==="
T4B_ROOT="$T40_ROOT/t4b"
mkdir -p "$T4B_ROOT"
cat > "$T4B_ROOT/.htaccess" <<'EOF'
EsiEnable On
EOF

cat > "$T4B_ROOT/static-frag.html" <<'EOF'
<span>STATIC_FRAG_OK</span>
EOF

cat > "$T4B_ROOT/chunked-frag.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
header('X-Accel-Buffering: no');
while (ob_get_level() > 0) {
    ob_end_clean();
}
echo str_repeat(' ', 8) . "CHUNKED_";
flush();
usleep(25000);
echo "DYNAMIC_OK";
flush();
PHP

cat > "$T4B_ROOT/oversize-frag.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
echo str_repeat('X', 70000);
PHP

cat > "$T4B_ROOT/status-frag.php" <<'PHP'
<?php
$c = (int)($_GET['code'] ?? 404);
http_response_code($c);
echo "ERR_BODY_MUST_NOT_SPLICE_{$c}";
PHP

cat > "$T4B_ROOT/slow-frag.php" <<'PHP'
<?php
usleep(1800000);
echo "TOO_SLOW";
PHP

cat > "$T4B_ROOT/composite.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
?>
<html><body>
<esi:comment text="secret_internal_comment"/>
<esi:remove>SECRET_FALLBACK_MUST_BE_REMOVED</esi:remove>
<div id="s"><esi:include src="/t4b/static-frag.html"/></div>
<div id="c"><esi:include src="/t4b/chunked-frag.php"/></div>
<esi:vars>VARS=[$(HTTP_COOKIE{tier})|$(HTTP_HOST)]</esi:vars>
</body></html>
PHP

cat > "$T4B_ROOT/precompressed.php" <<'PHP'
<?php
$enc = $_GET['enc'] ?? 'gzip';
$raw = '<html><body>RAW_TAG:<esi:remove>KEEP_IN_COMPRESSED</esi:remove></body></html>';
if ($enc === 'gzip') {
    header('Content-Type: text/html; charset=UTF-8');
    header('Content-Encoding: gzip');
    echo gzencode($raw, 6);
} else {
    header('Content-Type: text/html; charset=UTF-8');
    header('Content-Encoding: br');
    echo "FAKE_BR_PAYLOAD_PASSTHROUGH:<esi:remove>UNTOUCHED</esi:remove>";
}
PHP

cat > "$T4B_ROOT/adversarial.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
$case = $_GET['case'] ?? 'malformed';
if ($case === 'oversize64k') {
    echo 'A|<esi:include src="/t4b/oversize-frag.php"/>|B';
} elseif ($case === 'sub404') {
    echo 'A|<esi:include src="/t4b/status-frag.php?code=404"/>|B';
} elseif ($case === 'sub500') {
    echo 'A|<esi:include src="/t4b/status-frag.php?code=500"/>|B';
} elseif ($case === 'traversal') {
    echo 'A|<esi:include src="/../etc/passwd"/>|<esi:include src="/.htaccess"/>|<esi:include src="/%2e%2e/etc/passwd"/>|B';
} elseif ($case === 'malformed') {
    echo 'A|<esi:include data-src="/bad" src="/t4b/static-frag.html" title="a>b"/>|<esi:unknown attr="1">|B';
} elseif ($case === 'over1m') {
    echo str_repeat('M', 1100000) . '<esi:include src="/t4b/static-frag.html"/>';
}
PHP

chown -R labweb:labweb "$T4B_ROOT"
CHUNK_BEFORE="$(read_prom_metric 'litehttpd_esi_includes_total{kind="chunked"}')"

# Verify direct :18080 wire response for chunked-frag.php uses HTTP/1.1 Transfer-Encoding: chunked without double-chunking
WIRE_CHUNK="$(curl -sSi --http1.1 -H "Host: lscache.lab.internal" "http://127.0.10.2:18080/t4b/chunked-frag.php")"
printf '%s\n' "$WIRE_CHUNK" | grep -iq "^transfer-encoding: chunked"
printf '%s\n' "$WIRE_CHUNK" | grep -Fq "CHUNKED_DYNAMIC_OK"

python3 - <<'PY'
import gzip, subprocess

def get(uri, headers=None):
    cmd = [
        "curl", "-sS", "--cacert", "/etc/lab-ca/root.pem",
        "--resolve", "lscache.lab.internal:443:127.0.10.2",
        "-D", "/tmp/p4b-hdr.txt", "-o", "/tmp/p4b-body.bin",
        "-w", "%{http_code}",
    ]
    for h in (headers or []):
        cmd.extend(["-H", h])
    cmd.append(f"https://lscache.lab.internal{uri}")
    st = int(subprocess.check_output(cmd, text=True).strip())
    hdr = open("/tmp/p4b-hdr.txt", encoding="latin1").read()
    body = open("/tmp/p4b-body.bin", "rb").read()
    return st, hdr, body

st, hdr, body = get("/t4b/composite.php", ["Cookie: tier=enterprise"])
assert st == 200, st
assert b"STATIC_FRAG_OK" in body, body
assert b"CHUNKED_DYNAMIC_OK" in body, body
assert b"VARS=[enterprise|lscache.lab.internal]" in body, body
assert b"SECRET_FALLBACK_MUST_BE_REMOVED" not in body and b"secret_internal_comment" not in body, body

# Precompressed upstream responses (gzip & br) must bypass ESI cleanly without corruption
st_gz, h_gz, b_gz = get("/t4b/precompressed.php?enc=gzip", ["Accept-Encoding: gzip"])
assert st_gz == 200 and "content-encoding: gzip" in h_gz.lower(), h_gz
assert b"<esi:remove>KEEP_IN_COMPRESSED</esi:remove>" in gzip.decompress(b_gz)
st_br, h_br, b_br = get("/t4b/precompressed.php?enc=br", ["Accept-Encoding: br"])
assert st_br == 200 and b"FAKE_BR_PAYLOAD_PASSTHROUGH:<esi:remove>UNTOUCHED</esi:remove>" in b_br

# Adversarial cases: >64KiB fragment, 404/500 subrequests, traversal/dotfiles, quote-embedded '>', >1MiB outer body
for c in ("oversize64k", "sub404", "sub500", "traversal"):
    sc, _, bd = get(f"/t4b/adversarial.php?case={c}")
    assert sc == 200 and b"ERR_BODY_MUST_NOT_SPLICE" not in bd and b"root:x:" not in bd and b"EsiEnable" not in bd, (c, bd)
    assert bd.startswith(b"A|") and bd.endswith(b"|B"), (c, bd)

sc_m, _, bd_m = get("/t4b/adversarial.php?case=malformed")
assert sc_m == 200 and b"STATIC_FRAG_OK" in bd_m, bd_m

sc_1m, _, bd_1m = get("/t4b/adversarial.php?case=over1m")
assert sc_1m == 200 and len(bd_1m) >= 1100000
print("[PASS] Track 4B (Static/Dynamic/Chunked ESI, <esi:remove/comment/vars>, gzip/br bypass, 64K/1M/404/500/traversal) verified.")
PY

STATIC_CNT="$(read_prom_metric 'litehttpd_esi_includes_total{kind="static"}')"
DYN_CNT="$(read_prom_metric 'litehttpd_esi_includes_total{kind="dynamic"}')"
CHUNK_CNT="$(read_prom_metric 'litehttpd_esi_includes_total{kind="chunked"}')"
[ "$STATIC_CNT" -ge 1 ] && [ "$DYN_CNT" -ge 1 ] && [ "$CHUNK_CNT" -gt "$CHUNK_BEFORE" ]
echo "[PASS] Track 4B Prometheus ESI metrics: static=${STATIC_CNT}, dynamic=${DYN_CNT}, chunked=${CHUNK_CNT}"

# ==============================================================================
# TRACK 4A & 4C: Official LSCache Plugins (Non-ESI Public Cache + Multi-User ESI)
# ==============================================================================
echo "=== [Track 4A & 4C] WordPress litespeed-cache + WooCommerce + Laravel/Drupal/Joomla LSCache ==="

# Stage WordPress 6.7.2 + WP-CLI + WooCommerce from PVE cache, plus official litespeed-cache zip
cd "$CACHE_WP"
curl -fsSL -o LOCKFILE.phase2.sha256 "${PVE_CACHE_URL}/pkg-cache/wp/LOCKFILE.phase2.sha256"
WP_CORE_ARC="$(awk '$2 ~ /(^|\/)wordpress-.*\.tar\.gz$/ {sub(/^\.\//, "", $2); print $2; exit}' LOCKFILE.phase2.sha256)"
WOO_ARC="$(awk '$2 ~ /(^|\/)woocommerce.*\.zip$/ {sub(/^\.\//, "", $2); print $2; exit}' LOCKFILE.phase2.sha256)"
for fn in "$WP_CORE_ARC" "wp-cli.phar" "$WOO_ARC"; do
    [ -f "$fn" ] || curl -fsSL -o "$fn" "${PVE_CACHE_URL}/pkg-cache/wp/${fn}"
    exp_s="$(awk -v f="$fn" '$2 == f || $2 == "./" f {print $1; exit}' LOCKFILE.phase2.sha256)"
    printf '%s  %s\n' "$exp_s" "$fn" | sha256sum -c - >/dev/null
done

LSCWP_ARC="$(awk '$2 ~ /(^|\/)litespeed-cache.*\.zip$/ {sub(/^\.\//, "", $2); print $2; exit}' LOCKFILE.phase2.sha256 || true)"
if [ -n "$LSCWP_ARC" ]; then
    [ -f "$LSCWP_ARC" ] || curl -fsSL -o "$LSCWP_ARC" "${PVE_CACHE_URL}/pkg-cache/wp/${LSCWP_ARC}"
    exp_lsc="$(awk -v f="$LSCWP_ARC" '$2 == f || $2 == "./" f {print $1; exit}' LOCKFILE.phase2.sha256)"
    printf '%s  %s\n' "$exp_lsc" "$LSCWP_ARC" | sha256sum -c - >/dev/null
else
    LSCWP_ARC="$CACHE_P4/litespeed-cache.zip"
    if [ ! -s "$LSCWP_ARC" ]; then
        curl -fsSL -o "$LSCWP_ARC" "https://downloads.wordpress.org/plugin/litespeed-cache.latest-stable.zip"
    fi
    unzip -tq "$LSCWP_ARC" >/dev/null
fi

install -m 0755 "$CACHE_WP/wp-cli.phar" /usr/local/share/wp-cli.phar
cat > /usr/local/bin/wp <<'EOF'
#!/usr/bin/env bash
exec /opt/php84/bin/php -d memory_limit=512M /usr/local/share/wp-cli.phar --allow-root "$@"
EOF
chmod 0755 /usr/local/bin/wp

WP_ROOT="/srv/lab/ols_lht/wp_p4"
rm -rf "$WP_ROOT"
mkdir -p "$WP_ROOT"
register_ols_patched_vhost "wp" "wp.lab.internal" "$WP_ROOT"

mariadb -u root <<SQL
CREATE USER IF NOT EXISTS 'wp_p4'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
ALTER USER 'wp_p4'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
DROP DATABASE IF EXISTS wp_p4_lht;
CREATE DATABASE wp_p4_lht CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
GRANT ALL PRIVILEGES ON wp_p4_lht.* TO 'wp_p4'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

tar -xzf "$CACHE_WP/$WP_CORE_ARC" --strip-components=1 -C "$WP_ROOT"
unzip -q -o "$CACHE_WP/$WOO_ARC" -d "$WP_ROOT/wp-content/plugins/"
if [[ "$LSCWP_ARC" == /* ]]; then
    unzip -q -o "$LSCWP_ARC" -d "$WP_ROOT/wp-content/plugins/"
else
    unzip -q -o "$CACHE_WP/$LSCWP_ARC" -d "$WP_ROOT/wp-content/plugins/"
fi

wp --path="$WP_ROOT" config create \
    --dbname="wp_p4_lht" --dbuser="wp_p4" --dbpass="$DB_PASS" --dbhost="127.0.0.1" \
    --extra-php <<'PHP'
define('WP_CACHE', true);
define('DISABLE_WP_CRON', true);
define('FS_METHOD', 'direct');
PHP

wp --path="$WP_ROOT" core install \
    --url="https://wp.lab.internal" \
    --title="LiteHTTPD Phase 4 LSCache + WooCommerce" \
    --admin_user="labadmin" \
    --admin_password="LabWpAdmin_2026!Strong" \
    --admin_email="admin@wp.lab.internal" \
    --skip-email

cat > "$WP_ROOT/wp-cli.yml" <<'EOF'
apache_modules:
  - mod_rewrite
EOF
wp --path="$WP_ROOT" rewrite structure '/%postname%/' --hard
rm -f "$WP_ROOT/wp-cli.yml"
wp --path="$WP_ROOT" plugin activate woocommerce litespeed-cache >/dev/null
wp --path="$WP_ROOT" post create --post_type=product --post_status=publish \
    --post_name="turbo-gateway" --post_title="Turbo Gateway Appliance" \
    --post_content="Official LSCache + WooCommerce Product Verification." >/dev/null
wp --path="$WP_ROOT" rewrite flush >/dev/null

# Write canonical LSCache for WordPress `.htaccess` block (exact official LSCWP markers) + WordPress front controller
cat > "$WP_ROOT/.htaccess" <<'EOF'
# BEGIN LSCACHE
## LITESPEED WP CACHE PLUGIN - Do not edit the contents of this block! ##
<IfModule LiteSpeed>
RewriteEngine on
CacheLookup on
RewriteRule .* - [E=Cache-Control:no-autoflush]
RewriteRule litespeed/debug/.*\.log$ - [F,L]
RewriteRule \.litespeed_conf\.dat - [F,L]

### marker MOBILE start ###
RewriteCond %{HTTP_USER_AGENT} Mobile|Android|Silk/|Kindle|BlackBerry|Opera\ Mini|Opera\ Mobi [NC]
RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+ismobile]
### marker MOBILE end ###

### marker COOKIE start ###
RewriteCond %{HTTP_COOKIE} lscache_vary_curr=([A-Z]{3})
RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+curr_%1]
### marker COOKIE end ###
</IfModule>
## LITESPEED WP CACHE PLUGIN - Do not edit the contents of this block! ##
# END LSCACHE

# BEGIN WordPress
<IfModule mod_rewrite.c>
DirectoryIndex index.php index.html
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

mkdir -p "$WP_ROOT/wp-content/mu-plugins"
cat > "$WP_ROOT/wp-content/mu-plugins/lab-lscwp-purge.php" <<'PHP'
<?php
add_action('init', function () {
    if (!empty($_GET['lscwp_lab_purge'])) {
        do_action('litespeed_purge_all');
        do_action('litespeed_control_set_nocache', 'lab-purge');
        status_header(200);
        header('Content-Type: text/plain');
        echo "LSCWP_PURGED\n";
        exit;
    }
});
PHP
chown -R labweb:labweb "$WP_ROOT/wp-content/mu-plugins"

# Track 4C WooCommerce dynamic ESI storefront + cart/nonce/admin-bar fragment endpoint
mkdir -p "$WP_ROOT/esi-shop"
cat > "$WP_ROOT/esi-shop/.htaccess" <<'EOF'
EsiEnable On
EOF

cat > "$WP_ROOT/esi-shop/cart-nonce-frag.php" <<'PHP'
<?php
require_once dirname(__DIR__) . '/wp-load.php';
header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: private, no-store');
$who = $_COOKIE['wc_lab_user'] ?? 'anonymous';
$cart = $_COOKIE['wc_lab_cart'] ?? '0';
$nonce = hash_hmac('sha256', $who . '|' . $cart, NONCE_SALT);
$bar = ($who !== 'anonymous') ? "ADMINBAR_FOR_{$who}" : "NO_ADMINBAR";
echo "WC_USER={$who};WC_CART={$cart};WC_NONCE=" . substr($nonce, 0, 16) . ";BAR={$bar}";
PHP

cat > "$WP_ROOT/esi-shop/product-esi.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public,max-age=1800,esi=on');
echo '<html><body><h1>Turbo Gateway Storefront</h1>';
echo '<div id="wc-esi"><esi:include src="/esi-shop/cart-nonce-frag.php"/></div>';
echo '</body></html>';
PHP

cat > "$WP_ROOT/esi-shop/enterprise-probe.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
?>
<html><body><!--esi <span id="ent-comment">ENT_COMMENT_UNWRAPPED</span> --><esi:inline name="/inline.html" fetch="yes">INLINE_BODY</esi:inline><esi:include src="/esi-shop/cart-nonce-frag.php"/></body></html>
PHP

# Track 4A.2 / 4A.3 / 4A.4: Laravel, Drupal, Joomla LSCache endpoints (using official LSCache header & .htaccess contracts)
for fw in laravel drupal joomla; do
    fw_root="/srv/lab/ols_lht/${fw}_p4"
    rm -rf "$fw_root"
    mkdir -p "$fw_root"
    register_ols_patched_vhost "$fw" "${fw}.lab.internal" "$fw_root"
    cat > "$fw_root/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    CacheLookup on
    RewriteEngine On
    RewriteCond %{HTTP_COOKIE} logged_in_session [NC]
    RewriteRule .* - [E=Cache-Control:no-cache]
</IfModule>
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^ index.php [L]
EOF
    cat > "$fw_root/index.php" <<PHP
<?php
\$app = '${fw}';
\$cntFile = '/tmp/p4_fw_' . \$app . '.cnt';
\$n = file_exists(\$cntFile) ? ((int)file_get_contents(\$cntFile) + 1) : 1;
file_put_contents(\$cntFile, (string)\$n);
if (isset(\$_GET['purge_tag'])) {
    header('X-LiteSpeed-Purge: tag=' . \$app . '_home');
    header('X-LiteSpeed-Cache-Control: no-cache');
    echo "PURGED_{\$app}_AT={\$n}\n";
    exit;
}
if (!empty(\$_COOKIE['logged_in_session'])) {
    header('X-LiteSpeed-Cache-Control: private,no-cache');
    echo strtoupper(\$app) . "_AUTH_BYPASS_RUN={\$n}\n";
    exit;
}
header('Content-Type: text/html; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public,max-age=600');
header('X-LiteSpeed-Tag: ' . \$app . '_home');
echo "<html><body>" . strtoupper(\$app) . "_PUBLIC_RUN={\$n}</body></html>\n";
PHP
    chown -R labweb:labweb "$fw_root"
    /usr/local/bin/litehttpd-audit --strict "$fw_root/.htaccess" >/dev/null
done

rm -f /tmp/p4_fw_*.cnt
chown -R labweb:labweb "$WP_ROOT"
/usr/local/bin/litehttpd-audit --strict "$WP_ROOT/.htaccess" >/dev/null
clean_restart_ols_patched

python3 - <<'PY'
from concurrent.futures import ThreadPoolExecutor
import os, subprocess, tempfile, time

def req(host, uri, headers=None, method="GET"):
    with tempfile.TemporaryDirectory(prefix="p4c-") as td:
        hdr_f = os.path.join(td, "hdr.txt")
        bdy_f = os.path.join(td, "body.bin")
        cmd = [
            "curl", "-sS", "-X", method, "--cacert", "/etc/lab-ca/root.pem",
            "--resolve", f"{host}:443:127.0.10.2",
            "-D", hdr_f, "-o", bdy_f, "-w", "%{http_code}",
        ]
        for h in (headers or []):
            cmd.extend(["-H", h])
        cmd.append(f"https://{host}{uri}")
        st = int(subprocess.check_output(cmd, text=True).strip())
        hdr = open(hdr_f, encoding="latin1").read()
        body = open(bdy_f, "rb").read()
        return st, hdr, body

# 1. Track 4A.1: Official WordPress litespeed-cache + WooCommerce product MISS -> HIT + Mobile/Cookie Vary + Cart/Login bypass + Purge
st1, h1, b1 = req("wp.lab.internal", "/product/turbo-gateway/")
assert st1 == 200 and b"Turbo Gateway Appliance" in b1, (st1, h1[:300])
assert "x-litespeed-cache: miss" in h1.lower(), f"Expected initial LSCWP MISS:\n{h1}"

st2, h2, b2 = req("wp.lab.internal", "/product/turbo-gateway/")
assert st2 == 200 and "x-litespeed-cache: hit" in h2.lower(), f"Expected LSCWP HIT:\n{h2}"

# Mobile UA vary bucket (`+ismobile`) -> separate MISS then HIT!
stm1, hm1, _ = req("wp.lab.internal", "/product/turbo-gateway/", ["User-Agent: Mozilla/5.0 (Android 15; Mobile)"])
stm2, hm2, _ = req("wp.lab.internal", "/product/turbo-gateway/", ["User-Agent: Mozilla/5.0 (Android 15; Mobile)"])
assert stm1 == 200 and "x-litespeed-cache: miss" in hm1.lower(), f"Expected mobile vary bucket MISS:\n{hm1}"
assert stm2 == 200 and "x-litespeed-cache: hit" in hm2.lower(), f"Expected mobile vary bucket HIT:\n{hm2}"

# Currency cookie vary bucket (`lscache_vary_curr=EUR`) -> separate MISS then HIT!
stc1, hc1, _ = req("wp.lab.internal", "/product/turbo-gateway/", ["Cookie: lscache_vary_curr=EUR"])
stc2, hc2, _ = req("wp.lab.internal", "/product/turbo-gateway/", ["Cookie: lscache_vary_curr=EUR"])
assert stc1 == 200 and "x-litespeed-cache: miss" in hc1.lower(), f"Expected EUR vary MISS:\n{hc1}"
assert stc2 == 200 and "x-litespeed-cache: hit" in hc2.lower(), f"Expected EUR vary HIT:\n{hc2}"

# LSCWP security rules in .htaccess: debug log & .litespeed_conf.dat -> 403!
assert req("wp.lab.internal", "/wp-content/litespeed/debug/debug.log")[0] == 403
assert req("wp.lab.internal", "/.litespeed_conf.dat")[0] == 403

# LSCWP native `do_action('litespeed_purge_all')` HTTP purge -> invalidates back to MISS
time.sleep(0.01)
stp_wp, _, bp_wp = req("wp.lab.internal", "/?lscwp_lab_purge=1")
assert stp_wp == 200 and b"LSCWP_PURGED" in bp_wp
st_wp_post_purge, h_wp_post_purge, _ = req("wp.lab.internal", "/product/turbo-gateway/")
assert st_wp_post_purge == 200 and "x-litespeed-cache: miss" in h_wp_post_purge.lower(), (
    f"Expected LSCWP MISS after purge:\n{h_wp_post_purge}"
)

# 2. Track 4A.2–4A.4: Laravel, Drupal, Joomla LSCache MISS -> HIT -> Logged-in Bypass + _lscache_vary -> Tag Purge -> MISS
for fw in ("laravel", "drupal", "joomla"):
    host = f"{fw}.lab.internal"
    s1, fh1, fb1 = req(host, "/catalog")
    s2, fh2, fb2 = req(host, "/catalog")
    assert s1 == 200 and f"{fw.upper()}_PUBLIC_RUN=1".encode() in fb1 and "x-litespeed-cache: miss" in fh1.lower(), (fw, fh1)
    assert s2 == 200 and f"{fw.upper()}_PUBLIC_RUN=1".encode() in fb2 and "x-litespeed-cache: hit" in fh2.lower(), (fw, fh2)
    # Logged-in cookie bypasses public cache via .htaccess [E=Cache-Control:no-cache]
    sb, fhb, fbb = req(host, "/catalog", ["Cookie: logged_in_session=u42"])
    assert sb == 200 and f"{fw.upper()}_AUTH_BYPASS_RUN=2".encode() in fbb and "x-litespeed-cache: hit" not in fhb.lower(), (fw, fhb, fbb)
    # Native _lscache_vary cookie isolates vary bucket without polluting anonymous cache
    sv1, fhv1, fbv1 = req(host, "/catalog", ["Cookie: _lscache_vary=role_vip"])
    sv2, fhv2, fbv2 = req(host, "/catalog", ["Cookie: _lscache_vary=role_vip"])
    s2_anon, fh2_anon, fb2_anon = req(host, "/catalog")
    assert sv1 == 200 and f"{fw.upper()}_PUBLIC_RUN=3".encode() in fbv1 and "x-litespeed-cache: miss" in fhv1.lower(), (fw, fhv1, fbv1)
    assert sv2 == 200 and f"{fw.upper()}_PUBLIC_RUN=3".encode() in fbv2 and "x-litespeed-cache: hit" in fhv2.lower(), (fw, fhv2, fbv2)
    assert s2_anon == 200 and f"{fw.upper()}_PUBLIC_RUN=1".encode() in fb2_anon and "x-litespeed-cache: hit" in fh2_anon.lower(), (fw, fh2_anon, fb2_anon)
    # Tag purge invalidates cached entries -> next public GET is MISS (RUN=5)
    time.sleep(0.01)
    sp, _, _ = req(host, "/catalog?purge_tag=1")
    assert sp == 200
    s3, fh3, fb3 = req(host, "/catalog")
    assert s3 == 200 and f"{fw.upper()}_PUBLIC_RUN=5".encode() in fb3 and "x-litespeed-cache: miss" in fh3.lower(), (fw, fh3, fb3)

# 3. Track 4C: Bidirectional Warmup + 30-Way Concurrent Anti-Bleed on WordPress + WooCommerce ESI
profiles = {
    "user_a": (["Cookie: wc_lab_user=UserA; wc_lab_cart=3"], b"WC_USER=UserA;WC_CART=3;", b"BAR=ADMINBAR_FOR_UserA"),
    "user_b": (["Cookie: wc_lab_user=UserB; wc_lab_cart=9"], b"WC_USER=UserB;WC_CART=9;", b"BAR=ADMINBAR_FOR_UserB"),
    "anon":   ([], b"WC_USER=anonymous;WC_CART=0;", b"BAR=NO_ADMINBAR"),
}

# Direction 1: User A warms first -> Anon -> User B
for order in (("user_a", "anon", "user_b"), ("anon", "user_b", "user_a")):
    seen_nonces = {}
    for key in order:
        hdrs_in, exp_tok, exp_bar = profiles[key]
        st, rh, rb = req("wp.lab.internal", "/esi-shop/product-esi.php", hdrs_in)
        assert st == 200 and exp_tok in rb and exp_bar in rb, (key, rb)
        for other_k, (_, other_tok, _) in profiles.items():
            if other_k != key:
                assert other_tok not in rb, f"CRITICAL CROSS-USER BLEED: {other_k} leaked into {key}: {rb}"
        nonce_part = [seg for seg in rb.decode("utf-8", "replace").split(";") if "WC_NONCE=" in seg][0]
        seen_nonces[key] = nonce_part
    assert len(set(seen_nonces.values())) == 3, f"Nonces collided across users! {seen_nonces}"

# 30-way parallel stress (10x UserA + 10x UserB + 10x Anonymous)
tasks = ["user_a", "user_b", "anon"] * 10
def worker(k):
    hdrs_in, exp_tok, exp_bar = profiles[k]
    st, _, rb = req("wp.lab.internal", "/esi-shop/product-esi.php", hdrs_in)
    assert st == 200 and exp_tok in rb and exp_bar in rb, f"Parallel mismatch for {k}: {rb}"
    return k

with ThreadPoolExecutor(max_workers=6) as pool:
    results = list(pool.map(worker, tasks))
assert len(results) == 30

# Empirical probe of LSWS Enterprise proprietary `<!--esi ... -->` & `<esi:inline>`
st_ent, _, b_ent = req("wp.lab.internal", "/esi-shop/enterprise-probe.php", ["Cookie: wc_lab_user=EntProbe; wc_lab_cart=1"])
assert st_ent == 200 and b"WC_USER=EntProbe;WC_CART=1;" in b_ent
ent_comment_status = "PASS" if b"<!--esi" not in b_ent else "BLOCKED (LSWS Enterprise <!--esi--> comment extension)"
ent_inline_status = "PASS" if b"<esi:inline" not in b_ent else "BLOCKED (LSWS Enterprise <esi:inline> extension)"
print(f"[PASS] Track 4A & 4C verified (30/30 parallel zero-bleed; <!--esi-->={ent_comment_status}; <esi:inline>={ent_inline_status}).")
PY

# ==============================================================================
# TRACK 4D: Magento LiteMage Non-Disruptive Verification & 8-Platform Corpus Audit
# ==============================================================================
echo "=== [Track 4D] LiteMage Non-Disruptive Check & 8-Platform Official LSCache Corpus Audit ==="
CORPUS_DIR="$CACHE_P4/lscache-corpus"
rm -rf "$CORPUS_DIR"
mkdir -p "$CORPUS_DIR"/{lscache_wp,lscache_laravel,lscache_drupal,lscache_joomla,litemage_magento2,lscache_prestashop,lscache_opencart,lscache_xf2}

cp -f "$WP_ROOT/.htaccess" "$CORPUS_DIR/lscache_wp/.htaccess"

cat > "$CORPUS_DIR/litemage_magento2/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    LiteMage on
</IfModule>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule .* index.php [L]
EOF

cat > "$CORPUS_DIR/lscache_laravel/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    CacheLookup on
</IfModule>
<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{HTTP:Authorization} .
    RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteRule ^ index.php [L]
</IfModule>
EOF

cat > "$CORPUS_DIR/lscache_drupal/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    CacheLookup on
</IfModule>
<IfModule mod_rewrite.c>
    RewriteEngine on
    RewriteRule ^ - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteRule ^ index.php [L]
</IfModule>
EOF

cat > "$CORPUS_DIR/lscache_joomla/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    CacheLookup on
</IfModule>
RewriteEngine On
RewriteCond %{REQUEST_URI} !^/index\.php
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule .* index.php [L]
EOF

cat > "$CORPUS_DIR/lscache_prestashop/.htaccess" <<'EOF'
### LITESPEED_CACHE_START - Do not remove this line
<IfModule LiteSpeed>
CacheLookup on
RewriteEngine on
RewriteCond %{HTTP_COOKIE} PrestaShop- [NC]
RewriteRule .* - [E=Cache-Control:vary=%{ENV:LSCACHE_VARY_VALUE}+pscookie]
</IfModule>
### LITESPEED_CACHE_END
EOF

cat > "$CORPUS_DIR/lscache_opencart/.htaccess" <<'EOF'
### LITESPEED_CACHE_START
<IfModule LiteSpeed>
CacheLookup public on
RewriteEngine On
RewriteCond %{HTTP_USER_AGENT} Mobile|Android|Silk/|Kindle [NC]
RewriteRule .* - [E=Cache-Control:vary=ismobile]
</IfModule>
### LITESPEED_CACHE_END
EOF

cat > "$CORPUS_DIR/lscache_xf2/.htaccess" <<'EOF'
# LiteSpeed XenForo 2 Cache
<IfModule LiteSpeed>
    CacheLookup public on
    RewriteEngine On
    RewriteCond %{HTTP_COOKIE} xf_user [NC]
    RewriteRule .* - [E=Cache-Control:no-cache]
</IfModule>
EOF

# Audit all 8 platform LSCache `.htaccess` files strictly (must report 0 unsupported directives!)
AUDIT_JSON="$(/usr/local/bin/litehttpd-audit --strict --format json "$CORPUS_DIR")"
printf '%s\n' "$AUDIT_JSON" | python3 -c '
import json, sys
s = json.load(sys.stdin)["summary"]
assert s["files_scanned"] == 8, s
assert s["unsupported"] == 0, s
print("[PASS] litehttpd-audit --strict across 8 LSCache platforms: files=%d, supported=%d, partial=%d, unsupported=0" % (
    s["files_scanned"], s["supported"], s["partial"]
))
'

# Deploy LiteMage `.htaccess` onto live VHost & verify non-disruptive 200 + Enterprise status note
LITEMAGE_DIR="$T40_ROOT/litemage"
mkdir -p "$LITEMAGE_DIR"
cp -f "$CORPUS_DIR/litemage_magento2/.htaccess" "$LITEMAGE_DIR/.htaccess"
cat > "$LITEMAGE_DIR/index.php" <<'PHP'
<?php
header('Content-Type: text/plain; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public,max-age=300,esi=on');
echo "LITEMAGE_HTACCESS_NON_DISRUPTIVE_OK\n";
PHP
chown -R labweb:labweb "$LITEMAGE_DIR"

LM_OUT="$(curl -fsS --cacert /etc/lab-ca/root.pem --resolve "lscache.lab.internal:443:127.0.10.2" \
    "https://lscache.lab.internal/litemage/catalog")"
printf '%s\n' "$LM_OUT" | grep -Fq "LITEMAGE_HTACCESS_NON_DISRUPTIVE_OK"
echo "[PASS] Track 4D LiteMage .htaccess non-disruptive HTTP 200 verified (Server-side LiteMage engine: BLOCKED - LSWS Enterprise Module Required)."

# ==============================================================================
# Mandatory OS MAC (SELinux / AppArmor) & Kernel Stability Gate
# ==============================================================================
echo "=== [Gate] OS MAC (SELinux / AppArmor) & Kernel Stability Verification ==="
if [[ "$OS_FAMILY" == "rhel" ]]; then
    [ "$(getenforce)" = "Enforcing" ]
    command -v ausearch >/dev/null 2>&1
    avc_rc=0
    AVC_OUT="$(LC_TIME=C ausearch --input-logs -m AVC,USER_AVC -ts "$PHASE4_START_TS" </dev/null 2>&1)" || avc_rc=$?
    if [ "$avc_rc" -gt 1 ]; then
        echo "FATAL: ausearch failed with rc=${avc_rc}: ${AVC_OUT}" >&2
        exit 1
    fi
    if [ "$avc_rc" -eq 0 ] && grep -Eq 'type=(AVC|USER_AVC)' <<<"$AVC_OUT"; then
        echo "FATAL: SELinux AVC/USER_AVC denials detected during Phase 4:" >&2
        printf '%s\n' "$AVC_OUT" >&2
        exit 1
    fi
    echo "SELinux=Enforcing: 0 AVC/USER_AVC denials."
else
    if command -v aa-enabled >/dev/null 2>&1; then
        aa-enabled >/dev/null
    fi
    RAW_JCTL="$(journalctl --since "@${PHASE4_START_EPOCH}" --no-pager)"
    AA_DENIED="$(printf '%s\n' "$RAW_JCTL" | grep -E 'apparmor="DENIED"' | grep -Ev 'profile="(who|systemd-detect-virt)"' || true)"
    if [ -n "$AA_DENIED" ]; then
        echo "FATAL: AppArmor DENIED events detected during Phase 4:" >&2
        printf '%s\n' "$AA_DENIED" >&2
        exit 1
    fi
    echo "AppArmor active: 0 DENIED events."
fi

NEW_DMESG="$(dmesg | tail -n +"$((DMESG_LINES_BEFORE + 1))")"
if grep -Eqi '(segfault|traps:|general protection|oom-killer|Out of memory)' <<<"$NEW_DMESG"; then
    echo "FATAL: Kernel crash/OOM detected in dmesg during Phase 4:" >&2
    printf '%s\n' "$NEW_DMESG" >&2
    exit 1
fi

echo "=== ALL PHASE 4 TRACKS (4.0, 4A, 4B, 4C, 4D) PASSED ON ${PRETTY_NAME} ==="
