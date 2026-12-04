#!/usr/bin/env bash
# ==============================================================================
# guest-phase5-security-and-bench.sh — Phase 5 Security Defense Matrix
# (v2.6–v2.12), Identical-Mechanism ASan/LSan/UBSan Gate & Release wrk Bench
#
# Executes on each guest VM (AlmaLinux 10, Ubuntu 26.04 LTS, Debian 13):
#   5.1 BotChallenge (builtin FNV-1a PoW + BotChallengeIf + BotChallengeExempt +
#       litehttpd-explain parity) & AltchaChallenge (HTTPS SHA-256 v1 + replay +
#       HTTP fallback) via repo E2E harness `tests/e2e/bot_solver.py`
#   5.2 RateLimit 4 actions (deny / throttle / challenge / ban) + `ns-attacker`
#       `lab_obs` pre_drop/post_drop packet delta proof + full 300s TTL expiry +
#       `litehttpd-firewalld` stopped 30s SHM cooldown non-blocking proof
#   5.3 v2.11.0 `.htaccess.sig` Ed25519 Policy Integrity (`verify` &
#       `enforce-root`, `fail-closed` vs `last-known-good` on tamper, metrics)
#   5.4 v2.12.0 `VerifiedBot` + `AIPolicyVerify` (`test-verified-bots.conf`
#       O_NOFOLLOW root-chain audit, Fixture 5.4a `/ai-spoof-deny/` CIDR +
#       Ed25519 RFC 9421 + cross-IP/CIDR nonce replay block, Fixture 5.4b
#       `/ai-strict/` GenericClient first-pass 200 + replay 403 via
#       `BOT_SCORE_REASONS`, plus live 7-feed `litehttpd-update-verified-bots`)
#   5.5A Identical-mechanism Sanitizer Gate (`selftest` 64B leak positive
#        control vs `gate` 2,400+ mixed-feature requests across all workers,
#        verifying `sentinel.<pid>` + `asan.<pid>` + `ubsan.<pid>` per worker)
#   5.5B Stripped Release `.so` restoration (`st_dev` `major:minor:ino` +
#        `SHA256`), 3x10,000 request soak (0 crashes/coredumps), and `wrk`
#        warmup + 3x60s comparative benchmark (RPS, P50/P95/P99, CPU, RSS/PSS)
# ==============================================================================
set -eEuo pipefail
trap 'echo "ERR at guest-phase5-security-and-bench.sh line ${LINENO} (rc=$?): ${BASH_COMMAND}" >&2' ERR

CA_CERT="/etc/lab-ca/root.pem"
AUDIT_BIN="/usr/local/bin/litehttpd-audit"
EXPLAIN_BIN="/usr/local/bin/litehttpd-explain"
POLICY_BIN="/usr/local/bin/litehttpd-policy"
UPDATE_VB_BIN="/usr/local/bin/litehttpd-update-verified-bots"
BOT_SOLVER="/opt/lab-build/litehttpd/tests/e2e/bot_solver.py"
METRICS_URL="http://127.0.0.1:9199/metrics"
REPORT_DIR="/tmp/phase5-results"
ASAN_LOG_DIR="/var/log/lab-engines/lht-asan"
mkdir -p "$REPORT_DIR"
sed -i 's/runOnStartUp            1/runOnStartUp            3/g' \
    /opt/lsws-patched/conf/httpd_config.conf /opt/lsws-stock/conf/httpd_config.conf 2>/dev/null || true

# shellcheck source=/dev/null
. /etc/os-release
echo "=== Phase 5 Security Defense, Sanitizer Sentinel & wrk Bench Suite on ${PRETTY_NAME} ==="

PHASE5_START_TS="$(LC_TIME=C date '+%H:%M:%S')"
DMESG_LINES_BEFORE="$(dmesg | wc -l)"

if [[ "$ID" == "almalinux" || "$ID" == "rhel" || "$ID" == "rocky" ]]; then
    OS_FAMILY="rhel"
    cp -f "$CA_CERT" /etc/pki/ca-trust/source/anchors/litehttpd-lab-ca.pem
    update-ca-trust extract
else
    OS_FAMILY="debian"
    export DEBIAN_FRONTEND=noninteractive
    systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
    cp -f "$CA_CERT" /usr/local/share/ca-certificates/litehttpd-lab-ca.crt
    update-ca-certificates >/dev/null 2>&1
fi

# Ensure extra attacker IPs 10.254.0.2..12 exist in ns-attacker
for host_octet in 2 3 4 5 6 7 8 9 10 11 12; do
    ip netns exec ns-attacker ip addr replace "10.254.0.${host_octet}/24" dev veth-atk0
done

# Ensure wp.lab.internal resolves locally to 127.0.10.2 for bot_solver.py
cp -a /etc/hosts /tmp/hosts.p5.bak
if ! grep -q 'wp\.lab\.internal' /etc/hosts; then
    printf '127.0.10.2 wp.lab.internal\n' >> /etc/hosts
fi

cp -a /opt/lsws-patched/conf/httpd_config.conf /tmp/httpd_config.patched.p5.bak
cp -a /opt/lsws-stock/conf/httpd_config.conf /tmp/httpd_config.stock.p5.bak
cp -a /etc/lab-engines/apache-fpm.conf /tmp/apache-fpm.p5.bak
cp -a /opt/php84/etc/php-fpm.conf /tmp/php84-fpm.p5.bak

cleanup_p5() {
    local rc=$?
    rm -rf /etc/systemd/system/ols-patched.service.d
    if [ -f /tmp/orig_release_so_target.txt ]; then
        local orig_target
        orig_target="$(cat /tmp/orig_release_so_target.txt)"
        ln -sfn "$orig_target" /opt/lsws-patched/modules/.litehttpd_htaccess.so.restore
        mv -Tf /opt/lsws-patched/modules/.litehttpd_htaccess.so.restore /opt/lsws-patched/modules/litehttpd_htaccess.so || true
    fi
    if [ -f /tmp/hosts.p5.bak ]; then mv -f /tmp/hosts.p5.bak /etc/hosts || true; fi
    if [ -f /tmp/httpd_config.patched.p5.bak ]; then mv -f /tmp/httpd_config.patched.p5.bak /opt/lsws-patched/conf/httpd_config.conf || true; fi
    if [ -f /tmp/httpd_config.stock.p5.bak ]; then mv -f /tmp/httpd_config.stock.p5.bak /opt/lsws-stock/conf/httpd_config.conf || true; fi
    if [ -f /tmp/apache-fpm.p5.bak ]; then mv -f /tmp/apache-fpm.p5.bak /etc/lab-engines/apache-fpm.conf || true; fi
    if [ -f /tmp/php84-fpm.p5.bak ]; then mv -f /tmp/php84-fpm.p5.bak /opt/php84/etc/php-fpm.conf || true; fi
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl start litehttpd-firewalld.service >/dev/null 2>&1 || true
    exit "$rc"
}
trap cleanup_p5 EXIT

readlink /opt/lsws-patched/modules/litehttpd_htaccess.so > /tmp/orig_release_so_target.txt

# ------------------------------------------------------------------------------
# Helper functions
# ------------------------------------------------------------------------------
metric_val() {
    local name="$1"
    curl -fsS "$METRICS_URL" | awk -v m="$name" '$1 == m && !found {print $2; found=1} END {if (!found) print 0}'
}

read_obs_pkts() {
    local chain="$1"
    nft list chain inet lab_obs "$chain" | awk '/counter packets/ && !found {for(i=1;i<=NF;i++) if($i=="packets") {print $(i+1); found=1; break}}'
}

uds_unblock_ip() {
    local ip_addr="$1"
    python3 - "$ip_addr" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect("/run/litehttpd-firewalld/firewall.sock")
s.sendall(f"u,{sys.argv[1]}\n".encode("ascii"))
resp = s.recv(256).decode("utf-8", "replace").strip()
s.close()
assert resp.startswith("ok"), f"Unexpected UDS unblock response for {sys.argv[1]}: {resp}"
PY
}

wait_ols_ready() {
    for _ in $(seq 1 40); do
        if curl -sk --max-time 2 --resolve "wp.lab.internal:443:127.0.10.2" \
            "https://wp.lab.internal/health.txt" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.25
    done
    echo "FATAL: ols-patched did not become ready on 127.0.10.2:443!" >&2
    return 1
}

restart_ols_clean() {
    local dropin_env="${1:-}"
    systemctl stop ols-patched.service 2>/dev/null || true
    rm -rf /etc/systemd/system/ols-patched.service.d
    if [ -n "$dropin_env" ]; then
        mkdir -p /etc/systemd/system/ols-patched.service.d
        printf '[Service]\n%b\n' "$dropin_env" > /etc/systemd/system/ols-patched.service.d/90-p5.conf
    fi
    systemctl daemon-reload
    rm -rf /run/ols-patched-shm/* /opt/lsws-patched/cachedata/* /opt/lsws-patched/tmp/lsphp84.sock*
    systemctl restart litehttpd-firewalld.service
    local fw_ready=0
    for _ in $(seq 1 50); do
        if [ -S /run/litehttpd-firewalld/firewall.sock ] && curl -fsS "$METRICS_URL" >/dev/null 2>&1; then
            fw_ready=1
            break
        fi
        sleep 0.1
    done
    if [ "$fw_ready" -ne 1 ]; then
        echo "FATAL: litehttpd-firewalld did not become ready on UDS + $METRICS_URL!" >&2
        exit 1
    fi
    systemctl start ols-patched.service
    wait_ols_ready
}

verify_loaded_so_identity() {
    local expected_real="$1"
    local expected_sha="$2"
    python3 - "$expected_real" "$expected_sha" <<'PY'
import hashlib, os, subprocess, sys

exp_real = os.path.realpath(sys.argv[1])
exp_sha = sys.argv[2].strip()
st = os.stat(exp_real)
exp_maj, exp_min, exp_ino = os.major(st.st_dev), os.minor(st.st_dev), st.st_ino
act_sha = hashlib.sha256(open(exp_real, "rb").read()).hexdigest()
assert act_sha == exp_sha, f"SHA256 mismatch: {act_sha} != {exp_sha}"

cg = subprocess.check_output(
    ["systemctl", "show", "-p", "ControlGroup", "--value", "ols-patched.service"], text=True
).strip()
pids = [p.strip() for p in open(f"/sys/fs/cgroup{cg}/cgroup.procs") if p.strip()]
ols_pids = []
for p in pids:
    comm = open(f"/proc/{p}/comm").read()
    cmd = open(f"/proc/{p}/cmdline", "rb").read().decode("utf-8", "replace")
    if ("openlitespeed" in comm or "litespeed" in comm) and "lscgid" not in cmd:
        ols_pids.append(p)
assert len(ols_pids) >= 2, f"Expected master + >=1 worker, got {ols_pids}"

for pid in ols_pids:
    matched = False
    for line in open(f"/proc/{pid}/maps"):
        parts = line.split()
        if len(parts) >= 6 and os.path.basename(exp_real) in parts[5]:
            maj_s, min_s = parts[3].split(":")
            ino = int(parts[4])
            assert (int(maj_s, 16), int(min_s, 16), ino) == (exp_maj, exp_min, exp_ino), (
                f"PID {pid} map mismatch: {parts[3]}:{ino} != {exp_maj:02x}:{exp_min:02x}:{exp_ino}"
            )
            mf_st = os.stat(f"/proc/{pid}/map_files/{parts[0]}")
            assert (mf_st.st_dev, mf_st.st_ino) == (st.st_dev, st.st_ino)
            matched = True
    assert matched, f"PID {pid} did not map {exp_real}"
print(
    f"Verified {len(ols_pids)} OLS PIDs ({ols_pids}) mapped to {exp_real} "
    f"({exp_maj:02x}:{exp_min:02x}:{exp_ino}, sha256={act_sha[:16]}...)"
)
PY
}

# ------------------------------------------------------------------------------
# Provision VHost `wp` (`wp.lab.internal`) across ols-patched, ols-stock, apache-fpm
# ------------------------------------------------------------------------------
install -d -m 0755 -o labweb -g labweb \
    /srv/lab/ols_lht/wp /srv/lab/ols_stock/wp /srv/lab/apache/wp \
    /opt/lsws-patched/conf/vhosts/wp /opt/lsws-stock/conf/vhosts/wp \
    /opt/lsws-patched/cachedata /opt/lsws-stock/cachedata

for root_d in /srv/lab/ols_lht/wp /srv/lab/ols_stock/wp /srv/lab/apache/wp; do
    printf 'HEALTH_OK\n' > "${root_d}/health.txt"
    head -c 4096 /dev/zero | tr '\0' 'A' > "${root_d}/bench-static.txt"
    cat > "${root_d}/bench-dynamic.php" <<'PHP'
<?php
header('Content-Type: text/plain; charset=UTF-8');
header('X-Bench-Engine: ok');
echo "BENCH_DYN_OK\n";
PHP
    cat > "${root_d}/bench-cached.php" <<'PHP'
<?php
header('Content-Type: text/plain; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public, max-age=3600');
header('Cache-Control: public, max-age=3600');
echo "BENCH_CACHED_OK\n";
PHP
    chown -R labweb:labweb "$root_d"
done

python3 - <<'PY'
import re

for base_dir, eng_dir, is_patched in [
    ("/opt/lsws-patched", "/srv/lab/ols_lht/wp", True),
    ("/opt/lsws-stock", "/srv/lab/ols_stock/wp", False),
]:
    hconf = f"{base_dir}/conf/httpd_config.conf"
    txt = open(hconf).read()
    # Ensure 2 workers, symmetric PHP children=8, maxKeepAliveReq=32767 (prevents 40k TIME_WAIT churn at 22k RPS!), and mod_cache enabled
    txt = re.sub(r"(?m)^(\s*httpdWorkers\s+)\d+", r"\g<1>2", txt)
    txt = re.sub(r"(?m)^(\s*maxConns\s+)\d+", r"\g<1>8", txt)
    txt = re.sub(r"(?m)^(\s*env\s+PHP_LSAPI_CHILDREN=)\d+", r"\g<1>8\n  env                     PHP_LSAPI_MAX_REQUESTS=10000000", txt)
    if "maxKeepAliveReq" not in txt:
        txt = re.sub(r"(?m)^(\s*keepAliveTimeout\s+\d+)", r"\1\n  maxKeepAliveReq         32767", txt)
    if "module cache" not in txt:
        cache_blk = f"""
module cache {{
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
  storagePath             {base_dir}/cachedata
}}
"""
        if is_patched and "module litehttpd_htaccess" in txt:
            txt = txt.replace("module litehttpd_htaccess", cache_blk + "\nmodule litehttpd_htaccess", 1)
        else:
            txt += "\n" + cache_blk

    if "virtualHost wp {" not in txt:
        vh_blk = f"""
virtualHost wp {{
  vhRoot                  {eng_dir}
  configFile              {base_dir}/conf/vhosts/wp/vhconf.conf
  allowSymbolLink         1
  enableScript            1
  restrained              0
}}

"""
        txt = txt.replace("virtualHost smoke {", vh_blk + "virtualHost smoke {", 1)
        txt = re.sub(
            r"(map\s+smoke\s+[^\n]+)",
            "map                     wp wp.lab.internal\n  \\1",
            txt,
        )
    open(hconf, "w").write(txt)

    rw_auto = "0" if is_patched else "1"
    open(f"{base_dir}/conf/vhosts/wp/vhconf.conf", "w").write(f"""docRoot                   {eng_dir}/
enableGzip                1

errorlog {base_dir}/logs/wp.error.log {{
  useServer               0
  logLevel                INFO
  rollingSize             10M
}}

accesslog {base_dir}/logs/wp.access.log {{
  useServer               0
  logFormat               "%h %l %u %t \\"%r\\" %>s %b"
  rollingSize             50M
}}

index  {{
  useServer               0
  indexFiles              index.php, index.html
}}

scripthandler  {{
  add                     lsapi:lsphp84 php
}}

htAccess  {{
  allowOverride           31
  accessFileName          .htaccess
}}

rewrite  {{
  enable                  1
  autoLoadHtaccess        {rw_auto}
}}

context / {{
  location                {eng_dir}/
  allowBrowse             1
}}
""")

aconf = "/etc/lab-engines/apache-fpm.conf"
atxt = open(aconf).read()
if "ServerName wp.lab.internal" not in atxt:
    wp_vhost = """<VirtualHost 127.0.10.1:443>
    ServerName wp.lab.internal
    DocumentRoot /srv/lab/apache/wp
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile /etc/lab-ca/fullchain.pem
    SSLCertificateKeyFile /etc/lab-ca/server.key
    <Directory "/srv/lab/apache/wp">
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch "\\.php$">
        SetHandler "proxy:unix:/run/httpd-php84/php84-fpm.sock|fcgi://localhost"
    </FilesMatch>
</VirtualHost>

"""
    assert "<VirtualHost 127.0.10.1:80>" in atxt, "Expected <VirtualHost 127.0.10.1:80> in apache-fpm.conf"
    # Prepend BEFORE smoke.lab.internal (`ServerAlias *.lab.internal`) and AFTER LoadModule mpm_event_module!
    # Size ThreadsPerChild=64 (>= wrk -c 32) so mpm_event never hits `connections > threads + factor * idle_threads`
    # keep-alive eviction when 25+ requests are simultaneously waiting on mod_proxy_fcgi.
    mpm_tuning = """KeepAlive On
MaxKeepAliveRequests 0
KeepAliveTimeout 15
<IfModule mpm_event_module>
    ServerLimit              2
    ThreadLimit             64
    StartServers             2
    MinSpareThreads         64
    MaxSpareThreads        128
    ThreadsPerChild         64
    MaxRequestWorkers      128
    AsyncRequestWorkerFactor 4
    MaxConnectionsPerChild   0
</IfModule>

"""
    atxt = atxt.replace("<VirtualHost 127.0.10.1:80>", mpm_tuning + wp_vhost + "<VirtualHost 127.0.10.1:80>", 1)
    open(aconf, "w").write(atxt)

fpm_conf = "/opt/php84/etc/php-fpm.conf"
ftxt = open(fpm_conf).read()
ftxt = re.sub(r"(?m)^pm\s*=\s*\S+", "pm = static", ftxt)
ftxt = re.sub(r"(?m)^pm\.max_children\s*=\s*\d+", "pm.max_children = 8\npm.max_requests = 0", ftxt)
open(fpm_conf, "w").write(ftxt)
PY

chown -R labweb:labweb /opt/lsws-patched/cachedata /opt/lsws-stock/cachedata
systemctl restart php84-fpm.service apache-fpm.service ols-stock.service
restart_ols_clean ""

# ==============================================================================
# SECTION 5.1: BotChallenge (Builtin FNV-1a PoW) & AltchaChallenge (HTTPS v1)
# ==============================================================================
echo "=== [5.1] BotChallenge (Builtin PoW + BotChallengeIf + BotChallengeExempt) & AltchaChallenge ==="
WP_ROOT="/srv/lab/ols_lht/wp"
install -d -m 0755 -o labweb -g labweb \
    "${WP_ROOT}/p5_bc/webhook" \
    "${WP_ROOT}/p5_bc/checkout" \
    "${WP_ROOT}/p5_altcha"

printf 'WEBHOOK_NOTIFY_OK\n' > "${WP_ROOT}/p5_bc/webhook/notify"
printf 'WEBHOOK_PING_OK\n' > "${WP_ROOT}/p5_bc/webhook/ping"
printf 'CHECKOUT_PROTECTED_OK\n' > "${WP_ROOT}/p5_bc/checkout/index.html"
printf 'ALTCHA_PROTECTED_OK\n' > "${WP_ROOT}/p5_altcha/index.html"

cat > "${WP_ROOT}/p5_bc/.htaccess" <<'EOF'
BotChallenge On
BotChallengeProvider builtin
BotChallengeMode always
BotChallengeDifficulty 12
BotChallengeTTL 600
BotChallengeIf "%{REQUEST_URI} !~ /^\/p5_bc\/webhook\//"
BotChallengeExempt "^Stripe-Webhook/1\.0$"
EOF

cat > "${WP_ROOT}/p5_altcha/.htaccess" <<'EOF'
BotChallenge On
BotChallengeProvider altcha
BotChallengeMode always
AltchaMaxNumber 50000
AltchaTTL 600
BotChallengeTTL 600
BotChallengeMaxTries 10
EOF
chown -R labweb:labweb "${WP_ROOT}/p5_bc" "${WP_ROOT}/p5_altcha"

"$AUDIT_BIN" --strict "${WP_ROOT}/p5_bc/.htaccess" >/dev/null
"$AUDIT_BIN" --strict "${WP_ROOT}/p5_altcha/.htaccess" >/dev/null

# 5.1a Offline `litehttpd-explain` parity check (`BotChallengeIf` & `BotChallengeExempt`)
exp_wh="$("$EXPLAIN_BIN" --allow-root --format json --root "$WP_ROOT" --uri /p5_bc/webhook/ping --ua "Mozilla/5.0")"
exp_co="$("$EXPLAIN_BIN" --allow-root --format json --root "$WP_ROOT" --uri /p5_bc/checkout/index.html --ua "Mozilla/5.0")"
exp_st="$("$EXPLAIN_BIN" --allow-root --format json --root "$WP_ROOT" --uri /p5_bc/checkout/index.html --ua "Stripe-Webhook/1.0")"
python3 - "$exp_wh" "$exp_co" "$exp_st" <<'PY'
import json, sys

wh, co, st = [json.loads(x) for x in sys.argv[1:4]]
def bc_ev(rep):
    evs = [e for e in rep.get("stages", []) if e.get("directive") == "BotChallenge"]
    assert evs, f"Missing BotChallenge stage event in {rep}"
    return evs[-1]

e_wh = bc_ev(wh)
assert e_wh["outcome"] == "SKIPPED" and "BotChallengeIf" in e_wh["detail"], f"Unexpected webhook explain: {e_wh}"
e_co = bc_ev(co)
assert e_co["outcome"] == "SIMULATED", f"Unexpected checkout explain: {e_co}"
e_st = bc_ev(st)
assert e_st["outcome"] == "SKIPPED" and "BotChallengeExempt" in e_st["detail"], f"Unexpected Stripe explain: {e_st}"
print("  litehttpd-explain parity OK: webhook=SKIPPED(If), checkout=SIMULATED, Stripe-Webhook/1.0=SKIPPED(Exempt)")
PY

# 5.1b Live runtime verification: /webhook/notify exempt, /checkout/ challenged, Stripe-Webhook UA exempt, PoW solve + tamper
pow_i0="$(metric_val litehttpd_pow_issued_total)"
pow_p0="$(metric_val litehttpd_pow_passed_total)"

wh_body="$(curl -fsS --cacert "$CA_CERT" --resolve "wp.lab.internal:443:127.0.10.2" \
    -A "Mozilla/5.0" "https://wp.lab.internal/p5_bc/webhook/notify")"
[ "$wh_body" = "WEBHOOK_NOTIFY_OK" ]

st_body="$(curl -fsS --cacert "$CA_CERT" --resolve "wp.lab.internal:443:127.0.10.2" \
    -A "Stripe-Webhook/1.0" "https://wp.lab.internal/p5_bc/checkout/index.html")"
[ "$st_body" = "CHECKOUT_PROTECTED_OK" ]

co_chal="$(curl -fsS --cacert "$CA_CERT" --resolve "wp.lab.internal:443:127.0.10.2" \
    -A "Mozilla/5.0" "https://wp.lab.internal/p5_bc/checkout/index.html")"
printf '%s\n' "$co_chal" | grep -c 'function fnv' >/dev/null

python3 "$BOT_SOLVER" --insecure "https://wp.lab.internal/p5_bc/checkout/index.html"
pow_i1="$(metric_val litehttpd_pow_issued_total)"
pow_p1="$(metric_val litehttpd_pow_passed_total)"
[ "$((pow_i1 - pow_i0))" -ge 2 ]
[ "$((pow_p1 - pow_p0))" -ge 1 ]

# 5.1c Live ALTCHA v1 verification: bad solution & bad HMAC rejected, valid solve + cookie pass + replay rejected, HTTP fallback
alt_i0="$(metric_val litehttpd_altcha_issued_total)"
alt_p0="$(metric_val litehttpd_altcha_passed_total)"
alt_f0="$(metric_val litehttpd_altcha_failed_total)"
alt_r0="$(metric_val litehttpd_altcha_replay_total)"

python3 "$BOT_SOLVER" --mode altcha-bad --insecure "https://wp.lab.internal/p5_altcha/index.html"
python3 "$BOT_SOLVER" --mode altcha-replay --insecure "https://wp.lab.internal/p5_altcha/index.html"

# Plain HTTP fallback check via HTTP listener 127.0.10.2:80 (`wp.lab.internal`)
python3 "$BOT_SOLVER" --mode altcha-http "http://wp.lab.internal/p5_altcha/index.html"

alt_i1="$(metric_val litehttpd_altcha_issued_total)"
alt_p1="$(metric_val litehttpd_altcha_passed_total)"
alt_f1="$(metric_val litehttpd_altcha_failed_total)"
alt_r1="$(metric_val litehttpd_altcha_replay_total)"
[ "$((alt_i1 - alt_i0))" -ge 2 ]
[ "$((alt_p1 - alt_p0))" -ge 1 ]
[ "$((alt_f1 - alt_f0))" -ge 2 ]
[ "$((alt_r1 - alt_r0))" -ge 1 ]
echo "[PASS] 5.1 BotChallenge & AltchaChallenge: explain parity, /webhook/ & Stripe-Webhook exempt, PoW solve+tamper, ALTCHA solve+bad+replay+HTTP-fallback (pow_passed+$((pow_p1 - pow_p0)), altcha_passed+$((alt_p1 - alt_p0)), altcha_replay+$((alt_r1 - alt_r0)))"

# ==============================================================================
# SECTION 5.2: RateLimit 4 Actions + `lab_obs` Sandwich Counters + 300s TTL +
#              `litehttpd-firewalld` Stopped 30s SHM Cooldown
# ==============================================================================
echo "=== [5.2] RateLimit 4 Actions, lab_obs Packet Counters, 300s TTL Expiry & Firewalld Down Cooldown ==="
for sub in rl_deny rl_throttle rl_challenge rl_ban rl_fwdown; do
    install -d -m 0755 -o labweb -g labweb "${WP_ROOT}/${sub}"
    printf 'RL_OK_%s\n' "$sub" > "${WP_ROOT}/${sub}/index.html"
done

cat > "${WP_ROOT}/rl_deny/.htaccess" <<'EOF'
RateLimit 2/60 burst=1 action=deny
EOF
cat > "${WP_ROOT}/rl_throttle/.htaccess" <<'EOF'
RateLimit 2/60 burst=1 action=throttle
EOF
cat > "${WP_ROOT}/rl_challenge/.htaccess" <<'EOF'
BotChallenge On
BotChallengeMode on-demand
BotChallengeProvider builtin
BotChallengeDifficulty 10
RateLimit 2/60 burst=1 action=challenge
EOF
cat > "${WP_ROOT}/rl_ban/.htaccess" <<'EOF'
RateLimit 5/60 burst=2 action=ban
EOF
cat > "${WP_ROOT}/rl_fwdown/.htaccess" <<'EOF'
RateLimit 5/60 burst=2 action=ban
EOF
chown -R labweb:labweb "${WP_ROOT}"/rl_*

for sub in rl_deny rl_throttle rl_challenge rl_ban rl_fwdown; do
    "$AUDIT_BIN" --strict "${WP_ROOT}/${sub}/.htaccess" >/dev/null
done

# 5.2a action=deny (source 10.254.0.8): 1..3 -> 200, 4 -> 403
for _ in 1 2 3; do
    c="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.8 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_deny/')"
    [ "$c" = "200" ]
done
c4_deny="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.8 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_deny/')"
[ "$c4_deny" = "403" ]

# 5.2b action=throttle (source 10.254.0.9): 1..3 -> 200, 4 -> 429 + Retry-After
for _ in 1 2 3; do
    c="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.9 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_throttle/')"
    [ "$c" = "200" ]
done
c4_thr="$(ip netns exec ns-attacker curl -sS -D /tmp/rl_thr_hdr.txt -o /dev/null -w '%{http_code}' --interface 10.254.0.9 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_throttle/')"
[ "$c4_thr" = "429" ]
grep -qi '^Retry-After:' /tmp/rl_thr_hdr.txt

# 5.2c action=challenge (source 10.254.0.10): 1..3 -> 200 (RL_OK), 4 -> challenge HTML (`function fnv`)
bc_rl0="$(metric_val 'litehttpd_botchallenge_trigger_dimension_total{dimension="rate_limit"}')"
for _ in 1 2 3; do
    b="$(ip netns exec ns-attacker curl -fsS --interface 10.254.0.10 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_challenge/')"
    [ "$b" = "RL_OK_rl_challenge" ]
done
b4_chal="$(ip netns exec ns-attacker curl -fsS --interface 10.254.0.10 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_challenge/')"
printf '%s\n' "$b4_chal" | grep -c 'function fnv' >/dev/null
bc_rl1="$(metric_val 'litehttpd_botchallenge_trigger_dimension_total{dimension="rate_limit"}')"
[ "$((bc_rl1 - bc_rl0))" -ge 1 ]

# 5.2d `RateLimit 5/60 burst=2 action=ban` (source 10.254.0.2): pre-ban lab_obs, 8th req 429+ban, isolation window, 300s TTL expiry
uds_unblock_ip "10.254.0.2" || true
sleep 1

fw_esc0="$(metric_val litehttpd_ratelimit_firewall_escalations_total)"
pre_b0="$(read_obs_pkts pre_drop)"
post_b0="$(read_obs_pkts post_drop)"

for _ in $(seq 1 7); do
    c="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.2 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_ban/')"
    [ "$c" = "200" ]
done
pre_b1="$(read_obs_pkts pre_drop)"
post_b1="$(read_obs_pkts post_drop)"
delta_pre_allow=$((pre_b1 - pre_b0))
delta_post_allow=$((post_b1 - post_b0))
echo "  5.2d pre-ban reqs 1..7: HTTP 200, delta_pre_drop=${delta_pre_allow}, delta_post_drop=${delta_post_allow}"
[ "$delta_pre_allow" -gt 0 ]
[ "$delta_post_allow" -eq "$delta_pre_allow" ]

c8_ban="$(ip netns exec ns-attacker curl -sS -D /tmp/rl_ban_hdr.txt -o /dev/null -w '%{http_code}' --interface 10.254.0.2 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_ban/')"
[ "$c8_ban" = "429" ]
grep -qi '^Retry-After: 300' /tmp/rl_ban_hdr.txt
sleep 1

fw_esc1="$(metric_val litehttpd_ratelimit_firewall_escalations_total)"
[ "$((fw_esc1 - fw_esc0))" -eq 1 ]
nft list set inet litehttpd blocked4 | grep -c '10\.254\.0\.2' >/dev/null

BAN_APPLIED_MONO="$(awk '{print int($1)}' /proc/uptime)"

# Isolation probe window while 10.254.0.2 is kernel-dropped in `inet litehttpd` (priority -1)
alog_lines0="$(wc -l < /opt/lsws-patched/logs/wp.access.log 2>/dev/null || echo 0)"
pre_d0="$(read_obs_pkts pre_drop)"
post_d0="$(read_obs_pkts post_drop)"
if ip netns exec ns-attacker curl -fsS --interface 10.254.0.2 --connect-timeout 2 --max-time 3 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_ban/' >/dev/null 2>&1; then
    echo "FATAL: banned IP 10.254.0.2 unexpectedly connected during ban window!" >&2
    exit 1
fi
pre_d1="$(read_obs_pkts pre_drop)"
post_d1="$(read_obs_pkts post_drop)"
alog_lines1="$(wc -l < /opt/lsws-patched/logs/wp.access.log 2>/dev/null || echo 0)"
delta_pre_ban=$((pre_d1 - pre_d0))
delta_post_ban=$((post_d1 - post_d0))
echo "  5.2d active-ban window: delta_pre_drop=${delta_pre_ban}, delta_post_drop=${delta_post_ban}, access_log_delta=$((alog_lines1 - alog_lines0))"
[ "$delta_pre_ban" -ge 1 ]
[ "$delta_post_ban" -eq 0 ]
[ "$((alog_lines1 - alog_lines0))" -eq 0 ]

# While waiting out the remaining 300s nftables TTL for 10.254.0.2, execute 5.2e (firewalld stopped cooldown on 10.254.0.7)!
echo "  5.2e Testing litehttpd-firewalld stopped 30s SHM cooldown from 10.254.0.7..."
fw_err0="$(metric_val litehttpd_firewalld_notify_errors_total)"
systemctl stop litehttpd-firewalld.service
for _ in $(seq 1 7); do
    c="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.7 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_fwdown/')"
    [ "$c" = "200" ]
done
# Requests 8..12 with firewalld down must return 429 quickly (<1s total, zero UDS retry hang)
t_fw0="$(python3 -c 'import time; print(time.monotonic())')"
for _ in $(seq 8 12); do
    c="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.7 \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_fwdown/')"
    [ "$c" = "429" ]
done
t_fw1="$(python3 -c 'import time; print(time.monotonic())')"
fwdown_elapsed="$(python3 -c "print(f'{${t_fw1} - ${t_fw0}:.3f}')")"
python3 -c "assert (${t_fw1} - ${t_fw0}) < 2.5, 'Worker stalled on dead firewalld UDS!'"
systemctl start litehttpd-firewalld.service
# Wait for firewalld HTTP metrics listener, then verify notify_errors incremented by EXACTLY 1 (not 5!)
for _ in $(seq 1 20); do curl -fsS "$METRICS_URL" >/dev/null 2>&1 && break; sleep 0.25; done
fw_err1="$(metric_val litehttpd_firewalld_notify_errors_total)"
[ "$((fw_err1 - fw_err0))" -eq 1 ]
echo "  5.2e firewalld-down 5-burst completed in ${fwdown_elapsed}s (notify_errors+$((fw_err1 - fw_err0)) == 1, SHM 30s cooldown verified)"

# Wait remaining seconds for 10.254.0.2's 300s nftables timeout to expire naturally
NOW_MONO="$(awk '{print int($1)}' /proc/uptime)"
ELAPSED_BAN=$((NOW_MONO - BAN_APPLIED_MONO))
REM_WAIT=$((305 - ELAPSED_BAN))
if [ "$REM_WAIT" -gt 0 ]; then
    echo "  5.2d Waiting ${REM_WAIT}s for natural 300s nftables TTL expiry of 10.254.0.2..."
    while [ "$REM_WAIT" -gt 0 ]; do
        step=$((REM_WAIT > 30 ? 30 : REM_WAIT))
        sleep "$step"
        REM_WAIT=$((REM_WAIT - step))
        echo "    TTL countdown: ${REM_WAIT}s remaining..."
    done
fi

if nft list set inet litehttpd blocked4 | grep -c '10\.254\.0\.2' >/dev/null; then
    echo "FATAL: 10.254.0.2 still present in nftables blocked4 after >305s TTL!" >&2
    exit 1
fi

pre_exp0="$(read_obs_pkts pre_drop)"
post_exp0="$(read_obs_pkts post_drop)"
c_after_ttl="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.2 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' 'https://wp.lab.internal/rl_ban/')"
pre_exp1="$(read_obs_pkts pre_drop)"
post_exp1="$(read_obs_pkts post_drop)"
delta_pre_exp=$((pre_exp1 - pre_exp0))
delta_post_exp=$((post_exp1 - post_exp0))
echo "  5.2d post-300s-TTL probe: HTTP ${c_after_ttl}, delta_pre_drop=${delta_pre_exp}, delta_post_drop=${delta_post_exp}"
[ "$c_after_ttl" = "200" ]
[ "$delta_pre_exp" -gt 0 ]
[ "$delta_post_exp" -eq "$delta_pre_exp" ]
echo "[PASS] 5.2 RateLimit: deny(403), throttle(429+Retry-After), challenge(PoW), ban(lab_obs pre=${delta_pre_ban}/post=0 -> 300s TTL recovery HTTP 200), firewalld-down cooldown(${fwdown_elapsed}s)"

# ==============================================================================
# SECTION 5.3: v2.11.0 `.htaccess.sig` Ed25519 Policy Integrity
# ==============================================================================
echo "=== [5.3] v2.11.0 Ed25519 .htaccess.sig Policy Integrity (verify / enforce-root / fail-closed / LKG) ==="
install -d -m 0755 -o root -g root /etc/litehttpd /root/phase5/keys
rm -rf "${WP_ROOT}/pol_sub"
rm -f "${WP_ROOT}/.htaccess" "${WP_ROOT}/.htaccess.sig"
install -d -m 0755 -o labweb -g labweb "${WP_ROOT}/pol_sub"
printf 'POL_SUB_OK\n' > "${WP_ROOT}/pol_sub/probe.txt"

cat > "${WP_ROOT}/.htaccess" <<'EOF'
Header set X-Policy-Root "signed-root-v1"
EOF
cat > "${WP_ROOT}/pol_sub/.htaccess" <<'EOF'
Header set X-Policy-State "signed-v1"
EOF
chown -R labweb:labweb "${WP_ROOT}/.htaccess" "${WP_ROOT}/pol_sub"

"$POLICY_BIN" keygen --kid p5-ed25519-k1 \
    --private-out /root/phase5/keys/policy.key \
    --public-out /etc/litehttpd/policy-pubkeys.conf --force
chmod 0644 /etc/litehttpd/policy-pubkeys.conf
chown root:root /etc/litehttpd/policy-pubkeys.conf

"$POLICY_BIN" sign --key /root/phase5/keys/policy.key \
    --root "$WP_ROOT" --domain wp.lab.internal --version 1 "${WP_ROOT}/.htaccess"
"$POLICY_BIN" sign --key /root/phase5/keys/policy.key \
    --root "$WP_ROOT" --domain wp.lab.internal --version 1 "${WP_ROOT}/pol_sub/.htaccess"
"$POLICY_BIN" manifest-gen --root "$WP_ROOT" --domain wp.lab.internal \
    --out /etc/litehttpd/policy-manifest.conf
chmod 0644 /etc/litehttpd/policy-manifest.conf
chown root:root /etc/litehttpd/policy-manifest.conf

"$POLICY_BIN" verify --keyring /etc/litehttpd/policy-pubkeys.conf \
    --root "$WP_ROOT" --domain wp.lab.internal \
    --manifest /etc/litehttpd/policy-manifest.conf "${WP_ROOT}/.htaccess" >/dev/null
"$POLICY_BIN" verify --keyring /etc/litehttpd/policy-pubkeys.conf \
    --root "$WP_ROOT" --domain wp.lab.internal \
    --manifest /etc/litehttpd/policy-manifest.conf "${WP_ROOT}/pol_sub/.htaccess" >/dev/null

# 5.3a `verify` + `fail-closed`: valid signed subdir (uncached by wait_ols_ready) -> 200 + verified_total+1; tampered -> 500/403 + failed_total+1
POLICY_ENV_FC="Environment=LITEHTTPD_POLICY_SIGNING=verify\nEnvironment=LITEHTTPD_ON_POLICY_ERROR=fail-closed\nEnvironment=LITEHTTPD_POLICY_PUBKEY_FILE=/etc/litehttpd/policy-pubkeys.conf\nEnvironment=LITEHTTPD_POLICY_MANIFEST_FILE=/etc/litehttpd/policy-manifest.conf\nEnvironment=LITEHTTPD_POLICY_DOMAIN=wp.lab.internal"
restart_ols_clean "$POLICY_ENV_FC"

pv0="$(metric_val litehttpd_policy_sig_verified_total)"
pf0="$(metric_val litehttpd_policy_sig_failed_total)"

c_pol_ok="$(curl -sS -D /tmp/pol_hdr1.txt -o /dev/null -w '%{http_code}' \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/pol_sub/probe.txt')"
[ "$c_pol_ok" = "200" ]
grep -qi '^X-Policy-State: signed-v1' /tmp/pol_hdr1.txt
pv1="$(metric_val litehttpd_policy_sig_verified_total)"
[ "$((pv1 - pv0))" -ge 1 ]

# Tamper `pol_sub/.htaccess` with injected malicious RewriteRule without re-signing (advance mtime first)
sleep 1.1
cat >> "${WP_ROOT}/pol_sub/.htaccess" <<'EOF'
RewriteEngine On
RewriteRule ^probe\.txt$ https://evil.example/pwn [R=302,L]
EOF
c_pol_tamper_fc="$(curl -sS -D /tmp/pol_hdr_fc.txt -o /dev/null -w '%{http_code}' \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/pol_sub/probe.txt')"
# Must fail closed (403 or 500) and NEVER emit 302 to evil.example!
case "$c_pol_tamper_fc" in
    403|500|503) ;;
    *) echo "FATAL: tampered .htaccess under fail-closed returned ${c_pol_tamper_fc}!" >&2; exit 1 ;;
esac
if grep -qi 'evil\.example' /tmp/pol_hdr_fc.txt; then
    echo "FATAL: malicious injected RewriteRule executed despite bad signature!" >&2
    exit 1
fi
pf1="$(metric_val litehttpd_policy_sig_failed_total)"
[ "$((pf1 - pf0))" -ge 1 ]

# 5.3b Clean root v1, test `enforce-root` + `last-known-good`: prime LKG in all workers, tamper -> serves LKG v1 (200) & increments lkg_fallback_total!
rm -rf "${WP_ROOT}/pol_sub"
cat > "${WP_ROOT}/.htaccess" <<'EOF'
Header set X-Policy-State "signed-v1"
EOF
chown labweb:labweb "${WP_ROOT}/.htaccess"
"$POLICY_BIN" sign --key /root/phase5/keys/policy.key \
    --root "$WP_ROOT" --domain wp.lab.internal --version 2 "${WP_ROOT}/.htaccess"
"$POLICY_BIN" manifest-gen --root "$WP_ROOT" --domain wp.lab.internal \
    --out /etc/litehttpd/policy-manifest.conf
chmod 0644 /etc/litehttpd/policy-manifest.conf
chown root:root /etc/litehttpd/policy-manifest.conf

POLICY_ENV_LKG="Environment=LITEHTTPD_POLICY_SIGNING=enforce-root\nEnvironment=LITEHTTPD_ON_POLICY_ERROR=last-known-good\nEnvironment=LITEHTTPD_POLICY_PUBKEY_FILE=/etc/litehttpd/policy-pubkeys.conf\nEnvironment=LITEHTTPD_POLICY_MANIFEST_FILE=/etc/litehttpd/policy-manifest.conf\nEnvironment=LITEHTTPD_POLICY_DOMAIN=wp.lab.internal"
restart_ols_clean "$POLICY_ENV_LKG"

# Prime LKG entry across all OLS workers
for _ in $(seq 1 16); do
    c_prime="$(curl -sS -o /dev/null -w '%{http_code}' \
        --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/health.txt')"
    [ "$c_prime" = "200" ]
done

lkg0="$(metric_val litehttpd_policy_lkg_fallback_total)"
pf2="$(metric_val litehttpd_policy_sig_failed_total)"

sleep 1.1
cat >> "${WP_ROOT}/.htaccess" <<'EOF'
Header set X-Policy-State "TAMPERED-EVIL"
RewriteEngine On
RewriteRule ^health\.txt$ https://evil.example/pwn [R=302,L]
EOF

c_pol_lkg="$(curl -sS -D /tmp/pol_hdr_lkg.txt -o /dev/null -w '%{http_code}' \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/health.txt')"
[ "$c_pol_lkg" = "200" ]
grep -qi '^X-Policy-State: signed-v1' /tmp/pol_hdr_lkg.txt
if grep -qi 'TAMPERED-EVIL\|evil\.example' /tmp/pol_hdr_lkg.txt; then
    echo "FATAL: tampered directives leaked under last-known-good!" >&2
    exit 1
fi
lkg1="$(metric_val litehttpd_policy_lkg_fallback_total)"
pf3="$(metric_val litehttpd_policy_sig_failed_total)"
[ "$((lkg1 - lkg0))" -ge 1 ]
[ "$((pf3 - pf2))" -ge 1 ]

rm -f "${WP_ROOT}/.htaccess" "${WP_ROOT}/.htaccess.sig" /etc/litehttpd/policy-pubkeys.conf /etc/litehttpd/policy-manifest.conf
echo "[PASS] 5.3 Ed25519 Policy Integrity: verify+enforce-root OK, fail-closed(${c_pol_tamper_fc}), LKG fallback(200 signed-v1, lkg_fallback+$((lkg1 - lkg0)))"

# ==============================================================================
# SECTION 5.4: v2.12.0 `VerifiedBot` + `AIPolicyVerify` + Dual Replay Gates +
#              Live 7-Feed `litehttpd-update-verified-bots`
# ==============================================================================
echo "=== [5.4] v2.12.0 VerifiedBot + AIPolicyVerify (RFC 9421 Ed25519 + Nonce Replay + Live Feed Sync) ==="
"$POLICY_BIN" bot-keygen --kid test-ed25519-k1 --bot gptbot \
    --private-out /root/phase5/keys/gptbot.key \
    --public-out /root/phase5/keys/gptbot.pub --force

GPTBOT_KEY_LINE="$(cat /root/phase5/keys/gptbot.pub)"
cat > /etc/litehttpd/test-verified-bots.conf <<EOF
bot googlebot category=search ua=Googlebot
cidr 10.254.0.3/32 bot=googlebot

bot gptbot category=ai-train ua=GPTBot agent="https://openai.com/gptbot"
${GPTBOT_KEY_LINE}
cidr 10.254.0.4/32 bot=gptbot
EOF
chown root:root / /etc /etc/litehttpd /etc/litehttpd/test-verified-bots.conf
chmod 0755 /etc/litehttpd
chmod 0644 /etc/litehttpd/test-verified-bots.conf

# Precheck 1: CLI bundle verification
"$POLICY_BIN" bot-verify-bundle /etc/litehttpd/test-verified-bots.conf

# Precheck 2: Independent Python O_NOFOLLOW root-ownership & mode-0022 chain check
python3 - <<'PY'
import os, stat

chain = ["/", "/etc", "/etc/litehttpd", "/etc/litehttpd/test-verified-bots.conf"]
for p in chain:
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    assert st.st_uid == 0, f"{p} not owned by uid 0 (got {st.st_uid})"
    assert (st.st_mode & 0o022) == 0, f"{p} is group/world-writable ({oct(st.st_mode)})"
print("  O_NOFOLLOW root ownership chain check PASSED for /etc/litehttpd/test-verified-bots.conf")
PY

install -d -m 0755 -o labweb -g labweb "${WP_ROOT}/ai-spoof-deny" "${WP_ROOT}/ai-strict"
printf 'AI_SPOOF_DENY_OK\n' > "${WP_ROOT}/ai-spoof-deny/index.html"
printf 'AI_STRICT_OK\n' > "${WP_ROOT}/ai-strict/index.html"

# Fixture 5.4a (`/ai-spoof-deny/`)
cat > "${WP_ROOT}/ai-spoof-deny/.htaccess" <<'EOF'
VerifiedBot On
VerifiedBotNonceReplay On
VerifiedBotMaxWindow 300
VerifiedBotSigPolicy strict
AIPolicy search=allow ai-train=allow ai-input=allow
AIPolicyVerify spoof-deny
Header always set X-VB-Bot "%{VERIFIED_BOT}e"
Header always set X-VB-Method "%{VERIFIED_BOT_METHOD}e"
Header always set X-VB-Spoofed "%{VERIFIED_BOT_SPOOFED}e"
EOF

# Fixture 5.4b (`/ai-strict/`)
cat > "${WP_ROOT}/ai-strict/.htaccess" <<'EOF'
VerifiedBot On
VerifiedBotNonceReplay On
VerifiedBotMaxWindow 300
VerifiedBotSigPolicy strict
AIPolicy search=allow ai-train=allow ai-input=allow
AIPolicyVerify require-verified
Header always set X-VB-Bot "%{VERIFIED_BOT}e"
Header always set X-VB-Method "%{VERIFIED_BOT_METHOD}e"
Header always set X-Bot-Reasons "%{BOT_SCORE_REASONS}e"
<If "%{ENV:BOT_SCORE_REASONS} =~ /invalid_bot_signature/">
    Require all denied
</If>
EOF
chown -R labweb:labweb "${WP_ROOT}/ai-spoof-deny" "${WP_ROOT}/ai-strict"

"$AUDIT_BIN" --strict "${WP_ROOT}/ai-spoof-deny/.htaccess" >/dev/null
"$AUDIT_BIN" --strict "${WP_ROOT}/ai-strict/.htaccess" >/dev/null

restart_ols_clean "Environment=LITEHTTPD_VERIFIED_BOTS_FILE=/etc/litehttpd/test-verified-bots.conf"

# Verify LITEHTTPD_VERIFIED_BOTS_FILE in live OLS worker /proc/<pid>/environ
python3 - <<'PY'
import subprocess
cg = subprocess.check_output(
    ["systemctl", "show", "-p", "ControlGroup", "--value", "ols-patched.service"], text=True
).strip()
pids = [p.strip() for p in open(f"/sys/fs/cgroup{cg}/cgroup.procs") if p.strip()]
checked = 0
for p in pids:
    comm = open(f"/proc/{p}/comm").read()
    cmd = open(f"/proc/{p}/cmdline", "rb").read().decode("utf-8", "replace")
    if ("openlitespeed" in comm or "litespeed" in comm) and "lscgid" not in cmd:
        envs = {e.decode("utf-8", "replace") for e in open(f"/proc/{p}/environ", "rb").read().split(b"\0") if e}
        assert "LITEHTTPD_VERIFIED_BOTS_FILE=/etc/litehttpd/test-verified-bots.conf" in envs, f"PID {p} missing env"
        checked += 1
assert checked >= 2
print(f"  Verified LITEHTTPD_VERIFIED_BOTS_FILE in {checked} OLS PIDs")
PY

vb_cidr0="$(metric_val litehttpd_verified_bot_cidr_total)"
vb_rfc0="$(metric_val litehttpd_verified_bot_rfc9421_total)"
vb_spf0="$(metric_val litehttpd_verified_bot_spoofed_total)"
vb_rep0="$(metric_val litehttpd_verified_bot_replay_blocked_total)"

# 5.4a-(1): 10.254.0.3 Googlebot CIDR verified -> 200
c_gb="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_gb.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.3 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' \
    'https://wp.lab.internal/ai-spoof-deny/')"
[ "$c_gb" = "200" ]
grep -qi '^X-VB-Method: cidr' /tmp/vb_gb.hdr
[ "$(($(metric_val litehttpd_verified_bot_cidr_total) - vb_cidr0))" -ge 1 ]

# 5.4a-(2): 10.254.0.5 GPTBot signed with Ed25519 + nonce="spoof-n1" -> 200
"$POLICY_BIN" bot-sign --key /root/phase5/keys/gptbot.key \
    --authority wp.lab.internal --scheme https --method GET --uri /ai-spoof-deny/ \
    --signature-agent 'https://openai.com/gptbot' --nonce spoof-n1 --expires +180s > /tmp/sig_hdrs_a.txt
mapfile -t SIG_HDRS_A < /tmp/sig_hdrs_a.txt
[ "${#SIG_HDRS_A[@]}" -eq 3 ]
CURL_SIG_A=()
for h in "${SIG_HDRS_A[@]}"; do CURL_SIG_A+=(-H "$h"); done

c_gpt1="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_gpt1.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.5 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.0; +https://openai.com/gptbot)' \
    "${CURL_SIG_A[@]}" 'https://wp.lab.internal/ai-spoof-deny/')"
[ "$c_gpt1" = "200" ]
grep -qi '^X-VB-Bot: gptbot' /tmp/vb_gpt1.hdr
grep -qi '^X-VB-Method: rfc9421' /tmp/vb_gpt1.hdr

# 5.4a-(3): Replay exact same nonce="spoof-n1" from 10.254.0.5 AND from official CIDR 10.254.0.4 -> MUST NOT fall back to CIDR, 403!
c_gpt_rep1="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_rep1.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.5 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.0; +https://openai.com/gptbot)' \
    "${CURL_SIG_A[@]}" 'https://wp.lab.internal/ai-spoof-deny/')"
[ "$c_gpt_rep1" = "403" ]
grep -qi '^X-VB-Spoofed: 1' /tmp/vb_rep1.hdr

c_gpt_rep_cidr="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_repcidr.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.4 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.0; +https://openai.com/gptbot)' \
    "${CURL_SIG_A[@]}" 'https://wp.lab.internal/ai-spoof-deny/')"
[ "$c_gpt_rep_cidr" = "403" ]
grep -qi '^X-VB-Spoofed: 1' /tmp/vb_repcidr.hdr

# 5.4a-(4): Unsigned spoofed Googlebot from 10.254.0.5 -> 403
c_spoof_unsigned="$(ip netns exec ns-attacker curl -sS -o /dev/null -w '%{http_code}' --interface 10.254.0.5 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' \
    'https://wp.lab.internal/ai-spoof-deny/')"
[ "$c_spoof_unsigned" = "403" ]

# 5.4b (`/ai-strict/`): GenericClient/1.0 from 10.254.0.6 signed for `/ai-strict/` with nonce="strict-n1" -> 1st 200, 2nd replay -> 403 via `<If>`!
"$POLICY_BIN" bot-sign --key /root/phase5/keys/gptbot.key \
    --authority wp.lab.internal --scheme https --method GET --uri /ai-strict/ \
    --signature-agent 'https://openai.com/gptbot' --nonce strict-n1 --expires +180s > /tmp/sig_hdrs_b.txt
mapfile -t SIG_HDRS_B < /tmp/sig_hdrs_b.txt
[ "${#SIG_HDRS_B[@]}" -eq 3 ]
CURL_SIG_B=()
for h in "${SIG_HDRS_B[@]}"; do CURL_SIG_B+=(-H "$h"); done

c_strict1="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_strict1.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.6 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'GenericClient/1.0' "${CURL_SIG_B[@]}" 'https://wp.lab.internal/ai-strict/')"
[ "$c_strict1" = "200" ]
grep -qi '^X-VB-Bot: gptbot' /tmp/vb_strict1.hdr

c_strict_rep="$(ip netns exec ns-attacker curl -sS -D /tmp/vb_strict2.hdr -o /dev/null -w '%{http_code}' --interface 10.254.0.6 \
    --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:10.254.0.1' \
    -A 'GenericClient/1.0' "${CURL_SIG_B[@]}" 'https://wp.lab.internal/ai-strict/')"
[ "$c_strict_rep" = "403" ]
grep -qi 'invalid_bot_signature' /tmp/vb_strict2.hdr

vb_rfc1="$(metric_val litehttpd_verified_bot_rfc9421_total)"
vb_spf1="$(metric_val litehttpd_verified_bot_spoofed_total)"
vb_rep1="$(metric_val litehttpd_verified_bot_replay_blocked_total)"
[ "$((vb_rfc1 - vb_rfc0))" -ge 2 ]
[ "$((vb_spf1 - vb_spf0))" -ge 3 ]
[ "$((vb_rep1 - vb_rep0))" -ge 3 ]

# 5.4c Live 7-feed `litehttpd-update-verified-bots` atomic bundle sync
# (Fetch reachable official HTTPS feeds live; fall back to PVE cache for GFW-blocked domains)
rm -f /etc/litehttpd/verified-bots.conf /etc/litehttpd/verified-bots.local.conf
if ! "$UPDATE_VB_BIN" --out /etc/litehttpd/verified-bots.conf 2>/tmp/vb-live-err.log; then
    echo "  Direct 7-feed sync hit regional network block; staging hybrid live + cached official feeds..."
    rm -rf /tmp/p5-vb-feeds
    install -d -m 0700 -o root -g root /tmp/p5-vb-feeds
    for pair in \
        "googlebot.json|https://developers.google.com/static/crawling/ipranges/common-crawlers.json" \
        "bingbot.json|https://www.bing.com/toolbox/bingbot.json" \
        "gptbot.json|https://openai.com/gptbot.json" \
        "oai-searchbot.json|https://openai.com/searchbot.json" \
        "chatgpt-user.json|https://openai.com/chatgpt-user.json" \
        "applebot.json|https://search.developer.apple.com/applebot.json" \
        "perplexitybot.json|https://www.perplexity.ai/perplexitybot.json"; do
        fn="${pair%%|*}"
        furl="${pair##*|}"
        if ! curl --proto '=https' --tlsv1.2 --max-redirs 0 --connect-timeout 6 --max-time 12 \
            -fsS -o "/tmp/p5-vb-feeds/${fn}" "$furl" 2>/dev/null; then
            curl -fsSL -o "/tmp/p5-vb-feeds/${fn}" "http://192.168.2.2:18888/pkg-cache/verified-bot-feeds/${fn}"
        fi
        chown root:root "/tmp/p5-vb-feeds/${fn}"
        chmod 0600 "/tmp/p5-vb-feeds/${fn}"
    done
    "$UPDATE_VB_BIN" --offline-fixture-dir /tmp/p5-vb-feeds --out /etc/litehttpd/verified-bots.conf
    rm -rf /tmp/p5-vb-feeds
fi
"$POLICY_BIN" bot-verify-bundle /etc/litehttpd/verified-bots.conf

restart_ols_clean ""
echo "[PASS] 5.4 VerifiedBot + AIPolicyVerify: CIDR+RFC9421(+$((vb_rfc1 - vb_rfc0))), cross-CIDR & GenericClient nonce replay 403(+$((vb_rep1 - vb_rep0))), live 7-feed sync OK"

# ==============================================================================
# SECTION 5.5A: Identical-Mechanism Sanitizer Gate (ASan/LSan/UBSan)
#   Step 1: `selftest` (-DLHT_LSAN_SELFTEST=1) positive control proves a 64-byte
#           worker leak inside `litehttpd_htaccess.so` is caught at worker exit.
#   Step 2: `gate` (-DLHT_LSAN_SELFTEST=0) with 100% identical sentinel code runs
#           2,400+ mixed-feature requests across all workers and proves 0 leaks
#           and 0 ASan/UBSan errors across every worker PID!
# ==============================================================================
echo "=== [5.5A] Identical-Mechanism ASan/LSan/UBSan Sentinel Gate (selftest -> 2,400+ req gate) ==="
if [[ "$OS_FAMILY" == "rhel" ]]; then
    dnf -y install libasan libubsan >/tmp/p5-asan-pkg.log 2>&1 || {
        tail -n 25 /tmp/p5-asan-pkg.log >&2
        exit 1
    }
fi

ASAN_SRC="/opt/lab-build/litehttpd-asan"
rm -rf "$ASAN_SRC"
cp -a /opt/lab-build/litehttpd "$ASAN_SRC"

# Inject identical exit sentinel file (`src/lht_lsan_sentinel.c`) + compile-time `#if LHT_LSAN_SELFTEST`
# Note: OpenLiteSpeed 1.9.5 `src/main.cpp` defines `int ls_lsan_off = 1;` and
# `extern "C" int __lsan_is_turned_off() { return ls_lsan_off; }`, which silently
# disables LeakSanitizer unless `ls_lsan_off` is cleared to `0`!
cat > "${ASAN_SRC}/src/lht_lsan_sentinel.c" <<'EOF'
#include <dlfcn.h>
#include <sanitizer/lsan_interface.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void lht_lsan_enable_ols_hook(void)
{
    int *p_lsan_off = (int *)dlsym(RTLD_DEFAULT, "ls_lsan_off");
    if (p_lsan_off)
        *p_lsan_off = 0;
}

__attribute__((destructor)) static void lht_lsan_worker_exit_sentinel(void)
{
    const char *sdir = getenv("LHT_ASAN_SENTINEL_DIR");
    if (!sdir || !sdir[0])
        return;
    /* OLS master runs as root (euid 0); workers run as unprivileged labweb. */
    if (geteuid() == 0)
        return;
    int *p_lsan_off = (int *)dlsym(RTLD_DEFAULT, "ls_lsan_off");
    if (p_lsan_off)
        *p_lsan_off = 0;
    int leak_rc = __lsan_do_recoverable_leak_check();
    char path[256];
    snprintf(path, sizeof(path), "%s/sentinel.%d", sdir, (int)getpid());
    FILE *fp = fopen(path, "w");
    if (fp) {
        fprintf(fp, "pid=%d leak_rc=%d lsan_off_found=%d\n", (int)getpid(), leak_rc,
                p_lsan_off != NULL ? 1 : 0);
        fclose(fp);
    }
}
EOF

python3 - "${ASAN_SRC}/CMakeLists.txt" "${ASAN_SRC}/src/mod_htaccess.c" <<'PY'
import sys

cmake_path, mod_path = sys.argv[1:3]
ct = open(cmake_path).read()
assert "src/mod_htaccess.c" in ct
ct = ct.replace("src/mod_htaccess.c", "src/mod_htaccess.c\n    src/lht_lsan_sentinel.c", 1)
open(cmake_path, "w").write(ct)

mt = open(mod_path).read()
needle = "static int on_uri_map(lsi_session_t *session)\n{"
inject = needle + """
#if defined(LHT_LSAN_SELFTEST) && LHT_LSAN_SELFTEST
    {
        int st_len = 0;
        const char *st_hdr =
            lsi_session_get_req_header_by_name(session, "X-Lht-Lsan-Selftest", 19, &st_len);
        if (st_hdr && st_len == 1 && st_hdr[0] == '1') {
            volatile char *leak_probe = (volatile char *)malloc(64);
            if (leak_probe)
                leak_probe[0] = 'L';
        }
    }
#endif
"""
assert needle in mt, "Could not locate on_uri_map in mod_htaccess.c"
open(mod_path, "w").write(mt.replace(needle, inject, 1))
PY

build_asan_variant() {
    local tag="$1"
    local selftest_flag="$2"
    local bdir="${ASAN_SRC}/build-${tag}"
    rm -rf "$bdir"
    cmake -S "$ASAN_SRC" -B "$bdir" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_FLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined -DLHT_LSAN_SELFTEST=${selftest_flag} -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Werror" \
        -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address,undefined" \
        -DBUILD_TESTING=OFF >"/tmp/cmake-asan-${tag}.log" 2>&1
    cmake --build "$bdir" -j 3 --target litehttpd_htaccess >"/tmp/build-asan-${tag}.log" 2>&1
    local dst_so="/opt/lsws-patched/modules/litehttpd_htaccess.so.asan_${tag}"
    install -m 0755 "${bdir}/litehttpd_htaccess.so" "$dst_so"
    if [[ "$OS_FAMILY" == "rhel" ]] && command -v restorecon >/dev/null 2>&1; then
        restorecon -v "$dst_so" >/dev/null 2>&1 || true
    fi
}

build_asan_variant "selftest" "1"
build_asan_variant "gate" "0"

# Resolve the real ELF SONAME library (e.g. /lib64/libasan.so.8 -> libasan.so.8.0.0)
# from the linked module via ldd rather than `gcc -print-file-name=libasan.so`,
# which on RHEL/AlmaLinux GCC 14 points to a plain-text GNU ld INPUT() script!
LIBASAN_PATH="$(ldd /opt/lsws-patched/modules/litehttpd_htaccess.so.asan_gate | awk '/libasan\.so/ && $3 ~ /^\// {print $3; exit}')"
if [ -z "$LIBASAN_PATH" ] || [ ! -e "$LIBASAN_PATH" ]; then
    LIBASAN_PATH="$(ldconfig -p | awk '/libasan\.so\./ && !found {print $NF; found=1}')"
fi
[ -n "$LIBASAN_PATH" ] && [ -e "$LIBASAN_PATH" ]
LIBASAN_REAL="$(readlink -f "$LIBASAN_PATH")"
python3 -c 'import sys; d=open(sys.argv[1],"rb").read(4); assert d==b"\x7fELF", f"Not an ELF DSO: {sys.argv[1]} ({d!r})"' "$LIBASAN_REAL"
echo "  Using libasan ELF runtime: ${LIBASAN_REAL}"

# Build tiny helper DSO that strips LD_PRELOAD immediately after openlitespeed
# maps libasan so forked OLS workers retain ASan/LSan while execve() children
# (lscgid -> /opt/php84/bin/lsphp, usermod) run natively without hanging!
PRELOAD_CLEAN_SO="/opt/lsws-patched/modules/liblht_preload_clean.so"
cat > "${ASAN_SRC}/preload_clean.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>

__attribute__((constructor)) static void lht_strip_preload_in_ols(void)
{
    if (program_invocation_short_name &&
        (strcmp(program_invocation_short_name, "openlitespeed") == 0 ||
         strcmp(program_invocation_short_name, "litespeed") == 0)) {
        unsetenv("LD_PRELOAD");
    }
}
EOF
gcc -O2 -shared -fPIC "${ASAN_SRC}/preload_clean.c" -o "$PRELOAD_CLEAN_SO"
chmod 0755 "$PRELOAD_CLEAN_SO"
if [[ "$OS_FAMILY" == "rhel" ]] && command -v restorecon >/dev/null 2>&1; then
    restorecon -v "$PRELOAD_CLEAN_SO" >/dev/null 2>&1 || true
fi

activate_asan_so_and_start() {
    local tag="$1"
    local dst_so="/opt/lsws-patched/modules/litehttpd_htaccess.so.asan_${tag}"
    local sha
    sha="$(sha256sum "$dst_so" | awk '{print $1}')"

    systemctl stop ols-patched.service 2>/dev/null || true
    rm -rf "$ASAN_LOG_DIR"
    install -d -m 0775 -o labweb -g labweb "$ASAN_LOG_DIR"
    if [[ "$OS_FAMILY" == "rhel" ]] && command -v restorecon >/dev/null 2>&1; then
        restorecon -Rv "$ASAN_LOG_DIR" >/dev/null 2>&1 || true
    fi

    ln -sfn "litehttpd_htaccess.so.asan_${tag}" /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp
    mv -Tf /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp /opt/lsws-patched/modules/litehttpd_htaccess.so

    mkdir -p /etc/systemd/system/ols-patched.service.d
    cat > /etc/systemd/system/ols-patched.service.d/90-p5.conf <<EOF
[Service]
Environment=LHT_ASAN_SENTINEL_DIR=${ASAN_LOG_DIR}
Environment=ASAN_OPTIONS=verify_asan_link_order=0:detect_odr_violation=0:alloc_dealloc_mismatch=0:new_delete_type_mismatch=0:detect_leaks=1:halt_on_error=0:fast_unwind_on_malloc=0:log_path=${ASAN_LOG_DIR}/asan
Environment=LSAN_OPTIONS=report_objects=1:exitcode=0
Environment=UBSAN_OPTIONS=print_stacktrace=1:log_path=${ASAN_LOG_DIR}/ubsan
ExecStart=
ExecStart=/usr/bin/env LD_PRELOAD=${LIBASAN_REAL}:${PRELOAD_CLEAN_SO} /opt/lsws-patched/bin/openlitespeed
EOF
    systemctl daemon-reload
    rm -rf /run/ols-patched-shm/* /opt/lsws-patched/cachedata/* /opt/lsws-patched/tmp/lsphp84.sock*
    if ! systemctl start ols-patched.service; then
        journalctl -u ols-patched.service -n 30 --no-pager >&2 || true
        tail -n 30 /opt/lsws-patched/logs/stderr.log /opt/lsws-patched/logs/error.log >&2 2>/dev/null || true
        exit 1
    fi
    if ! wait_ols_ready; then
        journalctl -u ols-patched.service -n 30 --no-pager >&2 || true
        tail -n 30 /opt/lsws-patched/logs/stderr.log /opt/lsws-patched/logs/error.log >&2 2>/dev/null || true
        ls -la "$ASAN_LOG_DIR" >&2 || true
        head -n 40 "$ASAN_LOG_DIR"/* >&2 2>/dev/null || true
        exit 1
    fi
    verify_loaded_so_identity "$dst_so" "$sha"
}

get_ols_worker_pids() {
    python3 - <<'PY'
import os, subprocess
cg = subprocess.check_output(
    ["systemctl", "show", "-p", "ControlGroup", "--value", "ols-patched.service"], text=True
).strip()
pids = [p.strip() for p in open(f"/sys/fs/cgroup{cg}/cgroup.procs") if p.strip()]
workers = []
for p in pids:
    comm = open(f"/proc/{p}/comm").read()
    cmd = open(f"/proc/{p}/cmdline", "rb").read().decode("utf-8", "replace")
    if ("openlitespeed" in comm or "litespeed" in comm) and "lscgid" not in cmd:
        # Check Uid line in /proc/<pid>/status (effective UID != 0 -> labweb worker)
        for line in open(f"/proc/{p}/status"):
            if line.startswith("Uid:"):
                euid = int(line.split()[2])
                if euid != 0:
                    workers.append(p)
                break
assert len(workers) >= 2, f"Expected >=2 unprivileged OLS workers, got {workers}"
print(" ".join(workers))
PY
}

# Identical Python analyzer for BOTH `selftest` (expect_module_leaks=True) and `gate` (expect_module_leaks=False)
evaluate_sanitizer_run() {
    local mode="$1"
    shift
    local worker_pids=("$@")
    python3 - "$ASAN_LOG_DIR" "$mode" "${worker_pids[@]}" <<'PY'
import glob, os, re, sys

log_dir = sys.argv[1]
mode = sys.argv[2]
worker_pids = sys.argv[3:]
assert worker_pids, "No worker PIDs passed to evaluate_sanitizer_run"

# 1. Every live worker PID before shutdown MUST have written sentinel.<pid> with lsan_off_found=1
worker_set = set(worker_pids)
for pid in worker_pids:
    sp = os.path.join(log_dir, f"sentinel.{pid}")
    if not os.path.isfile(sp):
        print(f"BLOCKED: missing worker exit sentinel {sp}", file=sys.stderr)
        sys.exit(2)
    stxt = open(sp, errors="replace").read().strip()
    assert "lsan_off_found=1" in stxt, f"Worker {pid} did not clear OLS ls_lsan_off: {stxt}"

# 2. Scan worker asan.<pid> and ubsan.<pid> logs (ignoring unrelated root startup helpers like usermod)
asan_errors = []
ubsan_errors = []
module_leak_blocks = []

LHT_PAT = re.compile(
    r"(?:litehttpd_htaccess\.so|\b(?:mod_htaccess|htaccess_\w+|lht_\w+|on_uri_map\w*|bc_\w+|esi_\w+|auth_\w+|policy_\w+|verified_bot\w*|litehttpd_core\w*)\b)"
)

for pid in worker_pids:
    af = os.path.join(log_dir, f"asan.{pid}")
    if not os.path.isfile(af):
        continue
    txt = open(af, errors="replace").read()
    assert "LeakSanitizer is disabled" not in txt, f"LSan remained disabled in worker {pid}!"
    assert "LeakSanitizer has encountered a fatal error" not in txt, f"LSan fatal error in worker {pid}!"
    for m in re.finditer(r"ERROR: AddressSanitizer: (?!detected memory leaks)([^\n]+)", txt):
        asan_errors.append(f"{os.path.basename(af)}: {m.group(0)}")
    # Split leak blocks starting with Direct leak / Indirect leak
    blocks = re.split(r"\n(?=(?:Direct|Indirect) leak of \d+ byte)", txt)
    for blk in blocks[1:]:
        blk_body = blk.split("\n\n", 1)[0]
        if LHT_PAT.search(blk_body):
            module_leak_blocks.append(f"{os.path.basename(af)}:\n{blk_body}")

for pid in worker_pids:
    uf = os.path.join(log_dir, f"ubsan.{pid}")
    if not os.path.isfile(uf):
        continue
    txt = open(uf, errors="replace").read()
    if "runtime error:" in txt:
        ubsan_errors.append(f"{os.path.basename(uf)}: {txt[:400]}")

assert not asan_errors, f"AddressSanitizer memory safety errors: {asan_errors}"
assert not ubsan_errors, f"UBSan runtime errors: {ubsan_errors}"

if mode == "selftest":
    assert len(module_leak_blocks) >= 1, (
        f"SELFTEST FAILED: expected >=1 leak block in litehttpd_htaccess.so, got 0! "
        f"Files in {log_dir}: {os.listdir(log_dir)}"
    )
    def _is_64b_selftest_block(blk: str) -> bool:
        m = re.search(r"Direct leak of (\d+) byte\(s\) in (\d+) object\(s\)", blk)
        return bool(m and int(m.group(2)) >= 1 and int(m.group(1)) == 64 * int(m.group(2)) and "on_uri_map" in blk)

    assert any(_is_64b_selftest_block(b) for b in module_leak_blocks), (
        f"SELFTEST FAILED: expected N*64-byte selftest leak in on_uri_map, got: {module_leak_blocks}"
    )
    print(
        f"  [5.5A selftest POSITIVE CONTROL] Sentinels={len(worker_pids)}/{len(worker_pids)}, "
        f"caught intentional N*64-byte leak in on_uri_map ({len(module_leak_blocks)} worker block(s))"
    )
elif mode == "gate":
    if module_leak_blocks:
        print("GATE 5.5A FAILED — module memory leaks detected:", file=sys.stderr)
        for b in module_leak_blocks[:5]:
            print(b, file=sys.stderr)
        sys.exit(1)
    print(
        f"  [5.5A gate VERIFIED] Sentinels={len(worker_pids)}/{len(worker_pids)} ({worker_pids}), "
        f"module_leak_blocks=0, asan_errors=0, ubsan_errors=0"
    )
else:
    raise ValueError(mode)
PY
}

# --- Step 5.5A-1: Positive Control (`selftest`) ---
activate_asan_so_and_start "selftest"
read -ra SELFTEST_WORKERS <<< "$(get_ols_worker_pids)"
for _ in $(seq 1 20); do
    curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' \
        -H 'X-Lht-Lsan-Selftest: 1' 'https://wp.lab.internal/health.txt' >/dev/null
done
systemctl stop ols-patched.service
evaluate_sanitizer_run "selftest" "${SELFTEST_WORKERS[@]}"

# --- Step 5.5A-2: Production Gate (`gate`, 2,400+ mixed-feature requests across all workers) ---
install -d -m 0755 -o labweb -g labweb "${WP_ROOT}/asan_mix"
printf 'ASAN_STATIC_FRAG\n' > "${WP_ROOT}/asan_mix/frag.html"
cat > "${WP_ROOT}/asan_mix/esi.php" <<'PHP'
<?php
header('Content-Type: text/html; charset=UTF-8');
header('X-LiteSpeed-Cache-Control: public, max-age=120, esi=on');
echo '<div>ASAN_ESI:<esi:include src="/asan_mix/frag.html" /></div>';
PHP
cat > "${WP_ROOT}/asan_mix/.htaccess" <<'EOF'
EsiEnable On
RewriteEngine On
RewriteCond %{HTTP:X-Mix-Probe} ^active$
RewriteRule ^rewrite-target$ /health.txt [L]
Header set X-Asan-Mix "verified"
<If "%{HTTP:X-Mix-Deny} == '1'">
    Require all denied
</If>
EOF
chown -R labweb:labweb "${WP_ROOT}/asan_mix"

activate_asan_so_and_start "gate"
read -ra GATE_WORKERS <<< "$(get_ols_worker_pids)"
# Pre-warm detached lsphp84 socket sequentially before multi-worker concurrent burst
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/asan_mix/esi.php' | grep -q 'ASAN_ESI:ASAN_STATIC_FRAG'

# Drive 2,400 mixed requests (600 x 4 endpoint classes: rewrite+header, <If> ACL 403, BotChallenge, streaming ESI)
# Use per-thread persistent HTTPS keep-alive connections to exercise session reuse and avoid 2,400 TLS handshakes.
python3 - <<'PY'
import concurrent.futures, http.client, ssl, threading

ctx = ssl.create_default_context(cafile="/etc/lab-ca/root.pem")
ctx.check_hostname = False
if hasattr(ssl, "VERIFY_X509_STRICT"):
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
tls = threading.local()

def get_conn() -> http.client.HTTPSConnection:
    c = getattr(tls, "conn", None)
    if c is None:
        c = http.client.HTTPSConnection("127.0.10.2", 443, timeout=15, context=ctx)
        tls.conn = c
    return c

def hit(i: int) -> int:
    mod = i % 4
    if mod == 0:
        path = "/asan_mix/rewrite-target"
        hdrs = {"Host": "wp.lab.internal", "X-Mix-Probe": "active", "User-Agent": "Mozilla/5.0"}
        exp = 200
    elif mod == 1:
        path = "/asan_mix/frag.html"
        hdrs = {"Host": "wp.lab.internal", "X-Mix-Deny": "1", "User-Agent": "Mozilla/5.0"}
        exp = 403
    elif mod == 2:
        path = "/p5_bc/checkout/index.html"
        hdrs = {"Host": "wp.lab.internal", "User-Agent": "Mozilla/5.0"}
        exp = 200
    else:
        path = "/asan_mix/esi.php"
        hdrs = {"Host": "wp.lab.internal", "User-Agent": "Mozilla/5.0"}
        exp = 200

    for attempt in (0, 1):
        conn = get_conn()
        try:
            conn.request("GET", path, headers=hdrs)
            resp = conn.getresponse()
            code = resp.status
            body = resp.read()
            break
        except (http.client.HTTPException, OSError):
            try:
                conn.close()
            except Exception:
                pass
            tls.conn = None
            if attempt == 1:
                raise
    if mod == 3:
        assert b"ASAN_ESI:ASAN_STATIC_FRAG" in body, f"Missing ESI body on iter {i}: {body[:120]!r}"
    assert code == exp, f"Unexpected status {code} != {exp} on iter {i}"
    return 1

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    total = sum(pool.map(hit, range(2400)))
assert total == 2400
print(f"  Completed {total} mixed-feature requests across workers under ASan/UBSan")
PY

read -ra GATE_WORKERS_AFTER <<< "$(get_ols_worker_pids)"
if [ "${GATE_WORKERS_AFTER[*]}" != "${GATE_WORKERS[*]}" ]; then
    echo "FATAL: OLS worker PID churn detected during Gate 5.5A (${GATE_WORKERS[*]} -> ${GATE_WORKERS_AFTER[*]})!" >&2
    exit 1
fi
systemctl stop ols-patched.service
evaluate_sanitizer_run "gate" "${GATE_WORKERS[@]}"
rm -rf "$ASAN_SRC" /opt/lsws-patched/modules/litehttpd_htaccess.so.asan_* "$PRELOAD_CLEAN_SO"
echo "[PASS] Gate 5.5A: Identical-mechanism selftest caught 64B leak & gate passed 2,400 mixed requests with 0 leaks / 0 ASan / 0 UBSan across all workers!"

# ==============================================================================
# SECTION 5.5B: Restore Stripped Release `.so` (`st_dev` + `SHA256`),
#               3x10,000 Request Soak & `wrk` Benchmark Suite
# ==============================================================================
echo "=== [5.5B] Stripped Release .so Restoration, 3x10,000 Soak & wrk Comparative Benchmark ==="
ORIG_REL_TARGET="$(cat /tmp/orig_release_so_target.txt)"
ORIG_REL_PATH="/opt/lsws-patched/modules/${ORIG_REL_TARGET}"
ORIG_REL_SHA="$(awk '{print $1}' /opt/lsws-patched/modules/litehttpd_htaccess.sha256)"

ln -sfn "$ORIG_REL_TARGET" /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp
mv -Tf /opt/lsws-patched/modules/.litehttpd_htaccess.so.tmp /opt/lsws-patched/modules/litehttpd_htaccess.so
restart_ols_clean ""
verify_loaded_so_identity "$ORIG_REL_PATH" "$ORIG_REL_SHA"

# Prepare realistic `.htaccess` ruleset on both ols-patched and apache-fpm for soak & wrk
for rdir in /srv/lab/ols_lht/wp /srv/lab/apache/wp; do
    cat > "${rdir}/.htaccess" <<'EOF'
<IfModule LiteSpeed>
    CacheLookup on
</IfModule>
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^pretty-bench$ /bench-dynamic.php [L]

Header set X-Bench-Security "nosniff"
<FilesMatch "\.(env|sql|bak)$">
    Require all denied
</FilesMatch>
EOF
    chown labweb:labweb "${rdir}/.htaccess"
done
systemctl reload apache-fpm.service || systemctl restart apache-fpm.service
restart_ols_clean ""

# Ensure `wrk` is installed (distro package on Ubuntu/Debian, or EPEL / source build on EL10)
if ! command -v wrk >/dev/null 2>&1; then
    if [[ "$OS_FAMILY" == "debian" ]]; then
        apt-get -o DPkg::Lock::Timeout=180 update -qq
        apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends wrk >/tmp/p5-wrk-pkg.log 2>&1
    else
        if ! dnf -y install wrk >/tmp/p5-wrk-pkg.log 2>&1; then
            echo "  Building wrk from cached source archive on ${PRETTY_NAME}..."
            rm -rf /tmp/wrk-build
            mkdir -p /tmp/wrk-build
            curl -fsSL "http://192.168.2.2:18888/pkg-cache/wrk-master.tar.gz" | \
                tar -xz --strip-components=1 -C /tmp/wrk-build
            make -C /tmp/wrk-build -j 3 WITH_OPENSSL=/usr >/tmp/p5-wrk-make.log 2>&1
            install -m 0755 /tmp/wrk-build/wrk /usr/local/bin/wrk
            rm -rf /tmp/wrk-build
        fi
    fi
fi
wrk --version | head -n 1 || true

# --- 5.5B-1: 3 Rounds x 10,000 Requests Soak (30,000 requests, zero worker PID churn, zero coredumps) ---
# Pre-warm detached lsphp84 socket sequentially so both OLS workers share a live UDS listener before 8-way soak
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/pretty-bench' | grep -q 'BENCH_DYN_OK'
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/bench-cached.php' | grep -q 'BENCH_CACHED_OK'
read -ra SOAK_WORKERS_BEFORE <<< "$(get_ols_worker_pids)"
echo "  Starting 3 x 10,000 request Release soak (initial worker PIDs: ${SOAK_WORKERS_BEFORE[*]})..."
for round in 1 2 3; do
    python3 - "$round" <<'PY'
import concurrent.futures, http.client, ssl, sys, threading

rnd = int(sys.argv[1])
ctx = ssl.create_default_context(cafile="/etc/lab-ca/root.pem")
ctx.check_hostname = False
if hasattr(ssl, "VERIFY_X509_STRICT"):
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
tls = threading.local()
paths = [
    "/bench-static.txt",
    "/pretty-bench",
    "/bench-cached.php",
    "/health.txt",
]

def get_conn() -> http.client.HTTPSConnection:
    c = getattr(tls, "conn", None)
    if c is None:
        c = http.client.HTTPSConnection("127.0.10.2", 443, timeout=15, context=ctx)
        tls.conn = c
    return c

def one(i: int) -> int:
    p = paths[i & 3]
    for attempt in (0, 1):
        conn = get_conn()
        try:
            conn.request("GET", p, headers={"Host": "wp.lab.internal"})
            r = conn.getresponse()
            st = r.status
            _ = r.read()
            break
        except (http.client.HTTPException, OSError):
            try:
                conn.close()
            except Exception:
                pass
            tls.conn = None
            if attempt == 1:
                raise
    assert st == 200, f"Unexpected soak status {st} on {p}"
    return 1

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    done = sum(pool.map(one, range(10000)))
assert done == 10000
print(f"    Soak round {rnd}/3: {done}/10000 HTTP 200 OK")
PY
    read -ra SOAK_WORKERS_NOW <<< "$(get_ols_worker_pids)"
    if [ "${SOAK_WORKERS_NOW[*]}" != "${SOAK_WORKERS_BEFORE[*]}" ]; then
        echo "FATAL: OLS worker PIDs changed during soak round ${round} (${SOAK_WORKERS_BEFORE[*]} -> ${SOAK_WORKERS_NOW[*]})!" >&2
        exit 1
    fi
done

if command -v coredumpctl >/dev/null 2>&1; then
    if coredumpctl list --since "15 minutes ago" 2>/dev/null | grep -Ec 'openlitespeed|litespeed|lsphp' >/dev/null; then
        echo "FATAL: coredump detected during Release soak!" >&2
        exit 1
    fi
fi
echo "[PASS] 5.5B Soak: 3 x 10,000 requests (30,000 total), 0 non-200, 0 worker restarts, 0 coredumps"

# --- 5.5B-2: Single-VM Exclusive `wrk` Warmup (10s) + 3 x 60s Benchmark ---
measure_rss_pss_kb() {
    local svc="$1"
    python3 - "$svc" <<'PY'
import subprocess, sys
svc = sys.argv[1]
cg = subprocess.check_output(["systemctl", "show", "-p", "ControlGroup", "--value", svc], text=True).strip()
pids = [p.strip() for p in open(f"/sys/fs/cgroup{cg}/cgroup.procs") if p.strip()]
rss_kb = 0
pss_kb = 0
for p in pids:
    try:
        for line in open(f"/proc/{p}/status"):
            if line.startswith("VmRSS:"):
                rss_kb += int(line.split()[1])
        for line in open(f"/proc/{p}/smaps_rollup"):
            if line.startswith("Pss:"):
                pss_kb += int(line.split()[1])
    except FileNotFoundError:
        pass
print(f"{rss_kb} {pss_kb}")
PY
}

# Prime LSCache on `bench-cached.php` and verify `X-LiteSpeed-Cache: hit`
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/bench-cached.php' >/dev/null
c_hit_hdr="$(curl -fsS -D - -o /dev/null --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/bench-cached.php')"
printf '%s\n' "$c_hit_hdr" | grep -ci '^x-litespeed-cache: hit' >/dev/null

cat > /tmp/wrk-p95.lua <<'LUA'
local threads = {}

function setup(thread)
   table.insert(threads, thread)
end

function init(args)
   non200 = 0
   cache_miss = 0
end

function response(status, headers, body)
   if status ~= 200 then
      non200 = non200 + 1
   end
end

function done(summary, latency, requests)
   local err_non200 = summary.errors.status or 0
   local thr_non200 = 0
   local thr_miss = 0
   for _, thread in ipairs(threads) do
      thr_non200 = thr_non200 + (thread:get("non200") or 0)
      thr_miss = thr_miss + (thread:get("cache_miss") or 0)
   end
   if thr_non200 > err_non200 then
      err_non200 = thr_non200
   end
   local err_conn = summary.errors.connect or 0
   local err_read = summary.errors.read or 0
   local err_write = summary.errors.write or 0
   local err_timeout = summary.errors.timeout or 0
   io.write(string.format(
      "LHT_WRK_METRICS reqs=%d p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f non2xx=%d cache_miss=%d conn_err=%d read_err=%d write_err=%d timeout_err=%d\n",
      summary.requests or 0,
      latency:percentile(50.0) / 1000.0,
      latency:percentile(95.0) / 1000.0,
      latency:percentile(99.0) / 1000.0,
      err_non200,
      thr_miss,
      err_conn,
      err_read,
      err_write,
      err_timeout
   ))
end
LUA

cat > /tmp/wrk-p95-cachehit.lua <<'LUA'
local threads = {}

function setup(thread)
   table.insert(threads, thread)
end

function init(args)
   non200 = 0
   cache_miss = 0
end

function response(status, headers, body)
   if status ~= 200 then
      non200 = non200 + 1
   end
   local xlc = headers["X-LiteSpeed-Cache"] or headers["x-litespeed-cache"]
   if xlc ~= "hit" then
      local matched = false
      for k, v in pairs(headers) do
         if string.lower(k) == "x-litespeed-cache" and string.lower(v) == "hit" then
            matched = true
            break
         end
      end
      if not matched then
         cache_miss = cache_miss + 1
      end
   end
end

function done(summary, latency, requests)
   local err_non200 = summary.errors.status or 0
   local thr_non200 = 0
   local thr_miss = 0
   for _, thread in ipairs(threads) do
      thr_non200 = thr_non200 + (thread:get("non200") or 0)
      thr_miss = thr_miss + (thread:get("cache_miss") or 0)
   end
   if thr_non200 > err_non200 then
      err_non200 = thr_non200
   end
   local err_conn = summary.errors.connect or 0
   local err_read = summary.errors.read or 0
   local err_write = summary.errors.write or 0
   local err_timeout = summary.errors.timeout or 0
   io.write(string.format(
      "LHT_WRK_METRICS reqs=%d p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f non2xx=%d cache_miss=%d conn_err=%d read_err=%d write_err=%d timeout_err=%d\n",
      summary.requests or 0,
      latency:percentile(50.0) / 1000.0,
      latency:percentile(95.0) / 1000.0,
      latency:percentile(99.0) / 1000.0,
      err_non200,
      thr_miss,
      err_conn,
      err_read,
      err_write,
      err_timeout
   ))
end
LUA

check_wrk_output_gate() {
    local label="$1"
    local out="$2"
    local mline reqs non2xx cache_miss conn_err read_err write_err timeout_err
    mline="$(printf '%s\n' "$out" | awk '/^LHT_WRK_METRICS / {print}')"
    reqs="$(printf '%s\n' "$mline" | sed -n 's/.*reqs=\([0-9]*\).*/\1/p')"
    non2xx="$(printf '%s\n' "$mline" | sed -n 's/.*non2xx=\([0-9]*\).*/\1/p')"
    cache_miss="$(printf '%s\n' "$mline" | sed -n 's/.*cache_miss=\([0-9]*\).*/\1/p')"
    conn_err="$(printf '%s\n' "$mline" | sed -n 's/.*conn_err=\([0-9]*\).*/\1/p')"
    read_err="$(printf '%s\n' "$mline" | sed -n 's/.*read_err=\([0-9]*\).*/\1/p')"
    write_err="$(printf '%s\n' "$mline" | sed -n 's/.*write_err=\([0-9]*\).*/\1/p')"
    timeout_err="$(printf '%s\n' "$mline" | sed -n 's/.*timeout_err=\([0-9]*\).*/\1/p')"

    # Enforce strict zero across ALL non-200 HTTP responses (including 3xx redirects),
    # LSCache misses (when running wrk-p95-cachehit.lua), and all socket error counters!
    if [ -z "$reqs" ] || [ "$reqs" -lt 100 ] || [ "${non2xx:-1}" -ne 0 ] || \
       [ "${cache_miss:-1}" -ne 0 ] || [ "${conn_err:-1}" -ne 0 ] || \
       [ "${read_err:-1}" -ne 0 ] || [ "${write_err:-1}" -ne 0 ] || \
       [ "${timeout_err:-1}" -ne 0 ]; then
        echo "FATAL: wrk strict zero-error gate failed on ${label} (reqs=${reqs} non200=${non2xx} cache_miss=${cache_miss} conn=${conn_err} read=${read_err} write=${write_err} timeout=${timeout_err}):" >&2
        printf '%s\n' "$out" >&2
        exit 1
    fi
}

run_wrk_3x60() {
    local label="$1"
    local svc="$2"
    local url="$3"
    local host_hdr="$4"
    local lua_script="${5:-/tmp/wrk-p95.lua}"

    echo "  [wrk] Warming up ${label} (10s, -t2 -c32)..."
    local warm_out
    warm_out="$(wrk -t2 -c32 -d10s -T10s --latency -s "$lua_script" -H "Host: ${host_hdr}" "$url")"
    check_wrk_output_gate "${label}-warmup" "$warm_out"

    local rps_list=() p50_list=() p95_list=() p99_list=() cpu_list=()
    for run_i in 1 2 3; do
        # Sample total system CPU idle ticks before and after 60s run
        read -r _ u0 n0 s0 id0 io0 irq0 sirq0 st0 _ < /proc/stat
        local tot0=$((u0 + n0 + s0 + id0 + io0 + irq0 + sirq0 + st0))
        local out
        out="$(wrk -t2 -c32 -d60s -T10s --latency -s "$lua_script" -H "Host: ${host_hdr}" "$url")"
        read -r _ u1 n1 s1 id1 io1 irq1 sirq1 st1 _ < /proc/stat
        local tot1=$((u1 + n1 + s1 + id1 + io1 + irq1 + sirq1 + st1))
        local busy_pct
        busy_pct="$(awk -v dt="$((tot1 - tot0))" -v did="$((id1 - id0))" 'BEGIN { printf "%.1f", (dt > 0 ? (100.0 * (dt - did) / dt) : 0.0) }')"

        check_wrk_output_gate "${label}-run${run_i}" "$out"

        local rps mline p50 p95 p99 reqs
        rps="$(printf '%s\n' "$out" | awk '/^Requests\/sec:/ {print $2}')"
        mline="$(printf '%s\n' "$out" | awk '/^LHT_WRK_METRICS / {print}')"
        reqs="$(printf '%s\n' "$mline" | sed -n 's/.*reqs=\([0-9]*\).*/\1/p')"
        p50="$(printf '%s\n' "$mline" | sed -n 's/.*p50_ms=\([0-9.]*\).*/\1ms/p')"
        p95="$(printf '%s\n' "$mline" | sed -n 's/.*p95_ms=\([0-9.]*\).*/\1ms/p')"
        p99="$(printf '%s\n' "$mline" | sed -n 's/.*p99_ms=\([0-9.]*\).*/\1ms/p')"

        rps_list+=("$rps")
        p50_list+=("$p50")
        p95_list+=("$p95")
        p99_list+=("$p99")
        cpu_list+=("$busy_pct")
        echo "    [wrk ${label} run ${run_i}/3 (60s)] RPS=${rps} P50=${p50} P95=${p95} P99=${p99} GuestCPU=${busy_pct}% (reqs=${reqs} non200=0 cache_miss=0 conn=0 read=0 write=0 timeout=0)"
    done
    local mem_pair
    mem_pair="$(measure_rss_pss_kb "$svc")"
    printf '%s|rps=%s,%s,%s|p50=%s,%s,%s|p95=%s,%s,%s|p99=%s,%s,%s|cpu=%s,%s,%s|rss_pss_kb=%s\n' \
        "$label" \
        "${rps_list[0]}" "${rps_list[1]}" "${rps_list[2]}" \
        "${p50_list[0]}" "${p50_list[1]}" "${p50_list[2]}" \
        "${p95_list[0]}" "${p95_list[1]}" "${p95_list[2]}" \
        "${p99_list[0]}" "${p99_list[1]}" "${p99_list[2]}" \
        "${cpu_list[0]}" "${cpu_list[1]}" "${cpu_list[2]}" \
        "$mem_pair" | tee -a "${REPORT_DIR}/wrk-summary.txt"
}

run_wrk_static_20s() {
    local label="$1"
    local url="$2"
    local host_hdr="$3"
    local out
    out="$(wrk -t2 -c32 -d20s -T10s --latency -s /tmp/wrk-p95.lua -H "Host: ${host_hdr}" "$url")"
    check_wrk_output_gate "$label" "$out"
    printf '%s\n' "$out" | awk '/^Requests\/sec:/ {print $2}'
}

: > "${REPORT_DIR}/wrk-summary.txt"
# Sanity-check dynamic PHP rewrite & static endpoints across all 3 engines BEFORE 3x60s wrk runs
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/pretty-bench' | grep -q 'BENCH_DYN_OK'
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.1' 'https://wp.lab.internal/pretty-bench' | grep -q 'BENCH_DYN_OK'
curl -fsS --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.3' 'https://wp.lab.internal/bench-static.txt' >/dev/null

# Benchmark 1: Engine B (`ols-patched` + LiteHTTPD `.htaccess` + LSCache HIT) — 3 x 60s (per-response X-LiteSpeed-Cache: hit verified!)
run_wrk_3x60 "ols-patched-lscache-hit" "ols-patched.service" "https://127.0.10.2/bench-cached.php" "wp.lab.internal" "/tmp/wrk-p95-cachehit.lua"
# Verify 100% LSCache HIT rate on bench-cached.php immediately post-Benchmark-1
post_hit_hdr="$(curl -fsS -D - -o /dev/null --cacert "$CA_CERT" --resolve 'wp.lab.internal:443:127.0.10.2' 'https://wp.lab.internal/bench-cached.php')"
printf '%s\n' "$post_hit_hdr" | grep -ci '^x-litespeed-cache: hit' >/dev/null

# Benchmark 2: Engine B (`ols-patched` + LiteHTTPD `.htaccess` RewriteRule + dynamic PHP `lsphp84`, children=8) — 3 x 60s
run_wrk_3x60 "ols-patched-htaccess-php" "ols-patched.service" "https://127.0.10.2/pretty-bench" "wp.lab.internal"
# Benchmark 3: Engine A (`apache-fpm` + `.htaccess` RewriteRule + `php84-fpm`, children=8) — 3 x 60s
run_wrk_3x60 "apache-fpm-htaccess-php" "apache-fpm.service" "https://127.0.10.1/pretty-bench" "wp.lab.internal"
# Benchmark 4: Static 20s comparison (`ols-stock` baseline vs `ols-patched` + `.htaccess` vs `apache-fpm` + `.htaccess`)
wrk_stock_static="$(run_wrk_static_20s "static-ols-stock" "https://127.0.10.3/bench-static.txt" "wp.lab.internal")"
wrk_patch_static="$(run_wrk_static_20s "static-ols-patched" "https://127.0.10.2/bench-static.txt" "wp.lab.internal")"
wrk_apache_static="$(run_wrk_static_20s "static-apache-fpm" "https://127.0.10.1/bench-static.txt" "wp.lab.internal")"
echo "static-20s-delta|ols_stock_rps=${wrk_stock_static}|ols_patched_rps=${wrk_patch_static}|apache_fpm_rps=${wrk_apache_static}" | tee -a "${REPORT_DIR}/wrk-summary.txt"

# ==============================================================================
# MAC (SELinux Enforcing / AppArmor) Zero-Denial Gate
# ==============================================================================
if [[ "$OS_FAMILY" == "rhel" ]]; then
    [ "$(getenforce)" = "Enforcing" ]
    command -v ausearch >/dev/null 2>&1
    avc_rc=0
    AVC_OUT="$(LC_TIME=C ausearch --input-logs -m AVC,USER_AVC -ts "$PHASE5_START_TS" </dev/null 2>&1)" || avc_rc=$?
    if [ "$avc_rc" -gt 1 ]; then
        echo "FATAL: ausearch failed with rc=${avc_rc}: ${AVC_OUT}" >&2
        exit 1
    fi
    if [ "$avc_rc" -eq 0 ] && grep -Eq 'type=(AVC|USER_AVC)' <<<"$AVC_OUT"; then
        echo "FATAL: SELinux AVC/USER_AVC denials detected during Phase 5:" >&2
        printf '%s\n' "$AVC_OUT" | tail -n 25 >&2
        exit 1
    fi
    echo "[PASS] MAC Gate: SELinux Enforcing; Phase 5 AVC/USER_AVC count=0"
else
    if command -v aa-enabled >/dev/null 2>&1; then
        aa-enabled >/dev/null
    fi
    RAW_DMESG="$(dmesg)"
    aa_new="$(printf '%s\n' "$RAW_DMESG" | tail -n +"$((DMESG_LINES_BEFORE + 1))" | grep -i 'apparmor="DENIED"' | grep -Ev 'profile="(who|systemd-detect-virt)"' || true)"
    aa_denied="$(printf '%s\n' "$aa_new" | grep -c 'apparmor="DENIED"' || true)"
    if [ "$aa_denied" -ne 0 ]; then
        echo "FATAL: AppArmor DENIED events detected during Phase 5 (${aa_denied})!" >&2
        printf '%s\n' "$aa_new" | tail -n 20 >&2
        exit 1
    fi
    echo "[PASS] MAC Gate: AppArmor active; Phase 5 DENIED count=0"
fi

echo "=== PHASE 5 SUMMARY (${PRETTY_NAME}) ==="
cat "${REPORT_DIR}/wrk-summary.txt"
echo "=== ALL PHASE 5 SECURITY, SANITIZER & WRK BENCHMARK GATES PASSED ON ${PRETTY_NAME} ==="
