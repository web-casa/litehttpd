#!/usr/bin/env bash
# ==============================================================================
# guest-net-and-ca.sh — Phase 1 Guest Network Topology, Stateful nftables
# (`lab_guard` + `lab_obs`), `ns-attacker` Multi-IP Namespace, and Lab Root CA
# ==============================================================================
set -euo pipefail

PVE_GW_IP="${PVE_GW_IP:-192.168.2.2}"

if command -v cloud-init >/dev/null 2>&1; then
    cloud-init status --wait >/dev/null 2>&1 || true
fi

# Ensure minimal network/TLS userland tools (nft, openssl, curl, ip) exist on minimal Cloud-Init images
if ! command -v nft >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1; then
        dnf -y install nftables openssl curl iproute >/dev/null
    else
        systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 update -qq
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y --no-install-recommends nftables openssl curl ca-certificates iproute2 >/dev/null
    fi
fi

# Detect primary interface connected to vmbr2 (192.168.2.0/24)
EXT_IF="$(ip -o -4 addr show | awk '$4 ~ /^192\.168\.2\./ {print $2; exit}')"
if [ -z "$EXT_IF" ]; then
    EXT_IF="$(ip route show default | awk '{print $5; exit}')"
fi
if [ -z "$EXT_IF" ]; then
    echo "FATAL: could not detect primary vmbr2 interface" >&2
    exit 1
fi
echo "Detected EXT_IF=${EXT_IF}"

# On RHEL/AlmaLinux, disable distro firewalld.service so it does not flush custom
# nftables tables, while keeping kernel nftables + SELinux=enforcing active!
if systemctl list-unit-files 2>/dev/null | grep -q '^firewalld\.service'; then
    systemctl disable --now firewalld.service >/dev/null 2>&1 || true
    systemctl mask firewalld.service >/dev/null 2>&1 || true
fi

# 1. Persistent Loopback VIPs (127.0.10.1..4) + `ns-attacker` veth topology
cat > /usr/local/sbin/lab-net-setup.sh <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

for idx in 1 2 3 4; do
    ip addr replace "127.0.10.${idx}/32" dev lo
done

if ! ip netns list | awk '{print $1}' | grep -Fxq "ns-attacker"; then
    ip netns add ns-attacker
fi

if ! ip link show veth-lht0 >/dev/null 2>&1; then
    ip link add veth-lht0 type veth peer name veth-atk0
    ip link set veth-atk0 netns ns-attacker
fi

ip addr replace 10.254.0.1/24 dev veth-lht0
ip link set veth-lht0 up

ip netns exec ns-attacker ip link set lo up
for host_octet in 2 3 4 5 6 7; do
    ip netns exec ns-attacker ip addr replace "10.254.0.${host_octet}/24" dev veth-atk0
done
ip netns exec ns-attacker ip link set veth-atk0 up
ip netns exec ns-attacker ip route replace default via 10.254.0.1 dev veth-atk0
EOF
chmod 0755 /usr/local/sbin/lab-net-setup.sh

cat > /etc/systemd/system/lab-net-setup.service <<'EOF'
[Unit]
Description=LiteHTTPD Lab Loopback VIPs and ns-attacker veth Topology
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/lab-net-setup.sh

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now lab-net-setup.service

# 2. Persistent Stateful Guest Firewall (`lab_guard` @ -10 & `lab_obs` @ -2 / 0)
mkdir -p /etc/litehttpd
cat > /etc/litehttpd/lab-nftables.nft <<EOF
table inet lab_guard
delete table inet lab_guard
table inet lab_obs
delete table inet lab_obs

table inet lab_guard {
  chain input {
    type filter hook input priority -10; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ct state invalid drop
    iifname "${EXT_IF}" udp sport 67 udp dport 68 accept
    iifname "${EXT_IF}" icmp type { echo-request, destination-unreachable, time-exceeded } accept
    iifname "${EXT_IF}" ip saddr ${PVE_GW_IP} tcp dport 22 accept
    iifname "veth-lht0" ip saddr 10.254.0.0/24 ip daddr 10.254.0.1 tcp dport 443 accept
  }
}

table inet lab_obs {
  chain pre_drop {
    type filter hook input priority -2; policy accept;
    iifname "veth-lht0" ip saddr 10.254.0.2 tcp dport 443 counter
  }
  chain post_drop {
    type filter hook input priority 0; policy accept;
    iifname "veth-lht0" ip saddr 10.254.0.2 tcp dport 443 counter
  }
}
EOF

nft -c -f /etc/litehttpd/lab-nftables.nft
nft -f /etc/litehttpd/lab-nftables.nft

cat > /etc/systemd/system/lab-nft-guard.service <<'EOF'
[Unit]
Description=LiteHTTPD Lab Guest Inbound Guard and Sandwich Packet Counters
After=lab-net-setup.service
Requires=lab-net-setup.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/litehttpd/lab-nftables.nft

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now lab-nft-guard.service

# 3. Network Self-Verification Gate
echo "Verifying DNS via ${PVE_GW_IP} and HTTPS outbound..."
getent hosts deb.debian.org >/dev/null || getent hosts almalinux.org >/dev/null
curl -fsSI --max-time 15 https://www.php.net/ >/dev/null
echo "Verifying DHCP renewal path..."
if command -v networkctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd; then
    networkctl renew "${EXT_IF}"
elif command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager; then
    nmcli device reapply "${EXT_IF}" || true
fi
ip -4 addr show dev "${EXT_IF}" | grep -c '192\.168\.2\.' >/dev/null
echo "Network + stateful nftables gate PASSED."

# 4. Local Lab Root CA & Multi-SAN TLS Certificate (/etc/lab-ca/)
install -d -m 0755 -o root -g root /etc/lab-ca
if [ ! -f /etc/lab-ca/root.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -subj "/CN=LiteHTTPD Lab Root CA/O=LiteHTTPD QA" \
        -keyout /etc/lab-ca/root.key \
        -out /etc/lab-ca/root.pem >/dev/null 2>&1
    chmod 0600 /etc/lab-ca/root.key
    chmod 0644 /etc/lab-ca/root.pem
fi

cat > /etc/lab-ca/san.cnf <<'EOF'
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
req_extensions = req_ext

[dn]
CN = *.lab.internal
O = LiteHTTPD Differential Lab

[req_ext]
subjectAltName = @alt_names

[alt_names]
DNS.1 = *.lab.internal
DNS.2 = lab.internal
DNS.3 = smoke.lab.internal
DNS.4 = wp.lab.internal
DNS.5 = laravel.lab.internal
DNS.6 = joomla.lab.internal
DNS.7 = nextcloud.lab.internal
DNS.8 = drupal.lab.internal
DNS.9 = magento.lab.internal
DNS.10 = grav.lab.internal
IP.1 = 127.0.10.1
IP.2 = 127.0.10.2
IP.3 = 127.0.10.3
IP.4 = 127.0.10.4
IP.5 = 10.254.0.1
EOF

openssl req -new -newkey rsa:2048 -nodes \
    -keyout /etc/lab-ca/server.key \
    -out /etc/lab-ca/server.csr \
    -config /etc/lab-ca/san.cnf >/dev/null 2>&1

openssl x509 -req -in /etc/lab-ca/server.csr \
    -CA /etc/lab-ca/root.pem -CAkey /etc/lab-ca/root.key -CAcreateserial \
    -out /etc/lab-ca/server.crt -days 825 -sha256 \
    -extensions req_ext -extfile /etc/lab-ca/san.cnf >/dev/null 2>&1

cat /etc/lab-ca/server.crt /etc/lab-ca/root.pem > /etc/lab-ca/fullchain.pem
chmod 0644 /etc/lab-ca/server.crt /etc/lab-ca/fullchain.pem
chmod 0640 /etc/lab-ca/server.key
# Allow root-started web servers to read server.key before dropping privileges
chmod 0600 /etc/lab-ca/server.key
echo "Lab CA & SAN certificate ready at /etc/lab-ca/."
