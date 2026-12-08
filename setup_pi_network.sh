#!/usr/bin/env bash
# setup_pi_network.sh - Safe Dual-Mode Network Monitoring Setup for Raspberry Pi
# Supports:
#   --mode wifi     : Connect wlan0 to your router Wi-Fi (5GHz/2.4GHz) + arp-scan + CAP_NET_RAW
#   --mode dns      : Mode A (Normal Wi-Fi client + DNS-only query logging via dnsmasq)
#   --mode hotspot  : Mode B (Classroom Wi-Fi Hotspot on wlan0 + NAT over eth0/uplink + DNS + AF_PACKET)
#   --mode cap      : Grant CAP_NET_RAW to Python so AF_PACKET works without running FastAPI as root

set -euo pipefail

MODE=""
WIFI_IFACE="${SMARTCLASS_WIFI_IFACE:-wlan0}"
UPLINK_IFACE="eth0"
SSID="${SMARTCLASS_HOTSPOT_SSID:-SmartClassroom-WiFi}"
WPA_PASS="${SMARTCLASS_HOTSPOT_PASS:-Classroom2026}"
WIFI_COUNTRY="${SMARTCLASS_WIFI_COUNTRY:-NP}"
HOTSPOT_IP="192.168.4.1"
HOTSPOT_RANGE="192.168.4.10,192.168.4.200,255.255.255.0,12h"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: sudo $0 --mode <wifi|dns|hotspot|cap> [options]

Modes:
  --mode wifi      Connect wlan0 to your router Wi-Fi (supports 5GHz via --country) + install arp-scan + CAP_NET_RAW.
  --mode dns       Mode A: Keep Pi as normal Wi-Fi client and enable DNS-only logging (no DHCP conflict).
  --mode hotspot   Mode B: Turn wlan0 into Classroom Wi-Fi Hotspot with NAT over uplink (default: eth0).
  --mode cap       Grant CAP_NET_RAW to .venv/bin/python for non-root AF_PACKET DNS/TLS SNI capture.

Options:
  --iface <dev>    Wi-Fi interface (default: wlan0)
  --uplink <dev>   Internet uplink interface for hotspot mode (default: eth0)
  --ssid <name>    Wi-Fi SSID (for --mode wifi or --mode hotspot)
  --pass <secret>  Wi-Fi password, min 8 chars
  --country <code> Two-letter Wi-Fi regulatory country code for 5GHz support (default: NP)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --iface) WIFI_IFACE="${2:-wlan0}"; shift 2 ;;
    --uplink) UPLINK_IFACE="${2:-eth0}"; shift 2 ;;
    --ssid) SSID="${2:-SmartClassroom-WiFi}"; shift 2 ;;
    --pass) WPA_PASS="${2:-Classroom2026}"; shift 2 ;;
    --country) WIFI_COUNTRY="${2:-NP}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

if [[ -z "$MODE" ]]; then
  usage
  exit 1
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 --mode $MODE"
  exit 1
fi

backup_if_exists() {
  local target="$1"
  if [[ -f "$target" ]]; then
    local stamp
    stamp="$(date +%Y%m%d_%H%M%S)"
    cp -a "$target" "${target}.bak.${stamp}"
    echo "[Backup] Saved ${target}.bak.${stamp}"
  fi
}

grant_python_cap() {
  local py_bin=""
  if [[ -x "${SCRIPT_DIR}/.venv/bin/python" ]]; then
    py_bin="$(readlink -f "${SCRIPT_DIR}/.venv/bin/python")"
  elif command -v python3 >/dev/null 2>&1; then
    py_bin="$(readlink -f "$(command -v python3)")"
  fi
  if [[ -n "$py_bin" && -x "$py_bin" ]]; then
    setcap cap_net_raw+eip "$py_bin"
    echo "[OK] Granted CAP_NET_RAW to ${py_bin} (AF_PACKET live DNS/TLS SNI enabled without root)."
  else
    echo "[WARN] Could not locate Python binary to set CAP_NET_RAW."
  fi

  local arp_bin=""
  if command -v arp-scan >/dev/null 2>&1; then
    arp_bin="$(readlink -f "$(command -v arp-scan)")"
  elif [[ -x "/usr/sbin/arp-scan" ]]; then
    arp_bin="$(readlink -f "/usr/sbin/arp-scan")"
  fi
  if [[ -n "$arp_bin" && -x "$arp_bin" ]]; then
    setcap cap_net_raw+eip "$arp_bin" || true
    echo "[OK] Granted CAP_NET_RAW to ${arp_bin} (non-root Layer-2 ARP scanning enabled)."
  fi
}

setup_dns_mode() {
  echo "=== Mode A: Router Wi-Fi Client + DNS Query Logger ==="
  apt-get update -y
  apt-get install -y dnsmasq arp-scan avahi-utils

  local pi_ip=""
  pi_ip="$(ip -4 -o addr show dev "${WIFI_IFACE}" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"
  if [[ -z "$pi_ip" ]]; then
    pi_ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi

  backup_if_exists /etc/dnsmasq.d/smartclass-dns.conf
  rm -f /etc/dnsmasq.d/smartclass-hotspot.conf
  mkdir -p /etc/dnsmasq.d
  cat > /etc/dnsmasq.d/smartclass-dns.conf <<EOF
# Smart Classroom Mode A: DNS-only forwarder & query logger (DHCP disabled)
interface=${WIFI_IFACE}
bind-dynamic
no-dhcp-interface=${WIFI_IFACE}
no-dhcp-interface=eth0
server=1.1.1.1
server=8.8.8.8
log-queries
log-facility=/var/log/dnsmasq.log
EOF

  touch /var/log/dnsmasq.log
  chmod 644 /var/log/dnsmasq.log
  systemctl enable dnsmasq
  systemctl restart dnsmasq
  grant_python_cap

  echo ""
  echo "[DONE] Mode A (DNS-only) is active!"
  echo "  dnsmasq   : $(systemctl is-active dnsmasq 2>/dev/null || echo unknown)"
  echo "  DNS IP    : ${pi_ip:-<Pi-IP>} (${WIFI_IFACE})"
  ss -ulnp 2>/dev/null | grep ':53 ' || true
  echo ""
  echo "Next step on your router (http://192.168.0.1):"
  echo "  1. Open your router admin page -> DHCP / LAN DNS settings."
  echo "  2. Set Primary DNS   = ${pi_ip:-<Pi-IP>}"
  echo "  3. Leave Secondary DNS blank (so devices do not bypass the Pi)."
  echo "  4. Restart Smart Classroom app and open http://${pi_ip:-<Pi-IP>}:8000/network"
  echo "  5. Test from any laptop/phone: nslookup google.com ${pi_ip:-<Pi-IP>}"
}

setup_hotspot_mode() {
  if [[ ${#WPA_PASS} -lt 8 ]]; then
    echo "[ERROR] Hotspot Wi-Fi password must be at least 8 characters."
    exit 1
  fi

  echo "=== Mode B: Classroom Wi-Fi Hotspot (${SSID} on ${WIFI_IFACE}, uplink ${UPLINK_IFACE}, country=${WIFI_COUNTRY}) ==="
  apt-get update -y
  apt-get install -y hostapd dnsmasq iptables arp-scan avahi-utils rfkill wireless-tools

  systemctl unmask hostapd || true

  # Ensure Wi-Fi radio is unblocked and regulatory domain is configured
  rfkill unblock wifi || true
  if command -v raspi-config >/dev/null 2>&1; then
    raspi-config nonint do_wifi_country "$WIFI_COUNTRY" || true
  fi
  if command -v iw >/dev/null 2>&1; then
    iw reg set "$WIFI_COUNTRY" || true
  fi

  # Prevent NetworkManager from interfering with wlan0 hotspot IP/AP mode
  if [[ -d /etc/NetworkManager/conf.d ]]; then
    cat > /etc/NetworkManager/conf.d/smartclass-unmanaged-wlan0.conf <<EOF
[keyfile]
unmanaged-devices=interface-name:${WIFI_IFACE}
EOF
  fi
  if command -v nmcli >/dev/null 2>&1; then
    nmcli device set "$WIFI_IFACE" managed no || true
  fi
  ip addr flush dev "$WIFI_IFACE" || true
  ip addr add "${HOTSPOT_IP}/24" dev "$WIFI_IFACE"
  ip link set "$WIFI_IFACE" up

  # Configure hostapd
  backup_if_exists /etc/hostapd/hostapd.conf
  cat > /etc/hostapd/hostapd.conf <<EOF
interface=${WIFI_IFACE}
driver=nl80211
country_code=${WIFI_COUNTRY}
ieee80211d=1
ssid=${SSID}
hw_mode=g
channel=6
wmm_enabled=0
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=${WPA_PASS}
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
EOF

  if [[ -f /etc/default/hostapd ]]; then
    backup_if_exists /etc/default/hostapd
    sed -i 's|^#*DAEMON_CONF=.*|DAEMON_CONF="/etc/hostapd/hostapd.conf"|' /etc/default/hostapd
  fi

  # Configure dnsmasq for DHCP + DNS logging on wlan0
  backup_if_exists /etc/dnsmasq.d/smartclass-hotspot.conf
  rm -f /etc/dnsmasq.d/smartclass-dns.conf
  mkdir -p /etc/dnsmasq.d /var/lib/misc
  cat > /etc/dnsmasq.d/smartclass-hotspot.conf <<EOF
# Smart Classroom Mode B: Classroom Wi-Fi Hotspot DHCP + DNS logger
interface=${WIFI_IFACE}
listen-address=${HOTSPOT_IP}
bind-dynamic
dhcp-range=${HOTSPOT_RANGE}
dhcp-option=option:router,${HOTSPOT_IP}
dhcp-option=option:dns-server,${HOTSPOT_IP}
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
server=1.1.1.1
server=8.8.8.8
log-queries
log-facility=/var/log/dnsmasq.log
EOF

  touch /var/log/dnsmasq.log /var/lib/misc/dnsmasq.leases
  chmod 644 /var/log/dnsmasq.log /var/lib/misc/dnsmasq.leases

  # Enable IPv4 forwarding + NAT masquerade out through uplink (eth0 or USB Wi-Fi)
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  if ! grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf 2>/dev/null; then
    echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf
  fi
  iptables -t nat -C POSTROUTING -o "$UPLINK_IFACE" -j MASQUERADE 2>/dev/null \
    || iptables -t nat -A POSTROUTING -o "$UPLINK_IFACE" -j MASQUERADE
  iptables -C FORWARD -i "$UPLINK_IFACE" -o "$WIFI_IFACE" -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -i "$UPLINK_IFACE" -o "$WIFI_IFACE" -m state --state RELATED,ESTABLISHED -j ACCEPT
  iptables -C FORWARD -i "$WIFI_IFACE" -o "$UPLINK_IFACE" -j ACCEPT 2>/dev/null \
    || iptables -A FORWARD -i "$WIFI_IFACE" -o "$UPLINK_IFACE" -j ACCEPT

  systemctl enable hostapd dnsmasq
  systemctl restart hostapd
  systemctl restart dnsmasq
  grant_python_cap

  echo ""
  echo "[DONE] Mode B (Classroom Hotspot) is active!"
  echo "  SSID      : ${SSID}"
  echo "  Password  : ${WPA_PASS}"
  echo "  Dashboard : http://${HOTSPOT_IP}:8000/network"
  echo "  Uplink    : ${UPLINK_IFACE}"
  echo "  hostapd   : $(systemctl is-active hostapd 2>/dev/null || echo unknown)"
  echo "  dnsmasq   : $(systemctl is-active dnsmasq 2>/dev/null || echo unknown)"
  echo "  wlan0 IP  : $(ip -4 -brief addr show "${WIFI_IFACE}" 2>/dev/null || echo "${HOTSPOT_IP}/24")"
}

setup_wifi_mode() {
  if [[ -z "$SSID" || "$SSID" == "SmartClassroom-WiFi" ]]; then
    echo "[ERROR] Please provide your router Wi-Fi name with --ssid \"<SSID>\" --pass \"<PASSWORD>\""
    exit 1
  fi
  echo "=== Connecting ${WIFI_IFACE} to Router Wi-Fi (${SSID}, country=${WIFI_COUNTRY}) ==="
  apt-get update -y
  apt-get install -y arp-scan avahi-utils wireless-tools rfkill || true

  rfkill unblock wifi || true
  if command -v raspi-config >/dev/null 2>&1; then
    raspi-config nonint do_wifi_country "$WIFI_COUNTRY" || true
  fi
  if command -v iw >/dev/null 2>&1; then
    iw reg set "$WIFI_COUNTRY" || true
  fi

  if command -v nmcli >/dev/null 2>&1; then
    nmcli device set "$WIFI_IFACE" managed yes || true
    nmcli radio wifi on || true
    nmcli device wifi rescan ifname "$WIFI_IFACE" || true
    sleep 2
    nmcli device wifi connect "$SSID" password "$WPA_PASS" ifname "$WIFI_IFACE"
  else
    echo "[WARN] nmcli not found; please configure ${SSID} via raspi-config -> System Options -> Wireless LAN."
  fi

  grant_python_cap
  echo ""
  echo "[DONE] Active Raspberry Pi IPv4 interfaces:"
  ip -4 -brief addr show up || hostname -I
  echo "Restart Smart Classroom app to see all router/Wi-Fi devices with real MACs and Wi-Fi signal."
}

case "$MODE" in
  wifi) setup_wifi_mode ;;
  dns) setup_dns_mode ;;
  hotspot) setup_hotspot_mode ;;
  cap) grant_python_cap ;;
  *) echo "Invalid --mode: $MODE"; usage; exit 1 ;;
esac
