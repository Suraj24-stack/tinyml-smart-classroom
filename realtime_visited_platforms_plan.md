# Real-Time Visited Platforms / Sources for All Router & Network Devices

## Goal Description

Enable real-time **Visited Platforms / Sources** detection for **every device connected to your router (`192.168.0.0/24`) or network**, whenever any user searches or visits **any website or platform** (AI tools, social media, video streaming, search engines, education/dev portals, or any web domain).

---

## Architecture: How Router-Wide Real-Time Detection Works

```mermaid
flowchart LR
    Users["Any Router Device<br/>(Phones, Laptops, PCs on 192.168.0.x)"]
    Users -- "DNS Query (UDP/TCP 53) for ANY domain" --> PiDNS["Raspberry Pi (192.168.0.108:53)<br/>dnsmasq (bind-dynamic) + AF_PACKET"]
    PiDNS -- "Forwards to 1.1.1.1 / 8.8.8.8" --> Internet["Internet"]
    PiDNS -- "Real-time domain -> platform mapping<br/>WebSocket /ws/telemetry" --> UI["/network Dashboard<br/>Visited Platforms / Sources Pills"]
```

1. Whenever any Wi-Fi or LAN device opens a website or app (`YouTube`, `Google`, `ChatGPT`, `Facebook`, `Instagram`, `GitHub`, or any web domain), it first performs a DNS lookup.
2. By setting your **Router (`192.168.0.1`) → DHCP Primary DNS = `192.168.0.108`** (the Raspberry Pi's `wlan0` IP) and leaving **Secondary DNS blank**:
   - The router automatically assigns `192.168.0.108` as the DNS server to **every device** on the network (zero setup needed on phones/laptops).
   - `dnsmasq` on the Pi forwards lookups to `1.1.1.1` / `8.8.8.8` (so internet stays normal) while logging `<domain> from <device-IP>` in real time.
   - `network_monitor.py` maps each domain to its platform name (or root website domain for any site) and pushes updates live over `/ws/telemetry` to `/network`.

---

## Root Causes When Visited Platforms Show Empty

1. **`setup_pi_network.sh --mode dns` missing `bind-dynamic` & `wlan0` IP detection:**
   `/etc/dnsmasq.d/smartclass-dns.conf` needs `bind-dynamic` and `interface=wlan0` so `dnsmasq` reliably listens on `192.168.0.108:53` after `eth0` is unplugged or `wlan0` reconnects.
2. **Router DHCP Primary DNS not pointing to the Pi (`192.168.0.108`):**
   In Wi-Fi client mode, direct HTTPS traffic (`Device -> Router -> Internet`) bypasses the Pi. Devices must send DNS queries to `192.168.0.108:53` for the Pi to see visited domains.
3. **Encrypted DNS / VPN Exceptions (Universal to All DNS Monitors):**
   - Browser **"Use secure DNS" (DoH)** (e.g., Brave/Chrome pointing directly to Cloudflare/Google instead of OS DNS)
   - Android **Private DNS (DoT)** manually set to `dns.google` / `1dot1dot1dot1.cloudflare-dns.com`
   - Active **VPN** or **iCloud Private Relay**

---

## Proposed Implementation Changes

### 1. Harden `dnsmasq` LAN Binding (`setup_pi_network.sh`)
- Detect the active IPv4 address of `wlan0` (`ip -4 -o addr show dev "$WIFI_IFACE"`) instead of `hostname -I | awk '{print $1}'`.
- Configure `/etc/dnsmasq.d/smartclass-dns.conf` with:
  - `interface=${WIFI_IFACE}` and `bind-dynamic`
  - `no-dhcp-interface=${WIFI_IFACE}` and `no-dhcp-interface=eth0` (no DHCP conflict with the router)
  - `server=1.1.1.1` and `server=8.8.8.8`
  - `log-queries` and `log-facility=/var/log/dnsmasq.log` (`chmod 644`)
- Verify port `53` is listening on `wlan0` (`ss -ulnp | grep :53`) and print the exact router Primary DNS IP plus a 1-line `nslookup google.com <pi_wlan0_ip>` test command.

### 2. Universal Real-Time Platform Detection & DNS Diagnostics (`network_monitor.py`)
- Add **TCP/53 DNS** parsing in `_handle_raw_frame()` (IPv4 & IPv6) alongside UDP/53 DNS, TCP/443 TLS SNI, and TCP/80 HTTP `Host:`.
- Expand `_PLATFORM_RULES` with additional classroom/web platforms (`DeepSeek`, `Grok`, `Poe`, `Canva`, `Zoom`, `Google Meet`, `Coursera`, `Udemy`, `Notion`, `Figma`, `Amazon`, `Pinterest`) while keeping the automatic root-domain fallback for **any** website on the internet.
- Filter OS background connectivity-check noise (`captive.apple.com`, `connectivitycheck.gstatic.com`, `msftconnecttest.com`, `msftncsi.com`, `ntp.org`) so real user-visited platforms stay prominent.
- Track live `dns_queries_seen` and `dns_server_ip` inside snapshot `diagnostics`.
- Reduce default `NetworkDeviceMonitor.poll_interval` from `3.0s` to `2.0s` for faster real-time UI updates.

### 3. Live DNS Diagnostics Hint (`static/network.js`)
- When `Packet / DNS` is live and `diagnostics.dns_queries_seen === 0` in router client mode, display a concise hint with the Pi's exact `dns_server_ip` (`192.168.0.108`) to configure as Router Primary DNS.
- Automatically hide the hint as soon as any device visits any platform and render live platform pills in real time.

### 4. Automated Unit Tests (`test_network_monitor.py`)
- Verify `dnsmasq` log lines (`query[A]`, `query[HTTPS]`, `query[AAAA]`) from multiple router devices map both known platforms and arbitrary web domains into `visited_platforms` and increment `diagnostics.dns_queries_seen`.
- Verify TCP/53 DNS packet parsing and OS connectivity-probe noise filtering.

---

## Verification Steps

### Automated Tests
```bash
bash -n setup_pi_network.sh
node --check static/network.js
.venv/bin/python -m unittest test_network_monitor.py test_api_telemetry.py -v
```

### Live Router Network Verification
1. On the Raspberry Pi, run `sudo ./setup_pi_network.sh --mode dns` and restart `python3 run_app.py`.
2. From any device on `192.168.0.x`, verify Pi DNS responds:
   ```bash
   nslookup google.com 192.168.0.108
   ```
3. In your router admin page (`http://192.168.0.1` → DHCP/DNS settings), set **Primary DNS = `192.168.0.108`** and leave **Secondary DNS** blank.
4. Reconnect a phone/laptop to Wi-Fi, visit any websites (Google, YouTube, ChatGPT, GitHub, Facebook, etc.), and confirm **Visited Platforms / Sources** updates live on `http://192.168.0.108:8000/network`.
