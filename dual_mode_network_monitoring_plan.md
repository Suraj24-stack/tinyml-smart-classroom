# Implementation Plan: Dual-Mode Raspberry Pi Network Monitoring (Router Client + Classroom Hotspot/DNS)

## Goal Description
Upgrade the Smart Classroom network monitoring stack so it works seamlessly in **both** Raspberry Pi deployment topologies—with **automatic runtime mode detection** and zero manual code changes when switching between them:

1. **Mode A — Normal Wi-Fi Client on Your Existing Router** (e.g., Pi at `192.168.2.2` on home/school Wi-Fi):
   - Automatically discovers **all devices** on your router's LAN/Wi-Fi (not just devices already in the Pi's stale ARP cache) via a gentle, rate-limited `/24` subnet discovery + mDNS/Avahi/rDNS/OUI vendor naming.
   - Captures live **Visited Platforms (`ChatGPT`, `Claude`, `Google`, `Facebook`, `YouTube`, etc.)** & activity counts as soon as the router's Primary DNS is pointed to the Pi (via `dnsmasq.log`, `pihole.log`, or read-only Pi-hole FTL SQLite DB `/etc/pihole/pihole-FTL.db`).
2. **Mode B — Classroom Wi-Fi Hotspot / AP / Gateway** (Pi running `hostapd` + `dnsmasq` or acting as DNS/gateway):
   - Automatically detects active AP stations (`iw station dump`) and DHCP leases (`dnsmasq.leases`).
   - Captures **full live per-device RX/TX packet counts** + **real-time DNS & TLS SNI visited platforms** via `AF_PACKET` + `iw station dump` + `dnsmasq`.

---

## Dual-Mode Architecture Overview

```mermaid
flowchart TD
    PI["Raspberry Pi (network_monitor.py)<br/>Auto-Detects Mode Every Poll Cycle"]

    PI --> MODEA["Mode A: Router Wi-Fi Client<br/>(Pi connected to existing router)"]
    PI --> MODEB["Mode B: Classroom Hotspot / DNS Gateway<br/>(Pi is AP or DNS server)"]

    subgraph A_Sources["Mode A Collectors"]
        SCAN["Safe LAN Discovery<br/>(arp-scan / gentle /24 sweep -> ip neigh)"]
        NAMEA["Hostname & Vendor Resolver<br/>(avahi/mDNS + rDNS + OUI prefix)"]
        DNSA["DNS Log & Pi-hole FTL DB<br/>(when Router DNS -> Pi IP)"]
    end

    subgraph B_Sources["Mode B Collectors"]
        DHCPB["DHCP Leases<br/>(dnsmasq.leases)"]
        IWB["Wi-Fi AP Stations<br/>(iw station dump RX/TX pkts)"]
        SNIFFB["AF_PACKET Inspector<br/>(Live Packets + DNS + TLS SNI)"]
    end

    MODEA --> SCAN & NAMEA & DNSA
    MODEB --> DHCPB & IWB & SNIFFB

    SCAN & NAMEA & DNSA --> SNAP["Unified Live Snapshot<br/>(mode, devices, packets, visited_platforms)"]
    DHCPB & IWB & SNIFFB --> SNAP

    SNAP --> UI1["Dashboard Network Card (/)<br/>Top 3 Devices + View All"]
    SNAP --> UI2["Dedicated Page (/network)<br/>Mode Badge + All Devices + Live Platforms"]
```

---

## Important Deployment Note

> [!IMPORTANT]
> **What you need on your router in Mode A (Normal Wi-Fi Client) to see Visited Platforms:**
> Because Wi-Fi routers do not forward other devices' internet packets to a normal client Pi, **device discovery** (Name, IP, MAC) works immediately with zero router changes, while **Visited Platforms** (`ChatGPT`, `Claude`, `YouTube`, `Facebook`, `Google`, etc.) require pointing your router's **Primary DNS** to the Pi's IP (e.g., `192.168.2.2`) after running our 1-command `setup_pi_network.sh --mode dns` script.
> If you instead run `setup_pi_network.sh --mode hotspot`, the Pi creates its own classroom Wi-Fi and captures **both full packets and visited platforms automatically** with zero router changes.

---

## Proposed Changes

### 1. Dual-Mode Auto-Detection & Mode A/B Collectors

#### [MODIFY] [network_monitor.py](network_monitor.py)
- **Automatic Mode Detection (`_detect_mode`)**:
  - Returns one of:
    - `"hotspot_gateway"` — when `iw station dump` shows associated AP clients or local `dnsmasq.leases` is active alongside packet inspection.
    - `"router_client_dns"` — when Pi is a Wi-Fi client on an upstream router AND DNS logs / Pi-hole FTL DB are actively receiving queries.
    - `"router_client_lan"` — when Pi is a Wi-Fi client on an upstream router with LAN discovery active (no DNS forwarding yet).
- **Safe LAN Subnet Discovery (for Mode A — Router Wi-Fi Client)**:
  - Add a background, rate-limited `_lan_discovery_loop()` (runs every 45 seconds, never blocks telemetry):
    - Detects the Pi's active IPv4 `/24` subnet (e.g., `192.168.2.0/24` via `ip -4 addr show`).
    - If `arp-scan` is available and permitted, runs `arp-scan --localnet --quiet`; otherwise performs a gentle, bounded UDP/ICMP neighbor probe across the `/24` subnet so the OS ARP table (`ip neigh`) stays populated with **all active Wi-Fi/LAN devices** on your router.
- **Enhanced Device Naming (mDNS / Avahi + rDNS + OUI Vendor Lookup)**:
  - Add `avahi-resolve-address` fallback alongside `socket.gethostbyaddr` (resolves Apple/Android/Linux `.local` names like `Suraj-iPhone`, `MacBook-Pro`, `raspberrypi`).
  - Add a compact built-in OUI MAC prefix table (Apple, Samsung, Google, Intel, Espressif, Raspberry Pi, Xiaomi, OnePlus, TP-Link, Dell, HP, Lenovo) so unnamed devices show helpful identifiers like `Apple Device (3F:2A)` instead of generic `Device 3F:2A`.
- **Pi-hole FTL SQLite DB Reader (`/etc/pihole/pihole-FTL.db`)**:
  - Read-only incremental polling (`SELECT id, timestamp, domain, client FROM queries WHERE id > ?`) alongside existing `dnsmasq.log` / `pihole.log` tailing so Mode A works with either `dnsmasq` or Pi-hole out of the box.
- **Snapshot Metadata**:
  - Include `"mode": "hotspot_gateway" | "router_client_dns" | "router_client_lan"` and `"mode_label"` + `"pi_ip"` in `get_snapshot()`.

---

### 2. Raspberry Pi One-Command Setup Helper Script

#### [NEW] [setup_pi_network.sh](setup_pi_network.sh)
A safe, idempotent, non-destructive setup helper script for the Raspberry Pi (always backs up existing config files before writing) supporting three flags:
1. `./setup_pi_network.sh --mode dns` (**Mode A — Normal Wi-Fi Client + Live Platforms**):
   - Installs/configures lightweight `dnsmasq` in **DNS-only** mode (DHCP disabled so it never conflicts with your router), forwards upstream to `1.1.1.1` / `8.8.8.8`, and logs DNS queries to `/var/log/dnsmasq.log`.
   - Prints the exact Pi IP to enter as **Primary DNS** in your router settings.
2. `./setup_pi_network.sh --mode hotspot` (**Mode B — Classroom Wi-Fi Hotspot / AP**):
   - Configures `hostapd` + `dnsmasq` + `CAP_NET_RAW` for full standalone classroom Wi-Fi monitoring (DHCP + `iw station dump` packets + `AF_PACKET` DNS/TLS SNI).
3. `./setup_pi_network.sh --mode cap` (**Grant Non-Root Packet Capture**):
   - Applies `sudo setcap cap_net_raw+eip $(readlink -f .venv/bin/python)` so `AF_PACKET` works without running FastAPI as `root`.

---

### 3. UI Mode Indicator & Helpful Guidance on `/network`

#### [MODIFY] [static/network.html](static/network.html), [static/network.js](static/network.js), [static/style.css](static/style.css)
- Add a clean **Mode Badge** in the `/network` header (`Hotspot / Gateway`, `Router Client + DNS`, or `Router Client · LAN Scan`).
- If running in `router_client_lan` mode (no DNS forwarding yet), display a subtle, dismissible info banner explaining: *"Connected as a router Wi-Fi client — all LAN devices are visible. To see live visited platforms (ChatGPT, Claude, YouTube, etc.) for other devices, point your router's DNS to `<pi_ip>` or switch to Hotspot mode."* (Automatically hides the moment DNS or `AF_PACKET` platform traffic arrives.)

---

### 4. Automated Tests

#### [MODIFY] [test_network_monitor.py](test_network_monitor.py)
- Add unit tests for:
  - Dual-mode auto-detection (`hotspot_gateway`, `router_client_dns`, `router_client_lan`).
  - OUI vendor naming fallback (`Apple Device`, `Raspberry Pi`, etc.).
  - Pi-hole FTL read-only SQLite query ingestion (`_collect_pihole_db`) using a temporary SQLite DB.

---

## Verification Plan

### Automated Tests
```bash
.venv/bin/python -m unittest test_network_monitor.py -v
.venv/bin/python -m unittest test_api_telemetry.py -v
node --check static/app.js && node --check static/network.js
bash -n setup_pi_network.sh
```

### Manual Verification on Raspberry Pi
1. **Mode A (Router Wi-Fi Client)**: Pull latest code on the Pi (`192.168.2.2`), open `/network`, confirm all LAN devices populate automatically via subnet discovery + mDNS/OUI naming. Optionally run `sudo ./setup_pi_network.sh --mode dns` and set router Primary DNS to `192.168.2.2` to verify live `ChatGPT`, `Claude`, `Google`, `Facebook`, `YouTube` badges appear for connected phones/laptops.
2. **Mode B (Hotspot / Gateway)**: Run with `hostapd` + `dnsmasq` + `CAP_NET_RAW`, confirm mode badge switches automatically to `Hotspot / Gateway` and live RX/TX packets + DNS/TLS SNI platforms stream in real time.
