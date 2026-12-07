# Implementation Plan: Real-Time Network Devices Card & Dedicated `/network` Page

## Goal Description
Update the existing **Network** panel (middle right of the `origin/main` dashboard at `f8338ab`) to match the current clean UI design and display a live, real-time list of **only 3 connected network devices** showing each device's **Name/Identifier**, **IP Address**, **MAC Address**, and **Packets**, alongside a **"View All"** button in the top-right corner of the card. Clicking **"View All"** navigates to a new dedicated page (`/network`) that streams real-time data collected by the Raspberry Pi for **all connected devices** on the network/Wi-Fi, visually presenting each individual device's **Name/Identifier**, **IP Address**, **MAC Address**, **Packet count**, and real-time **Visited Platforms / Sources** (`ChatGPT`, `Claude`, `Gemini`, `Google`, `Facebook`, `YouTube`, `Instagram`, `WhatsApp`, `TikTok`, `GitHub`, etc.).

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Sources["Raspberry Pi Network Sources"]
        DHCP["DHCP Leases & DNS<br/>(dnsmasq.leases, rDNS/mDNS)"]
        ARP["ARP / Neighbor Table<br/>(ip neigh, /proc/net/arp)"]
        IW["Wi-Fi AP Stations<br/>(iw station dump)"]
        PKT["Live Packet Inspector<br/>(AF_PACKET DNS/TLS SNI + dnsmasq log)"]
    end

    subgraph Engine["FastAPI + Telemetry Engine"]
        MON["network_monitor.py<br/>NetworkDeviceMonitor"]
        TS["telemetry_service.py<br/>TelemetryService"]
        DB["SQLite (classroom.db)<br/>network_activity, devices"]
        API["api.py<br/>/network, /api/network/devices,<br/>/ws/telemetry"]
    end

    subgraph UI["Web Dashboard (Vanilla HTML/CSS/JS)"]
        CARD["Dashboard Network Card (/)<br/>Top 3 Devices + View All"]
        PAGE["Dedicated Network Page (/network)<br/>All Devices + Live Visited Platforms"]
    end

    DHCP & ARP & IW & PKT --> MON
    MON --> TS --> API
    MON --> DB
    API -- "WebSocket /ws/telemetry<br/>+ REST fallback" --> CARD
    API -- "WebSocket /ws/telemetry<br/>+ GET /api/network/devices" --> PAGE
    CARD -- "Click 'View All'" --> PAGE
```

---

## Important Notes

> [!NOTE]
> **Raw Packet Capture Privileges on Raspberry Pi**: The `AF_PACKET` live packet inspector (for real-time per-device packet counts, DNS queries, and TLS SNI hostnames like `chatgpt.com`, `claude.ai`, `youtube.com`) automatically activates when running on Linux/Raspberry Pi with `root` or `CAP_NET_RAW` capability. If running without raw-socket privileges (e.g., on macOS preview or unprivileged user), it degrades gracefully with zero crashes—falling back to `dnsmasq.log` / `pihole.log` tailing, `iw station dump`, DHCP leases, and ARP neighbor discovery.

> [!NOTE]
> **Zero Hardware Loop Interference**: All network scanning, reverse-DNS resolution, packet inspection, and SQLite persistence run on dedicated daemon threads inside `NetworkDeviceMonitor`, completely isolated from the 1.2s fire/gas/sensor safety loop in `TelemetryService`.

---

## Proposed Changes

### 1. Raspberry Pi Network & Live Traffic Monitor

#### [NEW] [network_monitor.py](network_monitor.py)
Create a focused, self-contained `NetworkDeviceMonitor` class with zero third-party dependencies (pure Python stdlib + Linux/Pi OS interfaces):
- **Platform / Source Classifier (`classify_domain`)**:
  - Recognizes specific platforms via longest-suffix matching:
    - **AI**: `ChatGPT` (`chatgpt.com`, `openai.com`, `oaistatic.com`, `oaiusercontent.com`), `Claude` (`claude.ai`, `anthropic.com`), `Gemini` (`gemini.google.com`, `aistudio.google.com`), `Perplexity` (`perplexity.ai`), `Copilot` (`copilot.microsoft.com`)
    - **Social & Messaging**: `Facebook`, `Instagram`, `TikTok`, `X / Twitter`, `WhatsApp`, `Telegram`, `Discord`, `Reddit`, `LinkedIn`, `Snapchat`
    - **Video & Media**: `YouTube`, `Netflix`, `Twitch`, `Spotify`
    - **Search, Dev & Education**: `Google`, `GitHub`, `Wikipedia`, `Stack Overflow`, `Google Classroom`, `Google Scholar`
    - **Fallback**: Clean root domain label for other public websites; ignores noisy `.local`/`.arpa` entries from platform badges.
- **Device Discovery Collectors**:
  - **ARP / Neighbor Table**: `ip -j neigh show` → `/proc/net/arp` → `arp -an` (macOS preview fallback).
  - **DHCP Leases & Name Resolution**: Reads `/var/lib/misc/dnsmasq.leases` and `/tmp/dhcp.leases`, plus a cached non-blocking reverse-DNS / mDNS lookup (`socket.gethostbyaddr` with 10-min TTL) and MAC fallback (`Device AA:BB`).
  - **Wi-Fi AP Stations**: Parses `iw dev <iface> station dump` for per-station `rx packets`, `tx packets`, `rx bytes`, `tx bytes`, and `signal` (dBm).
- **Live Packet Inspector (`AF_PACKET` + DNS Log Tail)**:
  - Lightweight background sniffer thread using `socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))` on Linux when permitted:
    - Parses Ethernet → IPv4 → UDP/TCP headers in pure Python (`struct.unpack`).
    - Increments live per-MAC / per-IP `rx_packets` and `tx_packets` counters in real time.
    - Parses **UDP port 53 DNS queries** (extracts queried QNAME).
    - Parses **TCP port 443 TLS ClientHello SNI extension** (extracts server hostname without decrypting any payload).
  - Automatic `dnsmasq.log` / `pihole.log` tailer fallback when `AF_PACKET` is unavailable.
- **SQLite Persistence (`classroom.db`)**:
  - Upserts detected devices into the existing `devices` table (`device_id`, `device_label`, `status`).
  - Periodically flushes aggregated platform/domain hits into the existing `network_activity` table (`timestamp`, `aggregate_key`, `domain`, `category`, `request_count`).
- **Thread-Safe Snapshot API (`get_snapshot(limit=None, search="", platform="")`)**:
  - Returns sorted live devices (online first, then highest packet count / most recent activity) with:
    ```python
    {
        "timestamp": "2026-12-07 22:30:00",
        "total_devices": 8,
        "online_devices": 6,
        "total_packets": 14820,
        "active_platforms": ["ChatGPT", "Claude", "YouTube", "Google", "Facebook"],
        "sources": {
            "arp": "active",
            "dhcp": "active",
            "iw_stations": "active",
            "packet_inspector": "active",  # or "fallback_dns_log" / "unavailable"
        },
        "devices": [
            {
                "id": "AA:BB:CC:11:22:33",
                "name": "Suraj-MacBook",
                "ip_address": "192.168.2.15",
                "mac_address": "AA:BB:CC:11:22:33",
                "packets": 4210,
                "rx_packets": 2810,
                "tx_packets": 1400,
                "status": "online",
                "last_seen": "2026-12-07 22:30:00",
                "visited_platforms": [
                    {"platform": "ChatGPT", "category": "AI", "hits": 14, "last_seen": "22:29:58", "domain": "chatgpt.com"},
                    {"platform": "Claude", "category": "AI", "hits": 9, "last_seen": "22:29:45", "domain": "claude.ai"},
                    {"platform": "YouTube", "category": "Video", "hits": 22, "last_seen": "22:29:30", "domain": "youtube.com"}
                ]
            }
        ]
    }
    ```

---

### 2. Telemetry Engine & FastAPI Endpoints

#### [MODIFY] [telemetry_service.py](telemetry_service.py)
- Instantiate `self.network_monitor = NetworkDeviceMonitor()` inside `TelemetryService.__init__`.
- Start `self.network_monitor.start()` in `start()` and stop it cleanly in `stop()`.
- Attach `network_devices` (summary + `preview` of top 3 devices + `devices` list) to the live telemetry `frame` so `/ws/telemetry` streams real-time device updates to both `/` and `/network` over the existing WebSocket without extra connections.

#### [MODIFY] [api.py](api.py)
- Add `GET /network` serving `static/network.html`.
- Add `GET /api/network/devices` supporting optional query parameters `limit` (e.g., `limit=3`), `search`, and `platform`, returning the live snapshot from `telemetry_engine.network_monitor` combined with current `wifi_anomaly` RF metrics.

---

### 3. Dashboard Middle-Right Network Card (`/`)

#### [MODIFY] [static/index.html](static/index.html)
- Update `<section class="panel wifi-panel">` (lines 416–446):
  - **Top-right header**: Keep the `Connected` status pill (`#wifiAnomalyLabel`) alongside a clean **"View All"** link button (`<a href="/network" id="btnViewAllNetwork" class="view-all-btn">View All</a>`).
  - **Existing RF metrics strip**: Keep `Signal`, `Traffic`, `Retries` cleanly above a subtle divider.
  - **3-Device Live Preview List**: Add `<div class="network-preview-section">` containing `#networkPreviewList` displaying **strictly up to 3 connected devices**, each row presenting:
    - **Name / Identifier** (with subtle live status dot)
    - **IP Address** & **MAC Address** (clean tabular monospace)
    - **Packets** (right-aligned badge, e.g., `1,240 pkts`)
  - Show a subtle count caption (e.g., `Showing 3 of 8 connected devices`) or a clean empty state (`Scanning network for connected devices…`) when none are detected yet.

#### [MODIFY] [static/app.js](static/app.js)
- Add `renderNetworkPreview(networkData)` called on every `/ws/telemetry` frame (and initial `GET /api/network/devices?limit=3` fallback).
- Render at most **3** devices (`devices.slice(0, 3)`) into `#networkPreviewList` with XSS-safe DOM creation (`textContent`), formatting Name/Identifier, IP Address, MAC Address, and Packets cleanly.

#### [MODIFY] [static/style.css](static/style.css)
- Add clean styles matching the existing light/dark CSS tokens (`--bg`, `--surface`, `--soft`, `--ink`, `--muted`, `--line`, `--blue`, `--green`, `--radius: 19px`):
  - `.wifi-panel-actions` and `.view-all-btn` for the top-right header layout
  - `.network-preview-list`, `.network-preview-item`, `.device-meta`, and `.packet-pill` for the compact 3-device list inside `.wifi-panel`
  - Full-page `/network` layout styles: `.network-summary-grid`, `.network-toolbar`, `.network-devices-table`, `.platform-pills`, and distinct subtle color-coded platform badges (`.plat-ai` for ChatGPT/Claude/Gemini, `.plat-social` for Facebook/Instagram/TikTok, `.plat-video` for YouTube/Netflix, `.plat-search` for Google, `.plat-msg` for WhatsApp/Discord, `.plat-dev` for GitHub).

---

### 4. Dedicated Real-Time Network Devices Page (`/network`)

#### [NEW] [static/network.html](static/network.html)
- Shares the exact `.app-shell`, `.topbar`, Light/Dark theme toggle, and clean card design of `index.html`.
- **Top bar**: Brand logo + **"← Back to dashboard"** link (`/`) + live WebSocket connection status pill + Theme toggle.
- **Page Heading**: `NETWORK MONITOR` / `Connected devices` + live update timestamp & Pi capture source pills (`ARP`, `DHCP`, `Wi-Fi`, `Packet Inspector`).
- **Summary KPI Row**:
  - Connected Devices count
  - Total Packets Observed
  - Wi-Fi Signal & Traffic (`dBm` / `pkt/s`)
  - Active Visited Platforms count
- **Filter Toolbar**:
  - Live search input (filter by Name/Identifier, IP Address, MAC Address, or Platform)
  - Platform filter dropdown (`All platforms`, `ChatGPT`, `Claude`, `Gemini`, `Google`, `Facebook`, `YouTube`, `Instagram`, `WhatsApp`, `TikTok`, `GitHub`, etc.)
- **Full Connected Devices Live Table**:
  - Columns:
    1. **Device / Identifier** (with live dot + subtitle showing status)
    2. **IP Address** (monospace)
    3. **MAC Address** (monospace)
    4. **Packets** (live count with subtle highlight animation when packet count increases)
    5. **Visited Platforms / Sources** (live visual platform pills such as `ChatGPT`, `Claude`, `Google`, `Facebook`, `YouTube` with hit counts and domain tooltips)
    6. **Last Active**

#### [NEW] [static/network.js](static/network.js)
- Respects saved theme (`localStorage.getItem("smartclass_theme")`) and theme toggle button.
- Loads initial state via `GET /api/network/devices` and subscribes to `WS /ws/telemetry` (with automatic reconnect + 3s REST polling fallback if WS drops).
- Renders all connected devices live, preserves search and platform filters across real-time updates, and visually highlights newly incremented packet counts and live platform activity.

---

### 5. Automated Tests

#### [NEW] [test_network_monitor.py](test_network_monitor.py)
- Unit tests for:
  - `classify_domain()` (`chatgpt.com` → `ChatGPT`, `claude.ai` → `Claude`, `www.google.com` → `Google`, `www.facebook.com` → `Facebook`, `youtube.com` → `YouTube`, etc.)
  - Raw DNS query packet parser (`_parse_dns_qname`)
  - Raw TLS ClientHello SNI parser (`_parse_tls_sni`)
  - `iw station dump` & `dnsmasq.leases` & ARP parsers
- FastAPI `TestClient` integration tests for:
  - `GET /network` returns `200 OK` HTML
  - `GET /api/network/devices?limit=3` returns at most 3 devices with `name`, `ip_address`, `mac_address`, `packets`, and `visited_platforms`
  - `WS /ws/telemetry` includes `network_devices` with `preview` (max 3) and `devices`

---

## Verification Plan

### Automated Tests
Run the new network monitor test suite and existing API telemetry tests:
```bash
.venv/bin/python -m unittest test_network_monitor.py -v
.venv/bin/python -m unittest test_api_telemetry.py -v
```

### Manual / Browser Verification
1. Start the local server: `.venv/bin/uvicorn api:app --host 127.0.0.1 --port 8000`
2. Open `http://127.0.0.1:8000/`:
   - Confirm the middle-right **Network** card matches the clean UI design with the **View All** button in the top-right corner, compact `Signal` / `Traffic` / `Retries`, and a live list of **at most 3** connected devices (Name/Identifier, IP Address, MAC Address, Packets).
3. Click **View All** → verify navigation to `http://127.0.0.1:8000/network`:
   - Confirm all connected devices appear live with Name/Identifier, IP Address, MAC Address, Packet count, and Visited Platforms/Sources pills.
   - Verify live search, platform filtering, light/dark theme switching, and **← Back to dashboard** navigation.
