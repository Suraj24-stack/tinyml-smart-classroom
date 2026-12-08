# network_monitor.py - Real-Time Raspberry Pi Network Device & Traffic Monitor
import os
import re
import json
import time
import socket
import struct
import sqlite3
import logging
import ipaddress
import threading
import subprocess
import datetime
from collections import defaultdict
from typing import Dict, Any, List, Optional, Tuple

import db

log = logging.getLogger("smartclass.network")

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}([:\-][0-9a-fA-F]{2}){5}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_DNSMASQ_QUERY_RE = re.compile(
    r"query\[(?P<qtype>[A-Za-z0-9_]+)\]\s+(?P<domain>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:\.]+)"
)

# Longest-suffix platform classification rules: (domain_suffix, platform_name, category)
_PLATFORM_RULES: List[Tuple[str, str, str]] = [
    # AI Platforms (specific suffixes before generic google.com / microsoft.com)
    ("chatgpt.com", "ChatGPT", "AI"),
    ("openai.com", "ChatGPT", "AI"),
    ("oaistatic.com", "ChatGPT", "AI"),
    ("oaiusercontent.com", "ChatGPT", "AI"),
    ("claude.ai", "Claude", "AI"),
    ("anthropic.com", "Claude", "AI"),
    ("gemini.google.com", "Gemini", "AI"),
    ("aistudio.google.com", "Gemini", "AI"),
    ("perplexity.ai", "Perplexity", "AI"),
    ("copilot.microsoft.com", "Copilot", "AI"),
    # Education & Dev
    ("classroom.google.com", "Google Classroom", "Education"),
    ("scholar.google.com", "Google Scholar", "Education"),
    ("github.com", "GitHub", "Dev"),
    ("githubusercontent.com", "GitHub", "Dev"),
    ("stackoverflow.com", "Stack Overflow", "Dev"),
    ("wikipedia.org", "Wikipedia", "Education"),
    # Social Media
    ("facebook.com", "Facebook", "Social"),
    ("fb.com", "Facebook", "Social"),
    ("fbcdn.net", "Facebook", "Social"),
    ("fbsbx.com", "Facebook", "Social"),
    ("messenger.com", "Facebook", "Social"),
    ("instagram.com", "Instagram", "Social"),
    ("cdninstagram.com", "Instagram", "Social"),
    ("ig.me", "Instagram", "Social"),
    ("tiktok.com", "TikTok", "Social"),
    ("tiktokv.com", "TikTok", "Social"),
    ("tiktokcdn.com", "TikTok", "Social"),
    ("musical.ly", "TikTok", "Social"),
    ("byteoversea.com", "TikTok", "Social"),
    ("twitter.com", "X / Twitter", "Social"),
    ("x.com", "X / Twitter", "Social"),
    ("twimg.com", "X / Twitter", "Social"),
    ("reddit.com", "Reddit", "Social"),
    ("redd.it", "Reddit", "Social"),
    ("linkedin.com", "LinkedIn", "Social"),
    ("snapchat.com", "Snapchat", "Social"),
    # Messaging
    ("whatsapp.com", "WhatsApp", "Messaging"),
    ("whatsapp.net", "WhatsApp", "Messaging"),
    ("wa.me", "WhatsApp", "Messaging"),
    ("telegram.org", "Telegram", "Messaging"),
    ("t.me", "Telegram", "Messaging"),
    ("discord.com", "Discord", "Messaging"),
    ("discordapp.com", "Discord", "Messaging"),
    ("discord.gg", "Discord", "Messaging"),
    # Video & Streaming
    ("youtube.com", "YouTube", "Video"),
    ("youtu.be", "YouTube", "Video"),
    ("googlevideo.com", "YouTube", "Video"),
    ("ytimg.com", "YouTube", "Video"),
    ("youtube-nocookie.com", "YouTube", "Video"),
    ("netflix.com", "Netflix", "Video"),
    ("nflxvideo.net", "Netflix", "Video"),
    ("twitch.tv", "Twitch", "Video"),
    ("spotify.com", "Spotify", "Media"),
    ("scdn.co", "Spotify", "Media"),
    # Search & Cloud
    ("google.com", "Google", "Search"),
    ("googleapis.com", "Google", "Search"),
    ("gstatic.com", "Google", "Search"),
    ("googleusercontent.com", "Google", "Search"),
    ("gmail.com", "Google", "Search"),
    ("gvt1.com", "Google", "Search"),
    ("gvt2.com", "Google", "Search"),
    ("apple.com", "Apple", "Cloud"),
    ("icloud.com", "Apple", "Cloud"),
    ("microsoft.com", "Microsoft", "Cloud"),
    ("live.com", "Microsoft", "Cloud"),
    ("office.com", "Microsoft", "Cloud"),
    # Gaming
    ("roblox.com", "Roblox", "Gaming"),
    ("steampowered.com", "Steam", "Gaming"),
    ("epicgames.com", "Epic Games", "Gaming"),
]


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac or not isinstance(mac, str):
        return None
    cleaned = mac.strip().replace("-", ":").upper()
    parts = cleaned.split(":")
    if len(parts) == 6 and all(1 <= len(p) <= 2 and all(c in "0123456789ABCDEF" for c in p) for p in parts):
        norm = ":".join(p.zfill(2) for p in parts)
        if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return None
        return norm
    if _MAC_RE.match(cleaned) and cleaned not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return cleaned
    return None


def is_valid_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
        if ip_obj.is_multicast or ip_obj.is_unspecified or ip.strip() == "255.255.255.255":
            return False
        return True
    except ValueError:
        return False


def sanitize_text(val: Optional[str], max_len: int = 64) -> str:
    if not val:
        return ""
    cleaned = re.sub(r"[\x00-\x1f\x7f<>\"'`]", "", str(val)).strip()
    return cleaned[:max_len]


def normalize_domain(domain: Optional[str]) -> Optional[str]:
    if not domain or not isinstance(domain, str):
        return None
    d = domain.strip().rstrip(".").lower()
    if not d or len(d) > 253:
        return None
    if any(ch in d for ch in ("<", ">", '"', "'", " ", "/", "\\")):
        return None
    if d.endswith((".local", ".lan", ".arpa")) or d == "localhost":
        return d
    if _DOMAIN_RE.match(d):
        return d
    return None


def classify_domain(domain: str) -> Tuple[str, str]:
    """Return (platform_name, category) for a normalized domain."""
    d = (domain or "").lower().rstrip(".")
    if not d or d.endswith((".local", ".lan", ".arpa")) or d == "localhost" or "." not in d:
        return "Local Network", "Local"

    best_match: Optional[Tuple[int, str, str]] = None
    for suffix, platform, category in _PLATFORM_RULES:
        if d == suffix or d.endswith("." + suffix):
            if best_match is None or len(suffix) > best_match[0]:
                best_match = (len(suffix), platform, category)
    if best_match:
        return best_match[1], best_match[2]

    # Clean root domain fallback (e.g., sub.example.org -> example.org)
    parts = d.split(".")
    root = ".".join(parts[-2:]) if len(parts) >= 2 else d
    return root, "Web"


def parse_dns_qname(payload: bytes) -> Optional[str]:
    """Parse the first QNAME from a raw UDP DNS query packet."""
    if not payload or len(payload) < 13:
        return None
    try:
        flags, qdcount = struct.unpack("!HH", payload[2:6])
        # QR bit (0x8000) == 0 means query; require at least 1 question
        if (flags & 0x8000) != 0 or qdcount < 1:
            return None
        labels: List[str] = []
        idx = 12
        jumps = 0
        while idx < len(payload) and jumps < 10:
            length = payload[idx]
            if length == 0:
                break
            if (length & 0xC0) == 0xC0:
                if idx + 1 >= len(payload):
                    return None
                ptr = ((length & 0x3F) << 8) | payload[idx + 1]
                if ptr >= len(payload):
                    return None
                idx = ptr
                jumps += 1
                continue
            idx += 1
            if idx + length > len(payload):
                return None
            labels.append(payload[idx : idx + length].decode("ascii", errors="ignore"))
            idx += length
        if not labels:
            return None
        return normalize_domain(".".join(labels))
    except Exception:
        return None


def parse_tls_sni(payload: bytes) -> Optional[str]:
    """Extract Server Name Indication (SNI) hostname from a raw TLS ClientHello payload."""
    if not payload or len(payload) < 43:
        return None
    try:
        # TLS Record: ContentType=0x16 (Handshake), Version=0x03xx
        if payload[0] != 0x16 or payload[1] != 0x03:
            return None
        rec_len = struct.unpack("!H", payload[3:5])[0]
        end = min(len(payload), 5 + rec_len)
        idx = 5
        # HandshakeType=0x01 (ClientHello)
        if idx + 4 > end or payload[idx] != 0x01:
            return None
        idx += 4  # handshake type (1) + length (3)
        idx += 2  # client_version
        idx += 32  # random
        if idx >= end:
            return None
        session_len = payload[idx]
        idx += 1 + session_len
        if idx + 2 > end:
            return None
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len
        if idx >= end:
            return None
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > end:
            return None
        ext_total_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        ext_end = min(end, idx + ext_total_len)
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if idx + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                # Server Name List
                sni_idx = idx + 2  # skip list length
                sni_end = idx + ext_len
                while sni_idx + 3 <= sni_end:
                    name_type = payload[sni_idx]
                    name_len = struct.unpack("!H", payload[sni_idx + 1 : sni_idx + 3])[0]
                    sni_idx += 3
                    if name_type == 0x00 and sni_idx + name_len <= sni_end:
                        host = payload[sni_idx : sni_idx + name_len].decode("ascii", errors="ignore")
                        return normalize_domain(host)
                    sni_idx += name_len
            idx += ext_len
    except Exception:
        return None
    return None


# Common OUI (MAC prefix) vendor lookup for readable device names when DHCP/mDNS is absent
_OUI_VENDORS: Dict[str, str] = {
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "28:CD:C1": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "BC:D0:74": "Apple",
    "DC:A9:04": "Apple",
    "AC:DE:48": "Apple",
    "00:1B:63": "Apple",
    "28:CF:E9": "Apple",
    "34:36:3B": "Apple",
    "78:4F:43": "Apple",
    "88:66:5A": "Apple",
    "C8:2A:14": "Apple",
    "F4:5C:89": "Apple",
    "14:7D:DA": "Apple",
    "00:24:D7": "Intel",
    "3C:97:0E": "Intel",
    "48:51:B7": "Intel",
    "A4:C4:94": "Intel",
    "D4:3B:04": "Intel",
    "34:23:BA": "Samsung",
    "50:01:BB": "Samsung",
    "78:47:1D": "Samsung",
    "8C:F5:A3": "Samsung",
    "BC:14:EF": "Samsung",
    "CC:07:AB": "Samsung",
    "F4:09:D8": "Samsung",
    "3C:5A:B4": "Google",
    "54:60:09": "Google",
    "94:EB:2C": "Google",
    "F4:F5:D8": "Google",
    "24:0A:C4": "Espressif",
    "30:AE:A4": "Espressif",
    "84:CC:A8": "Espressif",
    "A4:CF:12": "Espressif",
    "EC:FA:BC": "Espressif",
    "50:EC:50": "Xiaomi",
    "64:B4:73": "Xiaomi",
    "7C:1D:D9": "Xiaomi",
    "98:FA:E3": "Xiaomi",
    "AC:37:43": "OnePlus",
    "94:65:2D": "OnePlus",
    "50:C7:BF": "TP-Link",
    "C0:25:E9": "TP-Link",
    "B0:BE:76": "TP-Link",
    "00:14:22": "Dell",
    "18:03:73": "Dell",
    "F8:B1:56": "Dell",
    "3C:D9:2B": "HP",
    "94:57:A5": "HP",
    "00:21:CC": "Lenovo",
    "54:EE:75": "Lenovo",
    "28:16:AD": "Microsoft",
    "7C:1E:52": "Microsoft",
}


def lookup_mac_vendor(mac: Optional[str]) -> Optional[str]:
    norm = normalize_mac(mac)
    if not norm:
        return None
    return _OUI_VENDORS.get(norm[:8])


def _get_local_ipv4() -> Optional[str]:
    """Return the primary non-loopback IPv4 address of this host."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if is_valid_ip(ip) and not ip.startswith("127."):
                return ip
        finally:
            s.close()
    except Exception:
        pass
    return None


def detect_network_mode(sources: Dict[str, str]) -> Tuple[str, str]:
    """Auto-detect whether Pi is operating as a Hotspot/Gateway, Router Client + DNS, or Router Client (LAN Scan)."""
    iw_active = sources.get("iw_stations") == "active"
    dhcp_active = sources.get("dhcp") == "active"
    pkt_active = sources.get("packet_inspector") in ("active", "dns_log")
    pihole_active = sources.get("pihole_db") == "active"

    if iw_active or (dhcp_active and pkt_active):
        return "hotspot_gateway", "Hotspot / Gateway"
    if pihole_active or pkt_active:
        return "router_client_dns", "Router Client + DNS"
    return "router_client_lan", "Router Client · LAN Scan"


def _run_cmd(cmd: List[str], timeout: float = 2.5) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.stdout if res.returncode == 0 else ""
    except Exception:
        return ""


class NetworkDeviceMonitor:
    """
    Real-time Raspberry Pi network device, packet, and visited-platform monitor.
    Combines DHCP leases, ARP/neighbor tables, Wi-Fi `iw station dump`,
    and optional `AF_PACKET` raw DNS/TLS SNI inspection (with `dnsmasq` log fallback).
    """

    def __init__(
        self,
        wifi_iface: Optional[str] = None,
        dhcp_leases_path: Optional[str] = None,
        dns_log_path: Optional[str] = None,
        pihole_db_path: Optional[str] = None,
        poll_interval: float = 3.0,
    ):
        self.wifi_iface = wifi_iface or os.environ.get("SMARTCLASS_WIFI_IFACE", "wlan0")
        self.dhcp_leases_path = dhcp_leases_path or os.environ.get("SMARTCLASS_DHCP_LEASES")
        self.dns_log_path = dns_log_path or os.environ.get("SMARTCLASS_DNS_LOG")
        self.pihole_db_path = pihole_db_path or os.environ.get("SMARTCLASS_PIHOLE_DB", "/etc/pihole/pihole-FTL.db")
        self.poll_interval = poll_interval

        self._lock = threading.Lock()
        self._running = False
        self._poll_thread: Optional[threading.Thread] = None
        self._sniffer_thread: Optional[threading.Thread] = None
        self._lan_scan_thread: Optional[threading.Thread] = None
        self._sniffer_sock = None
        self._pihole_last_id = 0

        # Live in-memory packet counters from AF_PACKET sniffer: mac_or_ip -> {"rx": int, "tx": int, "last_seen": float}
        self._pkt_counters: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"rx": 0, "tx": 0, "last_seen": 0.0})
        # Live visited platforms per device key (mac or ip):
        # device_key -> {platform_name: {"platform": str, "category": str, "hits": int, "last_seen": str, "last_ts": float, "domain": str}}
        self._device_platforms: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        # Pending SQLite network_activity flush buffer: (device_key, domain, category) -> count
        self._pending_db_activity: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._last_db_flush = 0.0

        # Hostname reverse-DNS cache: ip -> (hostname, expires_at)
        self._rdns_cache: Dict[str, Tuple[str, float]] = {}
        self._rdns_inflight: set = set()

        # DNS text log tail state
        self._dns_log_offset = 0
        self._dns_log_inode: Optional[int] = None

        # Source health tracking
        self._sources: Dict[str, str] = {
            "arp": "initializing",
            "dhcp": "unavailable",
            "iw_stations": "unavailable",
            "packet_inspector": "unavailable",
            "pihole_db": "unavailable",
            "lan_discovery": "standby",
        }
        self._pi_ip = _get_local_ipv4() or ""

        # Latest computed snapshot
        self._snapshot: Dict[str, Any] = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "mode": "router_client_lan",
            "mode_label": "Router Client · LAN Scan",
            "pi_ip": self._pi_ip,
            "total_devices": 0,
            "online_devices": 0,
            "total_packets": 0,
            "active_platforms": [],
            "sources": dict(self._sources),
            "preview": [],
            "devices": [],
        }

    # ----------------- Lifecycle -----------------
    def start(self):
        if self._running:
            return
        self._running = True
        self._start_packet_inspector()
        self._poll_thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="NetworkDeviceMonitor"
        )
        self._poll_thread.start()
        self._lan_scan_thread = threading.Thread(
            target=self._lan_discovery_loop, daemon=True, name="LANDiscovery"
        )
        self._lan_scan_thread.start()
        log.info("NetworkDeviceMonitor started.")

    def stop(self):
        self._running = False
        if self._sniffer_sock:
            try:
                self._sniffer_sock.close()
            except Exception:
                pass
            self._sniffer_sock = None
        try:
            self._flush_db_activity()
        except Exception:
            pass

    # ----------------- AF_PACKET Live Packet Inspector -----------------
    def _start_packet_inspector(self):
        if not hasattr(socket, "AF_PACKET"):
            with self._lock:
                self._sources["packet_inspector"] = "unavailable"
            return
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            sock.settimeout(1.0)
            self._sniffer_sock = sock
            with self._lock:
                self._sources["packet_inspector"] = "active"
            self._sniffer_thread = threading.Thread(
                target=self._sniffer_loop, daemon=True, name="PacketInspector"
            )
            self._sniffer_thread.start()
            log.info("AF_PACKET live DNS/TLS SNI packet inspector active.")
        except PermissionError:
            log.info("AF_PACKET requires root/CAP_NET_RAW; falling back to dnsmasq/OS counters.")
            with self._lock:
                self._sources["packet_inspector"] = "fallback"
        except Exception as e:
            log.debug("AF_PACKET init skipped: %s", e)
            with self._lock:
                self._sources["packet_inspector"] = "fallback"

    def _sniffer_loop(self):
        while self._running and self._sniffer_sock:
            try:
                raw_frame, _ = self._sniffer_sock.recvfrom(4096)
                self._handle_raw_frame(raw_frame)
            except socket.timeout:
                continue
            except OSError:
                if not self._running:
                    break
            except Exception:
                continue

    def _handle_raw_frame(self, frame: bytes):
        """Parse Ethernet + IPv4 + UDP(53)/TCP(443) for packet counts, DNS queries, and TLS SNI."""
        if len(frame) < 34:
            return
        dst_mac = ":".join(f"{b:02X}" for b in frame[0:6])
        src_mac = ":".join(f"{b:02X}" for b in frame[6:12])
        eth_type = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if eth_type == 0x8100 and len(frame) >= 38:  # 802.1Q VLAN tag
            eth_type = struct.unpack("!H", frame[16:18])[0]
            offset = 18
        if eth_type != 0x0800:  # IPv4 only
            return

        ip_hdr = frame[offset:]
        if len(ip_hdr) < 20:
            return
        ihl = (ip_hdr[0] & 0x0F) * 4
        if ihl < 20 or len(ip_hdr) < ihl:
            return
        proto = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])

        now_t = time.time()
        src_mac_norm = normalize_mac(src_mac)
        dst_mac_norm = normalize_mac(dst_mac)

        with self._lock:
            if src_mac_norm:
                c = self._pkt_counters[src_mac_norm]
                c["tx"] += 1
                c["last_seen"] = now_t
            if dst_mac_norm:
                c = self._pkt_counters[dst_mac_norm]
                c["rx"] += 1
                c["last_seen"] = now_t
            if is_valid_ip(src_ip):
                c = self._pkt_counters[src_ip]
                c["tx"] += 1
                c["last_seen"] = now_t
            if is_valid_ip(dst_ip):
                c = self._pkt_counters[dst_ip]
                c["rx"] += 1
                c["last_seen"] = now_t

        transport = ip_hdr[ihl:]
        domain: Optional[str] = None
        if proto == 17 and len(transport) >= 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            if dst_port == 53:
                domain = parse_dns_qname(transport[8:])
        elif proto == 6 and len(transport) >= 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            data_off = ((transport[12] >> 4) & 0x0F) * 4
            if dst_port == 443 and data_off >= 20 and len(transport) > data_off:
                domain = parse_tls_sni(transport[data_off:])

        if domain:
            self.record_domain_visit(
                domain=domain,
                client_ip=src_ip if is_valid_ip(src_ip) else None,
                client_mac=src_mac_norm,
            )

    def record_domain_visit(
        self,
        domain: str,
        client_ip: Optional[str] = None,
        client_mac: Optional[str] = None,
        timestamp_str: Optional[str] = None,
    ):
        """Record a real-time visited domain/platform for a device (thread-safe)."""
        dom = normalize_domain(domain)
        if not dom:
            return
        platform, category = classify_domain(dom)
        if category == "Local":
            return

        now_t = time.time()
        ts_short = (timestamp_str or datetime.datetime.now().strftime("%H:%M:%S"))[-8:]
        keys = []
        if client_mac:
            m = normalize_mac(client_mac)
            if m:
                keys.append(m)
        if client_ip and is_valid_ip(client_ip):
            keys.append(client_ip)
        if not keys:
            return

        with self._lock:
            for key in keys:
                plat_map = self._device_platforms[key]
                rec = plat_map.get(platform)
                if rec:
                    rec["hits"] += 1
                    rec["last_seen"] = ts_short
                    rec["last_ts"] = now_t
                    rec["domain"] = dom
                else:
                    plat_map[platform] = {
                        "platform": platform,
                        "category": category,
                        "hits": 1,
                        "last_seen": ts_short,
                        "last_ts": now_t,
                        "domain": dom,
                    }
                # Prune very old platform entries (> 60 minutes)
                if len(plat_map) > 25:
                    oldest = sorted(plat_map.items(), key=lambda kv: kv[1]["last_ts"])[:-25]
                    for old_k, _ in oldest:
                        plat_map.pop(old_k, None)

            primary_key = keys[0]
            self._pending_db_activity[(primary_key, dom, category)] += 1

    # ----------------- OS & Pi Collectors -----------------
    def _collect_arp_neighbors(self) -> Tuple[List[Dict[str, str]], str]:
        entries: List[Dict[str, str]] = []
        seen_ips = set()

        # 1. Linux `ip -j neigh show`
        out = _run_cmd(["ip", "-j", "neigh", "show"])
        if out.strip().startswith("["):
            try:
                for row in json.loads(out):
                    ip = row.get("dst", "")
                    mac = normalize_mac(row.get("lladdr"))
                    state = ",".join(row.get("state", []))
                    if is_valid_ip(ip) and mac and "FAILED" not in state and "INCOMPLETE" not in state:
                        if ip not in seen_ips:
                            seen_ips.add(ip)
                            entries.append({"ip": ip, "mac": mac, "state": state or "REACHABLE"})
                return entries, "active"
            except Exception:
                pass

        # 2. Linux `/proc/net/arp`
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip, flags, mac = parts[0], parts[2], normalize_mac(parts[3])
                            if is_valid_ip(ip) and mac and flags != "0x0" and ip not in seen_ips:
                                seen_ips.add(ip)
                                entries.append({"ip": ip, "mac": mac, "state": "REACHABLE"})
                return entries, "active"
            except Exception:
                pass

        # 3. macOS / BSD `arp -an`
        out_arp = _run_cmd(["arp", "-an"])
        if out_arp:
            for line in out_arp.splitlines():
                m = re.search(r"\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>[0-9a-fA-F:]+)", line)
                if m:
                    ip = m.group("ip")
                    mac = normalize_mac(m.group("mac"))
                    if is_valid_ip(ip) and mac and ip not in seen_ips:
                        seen_ips.add(ip)
                        entries.append({"ip": ip, "mac": mac, "state": "REACHABLE"})
            return entries, "active"

        return entries, "unavailable"

    def _collect_dhcp_leases(self) -> Tuple[Dict[str, Dict[str, str]], str]:
        candidates = []
        if self.dhcp_leases_path:
            candidates.append(self.dhcp_leases_path)
        candidates.extend(["/var/lib/misc/dnsmasq.leases", "/tmp/dhcp.leases"])

        leases: Dict[str, Dict[str, str]] = {}
        for path in candidates:
            if path and os.path.isfile(path) and os.access(path, os.R_OK):
                try:
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            parts = line.strip().split()
                            if len(parts) >= 4:
                                mac = normalize_mac(parts[1])
                                ip = parts[2]
                                host = sanitize_text("" if parts[3] == "*" else parts[3], 64)
                                if mac and is_valid_ip(ip):
                                    leases[mac] = {"mac": mac, "ip": ip, "hostname": host}
                    return leases, "active"
                except Exception:
                    continue
        return leases, "unavailable"

    @staticmethod
    def parse_iw_station_dump(raw_output: str) -> Dict[str, Dict[str, Any]]:
        stations: Dict[str, Dict[str, Any]] = {}
        if not raw_output:
            return stations
        for block in raw_output.split("Station "):
            block = block.strip()
            if not block:
                continue
            first_line = block.splitlines()[0]
            mac = normalize_mac(first_line.split()[0])
            if not mac:
                continue
            rx_pkt = re.search(r"rx packets:\s*(\d+)", block)
            tx_pkt = re.search(r"tx packets:\s*(\d+)", block)
            rx_b = re.search(r"rx bytes:\s*(\d+)", block)
            tx_b = re.search(r"tx bytes:\s*(\d+)", block)
            sig = re.search(r"signal:\s*(-?\d+)", block)
            stations[mac] = {
                "mac": mac,
                "rx_packets": int(rx_pkt.group(1)) if rx_pkt else 0,
                "tx_packets": int(tx_pkt.group(1)) if tx_pkt else 0,
                "rx_bytes": int(rx_b.group(1)) if rx_b else None,
                "tx_bytes": int(tx_b.group(1)) if tx_b else None,
                "rssi": int(sig.group(1)) if sig else None,
            }
        return stations

    def _collect_iw_stations(self) -> Tuple[Dict[str, Dict[str, Any]], str]:
        out = _run_cmd(["iw", "dev", self.wifi_iface, "station", "dump"])
        stations = self.parse_iw_station_dump(out)
        return stations, ("active" if stations else "unavailable")

    def _tail_dns_logs(self) -> bool:
        candidates = []
        if self.dns_log_path:
            candidates.append(self.dns_log_path)
        candidates.extend(["/var/log/dnsmasq.log", "/var/log/pihole/pihole.log"])

        for path in candidates:
            if path and os.path.isfile(path) and os.access(path, os.R_OK):
                try:
                    st = os.stat(path)
                    if self._dns_log_inode != st.st_ino or st.st_size < self._dns_log_offset:
                        self._dns_log_inode = st.st_ino
                        self._dns_log_offset = max(0, st.st_size - 65536)
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        f.seek(self._dns_log_offset)
                        lines = f.readlines()
                        self._dns_log_offset = f.tell()
                    for line in lines[-500:]:
                        m = _DNSMASQ_QUERY_RE.search(line)
                        if m:
                            dom = normalize_domain(m.group("domain"))
                            ip = m.group("ip")
                            if dom and is_valid_ip(ip):
                                with self._lock:
                                    self._pkt_counters[ip]["tx"] += 1
                                    self._pkt_counters[ip]["last_seen"] = time.time()
                                self.record_domain_visit(domain=dom, client_ip=ip)
                    return True
                except Exception:
                    continue
        return False

    def _collect_pihole_db(self) -> str:
        """Read-only incremental polling of Pi-hole FTL SQLite DB if present."""
        path = self.pihole_db_path
        if not path or not os.path.isfile(path) or not os.access(path, os.R_OK):
            return "unavailable"
        try:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
            con.row_factory = sqlite3.Row
            try:
                if self._pihole_last_id == 0:
                    row = con.execute("SELECT COALESCE(MAX(id), 0) AS m FROM queries").fetchone()
                    self._pihole_last_id = max(0, int(row["m"]) - 100)
                rows = con.execute(
                    "SELECT id, timestamp, domain, client FROM queries WHERE id > ? ORDER BY id ASC LIMIT 500",
                    (self._pihole_last_id,),
                ).fetchall()
            finally:
                con.close()
            for r in rows:
                self._pihole_last_id = int(r["id"])
                dom = normalize_domain(r["domain"])
                ip = str(r["client"] or "").strip()
                if dom and is_valid_ip(ip):
                    ts_str = datetime.datetime.fromtimestamp(int(r["timestamp"])).strftime("%H:%M:%S")
                    with self._lock:
                        self._pkt_counters[ip]["tx"] += 1
                        self._pkt_counters[ip]["last_seen"] = time.time()
                    self.record_domain_visit(domain=dom, client_ip=ip, timestamp_str=ts_str)
            return "active"
        except Exception as e:
            log.debug("Pi-hole FTL DB read skipped: %s", e)
            return "unavailable"

    def _run_lan_discovery_once(self) -> bool:
        """Gentle, rate-limited LAN /24 neighbor discovery so ARP stays fresh in Router Client mode."""
        local_ip = _get_local_ipv4()
        if not local_ip:
            return False
        self._pi_ip = local_ip

        # 1. Prefer `arp-scan --localnet` if installed and permitted
        out = _run_cmd(["arp-scan", "--localnet", "--quiet", "--retry=1", "--timeout=200"], timeout=6.0)
        if out.strip():
            return True

        # 2. Gentle non-root UDP probe across local /24 to trigger OS ARP resolution
        parts = local_ip.split(".")
        if len(parts) != 4:
            return False
        prefix = ".".join(parts[:3])
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            for host in range(1, 255):
                if not self._running:
                    break
                target = f"{prefix}.{host}"
                if target == local_ip:
                    continue
                try:
                    sock.sendto(b"\x00", (target, 5353))
                except OSError:
                    pass
                if host % 32 == 0:
                    time.sleep(0.05)
        finally:
            sock.close()
        return True

    def _lan_discovery_loop(self):
        # Short initial delay so startup stays instant
        time.sleep(2.0)
        while self._running:
            try:
                ok = self._run_lan_discovery_once()
                with self._lock:
                    self._sources["lan_discovery"] = "active" if ok else "unavailable"
            except Exception as e:
                log.debug("LAN discovery warning: %s", e)
            for _ in range(45):
                if not self._running:
                    break
                time.sleep(1.0)

    def _schedule_rdns(self, ip: str):
        now_t = time.time()
        with self._lock:
            cached = self._rdns_cache.get(ip)
            if cached and cached[1] > now_t:
                return
            if ip in self._rdns_inflight or len(self._rdns_inflight) >= 8:
                return
            self._rdns_inflight.add(ip)

        def _worker():
            host = ""
            try:
                name, _, _ = socket.gethostbyaddr(ip)
                host = sanitize_text(name.split(".")[0], 64)
            except Exception:
                host = ""
            if not host:
                avahi = _run_cmd(["avahi-resolve-address", "-4", ip], timeout=1.5)
                if avahi.strip():
                    parts = avahi.strip().split()
                    if len(parts) >= 2:
                        host = sanitize_text(parts[1].rstrip(".").split(".")[0], 64)
            with self._lock:
                self._rdns_cache[ip] = (host, time.time() + 600.0)
                self._rdns_inflight.discard(ip)

        threading.Thread(target=_worker, daemon=True, name=f"rDNS-{ip}").start()

    def _resolve_device_name(self, ip: Optional[str], mac: Optional[str], dhcp_name: str, db_label: str) -> str:
        if db_label:
            return sanitize_text(db_label, 64)
        if dhcp_name:
            return sanitize_text(dhcp_name, 64)
        if ip:
            with self._lock:
                cached = self._rdns_cache.get(ip)
            if cached and cached[0]:
                return cached[0]
            self._schedule_rdns(ip)
        if mac:
            tail = ":".join(mac.split(":")[-2:])
            vendor = lookup_mac_vendor(mac)
            if vendor:
                return f"{vendor} ({tail})"
            return f"Device {tail}"
        return ip or "Unknown Device"

    # ----------------- SQLite Persistence -----------------
    def _flush_db_activity(self, devices: Optional[List[Dict[str, Any]]] = None):
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock:
            pending = dict(self._pending_db_activity)
            self._pending_db_activity.clear()

        if not pending and not devices:
            return
        try:
            con = db.connect()
            try:
                if devices:
                    for dev in devices:
                        dev_id = dev.get("mac_address") if dev.get("mac_address") != "—" else dev.get("ip_address")
                        if not dev_id or dev_id == "—":
                            continue
                        con.execute(
                            """
                            INSERT INTO devices(device_id, device_label, status)
                            VALUES(?, ?, ?)
                            ON CONFLICT(device_id) DO UPDATE SET
                              device_label=COALESCE(NULLIF(excluded.device_label, ''), devices.device_label),
                              status=excluded.status
                            """,
                            (dev_id, dev.get("name") or dev_id, dev.get("status", "online")),
                        )
                for (agg_key, dom, cat), cnt in pending.items():
                    con.execute(
                        """
                        INSERT INTO network_activity(timestamp, aggregate_key, domain, category, request_count)
                        VALUES(?, ?, ?, ?, ?)
                        """,
                        (now_str, agg_key, dom, cat, cnt),
                    )
                con.commit()
            finally:
                con.close()
        except Exception as e:
            log.debug("Network DB persistence skipped: %s", e)

    # ----------------- Core Poll Cycle -----------------
    def _poll_loop(self):
        while self._running:
            t0 = time.time()
            try:
                self.poll_once()
            except Exception as e:
                log.debug("NetworkDeviceMonitor poll warning: %s", e)
            elapsed = time.time() - t0
            time.sleep(max(0.5, self.poll_interval - elapsed))

    def poll_once(self) -> Dict[str, Any]:
        now_t = time.time()
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        arp_list, arp_status = self._collect_arp_neighbors()
        dhcp_map, dhcp_status = self._collect_dhcp_leases()
        iw_map, iw_status = self._collect_iw_stations()
        dns_log_ok = self._tail_dns_logs()
        pihole_status = self._collect_pihole_db()

        # Load any existing saved device labels from classroom.db
        db_labels: Dict[str, str] = {}
        try:
            con = db.connect()
            try:
                for row in con.execute("SELECT device_id, device_label FROM devices").fetchall():
                    if row["device_id"] and row["device_label"]:
                        db_labels[row["device_id"].upper()] = row["device_label"]
            finally:
                con.close()
        except Exception:
            pass

        # Merge all discovered devices keyed by MAC (or IP if MAC unknown)
        merged: Dict[str, Dict[str, Any]] = {}
        ip_to_mac: Dict[str, str] = {}

        for row in arp_list:
            mac, ip = row["mac"], row["ip"]
            ip_to_mac[ip] = mac
            merged[mac] = {
                "mac": mac,
                "ip": ip,
                "dhcp_name": "",
                "iw_rx": 0,
                "iw_tx": 0,
                "status": "online",
                "last_seen": now_str,
            }

        for mac, lrow in dhcp_map.items():
            ip = lrow["ip"]
            ip_to_mac[ip] = mac
            rec = merged.setdefault(
                mac,
                {
                    "mac": mac,
                    "ip": ip,
                    "dhcp_name": "",
                    "iw_rx": 0,
                    "iw_tx": 0,
                    "status": "online",
                    "last_seen": now_str,
                },
            )
            rec["ip"] = rec.get("ip") or ip
            if lrow.get("hostname"):
                rec["dhcp_name"] = lrow["hostname"]

        for mac, st in iw_map.items():
            rec = merged.setdefault(
                mac,
                {
                    "mac": mac,
                    "ip": None,
                    "dhcp_name": "",
                    "iw_rx": 0,
                    "iw_tx": 0,
                    "status": "online",
                    "last_seen": now_str,
                },
            )
            rec["iw_rx"] = st.get("rx_packets", 0)
            rec["iw_tx"] = st.get("tx_packets", 0)
            rec["status"] = "online"

        with self._lock:
            pkt_snap = {k: dict(v) for k, v in self._pkt_counters.items()}
            plat_snap = {k: {pk: dict(pv) for pk, pv in v.items()} for k, v in self._device_platforms.items()}
            pkt_insp_status = self._sources["packet_inspector"]
            if pkt_insp_status != "active" and dns_log_ok:
                pkt_insp_status = "dns_log"

        devices_out: List[Dict[str, Any]] = []
        active_platforms_set = set()
        total_packets = 0

        for mac, rec in merged.items():
            ip = rec.get("ip")
            db_lbl = db_labels.get(mac, "") or (db_labels.get(ip, "") if ip else "")
            name = self._resolve_device_name(ip, mac, rec.get("dhcp_name", ""), db_lbl)

            # Combine packet counts (prefer highest accurate source: iw station dump vs AF_PACKET counters)
            sniffer_mac = pkt_snap.get(mac, {})
            sniffer_ip = pkt_snap.get(ip, {}) if ip else {}
            sniffer_rx = max(int(sniffer_mac.get("rx", 0)), int(sniffer_ip.get("rx", 0)))
            sniffer_tx = max(int(sniffer_mac.get("tx", 0)), int(sniffer_ip.get("tx", 0)))
            rx_pkts = max(int(rec.get("iw_rx", 0)), sniffer_rx)
            tx_pkts = max(int(rec.get("iw_tx", 0)), sniffer_tx)
            pkts = rx_pkts + tx_pkts
            total_packets += pkts

            # Merge visited platforms captured by MAC and/or IP
            combined_plats: Dict[str, Dict[str, Any]] = {}
            for src_key in (mac, ip):
                if not src_key:
                    continue
                for pname, pdata in plat_snap.get(src_key, {}).items():
                    if pname in combined_plats:
                        combined_plats[pname]["hits"] += pdata["hits"]
                        if pdata["last_ts"] > combined_plats[pname]["last_ts"]:
                            combined_plats[pname]["last_ts"] = pdata["last_ts"]
                            combined_plats[pname]["last_seen"] = pdata["last_seen"]
                            combined_plats[pname]["domain"] = pdata["domain"]
                    else:
                        combined_plats[pname] = dict(pdata)

            visited_list = sorted(
                combined_plats.values(),
                key=lambda x: (x["last_ts"], x["hits"]),
                reverse=True,
            )[:12]
            for vp in visited_list:
                active_platforms_set.add(vp["platform"])
                vp.pop("last_ts", None)

            devices_out.append({
                "id": mac,
                "name": name,
                "ip_address": ip or "—",
                "mac_address": mac,
                "packets": pkts,
                "rx_packets": rx_pkts,
                "tx_packets": tx_pkts,
                "status": rec.get("status", "online"),
                "last_seen": rec.get("last_seen", now_str),
                "visited_platforms": visited_list,
            })

        # Sort: highest packets first, then most visited platforms, then name
        devices_out.sort(key=lambda d: (-d["packets"], -len(d["visited_platforms"]), d["name"].lower()))

        with self._lock:
            lan_disc_status = self._sources.get("lan_discovery", "standby")
        sources = {
            "arp": arp_status,
            "dhcp": dhcp_status,
            "iw_stations": iw_status,
            "packet_inspector": pkt_insp_status,
            "pihole_db": pihole_status,
            "lan_discovery": lan_disc_status,
        }
        mode_key, mode_label = detect_network_mode(sources)
        if not self._pi_ip:
            self._pi_ip = _get_local_ipv4() or ""
        snapshot = {
            "timestamp": now_str,
            "mode": mode_key,
            "mode_label": mode_label,
            "pi_ip": self._pi_ip,
            "total_devices": len(devices_out),
            "online_devices": sum(1 for d in devices_out if d["status"] == "online"),
            "total_packets": total_packets,
            "active_platforms": sorted(active_platforms_set),
            "sources": sources,
            "preview": devices_out[:3],
            "devices": devices_out,
        }

        with self._lock:
            self._sources = sources
            self._snapshot = snapshot

        # Persist to SQLite periodically (every 30s)
        if (now_t - self._last_db_flush) >= 30.0:
            self._last_db_flush = now_t
            self._flush_db_activity(devices_out)

        return snapshot

    # ----------------- Thread-Safe Query API -----------------
    def get_snapshot(
        self,
        limit: Optional[int] = None,
        search: str = "",
        platform: str = "",
    ) -> Dict[str, Any]:
        with self._lock:
            snap = dict(self._snapshot)
            devices = list(snap.get("devices", []))

        q_search = search.strip().lower()
        q_plat = platform.strip().lower()
        if q_search or q_plat:
            filtered = []
            for d in devices:
                plats = [p["platform"].lower() for p in d.get("visited_platforms", [])]
                if q_plat and q_plat not in plats:
                    continue
                if q_search:
                    hay = " ".join([
                        d.get("name", ""),
                        d.get("ip_address", ""),
                        d.get("mac_address", ""),
                        " ".join(plats),
                    ]).lower()
                    if q_search not in hay:
                        continue
                filtered.append(d)
            devices = filtered

        if limit is not None and limit >= 0:
            devices = devices[:limit]

        snap["devices"] = devices
        snap["preview"] = snap.get("preview", devices[:3])
        return snap
