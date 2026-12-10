# network_monitor.py - Real-Time Raspberry Pi Network Device & Traffic Monitor
import os
import re
import json
import time
import shutil
import socket
import struct
import sqlite3
import logging
import ipaddress
import threading
import subprocess
import datetime
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict, deque
from typing import Dict, Any, List, Optional, Tuple

import db
from packet_dissector import (
    MAX_CAPTURE_BYTES,
    PROTOCOL_FILTER_CHIPS,
    compute_protocol_counts,
    dissect_frame_details,
    packet_matches_protocol,
    summarize_frame,
)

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
    ("deepseek.com", "DeepSeek", "AI"),
    ("grok.com", "Grok", "AI"),
    ("x.ai", "Grok", "AI"),
    ("poe.com", "Poe", "AI"),
    # Education & Dev
    ("classroom.google.com", "Google Classroom", "Education"),
    ("meet.google.com", "Google Meet", "Education"),
    ("scholar.google.com", "Google Scholar", "Education"),
    ("canva.com", "Canva", "Education"),
    ("zoom.us", "Zoom", "Education"),
    ("coursera.org", "Coursera", "Education"),
    ("udemy.com", "Udemy", "Education"),
    ("notion.so", "Notion", "Education"),
    ("figma.com", "Figma", "Dev"),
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
    ("pinterest.com", "Pinterest", "Social"),
    ("amazon.com", "Amazon", "Web"),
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


def _is_multicast_mac(mac: Optional[str]) -> bool:
    """Return True if MAC is a broadcast or multicast Layer-2 address (I/G bit set)."""
    if not mac or len(mac) < 2:
        return False
    try:
        return bool(int(mac[:2], 16) & 0x01)
    except ValueError:
        return False


def _is_local_trackable_ip(ip: Optional[str]) -> bool:
    """Return True if IP is a private/link-local LAN address suitable as a device ring-buffer key."""
    if not ip:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified or ip.strip() == "255.255.255.255":
            return False
        return bool(ip_obj.is_private or ip_obj.is_link_local)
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


# OS background connectivity-check / NTP probe domains to exclude from human-visited platforms
_NOISE_DOMAINS: Tuple[str, ...] = (
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "ntp.org",
)


def classify_domain(domain: str) -> Tuple[str, str]:
    """Return (platform_name, category) for a normalized domain."""
    d = (domain or "").lower().rstrip(".")
    if not d or d.endswith((".local", ".lan", ".arpa")) or d == "localhost" or "." not in d:
        return "Local Network", "Local"
    for noise in _NOISE_DOMAINS:
        if d == noise or d.endswith("." + noise):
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


def _find_cmd(name: str) -> str:
    """Resolve binary path including /usr/sbin and /sbin for non-root Raspberry Pi environments."""
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = os.path.join(prefix, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


def _is_ipv4(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        return isinstance(ipaddress.ip_address(ip.strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def _is_link_local_ipv6(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
        return isinstance(addr, ipaddress.IPv6Address) and addr.is_link_local
    except ValueError:
        return False


def _run_cmd(cmd: List[str], timeout: float = 2.5) -> str:
    try:
        resolved = [_find_cmd(cmd[0])] + cmd[1:] if cmd else cmd
        res = subprocess.run(resolved, capture_output=True, text=True, timeout=timeout)
        return res.stdout if res.returncode == 0 else ""
    except Exception:
        return ""


def parse_ip_addr_json(raw_output: str) -> List[Dict[str, str]]:
    """Parse `ip -j -4 addr show up` JSON into active non-loopback IPv4 interface records."""
    interfaces: List[Dict[str, str]] = []
    if not raw_output or not raw_output.strip().startswith("["):
        return interfaces
    try:
        data = json.loads(raw_output)
    except Exception:
        return interfaces
    seen = set()
    for iface_obj in data:
        ifname = str(iface_obj.get("ifname") or "").strip()
        if not ifname or ifname == "lo" or ifname.startswith(("docker", "veth", "br-", "virbr")):
            continue
        for addr in iface_obj.get("addr_info", []):
            if addr.get("family") != "inet":
                continue
            ip = str(addr.get("local") or "").strip()
            prefixlen = addr.get("prefixlen", 24)
            if not _is_ipv4(ip) or ip.startswith(("127.", "169.254.")):
                continue
            key = (ifname, ip)
            if key in seen:
                continue
            seen.add(key)
            try:
                net = ipaddress.IPv4Interface(f"{ip}/{prefixlen}").network
                cidr = str(net)
            except Exception:
                parts = ip.split(".")
                cidr = f"{'.'.join(parts[:3])}.0/24"
            interfaces.append({"iface": ifname, "ip": ip, "cidr": cidr})
    return interfaces


def parse_arp_scan_output(raw_output: str, iface: str = "") -> List[Dict[str, str]]:
    """Parse `arp-scan --localnet --quiet` lines (`<ip>\\t<mac>\\t<vendor>`)."""
    results: List[Dict[str, str]] = []
    if not raw_output:
        return results
    for line in raw_output.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0].strip()
        mac = normalize_mac(parts[1].strip())
        vendor = sanitize_text(" ".join(parts[2:]).strip(), 64) if len(parts) >= 3 else ""
        if vendor.lower() in ("(unknown)", "(unknown: locally administered)"):
            vendor = ""
        if _is_ipv4(ip) and mac:
            results.append({"ip": ip, "mac": mac, "vendor": vendor, "iface": iface})
    return results


def _get_local_ipv4_interfaces() -> List[Dict[str, str]]:
    """Discover all active non-loopback IPv4 interfaces (e.g. both eth0 and wlan0)."""
    out = _run_cmd(["ip", "-j", "-4", "addr", "show", "up"], timeout=2.0)
    ifaces = parse_ip_addr_json(out)
    if ifaces:
        return ifaces

    # Fallback: single primary IPv4 via route lookup
    ip = _get_local_ipv4()
    if ip:
        parts = ip.split(".")
        return [{"iface": "", "ip": ip, "cidr": f"{'.'.join(parts[:3])}.0/24"}]
    return []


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


def normalize_router_config(router_ip: Optional[str], auto_detect: bool = True) -> Dict[str, Any]:
    """Validate an optional private RFC1918 IPv4 router address and derive its /24 subnet CIDR."""
    raw = (router_ip or "").strip()
    if not raw:
        return {"router_ip": "", "subnet_cidr": "", "auto_detect": bool(auto_detect)}
    try:
        ip_obj = ipaddress.IPv4Address(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 router address: {raw}") from exc
    if not ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
        raise ValueError("Router IP must be a private LAN IPv4 address (e.g., 192.168.0.1, 192.168.1.1, or 10.0.0.1).")
    net = ipaddress.IPv4Network(f"{ip_obj}/24", strict=False)
    return {
        "router_ip": str(ip_obj),
        "subnet_cidr": str(net),
        "auto_detect": bool(auto_detect),
    }


def parse_nmblookup_output(raw_output: str) -> str:
    """Extract the primary NetBIOS workstation name (`<00>` unique, non-GROUP) from `nmblookup -A`."""
    if not raw_output:
        return ""
    for line in raw_output.splitlines():
        if "<00>" in line and "<GROUP>" not in line:
            name = line.split("<00>", 1)[0].strip()
            cleaned = sanitize_text(name, 64)
            if cleaned and cleaned.upper() != "WORKGROUP":
                return cleaned
    return ""


def parse_nmblookup_mac(raw_output: str) -> Optional[str]:
    """Extract a real Layer-2 MAC address from `nmblookup -A <ip>` output (works over UDP/137 even across NAT)."""
    if not raw_output:
        return None
    m = re.search(r"MAC\s+Address\s*=\s*([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", raw_output, re.IGNORECASE)
    if not m:
        return None
    return normalize_mac(m.group(1))


def _extract_peer_ip(endpoint: str) -> Optional[str]:
    """Extract IPv4/IPv6 host from `ss` peer endpoint (e.g. `192.168.2.1:50684` or `[::ffff:192.168.2.1]:50684`)."""
    if not endpoint:
        return None
    ep = endpoint.strip()
    if ep.startswith("["):
        end_bracket = ep.find("]")
        if end_bracket == -1:
            return None
        host = ep[1:end_bracket]
    else:
        if ep.count(":") == 1:
            host = ep.rsplit(":", 1)[0]
        else:
            host = ep.rsplit(":", 1)[0] if ":" in ep else ep
    if host.lower().startswith("::ffff:"):
        host = host[7:]
    if "%" in host:
        host = host.split("%", 1)[0]
    if is_valid_ip(host) and not host.startswith("127.") and host != "::1":
        return host
    return None


def parse_ss_peer_packets(raw_output: str) -> Dict[str, Dict[str, int]]:
    """Parse Linux `ss -tni` output into per-peer RX/TX TCP packet counts (works non-root)."""
    totals: Dict[str, Dict[str, int]] = {}
    if not raw_output:
        return totals
    current_ip: Optional[str] = None
    for line in raw_output.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            parts = line.split()
            current_ip = None
            # Format: State Recv-Q Send-Q Local_Address:Port Peer_Address:Port
            if len(parts) >= 5 and parts[0].upper() not in ("STATE", "NETID"):
                current_ip = _extract_peer_ip(parts[4])
        elif current_ip:
            m_in = re.search(r"\bsegs_in:(\d+)", line)
            m_out = re.search(r"\bsegs_out:(\d+)", line)
            if m_in or m_out:
                rec = totals.setdefault(current_ip, {"rx": 0, "tx": 0})
                # From the peer's perspective: Pi's segs_out = peer rx, Pi's segs_in = peer tx
                if m_out:
                    rec["rx"] += int(m_out.group(1))
                if m_in:
                    rec["tx"] += int(m_in.group(1))
    return totals


def detect_default_gateways() -> List[Dict[str, str]]:
    """Detect active IPv4 default gateway(s) from `ip -j route show default`."""
    out = _run_cmd(["ip", "-j", "route", "show", "default"], timeout=2.0)
    gws: List[Dict[str, str]] = []
    if out.strip().startswith("["):
        try:
            seen = set()
            for row in json.loads(out):
                gw = str(row.get("gateway") or "").strip()
                dev = sanitize_text(row.get("dev") or "", 32)
                if _is_ipv4(gw) and (gw, dev) not in seen:
                    seen.add((gw, dev))
                    gws.append({"gateway": gw, "iface": dev})
        except Exception:
            pass
    return gws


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
        poll_interval: float = 2.0,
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
        # Non-root fallback packet counters from FastAPI HTTP/WS & ICMP probes: ip -> {"rx": int, "tx": int, "last_seen": float}
        self._peer_pkt_counters: Dict[str, Dict[str, Any]] = defaultdict(lambda: {"rx": 0, "tx": 0, "last_seen": 0.0})
        # Bounded per-device real-time captured packet ring buffers:
        # mac_or_ip -> deque of (summary_dict, raw_bytes_prefix)
        try:
            self._max_packets_per_device = max(
                50, min(2000, int(os.environ.get("SMARTCLASS_MAX_PACKETS_PER_DEVICE", "500")))
            )
        except Exception:
            self._max_packets_per_device = 500
        try:
            self._max_packets_per_protocol = max(
                25, min(500, int(os.environ.get("SMARTCLASS_MAX_PACKETS_PER_PROTOCOL", "150")))
            )
        except Exception:
            self._max_packets_per_protocol = 150
        try:
            self._dashboard_port = int(os.environ.get("SMARTCLASS_DASHBOARD_PORT", "8000"))
        except Exception:
            self._dashboard_port = 8000
        self._exclude_dashboard_traffic = os.environ.get("SMARTCLASS_CAPTURE_SELF_TRAFFIC", "").strip().lower() not in (
            "1",
            "true",
            "yes",
        )
        self._max_tracked_packet_keys = 256
        self._packet_seq: int = 0
        self._device_packets: Dict[str, deque] = {}
        self._device_proto_packets: Dict[str, Dict[str, deque]] = {}
        self._device_packet_last_ts: Dict[str, float] = {}
        self._capture_error: Optional[str] = None
        # Live visited platforms per device key (mac or ip):
        # device_key -> {platform_name: {"platform": str, "category": str, "hits": int, "last_seen": str, "last_ts": float, "domain": str}}
        self._device_platforms: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        # Pending SQLite network_activity flush buffer: (device_key, domain, category) -> count
        self._pending_db_activity: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._last_db_flush = 0.0

        # Hostname reverse-DNS & NetBIOS MAC cache: ip -> (value, expires_at)
        self._rdns_cache: Dict[str, Tuple[str, float]] = {}
        self._rdns_mac_cache: Dict[str, Tuple[str, float]] = {}
        self._rdns_inflight: set = set()

        # Cached arp-scan discoveries across all active interfaces:
        # mac -> {"ip": str, "mac": str, "vendor": str, "iface": str, "seen_ts": float}
        self._arp_scan_cache: Dict[str, Dict[str, Any]] = {}
        # Cached Layer-3 routed subnet discoveries (when router_ip is on another subnet via NAT):
        # ip -> {"ip": str, "router_ip": str, "seen_ts": float}
        self._routed_scan_cache: Dict[str, Dict[str, Any]] = {}
        self._pi_interfaces: List[Dict[str, str]] = []
        self._detected_gateways: List[Dict[str, str]] = []
        self._scan_event = threading.Event()
        self._scanning = False

        # Dynamic Router IP config (loaded from SQLite app_settings if present)
        self._router_config: Dict[str, Any] = {"router_ip": "", "subnet_cidr": "", "auto_detect": True}
        try:
            saved_cfg = db.load_network_config()
            if isinstance(saved_cfg, dict) and saved_cfg:
                self._router_config = normalize_router_config(
                    saved_cfg.get("router_ip", ""),
                    saved_cfg.get("auto_detect", True),
                )
        except Exception:
            pass

        # DNS text log tail state & live DNS query counter
        self._dns_log_offset = 0
        self._dns_log_inode: Optional[int] = None
        self._dns_queries_seen = 0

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
        self._hydrate_recent_db_activity()

        # Latest computed snapshot
        self._snapshot: Dict[str, Any] = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "mode": "router_client_lan",
            "mode_label": "Router Client · LAN Scan",
            "pi_ip": self._pi_ip,
            "pi_interfaces": [],
            "router_config": dict(self._router_config, detected_gateways=[], scanning=False),
            "isolated_bridge_hint": None,
            "diagnostics": {
                "has_wifi_iface": False,
                "has_hotspot_ap": False,
                "has_cap_net_raw": False,
                "has_dns_logger": False,
                "dns_queries_seen": 0,
                "dns_server_ip": self._pi_ip,
            },
            "total_devices": 0,
            "online_devices": 0,
            "total_packets": 0,
            "active_platforms": [],
            "sources": dict(self._sources),
            "preview": [],
            "devices": [],
        }

    def _hydrate_recent_db_activity(self, window_minutes: int = 60):
        """Restore recent visited platforms from SQLite network_activity so restarts keep recent history."""
        cutoff = (datetime.datetime.now() - datetime.timedelta(minutes=window_minutes)).strftime("%Y-%m-%d %H:%M:%S")
        try:
            con = db.connect()
            try:
                rows = con.execute(
                    """
                    SELECT timestamp, aggregate_key, domain, request_count
                    FROM network_activity
                    WHERE timestamp >= ?
                    ORDER BY activity_id ASC
                    LIMIT 1000
                    """,
                    (cutoff,),
                ).fetchall()
            finally:
                con.close()
        except Exception:
            return

        now_t = time.time()
        with self._lock:
            for r in rows:
                agg_key = str(r["aggregate_key"] or "").strip()
                dom = normalize_domain(r["domain"])
                if not agg_key or not dom:
                    continue
                norm_m = normalize_mac(agg_key)
                key = norm_m if norm_m else (agg_key if is_valid_ip(agg_key) else "")
                if not key:
                    continue
                platform, category = classify_domain(dom)
                if category == "Local":
                    continue
                cnt = max(1, int(r["request_count"] or 1))
                ts_short = str(r["timestamp"] or "")[-8:] or datetime.datetime.now().strftime("%H:%M:%S")
                plat_map = self._device_platforms[key]
                rec = plat_map.get(platform)
                if rec:
                    rec["hits"] += cnt
                    rec["last_seen"] = ts_short
                    rec["last_ts"] = now_t
                    rec["domain"] = dom
                else:
                    plat_map[platform] = {
                        "platform": platform,
                        "category": category,
                        "hits": cnt,
                        "last_seen": ts_short,
                        "last_ts": now_t,
                        "domain": dom,
                    }

    def record_peer_traffic(self, client_ip: Optional[str], rx: int = 1, tx: int = 1):
        """Thread-safe non-root traffic counter for active HTTP/WebSocket/ICMP peers."""
        if not client_ip:
            return
        ip = client_ip.strip()
        if ip.lower().startswith("::ffff:"):
            ip = ip[7:]
        if not is_valid_ip(ip) or ip.startswith("127.") or ip == "::1":
            return
        now_t = time.time()
        with self._lock:
            c = self._peer_pkt_counters[ip]
            c["rx"] += max(0, int(rx))
            c["tx"] += max(0, int(tx))
            c["last_seen"] = now_t

    def _collect_socket_peer_packets(self) -> Dict[str, Dict[str, int]]:
        """Collect non-root per-peer TCP packet counts via Linux `ss -tni`."""
        out = _run_cmd(["ss", "-tni"], timeout=1.5)
        return parse_ss_peer_packets(out)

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
            # Best-effort enable promiscuous mode on active non-loopback interfaces
            self._enable_promiscuous_mode(sock)
            self._sniffer_sock = sock
            with self._lock:
                self._sources["packet_inspector"] = "active"
                self._capture_error = None
            self._sniffer_thread = threading.Thread(
                target=self._sniffer_loop, daemon=True, name="PacketInspector"
            )
            self._sniffer_thread.start()
            log.info("AF_PACKET live DNS/TLS SNI packet inspector active.")
        except PermissionError:
            log.info("AF_PACKET requires root/CAP_NET_RAW; falling back to dnsmasq/OS counters.")
            with self._lock:
                self._sources["packet_inspector"] = "fallback"
                self._capture_error = None
        except Exception as e:
            log.debug("AF_PACKET init skipped: %s", e)
            with self._lock:
                self._sources["packet_inspector"] = "error"
                self._capture_error = f"Packet capture failed to initialize: {e}"

    def _enable_promiscuous_mode(self, sock) -> None:
        """Best-effort enable PACKET_MR_PROMISC on active non-loopback Linux interfaces."""
        if not hasattr(socket, "if_nametoindex"):
            return
        sol_packet = getattr(socket, "SOL_PACKET", 263)
        packet_add_membership = 1
        packet_mr_promisc = 1
        candidates = set()
        if self.wifi_iface:
            candidates.add(self.wifi_iface)
        for info in _get_local_ipv4_interfaces():
            ifname = info.get("iface")
            if ifname and ifname != "lo":
                candidates.add(ifname)
        for ifname in candidates:
            try:
                ifindex = socket.if_nametoindex(ifname)
                mreq = struct.pack("IHH8s", ifindex, packet_mr_promisc, 0, b"")
                sock.setsockopt(sol_packet, packet_add_membership, mreq)
            except Exception:
                continue

    def _sniffer_loop(self):
        consecutive_errors = 0
        while self._running and self._sniffer_sock:
            try:
                raw_frame, addr = self._sniffer_sock.recvfrom(4096)
                consecutive_errors = 0
                iface = addr[0] if isinstance(addr, tuple) and addr else ""
                if iface == "lo":
                    continue
                self._handle_raw_frame(raw_frame, iface=iface)
            except socket.timeout:
                continue
            except OSError as e:
                if not self._running:
                    break
                consecutive_errors += 1
                if consecutive_errors >= 5:
                    with self._lock:
                        self._sources["packet_inspector"] = "error"
                        self._capture_error = f"Raw packet socket error: {e}"
                    log.warning("AF_PACKET sniffer stopped due to repeated socket errors: %s", e)
                    break
            except Exception as e:
                log.debug("Frame processing error: %s", e)
                continue

    def _local_pi_ips(self) -> set:
        with self._lock:
            ips = {self._pi_ip} if self._pi_ip else set()
            for info in self._pi_interfaces:
                ip = info.get("ip")
                if ip:
                    ips.add(ip)
        return ips

    def _is_dashboard_self_frame(self, summary: Dict[str, Any]) -> bool:
        """Return True when frame is the Smart Classroom dashboard's own TCP/WS stream on Pi IP:dashboard_port."""
        if not self._exclude_dashboard_traffic or not self._dashboard_port:
            return False
        if summary.get("transport_protocol") != "TCP":
            return False
        src_port = summary.get("src_port")
        dst_port = summary.get("dst_port")
        if src_port != self._dashboard_port and dst_port != self._dashboard_port:
            return False
        pi_ips = self._local_pi_ips()
        if not pi_ips:
            return False
        return summary.get("src_ip") in pi_ips or summary.get("dst_ip") in pi_ips

    def _store_captured_frame(self, frame: bytes, now_t: float, iface: str = ""):
        """Dissect header summary and store real captured frame in bounded per-device and per-protocol ring buffers."""
        with self._lock:
            self._packet_seq += 1
            seq = self._packet_seq
        summary = summarize_frame(frame, now_t, seq)
        if not summary:
            return
        if iface:
            summary["iface"] = iface
        if self._is_dashboard_self_frame(summary):
            return
        raw_prefix = bytes(frame[:MAX_CAPTURE_BYTES])
        entry = (summary, raw_prefix)

        keys: List[str] = []
        for mac_cand in (summary.get("src_mac"), summary.get("dst_mac")):
            m = normalize_mac(mac_cand)
            if m and not _is_multicast_mac(m) and m not in keys:
                keys.append(m)
        for ip_cand in (summary.get("src_ip"), summary.get("dst_ip")):
            if ip_cand and _is_local_trackable_ip(ip_cand) and ip_cand not in keys:
                keys.append(ip_cand)
        if not keys:
            return

        matching_chips = [
            chip for chip in PROTOCOL_FILTER_CHIPS[1:] if packet_matches_protocol(summary, chip)
        ]

        with self._lock:
            for key in keys:
                buf = self._device_packets.get(key)
                if buf is None:
                    if len(self._device_packets) >= self._max_tracked_packet_keys:
                        oldest_key = min(self._device_packet_last_ts, key=self._device_packet_last_ts.get)
                        self._device_packets.pop(oldest_key, None)
                        self._device_proto_packets.pop(oldest_key, None)
                        self._device_packet_last_ts.pop(oldest_key, None)
                    buf = deque(maxlen=self._max_packets_per_device)
                    self._device_packets[key] = buf
                buf.append(entry)

                if matching_chips:
                    proto_map = self._device_proto_packets.get(key)
                    if proto_map is None:
                        proto_map = {}
                        self._device_proto_packets[key] = proto_map
                    for chip in matching_chips:
                        pbuf = proto_map.get(chip)
                        if pbuf is None:
                            pbuf = deque(maxlen=self._max_packets_per_protocol)
                            proto_map[chip] = pbuf
                        pbuf.append(entry)

                self._device_packet_last_ts[key] = now_t

    def _handle_raw_frame(self, frame: bytes, iface: str = ""):
        """Parse Ethernet + IPv4/IPv6/ARP for packet counts, and IPv4 UDP(53)/TCP(443) for DNS & TLS SNI."""
        if len(frame) < 14:
            return
        now_t = time.time()
        self._store_captured_frame(frame, now_t, iface=iface)
        dst_mac = ":".join(f"{b:02X}" for b in frame[0:6])
        src_mac = ":".join(f"{b:02X}" for b in frame[6:12])
        eth_type = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if eth_type == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN tag
            eth_type = struct.unpack("!H", frame[16:18])[0]
            offset = 18

        src_mac_norm = normalize_mac(src_mac)
        dst_mac_norm = normalize_mac(dst_mac)

        # Count ARP (0x0806) and IPv6 (0x86DD) frames by MAC/IP so non-IPv4 traffic is never stuck at 0 pkts
        if eth_type == 0x0806:  # ARP
            with self._lock:
                if src_mac_norm:
                    c = self._pkt_counters[src_mac_norm]
                    c["tx"] += 1
                    c["last_seen"] = now_t
                if dst_mac_norm:
                    c = self._pkt_counters[dst_mac_norm]
                    c["rx"] += 1
                    c["last_seen"] = now_t
            return

        if eth_type == 0x86DD:  # IPv6
            src_ip6 = None
            dst_ip6 = None
            next_hdr = None
            if len(frame) >= offset + 40:
                try:
                    next_hdr = frame[offset + 6]
                    src_ip6 = socket.inet_ntop(socket.AF_INET6, frame[offset + 8 : offset + 24])
                    dst_ip6 = socket.inet_ntop(socket.AF_INET6, frame[offset + 24 : offset + 40])
                except Exception:
                    pass
            with self._lock:
                if src_mac_norm:
                    c = self._pkt_counters[src_mac_norm]
                    c["tx"] += 1
                    c["last_seen"] = now_t
                if dst_mac_norm:
                    c = self._pkt_counters[dst_mac_norm]
                    c["rx"] += 1
                    c["last_seen"] = now_t
                if src_ip6 and is_valid_ip(src_ip6):
                    c = self._pkt_counters[src_ip6]
                    c["tx"] += 1
                    c["last_seen"] = now_t
                if dst_ip6 and is_valid_ip(dst_ip6):
                    c = self._pkt_counters[dst_ip6]
                    c["rx"] += 1
                    c["last_seen"] = now_t

            # Inspect IPv6 UDP/53 (DNS), TCP/53 (DNS), and TCP/443 (TLS SNI)
            if next_hdr is not None and len(frame) > offset + 40:
                transport6 = frame[offset + 40 :]
                domain6: Optional[str] = None
                is_dns6 = False
                if next_hdr == 17 and len(transport6) >= 8:  # UDP
                    _, dst_port6 = struct.unpack("!HH", transport6[:4])
                    if dst_port6 == 53:
                        domain6 = parse_dns_qname(transport6[8:])
                        is_dns6 = bool(domain6)
                elif next_hdr == 6 and len(transport6) >= 20:  # TCP
                    _, dst_port6 = struct.unpack("!HH", transport6[:4])
                    data_off6 = ((transport6[12] >> 4) & 0x0F) * 4
                    if data_off6 >= 20 and len(transport6) > data_off6:
                        if dst_port6 == 443:
                            domain6 = parse_tls_sni(transport6[data_off6:])
                        elif dst_port6 == 53 and len(transport6) > data_off6 + 14:
                            domain6 = parse_dns_qname(transport6[data_off6 + 2 :])
                            is_dns6 = bool(domain6)
                if domain6:
                    if is_dns6:
                        with self._lock:
                            self._dns_queries_seen += 1
                    self.record_domain_visit(
                        domain=domain6,
                        client_ip=src_ip6 if (src_ip6 and is_valid_ip(src_ip6)) else None,
                        client_mac=src_mac_norm,
                    )
            return

        if eth_type != 0x0800 or len(frame) < offset + 20:  # IPv4
            return

        ip_hdr = frame[offset:]
        ihl = (ip_hdr[0] & 0x0F) * 4
        if ihl < 20 or len(ip_hdr) < ihl:
            return
        proto = ip_hdr[9]
        src_ip = socket.inet_ntoa(ip_hdr[12:16])
        dst_ip = socket.inet_ntoa(ip_hdr[16:20])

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
        is_dns = False
        if proto == 17 and len(transport) >= 8:  # UDP
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            if dst_port == 53:
                domain = parse_dns_qname(transport[8:])
                is_dns = bool(domain)
        elif proto == 6 and len(transport) >= 20:  # TCP
            src_port, dst_port = struct.unpack("!HH", transport[:4])
            data_off = ((transport[12] >> 4) & 0x0F) * 4
            if data_off >= 20 and len(transport) > data_off:
                if dst_port == 443:
                    domain = parse_tls_sni(transport[data_off:])
                elif dst_port == 53 and len(transport) > data_off + 14:
                    domain = parse_dns_qname(transport[data_off + 2 :])
                    is_dns = bool(domain)

        if domain:
            if is_dns:
                with self._lock:
                    self._dns_queries_seen += 1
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
    @staticmethod
    def parse_ip_neigh_json(raw_output: str) -> List[Dict[str, str]]:
        """Parse `ip -j neigh show` JSON into normalized neighbor rows with interface metadata."""
        entries: List[Dict[str, str]] = []
        if not raw_output or not raw_output.strip().startswith("["):
            return entries
        seen_pairs = set()
        try:
            for row in json.loads(raw_output):
                ip = str(row.get("dst") or "").strip()
                mac = normalize_mac(row.get("lladdr"))
                iface = sanitize_text(row.get("dev") or "", 32)
                state = ",".join(row.get("state", []))
                if is_valid_ip(ip) and mac and "FAILED" not in state and "INCOMPLETE" not in state:
                    pair = (ip, mac)
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        entries.append({
                            "ip": ip,
                            "mac": mac,
                            "iface": iface,
                            "state": state or "REACHABLE",
                        })
        except Exception:
            pass
        # Always order IPv4 entries before IPv6 so IPv4 is primary per MAC
        entries.sort(key=lambda e: (0 if _is_ipv4(e["ip"]) else (2 if _is_link_local_ipv6(e["ip"]) else 1), e["ip"]))
        return entries

    def _collect_arp_neighbors(self) -> Tuple[List[Dict[str, str]], str]:
        entries: List[Dict[str, str]] = []
        seen_pairs = set()

        # 1. Linux `ip -j neigh show`
        out = _run_cmd(["ip", "-j", "neigh", "show"])
        if out.strip().startswith("["):
            parsed = self.parse_ip_neigh_json(out)
            for row in parsed:
                pair = (row["ip"], row["mac"])
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    entries.append(row)
            return entries, "active"

        # 2. Linux `/proc/net/arp`
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8", errors="ignore") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip, flags, mac = parts[0], parts[2], normalize_mac(parts[3])
                            iface = sanitize_text(parts[5], 32) if len(parts) >= 6 else ""
                            if is_valid_ip(ip) and mac and flags != "0x0" and (ip, mac) not in seen_pairs:
                                seen_pairs.add((ip, mac))
                                entries.append({"ip": ip, "mac": mac, "iface": iface, "state": "REACHABLE"})
                return entries, "active"
            except Exception:
                pass

        # 3. macOS / BSD `arp -an`
        out_arp = _run_cmd(["arp", "-an"])
        if out_arp:
            for line in out_arp.splitlines():
                m = re.search(
                    r"\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>[0-9a-fA-F:]+)(?:.*?\son\s+(?P<iface>\S+))?",
                    line,
                )
                if m:
                    ip = m.group("ip")
                    mac = normalize_mac(m.group("mac"))
                    iface = sanitize_text(m.group("iface") or "", 32)
                    if is_valid_ip(ip) and mac and (ip, mac) not in seen_pairs:
                        seen_pairs.add((ip, mac))
                        entries.append({"ip": ip, "mac": mac, "iface": iface, "state": "REACHABLE"})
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
                                    self._dns_queries_seen += 1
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
                        self._dns_queries_seen += 1
                    self.record_domain_visit(domain=dom, client_ip=ip, timestamp_str=ts_str)
            return "active"
        except Exception as e:
            log.debug("Pi-hole FTL DB read skipped: %s", e)
            return "unavailable"

    def _probe_subnet_nonroot(self, local_ip: str):
        """Gentle non-root neighbor discovery across a /24 subnet using bounded parallel ping + UDP probe."""
        parts = local_ip.split(".")
        if len(parts) != 4:
            return
        prefix = ".".join(parts[:3])
        targets = [f"{prefix}.{host}" for host in range(1, 255) if f"{prefix}.{host}" != local_ip]

        # 1. Try fast fping if installed
        if shutil.which("fping") or os.path.isfile("/usr/bin/fping"):
            _run_cmd(["fping", "-a", "-g", "-r", "1", "-t", "150", f"{prefix}.0/24"], timeout=6.0)
            return

        # 2. Bounded parallel ping (-c 1 -W 1) + UDP fallback to populate kernel ARP table without overflowing unres_qlen
        ping_bin = _find_cmd("ping")

        def _probe_one(target: str):
            if not self._running:
                return
            try:
                subprocess.run(
                    [ping_bin, "-c", "1", "-W", "1", target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=1.5,
                )
            except Exception:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.setblocking(False)
                    try:
                        s.sendto(b"\x00", (target, 5353))
                    finally:
                        s.close()
                except Exception:
                    pass

        with ThreadPoolExecutor(max_workers=24) as pool:
            for target in targets:
                if not self._running:
                    break
                pool.submit(_probe_one, target)

    # ----------------- Dynamic Router IP Configuration -----------------
    def get_network_config(self) -> Dict[str, Any]:
        with self._lock:
            cfg = dict(self._router_config)
            pi_ifaces = list(self._pi_interfaces)
            gws = list(self._detected_gateways)
            scanning = bool(self._scanning)
        if not pi_ifaces:
            pi_ifaces = _get_local_ipv4_interfaces()
        if not gws:
            gws = detect_default_gateways()
        effective_router = cfg.get("router_ip") or (gws[0]["gateway"] if gws else "")
        effective_subnet = cfg.get("subnet_cidr")
        if not effective_subnet and effective_router:
            try:
                effective_subnet = str(ipaddress.IPv4Network(f"{effective_router}/24", strict=False))
            except Exception:
                effective_subnet = ""
        return {
            "router_ip": cfg.get("router_ip", ""),
            "subnet_cidr": cfg.get("subnet_cidr", ""),
            "auto_detect": bool(cfg.get("auto_detect", True)),
            "effective_router_ip": effective_router,
            "effective_subnet": effective_subnet,
            "detected_gateways": gws,
            "pi_interfaces": pi_ifaces,
            "scanning": scanning,
        }

    def set_network_config(self, router_ip: Optional[str], auto_detect: bool = True) -> Dict[str, Any]:
        normalized = normalize_router_config(router_ip, auto_detect=auto_detect)
        try:
            db.save_network_config(normalized)
        except Exception as exc:
            log.warning("Could not persist network_config: %s", exc)
        with self._lock:
            prev_subnet = self._router_config.get("subnet_cidr", "")
            self._router_config = normalized
            if prev_subnet != normalized.get("subnet_cidr", ""):
                self._routed_scan_cache.clear()
        self.trigger_scan()
        return self.get_network_config()

    def set_device_label(self, device_id: str, label: str) -> Dict[str, str]:
        """Persist a custom human-readable device name in SQLite and refresh the live snapshot."""
        raw_id = sanitize_text(device_id, 64)
        if raw_id.startswith("routed:"):
            raw_id = raw_id[len("routed:"):]
        norm_mac = normalize_mac(raw_id)
        key = norm_mac if norm_mac else (raw_id.strip() if is_valid_ip(raw_id) else "")
        if not key:
            raise ValueError("Invalid device identifier (must be a valid MAC or IP address).")
        clean_label = sanitize_text(label, 64)
        if not clean_label:
            raise ValueError("Device name cannot be empty.")

        con = db.connect()
        try:
            con.execute(
                """
                INSERT INTO devices(device_id, device_label, status)
                VALUES(?, ?, 'online')
                ON CONFLICT(device_id) DO UPDATE SET device_label=excluded.device_label
                """,
                (key, clean_label),
            )
            con.commit()
        finally:
            con.close()

        try:
            self.poll_once()
        except Exception:
            pass
        return {"device_id": key, "label": clean_label}

    def trigger_scan(self):
        """Wake the LAN discovery loop (or run a one-shot async scan) immediately."""
        self._scan_event.set()
        if not self._running:
            threading.Thread(target=self._run_lan_discovery_once, daemon=True, name="OnDemandLANScan").start()

    def _scan_routed_subnet(self, subnet_cidr: str, router_ip: str) -> List[str]:
        """Bounded parallel ICMP ping sweep of a dynamically assigned router /24 subnet."""
        try:
            net = ipaddress.IPv4Network(subnet_cidr, strict=False)
        except Exception:
            return []
        if net.prefixlen < 24:
            return []

        alive: List[str] = []
        # 1. Prefer fast fping if installed
        if shutil.which("fping") or os.path.isfile("/usr/bin/fping"):
            out = _run_cmd(["fping", "-a", "-g", "-r", "1", "-t", "150", str(net)], timeout=7.0)
            for line in out.splitlines():
                cand = line.strip()
                if _is_ipv4(cand):
                    alive.append(cand)
        else:
            ping_bin = _find_cmd("ping")
            targets = [str(ip) for ip in net.hosts()]

            def _ping_one(target: str) -> Optional[str]:
                try:
                    res = subprocess.run(
                        [ping_bin, "-c", "1", "-W", "1", target],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=1.5,
                    )
                    if res.returncode == 0:
                        return target
                except Exception:
                    pass
                return None

            with ThreadPoolExecutor(max_workers=32) as pool:
                for res_ip in pool.map(_ping_one, targets):
                    if res_ip:
                        alive.append(res_ip)

        now_t = time.time()
        with self._lock:
            for ip in alive:
                self._routed_scan_cache[ip] = {
                    "ip": ip,
                    "router_ip": router_ip,
                    "seen_ts": now_t,
                }
                c = self._peer_pkt_counters[ip]
                c["rx"] += 1
                c["tx"] += 1
                c["last_seen"] = now_t
        return alive

    def _run_lan_discovery_once(self) -> bool:
        """Gentle, rate-limited LAN /24 neighbor discovery across ALL active IPv4 interfaces + dynamic router subnet."""
        with self._lock:
            self._scanning = True
            cfg = dict(self._router_config)
        try:
            ifaces = _get_local_ipv4_interfaces()
            gws = detect_default_gateways()
            primary_ip = _get_local_ipv4() or (ifaces[0]["ip"] if ifaces else "")
            with self._lock:
                self._pi_ip = primary_ip
                self._pi_interfaces = list(ifaces)
                self._detected_gateways = list(gws)

            scanned_any = False
            now_t = time.time()
            local_cidrs = set()

            for info in ifaces:
                if not self._running and not self._scan_event.is_set():
                    break
                iface_name = info.get("iface", "")
                local_ip = info.get("ip", "")
                cidr = info.get("cidr", "")
                if cidr:
                    local_cidrs.add(cidr)
                if not local_ip:
                    continue

                # 1. Prefer `arp-scan --interface=<iface> --localnet` if installed and permitted
                cmd = ["arp-scan", "--localnet", "--quiet", "--retry=1", "--timeout=200"]
                if iface_name:
                    cmd.insert(1, f"--interface={iface_name}")
                out = _run_cmd(cmd, timeout=6.0)
                if out.strip():
                    parsed = parse_arp_scan_output(out, iface=iface_name)
                    if parsed:
                        with self._lock:
                            for item in parsed:
                                self._arp_scan_cache[item["mac"]] = {
                                    "ip": item["ip"],
                                    "mac": item["mac"],
                                    "vendor": item["vendor"],
                                    "iface": item["iface"],
                                    "seen_ts": now_t,
                                }
                    scanned_any = True
                    continue

                # 2. Non-root fallback across this interface's /24 subnet
                self._probe_subnet_nonroot(local_ip)
                scanned_any = True

            # 3. Dynamically assigned Router IP subnet (if on a different subnet than local interfaces)
            target_cidr = cfg.get("subnet_cidr", "")
            target_router = cfg.get("router_ip", "")
            if target_cidr and target_cidr not in local_cidrs:
                self._scan_routed_subnet(target_cidr, target_router)
                scanned_any = True
            elif local_cidrs:
                # Clear stale routed entries whose IP now belongs to a directly attached Layer-2 subnet
                local_nets = []
                for lc in local_cidrs:
                    try:
                        local_nets.append(ipaddress.IPv4Network(lc, strict=False))
                    except Exception:
                        pass
                if local_nets:
                    with self._lock:
                        to_drop = []
                        for rip in self._routed_scan_cache:
                            try:
                                rip_obj = ipaddress.IPv4Address(rip)
                                if any(rip_obj in net for net in local_nets):
                                    to_drop.append(rip)
                            except Exception:
                                pass
                        for rip in to_drop:
                            self._routed_scan_cache.pop(rip, None)

            # Prune stale cache entries older than 5 minutes
            with self._lock:
                stale_arp = [m for m, rec in self._arp_scan_cache.items() if (now_t - rec["seen_ts"]) > 300.0]
                for m in stale_arp:
                    self._arp_scan_cache.pop(m, None)
                stale_routed = [ip for ip, rec in self._routed_scan_cache.items() if (now_t - rec["seen_ts"]) > 300.0]
                for ip in stale_routed:
                    self._routed_scan_cache.pop(ip, None)

            return scanned_any
        finally:
            with self._lock:
                self._scanning = False
                self._scan_event.clear()

    def _lan_discovery_loop(self):
        # Short initial delay so startup stays instant
        self._scan_event.wait(timeout=2.0)
        while self._running:
            try:
                ok = self._run_lan_discovery_once()
                with self._lock:
                    self._sources["lan_discovery"] = "active" if ok else "unavailable"
                if ok:
                    self.poll_once()
            except Exception as e:
                log.debug("LAN discovery warning: %s", e)
            # Trigger immediately when user updates router IP or clicks Rescan, otherwise every 45s
            self._scan_event.wait(timeout=45.0)
            self._scan_event.clear()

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
            nmb_mac = None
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
            nmb = _run_cmd(["nmblookup", "-A", ip], timeout=1.5)
            if nmb.strip():
                if not host:
                    host = parse_nmblookup_output(nmb)
                nmb_mac = parse_nmblookup_mac(nmb)
            with self._lock:
                self._rdns_cache[ip] = (host, time.time() + 600.0)
                if nmb_mac:
                    self._rdns_mac_cache[ip] = (nmb_mac, time.time() + 600.0)
                self._rdns_inflight.discard(ip)

        threading.Thread(target=_worker, daemon=True, name=f"rDNS-{ip}").start()

    def _resolve_device_name(
        self,
        ip: Optional[str],
        mac: Optional[str],
        dhcp_name: str,
        db_label: str,
        scan_vendor: str = "",
    ) -> str:
        if db_label:
            return sanitize_text(db_label, 64)
        if dhcp_name:
            return sanitize_text(dhcp_name, 64)
        if ip and _is_ipv4(ip):
            with self._lock:
                cached = self._rdns_cache.get(ip)
            if cached and cached[0]:
                return cached[0]
            self._schedule_rdns(ip)
        if mac:
            tail = ":".join(mac.split(":")[-2:])
            vendor = lookup_mac_vendor(mac) or sanitize_text(scan_vendor, 32)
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
                        raw_mac = dev.get("mac_address")
                        dev_id = raw_mac if normalize_mac(raw_mac) else dev.get("ip_address")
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

        def _ensure_rec(mac_addr: str) -> Dict[str, Any]:
            return merged.setdefault(
                mac_addr,
                {
                    "mac": mac_addr,
                    "ip": None,
                    "ipv6": None,
                    "iface": "",
                    "vendor": "",
                    "dhcp_name": "",
                    "iw_rx": 0,
                    "iw_tx": 0,
                    "status": "online",
                    "last_seen": now_str,
                },
            )

        def _assign_ip(rec: Dict[str, Any], candidate_ip: Optional[str]):
            if not candidate_ip or not is_valid_ip(candidate_ip):
                return
            if _is_ipv4(candidate_ip):
                rec["ip"] = candidate_ip
            else:
                # Never overwrite an existing IPv4 address with IPv6; store IPv6 as secondary
                if not rec.get("ipv6") or (_is_link_local_ipv6(rec.get("ipv6")) and not _is_link_local_ipv6(candidate_ip)):
                    rec["ipv6"] = candidate_ip
                if not rec.get("ip"):
                    rec["ip"] = candidate_ip

        for row in arp_list:
            mac, ip = row["mac"], row["ip"]
            ip_to_mac[ip] = mac
            rec = _ensure_rec(mac)
            _assign_ip(rec, ip)
            if row.get("iface") and not rec.get("iface"):
                rec["iface"] = row["iface"]

        # Merge cached multi-interface arp-scan discoveries (preserves eth0 + wlan0 devices & vendors)
        with self._lock:
            scan_cache = {k: dict(v) for k, v in self._arp_scan_cache.items() if (now_t - v["seen_ts"]) <= 300.0}
        for mac, srow in scan_cache.items():
            ip = srow["ip"]
            ip_to_mac[ip] = mac
            rec = _ensure_rec(mac)
            _assign_ip(rec, ip)
            if srow.get("iface") and not rec.get("iface"):
                rec["iface"] = srow["iface"]
            if srow.get("vendor") and not rec.get("vendor"):
                rec["vendor"] = srow["vendor"]

        for mac, lrow in dhcp_map.items():
            ip = lrow["ip"]
            ip_to_mac[ip] = mac
            rec = _ensure_rec(mac)
            _assign_ip(rec, ip)
            if lrow.get("hostname"):
                rec["dhcp_name"] = lrow["hostname"]

        for mac, st in iw_map.items():
            rec = _ensure_rec(mac)
            rec["iw_rx"] = st.get("rx_packets", 0)
            rec["iw_tx"] = st.get("tx_packets", 0)
            if not rec.get("iface"):
                rec["iface"] = self.wifi_iface
            rec["status"] = "online"

        with self._lock:
            pkt_snap = {k: dict(v) for k, v in self._pkt_counters.items()}
            peer_snap = {k: dict(v) for k, v in self._peer_pkt_counters.items()}
            rdns_macs = {k: v[0] for k, v in self._rdns_mac_cache.items() if v[1] > now_t}
            plat_snap = {k: {pk: dict(pv) for pk, pv in v.items()} for k, v in self._device_platforms.items()}
            pkt_insp_status = self._sources["packet_inspector"]
            if pkt_insp_status != "active" and dns_log_ok:
                pkt_insp_status = "dns_log"

        ss_pkts = self._collect_socket_peer_packets()

        devices_out: List[Dict[str, Any]] = []
        active_platforms_set = set()
        total_packets = 0

        for mac, rec in merged.items():
            ip = rec.get("ip")
            ipv6 = rec.get("ipv6")
            db_lbl = db_labels.get(mac, "") or (db_labels.get(ip, "") if ip else "")
            name = self._resolve_device_name(ip, mac, rec.get("dhcp_name", ""), db_lbl, rec.get("vendor", ""))

            # Combine packet counts (prefer highest accurate source: iw station dump vs AF_PACKET vs non-root socket/peer counters)
            sniffer_mac = pkt_snap.get(mac, {})
            sniffer_ip = pkt_snap.get(ip, {}) if ip else {}
            sniffer_ip6 = pkt_snap.get(ipv6, {}) if ipv6 else {}
            peer_ip = peer_snap.get(ip, {}) if ip else {}
            peer_ip6 = peer_snap.get(ipv6, {}) if ipv6 else {}
            ss_ip = ss_pkts.get(ip, {}) if ip else {}
            ss_ip6 = ss_pkts.get(ipv6, {}) if ipv6 else {}
            sniffer_rx = max(
                int(sniffer_mac.get("rx", 0)),
                int(sniffer_ip.get("rx", 0)),
                int(sniffer_ip6.get("rx", 0)),
                int(peer_ip.get("rx", 0)),
                int(peer_ip6.get("rx", 0)),
                int(ss_ip.get("rx", 0)),
                int(ss_ip6.get("rx", 0)),
            )
            sniffer_tx = max(
                int(sniffer_mac.get("tx", 0)),
                int(sniffer_ip.get("tx", 0)),
                int(sniffer_ip6.get("tx", 0)),
                int(peer_ip.get("tx", 0)),
                int(peer_ip6.get("tx", 0)),
                int(ss_ip.get("tx", 0)),
                int(ss_ip6.get("tx", 0)),
            )
            rx_pkts = max(int(rec.get("iw_rx", 0)), sniffer_rx)
            tx_pkts = max(int(rec.get("iw_tx", 0)), sniffer_tx)
            pkts = rx_pkts + tx_pkts
            total_packets += pkts

            # Merge visited platforms captured by MAC and/or IP
            combined_plats: Dict[str, Dict[str, Any]] = {}
            for src_key in (mac, ip, ipv6):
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
                "ipv6_address": ipv6,
                "mac_address": mac,
                "interface": rec.get("iface") or "",
                "packets": pkts,
                "rx_packets": rx_pkts,
                "tx_packets": tx_pkts,
                "status": rec.get("status", "online"),
                "last_seen": rec.get("last_seen", now_str),
                "visited_platforms": visited_list,
            })

        # Merge dynamically scanned routed-subnet devices (only if IP not already discovered via Layer-2 MAC)
        known_ips = {d["ip_address"] for d in devices_out if d.get("ip_address")}
        with self._lock:
            routed_cache = {k: dict(v) for k, v in self._routed_scan_cache.items() if (now_t - v["seen_ts"]) <= 300.0}
        for rip, rrec in routed_cache.items():
            if rip in known_ips or rip == self._pi_ip:
                continue
            db_lbl = db_labels.get(rip.upper(), "")
            resolved_mac = rdns_macs.get(rip)
            if resolved_mac and not db_lbl:
                db_lbl = db_labels.get(resolved_mac, "")
            is_router_ip = rip == rrec.get("router_ip")
            r_name = self._resolve_device_name(rip, resolved_mac, "", db_lbl)
            if r_name == rip and is_router_ip:
                r_name = f"Router ({rip})"
            elif r_name == rip:
                r_name = f"LAN Device ({rip.split('.')[-1]})"

            sniffer_ip = pkt_snap.get(rip, {})
            peer_ip = peer_snap.get(rip, {})
            ss_ip = ss_pkts.get(rip, {})
            rx_pkts = max(int(sniffer_ip.get("rx", 0)), int(peer_ip.get("rx", 0)), int(ss_ip.get("rx", 0)))
            tx_pkts = max(int(sniffer_ip.get("tx", 0)), int(peer_ip.get("tx", 0)), int(ss_ip.get("tx", 0)))
            pkts = rx_pkts + tx_pkts
            total_packets += pkts

            visited_list = sorted(
                [dict(pdata) for pdata in plat_snap.get(rip, {}).values()],
                key=lambda x: (x["last_ts"], x["hits"]),
                reverse=True,
            )[:12]
            for vp in visited_list:
                active_platforms_set.add(vp["platform"])
                vp.pop("last_ts", None)

            devices_out.append({
                "id": resolved_mac or f"routed:{rip}",
                "name": r_name,
                "ip_address": rip,
                "ipv6_address": None,
                "mac_address": resolved_mac or "Routed (NAT)",
                "interface": "routed",
                "packets": pkts,
                "rx_packets": rx_pkts,
                "tx_packets": tx_pkts,
                "status": "online",
                "last_seen": now_str,
                "visited_platforms": visited_list,
            })

        # Sort: highest packets first, then most visited platforms, then IPv4-bearing devices, then name
        devices_out.sort(
            key=lambda d: (
                -d["packets"],
                -len(d["visited_platforms"]),
                0 if _is_ipv4(d["ip_address"]) else 1,
                d["name"].lower(),
            )
        )

        with self._lock:
            lan_disc_status = self._sources.get("lan_discovery", "standby")
            pi_ifaces = list(self._pi_interfaces)
        if not pi_ifaces:
            pi_ifaces = _get_local_ipv4_interfaces()
        router_cfg_snap = self.get_network_config()

        # Detect isolated Ethernet-only bridge (e.g., Mac Internet Sharing with wlan0 disconnected)
        has_wifi_iface = any(i.get("iface", "").startswith(("wl", "wlan")) for i in pi_ifaces)
        l2_devices = [d for d in devices_out if d.get("interface") != "routed"]
        isolated_bridge_hint = None
        if not has_wifi_iface and len(pi_ifaces) == 1 and len(l2_devices) <= 1:
            only_iface = pi_ifaces[0]
            isolated_bridge_hint = {
                "iface": only_iface.get("iface", "eth0"),
                "pi_ip": only_iface.get("ip", self._pi_ip),
                "message": (
                    f"Raspberry Pi Wi-Fi (wlan0) is not connected — only direct Ethernet ({only_iface.get('iface', 'eth0')}: "
                    f"{only_iface.get('ip', self._pi_ip)}) is active. Enter your Router IP below (e.g. 192.168.0.1) to scan "
                    f"router devices now, or run \"sudo ./setup_pi_network.sh --mode wifi --ssid <WiFi> --pass <Pass>\" "
                    f"for real MAC addresses and Wi-Fi signal."
                ),
            }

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
            self._pi_ip = _get_local_ipv4() or (pi_ifaces[0]["ip"] if pi_ifaces else "")
        with self._lock:
            dns_queries_seen = int(self._dns_queries_seen)
        wifi_iface_info = next((i for i in pi_ifaces if i.get("iface", "").startswith(("wl", "wlan"))), None)
        dns_server_ip = (wifi_iface_info.get("ip") if wifi_iface_info else "") or self._pi_ip

        snapshot = {
            "timestamp": now_str,
            "mode": mode_key,
            "mode_label": mode_label,
            "pi_ip": self._pi_ip,
            "pi_interfaces": pi_ifaces,
            "router_config": router_cfg_snap,
            "isolated_bridge_hint": isolated_bridge_hint,
            "diagnostics": {
                "has_wifi_iface": has_wifi_iface,
                "has_hotspot_ap": iw_status == "active" or dhcp_status == "active",
                "has_cap_net_raw": pkt_insp_status == "active",
                "has_dns_logger": pkt_insp_status == "dns_log" or pihole_status == "active" or dns_log_ok,
                "dns_queries_seen": dns_queries_seen,
                "dns_server_ip": dns_server_ip,
            },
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

    # ----------------- Device-Specific Live Packet Inspection API -----------------
    def resolve_authorized_device(self, device_id: str) -> Optional[Dict[str, Any]]:
        """Resolve and authorize a device identifier against detected devices (or persisted devices table)."""
        raw = sanitize_text(device_id, 64)
        if not raw:
            return None
        stripped = raw[len("routed:"):] if raw.startswith("routed:") else raw
        norm_mac = normalize_mac(stripped)
        cand_lower = raw.lower()
        stripped_lower = stripped.lower()

        with self._lock:
            devices = list(self._snapshot.get("devices", []))

        for dev in devices:
            dev_id = str(dev.get("id") or "")
            dev_mac = normalize_mac(dev.get("mac_address"))
            dev_ip = str(dev.get("ip_address") or "")
            dev_ipv6 = str(dev.get("ipv6_address") or "")
            if (
                dev_id.lower() == cand_lower
                or dev_id.lower() == stripped_lower
                or (norm_mac and dev_mac and dev_mac == norm_mac)
                or (dev_ip and dev_ip.lower() == stripped_lower)
                or (dev_ipv6 and dev_ipv6.lower() == stripped_lower)
            ):
                return dict(dev)

        # Fallback: check persisted devices table if the device was recently seen before a poll refresh
        try:
            lookup_keys = [raw, stripped]
            if norm_mac:
                lookup_keys.append(norm_mac)
            con = db.connect()
            try:
                placeholders = ",".join("?" for _ in lookup_keys)
                row = con.execute(
                    f"SELECT device_id, device_label, status FROM devices WHERE UPPER(device_id) IN ({placeholders}) LIMIT 1",
                    tuple(k.upper() for k in lookup_keys),
                ).fetchone()
            finally:
                con.close()
            if row:
                did = str(row["device_id"])
                dmac = normalize_mac(did)
                return {
                    "id": did,
                    "name": row["device_label"] or did,
                    "ip_address": did if is_valid_ip(did) else "—",
                    "ipv6_address": None,
                    "mac_address": dmac or "—",
                    "interface": "",
                    "packets": 0,
                    "rx_packets": 0,
                    "tx_packets": 0,
                    "status": row["status"] or "offline",
                    "last_seen": "—",
                    "visited_platforms": [],
                }
        except Exception:
            pass
        return None

    def _device_match_keys(self, device: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        mac = normalize_mac(device.get("mac_address"))
        ip4 = device.get("ip_address")
        ip4 = ip4 if (ip4 and is_valid_ip(ip4)) else None
        ip6 = device.get("ipv6_address")
        ip6 = ip6 if (ip6 and is_valid_ip(ip6)) else None
        return mac, ip4, ip6

    def _collect_device_packet_entries(
        self,
        device: Dict[str, Any],
        protocol: str = "",
    ) -> List[Tuple[Dict[str, Any], bytes]]:
        mac, ip4, ip6 = self._device_match_keys(device)
        lookup_keys = [k for k in (mac, ip4, ip6) if k]
        if not lookup_keys:
            return []

        proto_f = (protocol or "").strip().upper()
        dedup: Dict[int, Tuple[Dict[str, Any], bytes]] = {}

        def _ingest_buf(buf):
            if not buf:
                return
            for summary, raw_bytes in buf:
                s_mac = normalize_mac(summary.get("src_mac"))
                d_mac = normalize_mac(summary.get("dst_mac"))
                s_ip = summary.get("src_ip")
                d_ip = summary.get("dst_ip")
                matches = (
                    (mac and (s_mac == mac or d_mac == mac))
                    or (ip4 and (s_ip == ip4 or d_ip == ip4))
                    or (ip6 and (s_ip == ip6 or d_ip == ip6))
                )
                if matches:
                    dedup[summary["no"]] = (summary, raw_bytes)

        with self._lock:
            for key in lookup_keys:
                proto_map = self._device_proto_packets.get(key)
                if proto_f and proto_f != "ALL":
                    if proto_map and proto_f in proto_map:
                        _ingest_buf(proto_map.get(proto_f))
                    _ingest_buf(self._device_packets.get(key))
                else:
                    _ingest_buf(self._device_packets.get(key))
                    if proto_map:
                        for pbuf in proto_map.values():
                            _ingest_buf(pbuf)

        ordered = sorted(dedup.values(), key=lambda item: item[0]["no"])
        if proto_f and proto_f != "ALL":
            return [item for item in ordered if packet_matches_protocol(item[0], proto_f)][-self._max_packets_per_protocol :]
        return ordered

    def _packet_direction(self, summary: Dict[str, Any], mac: Optional[str], ip4: Optional[str], ip6: Optional[str]) -> str:
        s_mac = normalize_mac(summary.get("src_mac"))
        s_ip = summary.get("src_ip")
        if (mac and s_mac == mac) or (ip4 and s_ip == ip4) or (ip6 and s_ip == ip6):
            return "tx"
        return "rx"

    def get_device_packets(
        self,
        device_id: str,
        since_seq: int = 0,
        protocol: str = "",
        search: str = "",
        direction: str = "",
        limit: int = 250,
    ) -> Optional[Dict[str, Any]]:
        """Return real captured packets strictly associated with the selected authorized device."""
        device = self.resolve_authorized_device(device_id)
        if not device:
            return None

        mac, ip4, ip6 = self._device_match_keys(device)
        entries = self._collect_device_packet_entries(device)
        total_captured = len(entries)
        protocol_counts = compute_protocol_counts([summary for summary, _ in entries])

        proto_f = protocol.strip().upper()
        search_f = search.strip().lower()
        dir_f = direction.strip().lower()

        out: List[Dict[str, Any]] = []
        for summary, _ in entries:
            if since_seq > 0 and summary["no"] <= since_seq:
                continue
            pkt_dir = self._packet_direction(summary, mac, ip4, ip6)
            if dir_f in ("tx", "rx") and pkt_dir != dir_f:
                continue
            if proto_f and not packet_matches_protocol(summary, proto_f):
                continue
            if search_f:
                hay = " ".join([
                    str(summary.get("no", "")),
                    str(summary.get("src_ip", "")),
                    str(summary.get("dst_ip", "")),
                    str(summary.get("protocol", "")),
                    str(summary.get("transport_protocol") or ""),
                    " ".join(summary.get("protocols") or []),
                    str(summary.get("info", "")),
                    str(summary.get("src_port") or ""),
                    str(summary.get("dst_port") or ""),
                ]).lower()
                if search_f not in hay:
                    continue
            pkt_out = dict(summary)
            pkt_out["direction"] = pkt_dir
            out.append(pkt_out)

        if limit > 0 and len(out) > limit:
            out = out[-limit:]

        with self._lock:
            capture_status = self._sources.get("packet_inspector", "unavailable")
            capture_error = self._capture_error
            latest_seq = self._packet_seq
            network_mode = self._snapshot.get("mode", "router_client_lan")
            network_mode_label = self._snapshot.get("mode_label", "Router Client · LAN Scan")

        return {
            "device": device,
            "capture_status": capture_status,
            "capture_error": capture_error,
            "network_mode": network_mode,
            "network_mode_label": network_mode_label,
            "dashboard_filter_active": self._exclude_dashboard_traffic,
            "total_captured": total_captured,
            "protocol_counts": protocol_counts,
            "latest_seq": latest_seq,
            "packets": out,
        }

    def get_device_packet_detail(self, device_id: str, packet_no: int) -> Optional[Dict[str, Any]]:
        """Return full Wireshark-style protocol tree & hex dump for a specific packet of an authorized device."""
        device = self.resolve_authorized_device(device_id)
        if not device:
            return None
        mac, ip4, ip6 = self._device_match_keys(device)
        entries = self._collect_device_packet_entries(device)
        for summary, raw_bytes in entries:
            if summary["no"] == packet_no:
                enriched = dict(summary)
                enriched["direction"] = self._packet_direction(summary, mac, ip4, ip6)
                detail = dissect_frame_details(raw_bytes, enriched)
                detail["device"] = device
                return detail
        return None
