# packet_dissector.py - Lightweight Wireshark-Style Raw Frame Dissector
import datetime
import re
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

MAX_CAPTURE_BYTES = 512

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"HEAD ",
    b"OPTIONS ",
    b"CONNECT ",
)

_SENSITIVE_HEADERS = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
})

_DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}

_DNS_RCODES = {
    0: "No error",
    1: "Format error",
    2: "Server failure",
    3: "No such name",
    4: "Not implemented",
    5: "Refused",
}

_TLS_CONTENT_TYPES = {
    0x14: "Change Cipher Spec",
    0x15: "Alert",
    0x16: "Handshake",
    0x17: "Application Data",
}

_TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_TLS_HANDSHAKE_TYPES = {
    0x01: "Client Hello",
    0x02: "Server Hello",
    0x04: "New Session Ticket",
    0x0B: "Certificate",
    0x0C: "Server Key Exchange",
    0x0E: "Server Hello Done",
    0x10: "Client Key Exchange",
    0x14: "Finished",
}

_ETHERTYPES = {
    0x0800: "IPv4 (0x0800)",
    0x0806: "ARP (0x0806)",
    0x8100: "802.1Q VLAN (0x8100)",
    0x86DD: "IPv6 (0x86DD)",
    0x888E: "802.1X EAPOL (0x888E)",
    0x88CC: "LLDP (0x88CC)",
}

_IP_PROTOS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-in-IPv4",
    47: "GRE",
    50: "ESP",
    58: "ICMPv6",
}

PROTOCOL_FILTER_CHIPS = ("ALL", "TCP", "HTTP", "TLS", "DNS", "UDP", "ARP", "ICMP", "OTHER")
_PRIMARY_FILTER_PROTOS = frozenset({
    "TCP",
    "HTTP",
    "TLS",
    "HTTPS",
    "QUIC",
    "DNS",
    "MDNS",
    "LLMNR",
    "UDP",
    "ARP",
    "ICMP",
    "ICMPV6",
})
_TLS_PORTS = frozenset({443, 8443, 853, 465, 993, 995, 5228, 8883})
_HTTP_PORTS = frozenset({80, 8080})
_IPV6_EXT_HDRS = frozenset({0, 43, 44, 60})


def _skip_ipv6_ext_headers(next_hdr: int, payload: bytes) -> Tuple[int, bytes]:
    """Skip standard IPv6 extension headers (bounded) to reach transport layer."""
    cur_hdr = next_hdr
    cur = payload
    for _ in range(6):
        if cur_hdr not in _IPV6_EXT_HDRS or len(cur) < 2:
            break
        if cur_hdr == 44:  # Fragment header (fixed 8 bytes)
            if len(cur) < 8:
                break
            cur_hdr = cur[0]
            cur = cur[8:]
        else:
            hdr_len = (cur[1] + 1) * 8
            if len(cur) < hdr_len:
                break
            cur_hdr = cur[0]
            cur = cur[hdr_len:]
    return cur_hdr, cur


def packet_matches_protocol(summary: Dict[str, Any], proto_filter: str) -> bool:
    """Match a packet summary against a protocol filter chip (supports overlapping transport/app layers)."""
    pf = (proto_filter or "").strip().upper()
    if not pf or pf == "ALL":
        return True

    primary = str(summary.get("protocol") or "").strip().upper()
    transport = str(summary.get("transport_protocol") or "").strip().upper()
    raw_stack = summary.get("protocols")
    if isinstance(raw_stack, (list, tuple, set)):
        stack = {str(p).strip().upper() for p in raw_stack if p}
    else:
        stack = set()
    if primary:
        stack.add(primary)
    if transport:
        stack.add(transport)

    if pf == "OTHER":
        return bool(primary) and primary not in _PRIMARY_FILTER_PROTOS
    if pf == "DNS":
        return "DNS" in stack or "MDNS" in stack or "LLMNR" in stack
    if pf == "ICMP":
        return "ICMP" in stack or "ICMPV6" in stack
    if pf == "TLS":
        return "TLS" in stack or "HTTPS" in stack or "QUIC" in stack
    return pf in stack


def compute_protocol_counts(summaries: List[Dict[str, Any]]) -> Dict[str, int]:
    """Compute synchronized per-filter-chip packet counts across captured packets."""
    counts = {chip: 0 for chip in PROTOCOL_FILTER_CHIPS}
    counts["ALL"] = len(summaries)
    for summary in summaries:
        for chip in PROTOCOL_FILTER_CHIPS[1:]:
            if packet_matches_protocol(summary, chip):
                counts[chip] += 1
    return counts


def _safe_ascii(data: bytes, max_len: int = 160) -> str:
    text = data[:max_len].decode("ascii", errors="replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]+", " ", text).strip()


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{b:02X}" for b in raw[:6])


def _format_time_ms(ts: float) -> str:
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%H:%M:%S.") + f"{dt.microsecond // 1000:03d}"


def _read_dns_name(payload: bytes, offset: int) -> Tuple[str, int]:
    """Decode a DNS wire-format domain name with compression pointer support."""
    labels: List[str] = []
    idx = offset
    jumped = False
    end_offset = offset
    jumps = 0
    n = len(payload)
    while idx < n and jumps < 12:
        length = payload[idx]
        if length == 0:
            if not jumped:
                end_offset = idx + 1
            break
        if (length & 0xC0) == 0xC0:
            if idx + 1 >= n:
                return "", n
            if not jumped:
                end_offset = idx + 2
                jumped = True
            ptr = ((length & 0x3F) << 8) | payload[idx + 1]
            if ptr >= n:
                return "", end_offset
            idx = ptr
            jumps += 1
            continue
        idx += 1
        if idx + length > n:
            return "", n
        labels.append(payload[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
        if not jumped:
            end_offset = idx
    return ".".join(labels), end_offset


def parse_dns_packet(payload: bytes) -> Optional[Dict[str, Any]]:
    """Parse DNS header, questions, and answer RRs from a raw DNS payload."""
    if not payload or len(payload) < 12:
        return None
    try:
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
        is_response = bool(flags & 0x8000)
        rcode = flags & 0x000F
        idx = 12
        queries: List[Dict[str, Any]] = []
        for _ in range(min(qdcount, 6)):
            name, idx = _read_dns_name(payload, idx)
            if idx + 4 > len(payload):
                break
            qtype, qclass = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            queries.append({
                "name": name or "<root>",
                "type": _DNS_QTYPES.get(qtype, f"TYPE{qtype}"),
                "class": "IN" if qclass == 1 else f"0x{qclass:04x}",
            })

        answers: List[Dict[str, Any]] = []
        for _ in range(min(ancount, 8)):
            if idx >= len(payload):
                break
            name, idx = _read_dns_name(payload, idx)
            if idx + 10 > len(payload):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", payload[idx : idx + 10])
            idx += 10
            if idx + rdlen > len(payload):
                break
            rdata = payload[idx : idx + rdlen]
            rvalue = ""
            if rtype == 1 and rdlen == 4:
                rvalue = socket.inet_ntoa(rdata)
            elif rtype == 28 and rdlen == 16:
                rvalue = socket.inet_ntop(socket.AF_INET6, rdata)
            elif rtype in (2, 5, 12):
                rvalue, _ = _read_dns_name(payload, idx)
            else:
                rvalue = rdata[:24].hex()
            idx += rdlen
            answers.append({
                "name": name or "<root>",
                "type": _DNS_QTYPES.get(rtype, f"TYPE{rtype}"),
                "ttl": ttl,
                "data": rvalue,
            })

        q_summary = ""
        if queries:
            q0 = queries[0]
            q_summary = f"{q0['type']} {q0['name']}"
        if is_response:
            ans_str = ""
            if answers:
                ans_parts = [f"{a['type']} {a['data']}" for a in answers[:3] if a.get("data")]
                if ans_parts:
                    ans_str = " " + " ".join(ans_parts)
            elif rcode != 0:
                ans_str = f" ({_DNS_RCODES.get(rcode, f'RCODE {rcode}')})"
            info = f"Standard query response 0x{txid:04x} {q_summary}{ans_str}".strip()
        else:
            info = f"Standard query 0x{txid:04x} {q_summary}".strip()

        return {
            "txid": f"0x{txid:04x}",
            "flags": f"0x{flags:04x}",
            "is_response": is_response,
            "rcode": _DNS_RCODES.get(rcode, f"RCODE {rcode}"),
            "rcode_num": rcode,
            "qdcount": qdcount,
            "ancount": ancount,
            "nscount": nscount,
            "arcount": arcount,
            "queries": queries,
            "answers": answers,
            "info": info,
        }
    except Exception:
        return None


def _parse_tls_info(payload: bytes) -> Optional[Dict[str, Any]]:
    """Inspect a TLS record header and extract ClientHello SNI if present."""
    if not payload or len(payload) < 5:
        return None
    content_type = payload[0]
    if content_type not in _TLS_CONTENT_TYPES or payload[1] != 0x03:
        return None
    rec_ver = struct.unpack("!H", payload[1:3])[0]
    rec_len = struct.unpack("!H", payload[3:5])[0]
    ver_name = _TLS_VERSIONS.get(rec_ver, f"TLS (0x{rec_ver:04x})")
    ct_name = _TLS_CONTENT_TYPES[content_type]
    hs_name = ""
    sni = ""

    if content_type == 0x16 and len(payload) >= 6:
        hs_type = payload[5]
        hs_name = _TLS_HANDSHAKE_TYPES.get(hs_type, f"Handshake ({hs_type})")
        if hs_type == 0x01 and len(payload) >= 43:
            sni = _extract_sni(payload) or ""

    if hs_name:
        info = f"{hs_name} (SNI: {sni})" if sni else hs_name
    elif content_type == 0x17:
        info = f"Application Data (Len={rec_len})"
    elif content_type == 0x15:
        info = "Encrypted Alert"
    else:
        info = ct_name

    return {
        "content_type": ct_name,
        "version": ver_name,
        "record_length": rec_len,
        "handshake_type": hs_name,
        "sni": sni,
        "is_alert": content_type == 0x15,
        "info": info,
    }


def _extract_sni(payload: bytes) -> Optional[str]:
    try:
        rec_len = struct.unpack("!H", payload[3:5])[0]
        end = min(len(payload), 5 + rec_len)
        idx = 5 + 4 + 2 + 32
        if idx >= end:
            return None
        idx += 1 + payload[idx]  # session id
        if idx + 2 > end:
            return None
        idx += 2 + struct.unpack("!H", payload[idx : idx + 2])[0]  # cipher suites
        if idx >= end:
            return None
        idx += 1 + payload[idx]  # compression
        if idx + 2 > end:
            return None
        ext_len_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        ext_end = min(end, idx + ext_len_total)
        while idx + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if idx + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:
                sni_idx = idx + 2
                sni_end = idx + ext_len
                while sni_idx + 3 <= sni_end:
                    name_type = payload[sni_idx]
                    name_len = struct.unpack("!H", payload[sni_idx + 1 : sni_idx + 3])[0]
                    sni_idx += 3
                    if name_type == 0x00 and sni_idx + name_len <= sni_end:
                        return _safe_ascii(payload[sni_idx : sni_idx + name_len], 128)
                    sni_idx += name_len
            idx += ext_len
    except Exception:
        return None
    return None


def _parse_http_info(payload: bytes) -> Optional[Dict[str, Any]]:
    """Parse HTTP/1.x request/response or HTTP/2 preface and sanitized headers."""
    if not payload or len(payload) < 8:
        return None
    if payload.startswith(b"PRI * HTTP/2.0"):
        return {
            "first_line": "PRI * HTTP/2.0 (Connection Preface)",
            "is_response": False,
            "is_error": False,
            "headers": [],
        }
    is_req = any(payload.startswith(m) for m in _HTTP_METHODS)
    is_resp = payload.startswith(b"HTTP/1.")
    if not is_req and not is_resp:
        return None
    try:
        head_bytes = payload.split(b"\r\n\r\n", 1)[0]
        lines = head_bytes.split(b"\r\n")
        first_line = _safe_ascii(lines[0], 180)
        if not first_line:
            return None
        headers: List[Dict[str, str]] = []
        for raw_hdr in lines[1:20]:
            if b":" not in raw_hdr:
                continue
            k_b, v_b = raw_hdr.split(b":", 1)
            key = _safe_ascii(k_b, 64)
            val = _safe_ascii(v_b, 140)
            if key.lower() in _SENSITIVE_HEADERS:
                val = "[REDACTED]"
            headers.append({"key": key, "value": val})
        is_error = False
        if is_resp:
            parts = first_line.split()
            if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) >= 400:
                is_error = True
        return {
            "first_line": first_line,
            "is_response": is_resp,
            "is_error": is_error,
            "headers": headers,
        }
    except Exception:
        return None


def _tcp_flag_names(flags_byte: int) -> List[str]:
    names: List[str] = []
    if flags_byte & 0x02:
        names.append("SYN")
    if flags_byte & 0x10:
        names.append("ACK")
    if flags_byte & 0x08:
        names.append("PSH")
    if flags_byte & 0x01:
        names.append("FIN")
    if flags_byte & 0x04:
        names.append("RST")
    if flags_byte & 0x20:
        names.append("URG")
    if flags_byte & 0x40:
        names.append("ECE")
    if flags_byte & 0x80:
        names.append("CWR")
    return names


def _dissect_transport(
    proto_num: int,
    transport: bytes,
    is_ipv6: bool = False,
) -> Tuple[str, Optional[str], List[str], Optional[int], Optional[int], str, List[str]]:
    """Return (protocol_name, transport_protocol, protocols_stack, src_port, dst_port, info, row_flags)."""
    row_flags: List[str] = []

    if proto_num == 6 and len(transport) >= 20:  # TCP
        src_port, dst_port, seq_n, ack_n, off_res, flags_b, win = struct.unpack("!HHIIBBH", transport[:16])
        data_off = ((off_res >> 4) & 0x0F) * 4
        if data_off < 20:
            data_off = 20
        payload = transport[data_off:] if len(transport) > data_off else b""
        flag_list = _tcp_flag_names(flags_b)
        if "RST" in flag_list:
            row_flags.append("RST")
        if "SYN" in flag_list:
            row_flags.append("SYN")
        if "FIN" in flag_list:
            row_flags.append("FIN")

        # Application-layer inspection (always preserves "TCP" in protocols stack)
        if payload:
            if dst_port == 53 or src_port == 53:
                if len(payload) > 14:
                    dns = parse_dns_packet(payload[2:])
                    if dns:
                        if dns["rcode_num"] != 0:
                            row_flags.append("ERR")
                        return "DNS", "TCP", ["TCP", "DNS"], src_port, dst_port, dns["info"], row_flags
            http = _parse_http_info(payload)
            if http:
                if http["is_error"]:
                    row_flags.append("ERR")
                return "HTTP", "TCP", ["TCP", "HTTP"], src_port, dst_port, http["first_line"], row_flags
            tls = _parse_tls_info(payload)
            if tls:
                if tls["is_alert"]:
                    row_flags.append("ERR")
                return "TLS", "TCP", ["TCP", "TLS"], src_port, dst_port, tls["info"], row_flags
            if (src_port == 22 or dst_port == 22) and payload.startswith(b"SSH-"):
                return "SSH", "TCP", ["TCP", "SSH"], src_port, dst_port, _safe_ascii(payload.splitlines()[0], 100), row_flags

        flags_str = f"[{', '.join(flag_list)}]" if flag_list else "[]"
        info = f"{src_port} → {dst_port} {flags_str} Seq={seq_n} Ack={ack_n} Win={win} Len={len(payload)}"
        if len(payload) > 0:
            if src_port in _TLS_PORTS or dst_port in _TLS_PORTS:
                return "TLS", "TCP", ["TCP", "TLS"], src_port, dst_port, info, row_flags
            if src_port in _HTTP_PORTS or dst_port in _HTTP_PORTS:
                return "HTTP", "TCP", ["TCP", "HTTP"], src_port, dst_port, info, row_flags
            if src_port == 22 or dst_port == 22:
                return "SSH", "TCP", ["TCP", "SSH"], src_port, dst_port, info, row_flags
        return "TCP", "TCP", ["TCP"], src_port, dst_port, info, row_flags

    if proto_num == 17 and len(transport) >= 8:  # UDP
        src_port, dst_port, udp_len, _ = struct.unpack("!HHHH", transport[:8])
        payload = transport[8:]
        if src_port == 53 or dst_port == 53:
            dns = parse_dns_packet(payload)
            if dns:
                if dns["rcode_num"] != 0:
                    row_flags.append("ERR")
                return "DNS", "UDP", ["UDP", "DNS"], src_port, dst_port, dns["info"], row_flags
            return "DNS", "UDP", ["UDP", "DNS"], src_port, dst_port, f"{src_port} → {dst_port} DNS Len={len(payload)}", row_flags
        if src_port == 5353 or dst_port == 5353:
            dns = parse_dns_packet(payload)
            return "mDNS", "UDP", ["UDP", "DNS", "MDNS"], src_port, dst_port, (dns["info"] if dns else f"mDNS Len={len(payload)}"), row_flags
        if src_port == 5355 or dst_port == 5355:
            dns = parse_dns_packet(payload)
            return "LLMNR", "UDP", ["UDP", "DNS", "LLMNR"], src_port, dst_port, (dns["info"] if dns else f"LLMNR Len={len(payload)}"), row_flags
        if src_port in (67, 68) or dst_port in (67, 68):
            return "DHCP", "UDP", ["UDP", "DHCP"], src_port, dst_port, f"DHCP {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port in (546, 547) or dst_port in (546, 547):
            return "DHCPv6", "UDP", ["UDP", "DHCPV6"], src_port, dst_port, f"DHCPv6 {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port == 123 or dst_port == 123:
            return "NTP", "UDP", ["UDP", "NTP"], src_port, dst_port, f"NTP {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port == 443 or dst_port == 443:
            return "QUIC", "UDP", ["UDP", "TLS", "QUIC"], src_port, dst_port, f"QUIC (TLS/UDP) {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port == 1900 or dst_port == 1900:
            first_line = _safe_ascii(payload.splitlines()[0], 100) if payload else ""
            info = f"SSDP {first_line}" if first_line else f"SSDP {src_port} → {dst_port} Len={len(payload)}"
            return "SSDP", "UDP", ["UDP", "SSDP"], src_port, dst_port, info, row_flags
        if src_port in (137, 138) or dst_port in (137, 138):
            return "NBNS", "UDP", ["UDP", "NBNS"], src_port, dst_port, f"NetBIOS {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port in (3478, 19302) or dst_port in (3478, 19302):
            return "STUN", "UDP", ["UDP", "STUN"], src_port, dst_port, f"STUN/WebRTC {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port in (161, 162) or dst_port in (161, 162):
            return "SNMP", "UDP", ["UDP", "SNMP"], src_port, dst_port, f"SNMP {src_port} → {dst_port} Len={len(payload)}", row_flags
        if src_port == 514 or dst_port == 514:
            return "Syslog", "UDP", ["UDP", "SYSLOG"], src_port, dst_port, f"Syslog {src_port} → {dst_port} Len={len(payload)}", row_flags
        return "UDP", "UDP", ["UDP"], src_port, dst_port, f"{src_port} → {dst_port} Len={len(payload)}", row_flags

    if proto_num == 1 and not is_ipv6 and len(transport) >= 4:  # ICMPv4
        icmp_type, icmp_code = transport[0], transport[1]
        if icmp_type == 8 and len(transport) >= 8:
            ident, seq_n = struct.unpack("!HH", transport[4:8])
            info = f"Echo (ping) request id=0x{ident:04x}, seq={seq_n}"
        elif icmp_type == 0 and len(transport) >= 8:
            ident, seq_n = struct.unpack("!HH", transport[4:8])
            info = f"Echo (ping) reply id=0x{ident:04x}, seq={seq_n}"
        elif icmp_type == 3:
            row_flags.append("ERR")
            info = f"Destination unreachable (code={icmp_code})"
        elif icmp_type == 11:
            row_flags.append("ERR")
            info = f"Time-to-live exceeded (code={icmp_code})"
        else:
            info = f"ICMP type={icmp_type} code={icmp_code}"
        return "ICMP", "ICMP", ["ICMP"], None, None, info, row_flags

    if proto_num == 58 and is_ipv6 and len(transport) >= 4:  # ICMPv6
        t, c = transport[0], transport[1]
        icmp6_names = {
            128: "Echo (ping) request",
            129: "Echo (ping) reply",
            133: "Router Solicitation",
            134: "Router Advertisement",
            135: "Neighbor Solicitation",
            136: "Neighbor Advertisement",
        }
        info = icmp6_names.get(t, f"ICMPv6 type={t} code={c}")
        return "ICMPv6", "ICMPv6", ["ICMP", "ICMPv6"], None, None, info, row_flags

    p_name = _IP_PROTOS.get(proto_num, f"IP-{proto_num}")
    return p_name, None, [p_name.upper()], None, None, f"{p_name} payload Len={len(transport)}", row_flags


def summarize_frame(frame: bytes, ts: float, seq: int) -> Optional[Dict[str, Any]]:
    """Fast hot-path packet summary for live Wireshark table streaming."""
    if not frame or len(frame) < 14:
        return None
    dst_mac = _format_mac(frame[0:6])
    src_mac = _format_mac(frame[6:12])
    eth_type = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if eth_type == 0x8100 and len(frame) >= 18:
        eth_type = struct.unpack("!H", frame[16:18])[0]
        offset = 18

    length = len(frame)
    time_str = _format_time_ms(ts)
    src_ip = src_mac
    dst_ip = dst_mac
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol = "ETH"
    transport_protocol: Optional[str] = None
    protocols: List[str] = ["ETH"]
    info = f"EtherType 0x{eth_type:04x}"
    flags: List[str] = []

    if eth_type == 0x0806 and len(frame) >= offset + 28:  # ARP
        protocol = "ARP"
        protocols = ["ARP"]
        opcode = struct.unpack("!H", frame[offset + 6 : offset + 8])[0]
        sender_mac = _format_mac(frame[offset + 8 : offset + 14])
        sender_ip = socket.inet_ntoa(frame[offset + 14 : offset + 18])
        target_ip = socket.inet_ntoa(frame[offset + 24 : offset + 28])
        src_ip = sender_ip
        dst_ip = target_ip
        if opcode == 1:
            info = f"Who has {target_ip}? Tell {sender_ip}"
        elif opcode == 2:
            info = f"{sender_ip} is at {sender_mac}"
        else:
            info = f"ARP opcode={opcode}"
    elif eth_type == 0x0800 and len(frame) >= offset + 20:  # IPv4
        ip_hdr = frame[offset:]
        ihl = (ip_hdr[0] & 0x0F) * 4
        if ihl >= 20 and len(ip_hdr) >= ihl:
            proto_num = ip_hdr[9]
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            protocol, transport_protocol, protocols, src_port, dst_port, info, flags = _dissect_transport(
                proto_num, ip_hdr[ihl:], is_ipv6=False
            )
    elif eth_type == 0x86DD and len(frame) >= offset + 40:  # IPv6
        ip6_hdr = frame[offset:]
        next_hdr, transport_bytes = _skip_ipv6_ext_headers(ip6_hdr[6], ip6_hdr[40:])
        src_ip = socket.inet_ntop(socket.AF_INET6, ip6_hdr[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, ip6_hdr[24:40])
        protocol, transport_protocol, protocols, src_port, dst_port, info, flags = _dissect_transport(
            next_hdr, transport_bytes, is_ipv6=True
        )
    elif eth_type == 0x88CC:
        protocol = "LLDP"
        protocols = ["LLDP"]
        info = "Link Layer Discovery Protocol"
    elif eth_type == 0x888E:
        protocol = "EAPOL"
        protocols = ["EAPOL"]
        info = "802.1X Authentication"

    return {
        "no": seq,
        "timestamp": round(ts, 6),
        "time_str": time_str,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "transport_protocol": transport_protocol,
        "protocols": protocols,
        "length": length,
        "info": info,
        "flags": flags,
    }


def format_hex_dump(raw_bytes: bytes) -> List[Dict[str, str]]:
    """Build Wireshark-style 16-byte-per-row hex + ASCII dump."""
    lines: List[Dict[str, str]] = []
    for off in range(0, len(raw_bytes), 16):
        chunk = raw_bytes[off : off + 16]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_str = f"{hex_left:<23}  {hex_right:<23}".rstrip()
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append({
            "offset": f"{off:04x}",
            "hex": hex_str,
            "ascii": ascii_str,
        })
    return lines


def dissect_frame_details(raw_bytes: bytes, summary: Dict[str, Any]) -> Dict[str, Any]:
    """Build full Wireshark-style expandable protocol tree and hex dump on demand."""
    layers: List[Dict[str, Any]] = []
    wire_len = int(summary.get("length") or len(raw_bytes))
    cap_len = len(raw_bytes)
    proto_stack = ["eth"]

    if len(raw_bytes) >= 14:
        dst_mac = _format_mac(raw_bytes[0:6])
        src_mac = _format_mac(raw_bytes[6:12])
        eth_type = struct.unpack("!H", raw_bytes[12:14])[0]
        offset = 14
        eth_fields = [
            {"key": "Destination MAC", "value": dst_mac},
            {"key": "Source MAC", "value": src_mac},
            {"key": "EtherType", "value": _ETHERTYPES.get(eth_type, f"0x{eth_type:04x}")},
        ]
        if eth_type == 0x8100 and len(raw_bytes) >= 18:
            tci, inner_type = struct.unpack("!HH", raw_bytes[14:18])
            eth_fields.append({"key": "VLAN ID", "value": str(tci & 0x0FFF)})
            eth_fields.append({"key": "Inner EtherType", "value": _ETHERTYPES.get(inner_type, f"0x{inner_type:04x}")})
            eth_type = inner_type
            offset = 18
            proto_stack.append("vlan")
        layers.append({
            "name": f"Ethernet II, Src: {src_mac}, Dst: {dst_mac}",
            "fields": eth_fields,
        })

        # Network layer
        transport = b""
        proto_num: Optional[int] = None
        is_ipv6 = False

        if eth_type == 0x0806 and len(raw_bytes) >= offset + 28:
            proto_stack.append("arp")
            htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", raw_bytes[offset : offset + 8])
            s_mac = _format_mac(raw_bytes[offset + 8 : offset + 14])
            s_ip = socket.inet_ntoa(raw_bytes[offset + 14 : offset + 18])
            t_mac = _format_mac(raw_bytes[offset + 18 : offset + 24])
            t_ip = socket.inet_ntoa(raw_bytes[offset + 24 : offset + 28])
            op_label = "request (1)" if opcode == 1 else ("reply (2)" if opcode == 2 else str(opcode))
            layers.append({
                "name": f"Address Resolution Protocol ({op_label})",
                "fields": [
                    {"key": "Hardware type", "value": f"Ethernet ({htype})"},
                    {"key": "Protocol type", "value": f"0x{ptype:04x}"},
                    {"key": "Opcode", "value": op_label},
                    {"key": "Sender MAC address", "value": s_mac},
                    {"key": "Sender IP address", "value": s_ip},
                    {"key": "Target MAC address", "value": t_mac},
                    {"key": "Target IP address", "value": t_ip},
                ],
            })
        elif eth_type == 0x0800 and len(raw_bytes) >= offset + 20:
            proto_stack.append("ip")
            ip_hdr = raw_bytes[offset:]
            ver = (ip_hdr[0] >> 4) & 0x0F
            ihl = (ip_hdr[0] & 0x0F) * 4
            dscp = ip_hdr[1] >> 2
            total_len, ident, flags_frag, ttl, proto_num, csum = struct.unpack("!HHHBBH", ip_hdr[2:12])
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            df = bool(flags_frag & 0x4000)
            mf = bool(flags_frag & 0x2000)
            layers.append({
                "name": f"Internet Protocol Version {ver}, Src: {src_ip}, Dst: {dst_ip}",
                "fields": [
                    {"key": "Version", "value": str(ver)},
                    {"key": "Header Length", "value": f"{ihl} bytes"},
                    {"key": "DSCP", "value": str(dscp)},
                    {"key": "Total Length", "value": f"{total_len} bytes"},
                    {"key": "Identification", "value": f"0x{ident:04x} ({ident})"},
                    {"key": "Flags", "value": f"DF={'1' if df else '0'}, MF={'1' if mf else '0'}"},
                    {"key": "Time to Live (TTL)", "value": str(ttl)},
                    {"key": "Protocol", "value": f"{_IP_PROTOS.get(proto_num, 'Other')} ({proto_num})"},
                    {"key": "Header Checksum", "value": f"0x{csum:04x}"},
                    {"key": "Source Address", "value": src_ip},
                    {"key": "Destination Address", "value": dst_ip},
                ],
            })
            if ihl >= 20 and len(ip_hdr) >= ihl:
                transport = ip_hdr[ihl:]
        elif eth_type == 0x86DD and len(raw_bytes) >= offset + 40:
            proto_stack.append("ipv6")
            is_ipv6 = True
            ip6 = raw_bytes[offset:]
            payload_len, next_hdr, hop_limit = struct.unpack("!HBB", ip6[4:8])
            proto_num, transport = _skip_ipv6_ext_headers(next_hdr, ip6[40:])
            src_ip = socket.inet_ntop(socket.AF_INET6, ip6[8:24])
            dst_ip = socket.inet_ntop(socket.AF_INET6, ip6[24:40])
            layers.append({
                "name": f"Internet Protocol Version 6, Src: {src_ip}, Dst: {dst_ip}",
                "fields": [
                    {"key": "Version", "value": "6"},
                    {"key": "Payload Length", "value": f"{payload_len} bytes"},
                    {"key": "Next Header", "value": f"{_IP_PROTOS.get(proto_num, 'Other')} ({proto_num})"},
                    {"key": "Hop Limit", "value": str(hop_limit)},
                    {"key": "Source Address", "value": src_ip},
                    {"key": "Destination Address", "value": dst_ip},
                ],
            })

        # Transport & Application layers
        app_payload = b""
        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        is_tcp_dns = False

        if proto_num == 6 and len(transport) >= 20:
            proto_stack.append("tcp")
            src_port, dst_port, seq_n, ack_n, off_res, flags_b, win, csum, urgp = struct.unpack(
                "!HHIIBBHHH", transport[:20]
            )
            data_off = max(20, ((off_res >> 4) & 0x0F) * 4)
            app_payload = transport[data_off:] if len(transport) > data_off else b""
            flag_names = _tcp_flag_names(flags_b)
            is_tcp_dns = (src_port == 53 or dst_port == 53) and len(app_payload) > 14
            layers.append({
                "name": f"Transmission Control Protocol, Src Port: {src_port}, Dst Port: {dst_port}, Seq: {seq_n}, Len: {len(app_payload)}",
                "fields": [
                    {"key": "Source Port", "value": str(src_port)},
                    {"key": "Destination Port", "value": str(dst_port)},
                    {"key": "Sequence Number", "value": str(seq_n)},
                    {"key": "Acknowledgment Number", "value": str(ack_n)},
                    {"key": "Header Length", "value": f"{data_off} bytes"},
                    {"key": "Flags", "value": f"0x{flags_b:02x} ({', '.join(flag_names) or 'None'})"},
                    {"key": "Window", "value": str(win)},
                    {"key": "Checksum", "value": f"0x{csum:04x}"},
                    {"key": "Urgent Pointer", "value": str(urgp)},
                    {"key": "TCP Payload Length", "value": f"{len(app_payload)} bytes"},
                ],
            })
        elif proto_num == 17 and len(transport) >= 8:
            proto_stack.append("udp")
            src_port, dst_port, udp_len, csum = struct.unpack("!HHHH", transport[:8])
            app_payload = transport[8:]
            layers.append({
                "name": f"User Datagram Protocol, Src Port: {src_port}, Dst Port: {dst_port}",
                "fields": [
                    {"key": "Source Port", "value": str(src_port)},
                    {"key": "Destination Port", "value": str(dst_port)},
                    {"key": "Length", "value": f"{udp_len} bytes"},
                    {"key": "Checksum", "value": f"0x{csum:04x}"},
                    {"key": "UDP Payload Length", "value": f"{len(app_payload)} bytes"},
                ],
            })
        elif proto_num in (1, 58) and len(transport) >= 4:
            proto_stack.append("icmpv6" if is_ipv6 else "icmp")
            icmp_type, icmp_code, csum = struct.unpack("!BBH", transport[:4])
            fields = [
                {"key": "Type", "value": str(icmp_type)},
                {"key": "Code", "value": str(icmp_code)},
                {"key": "Checksum", "value": f"0x{csum:04x}"},
            ]
            if len(transport) >= 8:
                ident, seq_n = struct.unpack("!HH", transport[4:8])
                fields.append({"key": "Identifier", "value": f"0x{ident:04x}"})
                fields.append({"key": "Sequence Number", "value": str(seq_n)})
            layers.append({
                "name": "Internet Control Message Protocol v6" if is_ipv6 else "Internet Control Message Protocol",
                "fields": fields,
            })

        # Application layer details
        if app_payload:
            dns_raw = app_payload[2:] if is_tcp_dns else app_payload
            if src_port in (53, 5353) or dst_port in (53, 5353):
                dns = parse_dns_packet(dns_raw)
                if dns:
                    proto_stack.append("mdns" if (src_port == 5353 or dst_port == 5353) else "dns")
                    dns_fields = [
                        {"key": "Transaction ID", "value": dns["txid"]},
                        {"key": "Flags", "value": f"{dns['flags']} ({'Response' if dns['is_response'] else 'Query'}, {dns['rcode']})"},
                        {"key": "Questions", "value": str(dns["qdcount"])},
                        {"key": "Answer RRs", "value": str(dns["ancount"])},
                        {"key": "Authority RRs", "value": str(dns["nscount"])},
                        {"key": "Additional RRs", "value": str(dns["arcount"])},
                    ]
                    for q in dns["queries"]:
                        dns_fields.append({"key": "Query", "value": f"{q['name']} (type {q['type']}, class {q['class']})"})
                    for a in dns["answers"]:
                        dns_fields.append({"key": "Answer", "value": f"{a['name']} -> {a['type']} {a['data']} (TTL {a['ttl']}s)"})
                    layers.append({
                        "name": f"Domain Name System ({'response' if dns['is_response'] else 'query'})",
                        "fields": dns_fields,
                    })
            else:
                http = _parse_http_info(app_payload)
                if http:
                    proto_stack.append("http")
                    http_fields = [{"key": "Start Line", "value": http["first_line"]}]
                    http_fields.extend(http["headers"])
                    layers.append({
                        "name": "Hypertext Transfer Protocol",
                        "fields": http_fields,
                    })
                else:
                    tls = _parse_tls_info(app_payload)
                    if tls:
                        proto_stack.append("tls")
                        tls_fields = [
                            {"key": "Content Type", "value": tls["content_type"]},
                            {"key": "Version", "value": tls["version"]},
                            {"key": "Record Length", "value": f"{tls['record_length']} bytes"},
                        ]
                        if tls["handshake_type"]:
                            tls_fields.append({"key": "Handshake Type", "value": tls["handshake_type"]})
                        if tls["sni"]:
                            tls_fields.append({"key": "Server Name (SNI)", "value": tls["sni"]})
                        layers.append({
                            "name": f"Transport Layer Security ({tls['version']})",
                            "fields": tls_fields,
                        })
                    elif proto_num == 6 and (src_port in _TLS_PORTS or dst_port in _TLS_PORTS):
                        proto_stack.append("tls")
                        layers.append({
                            "name": "Transport Layer Security (Encrypted Continuation Segment)",
                            "fields": [
                                {"key": "Encrypted Payload Length", "value": f"{len(app_payload)} bytes"},
                                {"key": "Ports", "value": f"{src_port} → {dst_port}"},
                            ],
                        })
                    elif proto_num == 17 and (src_port == 443 or dst_port == 443):
                        proto_stack.append("quic")
                        layers.append({
                            "name": "QUIC (TLS 1.3 over UDP/443)",
                            "fields": [
                                {"key": "Payload Length", "value": f"{len(app_payload)} bytes"},
                                {"key": "Header Form", "value": "Long Header" if (app_payload[0] & 0x80) else "Short Header"},
                            ],
                        })

    # Prepend Frame layer (just like Wireshark's top tree item)
    frame_layer = {
        "name": f"Frame {summary.get('no', 0)}: {wire_len} bytes on wire ({wire_len * 8} bits), {cap_len} bytes captured",
        "fields": [
            {"key": "Frame Number", "value": str(summary.get("no", 0))},
            {"key": "Arrival Time", "value": datetime.datetime.fromtimestamp(float(summary.get("timestamp", 0))).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]},
            {"key": "Frame Length", "value": f"{wire_len} bytes ({wire_len * 8} bits)"},
            {"key": "Capture Length", "value": f"{cap_len} bytes (preview capped at {MAX_CAPTURE_BYTES} bytes)"},
            {"key": "Protocols in Frame", "value": ":".join(proto_stack)},
        ],
    }
    layers.insert(0, frame_layer)

    return {
        "packet": summary,
        "layers": layers,
        "hex_dump": format_hex_dump(raw_bytes),
    }
