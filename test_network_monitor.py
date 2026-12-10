# test_network_monitor.py - Unit & Integration Tests for Real-Time Network Devices Monitor
import os
import struct
import socket
import sqlite3
import tempfile
import unittest
from starlette.testclient import TestClient

_TEST_DB = tempfile.NamedTemporaryFile(prefix="smartclass_netmon_", suffix=".db", delete=False)
_TEST_DB.close()
os.environ.setdefault("SMARTCLASS_DB", _TEST_DB.name)

import db
from api import app
from telemetry_service import telemetry_engine
from network_monitor import (
    classify_domain,
    normalize_mac,
    normalize_router_config,
    lookup_mac_vendor,
    detect_network_mode,
    parse_dns_qname,
    parse_tls_sni,
    parse_ip_addr_json,
    parse_arp_scan_output,
    parse_nmblookup_output,
    parse_nmblookup_mac,
    parse_ss_peer_packets,
    NetworkDeviceMonitor,
)
import wifi_monitor


def _build_dns_query(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return header + question


def _build_tls_client_hello(hostname: str) -> bytes:
    host_bytes = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"             # TLS 1.2
        + (b"\x00" * 32)        # Random
        + b"\x00"               # Session ID len 0
        + b"\x00\x02\x13\x01"   # Cipher suites
        + b"\x01\x00"           # Compression methods
        + extensions
    )
    hs_len = len(body)
    handshake = b"\x01" + bytes([(hs_len >> 16) & 0xFF, (hs_len >> 8) & 0xFF, hs_len & 0xFF]) + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


def _build_eth_ipv4_udp_frame(src_mac: bytes, dst_mac: bytes, src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    total_len = 20 + len(udp)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0, 0, 64, 17, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + udp


class TestNetworkMonitor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init()
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        try:
            os.unlink(_TEST_DB.name)
        except Exception:
            pass

    def test_01_platform_classification(self):
        self.assertEqual(classify_domain("chatgpt.com"), ("ChatGPT", "AI"))
        self.assertEqual(classify_domain("api.openai.com"), ("ChatGPT", "AI"))
        self.assertEqual(classify_domain("claude.ai"), ("Claude", "AI"))
        self.assertEqual(classify_domain("gemini.google.com"), ("Gemini", "AI"))
        self.assertEqual(classify_domain("www.google.com"), ("Google", "Search"))
        self.assertEqual(classify_domain("www.facebook.com"), ("Facebook", "Social"))
        self.assertEqual(classify_domain("r1---sn.googlevideo.com"), ("YouTube", "Video"))
        self.assertEqual(classify_domain("web.whatsapp.com"), ("WhatsApp", "Messaging"))
        self.assertEqual(classify_domain("github.com"), ("GitHub", "Dev"))
        self.assertEqual(classify_domain("printer.local"), ("Local Network", "Local"))
        self.assertEqual(classify_domain("docs.example.org"), ("example.org", "Web"))
        self.assertEqual(normalize_mac("aa-bb-cc-11-22-33"), "AA:BB:CC:11:22:33")
        self.assertIsNone(normalize_mac("00:00:00:00:00:00"))

    def test_02_dns_and_tls_sni_parsers(self):
        dns_pkt = _build_dns_query("chatgpt.com")
        self.assertEqual(parse_dns_qname(dns_pkt), "chatgpt.com")

        sni_pkt = _build_tls_client_hello("claude.ai")
        self.assertEqual(parse_tls_sni(sni_pkt), "claude.ai")

        self.assertIsNone(parse_dns_qname(b"\x00\x01"))
        self.assertIsNone(parse_tls_sni(b"not-tls"))

    def test_03_iw_station_dump_and_raw_frame_inspection(self):
        sample_iw = """
Station aa:bb:cc:11:22:33 (on wlan0)
    inactive time:  120 ms
    rx bytes:       1048576
    rx packets:     842
    tx bytes:       524288
    tx packets:     410
    signal:         -48 dBm
"""
        parsed = NetworkDeviceMonitor.parse_iw_station_dump(sample_iw)
        self.assertIn("AA:BB:CC:11:22:33", parsed)
        self.assertEqual(parsed["AA:BB:CC:11:22:33"]["rx_packets"], 842)
        self.assertEqual(parsed["AA:BB:CC:11:22:33"]["tx_packets"], 410)

        mon = NetworkDeviceMonitor()
        frame = _build_eth_ipv4_udp_frame(
            src_mac=bytes.fromhex("AABBCC112233"),
            dst_mac=bytes.fromhex("112233445566"),
            src_ip="192.168.2.25",
            dst_ip="192.168.2.1",
            src_port=54321,
            dst_port=53,
            payload=_build_dns_query("chatgpt.com"),
        )
        mon._handle_raw_frame(frame)
        self.assertEqual(mon._pkt_counters["AA:BB:CC:11:22:33"]["tx"], 1)
        self.assertIn("ChatGPT", mon._device_platforms["AA:BB:CC:11:22:33"])

    def test_04_dhcp_leases_and_dns_log_tail(self):
        with tempfile.NamedTemporaryFile("w+", delete=False) as lease_f, \
             tempfile.NamedTemporaryFile("w+", delete=False) as dns_f:
            lease_f.write("1799999999 aa:bb:cc:00:00:01 192.168.2.10 Suraj-MacBook *\n")
            lease_f.write("1799999999 aa:bb:cc:00:00:02 192.168.2.11 Student-Phone *\n")
            lease_f.write("1799999999 aa:bb:cc:00:00:03 192.168.2.12 Lab-iPad *\n")
            lease_f.write("1799999999 aa:bb:cc:00:00:04 192.168.2.13 Teacher-Laptop *\n")
            lease_f.flush()
            dns_f.write("Dec  7 22:30:01 dnsmasq[101]: query[A] chatgpt.com from 192.168.2.10\n")
            dns_f.write("Dec  7 22:30:02 dnsmasq[101]: query[A] claude.ai from 192.168.2.10\n")
            dns_f.write("Dec  7 22:30:03 dnsmasq[101]: query[A] www.youtube.com from 192.168.2.11\n")
            dns_f.flush()
            lease_path, dns_path = lease_f.name, dns_f.name

        try:
            mon = NetworkDeviceMonitor(dhcp_leases_path=lease_path, dns_log_path=dns_path)
            snap = mon.poll_once()
            self.assertGreaterEqual(snap["total_devices"], 4)
            self.assertEqual(len(snap["preview"]), 3)
            by_mac = {d["mac_address"]: d for d in snap["devices"]}
            self.assertIn("AA:BB:CC:00:00:01", by_mac)
            suraj = by_mac["AA:BB:CC:00:00:01"]
            self.assertEqual(suraj["name"], "Suraj-MacBook")
            self.assertEqual(suraj["ip_address"], "192.168.2.10")
            plat_names = {p["platform"] for p in suraj["visited_platforms"]}
            self.assertIn("ChatGPT", plat_names)
            self.assertIn("Claude", plat_names)
        finally:
            os.unlink(lease_path)
            os.unlink(dns_path)

    def test_05_routes_and_websocket_contract(self):
        # Seed deterministic devices in the live monitor snapshot
        telemetry_engine.network_monitor.record_domain_visit("chatgpt.com", client_ip="192.168.2.50", client_mac="DE:AD:BE:EF:00:01")
        telemetry_engine.network_monitor.record_domain_visit("www.facebook.com", client_ip="192.168.2.50", client_mac="DE:AD:BE:EF:00:01")
        with telemetry_engine.network_monitor._lock:
            telemetry_engine.network_monitor._snapshot = {
                "timestamp": "2026-12-07 22:35:00",
                "total_devices": 4,
                "online_devices": 4,
                "total_packets": 1000,
                "active_platforms": ["ChatGPT", "Facebook", "YouTube"],
                "sources": {"arp": "active", "dhcp": "active", "iw_stations": "unavailable", "packet_inspector": "active"},
                "preview": [
                    {"id": f"DE:AD:BE:EF:00:0{i}", "name": f"Device-{i}", "ip_address": f"192.168.2.5{i}",
                     "mac_address": f"DE:AD:BE:EF:00:0{i}", "packets": 400 - i * 50, "rx_packets": 200, "tx_packets": 200 - i * 50,
                     "status": "online", "last_seen": "2026-12-07 22:35:00",
                     "visited_platforms": [{"platform": "ChatGPT", "category": "AI", "hits": 3, "last_seen": "22:35:00", "domain": "chatgpt.com"}]}
                    for i in range(1, 4)
                ],
                "devices": [
                    {"id": f"DE:AD:BE:EF:00:0{i}", "name": f"Device-{i}", "ip_address": f"192.168.2.5{i}",
                     "mac_address": f"DE:AD:BE:EF:00:0{i}", "packets": 400 - i * 50, "rx_packets": 200, "tx_packets": 200 - i * 50,
                     "status": "online", "last_seen": "2026-12-07 22:35:00",
                     "visited_platforms": [{"platform": "ChatGPT" if i == 1 else "YouTube", "category": "AI" if i == 1 else "Video", "hits": 3, "last_seen": "22:35:00", "domain": "chatgpt.com"}]}
                    for i in range(1, 5)
                ],
            }

        res_home = self.client.get("/")
        self.assertEqual(res_home.status_code, 200)
        self.assertIn('href="/network"', res_home.text)
        self.assertIn("networkPreviewList", res_home.text)

        res_net = self.client.get("/network")
        self.assertEqual(res_net.status_code, 200)
        self.assertIn("networkDevicesTableBody", res_net.text)

        res_top3 = self.client.get("/api/network/devices?limit=3")
        self.assertEqual(res_top3.status_code, 200)
        body3 = res_top3.json()
        self.assertEqual(len(body3["devices"]), 3)
        self.assertEqual(body3["devices"][0]["name"], "Device-1")

        res_filt = self.client.get("/api/network/devices?platform=ChatGPT")
        self.assertEqual(res_filt.status_code, 200)
        self.assertEqual(len(res_filt.json()["devices"]), 1)

        with self.client.websocket_connect("/ws/telemetry") as ws:
            frame = ws.receive_json()
            self.assertIn("network_devices", frame)
            self.assertLessEqual(len(frame["network_devices"]["preview"]), 3)

    def test_06_dual_mode_detection_oui_and_pihole_db(self):
        # Mode auto-detection
        self.assertEqual(
            detect_network_mode({"iw_stations": "active", "dhcp": "unavailable", "packet_inspector": "unavailable", "pihole_db": "unavailable"})[0],
            "hotspot_gateway",
        )
        self.assertEqual(
            detect_network_mode({"iw_stations": "unavailable", "dhcp": "unavailable", "packet_inspector": "dns_log", "pihole_db": "unavailable"})[0],
            "router_client_dns",
        )
        self.assertEqual(
            detect_network_mode({"iw_stations": "unavailable", "dhcp": "unavailable", "packet_inspector": "unavailable", "pihole_db": "active"})[0],
            "router_client_dns",
        )
        self.assertEqual(
            detect_network_mode({"iw_stations": "unavailable", "dhcp": "unavailable", "packet_inspector": "unavailable", "pihole_db": "unavailable"})[0],
            "router_client_lan",
        )

        # OUI vendor lookup
        self.assertEqual(lookup_mac_vendor("B8:27:EB:11:22:33"), "Raspberry Pi")
        self.assertEqual(lookup_mac_vendor("3C:22:FB:AA:BB:CC"), "Apple")
        self.assertIsNone(lookup_mac_vendor("DE:AD:BE:EF:00:01"))

        # Pi-hole FTL read-only DB collector
        tf = tempfile.NamedTemporaryFile(prefix="pihole_ftl_", suffix=".db", delete=False)
        tf.close()
        try:
            con = sqlite3.connect(tf.name)
            con.execute("CREATE TABLE queries(id INTEGER PRIMARY KEY, timestamp INTEGER, domain TEXT, client TEXT)")
            con.execute("INSERT INTO queries VALUES(1, 1796660000, 'gemini.google.com', '192.168.2.42')")
            con.execute("INSERT INTO queries VALUES(2, 1796660005, 'www.facebook.com', '192.168.2.42')")
            con.commit()
            con.close()

            mon = NetworkDeviceMonitor(pihole_db_path=tf.name)
            status = mon._collect_pihole_db()
            self.assertEqual(status, "active")
            self.assertIn("Gemini", mon._device_platforms["192.168.2.42"])
            self.assertIn("Facebook", mon._device_platforms["192.168.2.42"])
        finally:
            os.unlink(tf.name)

    def test_07_multi_interface_ipv4_preference_and_arp_scan_parser(self):
        # Multi-interface `ip -j -4 addr show up` parsing (both eth0 + wlan0)
        sample_ip_addr = """[
            {"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
            {"ifname": "eth0", "addr_info": [{"family": "inet", "local": "192.168.2.2", "prefixlen": 24}]},
            {"ifname": "wlan0", "addr_info": [{"family": "inet", "local": "192.168.1.45", "prefixlen": 24}]}
        ]"""
        ifaces = parse_ip_addr_json(sample_ip_addr)
        self.assertEqual(len(ifaces), 2)
        self.assertEqual({i["iface"]: i["ip"] for i in ifaces}, {"eth0": "192.168.2.2", "wlan0": "192.168.1.45"})

        # `arp-scan` output parser
        sample_arp_scan = (
            "192.168.1.10\t3c:22:fb:aa:bb:cc\tApple, Inc.\n"
            "192.168.1.22\t34:23:ba:11:22:33\tSamsung Electronics\n"
        )
        scanned = parse_arp_scan_output(sample_arp_scan, iface="wlan0")
        self.assertEqual(len(scanned), 2)
        self.assertEqual(scanned[0]["ip"], "192.168.1.10")
        self.assertEqual(scanned[0]["mac"], "3C:22:FB:AA:BB:CC")
        self.assertEqual(scanned[0]["iface"], "wlan0")

        # IPv4 must NEVER be overwritten by IPv6 ULA/link-local for the same MAC
        sample_neigh = """[
            {"dst": "fdbd:e5e2:43f:6ad1:8b9:eb8d:ffe6:42d2", "dev": "eth0", "lladdr": "2e:ca:16:d1:45:64", "state": ["REACHABLE"]},
            {"dst": "192.168.2.1", "dev": "eth0", "lladdr": "2e:ca:16:d1:45:64", "state": ["REACHABLE"]},
            {"dst": "fe80::1", "dev": "eth0", "lladdr": "2e:ca:16:d1:45:64", "state": ["STALE"]},
            {"dst": "192.168.1.15", "dev": "wlan0", "lladdr": "3c:22:fb:aa:bb:cc", "state": ["REACHABLE"]}
        ]"""
        parsed_neigh = NetworkDeviceMonitor.parse_ip_neigh_json(sample_neigh)
        self.assertEqual(parsed_neigh[0]["ip"], "192.168.1.15")

        mon = NetworkDeviceMonitor()
        mon._collect_arp_neighbors = lambda: (parsed_neigh, "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._tail_dns_logs = lambda: False
        mon._collect_pihole_db = lambda: "unavailable"
        snap = mon.poll_once()
        by_mac = {d["mac_address"]: d for d in snap["devices"]}
        self.assertEqual(by_mac["2E:CA:16:D1:45:64"]["ip_address"], "192.168.2.1")
        self.assertEqual(by_mac["2E:CA:16:D1:45:64"]["ipv6_address"], "fdbd:e5e2:43f:6ad1:8b9:eb8d:ffe6:42d2")
        self.assertEqual(by_mac["2E:CA:16:D1:45:64"]["interface"], "eth0")
        self.assertEqual(by_mac["3C:22:FB:AA:BB:CC"]["ip_address"], "192.168.1.15")
        self.assertEqual(by_mac["3C:22:FB:AA:BB:CC"]["interface"], "wlan0")

    def test_08_raw_frame_ipv6_arp_and_wifi_fallback(self):
        mon = NetworkDeviceMonitor()
        # ARP frame (0x0806)
        arp_frame = bytes.fromhex("FFFFFFFFFFFF") + bytes.fromhex("2ECA16D14564") + struct.pack("!H", 0x0806) + (b"\x00" * 28)
        mon._handle_raw_frame(arp_frame)
        self.assertEqual(mon._pkt_counters["2E:CA:16:D1:45:64"]["tx"], 1)

        # IPv6 frame (0x86DD)
        src_ip6 = socket.inet_pton(socket.AF_INET6, "fdbd:e5e2:43f:6ad1:8b9:eb8d:ffe6:42d2")
        dst_ip6 = socket.inet_pton(socket.AF_INET6, "fdbd:e5e2:43f:6ad1::1")
        ipv6_hdr = b"\x60\x00\x00\x00" + struct.pack("!HBB", 0, 58, 64) + src_ip6 + dst_ip6
        ipv6_frame = bytes.fromhex("112233445566") + bytes.fromhex("2ECA16D14564") + struct.pack("!H", 0x86DD) + ipv6_hdr
        mon._handle_raw_frame(ipv6_frame)
        self.assertEqual(mon._pkt_counters["2E:CA:16:D1:45:64"]["tx"], 2)
        self.assertEqual(mon._pkt_counters["fdbd:e5e2:43f:6ad1:8b9:eb8d:ffe6:42d2"]["tx"], 1)

        # /proc/net/wireless RSSI parser
        proc_wireless = (
            "Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n"
            " face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n"
            " wlan0: 0000   58.  -52.  -256        0      0      0      0      0        0\n"
        )
        self.assertEqual(wifi_monitor.parse_proc_net_wireless(proc_wireless, "wlan0"), -52)

        # Sysfs fallback in raw_stats when `iw` is unavailable
        with tempfile.TemporaryDirectory() as tmpdir:
            for ifname, rx_v, tx_v, is_wifi in (("wlan0", 500, 300, True), ("eth0", 1200, 800, False)):
                iface_dir = os.path.join(tmpdir, ifname)
                os.makedirs(os.path.join(iface_dir, "statistics"), exist_ok=True)
                if is_wifi:
                    os.makedirs(os.path.join(iface_dir, "wireless"), exist_ok=True)
                with open(os.path.join(iface_dir, "operstate"), "w") as f:
                    f.write("up\n")
                with open(os.path.join(iface_dir, "statistics", "rx_packets"), "w") as f:
                    f.write(f"{rx_v}\n")
                with open(os.path.join(iface_dir, "statistics", "tx_packets"), "w") as f:
                    f.write(f"{tx_v}\n")
                with open(os.path.join(iface_dir, "statistics", "tx_errors"), "w") as f:
                    f.write("2\n")
            pw_path = os.path.join(tmpdir, "wireless")
            with open(pw_path, "w") as f:
                f.write(proc_wireless)

            orig_run = wifi_monitor._run
            wifi_monitor._run = lambda cmd: ""
            try:
                stats = wifi_monitor.raw_stats(iface="wlan0", sys_net_root=tmpdir, proc_wireless_path=pw_path)
            finally:
                wifi_monitor._run = orig_run

            self.assertTrue(stats["connected"])
            self.assertEqual(stats["rssi"], -52)
            self.assertEqual(stats["rx"], 1700)
            self.assertEqual(stats["tx"], 1100)
            self.assertEqual(stats["interface"], "wlan0 + eth0")

    def test_09_dynamic_router_ip_api_and_routed_discovery_merge(self):
        # 1. Validation helper
        cfg = normalize_router_config("192.168.0.1")
        self.assertEqual(cfg["router_ip"], "192.168.0.1")
        self.assertEqual(cfg["subnet_cidr"], "192.168.0.0/24")
        with self.assertRaises(ValueError):
            normalize_router_config("8.8.8.8")
        with self.assertRaises(ValueError):
            normalize_router_config("not-an-ip")

        # 2. REST API: PUT /api/network/config, GET /api/network/config, POST /api/network/scan
        # Avoid spawning actual background ping sweeps during unit test
        orig_trigger = telemetry_engine.network_monitor.trigger_scan
        telemetry_engine.network_monitor.trigger_scan = lambda: None
        try:
            bad = self.client.put("/api/network/config", json={"router_ip": "8.8.8.8", "auto_detect": True})
            self.assertEqual(bad.status_code, 400)

            ok = self.client.put("/api/network/config", json={"router_ip": "192.168.0.1", "auto_detect": True})
            self.assertEqual(ok.status_code, 200)
            body = ok.json()
            self.assertEqual(body["router_ip"], "192.168.0.1")
            self.assertEqual(body["subnet_cidr"], "192.168.0.0/24")
            self.assertEqual(db.load_network_config().get("router_ip"), "192.168.0.1")

            get_res = self.client.get("/api/network/config")
            self.assertEqual(get_res.status_code, 200)
            self.assertEqual(get_res.json()["router_ip"], "192.168.0.1")

            scan_res = self.client.post("/api/network/scan")
            self.assertEqual(scan_res.status_code, 200)
            self.assertEqual(scan_res.json()["status"], "SCAN_TRIGGERED")

            # Reset to auto-detect
            reset_res = self.client.put("/api/network/config", json={"router_ip": "", "auto_detect": True})
            self.assertEqual(reset_res.status_code, 200)
            self.assertEqual(reset_res.json()["router_ip"], "")
        finally:
            telemetry_engine.network_monitor.trigger_scan = orig_trigger

        # 3. Routed subnet merge + Layer-2 ARP precedence + isolated bridge hint
        mon = NetworkDeviceMonitor()
        mon._pi_interfaces = [{"iface": "eth0", "ip": "192.168.2.2", "cidr": "192.168.2.0/24"}]
        mon._collect_arp_neighbors = lambda: (
            [{"ip": "192.168.2.1", "mac": "2E:CA:16:D1:45:64", "iface": "eth0", "state": "REACHABLE"}],
            "active",
        )
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._tail_dns_logs = lambda: False
        mon._collect_pihole_db = lambda: "unavailable"
        now_t = 9999999999.0
        mon._routed_scan_cache = {
            "192.168.0.1": {"ip": "192.168.0.1", "router_ip": "192.168.0.1", "seen_ts": now_t},
            "192.168.0.113": {"ip": "192.168.0.113", "router_ip": "192.168.0.1", "seen_ts": now_t},
            # Duplicate of Layer-2 IP must NOT create a duplicate routed device
            "192.168.2.1": {"ip": "192.168.2.1", "router_ip": "192.168.2.1", "seen_ts": now_t},
        }
        snap = mon.poll_once()
        self.assertEqual(snap["total_devices"], 3)
        by_ip = {d["ip_address"]: d for d in snap["devices"]}
        self.assertEqual(by_ip["192.168.2.1"]["mac_address"], "2E:CA:16:D1:45:64")
        self.assertEqual(by_ip["192.168.0.1"]["name"], "Router (192.168.0.1)")
        self.assertEqual(by_ip["192.168.0.113"]["interface"], "routed")
        self.assertIsNotNone(snap["isolated_bridge_hint"])

        # UI contains Dynamic Router IP section & Setup Readiness Bar
        res_net = self.client.get("/network")
        self.assertEqual(res_net.status_code, 200)
        self.assertIn("routerConfigForm", res_net.text)
        self.assertIn("routerIpInput", res_net.text)
        self.assertIn("setupReadinessBar", res_net.text)

    def test_10_nmblookup_parser_and_device_rename_api(self):
        sample_nmb = (
            "Looking up status of 192.168.0.113\n"
            "\tSURAJ-MACBOOK   <00> -         B <ACTIVE>\n"
            "\tWORKGROUP       <00> - <GROUP> B <ACTIVE>\n"
            "\tSURAJ-MACBOOK   <20> -         B <ACTIVE>\n"
        )
        self.assertEqual(parse_nmblookup_output(sample_nmb), "SURAJ-MACBOOK")
        self.assertEqual(parse_nmblookup_output(""), "")

        # Rename a device via PUT /api/network/devices/label and verify SQLite persistence
        bad = self.client.put("/api/network/devices/label", json={"device_id": "invalid-id", "label": "Test"})
        self.assertEqual(bad.status_code, 400)

        res = self.client.put(
            "/api/network/devices/label",
            json={"device_id": "192.168.0.113", "label": "Suraj MacBook"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["label"], "Suraj MacBook")

        con = db.connect()
        try:
            row = con.execute("SELECT device_label FROM devices WHERE device_id='192.168.0.113'").fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["device_label"], "Suraj MacBook")
        finally:
            con.close()

    def test_11_nmblookup_mac_and_ss_peer_packets(self):
        sample_nmb = (
            "Looking up status of 192.168.0.109\n"
            "\tDESKTOP-LAB01   <00> -         B <ACTIVE>\n"
            "\n"
            "\tMAC Address = AA-BB-CC-11-22-33\n"
        )
        self.assertEqual(parse_nmblookup_mac(sample_nmb), "AA:BB:CC:11:22:33")
        self.assertIsNone(parse_nmblookup_mac("\tMAC Address = 00-00-00-00-00-00\n"))

        sample_ss = (
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "ESTAB 0 0 192.168.2.2:8000 192.168.2.1:50684\n"
            "     cubic wscale:6,7 rto:204 rtt:1.2/0.5 segs_out:142 segs_in:98\n"
            "ESTAB 0 0 [::ffff:192.168.2.2]:8000 [::ffff:192.168.2.1]:50685\n"
            "     cubic segs_out:10 segs_in:12\n"
        )
        ss_res = parse_ss_peer_packets(sample_ss)
        self.assertEqual(ss_res["192.168.2.1"]["rx"], 152)
        self.assertEqual(ss_res["192.168.2.1"]["tx"], 110)

    def test_12_ipv6_dns_tls_sni_and_db_hydration(self):
        mon = NetworkDeviceMonitor()
        src_mac = bytes.fromhex("aabbccddeeff")
        dst_mac = bytes.fromhex("112233445566")
        src_ip6 = socket.inet_pton(socket.AF_INET6, "2001:db8::10")
        dst_ip6 = socket.inet_pton(socket.AF_INET6, "2001:db8::53")

        # IPv6 UDP/53 DNS query for chatgpt.com
        dns_payload = _build_dns_query("chatgpt.com")
        udp_hdr = struct.pack("!HHHH", 51234, 53, 8 + len(dns_payload), 0)
        ipv6_hdr = struct.pack("!IHBB", 0x60000000, len(udp_hdr) + len(dns_payload), 17, 64) + src_ip6 + dst_ip6
        eth_ipv6_dns = dst_mac + src_mac + struct.pack("!H", 0x86DD) + ipv6_hdr + udp_hdr + dns_payload
        mon._handle_raw_frame(eth_ipv6_dns)

        # IPv6 TCP/443 TLS SNI for youtube.com
        sni_payload = _build_tls_client_hello("www.youtube.com")
        tcp_hdr = struct.pack("!HHIIBBHHH", 51235, 443, 1, 0, 0x50, 0x18, 8192, 0, 0)
        ipv6_tcp_hdr = struct.pack("!IHBB", 0x60000000, len(tcp_hdr) + len(sni_payload), 6, 64) + src_ip6 + dst_ip6
        eth_ipv6_sni = dst_mac + src_mac + struct.pack("!H", 0x86DD) + ipv6_tcp_hdr + tcp_hdr + sni_payload
        mon._handle_raw_frame(eth_ipv6_sni)

        # Flush DB activity with both a routed device and an L2 device
        mon._flush_db_activity([
            {"mac_address": "Routed (NAT)", "ip_address": "192.168.0.155", "name": "LAN Device (155)", "status": "online"},
            {"mac_address": "AA:BB:CC:DD:EE:FF", "ip_address": "192.168.4.25", "name": "Student Phone", "status": "online"},
        ])

        # Verify "Routed (NAT)" is NEVER stored as a device_id in SQLite
        con = db.connect()
        try:
            bad_row = con.execute("SELECT device_id FROM devices WHERE device_id='Routed (NAT)'").fetchone()
            self.assertIsNone(bad_row)
            good_row = con.execute("SELECT device_id FROM devices WHERE device_id='192.168.0.155'").fetchone()
            self.assertIsNotNone(good_row)
        finally:
            con.close()

        # New monitor instance must hydrate recent visited platforms from SQLite
        mon2 = NetworkDeviceMonitor()
        hydrated_plats = mon2._device_platforms.get("AA:BB:CC:DD:EE:FF", {})
        self.assertIn("ChatGPT", hydrated_plats)
        self.assertIn("YouTube", hydrated_plats)

    def test_13_nonroot_peer_packets_and_netbios_mac_on_routed_device(self):
        mon = NetworkDeviceMonitor()
        mon._pi_interfaces = [{"iface": "eth0", "ip": "192.168.2.2", "cidr": "192.168.2.0/24"}]
        mon._collect_arp_neighbors = lambda: ([{"ip": "192.168.2.1", "mac": "2E:CA:16:D1:45:64", "iface": "eth0"}], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._tail_dns_logs = lambda: False
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {"192.168.2.1": {"rx": 40, "tx": 25}}

        mon.record_peer_traffic("192.168.2.1", rx=5, tx=5)
        mon._routed_scan_cache = {
            "192.168.0.109": {"ip": "192.168.0.109", "router_ip": "192.168.0.1", "seen_ts": 9999999999.0},
        }
        mon._rdns_mac_cache["192.168.0.109"] = ("AA:BB:CC:11:22:33", 9999999999.0)

        snap = mon.poll_once()
        by_ip = {d["ip_address"]: d for d in snap["devices"]}
        self.assertEqual(by_ip["192.168.2.1"]["packets"], 65)
        self.assertEqual(by_ip["192.168.0.109"]["mac_address"], "AA:BB:CC:11:22:33")
        self.assertIn("diagnostics", snap)
        self.assertFalse(snap["diagnostics"]["has_hotspot_ap"])

    def test_14_universal_dns_platforms_tcp53_and_noise_filter(self):
        # Expanded platform rules + noise filtering + arbitrary domain fallback
        self.assertEqual(classify_domain("chat.deepseek.com"), ("DeepSeek", "AI"))
        self.assertEqual(classify_domain("www.canva.com"), ("Canva", "Education"))
        self.assertEqual(classify_domain("meet.google.com"), ("Google Meet", "Education"))
        self.assertEqual(classify_domain("www.bbc.com"), ("bbc.com", "Web"))
        self.assertEqual(classify_domain("captive.apple.com"), ("Local Network", "Local"))
        self.assertEqual(classify_domain("connectivitycheck.gstatic.com"), ("Local Network", "Local"))

        # Multi-device dnsmasq log ingestion + TCP/53 DNS frame capture
        tmp_log = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        try:
            tmp_log.write(
                "Dec  8 15:10:01 pi dnsmasq[123]: query[HTTPS] chatgpt.com from 192.168.0.107\n"
                "Dec  8 15:10:02 pi dnsmasq[123]: query[A] www.youtube.com from 192.168.0.104\n"
                "Dec  8 15:10:03 pi dnsmasq[123]: query[AAAA] www.bbc.com from 192.168.0.104\n"
                "Dec  8 15:10:04 pi dnsmasq[123]: query[A] captive.apple.com from 192.168.0.107\n"
            )
            tmp_log.close()

            mon = NetworkDeviceMonitor(dns_log_path=tmp_log.name)
            mon._pi_interfaces = [{"iface": "wlan0", "ip": "192.168.0.108", "cidr": "192.168.0.0/24"}]
            mon._collect_arp_neighbors = lambda: ([
                {"ip": "192.168.0.107", "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"},
                {"ip": "192.168.0.104", "mac": "52:9F:50:16:77:C3", "iface": "wlan0"},
            ], "active")
            mon._collect_dhcp_leases = lambda: ({}, "unavailable")
            mon._collect_iw_stations = lambda: ({}, "unavailable")
            mon._collect_pihole_db = lambda: "unavailable"
            mon._collect_socket_peer_packets = lambda: {}

            # Inject a raw IPv4 TCP/53 DNS query for deepseek.com from 192.168.0.107
            dns_q = _build_dns_query("deepseek.com")
            tcp_dns_payload = struct.pack("!H", len(dns_q)) + dns_q
            tcp_hdr = struct.pack("!HHIIBBHHH", 55001, 53, 1, 0, 0x50, 0x18, 8192, 0, 0)
            total_len = 20 + len(tcp_hdr) + len(tcp_dns_payload)
            ip_hdr = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, total_len, 0, 0, 64, 6, 0,
                socket.inet_aton("192.168.0.107"),
                socket.inet_aton("192.168.0.108"),
            )
            eth_tcp53 = (
                bytes.fromhex("112233445566")
                + bytes.fromhex("76b3f667e4be")
                + struct.pack("!H", 0x0800)
                + ip_hdr
                + tcp_hdr
                + tcp_dns_payload
            )
            mon._handle_raw_frame(eth_tcp53)

            snap = mon.poll_once()
            by_ip = {d["ip_address"]: d for d in snap["devices"]}
            plats_107 = [p["platform"] for p in by_ip["192.168.0.107"]["visited_platforms"]]
            plats_104 = [p["platform"] for p in by_ip["192.168.0.104"]["visited_platforms"]]
            self.assertIn("ChatGPT", plats_107)
            self.assertIn("DeepSeek", plats_107)
            self.assertNotIn("Local Network", plats_107)
            self.assertIn("YouTube", plats_104)
            self.assertIn("bbc.com", plats_104)
            self.assertGreaterEqual(snap["diagnostics"]["dns_queries_seen"], 5)
            self.assertEqual(snap["diagnostics"]["dns_server_ip"], "192.168.0.108")
        finally:
            try:
                os.unlink(tmp_log.name)
            except Exception:
                pass

    def test_15_packet_dissector_layers_and_redaction(self):
        from packet_dissector import dissect_frame_details, summarize_frame

        # 1. HTTP GET with sensitive Authorization & Cookie headers -> must be redacted
        http_payload = (
            b"GET /api/telemetry/live HTTP/1.1\r\n"
            b"Host: 192.168.0.108:8000\r\n"
            b"Authorization: Bearer SuperSecretToken123\r\n"
            b"Cookie: session=secret_cookie\r\n\r\n"
        )
        tcp_hdr = struct.pack("!HHIIBBHHH", 51234, 8000, 100, 50, 0x50, 0x18, 64240, 0, 0)
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 20 + len(tcp_hdr) + len(http_payload), 0x1234, 0x4000, 64, 6, 0,
            socket.inet_aton("192.168.0.120"),
            socket.inet_aton("192.168.0.108"),
        )
        eth_http = bytes.fromhex("e4fac47218da") + bytes.fromhex("76b3f667e4be") + struct.pack("!H", 0x0800) + ip_hdr + tcp_hdr + http_payload

        summary = summarize_frame(eth_http, 1700000000.125, 42)
        self.assertIsNotNone(summary)
        self.assertEqual(summary["no"], 42)
        self.assertEqual(summary["protocol"], "HTTP")
        self.assertEqual(summary["src_ip"], "192.168.0.120")
        self.assertEqual(summary["dst_ip"], "192.168.0.108")
        self.assertIn("GET /api/telemetry/live HTTP/1.1", summary["info"])

        detail = dissect_frame_details(eth_http, summary)
        layer_names = [l["name"] for l in detail["layers"]]
        self.assertTrue(any("Frame 42:" in n for n in layer_names))
        self.assertTrue(any("Ethernet II" in n for n in layer_names))
        self.assertTrue(any("Internet Protocol Version 4" in n for n in layer_names))
        self.assertTrue(any("Transmission Control Protocol" in n for n in layer_names))
        self.assertTrue(any("Hypertext Transfer Protocol" in n for n in layer_names))
        http_layer = [l for l in detail["layers"] if "Hypertext Transfer Protocol" in l["name"]][0]
        hdr_map = {f["key"].lower(): f["value"] for f in http_layer["fields"]}
        self.assertEqual(hdr_map.get("authorization"), "[REDACTED]")
        self.assertEqual(hdr_map.get("cookie"), "[REDACTED]")
        self.assertTrue(len(detail["hex_dump"]) > 0)

        # 2. ARP Request frame
        arp_body = (
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
            + bytes.fromhex("76b3f667e4be") + socket.inet_aton("192.168.0.120")
            + bytes.fromhex("000000000000") + socket.inet_aton("192.168.0.1")
        )
        eth_arp = bytes.fromhex("ffffffffffff") + bytes.fromhex("76b3f667e4be") + struct.pack("!H", 0x0806) + arp_body
        arp_sum = summarize_frame(eth_arp, 1700000001.0, 43)
        self.assertEqual(arp_sum["protocol"], "ARP")
        self.assertIn("Who has 192.168.0.1? Tell 192.168.0.120", arp_sum["info"])

        # 3. TLS ClientHello with SNI
        tls_payload = _build_tls_client_hello("claude.ai")
        tcp_tls = struct.pack("!HHIIBBHHH", 52000, 443, 1, 1, 0x50, 0x18, 65535, 0, 0)
        ip_tls = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 20 + len(tcp_tls) + len(tls_payload), 1, 0, 64, 6, 0,
            socket.inet_aton("192.168.0.120"),
            socket.inet_aton("104.18.32.47"),
        )
        eth_tls = bytes.fromhex("e4fac47218da") + bytes.fromhex("76b3f667e4be") + struct.pack("!H", 0x0800) + ip_tls + tcp_tls + tls_payload
        tls_sum = summarize_frame(eth_tls, 1700000002.0, 44)
        self.assertEqual(tls_sum["protocol"], "TLS")
        self.assertIn("claude.ai", tls_sum["info"])

    def test_16_device_packet_isolation_and_authorization(self):
        mon = NetworkDeviceMonitor()
        mon._collect_arp_neighbors = lambda: ([
            {"ip": "192.168.0.120", "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"},
            {"ip": "192.168.0.176", "mac": "52:9F:50:16:77:C3", "iface": "wlan0"},
        ], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {}
        mon._sources["packet_inspector"] = "active"
        mon.poll_once()

        # Capture a DNS frame for Device A (192.168.0.120) and a DNS frame for Device B (192.168.0.176)
        frame_a = _build_eth_ipv4_udp_frame(
            bytes.fromhex("76b3f667e4be"),
            bytes.fromhex("112233445566"),
            "192.168.0.120",
            "8.8.8.8",
            54001,
            53,
            _build_dns_query("chatgpt.com"),
        )
        frame_b = _build_eth_ipv4_udp_frame(
            bytes.fromhex("529f501677c3"),
            bytes.fromhex("112233445566"),
            "192.168.0.176",
            "1.1.1.1",
            54002,
            53,
            _build_dns_query("youtube.com"),
        )
        mon._handle_raw_frame(frame_a)
        mon._handle_raw_frame(frame_b)

        # Device A only sees its own packets, never Device B's
        res_a = mon.get_device_packets("76:B3:F6:67:E4:BE")
        self.assertIsNotNone(res_a)
        self.assertEqual(len(res_a["packets"]), 1)
        self.assertEqual(res_a["packets"][0]["src_ip"], "192.168.0.120")
        self.assertEqual(res_a["packets"][0]["protocol"], "DNS")
        self.assertEqual(res_a["packets"][0]["direction"], "tx")
        self.assertIn("chatgpt.com", res_a["packets"][0]["info"])

        # Device B only sees its own packets
        res_b = mon.get_device_packets("52:9F:50:16:77:C3")
        self.assertIsNotNone(res_b)
        self.assertEqual(len(res_b["packets"]), 1)
        self.assertEqual(res_b["packets"][0]["src_ip"], "192.168.0.176")
        self.assertIn("youtube.com", res_b["packets"][0]["info"])

        # Unauthorized / unknown device returns None
        self.assertIsNone(mon.get_device_packets("DE:AD:BE:EF:00:00"))
        self.assertIsNone(mon.get_device_packet_detail("76:B3:F6:67:E4:BE", res_b["packets"][0]["no"]))

    def test_17_packet_monitor_rest_ws_and_ui_routes(self):
        # 1. Verify /network table headers replaced correctly
        res_net = self.client.get("/network")
        self.assertEqual(res_net.status_code, 200)
        self.assertIn("<th>Last Seen</th>", res_net.text)
        self.assertIn("<th>Actions</th>", res_net.text)
        self.assertNotIn("<th>Visited Platforms / Sources</th>", res_net.text)

        # 2. Verify dedicated /network/packets UI page serves cleanly
        res_pkt_page = self.client.get("/network/packets")
        self.assertEqual(res_pkt_page.status_code, 200)
        self.assertIn("pktTableBody", res_pkt_page.text)
        self.assertIn("btnTogglePause", res_pkt_page.text)

        # 3. Seed an authorized device & real captured frame on telemetry_engine.network_monitor
        nm = telemetry_engine.network_monitor
        with nm._lock:
            nm._snapshot["devices"] = [
                {
                    "id": "AA:BB:CC:DD:EE:01",
                    "name": "Test Laptop",
                    "ip_address": "192.168.0.201",
                    "ipv6_address": None,
                    "mac_address": "AA:BB:CC:DD:EE:01",
                    "interface": "wlan0",
                    "packets": 1,
                    "rx_packets": 0,
                    "tx_packets": 1,
                    "status": "online",
                    "last_seen": "2026-12-10 11:45:00",
                    "visited_platforms": [],
                }
            ]
            nm._sources["packet_inspector"] = "active"

        frame = _build_eth_ipv4_udp_frame(
            bytes.fromhex("aabbccddee01"),
            bytes.fromhex("e4fac47218da"),
            "192.168.0.201",
            "8.8.8.8",
            55111,
            53,
            _build_dns_query("github.com"),
        )
        nm._handle_raw_frame(frame)

        # 4. REST: authorized device returns packets, unknown device returns 404
        r_ok = self.client.get("/api/network/devices/AA:BB:CC:DD:EE:01/packets")
        self.assertEqual(r_ok.status_code, 200)
        body = r_ok.json()
        self.assertEqual(body["device"]["name"], "Test Laptop")
        self.assertTrue(len(body["packets"]) >= 1)
        pkt_no = body["packets"][-1]["no"]

        r_detail = self.client.get(f"/api/network/devices/AA:BB:CC:DD:EE:01/packets/{pkt_no}")
        self.assertEqual(r_detail.status_code, 200)
        detail = r_detail.json()
        self.assertTrue(len(detail["layers"]) >= 4)
        self.assertTrue(len(detail["hex_dump"]) >= 1)

        r_404 = self.client.get("/api/network/devices/99:99:99:99:99:99/packets")
        self.assertEqual(r_404.status_code, 404)

        # 5. WebSocket: snapshot + pause/resume control
        with self.client.websocket_connect("/ws/network/packets/AA:BB:CC:DD:EE:01") as ws:
            snap_msg = ws.receive_json()
            self.assertEqual(snap_msg["type"], "snapshot")
            self.assertTrue(len(snap_msg["packets"]) >= 1)
            ws.send_text("pause")
            st_pause = ws.receive_json()
            self.assertEqual(st_pause, {"type": "state", "paused": True})
            ws.send_text("resume")
            st_resume = ws.receive_json()
            self.assertEqual(st_resume, {"type": "state", "paused": False})

    def test_18_overlapping_protocol_classification_and_filtering(self):
        from packet_dissector import compute_protocol_counts, packet_matches_protocol, summarize_frame

        dev_mac = bytes.fromhex("76b3f667e4be")
        gw_mac = bytes.fromhex("e4fac47218da")
        dev_ip = "192.168.0.120"

        def _eth_ipv4_tcp(src_port: int, dst_port: int, payload: bytes, dst_ip: str = "93.184.216.34", flags: int = 0x18) -> bytes:
            tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 100, 1, 0x50, flags, 64240, 0, 0) + payload
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                socket.inet_aton(dev_ip), socket.inet_aton(dst_ip),
            )
            return gw_mac + dev_mac + struct.pack("!H", 0x0800) + ip + tcp

        def _eth_ipv4_raw(proto: int, payload: bytes, dst_ip: str = "8.8.8.8", dst_m: bytes = gw_mac) -> bytes:
            ip = struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + len(payload), 2, 0, 64, proto, 0,
                socket.inet_aton(dev_ip), socket.inet_aton(dst_ip),
            )
            return dst_m + dev_mac + struct.pack("!H", 0x0800) + ip + payload

        # Build representative frames for every protocol category
        f_tcp_syn = _eth_ipv4_tcp(50001, 443, b"", flags=0x02)
        f_http = _eth_ipv4_tcp(50002, 80, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        f_tls = _eth_ipv4_tcp(50003, 443, _build_tls_client_hello("openai.com"))
        dns_q = _build_dns_query("chatgpt.com")
        f_dns_tcp = _eth_ipv4_tcp(50004, 53, struct.pack("!H", len(dns_q)) + dns_q, dst_ip="8.8.8.8")
        f_ssh = _eth_ipv4_tcp(50005, 22, b"SSH-2.0-OpenSSH_9.0\r\n", dst_ip="192.168.0.10")
        f_udp_raw = _build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "192.168.0.255", 50010, 9999, b"hello")
        f_dns_udp = _build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "8.8.8.8", 50011, 53, dns_q)
        f_mdns = _build_eth_ipv4_udp_frame(dev_mac, bytes.fromhex("01005e0000fb"), dev_ip, "224.0.0.251", 5353, 5353, dns_q)
        f_dhcp = _build_eth_ipv4_udp_frame(dev_mac, bytes.fromhex("ffffffffffff"), dev_ip, "255.255.255.255", 68, 67, b"\x01" * 16)
        f_quic = _build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "142.250.1.1", 50012, 443, b"\xc0" * 20)
        arp_body = (
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
            + dev_mac + socket.inet_aton(dev_ip)
            + bytes.fromhex("000000000000") + socket.inet_aton("192.168.0.1")
        )
        f_arp = bytes.fromhex("ffffffffffff") + dev_mac + struct.pack("!H", 0x0806) + arp_body
        f_icmp4 = _eth_ipv4_raw(1, struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1))
        # IPv6 with Hop-by-Hop extension header (next_hdr=0 -> 58 ICMPv6)
        hbh_ext = struct.pack("!BB6s", 58, 0, b"\x00" * 6)
        icmp6_body = struct.pack("!BBH", 135, 0, 0) + (b"\x00" * 4)
        ip6_hdr = (
            struct.pack("!IHBB", 0x60000000, len(hbh_ext) + len(icmp6_body), 0, 64)
            + socket.inet_pton(socket.AF_INET6, "fe80::120")
            + socket.inet_pton(socket.AF_INET6, "ff02::1")
        )
        f_icmp6 = bytes.fromhex("333300000001") + dev_mac + struct.pack("!H", 0x86DD) + ip6_hdr + hbh_ext + icmp6_body
        f_igmp = _eth_ipv4_raw(2, b"\x16\x00\x00\x00\xe0\x00\x00\xfb", dst_ip="224.0.0.22", dst_m=bytes.fromhex("01005e000016"))

        mon = NetworkDeviceMonitor()
        mon._collect_arp_neighbors = lambda: ([{"ip": dev_ip, "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"}], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {}
        mon._sources["packet_inspector"] = "active"
        mon.poll_once()

        all_frames = [
            f_tcp_syn, f_http, f_tls, f_dns_tcp, f_ssh,
            f_udp_raw, f_dns_udp, f_mdns, f_dhcp, f_quic,
            f_arp, f_icmp4, f_icmp6, f_igmp,
        ]
        for fr in all_frames:
            mon._handle_raw_frame(fr)

        # Verify ALL returns all 14 packets and synchronized protocol_counts
        res_all = mon.get_device_packets("76:B3:F6:67:E4:BE")
        self.assertEqual(len(res_all["packets"]), 14)
        counts = res_all["protocol_counts"]
        self.assertEqual(counts["ALL"], 14)
        self.assertEqual(counts["TCP"], 5)   # TCP SYN, HTTP, TLS, DNS-over-TCP, SSH
        self.assertEqual(counts["HTTP"], 1)
        self.assertEqual(counts["TLS"], 2)   # TLS-over-TCP + QUIC (TLS 1.3 over UDP/443)
        self.assertEqual(counts["DNS"], 3)   # DNS-over-TCP, DNS-over-UDP, mDNS
        self.assertEqual(counts["UDP"], 5)   # raw UDP, DNS-UDP, mDNS, DHCP, QUIC
        self.assertEqual(counts["ARP"], 1)
        self.assertEqual(counts["ICMP"], 2)  # ICMPv4 + ICMPv6 (past Hop-by-Hop ext hdr)
        self.assertEqual(counts["OTHER"], 3) # SSH, DHCP, IGMP

        # Verify each individual backend protocol filter matches counts exactly
        for chip in ("TCP", "HTTP", "TLS", "DNS", "UDP", "ARP", "ICMP", "OTHER"):
            res_chip = mon.get_device_packets("76:B3:F6:67:E4:BE", protocol=chip)
            self.assertEqual(len(res_chip["packets"]), counts[chip], f"Mismatch for filter {chip}")
            for pkt in res_chip["packets"]:
                self.assertTrue(packet_matches_protocol(pkt, chip))

        # Verify direct summary fields on overlapping protocols
        s_dns_udp = summarize_frame(f_dns_udp, 1700000100.0, 1)
        self.assertEqual(s_dns_udp["protocol"], "DNS")
        self.assertEqual(s_dns_udp["transport_protocol"], "UDP")
        self.assertIn("UDP", s_dns_udp["protocols"])
        self.assertIn("DNS", s_dns_udp["protocols"])
        self.assertEqual(compute_protocol_counts([s_dns_udp])["UDP"], 1)

    def test_19_ring_buffer_not_evicted_by_public_ips_or_multicast(self):
        mon = NetworkDeviceMonitor()
        mon._collect_arp_neighbors = lambda: ([
            {"ip": "192.168.0.172", "mac": "EC:3A:56:B2:7C:F0", "iface": "wlan0"},
            {"ip": "192.168.0.120", "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"},
        ], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {}
        mon._sources["packet_inspector"] = "active"
        mon.poll_once()

        # Quiet LAN device sends 1 DNS packet
        quiet_frame = _build_eth_ipv4_udp_frame(
            bytes.fromhex("ec3a56b27cf0"),
            bytes.fromhex("e4fac47218da"),
            "192.168.0.172",
            "8.8.8.8",
            51234,
            53,
            _build_dns_query("example.com"),
        )
        mon._handle_raw_frame(quiet_frame)

        # Noisy device talks to 300 distinct public IPs + multicast MACs
        for i in range(300):
            pub_ip = f"104.18.{(i // 250) + 1}.{(i % 250) + 1}"
            mcast_mac = bytes([0x01, 0x00, 0x5E, 0x00, (i // 250) & 0x7F, i % 250])
            noisy_frame = _build_eth_ipv4_udp_frame(
                bytes.fromhex("76b3f667e4be"),
                mcast_mac,
                "192.168.0.120",
                pub_ip,
                40000 + i,
                443,
                b"\xc0" * 16,
            )
            mon._handle_raw_frame(noisy_frame)

        # Quiet LAN device's packet must still be preserved (not evicted by public IPs/multicast MACs)
        res_quiet = mon.get_device_packets("EC:3A:56:B2:7C:F0")
        self.assertEqual(len(res_quiet["packets"]), 1)
        self.assertEqual(res_quiet["protocol_counts"]["UDP"], 1)
        self.assertEqual(res_quiet["protocol_counts"]["DNS"], 1)

    def test_20_rest_and_ws_protocol_filter_and_counts(self):
        nm = telemetry_engine.network_monitor
        with nm._lock:
            nm._snapshot["devices"] = [
                {
                    "id": "AA:BB:CC:DD:EE:02",
                    "name": "Filter Test Phone",
                    "ip_address": "192.168.0.202",
                    "ipv6_address": None,
                    "mac_address": "AA:BB:CC:DD:EE:02",
                    "interface": "wlan0",
                    "packets": 1,
                    "rx_packets": 0,
                    "tx_packets": 1,
                    "status": "online",
                    "last_seen": "2026-12-10 12:15:00",
                    "visited_platforms": [],
                }
            ]
            nm._sources["packet_inspector"] = "active"
            nm._capture_error = None

        frame = _build_eth_ipv4_udp_frame(
            bytes.fromhex("aabbccddee02"),
            bytes.fromhex("e4fac47218da"),
            "192.168.0.202",
            "8.8.8.8",
            55122,
            53,
            _build_dns_query("openai.com"),
        )
        nm._handle_raw_frame(frame)

        # REST UDP filter must include DNS-over-UDP packet
        r_udp = self.client.get("/api/network/devices/AA:BB:CC:DD:EE:02/packets?protocol=UDP")
        self.assertEqual(r_udp.status_code, 200)
        body = r_udp.json()
        self.assertGreaterEqual(len(body["packets"]), 1)
        self.assertEqual(body["packets"][-1]["protocol"], "DNS")
        self.assertEqual(body["packets"][-1]["transport_protocol"], "UDP")
        self.assertIn("UDP", body["packets"][-1]["protocols"])
        self.assertGreaterEqual(body["protocol_counts"]["UDP"], 1)
        self.assertGreaterEqual(body["protocol_counts"]["DNS"], 1)
        self.assertIsNone(body["capture_error"])

        # WebSocket snapshot must include protocol_counts, network_mode, and capture_error
        with self.client.websocket_connect("/ws/network/packets/AA:BB:CC:DD:EE:02") as ws:
            snap = ws.receive_json()
            self.assertEqual(snap["type"], "snapshot")
            self.assertIn("protocol_counts", snap)
            self.assertGreaterEqual(snap["protocol_counts"]["UDP"], 1)
            self.assertIn("capture_error", snap)
            self.assertIn("network_mode", snap)
            self.assertIn("dashboard_filter_active", snap)

    def test_21_dashboard_self_traffic_excluded_from_ring_buffer(self):
        dev_mac = bytes.fromhex("76b3f667e4be")
        pi_mac = bytes.fromhex("2ccf67112233")
        dev_ip = "192.168.0.120"
        pi_ip = "192.168.0.182"

        mon = NetworkDeviceMonitor()
        mon._pi_ip = pi_ip
        mon._pi_interfaces = [{"iface": "wlan0", "ip": pi_ip, "cidr": "192.168.0.0/24"}]
        mon._collect_arp_neighbors = lambda: ([{"ip": dev_ip, "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"}], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {}
        mon._sources["packet_inspector"] = "active"
        mon.poll_once()

        def _tcp_frame(s_mac, d_mac, s_ip, d_ip, sport, dport, payload):
            tcp = struct.pack("!HHIIBBHHH", sport, dport, 100, 50, 0x50, 0x18, 505, 0, 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(s_ip), socket.inet_aton(d_ip))
            return d_mac + s_mac + struct.pack("!H", 0x0800) + ip + tcp

        # Simulate 50 dashboard WebSocket frames on Pi IP:8000 <-> device
        for i in range(50):
            mon._handle_raw_frame(_tcp_frame(pi_mac, dev_mac, pi_ip, dev_ip, 8000, 59416, b"\x81\x7e" + b"x" * 60))
            mon._handle_raw_frame(_tcp_frame(dev_mac, pi_mac, dev_ip, pi_ip, 59416, 8000, b""))

        # Inject 1 real ICMP ping + 1 real DNS UDP query
        icmp_body = struct.pack("!BBHHH", 8, 0, 0, 0x0042, 1)
        icmp_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_body), 2, 0, 64, 1, 0, socket.inet_aton(dev_ip), socket.inet_aton(pi_ip))
        mon._handle_raw_frame(pi_mac + dev_mac + struct.pack("!H", 0x0800) + icmp_ip + icmp_body)
        mon._handle_raw_frame(_build_eth_ipv4_udp_frame(dev_mac, pi_mac, dev_ip, pi_ip, 53111, 53, _build_dns_query("openai.com")))

        res = mon.get_device_packets("76:B3:F6:67:E4:BE")
        self.assertTrue(res["dashboard_filter_active"])
        # None of the 100 port-8000 self-capture frames should pollute the buffer
        self.assertEqual(len(res["packets"]), 2)
        self.assertEqual(res["protocol_counts"]["TCP"], 0)
        self.assertEqual(res["protocol_counts"]["HTTP"], 0)
        self.assertEqual(res["protocol_counts"]["ICMP"], 1)
        self.assertEqual(res["protocol_counts"]["UDP"], 1)
        self.assertEqual(res["protocol_counts"]["DNS"], 1)

    def test_22_per_protocol_retention_survives_tcp_flood(self):
        dev_mac = bytes.fromhex("76b3f667e4be")
        gw_mac = bytes.fromhex("e4fac47218da")
        dev_ip = "192.168.0.120"

        mon = NetworkDeviceMonitor()
        mon._max_packets_per_device = 100
        mon._max_packets_per_protocol = 50
        mon._collect_arp_neighbors = lambda: ([{"ip": dev_ip, "mac": "76:B3:F6:67:E4:BE", "iface": "wlan0"}], "active")
        mon._collect_dhcp_leases = lambda: ({}, "unavailable")
        mon._collect_iw_stations = lambda: ({}, "unavailable")
        mon._collect_pihole_db = lambda: "unavailable"
        mon._collect_socket_peer_packets = lambda: {}
        mon._sources["packet_inspector"] = "active"
        mon.poll_once()

        def _tcp_frame(sport, dport, payload, dst_ip="93.184.216.34"):
            tcp = struct.pack("!HHIIBBHHH", sport, dport, 10, 20, 0x50, 0x18, 2048, 0, 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(dev_ip), socket.inet_aton(dst_ip))
            return gw_mac + dev_mac + struct.pack("!H", 0x0800) + ip + tcp

        # Seed 1 packet each of TLS, QUIC, DNS, SSDP (UDP), ARP, and ICMP
        mon._handle_raw_frame(_tcp_frame(50100, 443, _build_tls_client_hello("github.com")))
        mon._handle_raw_frame(_build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "142.250.1.1", 50101, 443, b"\xc0" * 24))
        mon._handle_raw_frame(_build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "8.8.8.8", 50102, 53, _build_dns_query("github.com")))
        mon._handle_raw_frame(_build_eth_ipv4_udp_frame(dev_mac, bytes.fromhex("01005e7ffffa"), dev_ip, "239.255.255.250", 50103, 1900, b"M-SEARCH * HTTP/1.1\r\n"))
        arp_body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + dev_mac + socket.inet_aton(dev_ip) + bytes.fromhex("000000000000") + socket.inet_aton("192.168.0.1")
        mon._handle_raw_frame(bytes.fromhex("ffffffffffff") + dev_mac + struct.pack("!H", 0x0806) + arp_body)
        icmp_body = struct.pack("!BBHHH", 8, 0, 0, 0x2222, 7)
        icmp_ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp_body), 2, 0, 64, 1, 0, socket.inet_aton(dev_ip), socket.inet_aton("8.8.8.8"))
        mon._handle_raw_frame(gw_mac + dev_mac + struct.pack("!H", 0x0800) + icmp_ip + icmp_body)

        # Now flood 200 raw TCP packets (2x the main ring buffer size!)
        for i in range(200):
            mon._handle_raw_frame(_tcp_frame(41000 + i, 9000, b"data"))

        res_all = mon.get_device_packets("76:B3:F6:67:E4:BE", limit=500)
        counts = res_all["protocol_counts"]
        self.assertEqual(counts["TLS"], 2)   # TLS-TCP + QUIC-UDP
        self.assertEqual(counts["DNS"], 1)
        self.assertEqual(counts["UDP"], 3)   # QUIC + DNS + SSDP
        self.assertEqual(counts["ARP"], 1)
        self.assertEqual(counts["ICMP"], 1)

        # Verify each low-volume protocol packet is still queryable AND dissectable!
        for proto in ("TLS", "DNS", "UDP", "ARP", "ICMP"):
            res_p = mon.get_device_packets("76:B3:F6:67:E4:BE", protocol=proto)
            self.assertGreaterEqual(len(res_p["packets"]), 1, f"{proto} was evicted by TCP flood!")
            pkt_no = res_p["packets"][0]["no"]
            detail = mon.get_device_packet_detail("76:B3:F6:67:E4:BE", pkt_no)
            self.assertIsNotNone(detail, f"Detail missing for retained {proto} packet #{pkt_no}")

    def test_23_expanded_tls_udp_and_port_8000_dissection(self):
        from packet_dissector import dissect_frame_details, packet_matches_protocol, summarize_frame

        dev_mac = bytes.fromhex("76b3f667e4be")
        gw_mac = bytes.fromhex("e4fac47218da")
        dev_ip = "192.168.0.120"

        def _tcp_frame(sport, dport, payload):
            tcp = struct.pack("!HHIIBBHHH", sport, dport, 10, 20, 0x50, 0x18, 2048, 0, 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, socket.inet_aton(dev_ip), socket.inet_aton("1.2.3.4"))
            return gw_mac + dev_mac + struct.pack("!H", 0x0800) + ip + tcp

        # Binary WebSocket payload on port 8000 must NOT be misclassified as HTTP
        ws_frame = _tcp_frame(59416, 8000, b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58")
        s_ws = summarize_frame(ws_frame, 1700000200.0, 1)
        self.assertEqual(s_ws["protocol"], "TCP")
        self.assertFalse(packet_matches_protocol(s_ws, "HTTP"))

        # Expanded TLS port (993 IMAPS encrypted continuation) -> TLS
        imaps_frame = _tcp_frame(50200, 993, b"\xaa\xbb\xcc\xdd\xee\xff")
        s_imaps = summarize_frame(imaps_frame, 1700000201.0, 2)
        self.assertEqual(s_imaps["protocol"], "TLS")
        self.assertTrue(packet_matches_protocol(s_imaps, "TLS"))
        d_imaps = dissect_frame_details(imaps_frame, s_imaps)
        self.assertTrue(any("Transport Layer Security" in l["name"] for l in d_imaps["layers"]))

        # QUIC (UDP/443) matches BOTH UDP and TLS, with QUIC layer in details
        quic_frame = _build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "142.250.1.1", 50201, 443, b"\xc3" + b"\x00" * 20)
        s_quic = summarize_frame(quic_frame, 1700000202.0, 3)
        self.assertEqual(s_quic["protocol"], "QUIC")
        self.assertTrue(packet_matches_protocol(s_quic, "UDP"))
        self.assertTrue(packet_matches_protocol(s_quic, "TLS"))
        d_quic = dissect_frame_details(quic_frame, s_quic)
        self.assertTrue(any("QUIC" in l["name"] for l in d_quic["layers"]))

        # SSDP (1900), NBNS (137), LLMNR (5355), STUN (3478) all match UDP
        for port, expected_proto, payload in [
            (1900, "SSDP", b"M-SEARCH * HTTP/1.1\r\n"),
            (137, "NBNS", b"\x00" * 16),
            (5355, "LLMNR", _build_dns_query("printer.local")),
            (3478, "STUN", b"\x00\x01\x00\x08" + b"\x00" * 16),
        ]:
            fr = _build_eth_ipv4_udp_frame(dev_mac, gw_mac, dev_ip, "192.168.0.255", 50300, port, payload)
            s = summarize_frame(fr, 1700000203.0, 4)
            self.assertEqual(s["protocol"], expected_proto)
            self.assertTrue(packet_matches_protocol(s, "UDP"))


if __name__ == "__main__":
    unittest.main()
