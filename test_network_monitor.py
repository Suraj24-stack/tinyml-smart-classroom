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


if __name__ == "__main__":
    unittest.main()
