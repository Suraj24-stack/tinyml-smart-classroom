import math
import os
import re
import shutil
import subprocess
import time

IFACE = os.environ.get("SMARTCLASS_WIFI_IFACE", "wlan0")


def _find_cmd(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        candidate = os.path.join(prefix, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


def _run(cmd):
    try:
        resolved = [_find_cmd(cmd[0])] + cmd[1:] if cmd else cmd
        return subprocess.run(resolved, capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return ""


def _read_int_file(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return int(f.read().strip())
    except Exception:
        return None


def _is_iface_up(iface: str, sys_net_root: str = "/sys/class/net") -> bool:
    oper_path = os.path.join(sys_net_root, iface, "operstate")
    carrier_path = os.path.join(sys_net_root, iface, "carrier")
    try:
        with open(oper_path, "r", encoding="utf-8", errors="ignore") as f:
            if f.read().strip().lower() == "up":
                return True
    except Exception:
        pass
    carrier = _read_int_file(carrier_path)
    return carrier == 1


def _detect_interfaces(preferred_wifi: str = IFACE, sys_net_root: str = "/sys/class/net"):
    """Detect active wireless and wired interfaces on Linux/Raspberry Pi."""
    wifi_iface = preferred_wifi
    wired_ifaces = []
    if os.path.isdir(sys_net_root):
        try:
            names = sorted(os.listdir(sys_net_root))
        except Exception:
            names = []
        wifi_candidates = [
            n for n in names
            if os.path.isdir(os.path.join(sys_net_root, n, "wireless"))
        ]
        if preferred_wifi not in wifi_candidates and wifi_candidates:
            wifi_iface = wifi_candidates[0]
        for n in names:
            if n == "lo" or n in wifi_candidates or n.startswith(("docker", "veth", "br-", "virbr")):
                continue
            if n.startswith(("eth", "enp", "end", "eno", "usb")):
                wired_ifaces.append(n)
    return wifi_iface, wired_ifaces


def parse_proc_net_wireless(content: str, iface: str = IFACE):
    """Parse /proc/net/wireless for RSSI (dBm) when `iw` is unavailable or restricted."""
    if not content:
        return None
    for line in content.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        if name.strip() != iface:
            continue
        parts = rest.split()
        if len(parts) >= 3:
            try:
                level = float(parts[2].rstrip("."))
                # Kernel reports either dBm (negative) or 0..255 (dBm = level - 256)
                if level > 0:
                    level -= 256.0
                if -120 <= level <= -10:
                    return int(round(level))
            except Exception:
                pass
    return None


def _read_sysfs_counters(iface: str, sys_net_root: str = "/sys/class/net"):
    stats_dir = os.path.join(sys_net_root, iface, "statistics")
    rx = _read_int_file(os.path.join(stats_dir, "rx_packets"))
    tx = _read_int_file(os.path.join(stats_dir, "tx_packets"))
    tx_err = _read_int_file(os.path.join(stats_dir, "tx_errors"))
    if rx is None and tx is None:
        return None
    return {
        "rx": rx or 0,
        "tx": tx or 0,
        "retries": tx_err or 0,
        "failed": tx_err or 0,
    }


def raw_stats(iface: str = None, sys_net_root: str = "/sys/class/net", proc_wireless_path: str = "/proc/net/wireless"):
    wifi_iface, wired_ifaces = _detect_interfaces(iface or IFACE, sys_net_root=sys_net_root)

    # 1. Primary: `iw dev <wlan> station dump`
    s = _run(["iw", "dev", wifi_iface, "station", "dump"])
    g = lambda k: int(m.group(1)) if (m := re.search(k + r":\s*(-?\d+)", s)) else None

    rssi = g("signal")
    tx = g("tx packets")
    rx = g("rx packets")
    retries = g("tx retries")
    failed = g("tx failed")
    wifi_connected = bool(s.strip())

    # 2. Fallback: `iw dev <wlan> link` (works reliably in client mode even if station dump is sparse)
    if not wifi_connected or rssi is None or tx is None:
        link_out = _run(["iw", "dev", wifi_iface, "link"])
        if link_out and "Connected to" in link_out:
            wifi_connected = True
            if rssi is None:
                m_sig = re.search(r"signal:\s*(-?\d+)", link_out)
                if m_sig:
                    rssi = int(m_sig.group(1))
            if rx is None:
                m_rx = re.search(r"RX:\s*\d+\s*bytes\s*\((\d+)\s*packets\)", link_out)
                if m_rx:
                    rx = int(m_rx.group(1))
            if tx is None:
                m_tx = re.search(r"TX:\s*\d+\s*bytes\s*\((\d+)\s*packets\)", link_out)
                if m_tx:
                    tx = int(m_tx.group(1))

    # 3. Fallback: /proc/net/wireless (non-root readable RSSI)
    if rssi is None and os.path.isfile(proc_wireless_path):
        try:
            with open(proc_wireless_path, "r", encoding="utf-8", errors="ignore") as f:
                rssi = parse_proc_net_wireless(f.read(), wifi_iface)
            if rssi is not None:
                wifi_connected = True
        except Exception:
            pass

    # 4. Survey channel utilization
    survey = _run(["iw", "dev", wifi_iface, "survey", "dump"])
    util = None
    for block in survey.split("Survey data"):
        if "[in use]" in block:
            a = re.search(r"channel active time:\s*(\d+)", block)
            b = re.search(r"channel busy time:\s*(\d+)", block)
            if a and b and int(a.group(1)) > 0:
                util = int(b.group(1)) / int(a.group(1))

    # 5. Sysfs packet counters for active Wi-Fi and/or Ethernet interfaces (always readable non-root)
    wifi_up = wifi_connected or _is_iface_up(wifi_iface, sys_net_root=sys_net_root)
    active_wired = [w for w in wired_ifaces if _is_iface_up(w, sys_net_root=sys_net_root)]
    active_ifaces = ([wifi_iface] if wifi_up else []) + active_wired

    if tx is None or rx is None:
        total_rx = 0
        total_tx = 0
        total_ret = 0
        found_sysfs = False
        for dev in active_ifaces:
            c = _read_sysfs_counters(dev, sys_net_root=sys_net_root)
            if c is not None:
                found_sysfs = True
                total_rx += c["rx"]
                total_tx += c["tx"]
                total_ret += c["retries"]
        if found_sysfs:
            rx = total_rx
            tx = total_tx
            if retries is None:
                retries = total_ret
            if failed is None:
                failed = total_ret

    connected = bool(wifi_up or active_wired)
    iface_label = " + ".join(active_ifaces) if active_ifaces else wifi_iface

    return {
        "rssi": rssi,
        "tx": tx,
        "rx": rx,
        "retries": retries if retries is not None else 0,
        "failed": failed if failed is not None else 0,
        "util": util,
        "connected": connected,
        "interface": iface_label,
    }


class WifiMonitor:
    """Baseline z-score anomaly detector: learns NORMAL during the first N samples."""
    def __init__(self, baseline_n=30):
        self.prev, self.prev_t = None, None
        self.base, self.n = [], baseline_n
        self.mean = self.std = None
        self.version = "zscore-1.0"

    def features(self):
        r, t = raw_stats(), time.time()
        feat = {
            "packet_rate": 0.0 if r["connected"] else None,
            "retry_rate": 0.0 if r["connected"] else None,
            "rssi": r["rssi"],
            "mgmt_rate": None,
            "channel_utilization": r["util"],
            "connected": r["connected"],
            "interface": r.get("interface", IFACE),
        }
        if self.prev and r["tx"] is not None and self.prev["tx"] is not None:
            dt = t - self.prev_t
            dtx = max(0, r["tx"] - self.prev["tx"])
            drx = max(0, (r["rx"] or 0) - (self.prev["rx"] or 0))
            dret = max(0, (r["retries"] or 0) - (self.prev["retries"] or 0))
            feat["packet_rate"] = (dtx + drx) / dt if dt > 0 else 0.0
            feat["retry_rate"] = (dret / dtx) if dtx > 0 else 0.0
        self.prev, self.prev_t = r, t
        return feat

    def classify(self, f):
        if not f["connected"]:
            return "SUSPICIOUS_ACTIVITY", 1.0         # unexpected disconnect / deauth
        vec = [f["rssi"] or -90, f["retry_rate"] or 0, f["channel_utilization"] or 0]
        if len(self.base) < self.n:
            self.base.append(vec)
            return "LEARNING", 0.0
        if self.mean is None:
            cols = list(zip(*self.base))
            self.mean = [sum(c) / len(c) for c in cols]
            self.std = [
                max(1e-3, math.sqrt(sum((x - m) ** 2 for x in c) / len(c)))
                for c, m in zip(cols, self.mean)
            ]
        z = [abs(v - m) / s for v, m, s in zip(vec, self.mean, self.std)]
        score = max(z)
        if score > 4 and (vec[1] > self.mean[1] or vec[2] > self.mean[2]):
            return "INTERFERENCE", min(1.0, score / 8)
        return "NORMAL", max(0.0, 1 - score / 4)
