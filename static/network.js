// network.js - Real-Time Dedicated Network Devices & Visited Platforms Controller
document.addEventListener("DOMContentLoaded", () => {
  const $ = (id) => document.getElementById(id);
  const text = (id, value) => {
    const el = $(id);
    if (el) el.textContent = value;
  };

  let ws = null;
  let pollTimer = null;
  let latestNetData = null;
  let latestWifi = null;
  let modeNoticeDismissed = false;
  let routerInputInitialized = false;
  const prevPackets = new Map();

  // --- Theme Management (shared with index.html) ---
  const applyTheme = (mode) => {
    const next = mode === "dark" ? "dark" : "light";
    if (next === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    localStorage.setItem("smartclass_theme", next);
  };

  applyTheme(localStorage.getItem("smartclass_theme") || "light");
  const themeBtn = $("themeToggleBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const isDark =
        document.documentElement.getAttribute("data-theme") === "dark";
      applyTheme(isDark ? "light" : "dark");
    });
  }

  // --- Connection Status ---
  const setConnState = (state, label) => {
    const badge = $("connBadge");
    if (badge) badge.dataset.state = state;
    text("connStatusText", label);
  };

  text("serverHost", window.location.host || "Raspberry Pi");

  // --- Platform Styling Helper ---
  const categoryClass = (category) => {
    const c = (category || "").toLowerCase();
    if (c === "ai") return "cat-ai";
    if (c === "social") return "cat-social";
    if (c === "video" || c === "media") return "cat-video";
    if (c === "messaging") return "cat-messaging";
    if (c === "search" || c === "cloud") return "cat-search";
    if (c === "dev" || c === "education") return "cat-dev";
    return "";
  };

  const updateSourceChip = (id, label, status) => {
    const el = $(id);
    if (!el) return;
    const isActive = status === "active" || status === "dns_log";
    el.className = `source-chip ${isActive ? "active" : ""}`;
    el.textContent =
      status === "dns_log"
        ? `${label}: DNS Log`
        : isActive
          ? `${label}: Live`
          : `${label}: Standby`;
  };

  const syncPlatformFilterOptions = (activePlatforms) => {
    const select = $("netPlatformFilter");
    if (!select || !Array.isArray(activePlatforms)) return;
    const existing = new Set(Array.from(select.options).map((o) => o.value));
    for (const p of activePlatforms) {
      if (p && !existing.has(p)) {
        const opt = document.createElement("option");
        opt.value = p;
        opt.textContent = p;
        select.appendChild(opt);
        existing.add(p);
      }
    }
  };

  const renderAll = () => {
    if (!latestNetData) return;

    const allDevices = Array.isArray(latestNetData.devices)
      ? latestNetData.devices
      : [];
    const activePlatforms = Array.isArray(latestNetData.active_platforms)
      ? latestNetData.active_platforms
      : [];
    const sources = latestNetData.sources || {};

    // KPI Cards
    text("kpiTotalDevices", String(latestNetData.total_devices ?? allDevices.length));
    text(
      "kpiOnlineDevices",
      `${latestNetData.online_devices ?? allDevices.length} online now`,
    );
    text(
      "kpiTotalPackets",
      Number(latestNetData.total_packets || 0).toLocaleString(),
    );
    text("kpiActivePlatforms", String(activePlatforms.length));
    text(
      "kpiPlatformNames",
      activePlatforms.length
        ? activePlatforms.slice(0, 4).join(", ") +
        (activePlatforms.length > 4 ? "…" : "")
        : "Listening for DNS / TLS SNI…",
    );

    if (latestWifi && latestWifi.metrics) {
      const m = latestWifi.metrics;
      text(
        "kpiWifiRate",
        m.connected && Number.isFinite(m.packet_rate)
          ? `${m.packet_rate} pkt/s`
          : "—",
      );
      text(
        "kpiWifiSignal",
        Number.isFinite(m.rssi)
          ? `Signal ${m.rssi} dBm · Retries ${Math.round((m.retry_rate || 0) * 100)}%`
          : m.connected && m.interface
            ? `Active: ${m.interface} · Retries ${Math.round((m.retry_rate || 0) * 100)}%`
            : "Signal —",
      );
    }

    if (latestNetData.timestamp) {
      text("lastUpdate", `Updated ${latestNetData.timestamp}`);
    }

    // Mode badge & contextual guidance notice
    const mode = latestNetData.mode || "router_client_lan";
    const modeLabel = latestNetData.mode_label || "Router Client · LAN Scan";
    const piIp = latestNetData.pi_ip || window.location.hostname || "Raspberry Pi";
    const modeBadge = $("piModeBadge");
    if (modeBadge) {
      modeBadge.textContent = modeLabel;
      modeBadge.className = `mode-badge mode-${mode}`;
    }
    const noticeEl = $("modeGuidanceBanner");
    const noticeText = $("modeGuidanceText");
    if (noticeEl && noticeText) {
      const bridgeHint = latestNetData.isolated_bridge_hint;
      const diag = latestNetData.diagnostics || {};
      const dnsIp = diag.dns_server_ip || piIp;
      const dnsQueriesSeen = Number(diag.dns_queries_seen || 0);
      const pktOrDnsLive =
        sources.packet_inspector === "active" ||
        sources.packet_inspector === "dns_log" ||
        sources.pihole_db === "active";
      if (bridgeHint && bridgeHint.message && !modeNoticeDismissed) {
        noticeText.textContent = bridgeHint.message;
        noticeEl.classList.remove("hidden");
      } else if (
        pktOrDnsLive &&
        dnsQueriesSeen === 0 &&
        !activePlatforms.length &&
        !modeNoticeDismissed
      ) {
        noticeText.textContent =
          `DNS & packet capture is live, waiting for router DNS queries — set your Router Primary DNS to ${dnsIp} ` +
          `(leave Secondary DNS blank) so all Wi-Fi devices report live Visited Platforms here.`;
        noticeEl.classList.remove("hidden");
      } else if (mode === "router_client_lan" && !activePlatforms.length && !modeNoticeDismissed) {
        noticeText.textContent =
          `Router Wi-Fi Client mode active — LAN devices are discovered automatically. ` +
          `To see live visited platforms (ChatGPT, Claude, YouTube, etc.) for all devices, ` +
          `run "sudo ./setup_pi_network.sh --mode dns" and set your router Primary DNS to ${dnsIp}.`;
        noticeEl.classList.remove("hidden");
      } else {
        noticeEl.classList.add("hidden");
      }
    }

    if (latestNetData.router_config) {
      renderRouterConfig(latestNetData.router_config);
    }
    renderSetupReadiness(latestNetData);

    // Source chips
    updateSourceChip("srcArp", "ARP", sources.arp);
    updateSourceChip("srcDhcp", "DHCP", sources.dhcp);
    updateSourceChip("srcIw", "Wi-Fi AP", sources.iw_stations);
    const inspState =
      sources.pihole_db === "active" ? "active" : sources.packet_inspector;
    updateSourceChip("srcInspector", "Packet / DNS", inspState);

    syncPlatformFilterOptions(activePlatforms);

    // Apply Search & Platform Filter
    const q = ($("netSearchInput")?.value || "").trim().toLowerCase();
    const platFilter = ($("netPlatformFilter")?.value || "").trim().toLowerCase();

    const filtered = allDevices.filter((dev) => {
      const visited = Array.isArray(dev.visited_platforms)
        ? dev.visited_platforms
        : [];
      const platNames = visited.map((v) => (v.platform || "").toLowerCase());
      if (platFilter && !platNames.includes(platFilter)) return false;
      if (q) {
        const hay = [
          dev.name || "",
          dev.ip_address || "",
          dev.mac_address || "",
          ...platNames,
          ...visited.map((v) => (v.domain || "").toLowerCase()),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    text(
      "filteredCountTag",
      filtered.length === 1 ? "1 device" : `${filtered.length} devices`,
    );

    const tbody = $("networkDevicesTableBody");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 6;
      td.className = "muted";
      td.textContent = allDevices.length
        ? "No devices match the current search or platform filter."
        : "No connected devices detected yet. Waiting for Raspberry Pi network scan…";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    for (const dev of filtered) {
      const tr = document.createElement("tr");

      // 1. Name / Identifier
      const tdName = document.createElement("td");
      const nameWrap = document.createElement("div");
      nameWrap.className = "device-name-row";
      const dot = document.createElement("span");
      dot.className = `device-dot ${dev.status === "online" ? "online" : ""}`;
      const strong = document.createElement("strong");
      strong.className = "device-name";
      strong.textContent = dev.name || dev.ip_address || "Unknown device";
      nameWrap.append(dot, strong);
      if (dev.interface) {
        const ifaceTag = document.createElement("span");
        ifaceTag.className = "iface-tag";
        ifaceTag.textContent = dev.interface;
        nameWrap.appendChild(ifaceTag);
      }
      const renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "device-rename-btn";
      renameBtn.title = "Rename device";
      renameBtn.setAttribute("aria-label", `Rename ${dev.name || dev.ip_address}`);
      renameBtn.textContent = "Rename";
      renameBtn.addEventListener("click", () => promptRenameDevice(dev));
      nameWrap.appendChild(renameBtn);
      tdName.appendChild(nameWrap);

      // 2. IP Address
      const tdIp = document.createElement("td");
      tdIp.className = "mono-cell";
      tdIp.textContent = dev.ip_address || "—";

      // 3. MAC Address
      const tdMac = document.createElement("td");
      tdMac.className = "mono-cell";
      tdMac.textContent = dev.mac_address || "—";
      if (dev.mac_address === "Routed (NAT)") {
        tdMac.title =
          "Device is behind a Layer-3 NAT boundary. Enable Pi Classroom Hotspot (--mode hotspot) on wlan0 to see real Layer-2 MAC addresses.";
      }

      // 4. Packets
      const tdPkts = document.createElement("td");
      tdPkts.className = "packets-cell";
      const pkts = Number(dev.packets || 0);
      const prev = prevPackets.get(dev.id);
      const mainPkt = document.createElement("span");
      mainPkt.textContent = `${pkts.toLocaleString()} pkts`;
      if (prev !== undefined && pkts > prev) {
        mainPkt.classList.add("packet-flash");
      }
      prevPackets.set(dev.id, pkts);
      tdPkts.appendChild(mainPkt);

      if (Number(dev.rx_packets || 0) > 0 || Number(dev.tx_packets || 0) > 0) {
        const sub = document.createElement("span");
        sub.className = "packets-sub";
        sub.textContent = `↓ ${Number(dev.rx_packets || 0).toLocaleString()} · ↑ ${Number(dev.tx_packets || 0).toLocaleString()}`;
        tdPkts.appendChild(sub);
      }

      // 5. Visited Platforms / Sources
      const tdPlats = document.createElement("td");
      const visited = Array.isArray(dev.visited_platforms)
        ? dev.visited_platforms
        : [];
      const captureLive =
        sources.packet_inspector === "active" ||
        sources.packet_inspector === "dns_log" ||
        sources.pihole_db === "active" ||
        sources.iw_stations === "active";
      if (!visited.length) {
        const empty = document.createElement("span");
        empty.className = "platforms-empty";
        if (captureLive) {
          empty.textContent = "Listening for traffic…";
          empty.title = "DNS & TLS SNI capture is live; visited platforms will appear as soon as this device opens a site.";
        } else {
          empty.textContent = "Standby — enable Pi Hotspot";
          empty.title =
            "Packet / DNS capture is currently in standby. Run sudo ./setup_pi_network.sh --mode hotspot --uplink eth0 --country NP on the Raspberry Pi.";
        }
        tdPlats.appendChild(empty);
      } else {
        const wrap = document.createElement("div");
        wrap.className = "platform-pills";
        for (const p of visited) {
          const pill = document.createElement("span");
          pill.className = `platform-pill ${categoryClass(p.category)}`;
          pill.title = `${p.domain || p.platform} · ${p.hits || 1} hits · last seen ${p.last_seen || "now"}`;
          const lbl = document.createElement("span");
          lbl.textContent = p.platform;
          const hits = document.createElement("span");
          hits.className = "plat-hits";
          hits.textContent = `×${p.hits || 1}`;
          pill.append(lbl, hits);
          wrap.appendChild(pill);
        }
        tdPlats.appendChild(wrap);
      }

      // 6. Last Seen
      const tdSeen = document.createElement("td");
      tdSeen.className = "muted mono-cell";
      const seenStr = String(dev.last_seen || "—");
      tdSeen.textContent = seenStr.includes(" ")
        ? seenStr.split(" ")[1]
        : seenStr;

      tr.append(tdName, tdIp, tdMac, tdPkts, tdPlats, tdSeen);
      tbody.appendChild(tr);
    }
  };

  const promptRenameDevice = async (dev) => {
    const current = dev.name || dev.ip_address || "";
    const next = window.prompt(`Rename device (${dev.ip_address || dev.mac_address}):`, current);
    if (next === null) return;
    const trimmed = next.trim();
    if (!trimmed || trimmed === current) return;
    const deviceId =
      dev.mac_address && dev.mac_address !== "Routed (NAT)" && dev.mac_address !== "—"
        ? dev.mac_address
        : dev.ip_address;
    try {
      const res = await fetch("/api/network/devices/label", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ device_id: deviceId, label: trimmed }),
      });
      if (res.ok) {
        setRouterStatus(`Renamed ${deviceId} to "${trimmed}".`);
        fetchSnapshot();
      } else {
        const err = await res.json().catch(() => ({}));
        setRouterStatus(err.detail || "Could not rename device.", true);
      }
    } catch {
      setRouterStatus("Failed to save device name.", true);
    }
  };

  const renderSetupReadiness = (netData) => {
    const bar = $("setupReadinessBar");
    if (!bar || !netData) return;
    const sources = netData.sources || {};
    const diag = netData.diagnostics || {};
    const cfg = netData.router_config || {};
    const ifaces = Array.isArray(cfg.pi_interfaces) ? cfg.pi_interfaces : [];
    const hasWifi = Boolean(diag.has_wifi_iface) || ifaces.some((i) => /^(wl|wlan)/i.test(i.iface || ""));
    const hotspotLive = Boolean(diag.has_hotspot_ap) || sources.iw_stations === "active" || sources.dhcp === "active";
    const pktLive = Boolean(diag.has_cap_net_raw) || sources.packet_inspector === "active" || sources.packet_inspector === "dns_log" || sources.pihole_db === "active";
    const platLive = (Array.isArray(netData.active_platforms) && netData.active_platforms.length > 0) || Boolean(diag.has_dns_logger) || sources.packet_inspector === "dns_log" || sources.pihole_db === "active" || sources.iw_stations === "active";

    const items = [];
    if (!hotspotLive && (!hasWifi || !platLive)) {
      items.push({
        label: "Pi Classroom Hotspot (Recommended)",
        hint: "Enables Real MACs, Live Packets & Visited Platforms in one command",
        cmd: "sudo ./setup_pi_network.sh --mode hotspot --uplink eth0 --country NP",
      });
    }
    if (!pktLive) {
      items.push({
        label: "Live Packet Counter",
        hint: "Grant CAP_NET_RAW to Python & arp-scan on Pi",
        cmd: "sudo ./setup_pi_network.sh --mode cap",
      });
    }
    if (!platLive && hotspotLive) {
      items.push({
        label: "Visited Platforms",
        hint: "Enable DNS query logger on Pi",
        cmd: "sudo ./setup_pi_network.sh --mode dns",
      });
    }

    if (!items.length) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }

    bar.classList.remove("hidden");
    bar.innerHTML = "";
    for (const item of items) {
      const chip = document.createElement("div");
      chip.className = "readiness-item";
      const meta = document.createElement("div");
      meta.className = "readiness-meta";
      const title = document.createElement("strong");
      title.textContent = item.label;
      const sub = document.createElement("span");
      sub.textContent = item.hint;
      meta.append(title, sub);

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "readiness-copy-btn";
      copyBtn.textContent = "Copy Pi Command";
      copyBtn.title = item.cmd;
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(item.cmd);
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = "Copy Pi Command"; }, 1800);
        } catch {
          window.prompt("Run this command on your Raspberry Pi:", item.cmd);
        }
      });

      chip.append(meta, copyBtn);
      bar.appendChild(chip);
    }
  };

  // --- Dynamic Router IP Config UI ---
  const setRouterStatus = (msg, isError = false) => {
    const el = $("routerConfigStatus");
    if (!el) return;
    el.textContent = msg || "";
    el.className = `router-status-msg ${isError ? "error" : ""}`;
  };

  const renderRouterConfig = (cfg) => {
    if (!cfg) return;
    const input = $("routerIpInput");
    if (input && (!routerInputInitialized || document.activeElement !== input)) {
      if (!routerInputInitialized || input.value !== (cfg.router_ip || "")) {
        input.value = cfg.router_ip || "";
        routerInputInitialized = true;
      }
    }
    const subnetTag = $("routerSubnetTag");
    if (subnetTag) {
      if (cfg.scanning) {
        subnetTag.textContent = cfg.effective_subnet
          ? `Scanning ${cfg.effective_subnet}…`
          : "Scanning…";
      } else if (cfg.router_ip && cfg.subnet_cidr) {
        subnetTag.textContent = `Target: ${cfg.subnet_cidr}`;
      } else if (cfg.effective_subnet) {
        subnetTag.textContent = `Auto: ${cfg.effective_subnet}`;
      } else {
        subnetTag.textContent = "Auto-detect";
      }
    }

    const ifacesWrap = $("piInterfacesList");
    if (ifacesWrap) {
      ifacesWrap.innerHTML = "";
      const ifaces = Array.isArray(cfg.pi_interfaces) ? cfg.pi_interfaces : [];
      if (!ifaces.length) {
        const pill = document.createElement("span");
        pill.className = "iface-pill";
        pill.textContent = "Detecting Pi interfaces…";
        ifacesWrap.appendChild(pill);
      } else {
        for (const item of ifaces) {
          const pill = document.createElement("span");
          pill.className = "iface-pill active";
          pill.textContent = `${item.iface || "lan"} · ${item.ip}`;
          ifacesWrap.appendChild(pill);
        }
      }
      if (cfg.effective_router_ip) {
        const gwPill = document.createElement("span");
        gwPill.className = "iface-pill";
        gwPill.textContent = `Router · ${cfg.effective_router_ip}`;
        ifacesWrap.appendChild(gwPill);
      }
    }
  };

  const fetchRouterConfig = async () => {
    try {
      const res = await fetch("/api/network/config", { cache: "no-store" });
      if (res.ok) renderRouterConfig(await res.json());
    } catch { }
  };

  const saveRouterConfig = async (routerIp) => {
    const btn = $("btnSaveRouterIp");
    if (btn) btn.disabled = true;
    setRouterStatus(routerIp ? `Saving ${routerIp} & scanning subnet…` : "Switching to auto-detect & scanning…");
    try {
      const res = await fetch("/api/network/config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ router_ip: routerIp, auto_detect: true }),
      });
      const data = await res.json();
      if (!res.ok) {
        setRouterStatus(data.detail || "Invalid Router IP address.", true);
        return;
      }
      routerInputInitialized = false;
      renderRouterConfig(data);
      setRouterStatus(
        data.router_ip
          ? `Assigned Router ${data.router_ip} (${data.subnet_cidr}) — scanning for devices…`
          : "Auto-detect enabled — scanning active Pi interfaces…",
      );
      setTimeout(fetchSnapshot, 2200);
      setTimeout(fetchSnapshot, 5500);
    } catch {
      setRouterStatus("Could not reach Raspberry Pi server.", true);
    } finally {
      if (btn) btn.disabled = false;
    }
  };

  const routerForm = $("routerConfigForm");
  if (routerForm) {
    routerForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const val = ($("routerIpInput")?.value || "").trim();
      saveRouterConfig(val);
    });
  }
  const btnAutoRouter = $("btnAutoRouterIp");
  if (btnAutoRouter) {
    btnAutoRouter.addEventListener("click", () => saveRouterConfig(""));
  }
  const btnRescan = $("btnRescanNetwork");
  if (btnRescan) {
    btnRescan.addEventListener("click", async () => {
      setRouterStatus("Triggering live network scan…");
      try {
        const res = await fetch("/api/network/scan", { method: "POST" });
        if (res.ok) {
          const data = await res.json();
          if (data.config) renderRouterConfig(data.config);
          setRouterStatus("Scan running — discovered devices will appear shortly.");
          setTimeout(fetchSnapshot, 2200);
          setTimeout(fetchSnapshot, 5500);
        }
      } catch {
        setRouterStatus("Rescan request failed.", true);
      }
    });
  }

  // Filter Event Listeners
  const searchInput = $("netSearchInput");
  if (searchInput) searchInput.addEventListener("input", renderAll);
  const platSelect = $("netPlatformFilter");
  if (platSelect) platSelect.addEventListener("change", renderAll);
  const dismissBtn = $("btnDismissModeNotice");
  if (dismissBtn) {
    dismissBtn.addEventListener("click", () => {
      modeNoticeDismissed = true;
      const noticeEl = $("modeGuidanceBanner");
      if (noticeEl) noticeEl.classList.add("hidden");
    });
  }

  // --- REST Fetch & Fallback Polling ---
  const fetchSnapshot = async () => {
    try {
      const res = await fetch("/api/network/devices", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      latestNetData = data;
      if (data.wifi_anomaly) latestWifi = data.wifi_anomaly;
      renderAll();
    } catch { }
  };

  const startFallbackPoll = () => {
    if (pollTimer) return;
    pollTimer = setInterval(fetchSnapshot, 3000);
  };

  const stopFallbackPoll = () => {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  };

  // --- WebSocket Real-Time Stream (/ws/telemetry) ---
  const connectWs = () => {
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    setConnState("connecting", "Connecting");
    try {
      ws = new WebSocket(`${proto}://${window.location.host}/ws/telemetry`);
    } catch {
      setConnState("offline", "Polling");
      startFallbackPoll();
      return;
    }

    ws.onopen = () => {
      setConnState("live", "Live");
      stopFallbackPoll();
    };

    ws.onmessage = (event) => {
      try {
        const frame = JSON.parse(event.data);
        if (frame.wifi_anomaly) latestWifi = frame.wifi_anomaly;
        if (frame.network_devices) {
          latestNetData = frame.network_devices;
          renderAll();
        }
      } catch { }
    };

    ws.onclose = () => {
      setConnState("offline", "Reconnecting");
      startFallbackPoll();
      setTimeout(connectWs, 2500);
    };

    ws.onerror = () => {
      try {
        ws.close();
      } catch { }
    };
  };

  fetchRouterConfig();
  fetchSnapshot();
  connectWs();
});
