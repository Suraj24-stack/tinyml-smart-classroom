// packets.js - Wireshark-Inspired Real-Time Device Packet Monitor Controller
document.addEventListener("DOMContentLoaded", () => {
  const $ = (id) => document.getElementById(id);
  const text = (id, value) => {
    const el = $(id);
    if (el) el.textContent = value;
  };

  const MAX_UI_PACKETS = 500;
  const KNOWN_PROTOS = new Set(["TCP", "HTTP", "TLS", "DNS", "UDP", "ARP", "ICMP"]);

  const params = new URLSearchParams(window.location.search);
  const deviceId = (params.get("device") || "").trim();

  let ws = null;
  let pollTimer = null;
  let reconnectTimer = null;
  let paused = false;
  let autoScroll = true;
  let relativeTime = false;
  let activeProto = "";
  let selectedPacketNo = null;
  let captureStatus = "initializing";
  let currentDevice = null;
  let firstTimestamp = null;
  let lastSeenSeq = 0;

  // Ordered array of unique captured packets for this device
  let allPackets = [];
  const packetMap = new Map(); // no -> packet summary
  const detailCache = new Map(); // no -> full dissected detail

  // --- Theme Management (shared with index.html & network.html) ---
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
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      applyTheme(isDark ? "light" : "dark");
    });
  }

  const setConnState = (state, label) => {
    const badge = $("connBadge");
    if (badge) badge.dataset.state = state;
    text("connStatusText", label);
  };

  const showNotice = (msg) => {
    const banner = $("pktNoticeBanner");
    const txt = $("pktNoticeText");
    if (!banner || !txt) return;
    if (!msg) {
      banner.classList.add("hidden");
      txt.textContent = "";
      return;
    }
    txt.textContent = msg;
    banner.classList.remove("hidden");
  };

  if (!deviceId) {
    setConnState("offline", "No device");
    text("devTitle", "No device selected");
    showNotice("No device identifier was provided. Return to the Connected Network Devices table and click View All on a device.");
    const tbody = $("pktTableBody");
    if (tbody) {
      tbody.innerHTML = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "pkt-empty-cell";
      td.textContent = "Select an authorized device from /network to inspect its live traffic.";
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    return;
  }

  // --- Device Header Rendering ---
  const renderDeviceHeader = (dev) => {
    if (!dev) return;
    currentDevice = dev;
    const devName = dev.name || dev.ip_address || dev.id || deviceId;
    document.title = `${devName} · Live Packet Monitor`;
    text("devTitle", devName);
    text("devIp", dev.ip_address || "—");
    text("devMac", dev.mac_address || "—");
    const seen = String(dev.last_seen || "—");
    text("devLastSeen", seen.includes(" ") ? seen.split(" ")[1] : seen);
    text(
      "cntRxTx",
      `↓ ${Number(dev.rx_packets || 0).toLocaleString()} · ↑ ${Number(dev.tx_packets || 0).toLocaleString()}`,
    );

    const dot = $("devStatusDot");
    if (dot) dot.className = `device-dot ${dev.status === "online" ? "online" : ""}`;

    const ifaceEl = $("devIfaceBadge");
    if (ifaceEl) {
      if (dev.interface) {
        ifaceEl.textContent = dev.interface;
        ifaceEl.classList.remove("hidden");
      } else {
        ifaceEl.classList.add("hidden");
      }
    }

    text("statusDevice", `Device: ${devName} (${dev.ip_address || dev.mac_address || deviceId})`);
  };

  const updateCapturePill = () => {
    const pill = $("captureStatePill");
    const label = $("captureStateText");
    if (!pill || !label) return;
    if (paused) {
      pill.className = "pkt-capture-pill paused";
      label.textContent = "Paused";
    } else if (captureStatus === "active") {
      pill.className = "pkt-capture-pill capturing";
      label.textContent = "Live Capture";
    } else if (captureStatus === "fallback" || captureStatus === "unavailable") {
      pill.className = "pkt-capture-pill standby";
      label.textContent = "Capture Standby";
    } else {
      pill.className = "pkt-capture-pill";
      label.textContent = "Connecting…";
    }
  };

  const updateCaptureGuidance = () => {
    if (captureStatus === "active") {
      showNotice("");
    } else if (captureStatus === "fallback" || captureStatus === "unavailable") {
      showNotice(
        'Raw packet capture (AF_PACKET) is currently in standby — only real captured packets are shown (no mock data). ' +
        'Grant raw capture permission on your Raspberry Pi with "sudo ./setup_pi_network.sh --mode cap" and restart the server.',
      );
    }
    updateCapturePill();
  };

  // --- Protocol Color Mapping (Wireshark-Inspired) ---
  const protocolRowClass = (pkt) => {
    const flags = Array.isArray(pkt.flags) ? pkt.flags : [];
    if (flags.includes("RST") || flags.includes("ERR")) return "proto-err";
    const p = (pkt.protocol || "").toUpperCase();
    if (p === "HTTP") return "proto-http";
    if (p === "TCP" || p === "SSH") return "proto-tcp";
    if (p === "DNS" || p === "MDNS") return "proto-dns";
    if (p === "TLS" || p === "HTTPS") return "proto-tls";
    if (p === "UDP" || p === "QUIC" || p === "DHCP" || p === "NTP") return "proto-udp";
    if (p === "ARP") return "proto-arp";
    if (p === "ICMP" || p === "ICMPV6") return "proto-icmp";
    return "proto-other";
  };

  // --- Display Filter Engine ---
  const matchesDisplayFilter = (pkt, expr, protoFilter, dirFilter) => {
    const pUpper = (pkt.protocol || "").toUpperCase();
    if (protoFilter) {
      if (protoFilter === "OTHER") {
        if (KNOWN_PROTOS.has(pUpper) || pUpper === "MDNS" || pUpper === "ICMPV6") return false;
      } else if (protoFilter === "DNS") {
        if (pUpper !== "DNS" && pUpper !== "MDNS") return false;
      } else if (protoFilter === "ICMP") {
        if (pUpper !== "ICMP" && pUpper !== "ICMPV6") return false;
      } else if (pUpper !== protoFilter) {
        return false;
      }
    }

    if (dirFilter && pkt.direction !== dirFilter) return false;

    if (!expr) return true;
    const tokens = expr.toLowerCase().split(/\s+/).filter(Boolean);
    for (const tok of tokens) {
      if (tok.startsWith("ip.src==") || tok.startsWith("src==")) {
        const val = tok.split("==")[1] || "";
        if (!(pkt.src_ip || "").toLowerCase().includes(val)) return false;
      } else if (tok.startsWith("ip.dst==") || tok.startsWith("dst==")) {
        const val = tok.split("==")[1] || "";
        if (!(pkt.dst_ip || "").toLowerCase().includes(val)) return false;
      } else if (tok.startsWith("ip.addr==")) {
        const val = tok.split("==")[1] || "";
        const s = (pkt.src_ip || "").toLowerCase();
        const d = (pkt.dst_ip || "").toLowerCase();
        if (!s.includes(val) && !d.includes(val)) return false;
      } else if (tok.startsWith("port==")) {
        const val = tok.split("==")[1] || "";
        if (String(pkt.src_port ?? "") !== val && String(pkt.dst_port ?? "") !== val) return false;
      } else if (tok.startsWith("proto==")) {
        const val = tok.split("==")[1] || "";
        if ((pkt.protocol || "").toLowerCase() !== val) return false;
      } else {
        const hay = [
          String(pkt.no ?? ""),
          pkt.src_ip || "",
          pkt.dst_ip || "",
          pkt.protocol || "",
          String(pkt.src_port ?? ""),
          String(pkt.dst_port ?? ""),
          pkt.info || "",
          (pkt.flags || []).join(" "),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(tok)) return false;
      }
    }
    return true;
  };

  const formatTimeCell = (pkt) => {
    if (relativeTime && firstTimestamp !== null && Number.isFinite(pkt.timestamp)) {
      const delta = Math.max(0, pkt.timestamp - firstTimestamp);
      return delta.toFixed(6);
    }
    return pkt.time_str || "—";
  };

  // --- Packet Table Rendering ---
  const renderTable = () => {
    const filterExpr = ($("pktFilterInput")?.value || "").trim();
    const dirFilter = ($("pktDirectionFilter")?.value || "").trim();

    const filtered = allPackets.filter((pkt) =>
      matchesDisplayFilter(pkt, filterExpr, activeProto, dirFilter),
    );

    text("cntCaptured", allPackets.length.toLocaleString());
    text("cntDisplayed", filtered.length.toLocaleString());
    const pct = allPackets.length
      ? ((filtered.length / allPackets.length) * 100).toFixed(1)
      : "0.0";
    text(
      "statusStats",
      `Packets: ${allPackets.length.toLocaleString()} · Displayed: ${filtered.length.toLocaleString()} (${pct}%)`,
    );
    text(
      "statusCapture",
      `Capture: ${paused ? "Paused" : captureStatus === "active" ? "Live (AF_PACKET)" : "Standby"}`,
    );

    const tbody = $("pktTableBody");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "pkt-empty-cell";
      if (allPackets.length > 0) {
        td.textContent = "No captured packets match the current display filter.";
      } else if (captureStatus === "active") {
        td.textContent = "Listening for live packets from this device… Traffic will appear in real time.";
      } else {
        td.textContent = "No real captured packets available yet (raw capture is in standby).";
      }
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const pkt of filtered) {
      const tr = document.createElement("tr");
      tr.className = `pkt-row ${protocolRowClass(pkt)}${pkt.no === selectedPacketNo ? " selected" : ""}`;
      tr.dataset.pktNo = String(pkt.no);

      // 1. No.
      const tdNo = document.createElement("td");
      tdNo.className = "col-no mono-cell";
      const dirMark = document.createElement("span");
      dirMark.className = `pkt-dir-arrow ${pkt.direction === "tx" ? "tx" : "rx"}`;
      dirMark.textContent = pkt.direction === "tx" ? "↑" : "↓";
      dirMark.title = pkt.direction === "tx" ? "Outbound from device (TX)" : "Inbound to device (RX)";
      const noSpan = document.createElement("span");
      noSpan.textContent = String(pkt.no);
      tdNo.append(dirMark, noSpan);

      // 2. Time
      const tdTime = document.createElement("td");
      tdTime.className = "col-time mono-cell";
      tdTime.textContent = formatTimeCell(pkt);

      // 3. Source
      const tdSrc = document.createElement("td");
      tdSrc.className = "col-src mono-cell";
      tdSrc.textContent = pkt.src_ip || "—";

      // 4. Destination
      const tdDst = document.createElement("td");
      tdDst.className = "col-dst mono-cell";
      tdDst.textContent = pkt.dst_ip || "—";

      // 5. Protocol
      const tdProto = document.createElement("td");
      tdProto.className = "col-proto";
      const badge = document.createElement("span");
      badge.className = `pkt-proto-badge ${protocolRowClass(pkt)}`;
      badge.textContent = pkt.protocol || "ETH";
      tdProto.appendChild(badge);

      // 6. Length
      const tdLen = document.createElement("td");
      tdLen.className = "col-len mono-cell";
      tdLen.textContent = String(pkt.length ?? 0);

      // 7. Info
      const tdInfo = document.createElement("td");
      tdInfo.className = "col-info mono-cell";
      tdInfo.textContent = pkt.info || "";
      tdInfo.title = pkt.info || "";

      tr.append(tdNo, tdTime, tdSrc, tdDst, tdProto, tdLen, tdInfo);
      tr.addEventListener("click", () => selectPacket(pkt.no));
      frag.appendChild(tr);
    }

    tbody.appendChild(frag);

    if (autoScroll && !paused) {
      const scroller = $("pktTableScroll");
      if (scroller) scroller.scrollTop = scroller.scrollHeight;
    }
  };

  // --- Packet Detail Inspector (Expandable Protocol Tree + Hex/ASCII) ---
  const renderPacketDetail = (detail) => {
    const treeEl = $("pktDetailTree");
    const hexEl = $("pktHexBody");
    if (!treeEl || !hexEl) return;

    const pkt = detail.packet || {};
    text(
      "detailHeaderTitle",
      `Packet #${pkt.no ?? "—"} · ${pkt.protocol || ""} · ${pkt.length ?? 0} bytes`,
    );

    treeEl.innerHTML = "";
    const layers = Array.isArray(detail.layers) ? detail.layers : [];
    if (!layers.length) {
      const p = document.createElement("p");
      p.className = "pkt-inspector-placeholder";
      p.textContent = "No protocol layers available for this packet.";
      treeEl.appendChild(p);
    } else {
      layers.forEach((layer, idx) => {
        const details = document.createElement("details");
        details.className = "pkt-layer-node";
        // Expand the highest-level application/transport layer and Frame by default
        if (idx === layers.length - 1 || idx === 0) details.open = true;

        const summary = document.createElement("summary");
        summary.className = "pkt-layer-summary";
        summary.textContent = layer.name || "Protocol Layer";
        details.appendChild(summary);

        const list = document.createElement("div");
        list.className = "pkt-layer-fields";
        const fields = Array.isArray(layer.fields) ? layer.fields : [];
        for (const f of fields) {
          const row = document.createElement("div");
          row.className = "pkt-field-row";
          const k = document.createElement("span");
          k.className = "pkt-field-key";
          k.textContent = `${f.key}:`;
          const v = document.createElement("span");
          v.className = "pkt-field-val";
          v.textContent = String(f.value ?? "");
          row.append(k, v);
          list.appendChild(row);
        }
        details.appendChild(list);
        treeEl.appendChild(details);
      });
    }

    hexEl.innerHTML = "";
    const hexLines = Array.isArray(detail.hex_dump) ? detail.hex_dump : [];
    const totalBytes = hexLines.reduce((acc, l) => acc + (l.ascii ? l.ascii.length : 0), 0);
    text("hexByteCount", `${totalBytes} bytes shown`);

    if (!hexLines.length) {
      const p = document.createElement("p");
      p.className = "pkt-inspector-placeholder";
      p.textContent = "No raw byte preview available.";
      hexEl.appendChild(p);
    } else {
      const pre = document.createElement("div");
      pre.className = "pkt-hex-lines";
      for (const line of hexLines) {
        const row = document.createElement("div");
        row.className = "pkt-hex-row";
        const off = document.createElement("span");
        off.className = "pkt-hex-off";
        off.textContent = line.offset;
        const hex = document.createElement("span");
        hex.className = "pkt-hex-bytes";
        hex.textContent = line.hex;
        const asc = document.createElement("span");
        asc.className = "pkt-hex-ascii";
        asc.textContent = line.ascii;
        row.append(off, hex, asc);
        pre.appendChild(row);
      }
      hexEl.appendChild(pre);
    }
  };

  const selectPacket = async (pktNo) => {
    selectedPacketNo = pktNo;
    // Highlight selected row without full re-render
    const tbody = $("pktTableBody");
    if (tbody) {
      for (const row of tbody.querySelectorAll("tr.pkt-row")) {
        row.classList.toggle("selected", Number(row.dataset.pktNo) === pktNo);
      }
    }

    if (detailCache.has(pktNo)) {
      renderPacketDetail(detailCache.get(pktNo));
      return;
    }

    const treeEl = $("pktDetailTree");
    if (treeEl) {
      treeEl.innerHTML = "";
      const p = document.createElement("p");
      p.className = "pkt-inspector-placeholder";
      p.textContent = `Loading dissection for packet #${pktNo}…`;
      treeEl.appendChild(p);
    }

    try {
      const res = await fetch(
        `/api/network/devices/${encodeURIComponent(deviceId)}/packets/${encodeURIComponent(pktNo)}`,
        { cache: "no-store" },
      );
      if (!res.ok) {
        if (treeEl) {
          treeEl.innerHTML = "";
          const p = document.createElement("p");
          p.className = "pkt-inspector-placeholder";
          p.textContent = "Packet is no longer in the ring buffer (evicted by newer traffic).";
          treeEl.appendChild(p);
        }
        return;
      }
      const detail = await res.json();
      detailCache.set(pktNo, detail);
      if (detailCache.size > 100) {
        const firstKey = detailCache.keys().next().value;
        detailCache.delete(firstKey);
      }
      if (selectedPacketNo === pktNo) {
        renderPacketDetail(detail);
      }
    } catch {
      if (treeEl) {
        treeEl.innerHTML = "";
        const p = document.createElement("p");
        p.className = "pkt-inspector-placeholder";
        p.textContent = "Could not load packet details from server.";
        treeEl.appendChild(p);
      }
    }
  };

  // --- Data Ingestion ---
  const ingestPackets = (incoming, replace = false) => {
    if (replace) {
      allPackets = [];
      packetMap.clear();
      firstTimestamp = null;
    }
    if (!Array.isArray(incoming) || !incoming.length) {
      if (replace) renderTable();
      return;
    }
    let added = false;
    for (const pkt of incoming) {
      if (!pkt || typeof pkt.no !== "number") continue;
      if (pkt.no > lastSeenSeq) lastSeenSeq = pkt.no;
      if (!packetMap.has(pkt.no)) {
        if (firstTimestamp === null && Number.isFinite(pkt.timestamp)) {
          firstTimestamp = pkt.timestamp;
        }
        packetMap.set(pkt.no, pkt);
        allPackets.push(pkt);
        added = true;
      }
    }
    if (allPackets.length > MAX_UI_PACKETS) {
      const drop = allPackets.length - MAX_UI_PACKETS;
      const removed = allPackets.splice(0, drop);
      for (const r of removed) {
        packetMap.delete(r.no);
        detailCache.delete(r.no);
      }
    }
    if (added || replace) {
      renderTable();
    }
  };

  // --- Controls & Interactions ---
  const pauseBtn = $("btnTogglePause");
  if (pauseBtn) {
    pauseBtn.addEventListener("click", () => {
      paused = !paused;
      pauseBtn.setAttribute("aria-pressed", String(paused));
      pauseBtn.classList.toggle("is-paused", paused);
      text("pauseBtnIcon", paused ? "▶" : "⏸");
      text("pauseBtnLabel", paused ? "Resume" : "Pause");
      updateCapturePill();
      text(
        "statusCapture",
        `Capture: ${paused ? "Paused" : captureStatus === "active" ? "Live (AF_PACKET)" : "Standby"}`,
      );
      if (ws && ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(paused ? "pause" : "resume");
        } catch {}
      }
      if (!paused) {
        fetchPacketsRest(lastSeenSeq);
      }
    });
  }

  const autoScrollBtn = $("btnAutoScroll");
  if (autoScrollBtn) {
    autoScrollBtn.addEventListener("click", () => {
      autoScroll = !autoScroll;
      autoScrollBtn.classList.toggle("active", autoScroll);
      autoScrollBtn.setAttribute("aria-pressed", String(autoScroll));
    });
  }

  const scroller = $("pktTableScroll");
  if (scroller) {
    scroller.addEventListener("scroll", () => {
      const nearBottom =
        scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 36;
      if (!nearBottom && autoScroll) {
        autoScroll = false;
        if (autoScrollBtn) {
          autoScrollBtn.classList.remove("active");
          autoScrollBtn.setAttribute("aria-pressed", "false");
        }
      }
    });

    // Keyboard Up/Down navigation across displayed rows
    scroller.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      const rows = Array.from(scroller.querySelectorAll("tr.pkt-row"));
      if (!rows.length) return;
      e.preventDefault();
      let idx = rows.findIndex((r) => Number(r.dataset.pktNo) === selectedPacketNo);
      if (e.key === "ArrowDown") {
        idx = idx < 0 ? 0 : Math.min(rows.length - 1, idx + 1);
      } else {
        idx = idx < 0 ? rows.length - 1 : Math.max(0, idx - 1);
      }
      const nextNo = Number(rows[idx].dataset.pktNo);
      selectPacket(nextNo);
      rows[idx].scrollIntoView({ block: "nearest" });
    });
  }

  const timeModeBtn = $("btnTimeMode");
  if (timeModeBtn) {
    timeModeBtn.addEventListener("click", () => {
      relativeTime = !relativeTime;
      timeModeBtn.classList.toggle("active", relativeTime);
      timeModeBtn.setAttribute("aria-pressed", String(relativeTime));
      timeModeBtn.textContent = relativeTime ? "Time: Relative (s)" : "Time: Clock";
      renderTable();
    });
  }

  const clearBtn = $("btnClearView");
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      allPackets = [];
      packetMap.clear();
      detailCache.clear();
      firstTimestamp = null;
      selectedPacketNo = null;
      renderTable();
      const treeEl = $("pktDetailTree");
      const hexEl = $("pktHexBody");
      text("detailHeaderTitle", "Packet Details");
      text("hexByteCount", "0 bytes");
      if (treeEl) {
        treeEl.innerHTML = '<p class="pkt-inspector-placeholder">View cleared. New packets will appear as they arrive.</p>';
      }
      if (hexEl) {
        hexEl.innerHTML = '<p class="pkt-inspector-placeholder">Select a packet to inspect raw bytes.</p>';
      }
    });
  }

  const filterInput = $("pktFilterInput");
  if (filterInput) filterInput.addEventListener("input", renderTable);

  const dirSelect = $("pktDirectionFilter");
  if (dirSelect) dirSelect.addEventListener("change", renderTable);

  const protoBar = $("protoFilterBar");
  if (protoBar) {
    protoBar.addEventListener("click", (e) => {
      const btn = e.target.closest(".pkt-proto-chip");
      if (!btn) return;
      activeProto = btn.dataset.proto || "";
      for (const chip of protoBar.querySelectorAll(".pkt-proto-chip")) {
        chip.classList.toggle("active", chip === btn);
      }
      renderTable();
    });
  }

  const expandAllBtn = $("btnExpandAllLayers");
  if (expandAllBtn) {
    expandAllBtn.addEventListener("click", () => {
      const treeEl = $("pktDetailTree");
      if (!treeEl) return;
      treeEl.querySelectorAll("details.pkt-layer-node").forEach((d) => { d.open = true; });
    });
  }

  const collapseAllBtn = $("btnCollapseAllLayers");
  if (collapseAllBtn) {
    collapseAllBtn.addEventListener("click", () => {
      const treeEl = $("pktDetailTree");
      if (!treeEl) return;
      treeEl.querySelectorAll("details.pkt-layer-node").forEach((d) => { d.open = false; });
    });
  }

  // --- REST Fallback & Polling ---
  const fetchPacketsRest = async (sinceSeq = 0) => {
    if (paused && sinceSeq > 0) return;
    try {
      const url = `/api/network/devices/${encodeURIComponent(deviceId)}/packets?since_seq=${sinceSeq}&limit=300`;
      const res = await fetch(url, { cache: "no-store" });
      if (res.status === 404) {
        setConnState("offline", "Unauthorized / Not Found");
        text("devTitle", "Device not found");
        showNotice("The requested device is not in the authorized detected device list. Return to /network and select an active device.");
        stopFallbackPoll();
        return;
      }
      if (!res.ok) return;
      const data = await res.json();
      captureStatus = data.capture_status || "unavailable";
      if (data.device) renderDeviceHeader(data.device);
      updateCaptureGuidance();
      ingestPackets(data.packets || [], sinceSeq === 0 && allPackets.length === 0);
    } catch {}
  };

  const startFallbackPoll = () => {
    if (pollTimer) return;
    pollTimer = setInterval(() => {
      if (!paused) fetchPacketsRest(lastSeenSeq);
    }, 1500);
  };

  const stopFallbackPoll = () => {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  };

  // --- Dedicated Device Packet WebSocket ---
  const connectWs = () => {
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    setConnState("connecting", "Connecting");
    try {
      ws = new WebSocket(
        `${proto}://${window.location.host}/ws/network/packets/${encodeURIComponent(deviceId)}`,
      );
    } catch {
      setConnState("offline", "Polling");
      startFallbackPoll();
      return;
    }

    ws.onopen = () => {
      setConnState("live", "Live");
      stopFallbackPoll();
      if (paused) {
        try { ws.send("pause"); } catch {}
      }
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "error") {
          setConnState("offline", "Not Found");
          text("devTitle", "Device not found");
          showNotice(msg.detail || "Selected device is not authorized or no longer detected.");
          return;
        }
        if (msg.type === "snapshot") {
          captureStatus = msg.capture_status || "unavailable";
          if (msg.device) renderDeviceHeader(msg.device);
          updateCaptureGuidance();
          ingestPackets(msg.packets || [], true);
        } else if (msg.type === "packets") {
          captureStatus = msg.capture_status || captureStatus;
          if (msg.device) renderDeviceHeader(msg.device);
          updateCaptureGuidance();
          if (!paused && Array.isArray(msg.packets) && msg.packets.length) {
            ingestPackets(msg.packets, false);
          }
        }
      } catch {}
    };

    ws.onclose = (ev) => {
      if (ev.code === 4404) {
        setConnState("offline", "Not Found");
        return;
      }
      setConnState("offline", "Reconnecting");
      startFallbackPoll();
      reconnectTimer = setTimeout(connectWs, 2500);
    };

    ws.onerror = () => {
      try { ws.close(); } catch {}
    };
  };

  connectWs();
});
