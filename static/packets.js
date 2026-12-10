// packets.js - Wireshark-Inspired Real-Time Device Packet Monitor Controller
document.addEventListener("DOMContentLoaded", () => {
  const $ = (id) => document.getElementById(id);
  const text = (id, value) => {
    const el = $(id);
    if (el) el.textContent = value;
  };

  const MAX_UI_PACKETS = 1000;
  const MAX_UI_PER_PROTO = 150;
  const PRIMARY_FILTER_PROTOS = new Set([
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
  ]);
  const CHIP_ORDER = ["ALL", "TCP", "HTTP", "TLS", "DNS", "UDP", "ARP", "ICMP", "OTHER"];
  const FILTER_FIELDS = new Set(["ip.src", "src", "ip.dst", "dst", "ip.addr", "port", "proto"]);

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
  let captureError = "";
  let streamError = "";
  let networkMode = "";
  let networkModeLabel = "";
  let currentDevice = null;
  let firstTimestamp = null;
  let lastSeenSeq = 0;
  let hasInitialSnapshot = false;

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
    } else if (captureStatus === "error") {
      pill.className = "pkt-capture-pill standby";
      label.textContent = "Capture Error";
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
    if (streamError) {
      showNotice(streamError);
    } else if (captureStatus === "error" || captureError) {
      showNotice(
        captureError ||
          "Raw packet capture encountered a runtime error. Check server logs or restart the capture service.",
      );
    } else if (captureStatus === "active") {
      if (networkMode && networkMode !== "hotspot_gateway") {
        showNotice(
          `Live Capture active (${networkModeLabel || "Router Client Mode"} · dashboard self-traffic filtered). ` +
          `Peer Wi-Fi mode captures LAN broadcast/multicast (ARP, mDNS, DHCP, SSDP, ICMPv6) and Pi-routed traffic (DNS, ICMP, TCP/HTTP/TLS to Pi). ` +
          `For full remote internet TLS/QUIC/UDP/ICMP capture of classroom devices, enable Hotspot/Gateway mode: "sudo ./setup_pi_network.sh --mode hotspot".`,
        );
      } else {
        showNotice("");
      }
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
    if (p === "DNS" || p === "MDNS" || p === "LLMNR") return "proto-dns";
    if (p === "TLS" || p === "HTTPS") return "proto-tls";
    if (
      p === "UDP" ||
      p === "QUIC" ||
      p === "DHCP" ||
      p === "DHCPV6" ||
      p === "NTP" ||
      p === "SSDP" ||
      p === "NBNS" ||
      p === "STUN" ||
      p === "SNMP" ||
      p === "SYSLOG"
    ) return "proto-udp";
    if (p === "ARP") return "proto-arp";
    if (p === "ICMP" || p === "ICMPV6") return "proto-icmp";
    return "proto-other";
  };

  // --- Overlapping Protocol Stack & Display Filter Engine ---
  const getPacketProtocolStack = (pkt) => {
    const stack = new Set();
    const primary = String(pkt?.protocol || "").trim().toUpperCase();
    const transport = String(pkt?.transport_protocol || "").trim().toUpperCase();
    if (Array.isArray(pkt?.protocols)) {
      for (const p of pkt.protocols) {
        const up = String(p || "").trim().toUpperCase();
        if (up) stack.add(up);
      }
    }
    if (primary) stack.add(primary);
    if (transport) stack.add(transport);
    return { primary, stack };
  };

  const matchesProtocolFilter = (pkt, protoFilter) => {
    const pf = String(protoFilter || "").trim().toUpperCase();
    if (!pf || pf === "ALL") return true;
    const { primary, stack } = getPacketProtocolStack(pkt);
    if (pf === "OTHER") {
      return Boolean(primary) && !PRIMARY_FILTER_PROTOS.has(primary);
    }
    if (pf === "DNS") return stack.has("DNS") || stack.has("MDNS") || stack.has("LLMNR");
    if (pf === "ICMP") return stack.has("ICMP") || stack.has("ICMPV6");
    if (pf === "TLS") return stack.has("TLS") || stack.has("HTTPS") || stack.has("QUIC");
    return stack.has(pf);
  };

  const parseDisplayFilter = (expr) => {
    const trimmed = String(expr || "").trim();
    if (!trimmed) return { valid: true, clauses: [], error: "" };
    const tokens = trimmed.split(/\s+/).filter(Boolean);
    const clauses = [];
    for (const rawTok of tokens) {
      const tok = rawTok.toLowerCase();
      if (tok.includes("==")) {
        const eqIdx = tok.indexOf("==");
        const field = tok.slice(0, eqIdx);
        const val = tok.slice(eqIdx + 2);
        if (!FILTER_FIELDS.has(field)) {
          return {
            valid: false,
            clauses: [],
            error: `Unsupported filter field "${field}" in "${rawTok}". Use ip.src==, ip.dst==, ip.addr==, port==, or proto==.`,
          };
        }
        if (!val) {
          return {
            valid: false,
            clauses: [],
            error: `Incomplete display filter "${rawTok}" — expected a value after "==".`,
          };
        }
        if (field === "port") {
          if (!/^\d+$/.test(val) || Number(val) < 0 || Number(val) > 65535) {
            return {
              valid: false,
              clauses: [],
              error: `Invalid port in "${rawTok}" — port must be a number between 0 and 65535.`,
            };
          }
        }
        clauses.push({ type: field, val });
      } else {
        clauses.push({ type: "text", val: tok });
      }
    }
    return { valid: true, clauses, error: "" };
  };

  const matchesDisplayFilter = (pkt, parsedFilter, protoFilter, dirFilter) => {
    if (!matchesProtocolFilter(pkt, protoFilter)) return false;
    if (dirFilter && pkt.direction !== dirFilter) return false;
    if (!parsedFilter || !parsedFilter.clauses.length) return true;

    const { stack } = getPacketProtocolStack(pkt);
    for (const clause of parsedFilter.clauses) {
      if (clause.type === "ip.src" || clause.type === "src") {
        if (!(pkt.src_ip || "").toLowerCase().includes(clause.val)) return false;
      } else if (clause.type === "ip.dst" || clause.type === "dst") {
        if (!(pkt.dst_ip || "").toLowerCase().includes(clause.val)) return false;
      } else if (clause.type === "ip.addr") {
        const s = (pkt.src_ip || "").toLowerCase();
        const d = (pkt.dst_ip || "").toLowerCase();
        if (!s.includes(clause.val) && !d.includes(clause.val)) return false;
      } else if (clause.type === "port") {
        if (String(pkt.src_port ?? "") !== clause.val && String(pkt.dst_port ?? "") !== clause.val) {
          return false;
        }
      } else if (clause.type === "proto") {
        if (!matchesProtocolFilter(pkt, clause.val)) return false;
      } else {
        const hay = [
          String(pkt.no ?? ""),
          pkt.src_ip || "",
          pkt.dst_ip || "",
          pkt.protocol || "",
          pkt.transport_protocol || "",
          Array.from(stack).join(" "),
          String(pkt.src_port ?? ""),
          String(pkt.dst_port ?? ""),
          pkt.info || "",
          (pkt.flags || []).join(" "),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(clause.val)) return false;
      }
    }
    return true;
  };

  const renderProtocolChipCounts = () => {
    const counts = {};
    for (const key of CHIP_ORDER) counts[key] = 0;
    counts.ALL = allPackets.length;
    for (const pkt of allPackets) {
      for (let i = 1; i < CHIP_ORDER.length; i += 1) {
        const key = CHIP_ORDER[i];
        if (matchesProtocolFilter(pkt, key)) counts[key] += 1;
      }
    }
    const bar = $("protoFilterBar");
    if (!bar) return;
    for (const key of CHIP_ORDER) {
      const badge = bar.querySelector(`[data-proto-count="${key}"]`);
      if (badge) badge.textContent = String(counts[key] || 0);
    }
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
    const filterEl = $("pktFilterInput");
    const filterExpr = (filterEl?.value || "").trim();
    const dirFilter = ($("pktDirectionFilter")?.value || "").trim();
    const parsedFilter = parseDisplayFilter(filterExpr);

    if (filterEl) {
      filterEl.classList.toggle("is-invalid", !parsedFilter.valid);
      filterEl.title = parsedFilter.valid ? "" : parsedFilter.error;
    }

    renderProtocolChipCounts();

    const filtered = parsedFilter.valid
      ? allPackets.filter((pkt) =>
          matchesDisplayFilter(pkt, parsedFilter, activeProto, dirFilter),
        )
      : [];

    text("cntCaptured", allPackets.length.toLocaleString());
    text("cntDisplayed", filtered.length.toLocaleString());
    const pct = allPackets.length
      ? ((filtered.length / allPackets.length) * 100).toFixed(1)
      : "0.0";
    text(
      "statusStats",
      `Packets: ${allPackets.length.toLocaleString()} · Displayed: ${filtered.length.toLocaleString()} (${pct}%)`,
    );
    const capLabel = paused
      ? "Paused"
      : captureStatus === "error"
        ? "Error"
        : captureStatus === "active"
          ? "Live (AF_PACKET)"
          : "Standby";
    text("statusCapture", `Capture: ${capLabel}`);

    const tbody = $("pktTableBody");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (!filtered.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "pkt-empty-cell";
      if (!parsedFilter.valid) {
        td.classList.add("is-error");
        td.textContent = `Filter error: ${parsedFilter.error}`;
      } else if (streamError && allPackets.length === 0) {
        td.classList.add("is-error");
        td.textContent = streamError;
      } else if (captureStatus === "error" && allPackets.length === 0) {
        td.classList.add("is-error");
        td.textContent = captureError || "Packet capture error — unable to read live network frames.";
      } else if (allPackets.length > 0) {
        const filterDesc = activeProto
          ? `${activeProto === "OTHER" ? "Other" : activeProto} protocol`
          : "the current display filter";
        const extra = filterExpr || dirFilter ? " and active filter criteria" : "";
        td.textContent = `No ${filterDesc} packets captured for this device yet${extra} (${allPackets.length.toLocaleString()} captured in other traffic). Select "All" to view all captured packets.`;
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
      // Protocol-aware eviction: retain newest MAX_UI_PACKETS plus up to MAX_UI_PER_PROTO per protocol chip
      const keepNos = new Set();
      for (let i = Math.max(0, allPackets.length - MAX_UI_PACKETS); i < allPackets.length; i += 1) {
        keepNos.add(allPackets[i].no);
      }
      const protoCounts = {};
      for (let i = 1; i < CHIP_ORDER.length; i += 1) protoCounts[CHIP_ORDER[i]] = 0;
      for (let i = allPackets.length - 1; i >= 0; i -= 1) {
        const pkt = allPackets[i];
        for (let c = 1; c < CHIP_ORDER.length; c += 1) {
          const chip = CHIP_ORDER[c];
          if (protoCounts[chip] < MAX_UI_PER_PROTO && matchesProtocolFilter(pkt, chip)) {
            protoCounts[chip] += 1;
            keepNos.add(pkt.no);
          }
        }
      }
      const retained = [];
      for (const pkt of allPackets) {
        if (keepNos.has(pkt.no)) {
          retained.push(pkt);
        } else {
          packetMap.delete(pkt.no);
          detailCache.delete(pkt.no);
        }
      }
      allPackets = retained;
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
      const url = `/api/network/devices/${encodeURIComponent(deviceId)}/packets?since_seq=${sinceSeq}&limit=1000`;
      const res = await fetch(url, { cache: "no-store" });
      if (res.status === 404) {
        streamError = "The requested device is not in the authorized detected device list. Return to /network and select an active device.";
        setConnState("offline", "Unauthorized / Not Found");
        text("devTitle", "Device not found");
        updateCaptureGuidance();
        renderTable();
        stopFallbackPoll();
        return;
      }
      if (!res.ok) {
        streamError = `Failed to load live packets (HTTP ${res.status}). Retrying…`;
        updateCaptureGuidance();
        renderTable();
        return;
      }
      const data = await res.json();
      streamError = "";
      const prevStatus = captureStatus;
      const prevErr = captureError;
      captureStatus = data.capture_status || "unavailable";
      captureError = data.capture_error || "";
      if (data.network_mode) networkMode = data.network_mode;
      if (data.network_mode_label) networkModeLabel = data.network_mode_label;
      if (data.device) renderDeviceHeader(data.device);
      updateCaptureGuidance();
      ingestPackets(data.packets || [], sinceSeq === 0 && !hasInitialSnapshot);
      hasInitialSnapshot = true;
      if (prevStatus !== captureStatus || prevErr !== captureError) {
        renderTable();
      }
    } catch {
      streamError = "Unable to reach packet capture server. Retrying connection…";
      updateCaptureGuidance();
      renderTable();
    }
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
      streamError = "";
      setConnState("live", "Live");
      stopFallbackPoll();
      updateCaptureGuidance();
      if (paused) {
        try { ws.send("pause"); } catch {}
      }
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "error") {
          streamError = msg.detail || "Selected device is not authorized or no longer detected.";
          setConnState("offline", "Not Found");
          text("devTitle", "Device not found");
          updateCaptureGuidance();
          renderTable();
          return;
        }
        streamError = "";
        const prevStatus = captureStatus;
        const prevErr = captureError;
        if (msg.type === "snapshot") {
          captureStatus = msg.capture_status || "unavailable";
          captureError = msg.capture_error || "";
          if (msg.network_mode) networkMode = msg.network_mode;
          if (msg.network_mode_label) networkModeLabel = msg.network_mode_label;
          if (msg.device) renderDeviceHeader(msg.device);
          updateCaptureGuidance();
          ingestPackets(msg.packets || [], !hasInitialSnapshot);
          hasInitialSnapshot = true;
          if (prevStatus !== captureStatus || prevErr !== captureError) {
            renderTable();
          }
        } else if (msg.type === "packets") {
          captureStatus = msg.capture_status || captureStatus;
          captureError = msg.capture_error || "";
          if (msg.network_mode) networkMode = msg.network_mode;
          if (msg.network_mode_label) networkModeLabel = msg.network_mode_label;
          if (msg.device) renderDeviceHeader(msg.device);
          updateCaptureGuidance();
          if (!paused && Array.isArray(msg.packets) && msg.packets.length) {
            ingestPackets(msg.packets, false);
          } else if (prevStatus !== captureStatus || prevErr !== captureError) {
            renderTable();
          }
        }
      } catch {
        streamError = "Received malformed packet stream payload from server.";
        updateCaptureGuidance();
        renderTable();
      }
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
