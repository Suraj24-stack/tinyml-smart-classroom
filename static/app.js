// Live sensor UI. Hardware state comes from the API; unavailable data stays unknown.
document.addEventListener("DOMContentLoaded", () => {
  const $ = (id) => document.getElementById(id);
  const sensorKeys = [
    "dht11_temp",
    "dht11_hum",
    "mq2_gas",
    "pir_motion",
    "sound_sensor",
    "flame_sensor",
    "ldr_light",
    "rfid_card",
  ];
  let lastReceived = 0,
    lastData = null,
    lastChartCycle = null;
  let ws, pollTimer, reconnectTimer;
  const charts = [];
  let holding = false,
    holdId = null,
    holdTimer = null;
  let alerts = [];
  const labels = [],
    temperatures = [],
    humidities = [];
  const getKey = () => sessionStorage.getItem("smartclass_admin_key") || "";
  const statusNames = {
    ONLINE: "Live",
    CACHED: "Last reading",
    RETRYING: "Retrying",
    INITIALIZING: "Waiting",
    READY: "Ready",
    CARD_DETECTED: "Card read",
    CRITICAL_ALERT: "Detected",
    ERROR: "Unavailable",
  };
  const friendly = {
    CLEAR: "Clear",
    GAS_DETECTED: "Gas detected",
    LOUD_SOUND: "Sound detected",
    QUIET: "Quiet",
    DETECTED: "Motion detected",
    NORMAL: "Clear",
    FLAME_ALERT: "Flame detected",
    DARK: "Dark",
    BRIGHT: "Bright",
    ERR: "Unavailable",
    None: "No card yet",
    "--": "—",
  };
  function text(id, value) {
    const el = $(id);
    if (el) el.textContent = value;
  }
  function badge(id, value, tone = "") {
    const el = $(id);
    if (el) {
      el.textContent = value;
      el.dataset.tone = tone;
    }
  }
  function connection(label, state) {
    text("connStatusText", label);
    $("connBadge").dataset.state = state;
  }
  function sensorStatus(status) {
    if (!status || status.startsWith("OFFLINE")) return ["Unavailable", "bad"];
    if (["ERROR", "CRITICAL_ALERT"].includes(status))
      return [statusNames[status], "bad"];
    if (["ONLINE", "READY", "CARD_DETECTED"].includes(status))
      return [statusNames[status], "good"];
    return [statusNames[status] || "Waiting", "warning"];
  }
  function renderEnvironment(key, prefix, sensor) {
    const value = sensor && Number.isFinite(sensor.value) ? sensor.value : null;
    const valid =
      value !== null &&
      !["ERROR", "RETRYING", "INITIALIZING"].includes(sensor.status);
    text(`${prefix}Value`, valid ? value.toFixed(1) : "—");
    text(
      `${prefix}HistoryValue`,
      `${valid ? value.toFixed(1) : "—"} ${prefix === "temperature" ? "°C" : "% RH"}`,
    );
    text(
      `${prefix}Status`,
      valid
        ? sensor.status === "CACHED"
          ? "Last reading"
          : ""
        : "Unavailable",
    );
    document.querySelector(`.${prefix}-card`).dataset.state = valid
      ? sensor.status === "CACHED"
        ? "stale"
        : "live"
      : "waiting";
  }
  function renderGas(sensor) {
    const known =
      sensor && typeof sensor.value === "boolean" && sensor.status !== "ERROR";
    const state = !known ? "waiting" : sensor.value ? "detected" : "clear";
    $("gasCard").dataset.state = state;
    text(
      "gasStatus",
      state === "clear"
        ? "No gas detected"
        : state === "detected"
          ? "Gas detected"
          : "Sensor unavailable",
    );
  }
  function renderDigitalCards(sensors) {
    for (const [key, prefix, yes, no] of [
      ["flame_sensor", "flame", "Flame detected", "No flame detected"],
      ["ldr_light", "light", "Nighttime", "Daytime"],
      ["pir_motion", "motion", "Motion detected", "No motion"],
      ["sound_sensor", "sound", "Sound detected", "Quiet"],
    ]) {
      const sensor = sensors[key];
      const known =
        sensor &&
        typeof sensor.value === "boolean" &&
        ["ONLINE", "CRITICAL_ALERT"].includes(sensor.status);
      const state = !known
        ? "waiting"
        : prefix === "light"
          ? sensor.value
            ? "night"
            : "day"
          : sensor.value
            ? "detected"
            : "clear";
      $(`${prefix}Card`).dataset.state = state;
      text(
        `${prefix}Status`,
        known ? (sensor.value ? yes : no) : "Unavailable",
      );
    }
  }
  function renderAttendance(att, reader) {
    text("classId", att.class_id || "BIT-A2");
    text("presentCount", att.present_count ?? 0);
    const student = att.last_student || {};
    const online = reader.reader_status === "ONLINE";
    const verified =
      online &&
      reader.source === "physical_reader" &&
      reader.status === "CARD_DETECTED";
    const valid = verified && student.status === "PRESENT";
    const invalid = verified && student.status === "UNREGISTERED";
    const state = !online
      ? "unavailable"
      : valid
        ? "welcome"
        : invalid
          ? "invalid"
          : "ready";
    $("attendanceScreen").dataset.state = state;
    text("attendanceSymbol", valid ? "✓" : invalid ? "×" : !online ? "!" : "⌁");
    text(
      "attendanceTitle",
      valid
        ? `Welcome, ${student.name}!`
        : invalid
          ? "Invalid card"
          : !online
            ? reader.reader_status === "OFFLINE"
              ? "Reader unavailable"
              : "Reader unverified"
            : "Ready for card",
    );
    text(
      "lastScanMsg",
      valid
        ? att.last_scan_message?.startsWith("Already Checked In")
          ? "Already checked in today."
          : "Attendance recorded."
        : invalid
          ? "This card is not registered. Attendance was not recorded."
          : !online
            ? "Waiting for a verified connection to the RFID reader."
            : "Tap your student card on the reader.",
    );
    $("studentDetails").classList.toggle("hidden", !valid && !invalid);
    text("studentNameVal", valid ? student.name : "");
    text(
      "studentIdVal",
      valid
        ? student.student_id
        : invalid
          ? `Card ${student.uid || reader.last_uid || ""}`
          : "",
    );
    text(
      "studentTimeVal",
      (valid || invalid) && student.time ? student.time : "",
    );
  }

  function render(data, transport) {
    if (!data || !data.sensors) return;
    lastData = data;
    lastReceived = Date.now();
    connection("Live", "live");
    text("cycleNum", `Cycle ${data.cycle || 0}`);
    text("sysTime", (data.timestamp || "").split(" ")[1] || "—");
    text(
      "lastUpdate",
      `Updated ${(data.timestamp || "").split(" ")[1] || "just now"}`,
    );
    const server = data.server || {};
    text("serverHost", server.hostname || "Raspberry Pi server");
    $("previewNotice").classList.toggle(
      "hidden",
      server.hardware_available !== false,
    );
    renderEnvironment("dht11_temp", "temperature", data.sensors.dht11_temp);
    renderEnvironment("dht11_hum", "humidity", data.sensors.dht11_hum);
    renderGas(data.sensors.mq2_gas);
    renderDigitalCards(data.sensors);
    for (const key of sensorKeys) {
      const s = data.sensors[key];
      if (!s) continue;
      text(`val_${key}`, friendly[s.reading] || s.reading || "—");
      text(`iface_${key}`, s.interface || "—");
      badge(`stat_${key}`, ...sensorStatus(s.status));
    }
    const rfid = data.sensors.rfid_card || {};
    const out = data.outputs || {};
    badge(
      "buzzerMode",
      out.alarm_muted
        ? "Buzzer off"
        : out.alarm_active
          ? "Alarm active"
          : out.buzzer
            ? "Sounding"
            : "Quiet",
      out.alarm_active ? "bad" : out.buzzer ? "warning" : "",
    );
    $("criticalAlarmBanner").classList.toggle("hidden", !out.alarm_active);
    text(
      "alarmDescription",
      out.alarm_muted
        ? "Buzzer turned off. The sensor warning is still active."
        : "Automatic buzzer is sounding.",
    );
    text(
      "btnSilenceAlarm",
      out.alarm_muted ? "Turn on buzzer" : "Turn off buzzer",
    );
    text(
      "motionRaw",
      `Signal ${data.sensors.pir_motion?.digital_level ?? "—"}`,
    );
    text(
      "soundRaw",
      `Signal ${data.sensors.sound_sensor?.digital_level ?? "—"}`,
    );
    if (!holding)
      text(
        "buzzerHelp",
        out.alarm_active
          ? lastData?.outputs?.alarm_muted
            ? "Buzzer off for this event."
            : "Use the warning button to turn off the buzzer."
          : getKey()
            ? "Press and hold. Release to stop the manual test."
            : "Unlock controls to test the buzzer.",
      );
    renderAttendance(data.attendance || {}, rfid);
    const wifi = data.wifi_anomaly || {},
      metrics = wifi.metrics || {};
    const netConnected = Boolean(metrics.connected);
    const netIface = metrics.interface || "";
    badge(
      "wifiAnomalyLabel",
      !netConnected
        ? "Unavailable"
        : wifi.label === "LEARNING"
          ? "Connected"
          : wifi.label === "NORMAL"
            ? "Connected"
            : "Check network",
      netConnected && (wifi.label === "NORMAL" || wifi.label === "LEARNING")
        ? "good"
        : "warning",
    );
    text(
      "wifiRssi",
      Number.isFinite(metrics.rssi)
        ? `${metrics.rssi} dBm`
        : netConnected && netIface && !netIface.includes("wlan")
          ? "Ethernet"
          : "—",
    );
    text(
      "wifiPackets",
      netConnected && Number.isFinite(metrics.packet_rate)
        ? `${metrics.packet_rate} pkt/s`
        : "—",
    );
    text(
      "wifiRetries",
      netConnected && Number.isFinite(metrics.retry_rate)
        ? `${Math.round(metrics.retry_rate * 100)}%`
        : "—",
    );
    if (data.network_devices) {
      renderNetworkPreview(data.network_devices);
    }
    if (charts.length && lastChartCycle !== data.cycle) {
      lastChartCycle = data.cycle;
      labels.push((data.timestamp || "").split(" ")[1] || "");
      temperatures.push(
        Number.isFinite(data.sensors.dht11_temp?.value)
          ? data.sensors.dht11_temp.value
          : null,
      );
      humidities.push(
        Number.isFinite(data.sensors.dht11_hum?.value)
          ? data.sensors.dht11_hum.value
          : null,
      );
      if (labels.length > 60) {
        labels.shift();
        temperatures.shift();
        humidities.shift();
      }
      for (const chart of charts) chart.update("none");
    }
  }
  function markStale() {
    if (lastReceived && Date.now() - lastReceived < 5000) return;
    connection("Reconnecting", "offline");
    text("lastUpdate", "No recent data");
    for (const prefix of ["temperature", "humidity"]) {
      text(`${prefix}Value`, "—");
      text(`${prefix}Status`, "Connection lost");
      text(
        `${prefix}HistoryValue`,
        `— ${prefix === "temperature" ? "°C" : "% RH"}`,
      );
    }
    renderGas(null);
    renderDigitalCards({});
    for (const key of sensorKeys) badge(`stat_${key}`, "Stale", "warning");
    text("motionRaw", "Signal unavailable");
    text("soundRaw", "Signal unavailable");
    renderAttendance(lastData?.attendance || {}, {});
    text("attendanceTitle", "Connection lost");
    if (holding) releaseHold();
  }
  async function poll() {
    try {
      const response = await fetch("/api/telemetry/live", {
        cache: "no-store",
      });
      if (response.ok) render(await response.json(), "poll");
    } catch (_) {
      markStale();
    }
  }
  function startPolling() {
    if (!pollTimer) {
      poll();
      pollTimer = setInterval(poll, 1200);
    }
  }
  function connectSocket() {
    clearTimeout(reconnectTimer);
    try {
      ws = new WebSocket(
        `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws/telemetry`,
      );
      ws.onopen = () => {
        clearInterval(pollTimer);
        pollTimer = null;
      };
      ws.onmessage = (event) => {
        if (event.data === "pong") return;
        try {
          render(JSON.parse(event.data), "ws");
        } catch (_) {
          connection("Waiting for data", "offline");
        }
      };
      ws.onclose = () => {
        startPolling();
        reconnectTimer = setTimeout(connectSocket, 3000);
      };
      ws.onerror = () => ws.close();
    } catch (_) {
      startPolling();
      reconnectTimer = setTimeout(connectSocket, 3000);
    }
  }
  function updateAdmin() {
    const unlocked = !!getKey();
    text("adminLockText", unlocked ? "Controls unlocked" : "Unlock controls");
    $("adminToolbar").classList.toggle("hidden", !unlocked);
    if (!holding)
      text(
        "buzzerHelp",
        unlocked
          ? "Press and hold. Release to stop the manual test."
          : "Unlock controls to test the buzzer.",
      );
  }
  function openAdmin() {
    releaseHold();
    $("adminModal").classList.remove("hidden");
    $("adminKeyInput").value = "";
    $("adminKeyError").classList.add("hidden");
    $("adminKeyInput").focus();
  }
  function closeAdmin() {
    $("adminModal").classList.add("hidden");
    $("btnAdminUnlock").focus();
  }
  $("btnAdminUnlock").addEventListener("click", openAdmin);
  $("btnCloseModal").addEventListener("click", closeAdmin);
  $("btnCancelAdmin").addEventListener("click", closeAdmin);
  $("adminModal").addEventListener("click", (event) => {
    if (event.target === $("adminModal")) closeAdmin();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      releaseHold();
      if (!$("sensorControlsModal").classList.contains("hidden"))
        closeSensorControls();
      else if (!$("adminModal").classList.contains("hidden")) closeAdmin();
    }
  });
  $("adminForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const key = $("adminKeyInput").value.trim();
    if (!key) return;
    const button = $("btnSaveAdminKey");
    button.disabled = true;
    try {
      const response = await fetch("/api/admin/verify", {
        method: "POST",
        headers: { "X-API-Key": key },
      });
      if (!response.ok) throw new Error("That admin key was not accepted.");
      sessionStorage.setItem("smartclass_admin_key", key);
      updateAdmin();
      closeAdmin();
    } catch (error) {
      text("adminKeyError", error.message || "Could not reach the server.");
      $("adminKeyError").classList.remove("hidden");
    } finally {
      button.disabled = false;
    }
  });
  $("btnLockAdmin").addEventListener("click", () => {
    releaseHold();
    sessionStorage.removeItem("smartclass_admin_key");
    updateAdmin();
  });

  // A unique hold ID prevents a late ON request or an older release from
  // changing the state of another press. The server expires missed releases.
  async function sendHold(id, on, key) {
    const response = await fetch("/api/actuators/control", {
      method: "POST",
      keepalive: !on,
      headers: { "Content-Type": "application/json", "X-API-Key": key },
      body: JSON.stringify({ actuator: "buzzer", state: on, hold_id: id }),
    });
    if (!response.ok && response.status !== 409)
      throw new Error(
        response.status === 401
          ? "Unlock controls again."
          : "Buzzer command failed.",
      );
    return response;
  }
  function beginHold(event) {
    if (
      (event.type === "pointerdown" && event.button !== 0) ||
      holding ||
      event.repeat
    )
      return;
    if (event.type === "keydown" && ![" ", "Enter"].includes(event.key)) return;
    event.preventDefault();
    const key = getKey();
    if (!key) {
      openAdmin();
      return;
    }
    if (!lastReceived || Date.now() - lastReceived >= 5000) {
      text("buzzerHelp", "Reconnect to the server before testing.");
      return;
    }
    holding = true;
    holdId = window.crypto?.randomUUID
      ? window.crypto.randomUUID()
      : `hold_${Date.now()}_${Math.random().toString(36).slice(2)}`;
    const id = holdId;
    const button = $("holdBuzzer");
    button.classList.add("is-held");
    button.setAttribute("aria-pressed", "true");
    if (event.pointerId !== undefined)
      button.setPointerCapture(event.pointerId);
    text("holdBuzzerLabel", "Release to stop");
    text("buzzerHelp", "Manual test active. Automatic alarms retain priority.");
    const heartbeat = () =>
      sendHold(id, true, key).catch((error) => {
        if (holding && holdId === id) {
          releaseHold();
          text(
            "buzzerHelp",
            `${error.message} Manual test will expire automatically.`,
          );
        }
      });
    heartbeat();
    holdTimer = setInterval(heartbeat, 400);
  }
  function releaseHold() {
    if (!holding) return;
    const id = holdId,
      key = getKey();
    holding = false;
    holdId = null;
    clearInterval(holdTimer);
    holdTimer = null;
    $("holdBuzzer").classList.remove("is-held");
    $("holdBuzzer").setAttribute("aria-pressed", "false");
    text("holdBuzzerLabel", "Hold to sound");
    text(
      "buzzerHelp",
      lastData?.outputs?.alarm_active
        ? lastData?.outputs?.alarm_muted
          ? "Buzzer off for this event."
          : "Use the warning button to turn off the buzzer."
        : "Manual test released.",
    );
    sendHold(id, false, key).catch(() =>
      text(
        "buzzerHelp",
        "Connection lost. Manual test will expire automatically.",
      ),
    );
  }
  const holdButton = $("holdBuzzer");
  holdButton.addEventListener("pointerdown", beginHold);
  for (const name of [
    "pointerup",
    "pointercancel",
    "lostpointercapture",
    "blur",
  ])
    holdButton.addEventListener(name, releaseHold);
  holdButton.addEventListener("keydown", beginHold);
  holdButton.addEventListener("keyup", (event) => {
    if ([" ", "Enter"].includes(event.key)) {
      event.preventDefault();
      releaseHold();
    }
  });
  holdButton.addEventListener("contextmenu", (event) => event.preventDefault());
  window.addEventListener("blur", releaseHold);
  window.addEventListener("pagehide", releaseHold);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") releaseHold();
  });

  async function loadAlerts() {
    const container = $("alertsContainer");
    try {
      const response = await fetch("/api/alerts?status_filter=&limit=6");
      if (!response.ok) throw new Error();
      alerts = await response.json();
      container.replaceChildren();
      if (!alerts.length) {
        const note = document.createElement("p");
        note.className = "help-text";
        note.textContent = "No recorded alerts.";
        container.appendChild(note);
        return;
      }
      for (const alert of alerts) {
        const item = document.createElement("div");
        item.className = "alert-item";
        const title = document.createElement("strong");
        title.textContent = String(alert.type || "Alert").replaceAll("_", " ");
        const message = document.createElement("p");
        message.textContent = alert.message || "";
        const time = document.createElement("time");
        time.textContent = alert.timestamp || "";
        item.append(title, message, time);
        container.appendChild(item);
      }
    } catch (_) {
      container.textContent = "Recorded alerts are unavailable.";
    }
  }
  $("btnRefreshAlerts").addEventListener("click", loadAlerts);
  $("btnSilenceAlarm").addEventListener("click", async () => {
    if (!getKey()) {
      openAdmin();
      return;
    }
    const button = $("btnSilenceAlarm");
    button.disabled = true;
    try {
      const response = await fetch("/api/buzzer/alarm", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-API-Key": getKey() },
        body: JSON.stringify({ muted: !lastData?.outputs?.alarm_muted }),
      });
      if (!response.ok)
        throw new Error(
          response.status === 404
            ? "Restart the Pi app to load buzzer controls."
            : "Could not change the buzzer.",
        );
      const outputs = await response.json();
      if (lastData) render({ ...lastData, outputs });
    } catch (error) {
      text("alarmDescription", error.message);
    } finally {
      button.disabled = false;
    }
  });
  function closeSensorControls() {
    $("sensorControlsModal").classList.add("hidden");
    $("btnSensorControls").focus();
  }
  $("btnSensorControls").addEventListener("click", async () => {
    releaseHold();
    $("sensorControlsModal").classList.remove("hidden");
    $("btnCloseSensorControls").focus();
    text("sensorControlsMessage", "Loading settings…");
    $("btnSaveSensorControls").disabled = true;
    try {
      const response = await fetch("/api/sensors/controls");
      if (!response.ok)
        throw new Error("Restart the Pi app to load sensor controls.");
      const data = await response.json(),
        settings = data.settings;
      for (const [id, key] of [
        ["motionConfirmation", "motion_confirmation"],
        ["soundConfirmation", "sound_confirmation"],
        ["motionActiveHigh", "motion_active_high"],
        ["soundActiveHigh", "sound_active_high"],
      ])
        $(id).value = String(settings[key]);
      text(
        "sensorSampleInterval",
        `One sample is about ${data.sample_interval_seconds}s. Settings are saved on the Pi.`,
      );
      text(
        "sensorControlsMessage",
        getKey() ? "" : "Unlock controls to save changes.",
      );
      $("btnSaveSensorControls").disabled = false;
    } catch (error) {
      text("sensorControlsMessage", error.message);
    }
  });
  for (const id of ["btnCloseSensorControls", "btnCancelSensorControls"])
    $(id).addEventListener("click", closeSensorControls);
  $("sensorControlsModal").addEventListener("click", (event) => {
    if (event.target === $("sensorControlsModal")) closeSensorControls();
  });
  $("sensorControlsForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!getKey()) {
      closeSensorControls();
      openAdmin();
      return;
    }
    const settings = {
      motion_confirmation: Number($("motionConfirmation").value),
      sound_confirmation: Number($("soundConfirmation").value),
      motion_active_high: $("motionActiveHigh").value === "true",
      sound_active_high: $("soundActiveHigh").value === "true",
    };
    $("btnSaveSensorControls").disabled = true;
    try {
      const response = await fetch("/api/sensors/controls", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-API-Key": getKey() },
        body: JSON.stringify(settings),
      });
      if (!response.ok) throw new Error("Settings could not be saved.");
      text("sensorControlsMessage", "Saved. New samples use these settings.");
    } catch (error) {
      text("sensorControlsMessage", error.message);
    } finally {
      $("btnSaveSensorControls").disabled = false;
    }
  });

  function theme(value) {
    document.documentElement.dataset.theme = value;
    localStorage.setItem("smartclass_theme", value);
    for (const chart of charts) {
      const dark = value === "dark";
      for (const scale of Object.values(chart.options.scales)) {
        scale.ticks.color = dark ? "#9ba9c0" : "#69768b";
        scale.grid.color = dark ? "#2b3b53" : "#e9eef5";
      }
      chart.options.plugins.legend.labels.color = dark ? "#b8c5da" : "#69768b";
      chart.update("none");
    }
  }
  $("themeToggleBtn").addEventListener("click", () =>
    theme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"),
  );
  for (const [prefix, values, unit, color] of [
    ["temperature", temperatures, "°C", "#d88b4b"],
    ["humidity", humidities, "% RH", "#8181db"],
  ]) {
    if (typeof Chart !== "function") {
      $(`${prefix}Chart`).classList.add("hidden");
      $(`${prefix}ChartUnavailable`).classList.remove("hidden");
      continue;
    }
    charts.push(
      new Chart($(`${prefix}Chart`).getContext("2d"), {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: prefix === "temperature" ? "Temperature" : "Humidity",
              data: values,
              borderColor: color,
              backgroundColor: `${color}14`,
              pointRadius: 0,
              borderWidth: 2,
              tension: 0.25,
              spanGaps: false,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          interaction: { mode: "index", intersect: false },
          plugins: {
            legend: { display: false, labels: {} },
            tooltip: {
              callbacks: {
                label: (context) =>
                  `${context.dataset.label}: ${Number.isFinite(context.parsed.y) ? context.parsed.y.toFixed(1) : "—"} ${unit}`,
              },
            },
          },
          scales: {
            x: {
              grid: { display: false },
              ticks: { maxTicksLimit: 5, font: { size: 9 } },
            },
            y: {
              type: "linear",
              ...(prefix === "humidity" ? { min: 0, max: 100 } : {}),
              title: { display: true, text: unit },
              grid: {},
              ticks: {
                maxTicksLimit: 5,
                font: { size: 9 },
                callback: (value) => `${Number(value).toFixed(1)} ${unit}`,
              },
            },
          },
        },
      }),
    );
  }
  const formatPackets = (count) => {
    const n = Number(count);
    if (!Number.isFinite(n)) return "0 pkts";
    return `${n.toLocaleString()} pkts`;
  };

  const renderNetworkPreview = (netData) => {
    const listEl = $("networkPreviewList");
    if (!listEl || !netData) return;
    const total = Number(netData.total_devices || 0);
    const devices = (
      Array.isArray(netData.preview) && netData.preview.length
        ? netData.preview
        : Array.isArray(netData.devices)
          ? netData.devices
          : []
    ).slice(0, 3);
    text(
      "networkDeviceCount",
      total === 1 ? "1 online" : `${total} online`,
    );
    listEl.innerHTML = "";
    if (!devices.length) {
      const empty = document.createElement("p");
      empty.className = "network-empty-state";
      empty.textContent = "No connected devices detected yet.";
      listEl.appendChild(empty);
      return;
    }
    for (const dev of devices) {
      const item = document.createElement("div");
      item.className = "network-preview-item";

      const left = document.createElement("div");
      left.className = "device-identity";

      const nameRow = document.createElement("div");
      nameRow.className = "device-name-row";
      const dot = document.createElement("span");
      dot.className = `device-dot ${dev.status === "online" ? "online" : ""}`;
      const nameEl = document.createElement("strong");
      nameEl.className = "device-name";
      nameEl.textContent = dev.name || dev.ip_address || "Unknown device";
      nameRow.append(dot, nameEl);

      const addrs = document.createElement("div");
      addrs.className = "device-addrs";
      const ipSpan = document.createElement("span");
      ipSpan.textContent = dev.ip_address || "—";
      const sep = document.createElement("span");
      sep.className = "addr-sep";
      sep.textContent = "·";
      const macSpan = document.createElement("span");
      macSpan.textContent = dev.mac_address || "—";
      addrs.append(ipSpan, sep, macSpan);

      left.append(nameRow, addrs);

      const pkt = document.createElement("span");
      pkt.className = "packet-badge";
      pkt.textContent = formatPackets(dev.packets);

      item.append(left, pkt);
      listEl.appendChild(item);
    }
  };

  const loadNetworkPreviewFallback = async () => {
    try {
      const res = await fetch("/api/network/devices?limit=3", {
        cache: "no-store",
      });
      if (res.ok) renderNetworkPreview(await res.json());
    } catch {}
  };

  theme(localStorage.getItem("smartclass_theme") || "light");
  updateAdmin();
  startPolling();
  connectSocket();
  loadNetworkPreviewFallback();
  loadAlerts();
  setInterval(loadAlerts, 15000);
  setInterval(markStale, 1000);
});
