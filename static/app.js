// app.js - High-Performance Real-Time WebSocket & REST Telemetry Controller
document.addEventListener("DOMContentLoaded", () => {
  // DOM References
  const connBadge = document.getElementById("connBadge");
  const connStatusText = document.getElementById("connStatusText");
  const cycleNum = document.getElementById("cycleNum");
  const sysTime = document.getElementById("sysTime");
  
  // Actuator references
  const ledRed = document.getElementById("ledRed");
  const ledYellow = document.getElementById("ledYellow");
  const ledGreen = document.getElementById("ledGreen");
  const lblLedRed = document.getElementById("lblLedRed");
  const lblLedYellow = document.getElementById("lblLedYellow");
  const lblLedGreen = document.getElementById("lblLedGreen");
  const buzzerIndicator = document.getElementById("buzzerIndicator");
  const lblBuzzer = document.getElementById("lblBuzzer");
  const buzzerIcon = document.getElementById("buzzerIcon");
  
  // Fire & Safety references
  const criticalAlarmBanner = document.getElementById("criticalAlarmBanner");
  const btnSilenceAlarm = document.getElementById("btnSilenceAlarm");
  const fireRiskLabel = document.getElementById("fireRiskLabel");
  const fireRiskScore = document.getElementById("fireRiskScore");
  const fireLatency = document.getElementById("fireLatency");
  const fireRiskBar = document.getElementById("fireRiskBar");
  const fireModelVersion = document.getElementById("fireModelVersion");

  // Wi-Fi references
  const wifiRssi = document.getElementById("wifiRssi");
  const wifiPackets = document.getElementById("wifiPackets");
  const wifiRetries = document.getElementById("wifiRetries");
  const wifiAnomalyLabel = document.getElementById("wifiAnomalyLabel");
  const wifiModelVersion = document.getElementById("wifiModelVersion");

  // Attendance references
  const presentCount = document.getElementById("presentCount");
  const lastScanMsg = document.getElementById("lastScanMsg");
  const classId = document.getElementById("classId");
  const simRfidInput = document.getElementById("simRfidInput");
  const btnSimCard = document.getElementById("btnSimCard");

  // Admin Modal references
  const btnAdminUnlock = document.getElementById("btnAdminUnlock");
  const adminModal = document.getElementById("adminModal");
  const btnCloseModal = document.getElementById("btnCloseModal");
  const btnCancelAdmin = document.getElementById("btnCancelAdmin");
  const btnSaveAdminKey = document.getElementById("btnSaveAdminKey");
  const adminKeyInput = document.getElementById("adminKeyInput");
  const adminLockIcon = document.getElementById("adminLockIcon");
  const adminLockText = document.getElementById("adminLockText");
  const adminKeyError = document.getElementById("adminKeyError");
  const adminKeySuccess = document.getElementById("adminKeySuccess");

  // Admin Toolbar references
  const adminToolbar = document.getElementById("adminToolbar");
  const btnToggleRed = document.getElementById("btnToggleRed");
  const btnToggleYellow = document.getElementById("btnToggleYellow");
  const btnToggleGreen = document.getElementById("btnToggleGreen");
  const btnBeepBuzzer = document.getElementById("btnBeepBuzzer");
  const btnLockAdmin = document.getElementById("btnLockAdmin");

  // Actuator toggle states for manual testing
  let manualRedState = false;
  let manualYellowState = false;
  let manualGreenState = false;

  // Alerts references
  const alertsContainer = document.getElementById("alertsContainer");
  const btnRefreshAlerts = document.getElementById("btnRefreshAlerts");

  // Internal State
  let ws = null;
  let pollInterval = null;
  let activeAlerts = [];
  let prevValues = {};

  // Check saved Admin API Key
  function getAdminKey() {
    return sessionStorage.getItem("smartclass_admin_key") || "";
  }
  function updateAdminUI() {
    const key = getAdminKey();
    if (key) {
      adminLockIcon.textContent = "🔓";
      adminLockText.textContent = "Admin Active";
      btnAdminUnlock.classList.add("btn-primary");
      btnAdminUnlock.classList.remove("btn-secondary");
      if (adminToolbar) adminToolbar.classList.remove("hidden");
    } else {
      adminLockIcon.textContent = "🔒";
      adminLockText.textContent = "Admin Mode";
      btnAdminUnlock.classList.remove("btn-primary");
      btnAdminUnlock.classList.add("btn-secondary");
      if (adminToolbar) adminToolbar.classList.add("hidden");
    }
  }
  updateAdminUI();

  // --- Real-Time Charts Setup (Chart.js) ---
  const MAX_POINTS = 25;
  const chartLabels = [];
  const tempData = [];
  const humData = [];
  const gasData = [];

  const envCtx = document.getElementById("envChart").getContext("2d");
  const envChart = new Chart(envCtx, {
    type: "line",
    data: {
      labels: chartLabels,
      datasets: [
        {
          label: "Temperature (°C)",
          data: tempData,
          borderColor: "#ef4444",
          backgroundColor: "rgba(239, 68, 68, 0.1)",
          borderWidth: 2,
          tension: 0.3,
          fill: true
        },
        {
          label: "Humidity (% RH)",
          data: humData,
          borderColor: "#06b6d4",
          backgroundColor: "rgba(6, 182, 212, 0.1)",
          borderWidth: 2,
          tension: 0.3,
          fill: true
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 400 },
      scales: {
        x: { grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#8b9bb4", font: { size: 10 } } },
        y: { grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#8b9bb4" } }
      },
      plugins: { legend: { labels: { color: "#f0f4f8" } } }
    }
  });

  const gasCtx = document.getElementById("gasChart").getContext("2d");
  const gasChart = new Chart(gasCtx, {
    type: "line",
    data: {
      labels: chartLabels,
      datasets: [
        {
          label: "Gas Voltage (V)",
          data: gasData,
          borderColor: "#f59e0b",
          backgroundColor: "rgba(245, 158, 11, 0.15)",
          borderWidth: 2,
          tension: 0.3,
          fill: true
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 400 },
      scales: {
        x: { grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#8b9bb4", font: { size: 10 } } },
        y: { min: 0, max: 4.0, grid: { color: "rgba(255, 255, 255, 0.05)" }, ticks: { color: "#8b9bb4" } }
      },
      plugins: { legend: { labels: { color: "#f0f4f8" } } }
    }
  });

  function updateCharts(timeStr, tVal, hVal, gVal) {
    if (chartLabels.length >= MAX_POINTS) {
      chartLabels.shift();
      tempData.shift();
      humData.shift();
      gasData.shift();
    }
    const labelTime = timeStr.split(" ")[1] || timeStr;
    chartLabels.push(labelTime);
    tempData.push(tVal !== null ? tVal : null);
    humData.push(hVal !== null ? hVal : null);
    gasData.push(gVal !== null ? gVal : null);

    envChart.update("none");
    gasChart.update("none");
  }

  // --- Dynamic DOM State Renderer ---
  function renderTelemetry(data) {
    if (!data || !data.sensors) return;

    // Header metrics
    cycleNum.textContent = `#${data.cycle || 0}`;
    sysTime.textContent = (data.timestamp || "").split(" ")[1] || data.timestamp;

    // 1. Sensor Table Rows
    const s = data.sensors;
    updateSensorRow("dht11_temp", s.dht11_temp);
    updateSensorRow("dht11_hum", s.dht11_hum);
    updateSensorRow("mq2_gas", s.mq2_gas);
    updateSensorRow("pir_motion", s.pir_motion);
    updateSensorRow("sound_sensor", s.sound_sensor);
    updateSensorRow("flame_sensor", s.flame_sensor);
    updateSensorRow("ldr_light", s.ldr_light);
    updateSensorRow("rfid_card", s.rfid_card);

    // 2. Hardware Output Virtual Actuators
    const out = data.outputs || {};
    updateActuator(ledRed, lblLedRed, out.red_led, "CRITICAL FIRE", "OFF");
    updateActuator(ledYellow, lblLedYellow, out.yellow_led, "WARNING ON", "OFF");
    updateActuator(ledGreen, lblLedGreen, out.green_led, "ALL SAFE", "OFF");
    
    if (out.buzzer) {
      buzzerIndicator.classList.add("buzzer-active");
      lblBuzzer.textContent = "ALARM ACTIVE!";
      lblBuzzer.style.color = "#ef4444";
      buzzerIcon.textContent = "🔔";
    } else {
      buzzerIndicator.classList.remove("buzzer-active");
      lblBuzzer.textContent = "MUTED";
      lblBuzzer.style.color = "#8b9bb4";
      buzzerIcon.textContent = "🔕";
    }

    // 3. TinyML Fire Safety
    const fire = data.fire_risk || {};
    fireRiskLabel.textContent = fire.label || "NORMAL";
    fireRiskLabel.className = `risk-badge risk-${getRiskClass(fire.label)}`;
    fireRiskScore.textContent = `${Math.round((fire.score || 0) * 100)}%`;
    fireLatency.textContent = `${fire.latency_ms || 0.5} ms`;
    fireModelVersion.textContent = fire.model_version || "rules-1.0";
    
    const pct = fire.label === "HIGH_FIRE_RISK" ? 100 : (fire.label === "SMOKE_HEAT_ANOMALY" ? 65 : 20);
    fireRiskBar.style.width = `${pct}%`;
    fireRiskBar.className = `progress-bar bar-${getRiskClass(fire.label)}`;

    // Critical Banner toggle
    if (fire.label === "HIGH_FIRE_RISK" || out.buzzer) {
      criticalAlarmBanner.classList.remove("hidden");
    } else {
      criticalAlarmBanner.classList.add("hidden");
    }

    // 4. Wi-Fi Telemetry
    const wifi = data.wifi_anomaly || {};
    const wm = wifi.metrics || {};
    wifiRssi.textContent = wm.rssi !== null ? `${wm.rssi} dBm` : "--";
    wifiPackets.textContent = `${wm.packet_rate || 0.0} pkt/s`;
    wifiRetries.textContent = `${Math.round((wm.retry_rate || 0.0) * 100)}%`;
    wifiAnomalyLabel.textContent = wifi.label || "NORMAL";
    wifiAnomalyLabel.className = `risk-badge risk-${getRiskClass(wifi.label)}`;
    wifiModelVersion.textContent = wifi.model_version || "zscore-1.0";

    // 5. Attendance & Student Details
    const att = data.attendance || {};
    presentCount.textContent = att.present_count || 0;
    lastScanMsg.textContent = att.last_scan_message || "Ready for card taps";
    classId.textContent = att.class_id || "BCT-3A";

    const lastStudent = att.last_student;
    if (lastStudent && lastStudent.name) {
      const studentNameVal = document.getElementById("studentNameVal");
      const studentIdVal = document.getElementById("studentIdVal");
      const studentClassVal = document.getElementById("studentClassVal");
      const studentTimeVal = document.getElementById("studentTimeVal");

      if (studentNameVal) studentNameVal.textContent = lastStudent.name;
      if (studentIdVal) studentIdVal.textContent = `${lastStudent.student_id || "--"} (${lastStudent.uid || ""})`;
      if (studentClassVal) studentClassVal.textContent = lastStudent.class_id || att.class_id || "BCT-3A";
      if (studentTimeVal) studentTimeVal.textContent = lastStudent.time || "--";
    }

    // 6. Update Real-Time Charts
    updateCharts(
      data.timestamp,
      s.dht11_temp ? s.dht11_temp.value : null,
      s.dht11_hum ? s.dht11_hum.value : null,
      s.mq2_gas ? s.mq2_gas.voltage : null
    );
  }

  function updateSensorRow(key, sensorData) {
    if (!sensorData) return;
    const valEl = document.getElementById(`val_${key}`);
    const statEl = document.getElementById(`stat_${key}`);
    const rowEl = document.getElementById(`row_${key}`);
    const ifaceEl = document.getElementById(`iface_${key}`);

    if (valEl) {
      const curReading = sensorData.reading || "--";
      if (prevValues[key] !== curReading) {
        valEl.textContent = curReading;
        prevValues[key] = curReading;
        rowEl.classList.add("row-flash");
        setTimeout(() => rowEl.classList.remove("row-flash"), 500);
      }
    }
    if (ifaceEl && sensorData.interface) {
      ifaceEl.textContent = sensorData.interface;
    }
    if (statEl) {
      statEl.textContent = sensorData.status || "ONLINE";
      statEl.className = `status-pill pill-${getStatusClass(sensorData.status)}`;
    }
  }

  function updateActuator(el, labelEl, isActive, activeText, inactiveText) {
    if (isActive) {
      el.classList.add("led-active");
      labelEl.textContent = activeText;
      labelEl.style.color = "#f0f4f8";
    } else {
      el.classList.remove("led-active");
      labelEl.textContent = inactiveText;
      labelEl.style.color = "#8b9bb4";
    }
  }

  function getStatusClass(status) {
    switch (status) {
      case "ONLINE": return "online";
      case "WAITING": return "waiting";
      case "RETRYING": return "retrying";
      case "READY":
      case "CARD_DETECTED": return "ready";
      case "CRITICAL_ALERT": return "alert";
      default: return "waiting";
    }
  }

  function getRiskClass(label) {
    if (label === "HIGH_FIRE_RISK" || label === "SUSPICIOUS_ACTIVITY") return "critical";
    if (label === "SMOKE_HEAT_ANOMALY" || label === "INTERFERENCE") return "warning";
    return "normal";
  }

  // --- WebSocket Connection Management ---
  function initWebSocket() {
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${protocol}//${window.location.host}/ws/telemetry`;

    connBadge.className = "badge badge-connecting";
    connStatusText.textContent = "CONNECTING WS...";

    try {
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        connBadge.className = "badge badge-live";
        connStatusText.textContent = "WEBSOCKET LIVE (100% Dynamic)";
        if (pollInterval) {
          clearInterval(pollInterval);
          pollInterval = null;
        }
      };

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          renderTelemetry(data);
        } catch (e) {
          console.error("WS parse error", e);
        }
      };

      ws.onclose = () => {
        connBadge.className = "badge badge-polling";
        connStatusText.textContent = "POLLING FALLBACK (1s)";
        startPollingFallback();
        // Reconnect attempt in 3s
        setTimeout(initWebSocket, 3000);
      };

      ws.onerror = () => {
        ws.close();
      };
    } catch (e) {
      startPollingFallback();
    }
  }

  // Fallback REST polling if WebSocket is blocked or disconnected
  function startPollingFallback() {
    if (pollInterval) return;
    pollInterval = setInterval(async () => {
      try {
        const res = await fetch("/api/telemetry/live");
        if (res.ok) {
          const data = await res.json();
          renderTelemetry(data);
        }
      } catch (err) {
        console.warn("Polling error", err);
      }
    }, 1200);
  }

  // --- Alerts Loading & Acknowledgment ---
  async function loadAlerts() {
    try {
      const res = await fetch("/api/alerts?status_filter=active&limit=10");
      if (res.ok) {
        activeAlerts = await res.json();
        renderAlerts(activeAlerts);
      }
    } catch (err) {
      console.warn("Alerts load error", err);
    }
  }

  function renderAlerts(alerts) {
    if (!alerts || alerts.length === 0) {
      alertsContainer.innerHTML = '<div class="empty-alerts">No active safety alerts. All classroom systems nominal.</div>';
      return;
    }
    alertsContainer.innerHTML = "";
    alerts.forEach((alert) => {
      const row = document.createElement("div");
      row.className = `alert-row ${alert.severity || "low"}`;
      row.innerHTML = `
        <div class="alert-info">
          <span class="alert-msg">[${alert.type}] ${alert.message}</span>
          <span class="alert-time">${alert.timestamp} • Source: ${alert.source}</span>
        </div>
        <button class="btn btn-sm btn-secondary btn-ack" data-id="${alert.alert_id}">Acknowledge</button>
      `;
      alertsContainer.appendChild(row);
    });

    // Wire acknowledge buttons
    document.querySelectorAll(".btn-ack").forEach((btn) => {
      btn.addEventListener("click", () => acknowledgeAlert(btn.dataset.id));
    });
  }

  async function acknowledgeAlert(alertId) {
    const adminKey = getAdminKey();
    if (!adminKey) {
      openAdminModal();
      return;
    }

    try {
      const res = await fetch(`/api/alerts/${alertId}/acknowledge`, {
        method: "POST",
        headers: { "X-API-Key": adminKey }
      });
      if (res.ok) {
        loadAlerts();
      } else if (res.status === 401) {
        alert("Invalid Admin Key. Please re-enter Admin Mode.");
        sessionStorage.removeItem("smartclass_admin_key");
        updateAdminUI();
        openAdminModal();
      }
    } catch (err) {
      alert("Failed to acknowledge alert: " + err);
    }
  }

  btnSilenceAlarm.addEventListener("click", () => {
    if (activeAlerts.length > 0) {
      acknowledgeAlert(activeAlerts[0].alert_id);
    } else {
      openAdminModal();
    }
  });

  btnRefreshAlerts.addEventListener("click", loadAlerts);

  // --- Manual RFID Card Simulation (Admin Mode) ---
  btnSimCard.addEventListener("click", async () => {
    const uid = simRfidInput.value.trim().toUpperCase();
    if (!uid) {
      alert("Please enter a hex UID (e.g. E4A10B3F)");
      return;
    }
    const adminKey = getAdminKey();
    if (!adminKey) {
      openAdminModal();
      return;
    }

    try {
      const res = await fetch("/api/rfid/scan", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": adminKey
        },
        body: JSON.stringify({ uid, class_id: "BCT-3A" })
      });
      if (res.ok) {
        const out = await res.json();
        simRfidInput.value = "";
      } else if (res.status === 401) {
        alert("Admin authorization failed. Please unlock Admin Mode.");
        openAdminModal();
      }
    } catch (err) {
      alert("Card scan failed: " + err);
    }
  });

  // --- Admin Modal Handlers ---
  function openAdminModal() {
    adminModal.classList.remove("hidden");
    adminKeyInput.value = getAdminKey();
    if (adminKeyError) adminKeyError.classList.add("hidden");
    if (adminKeySuccess) adminKeySuccess.classList.add("hidden");
    adminKeyInput.focus();
  }
  function closeAdminModal() {
    adminModal.classList.add("hidden");
  }

  btnAdminUnlock.addEventListener("click", openAdminModal);
  btnCloseModal.addEventListener("click", closeAdminModal);
  btnCancelAdmin.addEventListener("click", closeAdminModal);

  // Instant server verification on Unlock click
  btnSaveAdminKey.addEventListener("click", async () => {
    const entered = adminKeyInput.value.trim();
    if (!entered) {
      if (adminKeyError) {
        adminKeyError.textContent = "Please enter an Admin Key";
        adminKeyError.classList.remove("hidden");
      }
      return;
    }

    try {
      btnSaveAdminKey.disabled = true;
      btnSaveAdminKey.textContent = "Verifying...";
      const res = await fetch("/api/admin/verify", {
        method: "POST",
        headers: { "X-API-Key": entered }
      });

      if (res.ok) {
        sessionStorage.setItem("smartclass_admin_key", entered);
        if (adminKeyError) adminKeyError.classList.add("hidden");
        if (adminKeySuccess) adminKeySuccess.classList.remove("hidden");
        updateAdminUI();
        setTimeout(() => {
          closeAdminModal();
          btnSaveAdminKey.disabled = false;
          btnSaveAdminKey.textContent = "Unlock Admin Mode";
        }, 600);
      } else {
        if (adminKeySuccess) adminKeySuccess.classList.add("hidden");
        if (adminKeyError) {
          adminKeyError.textContent = "❌ Invalid key, please enter correct key";
          adminKeyError.classList.remove("hidden");
        }
        btnSaveAdminKey.disabled = false;
        btnSaveAdminKey.textContent = "Unlock Admin Mode";
      }
    } catch (err) {
      if (adminKeyError) {
        adminKeyError.textContent = "Connection error verifying key: " + err;
        adminKeyError.classList.remove("hidden");
      }
      btnSaveAdminKey.disabled = false;
      btnSaveAdminKey.textContent = "Unlock Admin Mode";
    }
  });

  // Lock Admin
  if (btnLockAdmin) {
    btnLockAdmin.addEventListener("click", () => {
      sessionStorage.removeItem("smartclass_admin_key");
      updateAdminUI();
    });
  }

  // --- Hardware Actuator Test Controls (Admin Toolbar) ---
  async function sendActuatorCommand(actuator, state) {
    const key = getAdminKey();
    if (!key) return;
    try {
      await fetch("/api/actuators/control", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": key
        },
        body: JSON.stringify({ actuator, state })
      });
    } catch (err) {
      console.warn("Actuator command error", err);
    }
  }

  if (btnToggleRed) {
    btnToggleRed.addEventListener("click", () => {
      manualRedState = !manualRedState;
      sendActuatorCommand("red_led", manualRedState);
      btnToggleRed.textContent = manualRedState ? "Turn Red LED OFF" : "Toggle Red LED";
    });
  }

  if (btnToggleYellow) {
    btnToggleYellow.addEventListener("click", () => {
      manualYellowState = !manualYellowState;
      sendActuatorCommand("yellow_led", manualYellowState);
      btnToggleYellow.textContent = manualYellowState ? "Turn Yellow LED OFF" : "Toggle Yellow LED";
    });
  }

  if (btnToggleGreen) {
    btnToggleGreen.addEventListener("click", () => {
      manualGreenState = !manualGreenState;
      sendActuatorCommand("green_led", manualGreenState);
      btnToggleGreen.textContent = manualGreenState ? "Turn Green LED OFF" : "Toggle Green LED";
    });
  }

  if (btnBeepBuzzer) {
    btnBeepBuzzer.addEventListener("click", () => {
      sendActuatorCommand("buzzer", true);
      setTimeout(() => sendActuatorCommand("buzzer", false), 600);
    });
  }

  // Start everything
  initWebSocket();
  loadAlerts();
});
