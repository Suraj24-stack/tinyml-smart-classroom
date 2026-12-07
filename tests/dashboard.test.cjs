const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const root = path.resolve(__dirname, "..");
const html = fs.readFileSync(path.join(root, "static/index.html"), "utf8");
const source = fs.readFileSync(path.join(root, "static/app.js"), "utf8");
const fixture = {
  timestamp: "2026-12-07 10:00:00",
  cycle: 1,
  system_status: "ONLINE",
  server: { hostname: "BMAMBA1", hardware_available: true },
  sensors: {
    dht11_temp: {
      value: 25.2,
      status: "ONLINE",
      reading: "25.2",
      sample_age_seconds: 0,
    },
    dht11_hum: { value: 62.1, status: "ONLINE", reading: "62.1" },
    mq2_gas: {
      value: false,
      status: "ONLINE",
      reading: "CLEAR",
      interface: "GPIO 2 DO",
    },
    rfid_card: { reader_status: "ONLINE", status: "READY" },
    flame_sensor: { value: false, status: "ONLINE", reading: "NORMAL" },
    ldr_light: { value: true, status: "ONLINE", reading: "DARK" },
    pir_motion: { value: false, status: "ONLINE", reading: "CLEAR" },
    sound_sensor: { value: false, status: "ONLINE", reading: "QUIET" },
  },
  outputs: { buzzer: false, alarm_active: false },
  display: { status: "ONLINE" },
  attendance: {},
  wifi_anomaly: {},
};
const flush = () => new Promise((resolve) => setImmediate(resolve));
function harness(withChart = true) {
  const nodes = new Map(),
    documentEvents = new Map(),
    windowEvents = new Map();
  const requests = [],
    intervals = new Map(),
    charts = [],
    errors = [];
  let init,
    socket,
    timerId = 0,
    uuid = 0,
    now = 1000;
  function node() {
    const handlers = new Map();
    return {
      textContent: "",
      value: "",
      style: {},
      dataset: {},
      children: [],
      classList: {
        values: new Set(),
        contains(v) {
          return this.values.has(v);
        },
        add(v) {
          this.values.add(v);
        },
        remove(v) {
          this.values.delete(v);
        },
        toggle(v, force) {
          const on = force ?? !this.values.has(v);
          if (on) this.values.add(v);
          else this.values.delete(v);
        },
      },
      addEventListener(name, fn) {
        handlers.set(name, fn);
      },
      emit(name, values = {}) {
        return handlers.get(name)?.({
          type: name,
          button: 0,
          preventDefault() {},
          ...values,
        });
      },
      setAttribute(name, value) {
        this[name] = value;
      },
      setPointerCapture() {},
      focus() {},
      getContext() {
        return {};
      },
      replaceChildren() {
        this.children = [];
      },
      appendChild(child) {
        this.children.push(child);
      },
      append(...children) {
        this.children.push(...children);
      },
    };
  }
  for (const [tag, id] of html.matchAll(/<[^>]*\bid="([^"]+)"[^>]*>/g)) {
    assert(!nodes.has(id), `Duplicate ID ${id}`);
    const item = node();
    const classes = tag.match(/class="([^"]+)"/);
    if (classes) for (const c of classes[1].split(" ")) item.classList.add(c);
    nodes.set(id, item);
  }
  const classes = { ".temperature-card": node(), ".humidity-card": node() };
  const session = new Map(),
    local = new Map();
  const storage = (map) => ({
    getItem: (k) => map.get(k) || null,
    setItem: (k, v) => map.set(k, v),
    removeItem: (k) => map.delete(k),
  });
  const document = {
    visibilityState: "visible",
    getElementById: (id) => nodes.get(id) || null,
    querySelector: (selector) => classes[selector] || null,
    createElement: (tag) => Object.assign(node(), { tagName: tag }),
    addEventListener(name, fn) {
      if (name === "DOMContentLoaded") init = fn;
      else documentEvents.set(name, fn);
    },
    documentElement: { dataset: {} },
  };
  const context = {
    document,
    Date: { now: () => now },
    Math,
    window: {
      location: { protocol: "http:", host: "pi.local:8000" },
      crypto: { randomUUID: () => `hold-${++uuid}` },
      addEventListener: (name, fn) => windowEvents.set(name, fn),
    },
    WebSocket: class {
      constructor() {
        socket = this;
      }
      close() {
        this.onclose?.();
      }
    },
    fetch: async (url, options = {}) => {
      requests.push({ url, ...options });
      return {
        ok: true,
        status: 200,
        json: async () =>
          url.includes("/sensors/controls")
            ? {
                settings: {
                  motion_confirmation: 1,
                  sound_confirmation: 1,
                  motion_active_high: true,
                  sound_active_high: true,
                },
                sample_interval_seconds: 1.2,
              }
            : url === "/api/buzzer/alarm"
              ? {
                  alarm_active: true,
                  alarm_muted: JSON.parse(options.body).muted,
                  buzzer: !JSON.parse(options.body).muted,
                }
              : url.includes("/telemetry/")
                ? structuredClone(fixture)
                : [
                    {
                      type: "TEST_ALERT",
                      message: "Recorded event",
                      timestamp: "10:00:00",
                    },
                  ],
      };
    },
    localStorage: storage(local),
    sessionStorage: storage(session),
    setInterval(fn, ms) {
      const id = ++timerId;
      intervals.set(id, { fn, ms });
      return id;
    },
    clearInterval: (id) => intervals.delete(id),
    setTimeout: () => ++timerId,
    clearTimeout() {},
    console: {
      error(...args) {
        errors.push(args);
      },
      warn() {},
    },
  };
  if (withChart)
    context.Chart = class {
      constructor(_, config) {
        Object.assign(this, config);
        charts.push(this);
      }
      update() {}
    };
  vm.runInNewContext(source, context);
  init();
  return {
    nodes,
    requests,
    intervals,
    charts,
    errors,
    document,
    session,
    advance(ms) {
      now += ms;
    },
    message(data) {
      socket.onmessage({ data: JSON.stringify(data) });
    },
    fireInterval(ms) {
      for (const item of [...intervals.values()]) if (item.ms === ms) item.fn();
    },
    windowEvent(name) {
      windowEvents.get(name)?.();
    },
    documentEvent(name, event = {}) {
      documentEvents.get(name)?.(event);
    },
  };
}
(async () => {
  const h = harness();
  await flush();
  assert.equal(h.nodes.get("temperatureValue").textContent, "25.2");
  assert.equal(h.nodes.get("humidityValue").textContent, "62.1");
  assert.equal(h.nodes.get("gasStatus").textContent, "No gas detected");
  assert.equal(h.nodes.get("flameStatus").textContent, "No flame detected");
  assert.equal(h.nodes.get("lightStatus").textContent, "Nighttime");
  assert.equal(h.nodes.get("lightCard").dataset.state, "night");
  assert.equal(h.nodes.get("motionStatus").textContent, "No motion");
  assert.equal(h.nodes.get("soundStatus").textContent, "Quiet");
  const triggered = structuredClone(fixture);
  triggered.sensors.ldr_light.value = false;
  triggered.sensors.flame_sensor.value = true;
  triggered.sensors.flame_sensor.status = "CRITICAL_ALERT";
  triggered.sensors.pir_motion.value = true;
  triggered.sensors.sound_sensor.value = true;
  h.message(triggered);
  assert.equal(h.nodes.get("lightStatus").textContent, "Daytime");
  assert.equal(h.nodes.get("flameStatus").textContent, "Flame detected");
  assert.equal(h.nodes.get("flameCard").dataset.state, "detected");
  assert.equal(h.nodes.get("motionStatus").textContent, "Motion detected");
  assert.equal(h.nodes.get("soundStatus").textContent, "Sound detected");
  triggered.sensors.ldr_light = { value: null, status: "ERROR" };
  triggered.sensors.flame_sensor = { value: false, status: "ERROR" };
  h.message(triggered);
  assert.equal(h.nodes.get("lightStatus").textContent, "Unavailable");
  assert.equal(h.nodes.get("flameStatus").textContent, "Unavailable");
  h.message(fixture);
  assert.equal(h.nodes.get("serverHost").textContent, "BMAMBA1");
  assert(h.nodes.get("previewNotice").classList.values.has("hidden"));
  assert.deepEqual(h.errors, []);
  for (const id of ["systemSummary", "oledStatus", "readerStatus"])
    assert(!h.nodes.has(id));
  assert(!html.includes("Acknowledge"));
  assert.equal(h.nodes.get("alertsContainer").children[0].children.length, 3);
  assert(
    h.nodes
      .get("alertsContainer")
      .children[0].children.every((n) => n.tagName !== "button"),
  );
  assert.equal(h.charts[0].data.datasets[0].data.at(-1), 25.2);
  assert.equal(h.charts.length, 2);
  assert.equal(h.charts[1].data.datasets[0].data.at(-1), 62.1);
  assert.equal(h.nodes.get("temperatureHistoryValue").textContent, "25.2 °C");
  assert.equal(h.nodes.get("humidityHistoryValue").textContent, "62.1 % RH");
  assert.equal(h.nodes.get("temperatureStatus").textContent, "");
  assert.equal(h.nodes.get("humidityStatus").textContent, "");
  assert(!html.includes('id="envChart"'));
  assert(!html.includes('id="temperatureAge"'));
  assert(!html.includes('id="humidityAge"'));
  const humidityTooltip = h.charts[1].options.plugins.tooltip.callbacks.label;
  assert.equal(
    humidityTooltip({ dataset: { label: "Humidity" }, parsed: { y: 53.6 } }),
    "Humidity: 53.6 % RH",
  );
  assert.equal(h.nodes.get("attendanceTitle").textContent, "Ready for card");
  const scanned = structuredClone(fixture);
  scanned.sensors.rfid_card.source = "physical_reader";
  scanned.sensors.rfid_card.status = "CARD_DETECTED";
  scanned.attendance = {
    present_count: 1,
    last_student: {
      name: "Test Student",
      student_id: "S1",
      status: "PRESENT",
      time: "10:01:00",
    },
  };
  h.message(scanned);
  assert.equal(
    h.nodes.get("attendanceTitle").textContent,
    "Welcome, Test Student!",
  );
  assert.equal(h.nodes.get("lastScanMsg").textContent, "Attendance recorded.");
  assert.equal(h.nodes.get("presentCount").textContent, 1);
  scanned.attendance.last_scan_message = "Already Checked In: Test Student";
  h.message(scanned);
  assert.equal(
    h.nodes.get("attendanceTitle").textContent,
    "Welcome, Test Student!",
  );
  assert.equal(
    h.nodes.get("lastScanMsg").textContent,
    "Already checked in today.",
  );
  scanned.sensors.rfid_card.status = "READY";
  h.message(scanned);
  assert.equal(h.nodes.get("attendanceTitle").textContent, "Ready for card");
  scanned.sensors.rfid_card.status = "CARD_DETECTED";
  scanned.attendance.last_student = {
    name: "Unknown Card",
    uid: "BAD12345",
    status: "UNREGISTERED",
    time: "10:02:00",
  };
  h.message(scanned);
  assert.equal(h.nodes.get("attendanceTitle").textContent, "Invalid card");
  assert.equal(h.nodes.get("studentNameVal").textContent, "");
  assert.equal(h.nodes.get("presentCount").textContent, 1);
  scanned.sensors.rfid_card.reader_status = "OFFLINE";
  h.message(scanned);
  assert.equal(
    h.nodes.get("attendanceTitle").textContent,
    "Reader unavailable",
  );
  delete scanned.sensors.rfid_card.reader_status;
  h.message(scanned);
  assert.equal(h.nodes.get("attendanceTitle").textContent, "Reader unverified");
  h.message(fixture);
  const alarm = structuredClone(fixture);
  alarm.outputs.alarm_active = true;
  alarm.outputs.buzzer = true;
  alarm.outputs.alarm_muted = false;
  h.message(alarm);
  h.nodes.get("btnSilenceAlarm").emit("click");
  await flush();
  assert(!h.requests.some((r) => r.url === "/api/buzzer/alarm"));
  h.session.set("smartclass_admin_key", "test-key");
  h.nodes.get("btnSilenceAlarm").emit("click");
  await flush();
  assert.equal(JSON.parse(h.requests.at(-1).body).muted, true);
  assert.equal(h.nodes.get("btnSilenceAlarm").textContent, "Turn on buzzer");
  assert(!h.nodes.get("criticalAlarmBanner").classList.values.has("hidden"));
  assert.equal(h.nodes.get("buzzerMode").textContent, "Buzzer off");
  h.nodes.get("btnSilenceAlarm").emit("click");
  await flush();
  assert.equal(JSON.parse(h.requests.at(-1).body).muted, false);
  assert.equal(h.nodes.get("btnSilenceAlarm").textContent, "Turn off buzzer");
  h.nodes.get("btnSensorControls").emit("click");
  await flush();
  assert(!h.nodes.get("sensorControlsModal").classList.values.has("hidden"));
  h.nodes.get("soundConfirmation").value = "3";
  h.nodes.get("soundActiveHigh").value = "false";
  h.nodes.get("sensorControlsForm").emit("submit");
  await flush();
  assert.equal(h.requests.at(-1).method, "PUT");
  assert.equal(JSON.parse(h.requests.at(-1).body).sound_confirmation, 3);
  assert.equal(JSON.parse(h.requests.at(-1).body).sound_active_high, false);
  h.documentEvent("keydown", { key: "Escape" });
  assert(h.nodes.get("sensorControlsModal").classList.values.has("hidden"));
  h.session.delete("smartclass_admin_key");
  h.message(fixture);
  assert(
    html.indexOf('id="temperatureValue"') <
      html.indexOf('id="sensorTableBody"'),
  );
  assert(!html.includes('id="gasChart"'));
  const next = structuredClone(fixture);
  next.cycle++;
  next.sensors.dht11_temp.value = null;
  next.sensors.dht11_temp.status = "RETRYING";
  next.sensors.dht11_hum.value = null;
  next.sensors.dht11_hum.status = "RETRYING";
  next.sensors.mq2_gas.value = true;
  next.sensors.mq2_gas.status = "CRITICAL_ALERT";
  next.outputs.alarm_active = true;
  next.outputs.buzzer = true;
  h.message(next);
  assert.equal(h.nodes.get("temperatureValue").textContent, "—");
  assert.equal(h.nodes.get("humidityValue").textContent, "—");
  assert.equal(h.nodes.get("gasStatus").textContent, "Gas detected");
  assert(!h.nodes.get("criticalAlarmBanner").classList.values.has("hidden"));
  assert.equal(h.charts[0].data.datasets[0].data.at(-1), null);
  assert.equal(h.charts[1].data.datasets[0].data.at(-1), null);
  h.message(fixture);
  const button = h.nodes.get("holdBuzzer");
  button.emit("pointerdown", { pointerId: 1 });
  await flush();
  assert(!h.nodes.get("adminModal").classList.values.has("hidden"));
  assert(!h.requests.some((r) => r.url === "/api/actuators/control"));
  h.session.set("smartclass_admin_key", "test-key");
  for (const event of [
    "pointerup",
    "pointercancel",
    "lostpointercapture",
    "blur",
  ]) {
    button.emit("pointerdown", { pointerId: 1 });
    h.fireInterval(400);
    button.emit(event);
    await flush();
    const commands = h.requests.filter(
      (r) => r.url === "/api/actuators/control",
    );
    assert.equal(JSON.parse(commands.at(-1).body).state, false);
    assert.equal(commands.at(-1).keepalive, true);
    assert.equal(button["aria-pressed"], "false");
  }
  button.emit("keydown", { key: " " });
  button.emit("keyup", { key: " " });
  await flush();
  assert.equal(JSON.parse(h.requests.at(-1).body).state, false);
  button.emit("pointerdown", { pointerId: 2 });
  h.windowEvent("pagehide");
  await flush();
  assert.equal(JSON.parse(h.requests.at(-1).body).state, false);
  button.emit("pointerdown", { pointerId: 3 });
  h.document.visibilityState = "hidden";
  h.documentEvent("visibilitychange");
  await flush();
  assert.equal(JSON.parse(h.requests.at(-1).body).state, false);
  const commands = h.requests
    .filter((r) => r.url === "/api/actuators/control")
    .map((r) => JSON.parse(r.body));
  assert(commands.every((c) => c.hold_id && c.actuator === "buzzer"));
  h.advance(6000);
  h.fireInterval(1000);
  assert.equal(h.nodes.get("temperatureValue").textContent, "—");
  assert.equal(h.nodes.get("gasStatus").textContent, "Sensor unavailable");
  assert.equal(h.nodes.get("lightStatus").textContent, "Unavailable");
  assert.equal(h.nodes.get("flameStatus").textContent, "Unavailable");
  const offlineChart = harness(false);
  await flush();
  assert.equal(offlineChart.nodes.get("temperatureValue").textContent, "25.2");
  assert(
    !offlineChart.nodes
      .get("temperatureChartUnavailable")
      .classList.values.has("hidden"),
  );
  assert(
    !offlineChart.nodes
      .get("humidityChartUnavailable")
      .classList.values.has("hidden"),
  );
  const preview = structuredClone(fixture);
  preview.server.hardware_available = false;
  offlineChart.message(preview);
  assert(
    !offlineChart.nodes.get("previewNotice").classList.values.has("hidden"),
  );
  for (const id of [
    "ledRed",
    "ledGreen",
    "ledYellow",
    "simRfidInput",
    "btnSimCard",
  ])
    assert(!h.nodes.has(id));
  console.log(
    "Dashboard checks passed: live cards, gas states, stale/missing data, hold/release/cancel/keyboard, auth and chart fallback.",
  );
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
