// Exercise the production renderer with real HTML IDs and mocked browser I/O.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'static/index.html'), 'utf8');
const elements = new Map();
for (const [, id] of html.matchAll(/id="([^"]+)"/g)) {
  assert(!elements.has(id), `Duplicate HTML ID ${id}`);
  elements.set(id, {
    textContent: '', style: {}, innerHTML: '',
    classList: { values: new Set(), add(value) {this.values.add(value);}, remove(value) {this.values.delete(value);} },
    addEventListener() {}, getContext() { return {}; },
  });
}
let init;
let socket;
const charts = [];
const errors = [];
const storage = {getItem() {return null;}, setItem() {}, removeItem() {}};
const context = {
  document: {
    getElementById(id) {return elements.get(id) || null;},
    addEventListener(_, callback) {init = callback;},
    querySelectorAll() {return [];},
    documentElement: {setAttribute() {}, removeAttribute() {}},
  },
  window: {location: {protocol: 'http:', host: 'pi.local:8000'},
    matchMedia() {return {matches: false, addEventListener() {}};}},
  Chart: class {
    constructor(_, config) {Object.assign(this, config); charts.push(this);}
    update() {}
  },
  WebSocket: class {constructor() {socket = this;}},
  fetch: async () => ({ok: true, json: async () => []}),
  localStorage: storage, sessionStorage: storage,
  setInterval() {}, clearInterval() {}, setTimeout() {},
  console: {error(...args) {errors.push(args);}, warn() {}},
};
vm.runInNewContext(fs.readFileSync(path.join(root, 'static/app.js'), 'utf8'), context);
init();
const data = {
  timestamp: '2026-12-06 11:22:33', cycle: 3,
  sensors: {mq2_gas: {value: true, reading: 'GAS_DETECTED', interface: 'GPIO 2 DO', status: 'CRITICAL_ALERT'}},
  outputs: {buzzer: true, alarm_active: true, red_led: null, green_led: null, yellow_led: null},
  display: {status: 'ONLINE'},
  fire_risk: {label: 'SMOKE_HEAT_ANOMALY', score: null, model_version: 'digital-rules-1.0', latency_ms: 0},
};
socket.onmessage({data: JSON.stringify(data)});
assert.deepEqual(errors, []);
assert.equal(elements.get('val_mq2_gas').textContent, 'GAS_DETECTED');
assert.equal(elements.get('iface_mq2_gas').textContent, 'GPIO 2 DO');
assert.equal(elements.get('fireRiskScore').textContent, 'Rule-based');
assert.equal(elements.get('fireLatency').textContent, '0 ms');
assert.equal(elements.get('oledStatus').textContent, 'ONLINE');
assert.equal(elements.get('lblBuzzer').textContent, 'ALARM ACTIVE!');
assert.equal(charts[1].data.datasets[0].data.at(-1), 1);
assert.equal(charts[1].options.scales.y.max, 1);
// A confirmation beep must never appear as a fire alarm.
data.outputs.alarm_active = false;
data.fire_risk.label = 'NORMAL';
socket.onmessage({data: JSON.stringify(data)});
assert.equal(elements.get('lblBuzzer').textContent, 'BEEP');
assert(elements.get('criticalAlarmBanner').classList.values.has('hidden'));
data.sensors.mq2_gas.value = null;
socket.onmessage({data: JSON.stringify(data)});
assert.equal(charts[1].data.datasets[0].data.at(-1), null);
for (const id of ['ledRed', 'ledGreen', 'ledYellow', 'btnToggleRed', 'btnToggleGreen', 'btnToggleYellow', 'simRfidInput', 'btnSimCard']) {
  assert(!elements.has(id), `Removed hardware control still shown: ${id}`);
}
console.log('Dashboard rendering checks passed: digital gas, no LEDs, OLED status, rule-based analysis.');
