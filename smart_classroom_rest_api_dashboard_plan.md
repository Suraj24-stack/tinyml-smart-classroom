# Implementation Plan: 100% Dynamic Real-Time Sensor & Wi-Fi Telemetry via FastAPI Web Dashboard

## Goal Description
Build an end-to-end, **100% dynamic real-time telemetry system** powered by **FastAPI** on the Raspberry Pi 2 Model B. 

The system reads live data directly from the Pi's sensors (reproducing the terminal matrix in Screenshot 1), executes local TinyML inference for fire risk and Wi-Fi anomaly detection, writes to SQLite (`classroom.db`), and streams the data dynamically to a responsive Web Dashboard via **FastAPI REST API & WebSockets**.

Every value on the Web Dashboard—temperature, humidity, MQ-2 gas voltage, PIR motion, sound DO, flame DO, LDR light level, RFID card UID, Wi-Fi RSSI/retry rates, anomaly classifications, and physical LED/Buzzer output states—is **fully dynamic and continuously updated in real-time** without manual page reloads.

---

## User Review Required

> [!IMPORTANT]
> **Dynamic Data Flow Architecture**:
> 1. **Zero Static/Hardcoded Data**: The Web Dashboard connects directly to FastAPI via a **WebSocket stream (`/ws/telemetry`)** with an automatic fallback to high-frequency REST polling (`GET /api/telemetry/live` every 1s).
> 2. **Real-Time Pi Sensor Loop**: A background telemetry engine continuously polls the physical sensors (`hardware.py`), runs the Wi-Fi anomaly monitor (`wifi_monitor.py`), and executes the TinyML fire model (`fire_model.py`), instantly pushing each cycle's delta to all connected browser clients.
> 3. **Dual-Mode Execution (Pi Hardware vs. Development Emulation)**:
>    - On the Raspberry Pi: Directly accesses BCM GPIOs, SPI0 (MFRC522), USB/Wi-Fi serial (ESP8266 ADC), and `wlan0`.
>    - On Mac/PC Development: Automatically generates realistic dynamic mock telemetry if physical GPIO libraries are not present, allowing full testing of the API, WebSockets, and dashboard without hardware crashes.

---

## End-to-End Dynamic Architecture

```mermaid
flowchart TD
    subgraph PiHardware["Raspberry Pi 2 Live Hardware"]
        DHT["DHT11 (GPIO 4)"]
        MQ2["MQ-2 Gas / ESP8266 (USB/WiFi)"]
        PIR["PIR Motion (GPIO 6)"]
        SND["Sound DO (GPIO 13)"]
        FLM["Flame DO (GPIO 18)"]
        LDR["LDR DO (GPIO 19)"]
        RC522["RC522 RFID (SPI0 CE0)"]
        WIFI["Wi-Fi wlan0 Interface"]
        OUT["LEDs (Red/Yel/Grn) & Buzzer"]
    end

    subgraph DynamicEngine["Background Telemetry & Inference Engine (Python)"]
        LOOP["Telemetry Acquisition Loop (1-1.5s Cycle)<br/>Reads Sensors & Updates State"]
        FIRE_ML["Fire TinyML Classifier (fire_model.py)"]
        WIFI_ML["Wi-Fi Anomaly Classifier (wifi_monitor.py)"]
        CACHE["Thread-Safe In-Memory State Cache"]
        DB[(SQLite classroom.db)]
    end

    subgraph FastAPIServer["FastAPI Backend (api.py)"]
        WS_ENDPOINT["WebSocket /ws/telemetry<br/>(Live 1Hz Push to Connected Clients)"]
        REST_TELEM["GET /api/telemetry/live<br/>(Full Screenshot Matrix)"]
        REST_DASH["GET /api/dashboard<br/>(Classroom Overview)"]
        REST_WIFI["GET /api/wifi/status<br/>(Live Wi-Fi Metrics & Anomaly)"]
        REST_FIRE["GET /api/fire/status<br/>(Fire Risk Prediction)"]
        REST_ATT["GET /api/attendance & POST /api/rfid/scan"]
        REST_ALERTS["GET /api/alerts & POST /api/alerts/ack"]
    end

    subgraph DynamicDashboard["Dynamic Web Dashboard (Browser)"]
        MATRIX["Dynamic Sensor Matrix Table (Matching Image 1)<br/>Live Readings, Units, Pins, Status Pills"]
        LEDS["Virtual Live Output Indicators<br/>Glowing Red/Yellow/Green LEDs & Buzzer"]
        WIFI_CARD["Dynamic Wi-Fi & Anomaly Radar<br/>RSSI, Retries, Packet Rate, Status"]
        FIRE_CARD["Dynamic Fire & Thermal Safety Gauge<br/>Risk Level, Temp Rate, Model Confidence"]
        ATT_CARD["Dynamic RFID Attendance Feed<br/>Present Count & Live Tap History"]
        CHART["Live Time-Series Graphs<br/>Real-Time Temp, Humidity & Gas Voltage"]
    end

    PiHardware --> LOOP
    LOOP --> FIRE_ML
    LOOP --> WIFI_ML
    LOOP --> OUT
    LOOP --> CACHE
    LOOP --> DB

    CACHE --> WS_ENDPOINT
    CACHE --> REST_TELEM
    CACHE --> REST_DASH
    CACHE --> REST_WIFI
    CACHE --> REST_FIRE
    DB --> REST_ATT
    DB --> REST_ALERTS

    WS_ENDPOINT -- "Real-Time WebSocket Stream" --> DynamicDashboard
    FastAPIServer -- "REST Endpoints" --> DynamicDashboard
```

---

## Dynamic Telemetry Payload Specification

Every second, FastAPI transmits the complete dynamic state over `/ws/telemetry` and `/api/telemetry/live`:

```json
{
  "timestamp": "2026-11-30 00:08:18",
  "cycle": 49,
  "system_status": "ONLINE",
  "sensors": {
    "dht11_temp": {
      "name": "DHT11 Temperature",
      "reading": "24.5",
      "value": 24.5,
      "unit": "deg C",
      "interface": "GPIO 4",
      "status": "ONLINE"
    },
    "dht11_hum": {
      "name": "DHT11 Humidity",
      "reading": "58.2",
      "value": 58.2,
      "unit": "% RH",
      "interface": "GPIO 4",
      "status": "ONLINE"
    },
    "mq2_gas": {
      "name": "MQ-2 Gas / Smoke",
      "reading": "0.85 (raw:264)",
      "voltage": 0.85,
      "raw": 264,
      "unit": "Volts",
      "interface": "USB",
      "status": "ONLINE"
    },
    "pir_motion": {
      "name": "PIR Motion",
      "reading": "DETECTED",
      "value": true,
      "unit": "State",
      "interface": "GPIO 6",
      "status": "ONLINE"
    },
    "sound_sensor": {
      "name": "Sound Sensor DO",
      "reading": "LOUD_SOUND",
      "value": true,
      "unit": "State",
      "interface": "GPIO 13",
      "status": "ONLINE"
    },
    "flame_sensor": {
      "name": "Flame Sensor DO",
      "reading": "NORMAL",
      "value": false,
      "unit": "State",
      "interface": "GPIO 18",
      "status": "ONLINE"
    },
    "ldr_light": {
      "name": "LDR Ambient Light",
      "reading": "DARK",
      "value": true,
      "unit": "State",
      "interface": "GPIO 19",
      "status": "ONLINE"
    },
    "rfid_card": {
      "name": "RC522 RFID Card",
      "reading": "E4A10B3F",
      "last_uid": "E4A10B3F",
      "last_seen": "00:08:15",
      "unit": "Hex UID",
      "interface": "SPI0 CE0",
      "status": "CARD_DETECTED"
    }
  },
  "outputs": {
    "red_led": false,
    "yellow_led": true,
    "green_led": false,
    "buzzer": false
  },
  "fire_risk": {
    "label": "NORMAL",
    "score": 0.94,
    "model_version": "rules-1.0",
    "latency_ms": 1.2
  },
  "wifi_anomaly": {
    "label": "NORMAL",
    "score": 0.15,
    "model_version": "zscore-1.0",
    "metrics": {
      "rssi": -52,
      "packet_rate": 42.5,
      "retry_rate": 0.03,
      "channel_utilization": 0.28,
      "connected": true
    }
  },
  "attendance": {
    "present_count": 14,
    "last_scan_message": "Welcome Suraj",
    "class_id": "BIT-A2"
  }
}
```

---

## Proposed Changes

### Component 1: Dynamic Telemetry Engine

#### [NEW] `telemetry_service.py`
A high-performance asynchronous background engine that:
1. Runs sensor acquisition loop every 1.0–1.5 seconds.
2. Reads DHT11, ESP8266 MQ-2, PIR, Sound DO, Flame DO, LDR, and RFID via `hardware.py` / `hw.py`.
3. Runs `fire_model.py` and `wifi_monitor.py` predictions on each cycle.
4. Computes output LED states (Red for fire, Yellow for warning, Green for all clear, Buzzer for alarm).
5. Updates an in-memory cache and broadcasts updates immediately to all connected FastAPI WebSocket clients.
6. Periodically persists snapshots into SQLite (`sensor_readings`, `wifi_metrics`, `ml_predictions`, `alerts`).

---

### Component 2: FastAPI REST & WebSocket Endpoints

#### [MODIFY] `api.py`
Upgrade `api.py` to support dynamic streaming and all SRS endpoints:
1. `WebSocket /ws/telemetry`: Pushes live telemetry frames every time a hardware cycle finishes.
2. `GET /api/telemetry/live`: Instant dynamic snapshot of all sensors and output indicators.
3. `GET /api/dashboard`: Classroom summary (attendance, latest environmental state, fire risk, Wi-Fi anomaly, active alerts).
4. `GET /api/sensors/latest`: Latest raw sensor reading row.
5. `GET /api/sensors/history`: Historical sensor records for dynamic live charts.
6. `GET /api/wifi/status`: Dynamic Wi-Fi telemetry and anomaly status.
7. `GET /api/fire/status`: Dynamic fire TinyML inference output.
8. `POST /api/rfid/scan`: Process RFID scan, log attendance, prevent duplicates (FR-004, FR-005).
9. `GET /api/attendance`: Live attendance records for the active class session.
10. `GET /api/alerts`: Active alerts list with severity filters.
11. `POST /api/alerts/{alert_id}/acknowledge`: Dismiss an active alarm.
12. Static file mounting at `/` serving the dynamic web dashboard.

---

### Component 3: Dynamic Web Dashboard

#### [NEW] `static/index.html`, `static/app.js`, `static/style.css`
A single-page application built for smooth 60fps dynamic updates with zero page reloads:
1. **Dynamic Connection Badge**: Displays `CONNECTED (WebSocket Live)` or fallback `POLLING (1s)`.
2. **Dynamic Sensor Telemetry Matrix (Exact Replicant of Screenshot 1)**:
   - Dynamic table rows for all 8 sensors.
   - Dynamic status badges: `ONLINE` (green), `RETRYING` (amber), `WAITING` (blue), `CARD_DETECTED` (purple), `CRITICAL_ALERT` (pulsing red).
   - Values dynamically fade/flash gently when a new reading arrives.
3. **Dynamic Virtual LED & Buzzer Panel**:
   - Glowing Red, Yellow, and Green virtual LED indicators matching GPIO 23, 24, 25.
   - Virtual Buzzer with alarm animation matching GPIO 22.
4. **Dynamic Fire & Wi-Fi TinyML Panels**:
   - Animated SVG gauge showing Fire Risk (`NORMAL`, `SMOKE_HEAT_ANOMALY`, `HIGH_FIRE_RISK`) and confidence.
   - Wi-Fi Anomaly radar displaying real-time RSSI, Packet Rate, Retry Rate, and Channel Utilization.
5. **Dynamic RFID Attendance Live Feed**:
   - Real-time present student counter badge.
   - Live scrollable stream of student check-ins.
   - Manual card simulation trigger for instant testing.
6. **Dynamic Real-Time Charts (Chart.js)**:
   - Live rolling trend graph for Temperature & Humidity.
   - Live rolling trend graph for MQ-2 Gas Voltage.

---

### Component 4: Unified Application Launcher

#### [NEW] `run_app.py`
A single command (`python3 run_app.py`) that:
1. Initializes SQLite schema (`db.init()`).
2. Starts the background telemetry engine.
3. Starts the Uvicorn FastAPI server on `0.0.0.0:8000`.
4. Handles graceful termination (`Ctrl+C`), turning off buzzer/LEDs and releasing GPIO pins.

---

## Verification Plan

### Automated Tests
1. **API Endpoints Test** (`test_api.py`):
   - Verify `GET /api/telemetry/live` returns dynamic JSON matching all 8 sensors and 4 output indicators.
   - Verify `GET /api/wifi/status` returns dynamic metrics and anomaly label.
   - Verify `GET /api/fire/status` returns dynamic fire model label.
   - Verify `POST /api/rfid/scan` records attendance and prevents duplicates.
   - Verify `GET /api/attendance` retrieves registered students.
2. **WebSocket Streaming Test**:
   - Connect to `/ws/telemetry` and verify consecutive dynamic frames are pushed within 1.5 seconds.

### Manual Verification
1. Run `python3 run_app.py`.
2. Open `http://localhost:8000` (or `http://<pi-ip>:8000` from any device on the network).
3. Confirm that:
   - Cycle number increments dynamically every cycle.
   - All 8 sensor rows update dynamically.
   - Yellow LED illuminates dynamically when motion or sound is active.
   - Wi-Fi RSSI and retry rate display live values.
   - Tapping an RFID card updates the attendance board and present counter in real time.
