# TinyML-Based Smart Classroom Safety, Security, Attendance and Network Monitoring System

An edge-computing IoT platform engineered for the **Raspberry Pi 2 Model B** (ARMv7, 1 GB RAM). The system combines multi-sensor environmental sensing, on-device TinyML inference for fire risk and Wi-Fi anomaly detection, automated RFID attendance tracking, and privacy-conscious network analytics—exposed through a high-performance **FastAPI REST API & WebSocket Web Dashboard**.

---

## 1. System Architecture

The system operates across three tightly integrated tiers: **Hardware Edge Tier**, **Telemetry & TinyML Engine Tier**, and **FastAPI Application & Presentation Tier**.

```
+---------------------------------------------------------------------------------------------------+
|                                      1. HARDWARE EDGE TIER                                        |
|                                                                                                   |
|  [DHT11 Temp/Hum]        [ESP8266 + MQ-2 Gas]        [PIR Motion]         [Sound Sensor DO]       |
|      (GPIO 4)                (USB/WiFi)                (GPIO 6)               (GPIO 13)           |
|                                                                                                   |
|  [Flame Sensor DO]       [LDR Ambient Light]       [RC522 RFID]         [Indicators & Buzzer]     |
|      (GPIO 18)               (GPIO 19)              (SPI0 CE0)           (GPIO 22, 23, 24, 25)    |
+-------------------------------------------------+-------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                               2. TELEMETRY & TINYML ENGINE TIER                                   |
|                                                                                                   |
|  +---------------------------+  +--------------------------+  +--------------------------------+  |
|  | Multi-Sensor Polling Loop |  |  TinyML Fire Classifier  |  |   Wi-Fi Anomaly Detector       |  |
|  | - 1.0 to 1.5s interval    |  |  - Multilayer Perceptron |  |   - Passive 'iw' metrics       |  |
|  | - Hardware fault isolation|  |  - Rules baseline        |  |   - Dynamic Z-Score outlier    |  |
|  | - Status validation       |  |  - < 5ms edge latency    |  |   - RF interference detection  |  |
|  +---------------------------+  +--------------------------+  +--------------------------------+  |
|                                                  |                                                |
|                                                  v                                                |
|                   +-----------------------------------------------+                               |
|                   |        Thread-Safe State & SQLite Cache       |                               |
|                   |  - In-memory instant telemetry dictionary     |                               |
|                   |  - WAL-mode SQLite database (classroom.db)    |                               |
|                   +-----------------------------------------------+                               |
+-------------------------------------------------+-------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                                3. FASTAPI REST & PRESENTATION TIER                                |
|                                                                                                   |
|  FastAPI Backend (api.py):                                                                        |
|    - WebSocket /ws/telemetry (Real-time 1Hz push stream)                                          |
|    - GET  /api/telemetry/live (Full screenshot telemetry matrix)                                  |
|    - GET  /api/dashboard      (Classroom summary & presence)                                      |
|    - GET  /api/fire/status    (TinyML fire classification)                                        |
|    - GET  /api/wifi/status    (Wi-Fi metrics & anomaly state)                                     |
|    - POST /api/rfid/scan      (Attendance check-in under BIT-A2)                                  |
|    - GET  /api/alerts         (Active alarm management)                                           |
|                                                                                                   |
|  Web Dashboard (static/):                                                                         |
|    - Real-Time Sensor Telemetry Matrix (Exact terminal replicant)                                 |
|    - Live Glowing LED Indicators (Red, Yellow, Green, Buzzer)                                     |
|    - Fire Risk Gauge & Wi-Fi Anomaly Radar Cards                                                  |
|    - Live RFID Attendance Board for Class "BIT-A2"                                                |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. End-to-End System Workflow

The continuous monitoring loop executes asynchronously:

```
[Start Cycle]
      |
      v
1. SENSOR DATA ACQUISITION
   ├── Read DHT11 on GPIO 4 (Temperature in °C, Humidity in % RH)
   ├── Read MQ-2 Analog Voltage via ESP8266 ADC (USB Serial /dev/ttyUSB* or WiFi HTTP cache)
   ├── Read Digital State from PIR Motion (GPIO 6)
   ├── Read Digital State from Sound Sensor DO (GPIO 13)
   ├── Read Digital State from Flame Sensor DO (GPIO 18, Active-Low)
   ├── Read Digital State from LDR Ambient Light (GPIO 19, Active-High)
   └── Background Thread polls RC522 RFID reader over SPI0 (Hex UID)
      |
      v
2. FAULT ISOLATION & VALIDATION
   ├── Check sensor responsiveness:
   │   ├── Valid values -> Mark sensor ONLINE
   │   ├── DHT timing missed -> Mark RETRYING (graceful retry without crashing)
   │   └── ESP8266 offline -> Mark WAITING
   └── Calculate Temperature Rate of Change: ΔT / Δt (°C per minute)
      |
      v
3. TINYML INFERENCE & CLASSIFICATION
   ├── Fire Model:
   │   ├── Features: [temperature, humidity, mq_voltage, flame_voltage, flame_do, temp_rate]
   │   └── Evaluates: NORMAL | SMOKE_HEAT_ANOMALY | HIGH_FIRE_RISK
   └── Wi-Fi Anomaly Model:
       ├── Extracts passive metrics via Linux `iw` [RSSI, retry_rate, packet_rate, channel_utilization]
       └── Evaluates Z-score: NORMAL | INTERFERENCE | SUSPICIOUS_ACTIVITY
      |
      v
4. HARDWARE ACTUATION & ALERT GENERATION
   ├── Fire Risk = HIGH -> Turn ON RED LED (GPIO 23) + Sound BUZZER (GPIO 22) + Log Critical Alert
   ├── Warning (Motion / Loud Sound / Dark / Anomaly) -> Turn ON YELLOW LED (GPIO 24)
   └── All Safe -> Turn ON GREEN LED (GPIO 25)
      |
      v
5. DATABASE PERSISTENCE & API BROADCAST
   ├── Insert readings into SQLite tables: `sensor_readings`, `ml_predictions`, `alerts`
   ├── Update in-memory telemetry state dictionary
   └── Broadcast dynamic JSON payload to all connected Web Dashboard WebSocket clients (/ws/telemetry)
      |
      v
[Sleep 1.0 - 1.5 seconds -> Repeat Cycle]
```

---

## 3. How Each Sensor & Module Works

### 1. DHT11 — Digital Temperature & Humidity Sensor
* **Pin**: `GPIO 4` (Physical Pin 7)
* **Measurement**: Temperature (0–50 °C ±2°C) and Relative Humidity (20–90% RH ±5%).
* **Working Principle**:
  * Uses a single-wire bi-directional digital protocol.
  * The Raspberry Pi sends a start signal by pulling the data line LOW for 18–20 ms, then pulls it HIGH for 20–40 µs.
  * The DHT11 responds with an 80 µs LOW pulse followed by an 80 µs HIGH pulse, then transmits 40 bits of data (16 bits humidity, 16 bits temperature, 8 bits parity checksum).
* **Fault Handling**: Linux is a non-real-time OS; occasional scheduling delays can interrupt pulse timing. If a read fails, the system outputs `RETRYING` instead of throwing an error or reporting bogus `0` values.

### 2. MQ-2 — Gas, Smoke & LPG Sensor
* **Interface**: `USB/WiFi` via **ESP8266 Hybrid ADC Node**
* **Measurement**: Analog sensor output (0.0 V – 3.3 V / 5.0 V).
* **Working Principle**:
  * Contains an internal heating element and an electro-chemical surface composed of Tin Dioxide ($\text{SnO}_2$).
  * In clean air, electrical conductivity is low. When combustible gases (LPG, smoke, methane, butane) come in contact with the heated surface, the surface resistance drops proportionally to the gas concentration.
  * Because Raspberry Pi lacks built-in analog pins, an external **ESP8266** microcontroller acts as a high-speed ADC, streaming readings over **USB Serial** (`115200` baud) or local **Wi-Fi HTTP**.
* **Status States**:
  * `ONLINE`: Actively receiving analog voltage packets.
  * `WAITING`: Awaiting serial handshake or Wi-Fi packet without blocking Pi telemetry.

### 3. PIR Motion Sensor (HC-SR501)
* **Pin**: `GPIO 6` (Physical Pin 31)
* **Measurement**: Classroom human occupancy state (`DETECTED` / `CLEAR`).
* **Working Principle**:
  * Operates on passive infrared radiation emitted by human bodies (wavelength ~9.4 µm).
  * Uses a dual-element pyroelectric sensor behind a segmented Fresnel lens. When a human walks past, one element receives more infrared than the other, causing a differential electrical pulse that triggers the onboard BISS0001 comparator.
  * Output line goes HIGH (3.3V) for the configured hold duration whenever movement occurs.

### 4. Sound Sensor DO (Microphone Comparator)
* **Pin**: `GPIO 13` (Physical Pin 33)
* **Measurement**: Acoustic disturbance level (`LOUD_SOUND` / `QUIET`).
* **Working Principle**:
  * Consists of an electret condenser microphone, an operational amplifier, and an LM393 voltage comparator.
  * Sound vibrations flex an internal conductive diaphragm, generating an AC voltage proportional to sound volume.
  * The LM393 compares this AC signal against a potentiometer threshold. When acoustic noise exceeds the threshold, the Digital Output (DO) pin goes HIGH.

### 5. Flame Sensor DO (Infrared Phototransistor)
* **Pin**: `GPIO 18` (Physical Pin 12)
* **Measurement**: Optical fire/flame detection (`FLAME_ALERT` / `NORMAL`).
* **Working Principle**:
  * Sensitive to optical radiation in the near-infrared spectrum (wavelengths from 760 nm to 1100 nm, characteristic of open fire flames).
  * High-speed infrared receiver diode changes internal resistance when exposed to flame radiation.
  * Configured as **Active-LOW**: When flame is present, the sensor pulls GPIO 18 to LOW (0V). In safe conditions, the pin remains pulled HIGH (3.3V).

### 6. LDR Ambient Light Sensor DO (Photoresistor)
* **Pin**: `GPIO 19` (Physical Pin 35)
* **Measurement**: Classroom illuminance state (`DARK` / `BRIGHT`).
* **Working Principle**:
  * Utilizes a Cadmium Sulfide (CdS) photoresistor whose semiconductor resistance decreases as ambient photon density increases.
  * An onboard LM393 potentiometer comparator converts the variable resistance into a discrete logic level.
  * Active-HIGH logic: When the room is dim or lights are switched off, GPIO 19 reads HIGH (`DARK`).

### 7. RC522 RFID Card Reader (MFRC522)
* **Pin**: `SPI0 CE0` (SDA=Pin 24, SCK=Pin 23, MOSI=Pin 19, MISO=Pin 21, RST=Pin 29)
* **Measurement**: 13.56 MHz RFID Card / Tag 4-byte Hex UID.
* **Working Principle**:
  * Communicates via high-frequency magnetic near-field induction (ISO/IEC 14443 A).
  * Generates a 13.56 MHz electromagnetic carrier wave through its loop antenna. When a passive RFID tag enters the field, the tag draws power through induction, powers its microchip, and transmits its factory UID using load modulation.
  * Polled continuously in a dedicated background daemon thread (`rfid_background_reader`), ensuring instant student check-in without stalling sensor telemetry.

### 8. Physical Indicators & Actuators
* **Red LED** (`GPIO 23`): Illuminates immediately upon `HIGH_FIRE_RISK` or critical security events.
* **Yellow LED** (`GPIO 24`): Illuminates when warnings are present (occupancy detected, high noise, dark room, or Wi-Fi anomaly).
* **Green LED** (`GPIO 25`): Illuminates when environmental and security states are completely normal.
* **Active Buzzer** (`GPIO 22`): Emits a pulsing audible alert during fire alarms, and brief feedback chirps during RFID card taps.

---

## 4. Hardware Pinout & Wiring Table

| Component | Signal | Raspberry Pi Pin (BCM) | Physical Header Pin | Electrical Characteristics |
| :--- | :--- | :--- | :--- | :--- |
| **DHT11** | DATA | `GPIO 4` | Pin 7 | 3.3V power, 4.7kΩ pull-up |
| **PIR Motion** | OUT | `GPIO 6` | Pin 31 | 5V power, 3.3V digital logic out |
| **RC522 RFID** | RST | `GPIO 5` | Pin 29 | 3.3V power |
| **RC522 RFID** | SDA (SS) | `GPIO 8` (SPI0 CE0) | Pin 24 | SPI Chip Select |
| **RC522 RFID** | MISO | `GPIO 9` | Pin 21 | SPI Master-In Slave-Out |
| **RC522 RFID** | MOSI | `GPIO 10` | Pin 19 | SPI Master-Out Slave-In |
| **RC522 RFID** | SCK | `GPIO 11` | Pin 23 | SPI Clock |
| **Sound Sensor** | DO | `GPIO 13` | Pin 33 | 3.3V digital logic out |
| **Flame Sensor**| DO | `GPIO 18` | Pin 12 | Active-LOW digital logic |
| **LDR Sensor** | DO | `GPIO 19` | Pin 35 | Active-HIGH digital logic |
| **Buzzer** | Signal | `GPIO 22` | Pin 15 | Active buzzer via NPN driver |
| **Red LED** | Anode | `GPIO 23` | Pin 16 | 330Ω current-limiting resistor |
| **Yellow LED** | Anode | `GPIO 24` | Pin 18 | 330Ω current-limiting resistor |
| **Green LED** | Anode | `GPIO 25` | Pin 22 | 330Ω current-limiting resistor |
| **ESP8266 ADC** | TX/RX | USB Port | USB 2.0 Port | 115200 baud serial packets |
| **OLED (SSD1306)**| SDA | `GPIO 2` | Pin 3 | I2C Bus 1, Address `0x3C` |
| **OLED (SSD1306)**| SCL | `GPIO 3` | Pin 5 | I2C Bus 1, Address `0x3C` |

---

## 5. Smart Classroom Subsystems in Action

### A. Fire & Safety TinyML Subsystem
* Takes multi-dimensional inputs: Temperature, Humidity, MQ-2 Gas Voltage, Flame Optical DO, and Temperature Rate-of-Change ($\Delta T/\Delta t$).
* Evaluates predictions using a dual-engine architecture:
  1. **Rules Baseline Engine**: Fast deterministic checks (e.g. Flame DO active + rising temperature or smoke > 2.0V).
  2. **TinyML MLP Engine (`fire_mlp.npz` / TFLite)**: 3-layer neural network trained on multi-sensor fire patterns running locally on the Pi in `< 2 ms`.
* Outputs: `NORMAL`, `SMOKE_HEAT_ANOMALY`, or `HIGH_FIRE_RISK`.

### B. Wi-Fi Anomaly Monitoring Subsystem
* **Methodology**: Operates **100% passively** without injecting packets or generating intentional radio interference, adhering strictly to defensive network monitoring (SRS Section 9.1 & FR-020).
* **Metrics Extraction**: Queries the Linux wireless interface (`wlan0`) every 10 seconds via `iw dev wlan0 station dump` and `survey dump`:
  * **RSSI**: Received signal strength indicator in dBm.
  * **Packet Rate**: $(\Delta \text{tx} + \Delta \text{rx}) / \Delta t$ (total packets per second).
  * **Retry Rate**: $\Delta \text{tx\_retries} / \Delta \text{tx\_packets}$ (proportion of retransmitted frames).
  * **Channel Utilization**: $\text{channel busy time} / \text{channel active time}$ (airtime saturation ratio).
* **Dynamic Z-Score Classification Model**:
  1. **Baseline Learning**: First 30 cycles establish baseline mean ($\mu$) and standard deviation ($\sigma$) for normal classroom conditions (`LEARNING`).
  2. **Sudden Disconnection Check**: If connection drops without standard de-auth handshake -> Flags **`SUSPICIOUS_ACTIVITY`** (Confidence: 1.0; potential deauth attack or rogue AP drop).
  3. **Outlier Anomaly Check**: Computes statistical distance $z = |x - \mu| / \sigma$. If $z > 4$ with spiking retries or channel utilization -> Flags **`INTERFERENCE`** (Confidence: score/8; detects RF noise, microwave leakage, or channel jamming).
  4. **Normal Traffic**: If $z \le 4$ -> Flags **`NORMAL`**.

### C. RFID Attendance Tracking Subsystem
* Default Classroom Session: **`BIT-A2`**.
* When a student card touches the RC522 antenna:
  1. Extracts 4-byte UID.
  2. Queries SQLite database: `SELECT student_id, name FROM rfid_cards JOIN students...`.
  3. Enforces session uniqueness: `UNIQUE(student_id, class_id, date)`.
  4. If first scan today: Marks `present`, beeps 100ms, increments live count.
  5. If already recorded: Displays `Already in: [Name]`, avoiding duplicate entries.
  6. If unknown card: Triggers `UNKNOWN_RFID` alert and logs audit record.

### D. Classroom Wi-Fi Network Activity & Platform Analytics

The network analytics subsystem satisfies **SRS Section 4.5 (FR-021 ~ FR-025)** and **Section 9**, monitoring connected students and platform traffic patterns without compromising student privacy:

#### 1. How Many Students / Devices are Connected
* **Detection Mechanism**: The system inspects the classroom network ARP table and DHCP lease store (`ip neigh` / `/var/lib/misc/dnsmasq.leases`) on the Raspberry Pi gateway.
* **Student Identity Linking (SRS FR-006 & FR-008)**:
  * **Enrolled Student Devices**: If a device's MAC address has been registered by the administrator in the `devices` and `student_device_map` tables, its presence is linked to the student's name (e.g., *Suraj Khadka's laptop*).
  * **Anonymous / Unregistered Devices**: Devices that connect to classroom Wi-Fi without explicit enrollment are counted as **Anonymous Classroom Devices**. The system **never** silently fingerprints personal devices (FR-008 & FR-024).

#### 2. Platform & Category Detection (Google, ChatGPT, Social Media, Gaming)
* **Detection Mechanism**: Platforms are identified at the **Domain Name System (DNS)** and **TLS Server Name Indication (SNI)** level. When any phone, tablet, or laptop accesses a platform or launches an app, it sends a DNS query to resolve the domain.
* **Captured Categories & Domains**:
  * **AI & Educational Platforms**: `chatgpt.com`, `api.openai.com`, `claude.ai`, `google.com`, `scholar.google.com`, `wikipedia.org`
  * **Social Media Platforms**: `facebook.com`, `instagram.com`, `tiktokv.com`, `tiktok.com`, `twitter.com`, `x.com`
  * **Online Gaming**: `freefiremobile.com`, `pubgmobile.com`, `garena.com`, `epicgames.com`, `roblox.com`
  * **Video & Streaming**: `youtube.com`, `googlevideo.com`, `netflix.com`, `twitch.tv`
* **Data Storage Schema (`network_activity` table)**:
  ```sql
  CREATE TABLE IF NOT EXISTS network_activity (
    activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT,
    aggregate_key TEXT,    -- e.g. "student:101" or "aggregate:classroom"
    domain TEXT,           -- e.g. "chatgpt.com", "freefiremobile.com"
    category TEXT,         -- "AI/Education", "Social Media", "Gaming", "Streaming"
    request_count INTEGER  -- count of DNS queries in measurement window
  );
  ```

#### 3. Privacy Boundary & HTTPS Protection (SRS Section 9.3 & FR-022)
* **No Payload Inspection**: Modern HTTPS encryption strictly prevents the system from inspecting passwords, chat messages, search queries, or video payloads.
* **Aggregate Reporting**: Dashboard reports platform traffic either in aggregate (e.g. *Classroom: 45% AI/Education, 35% Social Media, 20% Gaming*) or linked to authorized devices only when permitted by administrative policy (FR-023).

---

## 6. REST API & WebSocket Specifications

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `WS` | `/ws/telemetry` | Real-time 1Hz WebSocket pushing dynamic telemetry frames directly to clients. |
| `GET` | `/api/telemetry/live` | Live telemetry snapshot matching the terminal monitor (8 sensors, 4 LEDs, cycle count). |
| `GET` | `/api/dashboard` | High-level classroom summary (total present, latest environment, fire state, Wi-Fi state). |
| `GET` | `/api/sensors/latest` | Most recent raw sensor reading from database. |
| `GET` | `/api/sensors/history` | Historical telemetry records for rolling trend charts. |
| `GET` | `/api/fire/status` | Current TinyML fire risk classification, probability score, and latency. |
| `GET` | `/api/wifi/status` | Current Wi-Fi RF metrics and anomaly classification. |
| `GET` | `/api/attendance` | Attendance log for class `BIT-A2` (filtered by date). |
| `POST` | `/api/rfid/scan` | Submits an RFID UID payload `{ "rfid_uid": "E4A10B3F" }` to process attendance. |
| `GET` | `/api/alerts` | List active and historical alerts with severity levels. |
| `POST` | `/api/alerts/{id}/ack` | Acknowledges or dismisses an active alarm. |

---

## 7. How to Run the System

### 1. Requirements & Dependencies
```bash
# System packages on Raspberry Pi OS
sudo apt-get update
sudo apt-get install -y python3-pip python3-smbus i2c-tools iw

# Python libraries
pip3 install fastapi uvicorn smbus2 numpy
```

### 2. Initialize the Database
```bash
python3 db.py
# Outputs: Database ready: /home/pi/smartclass/classroom.db
```

### 3. Enroll Students & RFID Cards
```bash
python3 enroll.py
# Prompts for Class ID (default: BIT-A2), Student ID, Name, and card tap
```

### 4. Run the Real-Time Terminal Telemetry Monitor
```bash
python3 monitor_all.py
```

### 5. Launch the FastAPI Backend & Web Dashboard
```bash
python3 run_app.py
```
* Access the Web Dashboard in any browser: `http://<raspberry-pi-ip>:8000` (or `http://localhost:8000` locally).
* Interactive Swagger API documentation: `http://<raspberry-pi-ip>:8000/docs`.

---

## Author & License

* **Author**: Suraj Khadka
* **License**: This project is open source and licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
* **Contributing & Collaboration**: Contributions, issues, and feature requests are warmly welcome! Feel free to collaborate or contribute to this project.


