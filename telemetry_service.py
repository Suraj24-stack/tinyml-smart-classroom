# telemetry_service.py - Real-Time Background Sensor & Telemetry Engine
import threading
import time
import datetime
import asyncio
import logging
import json
from typing import Dict, Any, Set, Optional
from fastapi import WebSocket

import hw
import db
from fire_model import FireModel
from wifi_monitor import WifiMonitor

log = logging.getLogger("smartclass.telemetry")

class TelemetryService:
    def __init__(self, class_id: str = "BIT-A2", poll_interval: float = 1.2):
        self.class_id = class_id
        self.poll_interval = poll_interval
        self._running = False
        self._lock = threading.Lock()
        self._cycle_count = 0
        
        # DHT hardware cadence and graceful decay cache
        self._last_dht_query_time: float = 0.0
        self._last_valid_dht_time: float = 0.0
        self._cached_dht_temp: Optional[float] = None
        self._cached_dht_hum: Optional[float] = None
        self._dht_fail_count: int = 0
        
        # Hardware drivers
        try:
            hw.setup_gpio()
        except Exception as e:
            log.warning("Hardware GPIO setup warning: %s", e)
            
        self.esp_adc = hw.HybridESP8266ADC()
        self.fire_model = FireModel()
        self.wifi_monitor = WifiMonitor()
        
        # Active WebSockets clients
        self._ws_clients: Set[WebSocket] = set()
        self._ws_lock = None
        
        # Latest RFID state from background reader
        self.latest_rfid = {
            "uid": "None",
            "last_seen": "Never",
            "status": "READY",
            "last_student": None
        }
        
        # System cached state
        self.state: Dict[str, Any] = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "cycle": 0,
            "system_status": "ONLINE",
            "sensors": {
                "dht11_temp": {
                    "name": "DHT11 Temperature",
                    "reading": "--",
                    "value": None,
                    "unit": "deg C",
                    "interface": "GPIO 4",
                    "status": "INITIALIZING"
                },
                "dht11_hum": {
                    "name": "DHT11 Humidity",
                    "reading": "--",
                    "value": None,
                    "unit": "% RH",
                    "interface": "GPIO 4",
                    "status": "INITIALIZING"
                },
                "mq2_gas": {
                    "name": "MQ-2 Gas / Smoke",
                    "reading": "--",
                    "voltage": None,
                    "raw": None,
                    "unit": "Volts",
                    "interface": "USB/WiFi",
                    "status": "INITIALIZING"
                },
                "pir_motion": {
                    "name": "PIR Motion",
                    "reading": "CLEAR",
                    "value": False,
                    "unit": "State",
                    "interface": "GPIO 6",
                    "status": "INITIALIZING"
                },
                "sound_sensor": {
                    "name": "Sound Sensor DO",
                    "reading": "QUIET",
                    "value": False,
                    "unit": "State",
                    "interface": "GPIO 13",
                    "status": "INITIALIZING"
                },
                "flame_sensor": {
                    "name": "Flame Sensor DO",
                    "reading": "NORMAL",
                    "value": False,
                    "unit": "State",
                    "interface": "GPIO 18",
                    "status": "INITIALIZING"
                },
                "ldr_light": {
                    "name": "LDR Ambient Light",
                    "reading": "BRIGHT",
                    "value": False,
                    "unit": "State",
                    "interface": "GPIO 19",
                    "status": "INITIALIZING"
                },
                "rfid_card": {
                    "name": "RC522 RFID Card",
                    "reading": "None",
                    "last_uid": "None",
                    "last_seen": "Never",
                    "unit": "Hex UID",
                    "interface": "SPI0 CE0",
                    "status": "READY"
                }
            },
            "outputs": {
                "red_led": False,
                "yellow_led": False,
                "green_led": True,
                "buzzer": False
            },
            "fire_risk": {
                "label": "NORMAL",
                "score": 0.95,
                "model_version": self.fire_model.version,
                "latency_ms": 0.5
            },
            "wifi_anomaly": {
                "label": "NORMAL",
                "score": 0.0,
                "model_version": self.wifi_monitor.version,
                "metrics": {
                    "rssi": -50,
                    "packet_rate": 0.0,
                    "retry_rate": 0.0,
                    "channel_utilization": 0.1,
                    "connected": True
                }
            },
            "attendance": {
                "present_count": 0,
                "last_scan_message": "Ready for scans",
                "class_id": self.class_id
            }
        }
        
        # Async event loop reference for dispatching WebSocket broadcasts
        self._main_loop: asyncio.AbstractEventLoop = None
        self._thread = None
        self._rfid_thread = None

    def start(self, event_loop: asyncio.AbstractEventLoop = None):
        """Starts background RFID and Telemetry sampling threads."""
        if self._running:
            return
        self._running = True
        self._main_loop = event_loop
        
        # 1. Start background RFID reader thread
        self._rfid_thread = threading.Thread(target=self._rfid_loop, daemon=True, name="RFIDReader")
        self._rfid_thread.start()
        
        # 2. Start background Sensor Telemetry thread
        self._thread = threading.Thread(target=self._telemetry_loop, daemon=True, name="SensorTelemetry")
        self._thread.start()
        log.info("TelemetryService background workers started.")

    def stop(self):
        """Stops background threads and cleans up hardware."""
        self._running = False
        try:
            self.esp_adc.close()
        except Exception:
            pass
        for pin in (hw.PIN_BUZZER, hw.PIN_LED_RED, hw.PIN_LED_YELLOW, hw.PIN_LED_GREEN):
            try:
                hw.set_out(pin, False)
            except Exception:
                pass
        log.info("TelemetryService stopped.")

    def _rfid_loop(self):
        """Dedicated RFID polling thread using SPI0 RC522 reader."""
        try:
            from mfrc522 import MFRC522
            reader = MFRC522(pin_rst=hw.PIN_RC522_RST)
            last_uid = None
            last_time = 0
            
            while self._running:
                st, _ = reader.MFRC522_Request(reader.PICC_REQIDL)
                if st == reader.MI_OK:
                    st, uid_bytes = reader.MFRC522_Anticoll()
                    if st == reader.MI_OK:
                        uid_str = "".join(f"{b:02X}" for b in uid_bytes[:4])
                        now_t = time.time()
                        if uid_str != last_uid or (now_t - last_time > 4.0):
                            last_uid = uid_str
                            last_time = now_t
                            self._handle_rfid_card(uid_str)
                time.sleep(0.15)
        except Exception as e:
            with self._lock:
                self.latest_rfid["status"] = f"OFFLINE ({e.__class__.__name__})"
            log.warning("RFID reader offline or uninstalled: %s", e)

    def _handle_rfid_card(self, uid: str):
        """Processes scanned RFID card against SQLite database."""
        now_str = datetime.datetime.now().strftime("%H:%M:%S")
        today_str = datetime.date.today().isoformat()
        student_name = "Unknown Card"
        student_id = "None"
        msg = f"Card: {uid}"
        row = None
        
        try:
            con = db.connect()
            row = con.execute("""
                SELECT s.student_id, s.name FROM rfid_cards r 
                JOIN students s ON s.student_id=r.student_id 
                WHERE r.rfid_uid=? AND r.status='active' AND s.status='active'
            """, (uid,)).fetchone()
            
            if row:
                student_name = row["name"]
                student_id = row["student_id"]
                cur = con.execute("""
                    INSERT OR IGNORE INTO attendance(student_id, class_id, date, time) 
                    VALUES(?, ?, ?, ?)
                """, (student_id, self.class_id, today_str, now_str))
                con.commit()
                is_new_checkin = (cur.rowcount > 0)
                msg = f"Welcome, {student_name}!" if is_new_checkin else f"Already Checked In: {student_name}"
                # Quick beep
                try:
                    hw.set_out(hw.PIN_BUZZER, True)
                    time.sleep(0.08)
                    hw.set_out(hw.PIN_BUZZER, False)
                except Exception:
                    pass
            else:
                con.execute("""
                    INSERT INTO alerts(type, severity, timestamp, message, source) 
                    VALUES(?, ?, ?, ?, ?)
                """, ("UNKNOWN_RFID", "low", datetime.datetime.now().isoformat(), f"Unregistered card {uid}", "rfid"))
                con.commit()
                msg = f"Unregistered Card: {uid}"
            
            cnt = con.execute("SELECT COUNT(*) FROM attendance WHERE class_id=? AND date=?",
                              (self.class_id, today_str)).fetchone()[0]
            con.close()
            
            with self._lock:
                self.latest_rfid["uid"] = uid
                self.latest_rfid["last_seen"] = now_str
                self.latest_rfid["status"] = "CARD_DETECTED"
                self.latest_rfid["last_student"] = student_name
                self.latest_rfid["student_id"] = student_id
                self.state["attendance"]["present_count"] = cnt
                self.state["attendance"]["last_scan_message"] = msg
                self.state["attendance"]["last_student"] = {
                    "name": student_name,
                    "student_id": student_id,
                    "uid": uid,
                    "time": now_str,
                    "status": "PRESENT" if row else "UNREGISTERED"
                }
                # Also update the table reading immediately
                reading_txt = f"{uid} ({student_name})" if row else f"{uid} (Unregistered)"
                self.state["sensors"]["rfid_card"]["reading"] = reading_txt
        except Exception as e:
            log.error("Error processing RFID scan: %s", e)

    def _telemetry_loop(self):
        """Core sensor acquisition, TinyML inference, and state update loop."""
        prev_t = None
        prev_time = time.time()
        
        while self._running:
            loop_start = time.time()
            self._cycle_count += 1
            now_dt = datetime.datetime.now()
            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            today_str = now_dt.strftime("%Y-%m-%d")
            
            # --- 1. DHT11 / DHT22 Sensor (Decoupled at >= 2.0s cadence with 10s grace cache) ---
            now_mono = time.time()
            if (now_mono - self._last_dht_query_time) >= 2.0:
                self._last_dht_query_time = now_mono
                try:
                    t, h = hw.read_dht11(retries=2)
                    if t is not None and h is not None:
                        self._cached_dht_temp = round(float(t), 1)
                        self._cached_dht_hum = round(float(h), 1)
                        self._last_valid_dht_time = now_mono
                        self._dht_fail_count = 0
                    else:
                        self._dht_fail_count += 1
                except Exception as e:
                    self._dht_fail_count += 1
                    log.debug("DHT read exception: %s", e)

            # Determine DHT status with a 10-second grace window for Linux OS jitter
            if self._cached_dht_temp is not None and (now_mono - self._last_valid_dht_time) < 10.0:
                dht_t_val = self._cached_dht_temp
                dht_h_val = self._cached_dht_hum
                dht_t_reading = f"{dht_t_val:.1f}"
                dht_h_reading = f"{dht_h_val:.1f}"
                dht_status = "ONLINE"
            else:
                dht_t_val = None
                dht_h_val = None
                dht_t_reading = "--"
                dht_h_reading = "--"
                dht_status = "RETRYING"

            # --- 2. MQ-2 Gas / Smoke via ESP8266 ADC ---
            try:
                gas_data = self.esp_adc.read()
                raw_adc = gas_data.get("raw")
                gas_v = gas_data.get("voltage")
                gas_src = gas_data.get("source", "OFFLINE")
                
                if gas_src != "OFFLINE" and gas_v is not None:
                    mq2_voltage = round(float(gas_v), 2)
                    mq2_reading = f"{mq2_voltage:.2f} (raw:{raw_adc})"
                    mq2_status = "ONLINE"
                    mq2_chan = gas_src
                else:
                    mq2_voltage = None
                    raw_adc = None
                    mq2_reading = "--"
                    mq2_status = "WAITING"
                    mq2_chan = "USB/WiFi"
            except Exception:
                mq2_voltage = raw_adc = None
                mq2_reading = "ERR"
                mq2_status = "ERROR"
                mq2_chan = "Unknown"

            # --- 3. Digital Sensors (PIR, Sound, Flame, LDR) ---
            try:
                mot = bool(hw.motion())
                pir_reading = "DETECTED" if mot else "CLEAR"
                pir_status = "ONLINE"
            except Exception:
                mot = False
                pir_reading = "ERR"
                pir_status = "ERROR"

            try:
                snd = bool(hw.loud_sound())
                snd_reading = "LOUD_SOUND" if snd else "QUIET"
                snd_status = "ONLINE"
            except Exception:
                snd = False
                snd_reading = "ERR"
                snd_status = "ERROR"

            try:
                flm = bool(hw.flame_digital())
                flm_reading = "FLAME_ALERT" if flm else "NORMAL"
                flm_status = "CRITICAL_ALERT" if flm else "ONLINE"
            except Exception:
                flm = False
                flm_reading = "ERR"
                flm_status = "ERROR"

            try:
                drk = bool(hw.is_dark())
                ldr_reading = "DARK" if drk else "BRIGHT"
                ldr_status = "ONLINE"
            except Exception:
                drk = False
                ldr_reading = "ERR"
                ldr_status = "ERROR"

            # --- 4. RFID Snapshot ---
            with self._lock:
                rfid_uid = self.latest_rfid["uid"]
                rfid_seen = self.latest_rfid["last_seen"]
                rfid_stat = self.latest_rfid["status"]
                rfid_student = self.latest_rfid.get("last_student")

            # --- 5. TinyML Fire Safety Inference ---
            rate = 0.0
            if dht_t_val is not None and prev_t is not None:
                rate = (dht_t_val - prev_t) / max(1e-3, (time.time() - prev_time) / 60.0)
            if dht_t_val is not None:
                prev_t, prev_time = dht_t_val, time.time()

            fdo = 1 if flm else 0
            fv = 3.3 if flm else 0.0

            # Pure Real-Time: Only infer if real sensors are active, else report true status
            if dht_t_val is not None and mq2_voltage is not None:
                feats = {
                    "temperature": dht_t_val,
                    "humidity": dht_h_val,
                    "mq_v": mq2_voltage,
                    "flame_v": fv,
                    "flame_do": fdo,
                    "temp_rate": rate
                }
                try:
                    fire_label, fire_score, fire_ms = self.fire_model.predict(feats)
                except Exception:
                    fire_label, fire_score, fire_ms = "SENSOR_UNAVAILABLE", 0.0, 0.0
            elif flm:
                # Flame sensor alone detected fire in degraded mode
                fire_label, fire_score, fire_ms = "HIGH_FIRE_RISK", 1.0, 0.0
            else:
                fire_label, fire_score, fire_ms = "SENSOR_AWAITING_DATA", 0.0, 0.0

            # --- 6. Wi-Fi Telemetry & Anomaly Inference ---
            try:
                wifi_feats = self.wifi_monitor.features()
                wifi_label, wifi_score = self.wifi_monitor.classify(wifi_feats)
            except Exception:
                wifi_feats = {"rssi": None, "packet_rate": 0.0, "retry_rate": 0.0, "channel_utilization": 0.0, "connected": False}
                wifi_label, wifi_score = "OFFLINE", 0.0

            # --- 7. Output Indicator & Actuator Logic ---
            is_fire_risk = (flm_reading == "FLAME_ALERT") or (mq2_voltage is not None and mq2_voltage > 2.2) or (fire_label == "HIGH_FIRE_RISK")
            is_warning = (mot) or (snd) or (drk) or (fire_label == "SMOKE_HEAT_ANOMALY") or (wifi_label in ("INTERFERENCE", "SUSPICIOUS_ACTIVITY"))
            
            red_led = is_fire_risk
            yellow_led = is_warning and not is_fire_risk
            green_led = not is_fire_risk and not is_warning
            buzzer = is_fire_risk

            try:
                hw.set_out(hw.PIN_LED_RED, red_led)
                hw.set_out(hw.PIN_LED_YELLOW, yellow_led)
                hw.set_out(hw.PIN_LED_GREEN, green_led)
                hw.set_out(hw.PIN_BUZZER, buzzer)
            except Exception:
                pass

            # --- 8. Present Attendance Count ---
            pres_count = 0
            try:
                con = db.connect()
                pres_count = con.execute("SELECT COUNT(*) FROM attendance WHERE class_id=? AND date=?",
                                         (self.class_id, today_str)).fetchone()[0]
                con.close()
            except Exception:
                pass

            # --- 9. Build Live Telemetry Frame ---
            frame = {
                "timestamp": now_str,
                "cycle": self._cycle_count,
                "system_status": "ONLINE",
                "sensors": {
                    "dht11_temp": {
                        "name": "DHT11 Temperature",
                        "reading": dht_t_reading,
                        "value": dht_t_val,
                        "unit": "deg C",
                        "interface": "GPIO 4",
                        "status": dht_status
                    },
                    "dht11_hum": {
                        "name": "DHT11 Humidity",
                        "reading": dht_h_reading,
                        "value": dht_h_val,
                        "unit": "% RH",
                        "interface": "GPIO 4",
                        "status": dht_status
                    },
                    "mq2_gas": {
                        "name": "MQ-2 Gas / Smoke",
                        "reading": mq2_reading,
                        "voltage": mq2_voltage,
                        "raw": raw_adc,
                        "unit": "Volts",
                        "interface": mq2_chan,
                        "status": mq2_status
                    },
                    "pir_motion": {
                        "name": "PIR Motion",
                        "reading": pir_reading,
                        "value": mot,
                        "unit": "State",
                        "interface": "GPIO 6",
                        "status": pir_status
                    },
                    "sound_sensor": {
                        "name": "Sound Sensor DO",
                        "reading": snd_reading,
                        "value": snd,
                        "unit": "State",
                        "interface": "GPIO 13",
                        "status": snd_status
                    },
                    "flame_sensor": {
                        "name": "Flame Sensor DO",
                        "reading": flm_reading,
                        "value": flm,
                        "unit": "State",
                        "interface": "GPIO 18",
                        "status": flm_status
                    },
                    "ldr_light": {
                        "name": "LDR Ambient Light",
                        "reading": ldr_reading,
                        "value": drk,
                        "unit": "State",
                        "interface": "GPIO 19",
                        "status": ldr_status
                    },
                    "rfid_card": {
                        "name": "RC522 RFID Card",
                        "reading": f"{rfid_uid} ({rfid_student})" if rfid_student and rfid_student not in ("None", "Unknown Card") else rfid_uid,
                        "last_uid": rfid_uid,
                        "last_seen": rfid_seen,
                        "student_name": rfid_student,
                        "unit": "Hex UID",
                        "interface": "SPI0 CE0",
                        "status": rfid_stat
                    }
                },
                "outputs": {
                    "red_led": red_led,
                    "yellow_led": yellow_led,
                    "green_led": green_led,
                    "buzzer": buzzer
                },
                "fire_risk": {
                    "label": fire_label,
                    "score": round(float(fire_score), 2),
                    "model_version": self.fire_model.version,
                    "latency_ms": round(float(fire_ms), 2)
                },
                "wifi_anomaly": {
                    "label": wifi_label,
                    "score": round(float(wifi_score), 2),
                    "model_version": self.wifi_monitor.version,
                    "metrics": {
                        "rssi": wifi_feats.get("rssi"),
                        "packet_rate": round(float(wifi_feats.get("packet_rate") or 0.0), 1),
                        "retry_rate": round(float(wifi_feats.get("retry_rate") or 0.0), 3),
                        "channel_utilization": round(float(wifi_feats.get("channel_utilization") or 0.0), 2),
                        "connected": bool(wifi_feats.get("connected", True))
                    }
                },
                "attendance": {
                    "present_count": pres_count,
                    "last_scan_message": self.state["attendance"]["last_scan_message"],
                    "last_student": self.state["attendance"].get("last_student"),
                    "class_id": self.class_id
                }
            }

            with self._lock:
                self.state = frame

            # --- 10. Background Database Persistence ---
            if self._cycle_count % 3 == 0:
                self._persist_snapshot(frame)

            # --- 11. Broadcast to WebSockets Clients ---
            self._broadcast_frame(frame)

            # Throttle cycle duration
            elapsed = time.time() - loop_start
            sleep_time = max(0.2, self.poll_interval - elapsed)
            time.sleep(sleep_time)

    def _persist_snapshot(self, frame: Dict[str, Any]):
        """Persists sensor snapshot and predictions to SQLite."""
        try:
            con = db.connect()
            s = frame["sensors"]
            t = s["dht11_temp"]["value"]
            h = s["dht11_hum"]["value"]
            mq = s["mq2_gas"]["voltage"]
            fdo = 1 if s["flame_sensor"]["value"] else 0
            snd = 1.0 if s["sound_sensor"]["value"] else 0.0
            drk = 1 if s["ldr_light"]["value"] else 0
            mot = 1 if s["pir_motion"]["value"] else 0
            label = frame["fire_risk"]["label"]
            
            con.execute("""
                INSERT INTO sensor_readings(timestamp, temperature, humidity, smoke, flame, flame_do, sound, dark, motion, label)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (frame["timestamp"], t, h, mq, 3.3 if fdo else 0.0, fdo, snd, drk, mot, label))

            # Wi-Fi
            wf = frame["wifi_anomaly"]
            wm = wf["metrics"]
            con.execute("""
                INSERT INTO wifi_metrics(timestamp, packet_rate, retry_rate, rssi, channel_utilization)
                VALUES(?, ?, ?, ?, ?)
            """, (frame["timestamp"], wm["packet_rate"], wm["retry_rate"], wm["rssi"], wm["channel_utilization"]))

            # ML Predictions
            con.execute("""
                INSERT INTO ml_predictions(model_type, model_version, timestamp, label, score, latency_ms)
                VALUES('fire', ?, ?, ?, ?, ?)
            """, (frame["fire_risk"]["model_version"], frame["timestamp"], label, frame["fire_risk"]["score"], frame["fire_risk"]["latency_ms"]))

            # Fire Alert Insertion if critical
            if label == "HIGH_FIRE_RISK":
                con.execute("""
                    INSERT INTO alerts(type, severity, timestamp, message, source)
                    VALUES('HIGH_FIRE_RISK', 'critical', ?, ?, 'fire_model')
                """, (frame["timestamp"], f"Critical Fire Alert! Flame={fdo}, MQ={mq}V, Temp={t}C"))

            con.commit()
            con.close()
        except Exception as e:
            log.warning("Database persistence warning: %s", e)

    def _broadcast_frame(self, frame: Dict[str, Any]):
        """Schedules WebSocket push on the main asyncio event loop."""
        if not self._ws_clients or not self._main_loop:
            return
        
        async def _send():
            dead_clients = set()
            payload = json.dumps(frame)
            for ws in list(self._ws_clients):
                try:
                    await ws.send_text(payload)
                except Exception:
                    dead_clients.add(ws)
            if dead_clients:
                self._ws_clients.difference_update(dead_clients)

        try:
            asyncio.run_coroutine_threadsafe(_send(), self._main_loop)
        except Exception:
            pass

    def get_latest_state(self) -> Dict[str, Any]:
        """Thread-safe snapshot getter for zero-latency REST endpoints."""
        with self._lock:
            return self.state.copy()

    def add_ws_client(self, websocket: WebSocket):
        self._ws_clients.add(websocket)

    def remove_ws_client(self, websocket: WebSocket):
        self._ws_clients.discard(websocket)

# Global singleton
telemetry_engine = TelemetryService()
