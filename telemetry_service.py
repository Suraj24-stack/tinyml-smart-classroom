# telemetry_service.py - Real-Time Background Sensor & Telemetry Engine
import threading
import time
import datetime
import asyncio
import logging
import json
import socket
from typing import Dict, Any, Set, Optional
from fastapi import WebSocket

import hw
import db
from fire_model import FireModel
from wifi_monitor import WifiMonitor
from network_monitor import NetworkDeviceMonitor
from buzzer_control import BuzzerController
from sensor_controls import SensorControls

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
        
        # Hardware is initialized only on start, never by importing the API.
        self.buzzer = BuzzerController(lambda on: hw.set_out(hw.PIN_BUZZER, on))
        self.sensor_controls = SensorControls(sound_active_high=hw.SOUND_ACTIVE_HIGH)
        self.fire_model = FireModel()
        self.wifi_monitor = WifiMonitor()
        self.network_monitor = NetworkDeviceMonitor()
        self._stop_event = threading.Event()
        self._oled_thread = None
        self._oled_status = {"status": "INITIALIZING", "page_seconds": hw.OLED_PAGE_SECONDS,
                             "pages": ["temperature", "humidity", "time"],
                             "interface": f"I2C {hw.I2C_BUS}: SDA GPIO {hw.OLED_SDA}, SCL GPIO {hw.OLED_SCL}"}

        # Active WebSockets clients
        self._ws_clients: Set[WebSocket] = set()
        self._ws_lock = None
        
        # Latest RFID state from background reader
        self.latest_rfid = {
            "uid": "None",
            "last_seen": "Never",
            "status": "INITIALIZING",
            "last_student": None,
            "reader_status": "INITIALIZING",
            "source": None
        }
        
        # System cached state
        self.state: Dict[str, Any] = {
            "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "cycle": 0,
            "system_status": "INITIALIZING",
            "sensors": {
                "dht11_temp": {
                    "name": "DHT11 Temperature",
                    "reading": "--",
                    "value": None,
                    "unit": "deg C",
                    "interface": f"GPIO {hw.PIN_DHT11}",
                    "status": "INITIALIZING"
                },
                "dht11_hum": {
                    "name": "DHT11 Humidity",
                    "reading": "--",
                    "value": None,
                    "unit": "% RH",
                    "interface": f"GPIO {hw.PIN_DHT11}",
                    "status": "INITIALIZING"
                },
                "mq2_gas": {
                    "name": "MQ-2 Gas / Smoke",
                    "reading": "--",
                    "value": None,
                    "digital_level": None,
                    "voltage": None,
                    "raw": None,
                    "unit": "Detected/Clear",
                    "interface": f"GPIO {hw.PIN_MQ_DO} DO",
                    "status": "INITIALIZING"
                },
                "pir_motion": {
                    "name": "PIR Motion",
                    "reading": "--",
                    "value": None,
                    "unit": "State",
                    "interface": f"GPIO {hw.PIN_PIR}",
                    "status": "INITIALIZING"
                },
                "sound_sensor": {
                    "name": "KY-037 Sound DO",
                    "reading": "--",
                    "value": None,
                    "unit": "State",
                    "interface": f"GPIO {hw.PIN_SOUND_DO}",
                    "status": "INITIALIZING"
                },
                "flame_sensor": {
                    "name": "Flame Sensor DO",
                    "reading": "--",
                    "value": None,
                    "unit": "State",
                    "interface": f"GPIO {hw.PIN_FLAME_DO}",
                    "status": "INITIALIZING"
                },
                "ldr_light": {
                    "name": "LDR Ambient Light",
                    "reading": "--",
                    "value": None,
                    "unit": "State",
                    "interface": f"GPIO {hw.PIN_LDR_DO}",
                    "status": "INITIALIZING"
                },
                "rfid_card": {
                    "name": "RC522 RFID Card",
                    "reading": "None",
                    "last_uid": "None",
                    "last_seen": "Never",
                    "unit": "Hex UID",
                    "interface": f"Software SPI: MISO {hw.PIN_SPI_MISO}, MOSI {hw.PIN_SPI_MOSI}, CLK {hw.PIN_SPI_CLK}, CS {hw.PIN_RC522_CS}, RST {hw.PIN_RC522_RST}",
                    "status": "INITIALIZING"
                }
            },
            "outputs": {
                "red_led": None,
                "yellow_led": None,
                "green_led": None,
                "buzzer": False,
                "alarm_active": False
            },
            "fire_risk": {
                "label": "SENSOR_UNAVAILABLE",
                "score": None,
                "model_version": self.fire_model.version,
                "latency_ms": 0.0
            },
            "wifi_anomaly": {
                "label": "INITIALIZING",
                "score": 0.0,
                "model_version": self.wifi_monitor.version,
                "metrics": {
                    "rssi": None,
                    "packet_rate": 0.0,
                    "retry_rate": 0.0,
                    "channel_utilization": None,
                    "connected": False
                }
            },
            "attendance": {
                "present_count": 0,
                "last_scan_message": "Ready for scans",
                "class_id": self.class_id
            },
            "network_devices": self.network_monitor.get_snapshot()
        }
        
        # Async event loop reference for dispatching WebSocket broadcasts
        self._main_loop: asyncio.AbstractEventLoop = None
        self._thread = None
        self._rfid_thread = None

    def start(self, event_loop: asyncio.AbstractEventLoop = None):
        """Starts background RFID and Telemetry sampling threads."""
        if self._running:
            return
        try:
            self.sensor_controls.configure(db.load_sensor_controls())
        except (ValueError, OSError) as exc:
            log.warning('Could not load sensor controls: %s', exc)
        hw.setup_gpio()
        self.buzzer.start()
        self._stop_event.clear()
        self._running = True
        self._main_loop = event_loop
        
        # 1. Start background RFID reader thread
        self._rfid_thread = threading.Thread(target=self._rfid_loop, daemon=True, name="RFIDReader")
        self._rfid_thread.start()
        
        # 2. Start background Sensor Telemetry thread
        self._thread = threading.Thread(target=self._telemetry_loop, daemon=True, name="SensorTelemetry")
        self._thread.start()
        self._oled_thread = threading.Thread(target=self._oled_loop, daemon=True, name="OLEDDisplay")
        self._oled_thread.start()
        self.network_monitor.start()
        log.info("TelemetryService background workers started.")

    def stop(self):
        """Stops background threads and cleans up hardware."""
        self._running = False
        self._stop_event.set()
        self.network_monitor.stop()
        for thread in (self._thread, self._rfid_thread, self._oled_thread):
            if thread and thread is not threading.current_thread():
                thread.join(timeout=12)
        self.buzzer.close()
        if not any(t and t.is_alive() for t in (self._thread, self._rfid_thread, self._oled_thread)):
            hw.GPIO.cleanup()
        log.info("TelemetryService stopped.")

    def _oled_loop(self):
        from oled_display import OLEDDisplay
        # Retry a missing/unplugged display without stopping sensors or RFID.
        while not self._stop_event.is_set():
            display = None
            try:
                display = OLEDDisplay()
                self._oled_status["status"] = "ONLINE"
                while not self._stop_event.is_set():
                    display.render(self.get_latest_state())
                    self._stop_event.wait(0.25)
            except Exception as exc:
                self._oled_status["status"] = "OFFLINE"
                log.warning("OLED unavailable on I2C %s: %s", hw.I2C_BUS, exc)
            finally:
                if display:
                    try:
                        display.close()
                    except Exception:
                        log.debug("OLED cleanup failed", exc_info=True)
            self._stop_event.wait(10)

    def _rfid_loop(self):
        """Read physical cards automatically; retry an unavailable RC522."""
        while self._running:
            reader = None
            try:
                reader = hw.create_rfid_reader()
                with self._lock:
                    self.latest_rfid["reader_status"] = "ONLINE"
                    self.latest_rfid["status"] = "READY"
                last_uid = None
                last_seen = time.monotonic()
                while self._running:
                    st, _ = reader.MFRC522_Request(reader.PICC_REQIDL)
                    if st == reader.MI_OK:
                        st, uid_bytes = reader.MFRC522_Anticoll()
                        if st == reader.MI_OK:
                            uid_str = "".join(f"{b:02X}" for b in uid_bytes[:4])
                            if uid_str != last_uid:
                                self._handle_rfid_card(uid_str)
                            last_uid = uid_str
                            last_seen = time.monotonic()
                    elif time.monotonic() - last_seen >= 0.75:
                        last_uid = None
                    self._stop_event.wait(0.15)
            except Exception as exc:
                with self._lock:
                    self.latest_rfid["reader_status"] = "OFFLINE"
                    self.latest_rfid["status"] = f"OFFLINE ({exc.__class__.__name__})"
                log.warning("RC522 unavailable; retrying in 5 seconds: %s", exc)
            finally:
                if reader:
                    try:
                        reader.close()
                    except Exception:
                        log.debug("RFID cleanup failed", exc_info=True)
            if self._running:
                self._stop_event.wait(5)

    def _handle_rfid_card(self, uid: str):
        """Process a UID supplied by the physical reader against SQLite."""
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
                # One short confirmation; active danger always has priority.
                try:
                    self.buzzer.card_beep()
                except Exception:
                    log.warning("RFID confirmation beep failed", exc_info=True)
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
                self.latest_rfid["reader_status"] = "ONLINE"
                self.latest_rfid["source"] = "physical_reader"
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
            
            # --- 1. DHT11 Sensor (Decoupled at >= 2.0s cadence with 10s grace cache) ---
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
                dht_status = "CACHED" if self._dht_fail_count else "ONLINE"
            else:
                dht_t_val = None
                dht_h_val = None
                dht_t_reading = "--"
                dht_h_reading = "--"
                dht_status = "RETRYING"

            # MQ comparator DO: boolean only, no ADC/ESP8266 or invented voltage.
            try:
                gas_data = hw.gas_reading()
                gas_detected = gas_data["value"]
                gas_level = gas_data["digital_level"]
                mq2_reading = "GAS_DETECTED" if gas_detected else "CLEAR"
                mq2_status = "CRITICAL_ALERT" if gas_detected else "ONLINE"
            except Exception:
                gas_detected = gas_level = None
                mq2_reading, mq2_status = "ERR", "ERROR"

            # --- 3. Digital Sensors (PIR, Sound, Flame, LDR) ---
            try:
                motion_level = int(bool(hw.motion()))
                mot = self.sensor_controls.observe('motion', motion_level)
                pir_reading = "DETECTED" if mot else "CLEAR"
                pir_status = "ONLINE"
            except Exception:
                motion_level = None
                self.sensor_controls.observe('motion', None)
                mot = None
                pir_reading = "ERR"
                pir_status = "ERROR"

            try:
                sound_active = bool(hw.loud_sound())
                sound_level = int(sound_active if hw.SOUND_ACTIVE_HIGH else not sound_active)
                snd = self.sensor_controls.observe('sound', sound_level)
                snd_reading = "LOUD_SOUND" if snd else "QUIET"
                snd_status = "ONLINE"
            except Exception:
                sound_level = None
                self.sensor_controls.observe('sound', None)
                snd = None
                snd_reading = "ERR"
                snd_status = "ERROR"

            try:
                flm = bool(hw.flame_digital())
                flm_reading = "FLAME_ALERT" if flm else "NORMAL"
                flm_status = "CRITICAL_ALERT" if flm else "ONLINE"
            except Exception:
                flm = None
                flm_reading = "ERR"
                flm_status = "ERROR"

            try:
                drk = bool(hw.is_dark())
                ldr_reading = "DARK" if drk else "BRIGHT"
                ldr_status = "ONLINE"
            except Exception:
                drk = None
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

            fire_label, fire_score, fire_ms = self.fire_model.predict({
                "temperature": dht_t_val, "humidity": dht_h_val,
                "gas_detected": gas_detected, "flame_detected": flm,
                "temp_rate": rate,
            })

            # Apply physical danger before slower Wi-Fi/network sampling.
            try:
                self.buzzer.set_danger(flame=flm, smoke=gas_detected)
            except Exception:
                log.warning("Buzzer alarm output unavailable", exc_info=True)

            # --- 6. Wi-Fi Telemetry & Anomaly Inference ---
            try:
                wifi_feats = self.wifi_monitor.features()
                wifi_label, wifi_score = self.wifi_monitor.classify(wifi_feats)
            except Exception:
                wifi_feats = {"rssi": None, "packet_rate": 0.0, "retry_rate": 0.0, "channel_utilization": 0.0, "connected": False}
                wifi_label, wifi_score = "OFFLINE", 0.0

            buzzer = self.buzzer.active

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
                "system_status": "DEGRADED" if any(status in ("ERROR", "RETRYING", "CACHED") for status in (dht_status, mq2_status, pir_status, snd_status, flm_status, ldr_status)) else "ONLINE",
                "sensors": {
                    "dht11_temp": {
                        "name": "DHT11 Temperature",
                        "reading": dht_t_reading,
                        "value": dht_t_val,
                        "sample_age_seconds": round(now_mono - self._last_valid_dht_time, 1) if self._last_valid_dht_time else None,
                        "unit": "deg C",
                        "interface": f"GPIO {hw.PIN_DHT11}",
                        "status": dht_status
                    },
                    "dht11_hum": {
                        "name": "DHT11 Humidity",
                        "reading": dht_h_reading,
                        "value": dht_h_val,
                        "sample_age_seconds": round(now_mono - self._last_valid_dht_time, 1) if self._last_valid_dht_time else None,
                        "unit": "% RH",
                        "interface": f"GPIO {hw.PIN_DHT11}",
                        "status": dht_status
                    },
                    "mq2_gas": {
                        "name": "MQ-2 Gas / Smoke",
                        "reading": mq2_reading,
                        "value": gas_detected,
                        "digital_level": gas_level,
                        "voltage": None,
                        "raw": None,
                        "unit": "Detected/Clear",
                        "interface": f"GPIO {hw.PIN_MQ_DO} DO",
                        "status": mq2_status
                    },
                    "pir_motion": {
                        "name": "PIR Motion",
                        "reading": pir_reading,
                        "value": mot,
                        "digital_level": motion_level,
                        "unit": "State",
                        "interface": f"GPIO {hw.PIN_PIR}",
                        "status": pir_status
                    },
                    "sound_sensor": {
                        "name": "KY-037 Sound DO",
                        "reading": snd_reading,
                        "value": snd,
                        "digital_level": sound_level,
                        "unit": "State",
                        "interface": f"GPIO {hw.PIN_SOUND_DO}",
                        "status": snd_status
                    },
                    "flame_sensor": {
                        "name": "Flame Sensor DO",
                        "reading": flm_reading,
                        "value": flm,
                        "unit": "State",
                        "interface": f"GPIO {hw.PIN_FLAME_DO}",
                        "status": flm_status
                    },
                    "ldr_light": {
                        "name": "LDR Ambient Light",
                        "reading": ldr_reading,
                        "value": drk,
                        "unit": "State",
                        "interface": f"GPIO {hw.PIN_LDR_DO}",
                        "status": ldr_status
                    },
                    "rfid_card": {
                        "name": "RC522 RFID Card",
                        "reading": f"{rfid_uid} ({rfid_student})" if rfid_student and rfid_student not in ("None", "Unknown Card") else rfid_uid,
                        "last_uid": rfid_uid,
                        "last_seen": rfid_seen,
                        "student_name": rfid_student,
                        "reader_status": self.latest_rfid["reader_status"],
                        "source": self.latest_rfid["source"],
                        "unit": "Hex UID",
                        "interface": f"Software SPI: MISO {hw.PIN_SPI_MISO}, MOSI {hw.PIN_SPI_MOSI}, CLK {hw.PIN_SPI_CLK}, CS {hw.PIN_RC522_CS}, RST {hw.PIN_RC522_RST}",
                        "status": rfid_stat
                    }
                },
                "outputs": {
                    "red_led": None,
                    "yellow_led": None,
                    "green_led": None,
                    "buzzer": buzzer,
                    "alarm_active": self.buzzer.alarm_active,
                    "alarm_muted": self.buzzer.alarm_muted
                },
                "fire_risk": {
                    "label": fire_label,
                    "score": fire_score,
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
                        "connected": bool(wifi_feats.get("connected", True)),
                        "interface": wifi_feats.get("interface", "wlan0")
                    }
                },
                "attendance": {
                    "present_count": pres_count,
                    "last_scan_message": self.state["attendance"]["last_scan_message"],
                    "last_student": self.state["attendance"].get("last_student"),
                    "class_id": self.class_id
                },
                "network_devices": self.network_monitor.get_snapshot()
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
            self._stop_event.wait(sleep_time)

    def _persist_snapshot(self, frame: Dict[str, Any]):
        """Persists sensor snapshot and predictions to SQLite."""
        try:
            con = db.connect()
            s = frame["sensors"]
            t = s["dht11_temp"]["value"]
            h = s["dht11_hum"]["value"]
            gas_do = s["mq2_gas"]["value"]
            gas_do = None if gas_do is None else int(gas_do)
            flame = s["flame_sensor"]["value"]
            fdo = None if flame is None else int(flame)
            sound = s["sound_sensor"]["value"]
            dark = s["ldr_light"]["value"]
            motion = s["pir_motion"]["value"]
            snd = None if sound is None else int(sound)
            drk = None if dark is None else int(dark)
            mot = None if motion is None else int(motion)
            label = frame["fire_risk"]["label"]
            
            con.execute("""
                INSERT INTO sensor_readings(timestamp, temperature, humidity, smoke, smoke_do, flame, flame_do, sound, dark, motion, label)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (frame["timestamp"], t, h, None, gas_do, None, fdo, snd, drk, mot, label))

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
                """, (frame["timestamp"], f"Critical Fire Alert! Flame DO={fdo}, Gas detected={gas_do}, Temp={t}C"))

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
            snapshot = self.state.copy()
            snapshot["server"] = {"hostname": socket.gethostname(), "hardware_available": hw.HARDWARE_AVAILABLE}
            snapshot["display"] = self._oled_status.copy()
            snapshot["sensors"] = dict(snapshot["sensors"])
            snapshot["sensors"]["rfid_card"] = dict(
                snapshot["sensors"]["rfid_card"], status=self.latest_rfid["status"],
                reader_status=self.latest_rfid["reader_status"], source=self.latest_rfid["source"],
                last_seen=self.latest_rfid["last_seen"], last_uid=self.latest_rfid["uid"])
            snapshot["outputs"] = dict(snapshot["outputs"], buzzer=self.buzzer.active,
                                       alarm_active=self.buzzer.alarm_active,
                                       alarm_muted=self.buzzer.alarm_muted)
            snapshot['sensor_controls'] = self.sensor_controls.settings()
            return snapshot

    def add_ws_client(self, websocket: WebSocket):
        self._ws_clients.add(websocket)

    def remove_ws_client(self, websocket: WebSocket):
        self._ws_clients.discard(websocket)

# Global singleton
telemetry_engine = TelemetryService()
