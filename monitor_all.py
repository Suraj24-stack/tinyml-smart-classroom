#!/usr/bin/env python3
"""
monitor_all.py - Centralized Real-Time Sensor Telemetry Dashboard
Continuous multi-sensor monitoring with resilient fault isolation,
status indicators, and real-time terminal output.
"""

import time
import datetime
import sys
import threading
import RPi.GPIO as GPIO
import hw

# Initialize GPIO pins
hw.setup_gpio()

# Background RFID reader thread to avoid blocking the telemetry loop
latest_rfid = {"uid": "None", "last_seen": "Never", "status": "READY"}
rfid_lock = threading.Lock()
stop_event = threading.Event()

def rfid_background_reader():
    try:
        from mfrc522 import MFRC522
        reader = MFRC522(pin_rst=hw.PIN_RC522_RST)
        while not stop_event.is_set():
            st, _ = reader.MFRC522_Request(reader.PICC_REQIDL)
            if st == reader.MI_OK:
                st, uid_bytes = reader.MFRC522_Anticoll()
                if st == reader.MI_OK:
                    uid_str = "".join(f"{b:02X}" for b in uid_bytes[:4])
                    with rfid_lock:
                        latest_rfid["uid"] = uid_str
                        latest_rfid["last_seen"] = datetime.datetime.now().strftime("%H:%M:%S")
                        latest_rfid["status"] = "CARD_DETECTED"
            time.sleep(0.15)
    except Exception as e:
        with rfid_lock:
            latest_rfid["status"] = f"SPI_UNAVAILABLE ({e.__class__.__name__})"

# Start background RFID listener
rfid_thread = threading.Thread(target=rfid_background_reader, daemon=True)
rfid_thread.start()

# Initialize ESP8266 Hybrid ADC
esp_adc = hw.HybridESP8266ADC()

print("Initializing Smart Classroom Central Monitor...")
time.sleep(1)

def format_row(sensor, reading, unit, status, channel="Direct GPIO"):
    return f"| {sensor:<20} | {reading:>16} | {unit:<8} | {channel:<12} | {status:<15} |"

def clear_screen():
    # ANSI clear screen + move cursor to top-left
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()

try:
    iteration = 0
    while True:
        iteration += 1
        now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        # 1. DHT11 Sensor
        try:
            t, h = hw.read_dht11(retries=1)
            if t is not None:
                dht_t_val = f"{t:.1f}"
                dht_h_val = f"{h:.1f}"
                dht_status = "ONLINE"
            else:
                dht_t_val = "--"
                dht_h_val = "--"
                dht_status = "RETRYING"
        except Exception as e:
            dht_t_val = "ERR"
            dht_h_val = "ERR"
            dht_status = f"ERROR: {str(e)[:10]}"

        # 2. ESP8266 MQ-2 Gas / Smoke
        try:
            gas_data = esp_adc.read()
            raw_adc = gas_data.get("raw")
            gas_v = gas_data.get("voltage")
            gas_src = gas_data.get("source", "OFFLINE")
            
            if gas_src != "OFFLINE" and gas_v is not None:
                mq2_val = f"{gas_v:.2f} (raw:{raw_adc})"
                mq2_status = "ONLINE"
                mq2_channel = gas_src
            else:
                mq2_val = "--"
                mq2_status = "WAITING"
                mq2_channel = "USB/WiFi"
        except Exception as e:
            mq2_val = "ERR"
            mq2_status = "ERROR"
            mq2_channel = "Unknown"

        # 3. PIR Motion Sensor (GPIO 6)
        try:
            mot = hw.motion()
            pir_val = "DETECTED" if mot else "CLEAR"
            pir_status = "ONLINE"
        except Exception as e:
            pir_val = "ERR"
            pir_status = "ERROR"

        # 4. Sound Sensor DO (GPIO 13)
        try:
            snd = hw.loud_sound()
            snd_val = "LOUD_SOUND" if snd else "QUIET"
            snd_status = "ONLINE"
        except Exception as e:
            snd_val = "ERR"
            snd_status = "ERROR"

        # 5. Flame Sensor DO (GPIO 18 - Active LOW)
        try:
            flm = hw.flame_digital()
            flm_val = "FLAME_ALERT" if flm else "NORMAL"
            flm_status = "CRITICAL_ALERT" if flm else "ONLINE"
        except Exception as e:
            flm_val = "ERR"
            flm_status = "ERROR"

        # 6. LDR Light Sensor DO (GPIO 19)
        try:
            drk = hw.is_dark()
            ldr_val = "DARK" if drk else "BRIGHT"
            ldr_status = "ONLINE"
        except Exception as e:
            ldr_val = "ERR"
            ldr_status = "ERROR"

        # 7. RFID RC522 Status
        with rfid_lock:
            rfid_uid = latest_rfid["uid"]
            rfid_stat = latest_rfid["status"]
            rfid_seen = latest_rfid["last_seen"]

        # LED status feedback: Green if all safe, Yellow if warning, Red if fire
        is_fire_risk = (flm_val == "FLAME_ALERT") or (gas_data.get("voltage") or 0.0) > 2.5
        is_warning = (mot) or (snd) or (ldr_val == "DARK")
        
        try:
            hw.set_out(hw.PIN_LED_RED, is_fire_risk)
            hw.set_out(hw.PIN_LED_YELLOW, is_warning and not is_fire_risk)
            hw.set_out(hw.PIN_LED_GREEN, not is_fire_risk and not is_warning)
            hw.set_out(hw.PIN_BUZZER, is_fire_risk)
        except Exception:
            pass

        # Render Terminal UI
        clear_screen()
        print("=========================================================================================")
        print(f"       SMART CLASSROOM REAL-TIME SENSOR MONITOR  |  {now_str}  (Cycle #{iteration})")
        print("=========================================================================================")
        print(f"| {'Sensor / Module':<20} | {'Current Reading':>16} | {'Unit':<8} | {'Interface':<12} | {'Status':<15} |")
        print("|" + "-"*22 + "|" + "-"*18 + "|" + "-"*10 + "|" + "-"*14 + "|" + "-"*17 + "|")
        print(format_row("DHT11 Temperature", dht_t_val, "deg C", dht_status, "GPIO 4"))
        print(format_row("DHT11 Humidity", dht_h_val, "% RH", dht_status, "GPIO 4"))
        print(format_row("MQ-2 Gas / Smoke", mq2_val, "Volts", mq2_status, mq2_channel))
        print(format_row("PIR Motion", pir_val, "State", pir_status, "GPIO 6"))
        print(format_row("Sound Sensor DO", snd_val, "State", snd_status, "GPIO 13"))
        print(format_row("Flame Sensor DO", flm_val, "State", flm_status, "GPIO 18"))
        print(format_row("LDR Ambient Light", ldr_val, "State", ldr_status, "GPIO 19"))
        print(format_row("RC522 RFID Card", rfid_uid, "Hex UID", rfid_stat, "SPI0 CE0"))
        print("=========================================================================================")
        print(f"Output Indicators: RED_LED={'ON' if is_fire_risk else 'OFF'} | YELLOW_LED={'ON' if is_warning and not is_fire_risk else 'OFF'} | GREEN_LED={'ON' if not is_fire_risk and not is_warning else 'OFF'} | BUZZER={'ALARM' if is_fire_risk else 'OFF'}")
        print("Press Ctrl+C to terminate real-time monitoring.\n")
        
        time.sleep(1.5)

except KeyboardInterrupt:
    print("\nStopping Smart Classroom Monitor...")
    stop_event.set()
    esp_adc.close()
    for pin in (hw.PIN_BUZZER, hw.PIN_LED_RED, hw.PIN_LED_YELLOW, hw.PIN_LED_GREEN):
        try: hw.set_out(pin, False)
        except Exception: pass
    GPIO.cleanup()
    print("All outputs reset. Goodbye!")
