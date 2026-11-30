#!/usr/bin/env python3
"""
probe_dht.py - Hardware Continuity & Power Diagnostic for DHT11
Tests if the sensor is physically connected and receiving power using internal pull-down detection.
"""
import time
import hardware as hw

hw.setup_gpio()

PIN_MAP = {
    21: "Physical Pin 40 (Top-Right Pin)",
    9:  "Physical Pin 21 (Inner-Row Pin 21)",
    4:  "Physical Pin 7  (Default)",
    20: "Physical Pin 38",
    26: "Physical Pin 37",
    16: "Physical Pin 36",
    19: "Physical Pin 35",
    13: "Physical Pin 33",
    6:  "Physical Pin 31",
    5:  "Physical Pin 29",
    22: "Physical Pin 15",
    27: "Physical Pin 13",
    17: "Physical Pin 11",
    18: "Physical Pin 12",
    23: "Physical Pin 16",
    24: "Physical Pin 18",
    25: "Physical Pin 22",
    12: "Physical Pin 32",
    14: "Physical Pin 8",
    15: "Physical Pin 10",
    7:  "Physical Pin 26",
    8:  "Physical Pin 24",
    10: "Physical Pin 19",
    11: "Physical Pin 23",
    2:  "Physical Pin 3",
    3:  "Physical Pin 5"
}

print("=" * 65)
print("🔌 DHT11 HARDWARE CONTINUITY & ELECTRICAL PROBE")
print("=" * 65)

# Check all pins with internal PULL-DOWN
# If sensor is powered and connected, its external pull-up (4.7k-10k) overrides internal pull-down (50k)
active_pins = []

for p in [21, 9, 4, 20, 26, 16, 19, 13, 6, 5, 22, 27, 17, 18, 23, 24, 25, 12, 14, 15, 7, 8, 10, 11, 2, 3]:
    try:
        hw.GPIO.setup(p, hw.GPIO.IN, pull_up_down=hw.GPIO.PUD_DOWN)
        time.sleep(0.01)
        val = hw.GPIO.input(p)
        if val == 1:
            active_pins.append(p)
    except Exception:
        pass

print(f"\nResults of Electrical Continuity Test:")
if active_pins:
    print(f"⚡ DETECTED ACTIVE HARDWARE ON GPIO PINS: {active_pins}\n")
    for p in active_pins:
        phys = PIN_MAP.get(p, f"Pin {p}")
        print(f"👉 BCM GPIO {p} ({phys}) has voltage! Testing DHT11 read...")
        t, h, msg = hw.read_dht11_debug(p)
        if t is not None:
            print(f"   🎉 SUCCESS: Temp = {t} °C, Humidity = {h} % RH")
        else:
            print(f"   ⚠️ Connected, but status: {msg}")
else:
    print("❌ NO VOLTAGE DETECTED ON ANY PIN (ALL 26 PINS ARE AT 0V WITH PULL-DOWN).")
    print("\nThis means ONE of two things:")
    print("1. THE SENSOR IS NOT GETTING POWER (VCC or GND is disconnected or loose).")
    print("2. THE DATA WIRE IS NOT MAKING CONTACT WITH THE PI'S GPIO HEADER.")
print("=" * 65)
