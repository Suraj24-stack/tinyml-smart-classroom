#!/usr/bin/env python3
"""
scan_dht.py - Automatic GPIO Pin Scanner for DHT11 on Raspberry Pi
Scans every GPIO pin to automatically detect which pin your DHT11 is physically wired to!
"""
import time
import hardware as hw

print("=" * 70)
print("🔍 AUTOMATIC DHT11 PIN SCANNER (Searching All Raspberry Pi GPIOs)")
print("=" * 70)
print("Scanning all 26 GPIO pins for DHT11 signal...\n")

hw.setup_gpio()

# Mapping of BCM GPIO number to Raspberry Pi Physical Pin number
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

# Scan priority: check BCM 21 (Pin 40), BCM 9 (Physical Pin 21), BCM 4, then rest
CANDIDATES = [21, 9, 4, 20, 26, 16, 19, 13, 6, 5, 22, 27, 17, 18, 23, 24, 25, 12, 14, 15, 7, 8, 10, 11, 2, 3]

found_pin = None

for p in CANDIDATES:
    phys = PIN_MAP.get(p, "Unknown")
    print(f"Testing BCM GPIO {p:2d} ({phys:33s})...", end=" ", flush=True)
    
    # Try up to 2 attempts per candidate pin to account for timing jitter
    detected = False
    for attempt in range(2):
        t, h, msg = hw.read_dht11_debug(p)
        if t is not None:
            print(f"🎯 FOUND SENSOR! -> {t:.1f} °C, {h:.1f} % RH")
            found_pin = p
            detected = True
            break
        elif "pulses" in msg.lower() and "0 pulses" not in msg.lower():
            print(f"⚡ PULSES DETECTED! ({msg})")
            found_pin = p
            detected = True
            break
        time.sleep(0.1)

    if not detected:
        # Check idle voltage state
        try:
            hw.GPIO.setup(p, hw.GPIO.IN, pull_up_down=hw.GPIO.PUD_UP)
            v = hw.GPIO.input(p)
            v_str = "Idle 3.3V (HIGH)" if v == 1 else "Stuck 0V (LOW)"
            print(f"No response ({v_str})")
        except Exception:
            print(f"No response")
    else:
        break
    time.sleep(0.1)

print("\n" + "=" * 70)
if found_pin is not None:
    phys = PIN_MAP.get(found_pin, "Unknown")
    print(f"✅ SUCCESS: DHT11 detected on BCM GPIO {found_pin} ({phys})!")
    print(f"👉 You can now run: python3 test_dht11.py {found_pin}")
else:
    print("❌ NO SENSOR DETECTED ON ANY GPIO PIN (ALL 26 PINS SILENT)")
    print("\n🔧 PHYSICAL & ELECTRICAL CHECKLIST TO FIX THIS:")
    print("1. GROUND (GND) MISSING:")
    print("   Is your breadboard '-' rail connected to a GND pin on the Raspberry Pi?")
    print("   👉 If the '-' rail only connects to the sensor, there is NO return circuit to the Pi!")
    print("   👉 Connect a wire from breadboard '-' to Raspberry Pi Physical Pin 6, 9, 14, 20, 25, 30, 34, or 39.")
    print("2. SENSOR MODULE PINOUT (3 PINS):")
    print("   Check the silk labels on the small blue DHT11 circuit board:")
    print("   • 'S' (Signal) -> Must connect to Raspberry Pi GPIO pin")
    print("   • '+' or middle (VCC) -> Connect to 3.3V or 5V (Physical Pin 2/4)")
    print("   • '-' (GND)    -> Must connect to Ground (Pi GND)")
    print("   ⚠️ On some boards (Keyes), '-' is on the left and 'S' is on the right!")
    print("3. POWER:")
    print("   Try connecting VCC to 5V (Physical Pin 2 or 4) if 3.3V is not delivering enough current.")
print("=" * 70)
