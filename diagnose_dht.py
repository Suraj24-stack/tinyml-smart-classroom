#!/usr/bin/env python3
"""
diagnose_dht.py - Hardware Diagnostics & Auto-Calibration for DHT11 / DHT22 on Raspberry Pi
Checks pin voltage state, pull-up resistor integrity, kernel drivers, edge timings, and live readings.
"""
import sys
import time
import glob
import hardware as hw

print("=" * 70)
print("🔍 SMART CLASSROOM 2.0 • DHT11 / DHT22 SENSOR HARDWARE DIAGNOSTICS")
print("=" * 70)

# 1. Driver & Environment Check
print("\n[Step 1/4] Checking System Drivers & Kernel Overlays...")
is_rpi_gpio = hw.GPIO.__class__.__name__ != "DummyGPIO"
print(f"  • RPi.GPIO Backend:       {'✅ Native Raspberry Pi GPIO' if is_rpi_gpio else '⚠️ Dummy Mock (Non-Pi / Virtual Environment)'}")

has_adafruit = hw.Adafruit_DHT is not None
print(f"  • Adafruit_DHT C-Driver:  {'✅ Available' if has_adafruit else 'ℹ️ Not installed (Using pure high-precision bitbang)'}")

kernel_dht = hw._dht_dir()
if kernel_dht:
    print(f"  • Kernel IIO Overlay:     ✅ Active ({kernel_dht})")
else:
    print(f"  • Kernel IIO Overlay:     ℹ️ Inactive (Using GPIO bitbang on BCM 4)")

# 2. Pin Configuration Check
pin = hw.PIN_DHT11
print(f"\n[Step 2/4] Testing GPIO Pin Configuration...")
print(f"  • Target BCM GPIO:        GPIO {pin} (Physical Pin 7)")

if is_rpi_gpio:
    try:
        hw.GPIO.setwarnings(False)
        hw.GPIO.setmode(hw.GPIO.BCM)
        hw.GPIO.setup(pin, hw.GPIO.IN, pull_up_down=hw.GPIO.PUD_UP)
        time.sleep(0.05)
        idle_state = hw.GPIO.input(pin)
        if idle_state == 1:
            print("  • Idle Line Voltage:      ✅ HIGH (3.3V) - Pull-up resistor functioning properly")
        else:
            print("  • Idle Line Voltage:      ❌ LOW (0V) - Line is pulled to Ground or floating!")
            print("    👉 Check: 4.7kΩ to 10kΩ pull-up resistor required between VCC (3.3V) and DATA (GPIO 4).")
    except Exception as e:
        print(f"  • Pin Setup Error:        ❌ {e}")
else:
    print("  • Skipping physical pin check in simulated environment.")

# 3. Raw Signal Pulse & Edge Transition Test
print("\n[Step 3/4] Testing Sensor Communication Handshake & 40-bit Stream...")
if is_rpi_gpio:
    try:
        hw.GPIO.setup(pin, hw.GPIO.OUT)
        hw.GPIO.output(pin, hw.GPIO.LOW)
        time.sleep(0.019)
        hw.GPIO.setup(pin, hw.GPIO.IN, pull_up_down=hw.GPIO.PUD_UP)

        pulses = []
        current_state = hw.GPIO.input(pin)
        count = 0
        for _ in range(5000):
            state = hw.GPIO.input(pin)
            if state == current_state:
                count += 1
            else:
                pulses.append((current_state, count))
                current_state = state
                count = 1
        if count > 0:
            pulses.append((current_state, count))

        high_pulses = [c for st, c in pulses if st == 1]
        print(f"  • Total Transitions:      {len(pulses)} edges captured")
        print(f"  • HIGH Pulses Captured:   {len(high_pulses)} (Need >= 40 for complete reading)")

        if len(high_pulses) >= 40:
            data_highs = high_pulses[-40:]
            avg_width = sum(data_highs) / len(data_highs)
            raw_bytes = [0, 0, 0, 0, 0]
            for i, width in enumerate(data_highs):
                bit = 1 if width > avg_width else 0
                raw_bytes[i // 8] = (raw_bytes[i // 8] << 1) | bit
            
            calc_csum = sum(raw_bytes[:4]) & 0xFF
            recv_csum = raw_bytes[4]
            csum_match = calc_csum == recv_csum
            print(f"  • Raw Bytes Received:     {[f'0x{b:02X}' for b in raw_bytes]}")
            print(f"  • Checksum Verification:  {'✅ VALID (' + hex(calc_csum) + ')' if csum_match else '❌ MISMATCH (Calc: ' + hex(calc_csum) + ', Recv: ' + hex(recv_csum) + ')'}")
            
            t, h = hw._decode_dht_bytes(raw_bytes)
            if t is not None:
                print(f"  • Decoded Telemetry:      ✅ Temperature: {t:.1f} °C | Humidity: {h:.1f} % RH")
            else:
                print("  • Decoding:               ❌ Bytes failed range validation")
        else:
            print("  • Handshake Response:     ❌ Incomplete transmission from sensor")
            print("    👉 Check wiring: Pin 1 (VCC), Pin 2 (DATA -> Pin 7), Pin 4 (GND -> Pin 6)")
    except Exception as e:
        print(f"  • Signal Test Error:      ❌ {e}")
else:
    print("  • Simulated environment: Pulse testing skipped.")

# 4. Live Sensor Reading Test Loop
print("\n[Step 4/4] Running Live Auto-Sensing Test Loop (Ctrl+C to stop)...")
print("Reading every 2.5 seconds (respects DHT hardware recovery time)...\n")

successes = 0
attempts = 0

try:
    for i in range(1, 6):
        attempts += 1
        t, h = hw.read_dht11(retries=2)
        if t is not None and h is not None:
            successes += 1
            print(f"  [Attempt {attempts}] ✅ SUCCESS  ->  Temperature: {t:5.1f} °C  |  Humidity: {h:5.1f} % RH")
        else:
            print(f"  [Attempt {attempts}] ⚠️ RETRYING ->  Sensor reading dropped (retrying in 2.5s)...")
        time.sleep(2.5)
except KeyboardInterrupt:
    pass

print("\n" + "=" * 70)
print(f"📊 DIAGNOSTICS SUMMARY: {successes}/{attempts} reads successful ({100 * successes / max(1, attempts):.0f}%)")
if successes == 0 and is_rpi_gpio:
    print("\n⚠️ HARDWARE TROUBLESHOOTING CHECKLIST:")
    print("1. WIRING PINOUT (Physical Pins):")
    print("   • VCC  -> Physical Pin 1 (3.3V) or Pin 2 (5V)")
    print("   • DATA -> Physical Pin 7 (BCM GPIO 4)  <-- Make sure NOT on Pin 4 (which is 5V Power!)")
    print("   • GND  -> Physical Pin 6 (Ground)")
    print("2. PULL-UP RESISTOR:")
    print("   • If using a 4-pin bare DHT11 sensor, ensure a 4.7kΩ or 10kΩ resistor connects VCC and DATA.")
    print("   • If using a 3-pin module with an LED on board, the resistor is already built-in.")
    print("3. KERNEL OVERLAY (Optional Zero-Jitter Alternative):")
    print("   • Add 'dtoverlay=dht11,gpiopin=4' to /boot/config.txt or /boot/firmware/config.txt and reboot.")
print("=" * 70)
