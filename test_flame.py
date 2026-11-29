# test_flame.py - Test Flame sensor DO on GPIO18 (Physical pin 12)
# Wiring Guide Note: AO is left disconnected; only DO is used.
import time
import RPi.GPIO as GPIO
import hw

hw.setup_gpio()
print(f"Testing Flame sensor DO on GPIO{hw.PIN_FLAME_DO} (Physical pin 12)...")
print("Do NOT use open flames near breadboard. Test with module indicator or safe test source.")
try:
    while True:
        raw = GPIO.input(hw.PIN_FLAME_DO)
        flame = hw.flame_digital()
        print(f"Flame DO raw={raw}  flame_detected={flame}")
        time.sleep(0.5)
except KeyboardInterrupt:
    print("\nExiting Flame test.")
