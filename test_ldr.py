# test_ldr.py - Test LDR sensor on GPIO20 (Physical pin 38)
import time
import RPi.GPIO as GPIO
import hw

hw.setup_gpio()
print(f"Testing LDR on GPIO{hw.PIN_LDR_DO} (Physical pin 38)...")
try:
    while True:
        raw = GPIO.input(hw.PIN_LDR_DO)
        dark = hw.is_dark()
        print(f"LDR DO raw={raw}  is_dark={dark}")
        time.sleep(0.5)
except KeyboardInterrupt:
    print("\nExiting LDR test.")
