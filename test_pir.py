# test_pir.py - Test PIR motion sensor on GPIO6 (Physical pin 31)
import time
import hw

hw.setup_gpio()
print(f"Testing PIR Motion on GPIO{hw.PIN_PIR} (Physical pin 31)...")
print("PIR initializing (press Ctrl+C to exit)...")
time.sleep(2)
try:
    while True:
        is_motion = hw.motion()
        print("MOTION DETECTED" if is_motion else "no motion")
        time.sleep(0.5)
except KeyboardInterrupt:
    print("\nExiting PIR test.")
