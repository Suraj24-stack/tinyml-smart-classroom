# test_sound.py - Test Sound sensor DO on GPIO13 (Physical pin 33)
import time
import RPi.GPIO as GPIO
import hw

hw.setup_gpio()
print(f"Testing Sound sensor DO on GPIO{hw.PIN_SOUND_DO} (Physical pin 33)...")
print("Make a loud sound (clap / tap) to test...")
try:
    while True:
        raw = GPIO.input(hw.PIN_SOUND_DO)
        loud = hw.loud_sound()
        print(f"Sound DO raw={raw}  loud_sound={loud}")
        time.sleep(0.3)
except KeyboardInterrupt:
    print("\nExiting Sound test.")
