"""Test the fitted buzzer only; all external LEDs have been removed."""
import time
import hw

hw.setup_gpio()
try:
    print(f"Buzzer on BCM GPIO {hw.PIN_BUZZER}: one-second beep")
    hw.set_out(hw.PIN_BUZZER, True)
    time.sleep(1)
finally:
    hw.set_out(hw.PIN_BUZZER, False)
    hw.GPIO.cleanup()
