"""Inspect raw DO levels and decoded states on the confirmed inputs only."""
import time
import hw

hw.setup_gpio()
inputs = [("MQ", hw.PIN_MQ_DO, lambda: hw.gas_reading()["value"]),
          ("KY-037 sound", hw.PIN_SOUND_DO, hw.loud_sound),
          ("PIR", hw.PIN_PIR, hw.motion),
          ("Flame", hw.PIN_FLAME_DO, hw.flame_digital),
          ("LDR dark", hw.PIN_LDR_DO, hw.is_dark)]
try:
    while True:
        for name, pin, read in inputs:
            print(f"{name:<13} BCM {pin:2d}: raw DO={hw.GPIO.input(pin)} detected={read()}")
        print()
        time.sleep(0.5)
except KeyboardInterrupt:
    pass
finally:
    hw.GPIO.cleanup()
