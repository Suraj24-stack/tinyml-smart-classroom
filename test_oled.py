"""Show real temperature, humidity and time on the OLED (3 seconds each)."""
import time
import hw
from oled_display import OLEDDisplay

hw.setup_gpio()
display = OLEDDisplay()
snapshot = {"sensors": {}}
last_read = float("-inf")
try:
    while True:
        if time.monotonic() - last_read >= 2:
            last_read = time.monotonic()
            temp, hum = hw.read_dht11()
            snapshot["sensors"] = {"dht11_temp": {"value": temp}, "dht11_hum": {"value": hum}}
        display.render(snapshot)
        time.sleep(0.25)
except KeyboardInterrupt:
    pass
finally:
    display.close()
    hw.GPIO.cleanup()
