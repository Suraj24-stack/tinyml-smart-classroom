# test_dht22.py - Test DHT22 temperature and humidity sensor
# Wiring: VCC -> 3.3V rail, DATA -> GPIO4 (Physical pin 7), GND -> Common GND
from hw import read_dht22
import time

print("Testing DHT22 on GPIO4 (Physical pin 7)...")
print("Reading every 3 seconds (Press Ctrl+C to stop)...")
try:
    while True:
        t, h = read_dht22()
        if t is None:
            print("DHT22 read failed (retrying in 3s)...")
        else:
            print(f"Temperature: {t:.1f} °C   Humidity: {h:.1f} %")
        time.sleep(3)
except KeyboardInterrupt:
    print("\nExiting DHT22 test.")
