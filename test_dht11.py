# test_dht11.py - Test DHT11 temperature and humidity sensor
import time
import hw

print(f"Testing DHT11 on GPIO{hw.PIN_DHT11} (Physical pin 40)...")
print("Reading every 2 seconds. Press Ctrl+C to stop.\n")

success_count = 0
total_count = 0

try:
    while True:
        total_count += 1
        print(f"[{total_count}] Querying DHT11 on GPIO {hw.PIN_DHT11}...", end=" ", flush=True)
        t, h = hw.read_dht11(retries=1)
        if t is None:
            print("❌ Read failed (retrying in 2s)...")
        else:
            success_count += 1
            print(f"✅ SUCCESS -> Temperature: {t:.1f} °C | Humidity: {h:.1f} % RH")
        time.sleep(2)
except KeyboardInterrupt:
    print(f"\nExiting DHT11 test. (Success rate: {success_count}/{total_count})")
