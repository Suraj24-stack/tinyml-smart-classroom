# test_dht11.py - Test DHT11 temperature and humidity sensor
import time
import hw

hw.setup_gpio()
print(f"Testing DHT11 on GPIO{hw.PIN_DHT11} (Physical pin 40)...")
print("Reading every 2 seconds. Press Ctrl+C to stop.\n")

success_count = 0
total_count = 0

try:
    while True:
        total_count += 1
        print(f"[{total_count}] Querying DHT11 on GPIO {hw.PIN_DHT11}...", end=" ", flush=True)
        t, h, debug_msg = hw.read_dht11_debug()
        if t is None:
            print(f"❌ Failed: {debug_msg}")
        else:
            success_count += 1
            print(f"✅ SUCCESS ({debug_msg}) -> Temperature: {t:.1f} °C | Humidity: {h:.1f} % RH")
        time.sleep(2)
except KeyboardInterrupt:
    print(f"\nExiting DHT11 test. (Success rate: {success_count}/{total_count})")
