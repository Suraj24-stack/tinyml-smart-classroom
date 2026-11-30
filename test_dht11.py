# test_dht11.py - Test DHT11 temperature and humidity sensor
import sys
import time
import hw

hw.setup_gpio()

# Allow passing pin from CLI: python3 test_dht11.py [pin]
pin = hw.PIN_DHT11
if len(sys.argv) > 1:
    try:
        pin = int(sys.argv[1])
    except ValueError:
        pass

print("=" * 60)
print(f"🌡️  TESTING DHT11 ON BCM GPIO {pin}...")
print(f"👉 Reading every 2 seconds. Press Ctrl+C to stop.")
print("=" * 60 + "\n")

success_count = 0
total_count = 0

try:
    while True:
        total_count += 1
        print(f"[{total_count}] Querying DHT11 on GPIO {pin}...", end=" ", flush=True)
        t, h, debug_msg = hw.read_dht11_debug(pin)
        if t is None:
            print(f"❌ Failed: {debug_msg}")
            if "0 pulses" in debug_msg and total_count == 2:
                print("   💡 Quick Tip: If wire might be on another pin, run 'python3 scan_dht.py' to scan all pins!")
        else:
            success_count += 1
            print(f"✅ SUCCESS ({debug_msg}) -> Temperature: {t:.1f} °C | Humidity: {h:.1f} % RH")
        time.sleep(2)
except KeyboardInterrupt:
    print(f"\nExiting DHT11 test. (Success rate: {success_count}/{total_count})")
