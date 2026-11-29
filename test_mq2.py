# test_mq2.py - Test MQ-2 Gas Sensor via ESP8266 Hybrid ADC
import time
import hw

adc = hw.HybridESP8266ADC()
print("Testing MQ-2 Gas Sensor via ESP8266 Hybrid ADC...")
print("Priority 1: USB Serial (/dev/ttyUSB0)")
print("Priority 2: Wi-Fi HTTP (/tmp/esp8266_gas.json)")
print("Press Ctrl+C to stop.\n")

try:
    while True:
        data = adc.read()
        raw = data.get("raw")
        voltage = data.get("voltage")
        src = data.get("source", "OFFLINE")
        if src == "OFFLINE":
            print("[OFFLINE] Waiting for ESP8266 (USB plugged in or Wi-Fi packet)...")
        else:
            print(f"[ONLINE via {src}] MQ-2 raw={raw}  voltage={voltage:.2f} V")
        time.sleep(1)
except KeyboardInterrupt:
    adc.close()
    print("\nExiting MQ-2 test.")
