# test_esp8266.py - Test ESP8266 Hybrid ADC (USB Serial + Wi-Fi HTTP)
import time
import hw

adc = hw.HybridESP8266ADC()
print("Testing ESP8266 Hybrid ADC for MQ-2 gas sensor...")
print("Priority 1: USB Serial (/dev/ttyUSB0 or /dev/ttyACM0 at 115200 baud)")
print("Priority 2: Wi-Fi HTTP Cache (/tmp/esp8266_gas.json)")
print("Press Ctrl+C to stop.\n")

try:
    while True:
        reading = adc.read()
        raw = reading.get("raw")
        voltage = reading.get("voltage")
        src = reading.get("source", "OFFLINE")
        
        if src == "OFFLINE":
            print("[STATUS: OFFLINE] No USB Serial detected and no recent Wi-Fi packet received.")
        else:
            print(f"[STATUS: ONLINE via {src}] MQ-2 Raw ADC: {raw:4d} | Output Voltage: {voltage:.2f} V")
        time.sleep(1)
except KeyboardInterrupt:
    adc.close()
    print("\nExiting ESP8266 test.")
