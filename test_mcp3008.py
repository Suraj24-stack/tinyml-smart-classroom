# test_mcp3008.py - Test MCP3008 8-Channel SPI ADC
# Wiring: CS -> GPIO7 (Pin 26), CLK -> GPIO11 (Pin 23), DIN -> GPIO10 (Pin 19),
#         DOUT -> GPIO9 (Pin 21), VDD/VREF -> 3.3V, DGND/AGND -> GND
import time
import hw

adc = hw.MCP3008()
print(f"Reading MCP3008 channels on SPI0 CE1 (CS=GPIO{hw.PIN_MCP3008_CS})...")
print("Press Ctrl+C to stop.\n")
try:
    while True:
        readings = []
        for ch in range(8):
            raw = adc.read_raw(ch)
            v = adc.read_voltage(ch)
            readings.append(f"CH{ch}: {raw:4d} ({v:.2f}V)")
        print(" | ".join(readings[:4]))
        print(" | ".join(readings[4:]))
        print("-" * 60)
        time.sleep(1)
except KeyboardInterrupt:
    adc.close()
    print("\nExiting MCP3008 test.")
