# test_rfid.py - Test RC522 RFID reader
# Wiring: SDA/SS -> GPIO27 (Pin 13), SCK -> GPIO22 (Pin 15), MOSI -> GPIO7 (Pin 26),
#         MISO -> GPIO8 (Pin 24), RST -> GPIO25 (Pin 22), VCC -> 3.3V, GND -> GND
import time
import RPi.GPIO as GPIO
import hw

GPIO.setmode(GPIO.BCM)                       # must be set BEFORE creating the reader
print(f"Initializing RC522 with RST on GPIO{hw.PIN_RC522_RST} (Physical pin 22)...")
reader = hw.create_rfid_reader()

def read_uid():
    status, _ = reader.MFRC522_Request(reader.PICC_REQIDL)
    if status != reader.MI_OK: return None
    status, uid = reader.MFRC522_Anticoll()
    if status != reader.MI_OK: return None
    return "".join(f"{b:02X}" for b in uid[:4])

print("Tap a card or tag to test...")
try:
    while True:
        uid = read_uid()
        if uid:
            print("Detected Card UID:", uid)
            time.sleep(1)
        time.sleep(0.1)
finally:
    reader.close()
    GPIO.cleanup()
