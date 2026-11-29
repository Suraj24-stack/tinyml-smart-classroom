# test_rfid.py - Test RC522 RFID reader
# Wiring: SDA/SS -> GPIO8 (Pin 24), SCK -> GPIO11 (Pin 23), MOSI -> GPIO10 (Pin 19),
#         MISO -> GPIO9 (Pin 21), RST -> GPIO5 (Pin 29), VCC -> 3.3V, GND -> GND
import time
import RPi.GPIO as GPIO
import hw
from mfrc522 import MFRC522

GPIO.setmode(GPIO.BCM)                       # must be set BEFORE creating the reader
print(f"Initializing RC522 with RST on GPIO{hw.PIN_RC522_RST} (Physical pin 29)...")
reader = MFRC522(pin_rst=hw.PIN_RC522_RST)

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
    GPIO.cleanup()
