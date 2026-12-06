"""RC522 on arbitrary GPIOs: SPI mode 0, MSB first, active-low select.

Uses the mfrc522 package for the RFID protocol, replacing only its transport.
No spidev bus is opened, so the custom wiring does not silently use SPI0 pins.
"""
import logging
import threading
import time


class SoftwareSPI:
    def __init__(self, gpio, *, miso, mosi, clock, select):
        self.gpio = gpio
        self.miso, self.mosi = miso, mosi
        self.clock, self.select = clock, select
        self.lock = threading.Lock()
        self.closed = False
        gpio.setmode(gpio.BCM)
        gpio.setup(miso, gpio.IN)
        gpio.setup(mosi, gpio.OUT, initial=gpio.LOW)
        gpio.setup(clock, gpio.OUT, initial=gpio.LOW)
        gpio.setup(select, gpio.OUT, initial=gpio.HIGH)

    def xfer2(self, values):
        with self.lock:
            if self.closed:
                raise RuntimeError("RFID SPI transport is closed")
            result = []
            self.gpio.output(self.select, self.gpio.LOW)
            try:
                for value in values:
                    incoming = 0
                    for bit in range(7, -1, -1):
                        self.gpio.output(self.mosi, (value >> bit) & 1)
                        self.gpio.output(self.clock, self.gpio.HIGH)
                        incoming = (incoming << 1) | int(bool(self.gpio.input(self.miso)))
                        self.gpio.output(self.clock, self.gpio.LOW)
                    result.append(incoming)
            finally:
                self.gpio.output(self.clock, self.gpio.LOW)
                self.gpio.output(self.select, self.gpio.HIGH)
            return result

    def close(self):
        with self.lock:
            self.gpio.output(self.select, self.gpio.HIGH)
            self.gpio.output(self.clock, self.gpio.LOW)
            self.closed = True


def create_reader(gpio, *, miso, mosi, clock, select, reset):
    from mfrc522 import MFRC522

    class CustomPinReader(MFRC522):
        def __init__(self):
            self.logger = logging.getLogger("smartclass.rfid")
            self.spi = SoftwareSPI(gpio, miso=miso, mosi=mosi,
                                   clock=clock, select=select)
            gpio.setup(reset, gpio.OUT, initial=gpio.LOW)
            time.sleep(0.001)
            gpio.output(reset, gpio.HIGH)
            time.sleep(0.05)
            try:
                self.MFRC522_Init()
                version = self.Read_MFRC522(self.VersionReg)
                if version in (0x00, 0xFF):
                    raise OSError("RC522 not responding; check power and custom SPI wiring")
            except Exception:
                self.close()
                raise

        def close(self):
            # Do not call the library's global GPIO.cleanup(): other sensors
            # and the buzzer may still be running.
            self.spi.close()
            gpio.output(reset, gpio.LOW)

        def Close_MFRC522(self):
            self.close()

    return CustomPinReader()
