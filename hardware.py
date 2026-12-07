# hardware.py - single source of truth for pins and low-level drivers
# Based on Raspberry Pi 2 Model B Complete Sensor Wiring Guide + user custom pins
import glob
import time
import threading
try:
    import RPi.GPIO as GPIO
    HARDWARE_AVAILABLE = True
except ImportError:
    HARDWARE_AVAILABLE = False
    # Dummy mock for non-Pi environments
    class DummyGPIO:
        BCM = "BCM"
        IN = "IN"
        OUT = "OUT"
        HIGH = 1
        LOW = 0
        PUD_UP = "PUD_UP"
        @staticmethod
        def setwarnings(*_): pass
        @staticmethod
        def setmode(*_): pass
        @staticmethod
        def setup(*_, **__): pass
        @staticmethod
        def input(*_): raise RuntimeError("RPi.GPIO is unavailable; no physical reading")
        @staticmethod
        def output(*_): pass
        @staticmethod
        def cleanup(): pass
    GPIO = DummyGPIO()

try:
    import Adafruit_DHT
except ImportError:
    Adafruit_DHT = None

# All pin numbers are BCM GPIO numbers, matching the confirmed wiring.
PIN_DHT11 = 21       # physical 40
PIN_DHT = PIN_DHT11
PIN_MQ_DO = 2        # physical 3
PIN_SOUND_DO = 3     # physical 5, KY-037 digital output
PIN_PIR = 4          # physical 7
PIN_LDR_DO = 20      # physical 38
PIN_FLAME_DO = 16    # physical 36
PIN_BUZZER = 19      # physical 35
PIN_RC522_RST = 25   # physical 22
PIN_RC522_CS = 27    # physical 13 (RC522 SDA means SPI chip select)
PIN_SPI_MISO = 8     # physical 24
PIN_SPI_MOSI = 7     # physical 26
PIN_SPI_CLK = 22     # physical 15
PIN_LED_RED = PIN_LED_YELLOW = PIN_LED_GREEN = None  # removed
PIN_BUTTON = PIN_LAMP = None

# Software I2C: requires the supplied Pi boot configuration, see WIRING.md.
import os
I2C_BUS = 3
OLED_SDA = 26        # physical 37
OLED_SCL = 17        # physical 11
OLED_ADDR = int(os.environ.get("SMARTCLASS_OLED_ADDR", "0x3C"), 0)
OLED_DRIVER = os.environ.get("SMARTCLASS_OLED_DRIVER", "ssd1306")
OLED_PAGE_SECONDS = 3.0

# Comparator modules vary. Set these environment variables to 0 or 1 after
# checking idle/triggered levels with test_inputs.py; never infer voltage/PPM.
MQ_ACTIVE_LOW = os.environ.get("SMARTCLASS_MQ_ACTIVE_LOW", "1") == "1"
FLAME_ACTIVE_LOW = os.environ.get("SMARTCLASS_FLAME_ACTIVE_LOW", "1") == "1"
SOUND_ACTIVE_HIGH = os.environ.get("SMARTCLASS_SOUND_ACTIVE_HIGH", "1") == "1"
LDR_DARK_HIGH = os.environ.get("SMARTCLASS_LDR_DARK_HIGH", "1") == "1"
i2c_lock = threading.Lock()
spi_lock = threading.Lock()


def _check_bus_conflicts():
    from pathlib import Path
    # These default buses own pins now used for MQ, sound and custom RFID.
    if Path("/sys/class/spi_master/spi0").exists() or Path("/sys/class/i2c-adapter/i2c-1").exists():
        raise RuntimeError("Default SPI0/I2C1 must be disabled for this wiring. Apply config/pi-custom-wiring.txt as described in WIRING.md and reboot.")


def setup_gpio():
    _check_bus_conflicts()
    GPIO.setwarnings(False)
    GPIO.setmode(GPIO.BCM)
    for pin in (PIN_MQ_DO, PIN_PIR, PIN_SOUND_DO, PIN_FLAME_DO, PIN_LDR_DO):
        GPIO.setup(pin, GPIO.IN)
    GPIO.setup(PIN_BUZZER, GPIO.OUT, initial=GPIO.LOW)


def motion():
    return GPIO.input(PIN_PIR) == 1


def gas_reading():
    level = GPIO.input(PIN_MQ_DO)
    return {"value": (level == 0) if MQ_ACTIVE_LOW else (level == 1),
            "digital_level": level}


def flame_digital():
    level = GPIO.input(PIN_FLAME_DO)
    return (level == 0) if FLAME_ACTIVE_LOW else (level == 1)


def is_dark():
    level = GPIO.input(PIN_LDR_DO)
    return (level == 1) if LDR_DARK_HIGH else (level == 0)


def loud_sound():
    level = GPIO.input(PIN_SOUND_DO)
    return (level == 1) if SOUND_ACTIVE_HIGH else (level == 0)


def button_pressed():
    return False


def set_out(pin, on):
    if pin is not None:
        GPIO.output(pin, GPIO.HIGH if on else GPIO.LOW)


def create_rfid_reader():
    _check_bus_conflicts()
    from rfid_driver import create_reader
    return create_reader(GPIO, miso=PIN_SPI_MISO, mosi=PIN_SPI_MOSI,
                         clock=PIN_SPI_CLK, select=PIN_RC522_CS,
                         reset=PIN_RC522_RST)


# ---------- DHT11 Drivers (Sysfs Kernel Driver + Pure GPIO Bitbang Fallback) ----------
def _dht_dir():
    for d in glob.glob("/sys/bus/iio/devices/iio:device*"):
        try:
            name = open(d + "/name").read().lower()
            if "dht" in name:
                return d
        except OSError:
            pass
    return None

def _decode_dht11_bytes(b):
    """
    Validates checksum and parses 5 raw bytes exclusively for DHT11.
    Byte structure:
      Byte 0: Humidity integer
      Byte 1: Humidity decimal
      Byte 2: Temperature integer
      Byte 3: Temperature decimal
      Byte 4: Checksum ((Byte 0 + Byte 1 + Byte 2 + Byte 3) & 0xFF)
    """
    if len(b) < 5:
        return None, None
    if (sum(b[:4]) & 0xFF) != b[4]:
        return None, None

    hum = float(b[0]) + (float(b[1]) * 0.1)
    temp = float(b[2]) + (float(b[3]) * 0.1)

    # Standard DHT11 operational envelope (0-50/60 °C, 20-90/95 % RH)
    if 0.0 <= temp <= 60.0 and 15.0 <= hum <= 95.0:
        return round(temp, 1), round(hum, 1)

    return None, None

def _read_dht_gpio(pin=PIN_DHT11):
    """
    High-precision low-level bitbang read of DHT11 sensor on BCM pin.
    Eliminates OS scheduler delay bugs and trailing idle pulse distortion.
    """
    t, h, _ = read_dht11_debug(pin)
    return t, h

def read_dht11_debug(pin=PIN_DHT11):
    """
    Returns (temp_C, humidity_pct, debug_msg) for live diagnostics.
    """
    # Ensure BCM mode is always initialized
    try:
        GPIO.setwarnings(False)
        GPIO.setmode(GPIO.BCM)
    except Exception:
        pass

    # Prefer the kernel driver before requesting its GPIO in user space.
    # Never bit-bang a pin while the kernel owns it.
    directory = _dht_dir()
    if directory:
        try:
            from pathlib import Path
            t = int(Path(directory, "in_temp_input").read_text()) / 1000.0
            h = int(Path(directory, "in_humidityrelative_input").read_text()) / 1000.0
            if 0 <= t <= 60 and 15 <= h <= 95:
                return round(t, 1), round(h, 1), "OK (Sysfs Kernel Driver)"
            return None, None, "Kernel DHT11 reading out of range"
        except (OSError, ValueError) as exc:
            return None, None, f"Kernel DHT11 retry: {exc}"

    try:
        GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)
        time.sleep(0.005)
        if GPIO.input(pin) == 0:
            return None, None, f"Line stuck LOW on BCM GPIO {pin}; check DATA and power"
    except Exception as exc:
        return None, None, f"GPIO error on BCM {pin}: {exc}"

    # 2. Try Adafruit_DHT C-driver if installed
    if Adafruit_DHT is not None and hasattr(Adafruit_DHT, 'DHT11'):
        try:
            h, t = Adafruit_DHT.read(Adafruit_DHT.DHT11, pin)
            if t is not None and h is not None and (0 <= t <= 60 and 15 <= h <= 95):
                return round(float(t), 1), round(float(h), 1), "OK (Adafruit_DHT)"
        except Exception:
            pass

    # 3. High-precision GPIO bitbang
    try:
        # Start signal: pull LOW for 22ms
        GPIO.setup(pin, GPIO.OUT)
        GPIO.output(pin, GPIO.LOW)
        time.sleep(0.022)
        # Release line to INPUT with pull-up
        GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)

        pulses = []
        current_state = GPIO.input(pin)
        count = 0

        # Sample up to 10,000 iterations to guarantee full 40-bit frame capture
        for _ in range(10000):
            state = GPIO.input(pin)
            if state == current_state:
                count += 1
            else:
                pulses.append((current_state, count))
                current_state = state
                count = 1
        if count > 0:
            pulses.append((current_state, count))

        if len(pulses) < 10:
            return None, None, f"No response from sensor (0 pulses on GPIO {pin}). Verify DATA is on BCM GPIO {pin}."

        high_pulses = [c for st, c in pulses if st == 1]
        if len(high_pulses) < 40:
            return None, None, f"Incomplete pulse stream ({len(high_pulses)} high pulses, need >=40). Check VCC/contacts."

        # Extract exactly 40 payload bits (discard handshake and trailing idle pulse)
        if len(high_pulses) >= 42:
            data_highs = high_pulses[1:41]
        elif len(high_pulses) == 41:
            data_highs = high_pulses[-41:-1] if high_pulses[-1] > high_pulses[0] else high_pulses[1:41]
        else:
            data_highs = high_pulses[:40]

        avg_width = sum(data_highs) / len(data_highs)
        bytes_data = [0, 0, 0, 0, 0]
        for i, width in enumerate(data_highs):
            bit = 1 if width > avg_width else 0
            bytes_data[i // 8] = (bytes_data[i // 8] << 1) | bit

        calc_csum = sum(bytes_data[:4]) & 0xFF
        if calc_csum != bytes_data[4]:
            return None, None, f"Checksum mismatch (calc: 0x{calc_csum:02X}, got: 0x{bytes_data[4]:02X})"

        res = _decode_dht11_bytes(bytes_data)
        if res[0] is not None:
            return res[0], res[1], "OK (Bitbang)"
        return None, None, f"Values out of range: {bytes_data}"
    except Exception as e:
        return None, None, f"Bitbang error: {e}"

def read_dht11(retries=2):
    """
    Returns (temp_C, humidity_pct) or (None, None) for DHT11.
    """
    t, h, _ = read_dht11_debug(PIN_DHT11)
    if t is not None and h is not None:
        return t, h
    for _ in range(retries - 1):
        time.sleep(0.4)
        t, h, _ = read_dht11_debug(PIN_DHT11)
        if t is not None and h is not None:
            return t, h
    return None, None

read_dht = read_dht11
