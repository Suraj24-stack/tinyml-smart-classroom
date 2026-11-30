# hardware.py - single source of truth for pins and low-level drivers
# Based on Raspberry Pi 2 Model B Complete Sensor Wiring Guide + user custom pins
import glob
import time
import threading
try:
    import RPi.GPIO as GPIO
except ImportError:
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
        def input(*_): return 0
        @staticmethod
        def output(*_): pass
        @staticmethod
        def cleanup(): pass
    GPIO = DummyGPIO()

try:
    from smbus2 import SMBus
except ImportError:
    SMBus = None

try:
    import Adafruit_DHT
except ImportError:
    Adafruit_DHT = None

# ---------- BCM pin numbers (physical pin in comment) ----------
# Section 13 Master GPIO Connection Table + User Assigned Pins
PIN_DHT11       = 21   # physical pin 40 (BCM GPIO 21 - DHT11 DATA)
PIN_DHT         = PIN_DHT11
PIN_RC522_RST   = 5    # pin 29 (RC522 RST - dedicated GPIO reset)
PIN_PIR         = 6    # pin 31 (PIR Motion sensor)
PIN_RC522_CS    = 8    # pin 24 (RC522 SDA / SS - SPI0 CE0)
PIN_SPI_MISO    = 9    # pin 21 (SPI0 MISO)
PIN_SPI_MOSI    = 10   # pin 19 (SPI0 MOSI)
PIN_SPI_CLK     = 11   # pin 23 (SPI0 SCLK)
PIN_SOUND_DO    = 13   # pin 33 (Sound sensor DO)
PIN_FLAME_DO    = 18   # pin 12 (Flame sensor DO)
PIN_LDR_DO      = 19   # pin 35 (LDR light sensor DO)
PIN_BUZZER      = 22   # pin 15 (Buzzer signal)
PIN_LED_RED     = 23   # pin 16 (Red LED Anode - critical fire/alert)
PIN_LED_YELLOW  = 24   # pin 18 (Yellow LED Anode - warning/anomaly)
PIN_LED_GREEN   = 25   # pin 22 (Green LED Anode - normal state)

# Legacy aliases
PIN_BUTTON      = None
PIN_LAMP        = None

# ---------- I2C ----------
I2C_BUS   = 1
OLED_SDA  = 2          # pin 3
OLED_SCL  = 3          # pin 5
OLED_ADDR = 0x3C       # common SSD1306 address (or 0x3D)
ADS_ADDR  = 0x48       # legacy ADS1115 I2C address

# ---------- MCP3008 ADC & MQ-2 Settings ----------
# Voltage divider: 10k ohm (AO to junction) + 20k ohm (junction to GND)
# V_CH0 = V_MQ2 * 20 / (10 + 20) = V_MQ2 * (2/3)
# V_MQ2 = V_CH0 * 1.5
MQ_DIVIDER = 1.5
MCP3008_SPI_BUS    = 0
MCP3008_SPI_DEVICE = 1 # CE1 on GPIO7 / physical pin 26

# ---------- Module logic levels ----------
FLAME_ACTIVE_LOW  = True   # DO goes LOW when flame is detected
LDR_DARK_HIGH     = True   # DO goes HIGH when dark
SOUND_ACTIVE_HIGH = True   # DO goes HIGH on loud sound

i2c_lock = threading.Lock()
spi_lock = threading.Lock()

def setup_gpio():
    GPIO.setwarnings(False)
    GPIO.setmode(GPIO.BCM)
    for p in (PIN_PIR, PIN_SOUND_DO, PIN_FLAME_DO, PIN_LDR_DO):
        GPIO.setup(p, GPIO.IN)
    for p in (PIN_BUZZER, PIN_LED_RED, PIN_LED_YELLOW, PIN_LED_GREEN):
        GPIO.setup(p, GPIO.OUT, initial=GPIO.LOW)

def motion():
    return GPIO.input(PIN_PIR) == 1

def flame_digital():
    v = GPIO.input(PIN_FLAME_DO)
    return (v == 0) if FLAME_ACTIVE_LOW else (v == 1)

def is_dark():
    v = GPIO.input(PIN_LDR_DO)
    return (v == 1) if LDR_DARK_HIGH else (v == 0)

def loud_sound():
    v = GPIO.input(PIN_SOUND_DO)
    return (v == 1) if SOUND_ACTIVE_HIGH else (v == 0)

def button_pressed():
    # Retired in new wiring guide; return False safely
    return False

def set_out(pin, on):
    if pin is not None:
        GPIO.output(pin, GPIO.HIGH if on else GPIO.LOW)

# ---------- ESP8266 Hybrid ADC Driver (USB Serial + Wi-Fi HTTP) ----------
class HybridESP8266ADC:
    """Reads MQ-2 analog data from ESP8266:
    Priority 1: USB Serial (/dev/ttyUSB* or /dev/ttyACM*) at 115200 baud.
    Priority 2: Wi-Fi HTTP cache (/tmp/esp8266_gas.json).
    """
    def __init__(self, baud=115200):
        self.baud = baud
        self.ser = None
        self.port = None
        self.last_val = {"raw": None, "voltage": None, "source": "OFFLINE", "updated": 0}

    def _connect_serial(self):
        try:
            import serial
            ports = glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*")
            if ports:
                port = ports[0]
                if self.ser is None or self.port != port:
                    self.ser = serial.Serial(port, self.baud, timeout=0.2)
                    self.port = port
                return True
        except Exception:
            pass
        self.ser = None
        self.port = None
        return False

    def read(self):
        # 1. Try USB Serial
        if self._connect_serial():
            try:
                line = self.ser.readline().decode("utf-8", errors="ignore").strip()
                if line and "raw" in line:
                    import json
                    data = json.loads(line)
                    self.last_val = {
                        "raw": int(data.get("raw", 0)),
                        "voltage": float(data.get("voltage", 0.0)),
                        "source": "USB",
                        "updated": time.time()
                    }
                    return self.last_val
            except Exception:
                self.ser = None

        # 2. Try Wi-Fi HTTP cache
        cache_path = "/tmp/esp8266_gas.json"
        import os, json
        if os.path.exists(cache_path):
            try:
                with open(cache_path, "r") as f:
                    data = json.load(f)
                if time.time() - data.get("updated", 0) < 5.0:
                    self.last_val = {
                        "raw": int(data.get("raw", 0)),
                        "voltage": float(data.get("voltage", 0.0)),
                        "source": "WiFi",
                        "updated": data.get("updated", time.time())
                    }
                    return self.last_val
            except Exception:
                pass

        if time.time() - self.last_val["updated"] < 3.0 and self.last_val["source"] != "OFFLINE":
            return self.last_val

        return {"raw": None, "voltage": None, "source": "OFFLINE", "updated": 0}

    def mq_voltage(self):
        v = self.read().get("voltage")
        return v if v is not None else 0.0

    def close(self):
        if self.ser:
            try: self.ser.close()
            except Exception: pass

# Backward compatibility alias
MCP3008 = HybridESP8266ADC

# ---------- Legacy ADS1115 driver (backward compatibility) ----------
class ADS1115:
    def __init__(self, bus=I2C_BUS, addr=ADS_ADDR):
        self.bus = SMBus(bus) if SMBus else None
        self.addr = addr

    def read_voltage(self, ch, fast=False):
        if self.bus is None: return 0.0
        dr = 0b111 if fast else 0b100
        config = (1 << 15) | ((4 + ch) << 12) | (0b001 << 9) | (1 << 8) | (dr << 5) | 0b11
        with i2c_lock:
            self.bus.write_i2c_block_data(self.addr, 0x01, [config >> 8, config & 0xFF])
            time.sleep(0.002 if fast else 0.009)
            for _ in range(20):
                hi, _ = self.bus.read_i2c_block_data(self.addr, 0x01, 2)
                if hi & 0x80: break
                time.sleep(0.001)
            hi, lo = self.bus.read_i2c_block_data(self.addr, 0x00, 2)
        raw = (hi << 8) | lo
        if raw > 0x7FFF: raw -= 0x10000
        return max(0.0, raw * 4.096 / 32768.0)

    def mq_voltage(self):
        return self.read_voltage(0) * MQ_DIVIDER

    def flame_voltage(self):
        return self.read_voltage(1)

    def sound_level(self, samples=40):
        vals = [self.read_voltage(2, fast=True) for _ in range(samples)]
        return max(vals) - min(vals) if vals else 0.0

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

    # 0. Check physical line idle voltage
    try:
        GPIO.setup(pin, GPIO.IN, pull_up_down=GPIO.PUD_UP)
        time.sleep(0.005)
        if GPIO.input(pin) == 0:
            return None, None, f"Line is stuck LOW (0V) on GPIO {pin}. Check GND/VCC wires."
    except Exception as e:
        return None, None, f"GPIO error on pin {pin}: {e}"

    # 1. Try sysfs Linux Kernel driver first if enabled
    d = _dht_dir()
    if d:
        try:
            t = int(open(d + "/in_temp_input").read()) / 1000.0
            h = int(open(d + "/in_humidityrelative_input").read()) / 1000.0
            if 0 <= t <= 60 and 15 <= h <= 95:
                return round(t, 1), round(h, 1), "OK (Sysfs Kernel Driver)"
        except Exception:
            pass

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
            return None, None, f"No response from sensor (0 pulses on GPIO {pin}). Verify wire is on Pin {pin}."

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
