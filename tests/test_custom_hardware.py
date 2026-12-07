"""Regression checks for the confirmed wiring, transport and digital data path."""
import contextlib
import datetime
import importlib
import sqlite3
import sys
import tempfile
import types
import unittest
from collections import deque
from pathlib import Path
from unittest.mock import patch

import hardware
import hw
from fire_model import FireModel
from oled_display import OLEDDisplay, page_text
from rfid_driver import SoftwareSPI, create_reader
from telemetry_service import TelemetryService
import db


class FakeGPIO:
    BCM, IN, OUT, HIGH, LOW = 11, 1, 0, 1, 0
    def __init__(self, received=()):
        self.events = []
        self.levels = {}
        self.received = deque(received)
    def setmode(self, mode):
        self.events.append(('mode', mode))
    def setup(self, pin, mode, **kwargs):
        self.events.append(('setup', pin, mode, kwargs))
    def output(self, pin, level):
        self.events.append(('out', pin, level))
        self.levels[pin] = level
    def input(self, pin):
        if self.received:
            return self.received.popleft()
        return self.levels.get(pin, 0)
    def setwarnings(self, *_):
        pass
    def cleanup(self):
        self.events.append(('cleanup',))


class WiringTests(unittest.TestCase):
    def test_no_led_setup_can_drive_rfid_reset(self):
        gpio = FakeGPIO()
        with patch.object(hardware, 'GPIO', gpio), patch('pathlib.Path.exists', return_value=False):
            hardware.setup_gpio()
            hardware.set_out(hardware.PIN_LED_GREEN, True)
        outputs = [event[1] for event in gpio.events if event[0] == 'setup' and event[2] == gpio.OUT]
        self.assertEqual(outputs, [19])
        self.assertNotIn(25, [event[1] for event in gpio.events if event[0] == 'out'])

    def test_default_bus_conflict_blocks_gpio_changes(self):
        gpio = FakeGPIO()
        with patch.object(hardware, 'GPIO', gpio), patch('pathlib.Path.exists', return_value=True):
            with self.assertRaisesRegex(RuntimeError, 'SPI0/I2C1'):
                hardware.setup_gpio()
            with self.assertRaisesRegex(RuntimeError, 'SPI0/I2C1'):
                hardware.create_rfid_reader()
        self.assertEqual(gpio.events, [])

    def test_mq_polarity_is_digital_only(self):
        gpio = FakeGPIO()
        for active_low, level, expected in [(True, 0, True), (True, 1, False), (False, 1, True), (False, 0, False)]:
            gpio.levels[2] = level
            with patch.object(hardware, 'GPIO', gpio), patch.object(hardware, 'MQ_ACTIVE_LOW', active_low):
                data = hardware.gas_reading()
            self.assertEqual(data, {'value': expected, 'digital_level': level})

    def test_kernel_dht_does_not_request_gpio(self):
        gpio = FakeGPIO()
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, 'in_temp_input').write_text('25100')
            Path(tmp, 'in_humidityrelative_input').write_text('63000')
            with patch.object(hardware, 'GPIO', gpio), patch.object(hardware, '_dht_dir', return_value=tmp):
                self.assertEqual(hardware.read_dht11_debug()[:2], (25.1, 63.0))
        self.assertFalse(any(e[0] == 'setup' for e in gpio.events))


class SPITests(unittest.TestCase):
    def test_mode_zero_full_duplex_and_single_chip_select(self):
        bits = [(b >> bit) & 1 for b in (0x96, 0xF0) for bit in range(7, -1, -1)]
        gpio = FakeGPIO(bits)
        spi = SoftwareSPI(gpio, miso=8, mosi=7, clock=22, select=27)
        gpio.events.clear()
        self.assertEqual(spi.xfer2([0xA5, 0x3C]), [0x96, 0xF0])
        self.assertEqual([e for e in gpio.events if e[:2] == ('out', 27)], [('out', 27, 0), ('out', 27, 1)])
        self.assertEqual([e[2] for e in gpio.events if e[:2] == ('out', 7)],
                         [(b >> bit) & 1 for b in (0xA5, 0x3C) for bit in range(7, -1, -1)])
        self.assertEqual(gpio.levels[22], 0)

    def test_bus_returns_to_idle_after_read_error(self):
        gpio = FakeGPIO()
        spi = SoftwareSPI(gpio, miso=8, mosi=7, clock=22, select=27)
        with patch.object(gpio, 'input', side_effect=OSError('disconnected')):
            with self.assertRaises(OSError):
                spi.xfer2([0x80, 0])
        self.assertEqual((gpio.levels[27], gpio.levels[22]), (1, 0))

    def test_real_mfrc522_protocol_uses_custom_transport(self):
        gpio = FakeGPIO()
        rpi = types.ModuleType('RPi')
        rpi.GPIO = gpio
        spidev = types.ModuleType('spidev')
        spidev.SpiDev = lambda: self.fail('Hardware SPI0 must not be opened')
        class RegisterTransport:
            def __init__(self, *args, **kwargs):
                self.pins, self.closed = kwargs, False
            def xfer2(self, values):
                return [0, 0x92] if values[0] & 0x80 else [0, 0]
            def close(self):
                self.closed = True
        with patch.dict(sys.modules, {'RPi': rpi, 'RPi.GPIO': gpio, 'spidev': spidev}), \
             patch('rfid_driver.SoftwareSPI', RegisterTransport), patch('rfid_driver.time.sleep'):
            reader = create_reader(gpio, miso=8, mosi=7, clock=22, select=27, reset=25)
            self.assertEqual(reader.Read_MFRC522(reader.VersionReg), 0x92)
            self.assertEqual(reader.spi.pins, dict(miso=8, mosi=7, clock=22, select=27))
            reader.close()
            self.assertTrue(reader.spi.closed)
        self.assertNotIn(('cleanup',), gpio.events)


class OLEDTests(unittest.TestCase):
    snapshot = {'sensors': {'dht11_temp': {'value': 25.2}, 'dht11_hum': {'value': 62.0}}}

    def test_exact_three_second_page_boundaries_and_live_time(self):
        now = datetime.datetime(2026, 12, 6, 10, 45, 32)
        for seconds, expected in [(0, 'TEMPERATURE'), (2.999, 'TEMPERATURE'), (3, 'HUMIDITY'),
                                  (5.999, 'HUMIDITY'), (6, 'LOCAL TIME'), (8.999, 'LOCAL TIME'), (9, 'TEMPERATURE')]:
            self.assertEqual(page_text(self.snapshot, seconds, now)[0], expected)
        self.assertEqual(page_text(self.snapshot, 6, now)[1], '10:45:32')
        self.assertEqual(page_text(self.snapshot, 7, now.replace(second=33))[1], '10:45:33')
        self.assertEqual(page_text({}, 0, now)[1:], ('--', 'No reading'))

    def test_render_uses_three_pages_within_128_by_64(self):
        from PIL import Image, ImageDraw, ImageFont
        images = []
        @contextlib.contextmanager
        def canvas(device):
            image = Image.new('1', (128, 64))
            yield ImageDraw.Draw(image)
            images.append(image)
        module = types.ModuleType('luma.core.render')
        module.canvas = canvas
        display = OLEDDisplay.__new__(OLEDDisplay)
        display.device, display.started = object(), 100
        display.font = ImageFont.load_default(size=22)
        with patch.dict(sys.modules, {'luma.core.render': module}):
            for elapsed in (0, 3, 6):
                with patch('oled_display.time.monotonic', return_value=100 + elapsed):
                    display.render(self.snapshot)
        self.assertEqual(len(images), 3)
        self.assertTrue(all(im.getbbox() for im in images))
        self.assertNotEqual(images[0].tobytes(), images[1].tobytes())
        self.assertNotEqual(images[1].tobytes(), images[2].tobytes())


class DigitalFlowTests(unittest.TestCase):
    def test_missing_input_cannot_be_classified_normal(self):
        model = FireModel()
        for gas, flame, temp, label in [(False, False, 25, 'NORMAL'),
                                      (True, False, 25, 'SMOKE_HEAT_ANOMALY'),
                                      (None, True, None, 'HIGH_FIRE_RISK'),
                                      (None, False, 25, 'SENSOR_UNAVAILABLE'),
                                      (False, None, 25, 'SENSOR_UNAVAILABLE'),
                                      (False, False, None, 'SENSOR_UNAVAILABLE')]:
            actual, score, _ = model.predict(dict(gas_detected=gas, flame_detected=flame, temperature=temp))
            self.assertEqual(actual, label)
            self.assertIsNone(score)

    def test_real_cycle_persists_digital_smoke_without_voltage(self):
        service = TelemetryService()
        service.sensor_controls.configure({'motion_confirmation': 2, 'sound_active_high': False})
        service._cycle_count = 2
        service._running = True
        def finish(_):
            service._running = False
            service._stop_event.set()
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, 'DB_PATH', str(Path(tmp, 'test.db'))):
            db.init()
            with patch.object(hw, 'read_dht11', return_value=(25.0, 60.0)), \
                 patch.object(hw, 'gas_reading', return_value={'value': True, 'digital_level': 0}), \
                 patch.object(hw, 'flame_digital', return_value=False), \
                 patch.object(hw, 'motion', return_value=True), \
                 patch.object(hw, 'loud_sound', return_value=True), \
                 patch.object(hw, 'is_dark', return_value=False), \
                 patch.object(hw, 'set_out') as output, \
                 patch.object(service.wifi_monitor, 'features', return_value={'connected': True}), \
                 patch.object(service.wifi_monitor, 'classify', return_value=('NORMAL', 0.0)), \
                 patch.object(service, '_broadcast_frame', side_effect=finish):
                service._telemetry_loop()
            data = service.get_latest_state()
            self.assertIs(data['sensors']['mq2_gas']['value'], True)
            self.assertIsNone(data['sensors']['mq2_gas']['voltage'])
            self.assertEqual(data['sensors']['sound_sensor']['interface'], 'GPIO 3')
            self.assertEqual(data['sensors']['pir_motion']['interface'], 'GPIO 4')
            self.assertEqual(data['sensors']['pir_motion']['digital_level'], 1)
            self.assertFalse(data['sensors']['pir_motion']['value'])
            self.assertEqual(data['sensors']['sound_sensor']['digital_level'], 1)
            self.assertFalse(data['sensors']['sound_sensor']['value'])
            self.assertEqual(data['outputs'], dict(red_led=None, yellow_led=None, green_led=None, buzzer=True, alarm_active=True, alarm_muted=False))
            output.assert_called_once_with(19, True)
            con = db.connect()
            row = con.execute('SELECT smoke, smoke_do, flame FROM sensor_readings').fetchone()
            con.close()
            self.assertEqual(tuple(row), (None, 1, None))

    def test_api_lifespan_runs_oled_and_joins_all_workers(self):
        import threading
        import api
        from starlette.testclient import TestClient
        sampled = threading.Event()
        displayed = threading.Event()
        reader = types.SimpleNamespace(MI_OK=0, PICC_REQIDL=0x26,
                                       MFRC522_Request=lambda _: (1, None), close=lambda: None)
        class Display:
            def render(self, snapshot):
                displayed.set()
            def close(self):
                pass
        service = TelemetryService(poll_interval=0.02)
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, 'DB_PATH', str(Path(tmp, 'live.db'))), \
             patch.object(api, 'telemetry_engine', service), \
             patch.object(hw, 'setup_gpio'), patch.object(hw, 'create_rfid_reader', return_value=reader), \
             patch.object(hw, 'read_dht11', return_value=(25.0, 60.0)), \
             patch.object(hw, 'gas_reading', return_value={'value': False, 'digital_level': 1}), \
             patch.object(hw, 'flame_digital', return_value=False), \
             patch.object(hw, 'motion', return_value=False), patch.object(hw, 'loud_sound', return_value=False), \
             patch.object(hw, 'is_dark', return_value=False), patch.object(hw, 'set_out'), \
             patch.object(hw.GPIO, 'cleanup'), patch('oled_display.OLEDDisplay', Display), \
             patch.object(service.wifi_monitor, 'features', return_value={'connected': True}), \
             patch.object(service.wifi_monitor, 'classify', return_value=('NORMAL', 0.0)), \
             patch.object(service, '_broadcast_frame', side_effect=lambda _: sampled.set()):
            with TestClient(api.app) as client:
                self.assertTrue(sampled.wait(2))
                self.assertTrue(displayed.wait(2))
                frame = client.get('/api/telemetry/live').json()
                self.assertEqual(frame['display']['status'], 'ONLINE')
                self.assertEqual(frame['display']['page_seconds'], 3.0)
                self.assertEqual(frame['sensors']['dht11_temp']['value'], 25.0)
                self.assertIsNone(frame['outputs']['green_led'])
            self.assertFalse(service._running)
            self.assertTrue(all(not t.is_alive() for t in (service._thread, service._rfid_thread, service._oled_thread)))

    def test_existing_database_migrates_without_losing_analog_history(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, 'DB_PATH', str(Path(tmp, 'old.db'))):
            con = db.connect()
            con.executescript(db.SCHEMA.replace('smoke_do INTEGER, ', ''))
            con.execute('INSERT INTO sensor_readings(smoke) VALUES(2.5)')
            con.commit()
            con.close()
            db.init()
            db.init()
            con = db.connect()
            self.assertEqual(tuple(con.execute('SELECT smoke, smoke_do FROM sensor_readings').fetchone()), (2.5, None))
            con.close()


if __name__ == '__main__':
    unittest.main()
