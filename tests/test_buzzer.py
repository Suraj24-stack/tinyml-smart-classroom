"""Buzzer priority and RFID/API integration without physical GPIO."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import api
import db
import hw
from buzzer_control import AlarmActiveError, BuzzerController
from telemetry_service import TelemetryService
from starlette.testclient import TestClient


class BuzzerTests(unittest.TestCase):
    def test_explicit_mute_stops_buzzer_but_preserves_warning_and_read_failure(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller.set_danger(flame=False, smoke=True)
        self.assertFalse(controller.set_alarm_muted(True))
        self.assertTrue(controller.alarm_active)
        self.assertTrue(controller.alarm_muted)
        controller.set_danger(flame=False, smoke=True)
        controller.set_danger(flame=None, smoke=None)
        self.assertEqual(levels, [True, False])
        self.assertFalse(controller.card_beep())
        controller.set_alarm_muted(False)
        self.assertEqual(levels, [True, False, True])

    def test_clear_rearms_next_event_and_new_hazard_rearms_during_muted_event(self):
        controller = BuzzerController(Mock())
        controller.set_danger(flame=False, smoke=True)
        controller.set_alarm_muted(True)
        controller.set_danger(flame=True, smoke=True)
        self.assertTrue(controller.active)
        self.assertFalse(controller.alarm_muted)
        controller.set_alarm_muted(True)
        controller.set_danger(flame=False, smoke=False)
        self.assertFalse(controller.alarm_muted)
        controller.set_danger(flame=True, smoke=False)
        self.assertTrue(controller.active)

    def test_mute_without_hazard_cannot_suppress_future_alarm(self):
        controller = BuzzerController(Mock())
        controller.set_alarm_muted(True)
        self.assertFalse(controller.alarm_muted)
        controller.set_danger(flame=True, smoke=False)
        self.assertTrue(controller.active)

    def test_failed_mute_write_does_not_claim_output_stopped(self):
        write = Mock(side_effect=[None, OSError('GPIO error')])
        controller = BuzzerController(write)
        controller.set_danger(flame=True, smoke=False)
        with self.assertRaises(OSError):
            controller.set_alarm_muted(True)
        self.assertTrue(controller.active)
        self.assertFalse(controller.alarm_muted)

    def test_card_gets_exactly_one_short_beep(self):
        levels = []
        pause = Mock()
        controller = BuzzerController(levels.append, pause=pause)
        self.assertTrue(controller.card_beep())
        self.assertEqual(levels, [True, False])
        pause.assert_called_once_with(0.1)

    def test_alarm_stays_continuous_until_both_sources_clear(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller.set_danger(flame=True, smoke=False)
        controller.set_danger(flame=False, smoke=True)
        controller.set_danger(flame=True, smoke=True)
        controller.set_danger(flame=False, smoke=True)
        self.assertEqual(levels, [True])
        controller.set_danger(flame=False, smoke=False)
        self.assertEqual(levels, [True, False])

    def test_card_cannot_interrupt_alarm(self):
        levels = []
        pause = Mock()
        controller = BuzzerController(levels.append, pause=pause)
        controller.set_danger(flame=False, smoke=True)
        self.assertFalse(controller.card_beep())
        pause.assert_not_called()
        self.assertEqual(levels, [True])

    def test_danger_arriving_during_card_beep_keeps_output_on(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller._pause = lambda _: controller.set_danger(flame=True, smoke=False)
        controller.card_beep()
        self.assertEqual(levels, [True])
        self.assertTrue(controller.alarm_active)
        controller.set_danger(flame=False, smoke=False)
        self.assertEqual(levels, [True, False])

    def test_read_failure_cannot_clear_previous_danger(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller.set_danger(flame=True, smoke=False)
        controller.set_danger(flame=None, smoke=False)
        self.assertEqual(levels, [True])
        controller.set_danger(flame=False, smoke=False)
        self.assertEqual(levels, [True, False])

    def test_manual_off_cannot_mute_and_manual_on_cannot_latch_alarm(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller.set_manual(True)
        controller.set_danger(flame=False, smoke=True)
        with self.assertRaises(AlarmActiveError):
            controller.set_manual(False)
        controller.set_manual(True)
        self.assertEqual(levels, [True])
        controller.set_danger(flame=False, smoke=False)
        self.assertEqual(levels, [True, False])

    def test_shutdown_stops_alarm(self):
        levels = []
        controller = BuzzerController(levels.append)
        controller.set_danger(flame=True, smoke=True)
        controller.close()
        self.assertEqual(levels, [True, False])
        self.assertFalse(controller.card_beep())


class FakeTimer:
    def __init__(self, seconds, callback, args):
        self.seconds, self.callback, self.args = seconds, callback, args
        self.cancelled = False
    def start(self):
        pass
    def cancel(self):
        self.cancelled = True
    def fire(self):
        self.callback(*self.args)


class HoldLeaseTests(unittest.TestCase):
    def setUp(self):
        self.levels, self.timers = [], []
        def timer(seconds, callback, args):
            item = FakeTimer(seconds, callback, args)
            self.timers.append(item)
            return item
        self.controller = BuzzerController(self.levels.append, timer_factory=timer)
    def tearDown(self):
        self.controller.close()
    def test_unreleased_hold_expires_and_late_heartbeat_cannot_restart_it(self):
        self.controller.set_manual(True, hold_id='press-1')
        self.assertEqual(self.timers[-1].seconds, 1.5)
        self.timers[-1].fire()
        self.assertEqual(self.levels, [True, False])
        self.controller.set_manual(True, hold_id='press-1')
        self.assertEqual(self.levels, [True, False])
    def test_heartbeat_extends_lease_and_old_timer_cannot_stop_current_hold(self):
        self.controller.set_manual(True, hold_id='press-1')
        old_timer = self.timers[-1]
        self.controller.set_manual(True, hold_id='press-1')
        self.assertTrue(old_timer.cancelled)
        old_timer.fire()
        self.assertTrue(self.controller.active)
        self.controller.set_manual(False, hold_id='press-1')
        self.assertEqual(self.levels, [True, False])
    def test_release_arriving_before_press_blocks_delayed_on(self):
        self.controller.set_manual(False, hold_id='press-1')
        self.controller.set_manual(True, hold_id='press-1')
        self.assertEqual(self.levels, [])
    def test_release_from_old_press_does_not_stop_new_press(self):
        self.controller.set_manual(True, hold_id='press-1')
        self.controller.set_manual(True, hold_id='press-2')
        self.controller.set_manual(False, hold_id='press-1')
        self.assertTrue(self.controller.active)
        self.controller.set_manual(False, hold_id='press-2')
        self.assertFalse(self.controller.active)
    def test_expired_manual_timer_cannot_stop_real_alarm(self):
        self.controller.set_manual(True, hold_id='press-1')
        timer = self.timers[-1]
        self.controller.set_danger(flame=True, smoke=False)
        timer.fire()
        self.assertEqual(self.levels, [True])
        with self.assertRaises(AlarmActiveError):
            self.controller.set_manual(False, hold_id='press-1')
        self.controller.set_danger(flame=False, smoke=False)
        self.assertEqual(self.levels, [True, False])


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patch_db = patch.object(db, 'DB_PATH', str(Path(self.temp.name, 'test.db')))
        self.patch_db.start()
        db.init()
        self.service = TelemetryService()
        self.service.buzzer = BuzzerController(Mock(), pause=Mock())
        con = db.connect()
        con.execute("INSERT INTO classes(class_id,name) VALUES('BIT-A2','Test')")
        con.execute("INSERT INTO students(student_id,name,class_id) VALUES('S1','Test Student','BIT-A2')")
        con.execute("INSERT INTO rfid_cards(rfid_uid,student_id) VALUES('12345678','S1')")
        con.commit()
        con.close()

    def tearDown(self):
        self.service.buzzer.close()
        self.patch_db.stop()
        self.temp.cleanup()

    def test_only_identified_card_beeps(self):
        with patch.object(self.service.buzzer, 'card_beep') as beep:
            self.service._handle_rfid_card('UNKNOWN')
            beep.assert_not_called()
            self.service._handle_rfid_card('12345678')
            beep.assert_called_once_with()

    def test_attendance_accepts_registered_card_and_rejects_unknown_without_duplicate(self):
        self.service._handle_rfid_card('12345678')
        attendance = self.service.get_latest_state()['attendance']
        self.assertEqual(attendance['last_student']['status'], 'PRESENT')
        self.assertEqual(attendance['last_student']['name'], 'Test Student')
        self.assertEqual(attendance['present_count'], 1)
        self.assertEqual(self.service.latest_rfid['source'], 'physical_reader')
        self.service._handle_rfid_card('12345678')
        attendance = self.service.get_latest_state()['attendance']
        self.assertEqual(attendance['present_count'], 1)
        self.assertIn('Already Checked In', attendance['last_scan_message'])
        self.service._handle_rfid_card('UNKNOWN')
        attendance = self.service.get_latest_state()['attendance']
        self.assertEqual(attendance['last_student']['status'], 'UNREGISTERED')
        self.assertEqual(attendance['present_count'], 1)

    def test_held_card_processed_once_until_removed(self):
        self.service._running = True
        events = [0.0, 0.15, 0.3, 1.2, 1.4]
        class Reader:
            MI_OK = 0
            PICC_REQIDL = 0x26
            def __init__(self):
                self.calls = 0
            def MFRC522_Request(self, _):
                self.calls += 1
                if self.calls == 4:
                    return 1, None  # absent long enough to allow a new presentation
                if self.calls == 5:
                    self.service._running = False
                return 0, None
            def MFRC522_Anticoll(self):
                return 0, [0x12, 0x34, 0x56, 0x78]
            def close(self):
                pass
        reader = Reader()
        reader.service = self.service
        # Initial time, then each valid/absent sample.
        with patch.object(hw, 'create_rfid_reader', return_value=reader), \
             patch('telemetry_service.time.monotonic', side_effect=[0.0] + events), \
             patch.object(self.service._stop_event, 'wait'), \
             patch.object(self.service, '_handle_rfid_card') as handle:
            self.service._rfid_loop()
        self.assertEqual(handle.call_count, 2)

    def test_reader_retries_after_init_failure_and_reports_real_source(self):
        self.service._running = True
        observed = []
        service = self.service
        class Reader:
            MI_OK = 0
            PICC_REQIDL = 0x26
            def MFRC522_Request(self, _):
                service._running = False
                return 0, None
            def MFRC522_Anticoll(self):
                return 0, [0x12, 0x34, 0x56, 0x78]
            def close(self):
                pass
        def wait(seconds):
            observed.append((seconds, self.service.get_latest_state()['sensors']['rfid_card']['reader_status']))
        with patch.object(hw, 'create_rfid_reader', side_effect=[OSError('no response'), Reader()]) as create, \
             patch.object(self.service._stop_event, 'wait', side_effect=wait):
            self.service._rfid_loop()
        self.assertEqual(create.call_count, 2)
        self.assertIn((5, 'OFFLINE'), observed)
        frame = self.service.get_latest_state()['sensors']['rfid_card']
        self.assertEqual(frame['reader_status'], 'ONLINE')
        self.assertEqual(frame['source'], 'physical_reader')
        self.assertEqual(frame['last_uid'], '12345678')
        self.service.latest_rfid.update(status='OFFLINE (OSError)', reader_status='OFFLINE')
        self.assertEqual(self.service.get_latest_state()['sensors']['rfid_card']['reader_status'], 'OFFLINE')

    def test_acknowledgment_and_manual_off_do_not_silence_hazard(self):
        con = db.connect()
        alert = con.execute("INSERT INTO alerts(type,severity,status) VALUES('HIGH_FIRE_RISK','critical','active')").lastrowid
        con.commit()
        con.close()
        self.service.buzzer.set_danger(flame=True, smoke=False)
        with patch.object(api, 'telemetry_engine', self.service):
            client = TestClient(api.app)
            headers = {'X-API-Key': api.API_KEY}
            result = client.post(f'/api/alerts/{alert}/acknowledge', headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.json()['alarm_active'])
            result = client.post('/api/actuators/control', headers=headers,
                                 json={'actuator': 'buzzer', 'state': False})
            self.assertEqual(result.status_code, 409)
            self.assertTrue(self.service.buzzer.active)


if __name__ == '__main__':
    unittest.main()
