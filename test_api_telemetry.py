# test_api_telemetry.py - Automated End-to-End Test Suite for FastAPI Telemetry & Security
import os
import unittest
import tempfile
_TEST_DIR = tempfile.TemporaryDirectory()
os.environ["SMARTCLASS_DB"] = os.path.join(_TEST_DIR.name, "test.db")
from starlette.testclient import TestClient

import db
from api import app, API_KEY
from telemetry_service import telemetry_engine

class TestSmartClassroomAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Initialize test database schema
        db.init()
        # Seed test student and RFID card
        con = db.connect()
        con.execute("INSERT OR IGNORE INTO classes(class_id, name, room) VALUES('BIT-A2', 'Computer Networks', 'Lab 2')")
        con.execute("INSERT OR IGNORE INTO students(student_id, name, class_id) VALUES('ST-101', 'Suraj Khadka', 'BIT-A2')")
        con.execute("INSERT OR IGNORE INTO rfid_cards(rfid_uid, student_id) VALUES('E4A10B3F', 'ST-101')")
        con.commit()
        con.close()

    def setUp(self):
        self.client = TestClient(app)

    def test_01_public_web_dashboard(self):
        """Verify the public web dashboard loads without authentication."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("Smart Classroom 2.0", res.text)
        self.assertIn("Live Sensor Telemetry Matrix", res.text)

    def test_02_live_telemetry_snapshot(self):
        """Verify GET /api/telemetry/live returns full 8-sensor matrix and actuator states."""
        res = self.client.get("/api/telemetry/live")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        
        self.assertIn("timestamp", data)
        self.assertIn("cycle", data)
        self.assertIn("sensors", data)
        self.assertIn("outputs", data)
        self.assertIn("fire_risk", data)
        self.assertIn("wifi_anomaly", data)
        self.assertIn("attendance", data)

        sensors = data["sensors"]
        for expected in ["dht11_temp", "dht11_hum", "mq2_gas", "pir_motion", "sound_sensor", "flame_sensor", "ldr_light", "rfid_card"]:
            self.assertIn(expected, sensors)
            self.assertIn("name", sensors[expected])
            self.assertIn("reading", sensors[expected])
            self.assertIn("status", sensors[expected])

    def test_03_dashboard_summary(self):
        """Verify GET /api/dashboard returns classroom stats and active alerts."""
        res = self.client.get("/api/dashboard")
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertIn("attendance_count", data)
        self.assertIn("active_alerts", data)

    def test_04_fire_and_wifi_status(self):
        """Verify GET /api/fire/status and /api/wifi/status return model predictions."""
        res_fire = self.client.get("/api/fire/status")
        self.assertEqual(res_fire.status_code, 200)
        self.assertIn("live", res_fire.json())

        res_wifi = self.client.get("/api/wifi/status")
        self.assertEqual(res_wifi.status_code, 200)
        self.assertIn("live", res_wifi.json())

    def test_05_manual_rfid_cannot_create_attendance(self):
        from unittest.mock import patch
        res = self.client.post("/api/rfid/scan", json={"uid": "E4A10B3F"})
        self.assertEqual(res.status_code, 401)
        with patch.object(telemetry_engine, "_handle_rfid_card") as process:
            res = self.client.post("/api/rfid/scan", json={"uid": "E4A10B3F"},
                                   headers={"X-API-Key": API_KEY})
            self.assertEqual(res.status_code, 410)
            process.assert_not_called()
        self.assertIn("Present the card", res.json()["detail"])

    def test_06_admin_actuator_control(self):
        """Verify POST /api/actuators/control allows authorized testing of virtual/physical outputs."""
        # Unauth -> 401
        res_unauth = self.client.post("/api/actuators/control", json={"actuator": "green_led", "state": True})
        self.assertEqual(res_unauth.status_code, 401)

        # Removed hardware must be rejected, even with an admin key.
        res_auth = self.client.post(
            "/api/actuators/control",
            json={"actuator": "green_led", "state": True},
            headers={"X-API-Key": API_KEY}
        )
        self.assertEqual(res_auth.status_code, 400)
        self.assertIn("removed", res_auth.json()["detail"])

    def test_07_alert_lifecycle(self):
        """Verify alert creation and admin acknowledgment."""
        con = db.connect()
        cur = con.execute("INSERT INTO alerts(type, severity, timestamp, message, source, status) VALUES('TEST_ALERT', 'medium', '2026-12-01 00:00:00', 'Unit test alert', 'test', 'active')")
        alert_id = cur.lastrowid
        con.commit()
        con.close()

        # Unauth acknowledgment -> 401
        res_unauth = self.client.post(f"/api/alerts/{alert_id}/acknowledge")
        self.assertEqual(res_unauth.status_code, 401)

        # Auth acknowledgment -> 200
        res_auth = self.client.post(f"/api/alerts/{alert_id}/acknowledge", headers={"X-API-Key": API_KEY})
        self.assertEqual(res_auth.status_code, 200)
        self.assertEqual(res_auth.json()["status"], "ACKNOWLEDGED")

    def test_buzzer_hold_api_preserves_press_identity_and_alarm_priority(self):
        from unittest.mock import patch
        from buzzer_control import BuzzerController
        from tests.test_buzzer import FakeTimer
        writes = []
        buzzer = BuzzerController(writes.append, timer_factory=FakeTimer)
        headers = {"X-API-Key": API_KEY}
        def command(on, hold_id="api-hold"):
            return self.client.post("/api/actuators/control", headers=headers,
                json={"actuator": "buzzer", "state": on, "hold_id": hold_id})
        with patch.object(telemetry_engine, "buzzer", buzzer):
            try:
                response = command(True)
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.json()["state"])
                self.assertEqual(response.json()["manual_lease_seconds"], 1.5)
                self.assertFalse(command(False).json()["state"])
                self.assertFalse(command(True).json()["state"])
                buzzer.set_danger(flame=True, smoke=False)
                self.assertEqual(command(False).status_code, 409)
                self.assertTrue(buzzer.active)
                self.assertEqual(command(True, "bad token").status_code, 422)
                self.assertEqual(writes, [True, False, True])
            finally:
                buzzer.close()

    def test_08_websocket_stream(self):
        """Verify WebSocket /ws/telemetry connection and dynamic frame delivery."""
        with self.client.websocket_connect("/ws/telemetry") as websocket:
            data = websocket.receive_json()
            self.assertIn("timestamp", data)
            self.assertIn("sensors", data)
            self.assertIn("outputs", data)
            self.assertIn("fire_risk", data)
            self.assertIn("wifi_anomaly", data)
            self.assertEqual(data["system_status"], "INITIALIZING")

    def test_current_alarm_mute_is_protected_and_keeps_hazard_visible(self):
        from unittest.mock import patch
        from buzzer_control import BuzzerController
        buzzer = BuzzerController(lambda _: None)
        buzzer.set_danger(flame=True, smoke=False)
        with patch.object(telemetry_engine, 'buzzer', buzzer):
            self.assertEqual(self.client.post('/api/buzzer/alarm', json={'muted':True}).status_code,401)
            response = self.client.post('/api/buzzer/alarm', json={'muted':True}, headers={'X-API-Key':API_KEY})
            self.assertEqual(response.status_code,200)
            self.assertFalse(response.json()['buzzer'])
            self.assertTrue(response.json()['alarm_active'])
            self.assertTrue(response.json()['alarm_muted'])
            self.assertTrue(self.client.get('/api/telemetry/live').json()['outputs']['alarm_muted'])
            self.client.post('/api/buzzer/alarm',json={'muted':False},headers={'X-API-Key':API_KEY})
            self.assertTrue(buzzer.active)
        buzzer.close()

    def test_sensor_controls_validate_authorization_and_persist(self):
        original = telemetry_engine.sensor_controls.settings()
        settings = {**original, 'sound_confirmation':3, 'sound_active_high':False}
        try:
            self.assertEqual(self.client.put('/api/sensors/controls',json=settings).status_code,401)
            response = self.client.put('/api/sensors/controls',json=settings,headers={'X-API-Key':API_KEY})
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.json()['settings'],settings)
            self.assertEqual(db.load_sensor_controls(),settings)
            self.assertEqual(self.client.get('/api/sensors/controls').json()['settings'],settings)
            self.assertEqual(self.client.put('/api/sensors/controls',json={**settings,'sound_confirmation':0},headers={'X-API-Key':API_KEY}).status_code,422)
        finally:
            telemetry_engine.sensor_controls.configure(original)
            db.save_sensor_controls(original)

    def test_09_admin_verify_endpoint(self):
        """Verify POST /api/admin/verify validates Admin@Suraj# properly."""
        # Bad key -> 401
        res_bad = self.client.post("/api/admin/verify", headers={"X-API-Key": "wrong-password"})
        self.assertEqual(res_bad.status_code, 401)

        # Good key -> 200
        res_good = self.client.post("/api/admin/verify", headers={"X-API-Key": API_KEY})
        self.assertEqual(res_good.status_code, 200)
        self.assertEqual(res_good.json()["status"], "AUTHORIZED")

if __name__ == "__main__":
    unittest.main()
