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
        self.assertIn("SMART CLASSROOM 2.0", res.text)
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

    def test_05_admin_rfid_scan_security(self):
        """Verify POST /api/rfid/scan rejects unauthenticated calls and accepts valid admin keys."""
        # Unauthenticated call -> 401
        res_unauth = self.client.post("/api/rfid/scan", json={"uid": "E4A10B3F"})
        self.assertEqual(res_unauth.status_code, 401)

        # Authenticated call -> 200
        res_auth = self.client.post(
            "/api/rfid/scan",
            json={"uid": "E4A10B3F", "class_id": "BIT-A2"},
            headers={"X-API-Key": API_KEY}
        )
        self.assertEqual(res_auth.status_code, 200)
        data = res_auth.json()
        self.assertEqual(data["status"], "PROCESSED")
        self.assertEqual(data["uid"], "E4A10B3F")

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
