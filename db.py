import os, sqlite3, json
from contextlib import closing

BASE_DIR = os.environ.get("SMARTCLASS_DIR", os.path.expanduser("~/smartclass"))
DB_PATH = os.environ.get("SMARTCLASS_DB", os.path.join(BASE_DIR, "classroom.db"))

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS classes(class_id TEXT PRIMARY KEY, name TEXT, room TEXT, schedule TEXT);
CREATE TABLE IF NOT EXISTS students(student_id TEXT PRIMARY KEY, name TEXT NOT NULL,
  class_id TEXT REFERENCES classes(class_id), status TEXT DEFAULT 'active',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS rfid_cards(rfid_uid TEXT PRIMARY KEY,
  student_id TEXT NOT NULL REFERENCES students(student_id), status TEXT DEFAULT 'active',
  issued_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS devices(device_id TEXT PRIMARY KEY, device_label TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS student_device_map(mapping_id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id TEXT REFERENCES students(student_id), device_id TEXT REFERENCES devices(device_id),
  valid_from TEXT, valid_to TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS attendance(attendance_id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id TEXT NOT NULL REFERENCES students(student_id),
  class_id TEXT NOT NULL REFERENCES classes(class_id),
  date TEXT NOT NULL, time TEXT NOT NULL, status TEXT DEFAULT 'present',
  UNIQUE(student_id, class_id, date));
CREATE TABLE IF NOT EXISTS sensor_readings(reading_id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT, temperature REAL, humidity REAL, smoke REAL, smoke_do INTEGER, flame REAL, flame_do INTEGER,
  air_quality REAL, sound REAL, dark INTEGER, motion INTEGER, label TEXT);
CREATE TABLE IF NOT EXISTS wifi_metrics(metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT, packet_rate REAL, retry_rate REAL, rssi REAL, mgmt_rate REAL,
  channel_utilization REAL);
CREATE TABLE IF NOT EXISTS ml_predictions(prediction_id INTEGER PRIMARY KEY AUTOINCREMENT,
  model_type TEXT, model_version TEXT, timestamp TEXT, label TEXT, score REAL, latency_ms REAL);
CREATE TABLE IF NOT EXISTS network_activity(activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
  timestamp TEXT, aggregate_key TEXT, domain TEXT, category TEXT, request_count INTEGER);
CREATE TABLE IF NOT EXISTS alerts(alert_id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT,
  severity TEXT, timestamp TEXT, message TEXT, source TEXT, status TEXT DEFAULT 'active');
CREATE TABLE IF NOT EXISTS audit_logs(log_id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT,
  action TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP, target TEXT, result TEXT);
"""

def connect():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con

def load_sensor_controls():
    with closing(connect()) as con:
        row = con.execute("SELECT value FROM app_settings WHERE key='sensor_controls'").fetchone()
    return json.loads(row['value']) if row else {}


def save_sensor_controls(settings):
    with closing(connect()) as con:
        con.execute("INSERT INTO app_settings(key,value) VALUES('sensor_controls',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(settings),))
        con.commit()


def load_network_config():
    with closing(connect()) as con:
        row = con.execute("SELECT value FROM app_settings WHERE key='network_config'").fetchone()
    return json.loads(row['value']) if row else {}


def save_network_config(config):
    with closing(connect()) as con:
        con.execute("INSERT INTO app_settings(key,value) VALUES('network_config',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(config),))
        con.commit()


def init():
    con = connect()
    try:
        con.executescript(SCHEMA)
        columns = {row["name"] for row in con.execute("PRAGMA table_info(sensor_readings)")}
        if "smoke_do" not in columns:
            con.execute("ALTER TABLE sensor_readings ADD COLUMN smoke_do INTEGER")
        con.commit()
    finally:
        con.close()

if __name__ == "__main__":
    init(); print("Database ready:", DB_PATH)
