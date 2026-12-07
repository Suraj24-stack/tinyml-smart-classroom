# Smart Classroom — custom Raspberry Pi 2 wiring

This local adaptation uses the confirmed BCM pin map in [WIRING.md](WIRING.md).
MQ, KY-037 sound, LDR, flame and PIR use digital GPIO; DHT11 supplies temperature
and humidity. There is **no ESP8266, ADC or external red/yellow/green LED**.
The RC522 uses software SPI on custom pins. The 128×64 OLED uses software I²C
and cycles **temperature → humidity → local time**, each for **3 seconds**.

## Prepare the Pi

Read [WIRING.md](WIRING.md) before running any hardware script. In particular,
run `sudo python3 configure_pi.py` to back up and apply the boot settings,
then reboot. Cloning/starting the app does not install those settings automatically.

On Raspberry Pi OS:

```sh
sudo apt update
sudo apt install python3-venv python3-dev python3-rpi.gpio python3-spidev python3-smbus i2c-tools iw python3-pil fonts-dejavu-core
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
```

Run one entry point at a time, from this folder:

```sh
.venv/bin/python run_app.py
# OR: .venv/bin/python monitor_all.py
```

`main.py` delegates to the same launcher. The dashboard is at
`http://<pi-ip>:8000`; API documentation is at `/docs`. The terminal monitor also
runs the OLED and RFID. Stop with Ctrl+C before launching another process.

## What changed

- `hardware.py`: sole source of BCM pin numbers and comparator polarity settings.
- `rfid_driver.py`: software SPI transport, reusing mfrc522's card protocol.
- `oled_display.py`: independent OLED worker with 3-second pages and live time.
- `telemetry_service.py`: one shared sensor engine for server and terminal.
- `fire_model.py`: digital rules; the old analog-trained models are not loaded.
- Dashboard: prominent temperature/humidity readings above compact gas, flame,
  ambient light, motion, sound, and hold-to-sound buzzer cards, with the detailed
  sensor matrix underneath. Ambient light shows Daytime/Nighttime from the LDR
  comparator's bright/dark state; this is not a clock-based day/night calculation
  or a lux measurement.
  Temperature and humidity histories use separate charts with °C and % RH units.
- SQLite: adds nullable `smoke_do` without removing existing rows/analog columns.

Digital MQ output is a threshold alarm, **not** a gas voltage or PPM reading.
`voltage` and ADC `raw` stay null for API compatibility. `value` is detected/clear,
`digital_level` is the actual 0/1 GPIO level. Missing readings stay unknown.
Rule classifications carry no invented confidence probability. Recognized RFID
cards get one 100 ms confirmation beep per presentation; unknown cards do not
beep. Flame or MQ smoke/gas detection sounds the active buzzer continuously
until **both** inputs report clear. RFID feedback, manual controls and alert
acknowledgment cannot interrupt that alarm. If an alarming sensor read fails,
the alarm stays on until that input supplies a clear reading. Shutdown turns
all outputs off. Wi-Fi analysis still uses `wlan0` statistics.

Present a physical card to the RC522: its UID is read automatically and looked
up in the student registry. Stop the app and use `python3 enroll.py` once to
associate a real card with a student; then restart the app. Manual hex entry
has been removed from the dashboard, and `/api/rfid/scan` returns HTTP 410 rather
than creating attendance. Reader health is separate from the last scan and an
offline reader retries every 5 seconds. Existing attendance records are preserved.
The attendance screen welcomes a registered student and reports an invalid card
for an unregistered UID. Repeated registered taps confirm the existing check-in
without increasing the daily total. An old scan or an unverified/offline reader
does not display a fresh welcome.

The API still supports live RFID attendance and protected buzzer control. Removed LED
commands return HTTP 400. Configure `SMARTCLASS_API_KEY` before network use.
Data defaults to `~/smartclass/classroom.db`; override with `SMARTCLASS_DB`.

Unlock dashboard controls with the admin key, then **hold** the buzzer button to
sound it and release to stop the manual test. Touch cancellation, losing focus,
or leaving the page also releases it. The browser renews a 1.5-second server
lease while held, so a lost connection cannot leave a manual test running
indefinitely. Automatic flame/gas alarms retain priority over this button.
Direct API clients must renew `state: true` within that lease and use one
`hold_id` per press; send `state: false` with the same ID on release.

The dashboard uses real API values: missing readings show an em dash, brief
DHT retries label the last cached sample, and disconnected telemetry is marked
stale. A Mac preview explicitly identifies itself and has no physical sensor
data. The optional temperature/humidity chart uses Chart.js; the live cards
and controls still work if that library cannot load.

## Tests (no Pi hardware required)

```sh
python3 -m venv .venv-test
.venv-test/bin/python -m pip install -r requirements-dev.txt
# Protocol package only; physical GPIO/spidev is mocked on a Mac/PC.
.venv-test/bin/python -m pip install --no-deps mfrc522==0.0.7
.venv-test/bin/python -m unittest test_api_telemetry tests.test_custom_hardware tests.test_buzzer tests.test_pi_config -v
node tests/dashboard.test.cjs
```

Do not use broad `test_*.py` discovery: root test files such as `test_inputs.py`
are interactive physical-device diagnostics, not automated unit tests.
See WIRING.md for live checks; software tests do not verify physical wiring,
module polarity, voltage, display controller or radio/card performance.

Original project: https://github.com/Suraj24-stack/tinyml-smart-classroom
