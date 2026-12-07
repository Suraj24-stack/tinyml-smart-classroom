# Confirmed custom wiring — BCM numbering

| Signal | BCM GPIO | Physical header pin |
| --- | ---: | ---: |
| DHT11 DATA | 21 | 40 |
| MQ DO | 2 | 3 |
| KY-037 DO | 3 | 5 |
| PIR OUT | 4 | 7 |
| LDR DO | 20 | 38 |
| Flame DO | 16 | 36 |
| Buzzer signal | 19 | 35 |
| RC522 MISO | 8 | 24 |
| RC522 MOSI | 7 | 26 |
| RC522 SCK | 22 | 15 |
| RC522 SDA/SS | 27 | 13 |
| RC522 RST | 25 | 22 |
| OLED SDA | 26 | 37 |
| OLED SCL (labelled SCK in the drawing) | 17 | 11 |

All external LEDs are removed. GPIO25 must never be used as an LED output:
it now controls RC522 reset. RC522 SDA is SPI chip select, not I²C data.
The OLED is assumed to have an I²C interface (VCC, GND, SDA, SCL).

## Apply the boot settings automatically

From this repository on the Pi, run `sudo python3 configure_pi.py`, then reboot.
The helper backs up the original config beside it, disables conflicting default
bus/1-wire overlays, preserves unrelated settings, and adds the custom OLED and
DHT11 settings under `[all]`. It is safe to rerun. Use `--dry-run` to preview.
If the config includes another file, it stops without writing so the included
settings can be reviewed. The startup GPIO conflict check stays enabled.

## Before starting hardware

1. Power off before changing wires. Use a common ground. RC522 requires 3.3 V.
   **GPIO inputs are not 5 V tolerant**: confirm DO levels from MQ/KY-037/flame
   modules are at most 3.3 V; use appropriate level conversion if necessary.
   Software cannot correct an overvoltage. GPIO2/3 have fixed 3.3 V pull-ups.
2. Back up `/boot/firmware/config.txt` (older OS: `/boot/config.txt`).
3. Review existing sections/overlays. Remove or disable old SPI overlays,
   default I²C on GPIO2/3, and any 1-wire overlay on GPIO4 (now PIR).
   Remove older DHT overlays on other GPIOs. Merge
   `config/pi-custom-wiring.txt` into the active `[all]` section. Do not replace
   the whole boot configuration or append conflicting lines in other sections.
4. Reboot. Confirm `/dev/i2c-3` exists. The app refuses startup if default
   `/sys/class/spi_master/spi0` or `/sys/class/i2c-adapter/i2c-1` is still present,
   because those controllers claim GPIOs used in the new wiring.
5. The OLED defaults to SSD1306 at `0x3C`. A 128×64 size alone does not identify
   its controller. Use `SMARTCLASS_OLED_DRIVER=sh1106` for an SH1106, or
   `SMARTCLASS_OLED_ADDR=0x3D` if appropriate. With only the OLED on I²C3,
   `i2cdetect -y 3` can check its address before running the app.

The kernel DHT11 driver owns GPIO21 and exposes temperature/humidity via IIO;
the Python driver reads that before trying GPIO fallback. RFID uses Python SPI
mode 0 on the listed GPIOs, so no SPI0 device/overlay is needed. Software SPI is
slower than hardware SPI; actual card reads must be checked on the Pi.

## Buzzer behavior (BCM GPIO19)

An identified/registered RFID card gets one short 100 ms beep. A card held at
the reader does not beep repeatedly; remove it briefly before scanning again.
An unregistered card is logged without a confirmation beep. The active buzzer
sounds continuously whenever flame **or** MQ smoke/gas is detected. The
protected dashboard warning button can mute this event while keeping the
warning and alert history visible. The mute resets after both inputs report
clear, or immediately when another hazard becomes active. Unknown/error reads
preserve the previous danger state. Manual test OFF still returns HTTP 409
while a hazard is active; use `/api/buzzer/alarm` to explicitly mute/resume it.
Acknowledging old alert records through the legacy API does not silence it.
Program shutdown still switches the buzzer off. This assumes an **active**
buzzer/driver: a passive transducer needs PWM instead of a steady GPIO level.

The dashboard manual test sounds only while its button is held. Releasing,
canceling a touch, or leaving the page requests OFF. A 1.5-second server lease
also expires the manual test if browser updates stop. None of these actions
silences an automatic flame/gas alarm.

## Display and time

The OLED cycles temperature for 3 seconds, humidity for 3 seconds, then a live
HH:MM:SS clock for 3 seconds; the 9-second cycle repeats. It renders separately
from sensor polling and shows `-- / No reading` if DHT11 has no valid data.
The clock uses the Pi's local time and timezone, including network time sync.
For Nepal time, set `sudo timedatectl set-timezone Asia/Kathmandu` on the Pi.

## Check modules individually

Stop the dashboard/monitor before each diagnostic. Use `.venv/bin/python`:

- `test_inputs.py`: raw digital levels and decoded detection on configured pins.
- `test_dht11.py 21`: real DHT temperature/humidity (kernel driver preferred).
- `test_mq2.py`: MQ DO, without ADC/voltage or ESP8266.
- `test_rfid.py`: verify the reader responds, then tap a known card.
- `test_oled.py`: real temperature/humidity/time, 3 seconds per page.
- `test_outputs.py`: one buzzer beep; never touches removed LEDs.

Comparator boards differ. Defaults: MQ/flame active-low, sound active-high,
LDR dark-high. Observe idle and triggered DO in `test_inputs.py`; adjust these
environment variables to `0`/`1` if needed (same shell used to launch the app):

```
SMARTCLASS_MQ_ACTIVE_LOW=1
SMARTCLASS_FLAME_ACTIVE_LOW=1
SMARTCLASS_SOUND_ACTIVE_HIGH=1
SMARTCLASS_LDR_DARK_HIGH=1
```

A readable digital GPIO cannot prove a sensor is plugged in; disconnected DO
wires can float or follow pull-ups. Verify every physical sensor before using
its readings. Broad automatic pin scanners are disabled to avoid driving other
connected modules. This is a classroom prototype, not a certified fire alarm.

## References

- [Raspberry Pi GPIO electrical limits](https://www.raspberrypi.com/documentation/computers/raspberry-pi.html#gpio)
- [Official i2c-gpio and dht11 overlay parameters](https://github.com/raspberrypi/firmware/blob/master/boot/overlays/README)
- [Luma OLED driver usage](https://luma-oled.readthedocs.io/en/latest/python-usage.html)
- [MFRC522 upstream transport interface](https://github.com/pimylifeup/MFRC522-python)
