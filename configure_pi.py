"""Apply the confirmed GPIO boot configuration, with a backup and atomic write."""
import argparse
import datetime
import os
from pathlib import Path
import re
import shutil
import tempfile

BEGIN = "# BEGIN SMARTCLASS CUSTOM GPIO"
END = "# END SMARTCLASS CUSTOM GPIO"
BLOCK = "\n".join((
    BEGIN,
    "[all]",
    "dtparam=spi=off",
    "dtparam=i2c_arm=off",
    "dtoverlay=i2c-gpio,bus=3,i2c_gpio_sda=26,i2c_gpio_scl=17",
    "dtoverlay=dht11,gpiopin=21",
    END,
))


def build_config(text):
    if text.count(BEGIN) != text.count(END) or text.count(BEGIN) > 1:
        raise ValueError("Incomplete/duplicate Smart Classroom config block; review the file first")
    if BEGIN in text:
        start, finish = text.index(BEGIN), text.index(END)
        if finish < start:
            raise ValueError("Invalid Smart Classroom config block order")
        text = text[:start] + text[finish + len(END):]

    lines = []
    for line in text.splitlines():
        active = line.strip()
        if re.match(r"include\s+", active):
            raise ValueError("Boot config includes another file; review included settings before applying automatically")
        overlay = re.match(r"dtoverlay\s*=\s*([^,#\s]+)", active)
        if overlay and overlay.group(1).startswith((
            "spi0", "spi1", "i2c1", "i2c-gpio", "i2c-bcm2708", "dht11", "w1-gpio"
        )):
            # Preserve the old setting for review/rollback rather than deleting it.
            line = "# Disabled for Smart Classroom wiring: " + line
        elif re.match(r"dtparam\s*=", active):
            # A line can contain unrelated parameters such as audio=on.
            # Rewrite only the default bus toggles, preserving its other settings.
            line = re.sub(r"(?<=\=)(.*)", _disable_default_buses, line, count=1)
        lines.append(line)
    return "\n".join(lines).rstrip() + "\n\n" + BLOCK + "\n"


def _disable_default_buses(match):
    params, marker, comment = match.group(1).partition("#")
    items = params.split(",")
    for index, item in enumerate(items):
        if item.strip().split("=", 1)[0].strip() in ("spi", "i2c", "i2c_arm"):
            key = item.strip().split("=", 1)[0].strip()
            items[index] = key + "=off"
    result = ",".join(items)
    if marker:
        result = result.rstrip() + " #" + comment
    return result


def apply_config(path):
    old = path.read_text()
    new = build_config(old)
    if new == old:
        return None
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    backup = path.with_name(path.name + ".smartclass-backup-" + stamp)
    shutil.copy2(path, backup)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", dir=path.parent,
                                         prefix=".smartclass-", delete=False) as output:
            temporary = Path(output.name)
            output.write(new)
            output.flush()
            os.fsync(output.fileno())
        shutil.copystat(path, temporary)
        os.replace(temporary, path)
        if path.read_text() != new:
            raise OSError("Boot config read-back verification failed; backup: " + str(backup))
    finally:
        if temporary and temporary.exists():
            temporary.unlink()
    return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Print proposed config without changing files")
    args = parser.parse_args()
    config = next((p for p in (Path("/boot/firmware/config.txt"), Path("/boot/config.txt"))
                   if p.is_file()), None)
    if config is None:
        parser.error("No Raspberry Pi boot config found; run this on the Pi")
    try:
        if args.dry_run:
            print(build_config(config.read_text()))
            return
        if os.geteuid() != 0:
            parser.error("Run sudo python3 configure_pi.py")
        backup = apply_config(config)
    except (OSError, ValueError) as exc:
        parser.exit(1, str(exc) + "\n")
    print("Updated and verified: " + str(config) if backup else "Configuration already matches the custom wiring")
    if backup:
        print("Original backup: " + str(backup))
    print("OLED: SDA GPIO26 / SCL GPIO17 / I2C bus 3; DHT11: GPIO21")
    print("Reboot the Pi before starting run_app.py.")


if __name__ == "__main__":
    main()
