"""128x64 OLED pages: temperature -> humidity -> local time, 3 seconds each."""
import datetime
import time
import hw


def page_text(snapshot, elapsed, now=None):
    now = now or datetime.datetime.now().astimezone()
    page = int(max(0, elapsed) // hw.OLED_PAGE_SECONDS) % 3
    sensors = snapshot.get("sensors", {})
    if page < 2:
        key, title, unit = (("dht11_temp", "TEMPERATURE", "C"),
                            ("dht11_hum", "HUMIDITY", "%"))[page]
        value = sensors.get(key, {}).get("value")
        return title, "--" if value is None else f"{value:.1f} {unit}", "No reading" if value is None else "Smart Classroom"
    return "LOCAL TIME", now.strftime("%H:%M:%S"), now.strftime("%a %d %b")


class OLEDDisplay:
    def __init__(self):
        from luma.core.interface.serial import i2c
        from luma.oled.device import ssd1306, sh1106
        from PIL import ImageFont
        drivers = {"ssd1306": ssd1306, "sh1106": sh1106}
        if hw.OLED_DRIVER not in drivers:
            raise ValueError("SMARTCLASS_OLED_DRIVER must be ssd1306 or sh1106")
        self.device = drivers[hw.OLED_DRIVER](
            i2c(port=hw.I2C_BUS, address=hw.OLED_ADDR), width=128, height=64)
        try:
            self.font = ImageFont.truetype("DejaVuSans.ttf", 22)
        except OSError:
            self.font = ImageFont.load_default()
        self.started = time.monotonic()

    def render(self, snapshot):
        from luma.core.render import canvas
        title, value, footer = page_text(snapshot, time.monotonic() - self.started)
        with hw.i2c_lock, canvas(self.device) as draw:
            draw.text((2, 2), title, fill="white")
            draw.line((2, 16, 125, 16), fill="white")
            draw.text((2, 22), value, font=self.font, fill="white")
            draw.text((2, 53), footer, fill="white")

    def close(self):
        with hw.i2c_lock:
            self.device.cleanup()
