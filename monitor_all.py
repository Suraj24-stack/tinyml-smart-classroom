"""Terminal monitor using the same digital sensors, RFID and OLED as the API."""
import time
from telemetry_service import TelemetryService


def main():
    service = TelemetryService()
    service.start()
    try:
        while True:
            data = service.get_latest_state()
            print("\033[2J\033[H", end="")
            print("SMART CLASSROOM |", data["timestamp"])
            for sensor in data["sensors"].values():
                print(f"{sensor['name']:<22} {sensor['reading']:<24} {sensor['interface']:<30} {sensor['status']}")
            print("Buzzer:", data["outputs"]["buzzer"], "| LEDs: not fitted")
            print("OLED:", data["display"]["status"], "| Temperature / humidity / time: 3s each")
            print("Ctrl+C to stop. Run only one monitor/server at a time.")
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        service.stop()


if __name__ == "__main__":
    main()
