"""One owner for the active buzzer: danger overrides RFID and manual tests."""
import threading
import time


class AlarmActiveError(RuntimeError):
    pass


class BuzzerController:
    CARD_BEEP_SECONDS = 0.1

    def __init__(self, write, pause=time.sleep):
        self._write = write
        self._pause = pause
        self._lock = threading.Lock()
        self._danger = {"flame": False, "smoke": False}
        self._manual = False
        self._beeps = 0
        self._active = False
        self._closed = False

    @property
    def alarm_active(self):
        with self._lock:
            return any(self._danger.values())

    @property
    def active(self):
        with self._lock:
            return self._active

    def _apply_locked(self):
        desired = not self._closed and (any(self._danger.values()) or self._manual or self._beeps > 0)
        if desired != self._active:
            self._write(desired)
            self._active = desired
        return self._active

    def start(self):
        with self._lock:
            self._closed = False
            self._danger = {"flame": False, "smoke": False}
            self._manual = False
            self._beeps = 0
            # setup_gpio() has initialized the physical output LOW.
            self._active = False

    def set_danger(self, *, flame, smoke):
        with self._lock:
            # A failed read is unknown, not evidence that a previous alarm cleared.
            for name, value in (("flame", flame), ("smoke", smoke)):
                if value is not None:
                    self._danger[name] = bool(value)
            if any(self._danger.values()):
                self._manual = False
            return self._apply_locked()

    def card_beep(self):
        with self._lock:
            if self._closed or any(self._danger.values()):
                return False
            self._beeps += 1
            try:
                self._apply_locked()
            except Exception:
                self._beeps -= 1
                raise
        try:
            self._pause(self.CARD_BEEP_SECONDS)
        finally:
            with self._lock:
                self._beeps = max(0, self._beeps - 1)
                # Re-evaluate danger: a hazard may have started during the beep.
                self._apply_locked()
        return True

    def set_manual(self, on):
        with self._lock:
            if any(self._danger.values()):
                if not on:
                    raise AlarmActiveError("Flame/smoke alarm stays on until both danger inputs are clear")
                return self._apply_locked()
            self._manual = bool(on)
            return self._apply_locked()

    def close(self):
        with self._lock:
            self._closed = True
            self._manual = False
            self._beeps = 0
            self._danger = {"flame": False, "smoke": False}
            self._apply_locked()
