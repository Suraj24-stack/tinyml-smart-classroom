"""Buzzer arbitration with explicit, per-event alarm mute."""
import threading
import time
import logging


class AlarmActiveError(RuntimeError):
    pass


class BuzzerController:
    CARD_BEEP_SECONDS = 0.1
    MANUAL_LEASE_SECONDS = 1.5

    def __init__(self, write, pause=time.sleep, timer_factory=threading.Timer, clock=time.monotonic):
        self._write = write
        self._pause = pause
        self._lock = threading.Lock()
        self._danger = {"flame": False, "smoke": False}
        self._alarm_muted = False
        self._manual = False
        self._beeps = 0
        self._active = False
        self._closed = False
        self._timer_factory = timer_factory
        self._clock = clock
        self._manual_timer = None
        self._manual_owner = None
        self._manual_generation = 0
        self._released_holds = {}

    def _cancel_manual_locked(self):
        self._manual_generation += 1
        if self._manual_timer:
            self._manual_timer.cancel()
            self._manual_timer = None
        self._manual = False
        self._manual_owner = None

    def _expire_manual(self, generation, owner):
        with self._lock:
            if generation != self._manual_generation or owner != self._manual_owner:
                return
            if owner != "legacy":
                self._released_holds[owner] = self._clock()
            self._cancel_manual_locked()
            try:
                self._apply_locked()
            except Exception:
                logging.getLogger("smartclass.buzzer").exception("Could not stop expired buzzer test")

    @property
    def alarm_active(self):
        with self._lock:
            return any(self._danger.values())

    @property
    def active(self):
        with self._lock:
            return self._active

    @property
    def alarm_muted(self):
        with self._lock:
            return self._alarm_muted and any(self._danger.values())

    def set_alarm_muted(self, muted):
        with self._lock:
            previous = self._alarm_muted
            self._alarm_muted = bool(muted) and any(self._danger.values())
            self._cancel_manual_locked()
            self._beeps = 0
            try:
                return self._apply_locked()
            except Exception:
                self._alarm_muted = previous
                raise

    def _apply_locked(self):
        desired = not self._closed and ((any(self._danger.values()) and not self._alarm_muted) or self._manual or self._beeps > 0)
        if desired != self._active:
            self._write(desired)
            self._active = desired
        return self._active

    def start(self):
        with self._lock:
            self._cancel_manual_locked()
            self._released_holds.clear()
            self._closed = False
            self._danger = {"flame": False, "smoke": False}
            self._alarm_muted = False
            self._manual = False
            self._beeps = 0
            # setup_gpio() has initialized the physical output LOW.
            self._active = False

    def set_danger(self, *, flame, smoke):
        with self._lock:
            new_hazard = any(value is not None and bool(value) and not self._danger[name]
                             for name, value in (("flame", flame), ("smoke", smoke)))
            # A failed read is unknown, not evidence that a previous alarm cleared.
            for name, value in (("flame", flame), ("smoke", smoke)):
                if value is not None:
                    self._danger[name] = bool(value)
            if new_hazard or not any(self._danger.values()):
                self._alarm_muted = False
            if any(self._danger.values()):
                self._cancel_manual_locked()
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

    def set_manual(self, on, hold_id=None):
        with self._lock:
            owner = hold_id or "legacy"
            cutoff = self._clock() - 60
            self._released_holds = {key: when for key, when in self._released_holds.items() if when >= cutoff}
            if not on and hold_id:
                self._released_holds[owner] = self._clock()
            if on and owner in self._released_holds:
                return self._apply_locked()  # Ignore ON arriving after release/expiry.
            if any(self._danger.values()):
                if not on:
                    raise AlarmActiveError("Use the alarm buzzer control to mute the current flame/smoke event")
                return self._apply_locked()
            if self._closed:
                return False
            if on:
                self._cancel_manual_locked()
                self._manual = True
                self._manual_owner = owner
                generation = self._manual_generation
                self._manual_timer = self._timer_factory(
                    self.MANUAL_LEASE_SECONDS, self._expire_manual, args=(generation, owner))
                self._manual_timer.daemon = True
                self._manual_timer.start()
            elif owner == self._manual_owner or not hold_id:
                self._cancel_manual_locked()
            return self._apply_locked()

    def close(self):
        with self._lock:
            self._closed = True
            self._cancel_manual_locked()
            self._beeps = 0
            self._danger = {"flame": False, "smoke": False}
            self._alarm_muted = False
            self._apply_locked()
