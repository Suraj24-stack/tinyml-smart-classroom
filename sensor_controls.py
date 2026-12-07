"""Software confirmation and polarity for digital motion/sound signals."""
import threading


class SensorControls:
    def __init__(self, sound_active_high=True):
        self._lock = threading.Lock()
        self._settings = dict(motion_confirmation=1, sound_confirmation=1,
                              motion_active_high=True, sound_active_high=sound_active_high)
        self._counts = dict(motion=0, sound=0)

    def settings(self):
        with self._lock:
            return self._settings.copy()

    def configure(self, settings):
        with self._lock:
            candidate = {**self._settings, **settings}
            if set(candidate) != set(self._settings):
                raise ValueError('Unknown sensor control')
            for name in ('motion_confirmation', 'sound_confirmation'):
                if type(candidate[name]) is not int or not 1 <= candidate[name] <= 5:
                    raise ValueError('Confirmation must be 1–5 samples')
            for name in ('motion_active_high', 'sound_active_high'):
                if type(candidate[name]) is not bool:
                    raise ValueError('Active level must be boolean')
            self._settings = candidate
            self._counts = dict(motion=0, sound=0)
            return candidate.copy()

    def observe(self, name, level):
        with self._lock:
            if level is None:
                self._counts[name] = 0
                return None
            active = bool(level) == self._settings[name + '_active_high']
            self._counts[name] = min(5, self._counts[name] + 1) if active else 0
            return active and self._counts[name] >= self._settings[name + '_confirmation']
