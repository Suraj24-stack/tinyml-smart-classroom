"""Rules for digital MQ/flame inputs. Analog-trained models are incompatible."""
import time


class FireModel:
    kind = "digital-rules"
    version = "digital-rules-1.0"

    def predict(self, features):
        start = time.perf_counter()
        gas = features.get("gas_detected")
        flame = features.get("flame_detected")
        temperature = features.get("temperature")
        hot = temperature is not None and (temperature > 45 or features.get("temp_rate", 0) > 2)
        if flame is True:
            label = "HIGH_FIRE_RISK"
        elif gas is True or hot:
            label = "SMOKE_HEAT_ANOMALY"
        elif gas is None or flame is None or temperature is None:
            label = "SENSOR_UNAVAILABLE"
        else:
            label = "NORMAL"
        # Rules have no calibrated probability. Never present a made-up score.
        return label, None, (time.perf_counter() - start) * 1000
