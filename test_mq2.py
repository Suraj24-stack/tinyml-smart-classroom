"""MQ comparator DO test: reports digital levels, never analog voltage."""
import time
import hw

hw.setup_gpio()
try:
    while True:
        reading = hw.gas_reading()
        print(f"GPIO {hw.PIN_MQ_DO} DO={reading['digital_level']} | gas_detected={reading['value']}")
        time.sleep(0.5)
except KeyboardInterrupt:
    pass
finally:
    hw.GPIO.cleanup()
