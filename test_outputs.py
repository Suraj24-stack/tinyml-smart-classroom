# test_outputs.py - Test LEDs (Red, Yellow, Green) and Buzzer
import time
import hw

hw.setup_gpio()
outputs = [
    ("Green LED (GPIO 25 - Pin 22)",  hw.PIN_LED_GREEN),
    ("Yellow LED (GPIO 24 - Pin 18)", hw.PIN_LED_YELLOW),
    ("Red LED (GPIO 23 - Pin 16)",    hw.PIN_LED_RED),
    ("Buzzer (GPIO 22 - Pin 15)",     hw.PIN_LED_GREEN if False else hw.PIN_BUZZER),
]

print("Testing each output component sequentially for 1 second:")
for name, pin in outputs:
    print(f"Turning ON:  {name}")
    hw.set_out(pin, True)
    time.sleep(1)
    print(f"Turning OFF: {name}")
    hw.set_out(pin, False)
    time.sleep(0.5)

print("\nAll output tests complete!")
