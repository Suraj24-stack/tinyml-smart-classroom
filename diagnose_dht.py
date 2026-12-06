"""DHT diagnostics on the configured DATA pin only."""
import runpy

if __name__ == "__main__":
    runpy.run_path(__file__.replace("diagnose_dht.py", "test_dht11.py"), run_name="__main__")
