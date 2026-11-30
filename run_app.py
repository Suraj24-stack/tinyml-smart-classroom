#!/usr/bin/env python3
"""
run_app.py - Unified Launcher for Smart Classroom Real-Time Telemetry & FastAPI Dashboard
Starts the background telemetry engine and serves the Web Dashboard via Uvicorn.
"""
import os
import sys
import argparse
import signal
import uvicorn
import db
import hw
from telemetry_service import telemetry_engine

def handle_exit(sig, frame):
    print("\n[Shutdown] Received exit signal. Stopping telemetry engine and resetting hardware...")
    try:
        telemetry_engine.stop()
    except Exception:
        pass
    for pin in (hw.PIN_BUZZER, hw.PIN_LED_RED, hw.PIN_LED_YELLOW, hw.PIN_LED_GREEN):
        try:
            hw.set_out(pin, False)
        except Exception:
            pass
    print("[Shutdown] Hardware outputs cleared. Goodbye!")
    sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="Smart Classroom Real-Time Telemetry & Web Dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="Binding IP address (default: 0.0.0.0 for LAN access)")
    parser.add_argument("--port", type=int, default=8000, help="HTTP/WebSocket port (default: 8000)")
    parser.add_argument("--class-id", default="BCT-3A", help="Active classroom session ID (default: BCT-3A)")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload for development")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, handle_exit)
    signal.signal(signal.SIGTERM, handle_exit)

    print("=" * 70)
    print("🎓 SMART CLASSROOM 2.0 • REAL-TIME TELEMETRY & ATTENDANCE SYSTEM")
    print(f"📍 Active Class:       {args.class_id}")
    print(f"🌐 Server Binding:      http://{args.host}:{args.port}")
    print(f"⚡ WebSocket Endpoint:  ws://{args.host}:{args.port}/ws/telemetry")
    print(f"📊 REST Live Snapshot: http://{args.host}:{args.port}/api/telemetry/live")
    print("=" * 70)

    # Initialize SQLite schema
    print("[1/3] Initializing SQLite database schema...")
    db.init()
    print("      Database ready.")

    telemetry_engine.class_id = args.class_id

    # Start Uvicorn
    print(f"[2/3] Launching FastAPI Web Dashboard on http://{args.host}:{args.port}...")
    uvicorn.run(
        "api:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info"
    )

if __name__ == "__main__":
    main()
