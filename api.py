# api.py - Production FastAPI Telemetry & Web Dashboard Server
import os
import json
import datetime
import asyncio
from typing import Optional, Dict, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, Header, HTTPException, Request, WebSocket, WebSocketDisconnect, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

import db
from telemetry_service import telemetry_engine
from buzzer_control import AlarmActiveError

API_KEY = os.environ.get("SMARTCLASS_API_KEY", "Admin@Suraj#")
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Ensure database schema is ready and start background telemetry engine
    try:
        db.init()
    except Exception as e:
        print(f"[API Startup] DB init warning: {e}")
        
    loop = asyncio.get_running_loop()
    telemetry_engine.start(event_loop=loop)
    print("=" * 60)
    print("🚀 SMART CLASSROOM FASTAPI TELEMETRY SERVER READY")
    print(f"📡 Web Dashboard: http://0.0.0.0:8000")
    print(f"⚡ WebSocket:     ws://0.0.0.0:8000/ws/telemetry")
    print(f"📊 Live REST API: http://0.0.0.0:8000/api/telemetry/live")
    print("=" * 60)
    yield
    # Shutdown
    telemetry_engine.stop()
    print("🛑 Smart Classroom Telemetry Engine Stopped.")

app = FastAPI(
    title="Smart Classroom Real-Time Telemetry & Control API",
    description="Live sensor telemetry, TinyML fire and Wi-Fi inference, and automated attendance system.",
    version="2.0.0",
    lifespan=lifespan
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def record_http_peer_traffic(request: Request, call_next):
    client_host = request.client.host if request.client else None
    if client_host:
        try:
            telemetry_engine.network_monitor.record_peer_traffic(client_host, rx=1, tx=1)
        except Exception:
            pass
    return await call_next(request)

# Mount static folder if it exists
if not os.path.exists(STATIC_DIR):
    os.makedirs(STATIC_DIR, exist_ok=True)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# ----------------- Security Dependencies -----------------
def verify_admin_key(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None)
):
    """
    Verifies administrative authorization for state-mutating or actuator routes.
    Accepts either X-API-Key or Authorization: Bearer <key>.
    """
    token = None
    if x_api_key:
        token = x_api_key
    elif authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            token = parts[1]
        else:
            token = authorization

    if token != API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required for this operation. Invalid or missing API Key."
        )
    return True

@app.post("/api/admin/verify", summary="Verify Admin Key (Instant Modal Check)")
def verify_admin(authorized: bool = Depends(verify_admin_key)):
    """Validates entered admin key and returns authorization status."""
    return {"status": "AUTHORIZED", "message": "Admin credentials valid"}

# ----------------- Database Query Helper -----------------
def q(sql: str, args: tuple = (), one: bool = False):
    con = db.connect()
    rows = [dict(r) for r in con.execute(sql, args).fetchall()]
    con.close()
    return (rows[0] if rows else None) if one else rows

# ----------------- Web Dashboard Root -----------------
@app.get("/", summary="Web Dashboard UI")
def serve_dashboard():
    index_file = os.path.join(STATIC_DIR, "index.html")
    if os.path.exists(index_file):
        return FileResponse(index_file)
    return JSONResponse({
        "status": "ONLINE",
        "message": "Smart Classroom API is running. static/index.html is being prepared."
    })

@app.get("/network", summary="Dedicated Real-Time Network Devices Page")
def serve_network_page():
    network_file = os.path.join(STATIC_DIR, "network.html")
    if os.path.exists(network_file):
        return FileResponse(network_file)
    return JSONResponse({
        "status": "ONLINE",
        "message": "static/network.html is not available yet."
    }, status_code=404)


@app.get("/network/packets", summary="Dedicated Device-Specific Packet Monitor Page")
def serve_network_packets_page():
    packets_file = os.path.join(STATIC_DIR, "packets.html")
    if os.path.exists(packets_file):
        return FileResponse(packets_file)
    return JSONResponse({
        "status": "ONLINE",
        "message": "static/packets.html is not available yet."
    }, status_code=404)

# ----------------- WebSocket Live Telemetry -----------------
@app.websocket("/ws/telemetry")
async def websocket_telemetry_stream(websocket: WebSocket):
    """
    Pushes 100% dynamic live sensor and Wi-Fi telemetry frames 
    directly to connected browser clients every 1.0 - 1.5 seconds.
    """
    await websocket.accept()
    telemetry_engine.add_ws_client(websocket)
    ws_client_ip = websocket.client.host if websocket.client else None
    if ws_client_ip:
        try:
            telemetry_engine.network_monitor.record_peer_traffic(ws_client_ip, rx=1, tx=1)
        except Exception:
            pass
    # Immediately transmit latest frame upon connection
    initial_frame = telemetry_engine.get_latest_state()
    await websocket.send_text(json.dumps(initial_frame))
    
    try:
        while True:
            # Keep socket alive and listen for client heartbeats or admin commands
            data = await websocket.receive_text()
            if ws_client_ip:
                try:
                    telemetry_engine.network_monitor.record_peer_traffic(ws_client_ip, rx=1, tx=1)
                except Exception:
                    pass
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        telemetry_engine.remove_ws_client(websocket)
    except Exception:
        telemetry_engine.remove_ws_client(websocket)

# ----------------- Public Real-Time Telemetry REST -----------------
@app.get("/api/telemetry/live", summary="Instant Real-Time Sensor & Output Matrix")
def get_live_telemetry():
    """
    Returns zero-latency in-memory snapshot of all 8 physical sensors,
    ML classifications, and physical actuator output indicators.
    """
    return telemetry_engine.get_latest_state()

@app.get("/api/dashboard", summary="Classroom Overview Summary")
def get_dashboard_summary():
    today = datetime.date.today().isoformat()
    return {
        "attendance_count": q("SELECT COUNT(*) n FROM attendance WHERE date=?", (today,), True)["n"],
        "sensors": q("SELECT * FROM sensor_readings ORDER BY reading_id DESC LIMIT 1", one=True),
        "fire": q("SELECT label,score,model_version,timestamp FROM ml_predictions WHERE model_type='fire' ORDER BY prediction_id DESC LIMIT 1", one=True),
        "wifi": q("SELECT label,score,model_version,timestamp FROM ml_predictions WHERE model_type='wifi' ORDER BY prediction_id DESC LIMIT 1", one=True),
        "active_alerts": q("SELECT * FROM alerts WHERE status='active' ORDER BY alert_id DESC LIMIT 10")
    }

@app.get("/api/sensors/latest", summary="Latest Database Sensor Snapshot")
def get_latest_sensors():
    return q("SELECT * FROM sensor_readings ORDER BY reading_id DESC LIMIT 1", one=True)

@app.get("/api/sensors/history", summary="Historical Sensor Readings for Real-Time Charts")
def get_sensor_history(limit: int = Query(30, ge=5, le=200)):
    """Fetches recent sensor records formatted for Chart.js streaming."""
    rows = q("SELECT timestamp, temperature, humidity, smoke, smoke_do, sound, motion, label FROM sensor_readings ORDER BY reading_id DESC LIMIT ?", (limit,))
    rows.reverse()
    return rows

@app.get("/api/fire/status", summary="Live TinyML Fire Model Inference")
def get_fire_status():
    live = telemetry_engine.get_latest_state().get("fire_risk")
    db_pred = q("SELECT label,score,model_version,timestamp FROM ml_predictions WHERE model_type='fire' ORDER BY prediction_id DESC LIMIT 1", one=True)
    return {"live": live, "persisted": db_pred}

@app.get("/api/wifi/status", summary="Live Wi-Fi Metrics & Anomaly Detector")
def get_wifi_status():
    live = telemetry_engine.get_latest_state().get("wifi_anomaly")
    latest_db_metric = q("SELECT * FROM wifi_metrics ORDER BY metric_id DESC LIMIT 1", one=True)
    return {"live": live, "persisted_metric": latest_db_metric}

class NetworkConfigRequest(BaseModel):
    router_ip: Optional[str] = Field(default="", max_length=45)
    auto_detect: bool = True


@app.get("/api/network/config", summary="Get Dynamic Router IP & Interface Configuration")
def get_network_config():
    """Returns current dynamic Router IP assignment, auto-detected gateways, and active Pi interfaces."""
    return telemetry_engine.network_monitor.get_network_config()


@app.put("/api/network/config", summary="Assign Dynamic Router IP & Trigger Immediate Scan")
def update_network_config(body: NetworkConfigRequest):
    """Validates private LAN Router IP (or clears for auto-detect), persists to SQLite, and rescans."""
    try:
        return telemetry_engine.network_monitor.set_network_config(
            router_ip=body.router_ip,
            auto_detect=body.auto_detect,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class DeviceLabelRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=64)
    label: str = Field(min_length=1, max_length=64)


@app.put("/api/network/devices/label", summary="Assign Custom Friendly Name to a Network Device")
def update_device_label(body: DeviceLabelRequest):
    """Persists a friendly device label in classroom.db and immediately refreshes the live snapshot."""
    try:
        return telemetry_engine.network_monitor.set_device_label(body.device_id, body.label)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/network/scan", summary="Trigger On-Demand Network & Router Subnet Scan")
def trigger_network_scan():
    """Triggers an immediate background scan of all active Pi interfaces and configured router subnet."""
    telemetry_engine.network_monitor.trigger_scan()
    return {"status": "SCAN_TRIGGERED", "config": telemetry_engine.network_monitor.get_network_config()}


@app.get("/api/network/devices", summary="Live Connected Network Devices & Visited Platforms")
def get_network_devices(
    limit: Optional[int] = Query(None, ge=1, le=500),
    search: str = Query("", max_length=80),
    platform: str = Query("", max_length=48),
):
    """Returns real-time Raspberry Pi network devices, packet counts, and visited platforms."""
    snap = telemetry_engine.network_monitor.get_snapshot(limit=limit, search=search, platform=platform)
    snap["wifi_anomaly"] = telemetry_engine.get_latest_state().get("wifi_anomaly")
    return snap


@app.get("/api/network/devices/{device_id}/packets", summary="Live Captured Packets for a Selected Authorized Device")
def get_device_packets(
    device_id: str,
    since_seq: int = Query(0, ge=0),
    protocol: str = Query("", max_length=32),
    search: str = Query("", max_length=120),
    direction: str = Query("", max_length=8),
    limit: int = Query(500, ge=1, le=2000),
):
    """Returns real captured packets strictly associated with the selected authorized device."""
    result = telemetry_engine.network_monitor.get_device_packets(
        device_id=device_id,
        since_seq=since_seq,
        protocol=protocol,
        search=search,
        direction=direction,
        limit=limit,
    )
    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Selected device was not found in authorized detected devices.",
        )
    return result


@app.get("/api/network/devices/{device_id}/packets/{packet_no}", summary="Detailed Dissection for a Single Device Packet")
def get_device_packet_detail(device_id: str, packet_no: int):
    """Returns full Wireshark-style protocol layers and hex/ASCII dump for one captured packet."""
    detail = telemetry_engine.network_monitor.get_device_packet_detail(
        device_id=device_id,
        packet_no=packet_no,
    )
    if detail is None:
        raise HTTPException(
            status_code=404,
            detail="Packet not found for the selected authorized device.",
        )
    return detail


@app.websocket("/ws/network/packets/{device_id}")
async def websocket_device_packets(websocket: WebSocket, device_id: str):
    """Streams real-time captured packets strictly for the selected authorized device."""
    await websocket.accept()
    initial = telemetry_engine.network_monitor.get_device_packets(device_id=device_id, limit=1200)
    if initial is None:
        await websocket.send_text(json.dumps({
            "type": "error",
            "detail": "Selected device was not found in authorized detected devices.",
        }))
        await websocket.close(code=4404)
        return

    paused = False
    last_seq = max((p["no"] for p in initial.get("packets", [])), default=0)
    last_state_sig = (
        initial.get("capture_status"),
        initial.get("capture_error"),
        initial.get("network_mode"),
        initial.get("total_captured"),
        (initial.get("device") or {}).get("rx_packets"),
        (initial.get("device") or {}).get("tx_packets"),
        (initial.get("device") or {}).get("last_seen"),
    )
    last_sent_mono = asyncio.get_running_loop().time()
    await websocket.send_text(json.dumps({
        "type": "snapshot",
        **initial,
    }))

    async def _receiver():
        nonlocal paused
        while True:
            msg = await websocket.receive_text()
            cmd = msg.strip().lower()
            if cmd == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))
            elif cmd == "pause":
                paused = True
                await websocket.send_text(json.dumps({"type": "state", "paused": True}))
            elif cmd == "resume":
                paused = False
                await websocket.send_text(json.dumps({"type": "state", "paused": False}))

    async def _sender():
        nonlocal last_seq, last_state_sig, last_sent_mono
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(0.35)
            if paused:
                continue
            batch = telemetry_engine.network_monitor.get_device_packets(
                device_id=device_id,
                since_seq=last_seq,
                limit=250,
            )
            if batch is None:
                continue
            pkts = batch.get("packets", [])
            state_sig = (
                batch.get("capture_status"),
                batch.get("capture_error"),
                batch.get("network_mode"),
                batch.get("total_captured"),
                (batch.get("device") or {}).get("rx_packets"),
                (batch.get("device") or {}).get("tx_packets"),
                (batch.get("device") or {}).get("last_seen"),
            )
            now_mono = loop.time()
            # Event-driven push: only emit when new packets arrive, state changes, or 10s keepalive elapses
            if not pkts and state_sig == last_state_sig and (now_mono - last_sent_mono) < 10.0:
                continue
            if pkts:
                last_seq = max(last_seq, max(p["no"] for p in pkts))
            last_state_sig = state_sig
            last_sent_mono = now_mono
            await websocket.send_text(json.dumps({
                "type": "packets",
                "device": batch["device"],
                "capture_status": batch["capture_status"],
                "capture_error": batch.get("capture_error"),
                "network_mode": batch.get("network_mode"),
                "network_mode_label": batch.get("network_mode_label"),
                "dashboard_filter_active": batch.get("dashboard_filter_active"),
                "total_captured": batch["total_captured"],
                "protocol_counts": batch.get("protocol_counts"),
                "packets": pkts,
            }))

    recv_task = asyncio.create_task(_receiver())
    send_task = asyncio.create_task(_sender())
    try:
        done, pending = await asyncio.wait(
            {recv_task, send_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        for task in done:
            try:
                task.result()
            except (WebSocketDisconnect, asyncio.CancelledError):
                pass
            except Exception:
                pass
    finally:
        for task in (recv_task, send_task):
            if not task.done():
                task.cancel()

@app.get("/api/attendance", summary="Live Attendance Records")
def get_attendance(date: Optional[str] = None):
    date = date or datetime.date.today().isoformat()
    return q("""
        SELECT a.attendance_id, a.student_id, a.class_id, a.date, a.time, a.status, s.name 
        FROM attendance a 
        JOIN students s ON s.student_id=a.student_id
        WHERE a.date=? 
        ORDER BY a.attendance_id DESC
    """, (date,))

@app.get("/api/alerts", summary="System Alerts Feed")
def get_alerts(status_filter: Optional[str] = "active", limit: int = 50):
    if status_filter:
        return q("SELECT * FROM alerts WHERE status=? ORDER BY alert_id DESC LIMIT ?", (status_filter, min(limit, 200)))
    return q("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT ?", (min(limit, 200),))

# ----------------- Protected Administrative Endpoints -----------------
class ActuatorControlRequest(BaseModel):
    actuator: str  # only buzzer is physically fitted
    state: bool
    hold_id: Optional[str] = Field(default=None, max_length=80, pattern=r"^[A-Za-z0-9_-]+$")

class AlarmMuteRequest(BaseModel):
    muted: bool = Field(strict=True)

class SensorControlsRequest(BaseModel):
    model_config = {"extra": "forbid"}
    motion_confirmation: int = Field(ge=1, le=5, strict=True)
    sound_confirmation: int = Field(ge=1, le=5, strict=True)
    motion_active_high: bool = Field(strict=True)
    sound_active_high: bool = Field(strict=True)

@app.post('/api/buzzer/alarm', summary='Mute or resume the current alarm buzzer')
def mute_alarm(body: AlarmMuteRequest, authorized: bool = Depends(verify_admin_key)):
    telemetry_engine.buzzer.set_alarm_muted(body.muted)
    return telemetry_engine.get_latest_state()['outputs']

@app.get('/api/sensors/controls')
def get_sensor_controls():
    return {'settings': telemetry_engine.sensor_controls.settings(),
            'sample_interval_seconds': telemetry_engine.poll_interval}

@app.put('/api/sensors/controls')
def set_sensor_controls(body: SensorControlsRequest, authorized: bool = Depends(verify_admin_key)):
    settings = body.model_dump()
    db.save_sensor_controls(settings)
    telemetry_engine.sensor_controls.configure(settings)
    return get_sensor_controls()

@app.post("/api/rfid/scan", summary="Manual RFID entry disabled")
def post_rfid_scan(authorized: bool = Depends(verify_admin_key)):
    """Manual UIDs cannot create attendance or impersonate physical card reads."""
    raise HTTPException(status_code=410,
                        detail="Manual RFID entry is disabled. Present the card to the RC522 reader.")

@app.post("/api/alerts/{alert_id}/acknowledge", summary="Acknowledge / Dismiss Active Alarm (Admin Protected)")
def acknowledge_alert(alert_id: int, authorized: bool = Depends(verify_admin_key)):
    """Acknowledge a recorded alert without silencing a current physical hazard."""
    con = db.connect()
    row = con.execute("SELECT * FROM alerts WHERE alert_id=?", (alert_id,)).fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="Alert ID not found")
    
    con.execute("UPDATE alerts SET status='acknowledged' WHERE alert_id=?", (alert_id,))
    con.commit()
    con.close()
    
    # Check if any other critical fire alerts remain active
    con = db.connect()
    active_critical = con.execute("SELECT COUNT(*) n FROM alerts WHERE type='HIGH_FIRE_RISK' AND status='active'").fetchone()["n"]
    con.close()
    
    return {"status": "ACKNOWLEDGED", "alert_id": alert_id,
            "active_critical_remaining": active_critical,
            "alarm_active": telemetry_engine.buzzer.alarm_active}

@app.post("/api/actuators/control", summary="Manual Hardware Actuator Override (Admin Protected)")
def control_actuator(body: ActuatorControlRequest, authorized: bool = Depends(verify_admin_key)):
    """Test the buzzer; manual controls cannot override flame/smoke alarms."""
    import hw
    if body.actuator.lower() != "buzzer":
        raise HTTPException(status_code=400, detail="Only buzzer is fitted; all LEDs have been removed")
    pin = hw.PIN_BUZZER

    try:
        actual = telemetry_engine.buzzer.set_manual(body.state, hold_id=body.hold_id)
        return {"actuator": body.actuator, "pin": pin, "state": actual, "status": "SUCCESS",
                "alarm_active": telemetry_engine.buzzer.alarm_active,
                "manual_lease_seconds": telemetry_engine.buzzer.MANUAL_LEASE_SECONDS}
    except AlarmActiveError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Hardware actuation failed: {e}")
