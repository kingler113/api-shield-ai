from pathlib import Path
import time
from typing import Optional

from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from db import get_recent_alerts, init_db, log_request
from detector import _emit_alert_with_cooldown, is_ip_blocked, run_rule_checks
from ml_detector import score_latest_windows, train_model
from policy import load_policy, reset_policy, update_policy

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="API Shield AI — Security Monitor")
init_db()

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

BYPASS_MIDDLEWARE_EXACT = {"/health", "/favicon.ico"}

USERS = {
    "alice": "pass123",
    "bob": "bob456",
}

ORDERS = {
    "alice": [{"order_id": 101, "item": "Laptop", "amount": 55000}],
    "bob": [{"order_id": 201, "item": "Phone", "amount": 20000}],
}


class LoginRequest(BaseModel):
    username: str
    password: str


class PolicyUpdate(BaseModel):
    rate_limit_max_req: Optional[int] = None
    rate_limit_window_sec: Optional[int] = None
    block_duration_sec: Optional[int] = None
    brute_force_max_401: Optional[int] = None
    bola_threshold: Optional[int] = None
    alert_cooldown_sec: Optional[int] = None
    ml_contamination: Optional[float] = None
    ml_high_risk_threshold: Optional[int] = None
    openapi_drift_enabled: Optional[bool] = None


@app.middleware("http")
async def monitor_middleware(request: Request, call_next):
    path = request.url.path
    if path in BYPASS_MIDDLEWARE_EXACT or path.startswith("/static/"):
        return await call_next(request)

    start_time = time.monotonic()
    client_ip = request.client.host if request.client else "unknown"
    user_id = request.headers.get("x-user-id", "anonymous")
    try:
        request_size = int(request.headers.get("content-length", 0))
    except ValueError:
        request_size = 0

    policy = await run_in_threadpool(load_policy)

    # 1. Active mitigation: block temporarily banned IPs before hitting route handlers
    blocked, retry_after = is_ip_blocked(client_ip)
    if blocked and path not in {"/", "/dashboard"}:
        await run_in_threadpool(
            log_request,
            client_ip,
            user_id,
            request.method,
            path,
            429,
            request_size,
            0.0,
        )
        return JSONResponse(
            status_code=429,
            headers={"Retry-After": str(retry_after)},
            content={
                "detail": f"Temporarily blocked due to rate abuse. Retry in {retry_after}s."
            },
        )

    # 2. Execute actual endpoint
    response = await call_next(request)

    process_time_ms = (time.monotonic() - start_time) * 1000

    # 3. Persist request telemetry to SQLite off the event loop
    await run_in_threadpool(
        log_request,
        client_ip,
        user_id,
        request.method,
        path,
        response.status_code,
        request_size,
        process_time_ms,
    )

    # 4. Run OWASP rules (Rate abuse + block, Brute-force, BOLA) with cooldown
    await run_in_threadpool(
        run_rule_checks,
        client_ip,
        user_id,
        request.method,
        path,
        response.status_code,
    )

    # 5. OpenAPI / route drift check (respecting live policy toggle)
    matched_route = request.scope.get("route")
    ignore_paths = {"/docs", "/openapi.json", "/redoc", "/", "/dashboard", "/favicon.ico"}
    if (
        policy.get("openapi_drift_enabled", True)
        and matched_route is None
        and response.status_code == 404
        and path not in ignore_paths
    ):
        await run_in_threadpool(
            _emit_alert_with_cooldown,
            "OPENAPI_DRIFT",
            "MEDIUM",
            60,
            client_ip,
            user_id,
            path,
            f"Undeclared endpoint accessed: {request.method} {path}",
        )

    return response


@app.get("/api/settings")
def get_settings():
    return {"policy": load_policy()}


@app.patch("/api/settings")
def patch_settings(payload: PolicyUpdate):
    updates = payload.model_dump(exclude_none=True)
    if "ml_contamination" in updates and not (0.01 <= updates["ml_contamination"] <= 0.45):
        raise HTTPException(
            status_code=400,
            detail="ml_contamination must be between 0.01 and 0.45",
        )
    if "ml_high_risk_threshold" in updates and not (
        50 <= updates["ml_high_risk_threshold"] <= 99
    ):
        raise HTTPException(
            status_code=400,
            detail="ml_high_risk_threshold must be between 50 and 99",
        )
    return {"status": "updated", "policy": update_policy(updates)}


@app.post("/api/settings/reset")
def post_settings_reset():
    return {"status": "reset", "policy": reset_policy()}


@app.post("/login")
def login(data: LoginRequest):
    if USERS.get(data.username) != data.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"message": "Login successful", "user_id": data.username}


@app.get("/users/{target_user}/orders")
def get_orders(target_user: str, x_user_id: str = Header(default="anonymous")):
    if target_user not in ORDERS:
        raise HTTPException(status_code=404, detail="User not found")
    return {
        "requested_by": x_user_id,
        "owner": target_user,
        "orders": ORDERS[target_user],
    }


@app.post("/ml/train")
def ml_train():
    return train_model()


@app.post("/ml/scan")
def ml_scan(background_tasks: BackgroundTasks):
    background_tasks.add_task(score_latest_windows)
    return {"status": "scan_queued"}


@app.get("/alerts")
def alerts(limit: int = 50):
    return {"alerts": get_recent_alerts(limit=limit)}


@app.get("/")
def serve_dashboard():
    return FileResponse(STATIC_DIR / "dashboard.html")


@app.get("/dashboard")
def dashboard():
    return FileResponse(STATIC_DIR / "dashboard.html")


@app.get("/health")
def health():
    return {"status": "ok"}