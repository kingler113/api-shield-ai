import time
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from db import get_recent_alerts, init_db, log_request
from detector import _emit_alert_with_cooldown, is_ip_blocked, run_rule_checks
from ml_detector import score_latest_windows, train_model

from pathlib import Path
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

BASE_DIR = Path(__file__).resolve().parent
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

@app.get("/")
def serve_dashboard():
    return FileResponse(BASE_DIR / "static" / "dashboard.html")

app = FastAPI(title="API Shield AI — Security Monitor")
init_db()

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


@app.middleware("http")
async def monitor_middleware(request: Request, call_next):
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"
    user_id = request.headers.get("x-user-id", "anonymous")
    request_size = int(request.headers.get("content-length", 0))
    path = request.url.path

    # 1. Active mitigation: block temporarily banned IPs before hitting route handlers
    blocked, retry_after = is_ip_blocked(client_ip)
    if blocked and path != "/dashboard":
        log_request(
            client_ip=client_ip,
            user_id=user_id,
            method=request.method,
            path=path,
            status_code=429,
            request_size=request_size,
            response_time_ms=0.0,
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

    process_time_ms = (time.time() - start_time) * 1000

    # 3. Persist request telemetry to SQLite
    log_request(
        client_ip=client_ip,
        user_id=user_id,
        method=request.method,
        path=path,
        status_code=response.status_code,
        request_size=request_size,
        response_time_ms=process_time_ms,
    )

    # 4. Run OWASP rules (Rate abuse + block, Brute-force, BOLA) with cooldown
    run_rule_checks(
        client_ip=client_ip,
        user_id=user_id,
        method=request.method,
        path=path,
        status_code=response.status_code,
    )

    # 5. OpenAPI / route drift check after routing (only true 404s, ignoring docs & favicon)
    matched_route = request.scope.get("route")
    ignore_paths = {"/docs", "/openapi.json", "/redoc", "/dashboard", "/favicon.ico"}
    if matched_route is None and response.status_code == 404 and path not in ignore_paths:
        _emit_alert_with_cooldown(
            alert_type="OPENAPI_DRIFT",
            severity="MEDIUM",
            risk_score=60,
            client_ip=client_ip,
            user_id=user_id,
            path=path,
            reason=f"Undeclared endpoint accessed: {request.method} {path}",
        )

    return response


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


@app.get("/dashboard")
def dashboard():
    return FileResponse("static/dashboard.html")


@app.get("/health")
def health():
    return {"status": "ok"}