from collections import defaultdict, deque
from threading import Lock
import time

from db import create_alert
from policy import load_policy

_STATE_LOCK = Lock()
FAILED_LOGINS = defaultdict(deque)    # client_ip -> timestamps
REQUEST_TIMES = defaultdict(deque)   # client_ip -> timestamps
BLOCKED_IPS = {}                     # client_ip -> block_until_epoch
ALERT_COOLDOWNS = {}                 # (client_ip, alert_type) -> last_alert_epoch

IGNORED_PATHS = {
    "/health",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/favicon.ico",
}


def _is_ignored_path(path: str) -> bool:
    return path in IGNORED_PATHS or path.startswith("/static/")


def is_ip_blocked(client_ip: str) -> tuple[bool, int]:
    now = time.time()
    with _STATE_LOCK:
        until = BLOCKED_IPS.get(client_ip, 0)
        if until > now:
            return True, int(until - now)
        if client_ip in BLOCKED_IPS:
            del BLOCKED_IPS[client_ip]
        return False, 0


def _emit_alert_with_cooldown(
    alert_type: str,
    severity: str,
    risk_score: int,
    client_ip: str,
    user_id: str,
    path: str,
    reason: str,
    cooldown_sec: int | None = None,
):
    now = time.time()
    policy = load_policy()
    cooldown = int(cooldown_sec if cooldown_sec is not None else policy.get("alert_cooldown_sec", 30))

    key = (client_ip, alert_type)
    with _STATE_LOCK:
        last_sent = ALERT_COOLDOWNS.get(key, 0)
        if now - last_sent < cooldown:
            return
        ALERT_COOLDOWNS[key] = now

    create_alert(
        alert_type=alert_type,
        severity=severity,
        risk_score=risk_score,
        client_ip=client_ip,
        user_id=user_id,
        path=path,
        reason=reason,
    )


def run_rule_checks(
    client_ip: str,
    user_id: str,
    method: str,
    path: str,
    status_code: int,
):
    if _is_ignored_path(path):
        return

    now = time.time()
    policy = load_policy()

    rate_max = int(policy.get("rate_limit_max_req", 20))
    rate_window = int(policy.get("rate_limit_window_sec", 60))
    block_duration = int(policy.get("block_duration_sec", 60))
    brute_force_max = int(policy.get("brute_force_max_401", 5))
    bola_threshold = int(policy.get("bola_threshold", 3))
    cooldown_sec = int(policy.get("alert_cooldown_sec", 30))

    should_emit_rate_alert = False
    rate_reason = ""

    with _STATE_LOCK:
        # 1. Rate abuse check + temporary 429 block
        req_q = REQUEST_TIMES[client_ip]
        req_q.append(now)
        while req_q and now - req_q[0] > rate_window:
            req_q.popleft()
        if len(req_q) >= rate_max:
            BLOCKED_IPS[client_ip] = now + block_duration
            should_emit_rate_alert = True
            rate_reason = (
                f"{len(req_q)} requests in {rate_window}s from {client_ip} — "
                f"IP blocked for {block_duration}s"
            )

        # 2. Brute-force login check
        should_emit_bf_alert = False
        bf_reason = ""
        if path == "/login" and status_code == 401:
            fail_q = FAILED_LOGINS[client_ip]
            fail_q.append(now)
            while fail_q and now - fail_q[0] > 60:
                fail_q.popleft()
            if len(fail_q) >= brute_force_max:
                should_emit_bf_alert = True
                bf_reason = f"{len(fail_q)} failed login attempts in 60s from {client_ip}"

        # 3. BOLA check on /users/{target_user}/orders
        should_emit_bola_alert = False
        bola_reason = ""
        target_user = ""
        if method == "GET" and path.startswith("/users/") and path.endswith("/orders"):
            parts = path.strip("/").split("/")
            if len(parts) == 3:
                target_user = parts[1]
                if user_id == "anonymous" or user_id != target_user:
                    bola_q = FAILED_LOGINS[f"bola:{client_ip}"]
                    bola_q.append(now)
                    while bola_q and now - bola_q[0] > 60:
                        bola_q.popleft()
                    if len(bola_q) >= bola_threshold:
                        should_emit_bola_alert = True
                        bola_reason = (
                            f"User '{user_id}' attempted {len(bola_q)} cross-user order "
                            f"accesses targeting '{target_user}'"
                        )

    if should_emit_rate_alert:
        _emit_alert_with_cooldown(
            alert_type="RATE_ABUSE",
            severity="MEDIUM",
            risk_score=75,
            client_ip=client_ip,
            user_id=user_id,
            path=path,
            reason=rate_reason,
            cooldown_sec=cooldown_sec,
        )

    if should_emit_bf_alert:
        _emit_alert_with_cooldown(
            alert_type="BRUTE_FORCE_LOGIN",
            severity="HIGH",
            risk_score=85,
            client_ip=client_ip,
            user_id=user_id,
            path=path,
            reason=bf_reason,
            cooldown_sec=cooldown_sec,
        )

    if should_emit_bola_alert:
        _emit_alert_with_cooldown(
            alert_type="BOLA_ACCESS",
            severity="HIGH",
            risk_score=90,
            client_ip=client_ip,
            user_id=user_id,
            path=path,
            reason=bola_reason,
            cooldown_sec=cooldown_sec,
        )