from collections import defaultdict, deque
import time
from db import create_alert

# In-memory sliding windows & mitigation state (prototype level)
FAILED_LOGINS = defaultdict(deque)    # client_ip -> timestamps
REQUEST_TIMES = defaultdict(deque)   # client_ip -> timestamps
BLOCKED_IPS = {}                     # client_ip -> block_until_epoch
ALERT_COOLDOWNS = {}                 # (client_ip, alert_type) -> last_alert_epoch

COOLDOWN_SECONDS = 15
BLOCK_DURATION_SECONDS = 30


def is_ip_blocked(client_ip: str) -> tuple[bool, int]:
    now = time.time()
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
):
    now = time.time()
    key = (client_ip, alert_type)
    last_sent = ALERT_COOLDOWNS.get(key, 0)
    if now - last_sent < COOLDOWN_SECONDS:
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
    now = time.time()

    # 1. Rate abuse check (15+ requests in 10s) + temporary 429 block
    req_q = REQUEST_TIMES[client_ip]
    req_q.append(now)
    while req_q and now - req_q[0] > 10:
        req_q.popleft()
    if len(req_q) >= 15:
        BLOCKED_IPS[client_ip] = now + BLOCK_DURATION_SECONDS
        _emit_alert_with_cooldown(
            alert_type="RATE_ABUSE",
            severity="MEDIUM",
            risk_score=75,
            client_ip=client_ip,
            user_id=user_id,
            path=path,
            reason=f"{len(req_q)} requests in 10s from {client_ip} — IP blocked for {BLOCK_DURATION_SECONDS}s",
        )

    # 2. Brute-force login check (4+ failed 401s in 60s)
    if path == "/login" and status_code == 401:
        fail_q = FAILED_LOGINS[client_ip]
        fail_q.append(now)
        while fail_q and now - fail_q[0] > 60:
            fail_q.popleft()
        if len(fail_q) >= 4:
            _emit_alert_with_cooldown(
                alert_type="BRUTE_FORCE_LOGIN",
                severity="HIGH",
                risk_score=85,
                client_ip=client_ip,
                user_id=user_id,
                path=path,
                reason=f"{len(fail_q)} failed login attempts in 60s from {client_ip}",
            )

    # 3. BOLA check on /users/{target_user}/orders
    if method == "GET" and path.startswith("/users/") and path.endswith("/orders"):
        parts = path.strip("/").split("/")
        if len(parts) == 3:
            target_user = parts[1]
            if user_id == "anonymous" or user_id != target_user:
                _emit_alert_with_cooldown(
                    alert_type="BOLA_ACCESS",
                    severity="HIGH",
                    risk_score=90,
                    client_ip=client_ip,
                    user_id=user_id,
                    path=path,
                    reason=f"User '{user_id}' attempted to access orders owned by '{target_user}'",
                )