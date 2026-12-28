import json
from pathlib import Path
from threading import Lock

BASE_DIR = Path(__file__).resolve().parent
POLICY_PATH = BASE_DIR / "runtime_policy.json"
_LOCK = Lock()

DEFAULT_POLICY = {
    "rate_limit_max_req": 20,          # requests per window before block
    "rate_limit_window_sec": 60,       # sliding window in seconds
    "block_duration_sec": 60,          # temporary IP ban duration
    "brute_force_max_401": 5,          # failed logins before alert
    "bola_threshold": 3,               # cross-user order checks before alert
    "alert_cooldown_sec": 30,          # cooldown between identical alerts
    "ml_contamination": 0.1,           # Isolation Forest sensitivity (0.01 - 0.4)
    "ml_high_risk_threshold": 80,      # risk_score >= this => HIGH severity
    "openapi_drift_enabled": True,     # toggle 404 drift alerts
}


def load_policy() -> dict:
    with _LOCK:
        if not POLICY_PATH.exists():
            POLICY_PATH.write_text(json.dumps(DEFAULT_POLICY, indent=2), encoding="utf-8")
            return dict(DEFAULT_POLICY)
        try:
            data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
        except Exception:
            data = {}
        merged = {**DEFAULT_POLICY, **data}
        return merged


def update_policy(patch: dict) -> dict:
    with _LOCK:
        current = load_policy()
        for key, value in patch.items():
            if key in DEFAULT_POLICY and value is not None:
                current[key] = value
        POLICY_PATH.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return current


def reset_policy() -> dict:
    with _LOCK:
        POLICY_PATH.write_text(json.dumps(DEFAULT_POLICY, indent=2), encoding="utf-8")
        return dict(DEFAULT_POLICY)