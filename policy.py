import json
import os
import tempfile
import time
from pathlib import Path
from threading import RLock

BASE_DIR = Path(__file__).resolve().parent
POLICY_PATH = BASE_DIR / "runtime_policy.json"
_LOCK = RLock()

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

_CACHE_TTL_SEC = 2.0
_cached_policy: dict | None = None
_cached_at: float = 0.0


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".policy_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            try:
                os.remove(tmp_name)
            except OSError:
                pass


def load_policy(force_reload: bool = False) -> dict:
    global _cached_policy, _cached_at
    with _LOCK:
        now = time.monotonic()
        if not force_reload and _cached_policy is not None and (now - _cached_at) < _CACHE_TTL_SEC:
            return dict(_cached_policy)

        if not POLICY_PATH.exists():
            merged = dict(DEFAULT_POLICY)
            _atomic_write_json(POLICY_PATH, merged)
            _cached_policy = dict(merged)
            _cached_at = now
            return dict(merged)

        try:
            data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}

        merged = {**DEFAULT_POLICY, **data}
        _cached_policy = dict(merged)
        _cached_at = now
        return dict(merged)


def update_policy(patch: dict) -> dict:
    with _LOCK:
        current = load_policy(force_reload=True)
        for key, value in patch.items():
            if key in DEFAULT_POLICY and value is not None:
                current[key] = value
        _atomic_write_json(POLICY_PATH, current)
        global _cached_policy, _cached_at
        _cached_policy = dict(current)
        _cached_at = time.monotonic()
        return dict(current)


def reset_policy() -> dict:
    with _LOCK:
        fresh = dict(DEFAULT_POLICY)
        _atomic_write_json(POLICY_PATH, fresh)
        global _cached_policy, _cached_at
        _cached_policy = dict(fresh)
        _cached_at = time.monotonic()
        return dict(fresh)