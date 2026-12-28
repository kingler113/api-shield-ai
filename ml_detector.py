import json
import os
import sqlite3
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from db import DB_PATH, create_alert

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = str(BASE_DIR / "isolation_forest_model.joblib")
BASELINE_PATH = str(BASE_DIR / "isolation_forest_baseline.json")

FEATURE_COLS = [
    "req_count",
    "error_4xx_count",
    "avg_req_size",
    "avg_latency_ms",
    "unique_paths",
]

FEATURE_LABELS = {
    "req_count": "Request rate spike",
    "error_4xx_count": "4xx error burst",
    "avg_req_size": "Payload size shift",
    "avg_latency_ms": "Latency jump",
    "unique_paths": "Endpoint scan spread",
}


def _load_logs_df() -> pd.DataFrame:
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query("SELECT * FROM api_logs", conn)
    conn.close()
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["timestamp"])
    return df


def extract_window_features(df: pd.DataFrame, window: str = "1min") -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["client_ip", "window_start"] + FEATURE_COLS)

    df = df.copy()
    df["window_start"] = df["timestamp"].dt.floor(window)
    grouped = (
        df.groupby(["client_ip", "window_start"])
        .agg(
            req_count=("id", "count"),
            error_4xx_count=("status_code", lambda s: int(((s >= 400) & (s < 500)).sum())),
            avg_req_size=("request_size", "mean"),
            avg_latency_ms=("response_time_ms", "mean"),
            unique_paths=("path", "nunique"),
        )
        .reset_index()
    )
    grouped[FEATURE_COLS] = grouped[FEATURE_COLS].fillna(0)
    return grouped


def _save_baseline(X: np.ndarray) -> dict:
    means = np.mean(X, axis=0)
    stds = np.std(X, axis=0)
    # Prevent division by zero when a feature is constant during training
    safe_stds = np.where(stds < 1e-6, 1.0, stds)

    payload = {
        col: {"mean": float(means[i]), "std": float(safe_stds[i])}
        for i, col in enumerate(FEATURE_COLS)
    }
    with open(BASELINE_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return payload


def _load_baseline(X_fallback: np.ndarray) -> dict:
    if os.path.exists(BASELINE_PATH):
        with open(BASELINE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)

    means = np.mean(X_fallback, axis=0)
    stds = np.where(np.std(X_fallback, axis=0) < 1e-6, 1.0, np.std(X_fallback, axis=0))
    return {
        col: {"mean": float(means[i]), "std": float(stds[i])}
        for i, col in enumerate(FEATURE_COLS)
    }


def _explain_row(row: pd.Series, baseline: dict, top_k: int = 3) -> tuple[list[dict], str]:
    contributions = []
    for col in FEATURE_COLS:
        val = float(row[col])
        mean = float(baseline.get(col, {}).get("mean", 0.0))
        std = float(baseline.get(col, {}).get("std", 1.0))
        z_score = (val - mean) / (std if std >= 1e-6 else 1.0)
        contributions.append(
            {
                "feature": col,
                "label": FEATURE_LABELS.get(col, col),
                "value": round(val, 2),
                "baseline_mean": round(mean, 2),
                "z_score": round(float(z_score), 2),
                "abs_z": abs(float(z_score)),
            }
        )

    contributions.sort(key=lambda item: item["abs_z"], reverse=True)
    top_drivers = contributions[:top_k]

    summary_parts = [
        f"{d['label']} ({d['z_score']:+.1f}σ, {d['value']} vs ~{d['baseline_mean']})"
        for d in top_drivers
        if d["abs_z"] >= 0.5
    ]
    if not summary_parts:
        d = top_drivers[0]
        summary_parts = [f"{d['label']} ({d['z_score']:+.1f}σ)"]

    return top_drivers, "; ".join(summary_parts)


def train_model() -> dict:
    df = _load_logs_df()
    features_df = extract_window_features(df)

    if len(features_df) < 5:
        return {
            "status": "skipped",
            "reason": "Need at least 5 IP-window log rows to train. Generate more normal traffic first.",
            "rows_found": len(features_df),
        }

    X = features_df[FEATURE_COLS].to_numpy()
    model = IsolationForest(
        n_estimators=100,
        contamination=0.1,
        random_state=42,
    )
    model.fit(X)
    joblib.dump(model, MODEL_PATH)
    _save_baseline(X)

    return {
        "status": "trained",
        "model_path": MODEL_PATH,
        "baseline_path": BASELINE_PATH,
        "samples_used": len(features_df),
        "xai_enabled": True,
    }


def score_latest_windows() -> list[dict]:
    if not os.path.exists(MODEL_PATH):
        return []

    df = _load_logs_df()
    features_df = extract_window_features(df)
    if features_df.empty:
        return []

    model = joblib.load(MODEL_PATH)
    X = features_df[FEATURE_COLS].to_numpy()
    baseline = _load_baseline(X)

    preds = model.predict(X)             # -1 = anomaly, 1 = normal
    scores = model.decision_function(X)  # lower = more anomalous

    anomalies = []
    for idx, row in features_df.iterrows():
        if preds[idx] == -1:
            risk_score = int(np.clip(round((0.25 - scores[idx]) * 160), 55, 95))
            top_drivers, xai_summary = _explain_row(row, baseline, top_k=3)

            reason = (
                f"ML anomaly in 1m window [{xai_summary}] | "
                f"req={int(row['req_count'])}, "
                f"4xx={int(row['error_4xx_count'])}, "
                f"avg_size={round(row['avg_req_size'], 1)}B, "
                f"avg_latency={round(row['avg_latency_ms'], 1)}ms, "
                f"paths={int(row['unique_paths'])}"
            )
            severity = "HIGH" if risk_score >= 80 else "MEDIUM"
            create_alert(
                alert_type="ML_ANOMALY",
                severity=severity,
                risk_score=risk_score,
                client_ip=row["client_ip"],
                user_id="window_agg",
                path="/multi",
                reason=reason,
            )
            anomalies.append(
                {
                    "client_ip": row["client_ip"],
                    "window_start": str(row["window_start"]),
                    "risk_score": risk_score,
                    "decision_score": round(float(scores[idx]), 4),
                    "xai_drivers": top_drivers,
                    "reason": reason,
                }
            )
    return anomalies