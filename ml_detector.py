import os
import sqlite3
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from db import DB_PATH, create_alert

MODEL_PATH = "isolation_forest_model.joblib"
FEATURE_COLS = [
    "req_count",
    "error_4xx_count",
    "avg_req_size",
    "avg_latency_ms",
    "unique_paths",
]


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

    return {
        "status": "trained",
        "model_path": MODEL_PATH,
        "samples_used": len(features_df),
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

    preds = model.predict(X)             # -1 = anomaly, 1 = normal
    scores = model.decision_function(X)  # lower = more anomalous

    anomalies = []
    for idx, row in features_df.iterrows():
        if preds[idx] == -1:
            # Map decision_function score roughly into 0-100 risk band
            risk_score = int(np.clip(round((0.25 - scores[idx]) * 160), 55, 95))
            reason = (
                f"ML anomaly in 1m window: req={int(row['req_count'])}, "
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
                    "reason": reason,
                }
            )
    return anomalies