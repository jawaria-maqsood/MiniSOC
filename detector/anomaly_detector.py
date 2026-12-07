"""
MiniSOC ML Anomaly Detector

Trains an Isolation Forest on baseline ("normal") traffic feature vectors,
then can score new traffic as normal (1) or anomalous (-1).

Honest framing for the README/demo:
    "An Isolation Forest model is used to identify traffic patterns that
     significantly deviate from the observed baseline."
NOT:
    "AI accurately detects cyberattacks."

Feature vector used (must match order everywhere):
    [packet_size, packets_per_second, unique_ports, connection_count]
"""

import os
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURE_COLUMNS = ["packet_size", "packets_per_second", "unique_ports", "connection_count"]

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(PROJECT_ROOT, "models")
DEFAULT_MODEL_PATH = os.path.join(MODEL_DIR, "isolation_forest.pkl")


def train_model(baseline_features: list, contamination=0.05, save_path=None):
    """
    baseline_features: list of dicts, each containing at least the keys in
                        FEATURE_COLUMNS (extra keys like src_ip are ignored).
    contamination: expected proportion of outliers in the baseline data.
                   Kept low (0.05) since this is supposed to be *normal*
                   traffic — a few noisy points are expected, not a lot.
    Returns the trained model and also saves it to save_path (or the
    default models/isolation_forest.pkl).
    """
    df = pd.DataFrame(baseline_features)[FEATURE_COLUMNS]

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=42,
    )
    model.fit(df)

    save_path = save_path or DEFAULT_MODEL_PATH
    joblib.dump(model, save_path)
    print(f"[MiniSOC ML] Model trained on {len(df)} samples, saved to {save_path}")
    return model


def load_model(path=None):
    path = path or DEFAULT_MODEL_PATH
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"No trained model found at {path}. Run train_model() first "
            f"(see models/train.py)."
        )
    return joblib.load(path)


def score_features(model, features: dict) -> dict:
    """
    features: dict containing at least the keys in FEATURE_COLUMNS.
    Returns {"is_anomaly": bool, "raw_score": float}
        raw_score is the model's anomaly score; more negative = more anomalous.
    """
    df = pd.DataFrame([{k: features.get(k, 0) for k in FEATURE_COLUMNS}])
    prediction = model.predict(df)[0]          # 1 = normal, -1 = anomaly
    raw_score = model.decision_function(df)[0]  # higher = more normal

    return {
        "is_anomaly": bool(prediction == -1),
        "raw_score": float(raw_score),
    }


if __name__ == "__main__":
    # Quick self-test: train on synthetic baseline, then score a normal
    # sample and an obviously anomalous one (huge port-scan-like traffic).
    import sys
    sys.path.append(PROJECT_ROOT)
    from simulator.traffic_generator import generate_baseline_features

    baseline = generate_baseline_features(2000)
    model = train_model(baseline)

    normal_sample = {
        "packet_size": 300,
        "packets_per_second": 3,
        "unique_ports": 2,
        "connection_count": 2,
    }
    anomalous_sample = {
        "packet_size": 60,
        "packets_per_second": 400,
        "unique_ports": 45,
        "connection_count": 200,
    }

    print("Normal sample:   ", score_features(model, normal_sample))
    print("Anomalous sample:", score_features(model, anomalous_sample))
