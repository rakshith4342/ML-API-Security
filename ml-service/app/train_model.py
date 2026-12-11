"""
Train, validate, evaluate, and save the Scikit-learn Isolation Forest model.

Usage:
    python -m app.train_model
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from .data_generator import (
    DATASET_NOTICE,
    SYNTHETIC_DATASET,
    UNSEEN_TEST_SCENARIOS,
    build_synthetic_datasets,
)
from .feature_extractor import DEFAULT_WINDOW_SECONDS, FEATURE_NAMES

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
MODEL_PATH = MODELS_DIR / "isolation_forest_pipeline.joblib"
METADATA_PATH = MODELS_DIR / "model_metadata.json"

MODEL_VERSION = "1.1.0"


def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    continuous_scores: np.ndarray | None = None,
) -> Dict[str, Any]:
    """Compute binary classification metrics (1 = anomaly, 0 = normal)."""
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    accuracy = float((tp + tn) / (tp + tn + fp + fn)) if len(y_true) > 0 else 0.0

    metrics: Dict[str, Any] = {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
    }
    if continuous_scores is not None:
        metrics["roc_auc"] = round(float(roc_auc_score(y_true, continuous_scores)), 4)
    return metrics


def rule_based_baseline_predict(df: pd.DataFrame) -> np.ndarray:
    """
    Conventional deterministic rule-based baseline aligned with backend/src/engines/ruleEngine.js:
      1. Rate limit rule: backend blocks > 40 requests in a 60s window
         (approximated on 300s rolling-window features as >= 40 req/min sustained
         OR > 40 total requests with <= 1.5s average spacing).
      2. Repeated failed requests rule: backend blocks >= 5 failed requests
         (status >= 400) in the failure tracking window.
    Note: Per-request payload validation rules (SQLi/NoSQLi/XSS/path traversal)
    operate on raw request payloads at runtime rather than aggregate window counts.
    """
    cond_rate = (df["request_frequency"] >= 40.0) | (
        (df["total_requests"] > 40.0) & (df["avg_time_between_requests"] <= 1.5)
    )
    cond_failures = df["failed_request_count"] >= 5.0
    return (cond_rate | cond_failures).astype(int).to_numpy()


def train_and_evaluate(seed: int = 42) -> Dict[str, Any]:
    """Generate synthetic datasets, tune/train Isolation Forest on train+val, evaluate on independent test."""
    datasets = build_synthetic_datasets(seed=seed, output_dir=DATA_DIR)
    train_df = datasets["train"]
    val_df = datasets["validation"]
    test_df = datasets["test"]

    X_train = train_df[FEATURE_NAMES].to_numpy(dtype=float)
    X_val = val_df[FEATURE_NAMES].to_numpy(dtype=float)
    y_val = val_df["label"].to_numpy(dtype=int)
    X_test = test_df[FEATURE_NAMES].to_numpy(dtype=float)
    y_test = test_df["label"].to_numpy(dtype=int)

    # Validation tuning over contamination + decision threshold offset (no test data touched)
    contamination_candidates = [0.015, 0.025, 0.04, 0.06]
    threshold_offsets = [-0.03, 0.0, 0.03]

    best_pipeline: Pipeline | None = None
    best_contamination = 0.025
    best_threshold_offset = 0.0
    best_val_f1 = -1.0
    tuning_history: List[Dict[str, Any]] = []

    for contam in contamination_candidates:
        pipe = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "model",
                    IsolationForest(
                        n_estimators=250,
                        max_samples="auto",
                        contamination=contam,
                        max_features=1.0,
                        random_state=seed,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        pipe.fit(X_train)
        val_decision = pipe.decision_function(X_val)

        for offset in threshold_offsets:
            y_val_pred = (val_decision < offset).astype(int)
            val_metrics = evaluate_predictions(y_val, y_val_pred, -val_decision)
            tuning_history.append(
                {
                    "contamination": contam,
                    "decision_threshold": offset,
                    **val_metrics,
                }
            )

            if val_metrics["false_positive_rate"] <= 0.08 and val_metrics["f1_score"] > best_val_f1:
                best_val_f1 = val_metrics["f1_score"]
                best_pipeline = pipe
                best_contamination = contam
                best_threshold_offset = offset

    if best_pipeline is None:
        best_entry = max(tuning_history, key=lambda item: item["f1_score"])
        best_contamination = float(best_entry["contamination"])
        best_threshold_offset = float(best_entry["decision_threshold"])
        best_pipeline = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "model",
                    IsolationForest(
                        n_estimators=250,
                        max_samples="auto",
                        contamination=best_contamination,
                        max_features=1.0,
                        random_state=seed,
                        n_jobs=1,
                    ),
                ),
            ]
        )
        best_pipeline.fit(X_train)

    # Evaluate selected model on completely independent TEST set
    decision_scores_test = best_pipeline.decision_function(X_test)
    y_test_pred = (decision_scores_test < best_threshold_offset).astype(int)
    ml_test_metrics = evaluate_predictions(y_test, y_test_pred, -decision_scores_test)

    # Unseen-only anomaly recall vs seen-anomaly recall
    unseen_mask = test_df["scenario"].isin(UNSEEN_TEST_SCENARIOS).to_numpy()
    unseen_total = int(unseen_mask.sum())
    unseen_ml_detected = int(y_test_pred[unseen_mask].sum()) if unseen_total else 0

    # Scenario-level breakdown on test set
    scenario_breakdown: Dict[str, Dict[str, Any]] = {}
    for scenario_name, group in test_df.groupby("scenario"):
        idx = group.index.to_numpy()
        total = int(len(group))
        ml_flagged = int(y_test_pred[idx].sum())
        rb_preds_group = rule_based_baseline_predict(group)
        rb_flagged = int(rb_preds_group.sum())
        scenario_breakdown[str(scenario_name)] = {
            "count": total,
            "is_anomaly_scenario": bool(group["label"].iloc[0] == 1),
            "unseen_in_training": str(scenario_name) in UNSEEN_TEST_SCENARIOS,
            "ml_detected_count": ml_flagged,
            "ml_detection_rate": round(ml_flagged / total, 4),
            "rule_baseline_detected_count": rb_flagged,
            "rule_baseline_detection_rate": round(rb_flagged / total, 4),
        }

    # Evaluate rule-based baseline on exact same TEST set
    y_rule_pred = rule_based_baseline_predict(test_df)
    rule_test_metrics = evaluate_predictions(y_test, y_rule_pred)

    train_decision = best_pipeline.decision_function(X_train)
    score_scale = float(np.std(train_decision)) or 0.1

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "pipeline": best_pipeline,
        "feature_names": FEATURE_NAMES,
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "score_scale": score_scale,
        "decision_threshold": best_threshold_offset,
        "model_version": MODEL_VERSION,
    }
    joblib.dump(bundle, MODEL_PATH)

    scaler: StandardScaler = best_pipeline.named_steps["scaler"]
    model: IsolationForest = best_pipeline.named_steps["model"]

    metadata: Dict[str, Any] = {
        "model_name": "IsolationForest",
        "model_version": MODEL_VERSION,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "synthetic_dataset": SYNTHETIC_DATASET,
        "dataset_notice": DATASET_NOTICE,
        "synthetic_evaluation_disclaimer": (
            "Metrics below reflect controlled synthetic test scenarios including overlapping "
            "normal/abnormal profiles and unseen test-only patterns; synthetic evaluation does "
            "not establish real-world production security effectiveness."
        ),
        "seed": seed,
        "window_seconds": DEFAULT_WINDOW_SECONDS,
        "feature_names": FEATURE_NAMES,
        "hyperparameters": {
            "n_estimators": int(model.n_estimators),
            "contamination": float(best_contamination),
            "decision_threshold": float(best_threshold_offset),
            "max_samples": str(model.max_samples),
            "random_state": int(seed),
        },
        "datasets": {
            "train_rows": int(len(train_df)),
            "train_normal_rows": int((train_df["label"] == 0).sum()),
            "train_anomaly_rows": int((train_df["label"] == 1).sum()),
            "validation_rows": int(len(val_df)),
            "test_rows": int(len(test_df)),
            "test_normal_rows": int((test_df["label"] == 0).sum()),
            "test_anomaly_rows": int((test_df["label"] == 1).sum()),
            "test_unseen_anomaly_rows": unseen_total,
        },
        "scaler_stats": {
            name: {
                "mean": round(float(mean), 4),
                "std": round(float(std), 4),
            }
            for name, mean, std in zip(FEATURE_NAMES, scaler.mean_, scaler.scale_)
        },
        "validation_tuning": tuning_history,
        "evaluation": {
            "isolation_forest": ml_test_metrics,
            "rule_based_baseline": rule_test_metrics,
            "rule_baseline_notes": (
                "Aligned with backend/src/engines/ruleEngine.js rate-limit (40 req/60s) "
                "and repeated-failure (>=5 failed requests) rules."
            ),
            "unseen_scenarios_summary": {
                "count": unseen_total,
                "ml_detected_count": unseen_ml_detected,
                "ml_recall": round(unseen_ml_detected / unseen_total, 4) if unseen_total else 0.0,
            },
            "scenario_breakdown": scenario_breakdown,
        },
        "artifact_path": str(MODEL_PATH.name),
    }

    with METADATA_PATH.open("w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    return metadata


if __name__ == "__main__":
    summary = train_and_evaluate()
    print(json.dumps(summary["evaluation"], indent=2))
