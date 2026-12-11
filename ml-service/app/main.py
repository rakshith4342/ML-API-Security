"""
FastAPI ML Inference Service for Isolation Forest Anomaly Detection.

Endpoints:
  - GET  /health
  - POST /predict
  - POST /predict/batch
  - GET  /model/info
"""

from __future__ import annotations

import json
import math
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .feature_extractor import FEATURE_NAMES, vector_from_dict
from .train_model import METADATA_PATH, MODEL_PATH, train_and_evaluate

START_TIME = time.monotonic()

_state: Dict[str, Any] = {
    "bundle": None,
    "metadata": None,
}


def load_artifacts(auto_train_if_missing: bool = True) -> None:
    """Load persisted Joblib model bundle and metadata JSON."""
    if not MODEL_PATH.exists() or not METADATA_PATH.exists():
        if auto_train_if_missing:
            train_and_evaluate()
        else:
            raise FileNotFoundError(f"Model artifact not found at {MODEL_PATH}")

    _state["bundle"] = joblib.load(MODEL_PATH)
    with METADATA_PATH.open("r", encoding="utf-8") as f:
        _state["metadata"] = json.load(f)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    load_artifacts(auto_train_if_missing=True)
    yield


app = FastAPI(
    title="ML-Based API Security - Isolation Forest Service",
    version="1.1.0",
    description="Real-time behavioural anomaly detection service using Scikit-learn Isolation Forest.",
    lifespan=lifespan,
)


class UserFeaturesPayload(BaseModel):
    total_requests: float = Field(..., ge=0)
    request_frequency: float = Field(..., ge=0)
    avg_time_between_requests: float = Field(..., ge=0)
    unique_endpoints: float = Field(..., ge=0)
    unique_resource_ids: float = Field(..., ge=0)
    failed_request_count: float = Field(..., ge=0)
    failed_request_ratio: float = Field(..., ge=0, le=1.0)
    sensitive_endpoint_frequency: float = Field(..., ge=0)
    get_to_post_ratio: float = Field(..., ge=0)
    avg_response_time: float = Field(..., ge=0)
    repeated_resource_access: float = Field(..., ge=0)


class PredictRequest(BaseModel):
    user_id: str = Field(..., min_length=1)
    features: UserFeaturesPayload


class BatchPredictRequest(BaseModel):
    items: List[PredictRequest]


class FeatureDeviation(BaseModel):
    feature: str
    value: float
    z_score: float


class PredictResponse(BaseModel):
    user_id: str
    is_anomaly: bool
    raw_prediction: int
    decision_score: float
    anomaly_score: float
    model_version: str
    top_deviating_features: List[FeatureDeviation]


def _score_single(user_id: str, features_dict: Dict[str, float]) -> PredictResponse:
    bundle = _state.get("bundle")
    if bundle is None:
        raise HTTPException(status_code=503, detail="ML model is not loaded")

    pipeline = bundle["pipeline"]
    score_scale = float(bundle.get("score_scale") or 0.1)
    decision_threshold = float(bundle.get("decision_threshold") or 0.0)
    model_version = str(bundle.get("model_version") or "1.1.0")

    vec = np.array([vector_from_dict(features_dict)], dtype=float)
    decision_score = float(pipeline.decision_function(vec)[0])
    is_anomaly = decision_score < decision_threshold
    raw_pred = -1 if is_anomaly else 1

    # Calibrated [0, 1] anomaly score centered at decision_threshold -> 0.50
    shifted = decision_score - decision_threshold
    exponent = max(-30.0, min(30.0, shifted / max(score_scale, 1e-4)))
    anomaly_score = round(1.0 / (1.0 + math.exp(exponent)), 4)

    scaler = pipeline.named_steps["scaler"]
    z_scores = (vec[0] - scaler.mean_) / np.where(scaler.scale_ == 0, 1.0, scaler.scale_)
    ranked = sorted(
        [
            FeatureDeviation(
                feature=name,
                value=round(float(val), 4),
                z_score=round(float(z), 3),
            )
            for name, val, z in zip(FEATURE_NAMES, vec[0], z_scores)
        ],
        key=lambda d: abs(d.z_score),
        reverse=True,
    )

    return PredictResponse(
        user_id=user_id,
        is_anomaly=is_anomaly,
        raw_prediction=raw_pred,
        decision_score=round(decision_score, 6),
        anomaly_score=anomaly_score,
        model_version=model_version,
        top_deviating_features=ranked[:3],
    )


@app.get("/health")
def health() -> Dict[str, Any]:
    bundle = _state.get("bundle")
    loaded = bundle is not None
    return {
        "status": "healthy" if loaded else "degraded",
        "service": "ml-isolation-forest",
        "model_loaded": loaded,
        "model_version": bundle.get("model_version") if bundle else None,
        "uptime_seconds": round(time.monotonic() - START_TIME, 2),
    }


@app.post("/predict", response_model=PredictResponse)
def predict(req: PredictRequest) -> PredictResponse:
    return _score_single(req.user_id, req.features.model_dump())


@app.post("/predict/batch")
def predict_batch(req: BatchPredictRequest) -> Dict[str, Any]:
    results = [_score_single(item.user_id, item.features.model_dump()) for item in req.items]
    return {"results": [r.model_dump() for r in results]}


@app.get("/model/info")
def model_info() -> Dict[str, Any]:
    metadata = _state.get("metadata")
    if metadata is None:
        raise HTTPException(status_code=503, detail="Model metadata unavailable")
    return metadata
