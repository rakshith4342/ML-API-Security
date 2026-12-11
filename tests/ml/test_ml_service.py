from __future__ import annotations

from datetime import datetime, timezone
from fastapi.testclient import TestClient

from app.data_generator import (
    SYNTHETIC_DATASET,
    UNSEEN_TEST_SCENARIOS,
    build_synthetic_datasets,
)
from app.feature_extractor import FEATURE_NAMES, extract_user_features
from app.main import app


def test_feature_extractor_empty_and_populated():
    empty = extract_user_features([], window_seconds=300)
    assert set(empty.keys()) == set(FEATURE_NAMES)
    assert empty["total_requests"] == 0.0
    assert empty["avg_time_between_requests"] == 300.0

    base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()
    logs = [
        {
            "timestamp": base - 40,
            "endpoint": "/api/demo/properties",
            "method": "GET",
            "statusCode": 200,
            "responseTimeMs": 40,
            "resourceId": None,
        },
        {
            "timestamp": base - 20,
            "endpoint": "/api/demo/properties/:id",
            "method": "GET",
            "statusCode": 200,
            "responseTimeMs": 60,
            "resourceId": "prop_101",
        },
        {
            "timestamp": base - 10,
            "endpoint": "/api/demo/bookings",
            "method": "POST",
            "statusCode": 400,
            "responseTimeMs": 80,
            "resourceId": None,
        },
    ]
    feats = extract_user_features(logs, window_seconds=300, reference_time=base)
    assert feats["total_requests"] == 3.0
    assert feats["unique_endpoints"] == 3.0
    assert feats["unique_resource_ids"] == 1.0
    assert feats["failed_request_count"] == 1.0
    assert round(feats["failed_request_ratio"], 4) == round(1 / 3, 4)
    assert feats["avg_time_between_requests"] == 15.0
    assert feats["get_to_post_ratio"] == 1.0  # 2 GET / (1 POST + 1)
    assert feats["avg_response_time"] == 60.0
    assert feats["sensitive_endpoint_frequency"] == 0.2  # 1 sensitive / 5 min


def test_synthetic_datasets_reproducibility_and_leakage_isolation():
    assert SYNTHETIC_DATASET is True
    run_a = build_synthetic_datasets(
        seed=42,
        train_normal_count=60,
        train_contamination_count=4,
        val_normal_count=30,
        val_abnormal_count=12,
        test_normal_count=30,
        test_seen_abnormal_count=12,
        test_unseen_abnormal_count=8,
    )
    run_b = build_synthetic_datasets(
        seed=42,
        train_normal_count=60,
        train_contamination_count=4,
        val_normal_count=30,
        val_abnormal_count=12,
        test_normal_count=30,
        test_seen_abnormal_count=12,
        test_unseen_abnormal_count=8,
    )

    for split_name in ("train", "validation", "test"):
        assert run_a[split_name].equals(run_b[split_name])
        assert bool(run_a[split_name]["is_synthetic"].all()) is True

    # Ensure unseen test scenarios do not leak into train or validation
    assert not run_a["train"]["scenario"].isin(UNSEEN_TEST_SCENARIOS).any()
    assert not run_a["validation"]["scenario"].isin(UNSEEN_TEST_SCENARIOS).any()
    assert run_a["test"]["scenario"].isin(UNSEEN_TEST_SCENARIOS).any()


def test_fastapi_endpoints_predict_normal_and_anomaly():
    with TestClient(app) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        health_data = health_res.json()
        assert health_data["status"] == "healthy"
        assert health_data["model_loaded"] is True

        info_res = client.get("/model/info")
        assert info_res.status_code == 200
        info = info_res.json()
        assert info["synthetic_dataset"] is True
        assert info["model_version"] == "1.1.0"
        assert "synthetic_evaluation_disclaimer" in info
        assert "isolation_forest" in info["evaluation"]
        assert "rule_based_baseline" in info["evaluation"]
        assert "unseen_scenarios_summary" in info["evaluation"]

        normal_payload = {
            "user_id": "user_normal_1",
            "features": {
                "total_requests": 7,
                "request_frequency": 1.4,
                "avg_time_between_requests": 24.0,
                "unique_endpoints": 4,
                "unique_resource_ids": 3,
                "failed_request_count": 0,
                "failed_request_ratio": 0.0,
                "sensitive_endpoint_frequency": 0.2,
                "get_to_post_ratio": 2.5,
                "avg_response_time": 65.0,
                "repeated_resource_access": 2,
            },
        }
        norm_res = client.post("/predict", json=normal_payload)
        assert norm_res.status_code == 200
        norm_data = norm_res.json()
        assert norm_data["is_anomaly"] is False
        assert norm_data["raw_prediction"] == 1
        assert norm_data["anomaly_score"] < 0.5

        anomaly_payload = {
            "user_id": "user_scraper_1",
            "features": {
                "total_requests": 75,
                "request_frequency": 15.0,
                "avg_time_between_requests": 1.4,
                "unique_endpoints": 2,
                "unique_resource_ids": 65,
                "failed_request_count": 1,
                "failed_request_ratio": 0.013,
                "sensitive_endpoint_frequency": 0.0,
                "get_to_post_ratio": 75.0,
                "avg_response_time": 40.0,
                "repeated_resource_access": 2,
            },
        }
        abn_res = client.post("/predict", json=anomaly_payload)
        assert abn_res.status_code == 200
        abn_data = abn_res.json()
        assert abn_data["is_anomaly"] is True
        assert abn_data["raw_prediction"] == -1
        assert abn_data["anomaly_score"] >= 0.5
        assert len(abn_data["top_deviating_features"]) == 3
