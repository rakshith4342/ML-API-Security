"""
Reproducible Synthetic API Activity Generator (CLEARLY MARKED AS SYNTHETIC).

Generates diverse normal user behaviours (including legitimate high-frequency
power browsing and unusual-but-harmless comparison patterns) alongside abnormal
and overlapping threat scenarios, plus unseen test-only patterns to evaluate
generalization without data leakage.

DISCLAIMER: Synthetic evaluation demonstrates pipeline behaviour on modeled
scenarios and does NOT establish real-world production security effectiveness.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

from .feature_extractor import (
    DEFAULT_WINDOW_SECONDS,
    FEATURE_NAMES,
    extract_user_features,
)

SYNTHETIC_DATASET = True
DATASET_NOTICE = (
    "SYNTHETIC DATASET: Generated programmatically with fixed seeds and deterministic "
    "hashing for training, validation, and evaluation. Synthetic evaluation does NOT "
    "establish real-world security effectiveness."
)

NORMAL_ENDPOINTS = [
    ("GET", "/api/demo/properties", False, False),
    ("GET", "/api/demo/properties/search", False, False),
    ("GET", "/api/demo/properties/:id", True, False),
    ("GET", "/api/demo/profile", False, True),
    ("GET", "/api/demo/bookings", False, True),
    ("POST", "/api/demo/bookings", False, True),
    ("POST", "/api/demo/bookings/:id/cancel", True, True),
]

SEEN_ABNORMAL_SCENARIOS = [
    "harvesting",
    "subtle_scraper",
    "repeated_failures",
    "excessive_sensitive",
]

UNSEEN_TEST_SCENARIOS = [
    "unseen_low_and_slow_idor",
    "unseen_mixed_burst_exfil",
]


def _deterministic_seed(base_seed: int, label: str) -> int:
    """Compute a process-independent deterministic seed using SHA-256."""
    digest = hashlib.sha256(f"{base_seed}:{label}".encode("utf-8")).hexdigest()
    return int(digest[:8], 16)


def _make_log(
    ts: float,
    method: str,
    endpoint: str,
    status_code: int,
    response_time_ms: float,
    resource_id: str | None = None,
    is_sensitive: bool = False,
) -> Dict[str, Any]:
    return {
        "timestamp": ts,
        "method": method,
        "endpoint": endpoint,
        "statusCode": status_code,
        "responseTimeMs": round(float(response_time_ms), 2),
        "resourceId": resource_id,
        "isSensitive": is_sensitive,
    }


def _place_timestamps(
    rng: np.random.Generator,
    base_time: float,
    deltas: np.ndarray,
    window_seconds: int,
) -> List[float]:
    total_span = float(np.sum(deltas))
    if total_span >= window_seconds - 4:
        deltas = deltas * ((window_seconds - 8) / max(total_span, 1e-6))
    t = base_time - float(np.sum(deltas)) - float(rng.uniform(0.5, 4.0))
    times = []
    for dt in deltas:
        t += float(dt)
        times.append(t)
    return times


def _generate_normal_session(
    rng: np.random.Generator,
    base_time: float,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> Tuple[List[Dict[str, Any]], str]:
    """Generate diverse realistic normal user activity including high-frequency & quirky harmless patterns."""
    persona = str(
        rng.choice(
            [
                "casual_browser",
                "active_booker",
                "returning_member",
                "power_browser",
                "indecisive_comparer",
                "brief_session",
            ],
            p=[0.30, 0.24, 0.14, 0.14, 0.10, 0.08],
        )
    )

    if persona == "casual_browser":
        n_req = int(rng.integers(3, 13))
        deltas = rng.uniform(10.0, 52.0, size=n_req)
        fail_prob = 0.04
        pool_probs = [0.28, 0.27, 0.30, 0.10, 0.05, 0.0, 0.0]
        prop_pool_size = int(rng.integers(2, 6))
        resp_mean, resp_std = 72.0, 28.0
    elif persona == "active_booker":
        n_req = int(rng.integers(6, 18))
        deltas = rng.uniform(7.0, 30.0, size=n_req)
        fail_prob = 0.06
        pool_probs = [0.15, 0.24, 0.27, 0.09, 0.11, 0.12, 0.02]
        prop_pool_size = int(rng.integers(2, 7))
        resp_mean, resp_std = 85.0, 32.0
    elif persona == "returning_member":
        n_req = int(rng.integers(4, 15))
        deltas = rng.uniform(9.0, 40.0, size=n_req)
        fail_prob = 0.04
        pool_probs = [0.14, 0.15, 0.19, 0.22, 0.18, 0.06, 0.06]
        prop_pool_size = int(rng.integers(1, 5))
        resp_mean, resp_std = 78.0, 30.0
    elif persona == "power_browser":
        # Legitimate high-frequency user opening many listings & searching rapidly
        n_req = int(rng.integers(18, 35))
        deltas = rng.uniform(2.5, 13.0, size=n_req)
        fail_prob = 0.05
        pool_probs = [0.18, 0.30, 0.38, 0.04, 0.05, 0.04, 0.01]
        prop_pool_size = int(rng.integers(7, 16))
        resp_mean, resp_std = 65.0, 26.0
    elif persona == "indecisive_comparer":
        # Unusual-but-harmless pattern: repeatedly views 2-3 properties & checks profile/bookings
        n_req = int(rng.integers(10, 22))
        deltas = rng.uniform(4.0, 20.0, size=n_req)
        fail_prob = 0.09  # occasional form/date validation errors
        pool_probs = [0.08, 0.12, 0.50, 0.12, 0.12, 0.04, 0.02]
        prop_pool_size = int(rng.integers(2, 4))
        resp_mean, resp_std = 110.0, 55.0
    else:  # brief_session
        n_req = int(rng.integers(1, 5))
        deltas = rng.uniform(35.0, 110.0, size=n_req)
        fail_prob = 0.05
        pool_probs = [0.30, 0.25, 0.25, 0.10, 0.10, 0.0, 0.0]
        prop_pool_size = int(rng.integers(1, 4))
        resp_mean, resp_std = 95.0, 45.0

    prop_ids = [f"prop_{i}" for i in rng.choice(40, size=min(40, prop_pool_size), replace=False)]
    booking_ids = [f"book_{i}" for i in range(1, 4)]
    timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)

    logs: List[Dict[str, Any]] = []
    for t in timestamps:
        idx = int(rng.choice(len(NORMAL_ENDPOINTS), p=pool_probs))
        method, endpoint, needs_id, is_sens = NORMAL_ENDPOINTS[idx]

        rid = None
        if needs_id:
            rid = str(rng.choice(booking_ids if "bookings" in endpoint else prop_ids))

        if rng.random() < fail_prob:
            status = int(rng.choice([400, 404]))
        else:
            status = 201 if (method == "POST" and endpoint == "/api/demo/bookings") else 200

        resp_ms = float(np.clip(rng.normal(resp_mean, resp_std), 12.0, 420.0))
        logs.append(_make_log(t, method, endpoint, status, resp_ms, rid, is_sens))

    return logs, f"normal_{persona}"


def _generate_abnormal_session(
    rng: np.random.Generator,
    scenario: str,
    base_time: float,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> Tuple[List[Dict[str, Any]], str]:
    """Generate abnormal sessions including overlapping patterns and unseen test scenarios."""
    logs: List[Dict[str, Any]] = []

    if scenario == "harvesting":
        n_req = int(rng.integers(30, 95))
        deltas = rng.uniform(0.5, 3.8, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        for i, t in enumerate(timestamps):
            if rng.random() < 0.82:
                endpoint = "/api/demo/properties/:id"
                rid = f"prop_scrape_{i + int(rng.integers(0, 4))}"
            else:
                endpoint = "/api/demo/properties/search"
                rid = None
            status = 404 if rng.random() < 0.05 else 200
            resp_ms = float(np.clip(rng.normal(45.0, 18.0), 10.0, 180.0))
            logs.append(_make_log(t, "GET", endpoint, status, resp_ms, rid, False))

    elif scenario == "subtle_scraper":
        # Overlaps intentionally with power_browser: moderate volume, realistic spacing,
        # mixes search/listing calls while steadily enumerating unique IDs without POSTs.
        n_req = int(rng.integers(16, 32))
        deltas = rng.uniform(4.0, 11.5, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        for i, t in enumerate(timestamps):
            roll = rng.random()
            if roll < 0.78:
                endpoint = "/api/demo/properties/:id"
                rid = f"prop_enum_{i}"
            elif roll < 0.90:
                endpoint = "/api/demo/properties/search"
                rid = None
            else:
                endpoint = "/api/demo/properties"
                rid = None
            status = 404 if rng.random() < 0.06 else 200
            resp_ms = float(np.clip(rng.normal(52.0, 15.0), 15.0, 160.0))
            logs.append(_make_log(t, "GET", endpoint, status, resp_ms, rid, False))

    elif scenario == "repeated_failures":
        n_req = int(rng.integers(9, 36))
        deltas = rng.uniform(0.8, 5.2, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        target_mode = str(rng.choice(["login_spray", "booking_probe"]))
        for t in timestamps:
            if target_mode == "login_spray":
                endpoint, method, rid, is_sens = "/api/demo/auth/login", "POST", None, True
                status = int(rng.choice([401, 403, 200], p=[0.78, 0.14, 0.08]))
            else:
                endpoint, method, rid, is_sens = "/api/demo/bookings/:id/cancel", "POST", "book_target_1", True
                status = int(rng.choice([403, 404, 400], p=[0.50, 0.30, 0.20]))
            resp_ms = float(np.clip(rng.normal(58.0, 22.0), 12.0, 220.0))
            logs.append(_make_log(t, method, endpoint, status, resp_ms, rid, is_sens))

    elif scenario == "excessive_sensitive":
        n_req = int(rng.integers(14, 48))
        deltas = rng.uniform(1.0, 6.0, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        for i, t in enumerate(timestamps):
            choice = str(rng.choice(["profile", "bookings", "cancel"]))
            if choice == "profile":
                method, endpoint, rid = "GET", "/api/demo/profile", None
            elif choice == "bookings":
                method, endpoint, rid = "GET", "/api/demo/bookings", None
            else:
                method, endpoint, rid = "POST", "/api/demo/bookings/:id/cancel", f"book_{i % 3}"
            status = 403 if rng.random() < 0.22 else 200
            resp_ms = float(np.clip(rng.normal(92.0, 32.0), 18.0, 260.0))
            logs.append(_make_log(t, method, endpoint, status, resp_ms, rid, True))

    elif scenario == "unseen_low_and_slow_idor":
        # Held-out test-only pattern: slow IDOR probing across sequential booking IDs
        n_req = int(rng.integers(12, 22))
        deltas = rng.uniform(6.0, 14.0, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        for i, t in enumerate(timestamps):
            rid = f"book_idor_{i}"
            status = int(rng.choice([403, 404, 200], p=[0.45, 0.25, 0.30]))
            resp_ms = float(np.clip(rng.normal(68.0, 20.0), 20.0, 180.0))
            logs.append(_make_log(t, "GET", "/api/demo/bookings/:id", status, resp_ms, rid, True))

    elif scenario == "unseen_mixed_burst_exfil":
        # Held-out test-only pattern: mixed profile/booking harvesting + property scrape + slow queries
        n_req = int(rng.integers(18, 34))
        deltas = rng.uniform(1.5, 6.5, size=n_req)
        timestamps = _place_timestamps(rng, base_time, deltas, window_seconds)
        for i, t in enumerate(timestamps):
            r = rng.random()
            if r < 0.45:
                method, endpoint, rid, sens = "GET", "/api/demo/properties/:id", f"prop_exfil_{i}", False
            elif r < 0.75:
                method, endpoint, rid, sens = "GET", "/api/demo/bookings/:id", f"book_exfil_{i % 6}", True
            else:
                method, endpoint, rid, sens = "GET", "/api/demo/profile", None, True
            status = 403 if (sens and rng.random() < 0.25) else 200
            resp_ms = float(np.clip(rng.normal(175.0, 45.0), 60.0, 360.0))
            logs.append(_make_log(t, method, endpoint, status, resp_ms, rid, sens))

    else:
        raise ValueError(f"Unknown scenario: {scenario}")

    return logs, scenario


def build_synthetic_datasets(
    seed: int = 42,
    train_normal_count: int = 1500,
    train_contamination_count: int = 24,
    val_normal_count: int = 400,
    val_abnormal_count: int = 160,
    test_normal_count: int = 500,
    test_seen_abnormal_count: int = 200,
    test_unseen_abnormal_count: int = 80,
    output_dir: Path | None = None,
) -> Dict[str, pd.DataFrame]:
    """
    Generate fully reproducible, leak-free train, validation, and test datasets.
    Each split uses an independent deterministic RNG derived via SHA-256.
    `test` includes unseen attack patterns absent from `train` and `validation`.
    """
    base_time = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()

    def make_split(
        split_name: str,
        n_norm: int,
        n_seen_abn: int,
        n_unseen_abn: int = 0,
    ) -> pd.DataFrame:
        split_seed = _deterministic_seed(seed, split_name)
        rng = np.random.default_rng(split_seed)
        rows: List[Dict[str, Any]] = []

        for _ in range(n_norm):
            logs, subtype = _generate_normal_session(rng, base_time)
            feats = extract_user_features(logs, DEFAULT_WINDOW_SECONDS, reference_time=base_time)
            rows.append(
                {
                    **feats,
                    "label": 0,
                    "scenario": subtype,
                    "split": split_name,
                    "is_synthetic": SYNTHETIC_DATASET,
                }
            )

        for i in range(n_seen_abn):
            sc = SEEN_ABNORMAL_SCENARIOS[i % len(SEEN_ABNORMAL_SCENARIOS)]
            logs, subtype = _generate_abnormal_session(rng, sc, base_time)
            feats = extract_user_features(logs, DEFAULT_WINDOW_SECONDS, reference_time=base_time)
            rows.append(
                {
                    **feats,
                    "label": 1,
                    "scenario": subtype,
                    "split": split_name,
                    "is_synthetic": SYNTHETIC_DATASET,
                }
            )

        for i in range(n_unseen_abn):
            sc = UNSEEN_TEST_SCENARIOS[i % len(UNSEEN_TEST_SCENARIOS)]
            logs, subtype = _generate_abnormal_session(rng, sc, base_time)
            feats = extract_user_features(logs, DEFAULT_WINDOW_SECONDS, reference_time=base_time)
            rows.append(
                {
                    **feats,
                    "label": 1,
                    "scenario": subtype,
                    "split": split_name,
                    "is_synthetic": SYNTHETIC_DATASET,
                }
            )

        df = pd.DataFrame(rows)
        shuffle_seed = _deterministic_seed(seed, f"shuffle:{split_name}")
        return df.sample(frac=1.0, random_state=shuffle_seed).reset_index(drop=True)

    datasets = {
        "train": make_split("train", train_normal_count, train_contamination_count, 0),
        "validation": make_split("validation", val_normal_count, val_abnormal_count, 0),
        "test": make_split(
            "test",
            test_normal_count,
            test_seen_abnormal_count,
            test_unseen_abnormal_count,
        ),
    }

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        for name, df in datasets.items():
            df.to_csv(output_dir / f"synthetic_{name}.csv", index=False)
        manifest = {
            "synthetic": SYNTHETIC_DATASET,
            "notice": DATASET_NOTICE,
            "seed": seed,
            "feature_names": FEATURE_NAMES,
            "unseen_test_scenarios": UNSEEN_TEST_SCENARIOS,
            "splits": {
                k: {
                    "rows": int(len(v)),
                    "normal": int((v["label"] == 0).sum()),
                    "anomalies": int(v["label"].sum()),
                }
                for k, v in datasets.items()
            },
        }
        with (output_dir / "dataset_manifest.json").open("w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)

    return datasets
