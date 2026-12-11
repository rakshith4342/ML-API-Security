"""
Consistent feature extraction for individual user API activity.

Extracts an 11-element numerical feature vector over a rolling time window
for a single authenticated user. Never combines multiple users' logs.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

SPEC_PATH = Path(__file__).resolve().parent / "feature_spec.json"
with SPEC_PATH.open("r", encoding="utf-8") as f:
    FEATURE_SPEC: Dict[str, Any] = json.load(f)

FEATURE_NAMES: List[str] = FEATURE_SPEC["feature_names"]
DEFAULT_WINDOW_SECONDS: int = int(FEATURE_SPEC["window_seconds"])
SENSITIVE_PATTERNS: List[str] = FEATURE_SPEC["sensitive_endpoint_patterns"]


def parse_timestamp(value: Any) -> float:
    """Convert ISO string, datetime, or epoch seconds/ms to UTC epoch seconds."""
    if isinstance(value, (int, float)):
        return float(value) / 1000.0 if value > 1e12 else float(value)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    if isinstance(value, str):
        cleaned = value.replace("Z", "+00:00")
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    raise ValueError(f"Unsupported timestamp format: {value!r}")


def is_sensitive_endpoint(
    endpoint: str,
    sensitive_patterns: Optional[List[str]] = None,
) -> bool:
    """Return True if the normalized endpoint matches any sensitive pattern."""
    patterns = sensitive_patterns or SENSITIVE_PATTERNS
    normalized = (endpoint or "").split("?")[0].rstrip("/") or "/"
    for pattern in patterns:
        pat = pattern.rstrip("/")
        if normalized == pat or normalized.startswith(pat + "/"):
            return True
    return False


def extract_user_features(
    logs: Iterable[Dict[str, Any]],
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    reference_time: Optional[float] = None,
    sensitive_patterns: Optional[List[str]] = None,
) -> Dict[str, float]:
    """
    Extract the 11 behavioural features for a single user within a rolling window.

    Expected fields per log item:
      - timestamp (ISO str, datetime, or epoch)
      - endpoint (str, normalized route path)
      - method (str, HTTP method)
      - statusCode (int)
      - responseTimeMs (float/int)
      - resourceId (optional str/None)
      - isSensitive (optional bool; inferred from endpoint if omitted)
    """
    all_logs = list(logs)
    if reference_time is None:
        if all_logs:
            reference_time = max(parse_timestamp(item["timestamp"]) for item in all_logs)
        else:
            reference_time = datetime.now(timezone.utc).timestamp()

    window_start = reference_time - float(window_seconds)
    filtered: List[Dict[str, Any]] = []
    for item in all_logs:
        ts = parse_timestamp(item["timestamp"])
        if window_start <= ts <= reference_time:
            filtered.append({**item, "_ts": ts})

    filtered.sort(key=lambda x: x["_ts"])

    total_requests = len(filtered)
    window_minutes = max(float(window_seconds) / 60.0, 1e-6)

    if total_requests == 0:
        return {name: 0.0 for name in FEATURE_NAMES} | {
            "avg_time_between_requests": float(window_seconds)
        }

    request_frequency = total_requests / window_minutes

    if total_requests >= 2:
        diffs = [
            max(0.0, filtered[i]["_ts"] - filtered[i - 1]["_ts"])
            for i in range(1, total_requests)
        ]
        avg_time_between = sum(diffs) / len(diffs)
    else:
        avg_time_between = float(window_seconds)

    endpoints = set()
    resource_ids = set()
    failed_count = 0
    sensitive_count = 0
    get_count = 0
    post_count = 0
    total_response_time = 0.0
    target_counter: Counter[str] = Counter()

    for item in filtered:
        endpoint = str(item.get("endpoint") or "/").split("?")[0]
        method = str(item.get("method") or "GET").upper()
        status_code = int(item.get("statusCode", 200))
        resp_time = float(item.get("responseTimeMs", 0.0))
        resource_id = item.get("resourceId")

        endpoints.add(endpoint)
        if resource_id is not None and str(resource_id).strip() != "":
            rid = str(resource_id).strip()
            resource_ids.add(rid)
            target_counter[f"{endpoint}:{rid}"] += 1
        else:
            target_counter[f"{endpoint}:__none__"] += 1

        if status_code >= 400:
            failed_count += 1

        explicit_sensitive = item.get("isSensitive")
        if explicit_sensitive is True or (
            explicit_sensitive is None and is_sensitive_endpoint(endpoint, sensitive_patterns)
        ):
            sensitive_count += 1

        if method == "GET":
            get_count += 1
        elif method == "POST":
            post_count += 1

        total_response_time += resp_time

    failed_ratio = failed_count / total_requests
    sensitive_frequency = sensitive_count / window_minutes
    get_to_post_ratio = get_count / float(post_count + 1)
    avg_response_time = total_response_time / total_requests
    repeated_resource_access = float(max(target_counter.values())) if target_counter else 0.0

    return {
        "total_requests": float(total_requests),
        "request_frequency": round(request_frequency, 6),
        "avg_time_between_requests": round(avg_time_between, 6),
        "unique_endpoints": float(len(endpoints)),
        "unique_resource_ids": float(len(resource_ids)),
        "failed_request_count": float(failed_count),
        "failed_request_ratio": round(failed_ratio, 6),
        "sensitive_endpoint_frequency": round(sensitive_frequency, 6),
        "get_to_post_ratio": round(get_to_post_ratio, 6),
        "avg_response_time": round(avg_response_time, 6),
        "repeated_resource_access": repeated_resource_access,
    }


def vector_from_dict(features: Dict[str, float]) -> List[float]:
    """Return ordered feature vector matching FEATURE_NAMES."""
    return [float(features[name]) for name in FEATURE_NAMES]
