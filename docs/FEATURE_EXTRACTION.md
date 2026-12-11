# Behavioural Feature Extraction Specification

## Per-User Isolation

Activity logs are queried strictly per authenticated `userId` over a rolling time window (`FEATURE_WINDOW_SECONDS`, default `300` seconds = 5 minutes). Activity from different users is **never** combined into a single feature vector.

## Shared Canonical Schema

Both `ml-service/app/feature_extractor.py` (Python) and `backend/src/engines/featureExtractor.js` (Node.js) implement the exact same 11 features defined in `ml-service/app/feature_spec.json`, verified by `tests/feature_parity.js`.

| # | Feature Name | Formula / Definition | Security Signal |
| --- | --- | --- | --- |
| 1 | `total_requests` | Count of user requests in `[t - W, t]` | Overall request volume |
| 2 | `request_frequency` | `total_requests / (W / 60)` (requests/min) | Request burst rate |
| 3 | `avg_time_between_requests` | Mean inter-arrival delta (seconds); defaults to `W` if `< 2` requests | Automated / scripted pacing |
| 4 | `unique_endpoints` | Count of distinct normalized route templates accessed | API surface scanning |
| 5 | `unique_resource_ids` | Count of distinct resource IDs (`prop_*`, `book_*`, ObjectIds) | Data harvesting / ID enumeration |
| 6 | `failed_request_count` | Count of requests with HTTP status `>= 400` | Brute-force / probing errors |
| 7 | `failed_request_ratio` | `failed_request_count / total_requests` | Error proportion |
| 8 | `sensitive_endpoint_frequency` | Sensitive endpoint hits divided by `(W / 60)` | Sensitive resource targeting |
| 9 | `get_to_post_ratio` | `get_count / (post_count + 1)` | Read-heavy scraping vs. interactive flows |
| 10 | `avg_response_time` | Mean response latency (`responseTimeMs`) | Heavy queries / latency anomalies |
| 11 | `repeated_resource_access` | Maximum hit count to any single `(endpoint, resourceId)` target in the window | Repetitive polling / target hammering |
