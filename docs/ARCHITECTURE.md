# System Architecture — ML-Based API Security (v1.1.0)

## Overview

The **ML-Based API Security: Anomaly Detection and Risk Assessment** system combines deterministic rule-based API protection with unsupervised machine learning (Scikit-learn **Isolation Forest**) and a configurable composite risk assessment engine.

## Request Processing Pipeline

```
Client Request (with optional JWT Bearer Token)
   │
   ▼
1. extractUserFromJwt
   ├─ Decodes JWT (userId, email, role, sessionId) without blocking anonymous calls
   └─ Extracts session identifier
   │
   ▼
2. createSecurityMiddleware (Modular Express Middleware — Fail-Closed on Internal Errors)
   ├─ Fails closed (HTTP 503) if MongoDB or critical rule checks cannot execute
   ├─ Resolves client IP safely (ignores X-Forwarded-For unless TRUST_PROXY=true & peer is trusted)
   ├─ Rule-Based Security Engine (independent of ML)
   │    ├─ Payload validation (SQLi, NoSQL operators, prototype keys, XSS, path traversal)
   │    ├─ Active user restriction enforcement
   │    ├─ Concurrency-safe atomic rate limiting (MongoDB RateLimitCounter $inc buckets)
   │    └─ Repeated failed request detection (4xx/5xx threshold)
   ├─ Per-User Rolling-Window Feature Extractor (11 features, isolated per userId)
   ├─ FastAPI ML Client (POST /predict with 1.5s timeout + graceful fallback)
   │    └─ Explicit ML Status: Evaluated — Normal | Evaluated — Anomaly | Not Evaluated | Service Unavailable | ML Disabled
   └─ Composite Risk Assessment Engine (0–100 score + decision reasons)
        ├─ Low    (0–39)   → ALLOW (records grouped ML_ANOMALY_ALERT if ML detected anomaly)
        ├─ Medium (40–69)  → FLAG (allow + grouped POLICY_FLAG alert)
        └─ High   (70–100) → RESTRICT / BLOCK (temporary restriction or HTTP 403/429)
   │
   ▼
3. Protected Route Handlers (Demo App or Admin Security API)
   │
   ▼
4. Telemetry Persistence (MongoDB)
   ├─ ActivityLog (sanitized; missing ML scores stored as null, never 0)
   ├─ SecurityIncident (grouped alerts by userId + alertType + endpoint with occurrenceCount)
   └─ UserSecurityState (separate live rolling-window features & historical prediction snapshot)
```
