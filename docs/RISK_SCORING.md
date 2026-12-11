# Composite Risk Assessment Methodology (v1.1.0)

## Separation of Concerns

The security engine separates three responsibilities:
1. **Anomaly Detection**: Records an `ML_ANOMALY_ALERT` whenever the Isolation Forest model evaluates `Evaluated — Anomaly`, even if the request is allowed.
2. **Risk Scoring (`0–100`)**: Combines four weighted signals into a bounded numeric score.
3. **Enforcement**: Blocks or restricts requests **only** on deterministic critical rule violations or when composite risk reaches the configured High-Risk threshold (`>= 70` by default). An ML anomaly alone never triggers an automatic block.

## Exact Scoring Formula

$$
\text{RiskScore} = \min\Big(100,\; \text{round}\big(S_{\text{rule}} + S_{\text{ml}} + S_{\text{sensitive}} + S_{\text{history}}\big)\Big)
$$

Where by default (`ruleViolationMax=45`, `mlAnomalyMax=30`, `sensitiveActivityMax=15`, `historyMax=10`):

1. **Conventional Rule Violations (`S_rule`, `0–45`)**:
   - Critical violation (`RATE_LIMIT_EXCEEDED`, `REPEATED_FAILED_REQUESTS`, `NOSQL_INJECTION_ATTEMPT`, `INVALID_REQUEST_*`, `ACTIVE_USER_RESTRICTION`): `ruleViolationMax` (`45`) and immediate `BLOCK`.
   - Medium warning (`RATE_LIMIT_APPROACHING`, `ELEVATED_FAILED_REQUESTS`): `min(ruleViolationMax, count * round(ruleViolationMax * 0.55))` (`25`).
2. **ML Anomaly Score (`S_ml`, `0–30`)**:
   - When evaluated (`Evaluated — Normal` or `Evaluated — Anomaly`): `round(anomaly_score * mlAnomalyMax)`.
   - When not evaluated (`Not Evaluated`, `Service Unavailable`, `ML Disabled`): `0`.
   - Highest z-score deviations from the training `StandardScaler` mean are reported purely as **possible anomaly indicators**, not exact causal explanations of Isolation Forest splits.
3. **Sensitive Endpoint Activity (`S_sensitive`, `0–15`)**:
   - `round(sensitiveActivityMax * 0.4)` (`6`) if the target endpoint matches `sensitiveEndpoints`, plus up to the remaining weight proportional to `max(0, sensitive_endpoint_frequency - 1.0) * 2.2` when frequency exceeds `1.5 req/min`.
4. **Deduplicated Historical Incidents (`S_history`, `0–10`)**:
   - `min(historyMax, distinctGroupKeys * 3)` counting distinct `groupKey` episodes with `actionTaken` in `{FLAG, RESTRICT, BLOCK}` over the last `30` minutes.
   - Counting grouped `groupKey` episodes and excluding `ALLOW`-only `ML_ANOMALY_ALERT` records prevents duplicate event bursts from artificially escalating risk into a block.

## Risk Classification & Policy Actions

| Score Range | Category | Action | Behaviour |
| --- | --- | --- | --- |
| `0 – 39` | `low` | `ALLOW` | Request allowed; if ML flagged anomaly, logs a grouped `ML_ANOMALY_ALERT`. |
| `40 – 69` | `medium` | `FLAG` | Request allowed with `X-Security-Action: FLAG`; logs/updates grouped `POLICY_FLAG`. |
| `70 – 100` | `high` | `RESTRICT` / `BLOCK` | Applies temporary restriction (`temporaryRestrictionMinutes`) and blocks sensitive operations (`403`) or all requests per `highRiskPolicy`. |
