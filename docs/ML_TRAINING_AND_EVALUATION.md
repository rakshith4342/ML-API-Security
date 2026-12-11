# Machine Learning Training & Evaluation (v1.1.0)

## Synthetic Dataset Provenance & Limitations

All training, validation, and testing CSV datasets in `ml-service/data/` are **explicitly synthetic** (`SYNTHETIC_DATASET = True`) and generated reproducibly with `seed = 42` and deterministic SHA-256 split seeding in `ml-service/app/data_generator.py`.

> **Important Limitation:** Synthetic evaluation verifies pipeline correctness and comparative behaviour on modeled scenarios, **but does NOT establish real-world production security effectiveness**. Real API traffic varies by application domain, client population, and attacker adaptation.

## Modeled Scenarios & Leakage Isolation

Each dataset split (`train`, `validation`, `test`) is generated from an independent deterministic RNG stream with zero cross-split leakage:

- **Normal Personas** (present across all splits):
  - `casual_browser`, `active_booker`, `returning_member`, `brief_session`
  - `power_browser` (legitimate high-frequency browsing: 18–35 requests in 5 min)
  - `indecisive_comparer` (unusual-but-harmless repeated property views + occasional form errors)
- **Seen Abnormal Scenarios** (validation & test, plus 1.58% light contamination in train):
  - `harvesting`, `subtle_scraper` (deliberately overlaps with `power_browser`), `repeated_failures`, `excessive_sensitive`
- **Unseen Test-Only Scenarios** (held out exclusively in `test`, absent from `train` and `validation`):
  - `unseen_low_and_slow_idor`
  - `unseen_mixed_burst_exfil`

## Dataset Splits & Pipeline

- **Training split** (`1,524` rows): `1,500` normal + `24` light contamination.
- **Validation split** (`560` rows): `400` normal + `160` abnormal, used to select `contamination` and `decision_threshold` (`contamination=0.04`, `decision_threshold=-0.03`).
- **Independent Testing split** (`780` rows): `500` normal + `280` abnormal (`200` seen-type + `80` unseen-type).

## Evaluation vs. Rule-Based Baseline

The rule-based baseline mirrors `backend/src/engines/ruleEngine.js` (`40 req/60s` rate limit and `>= 5` failed requests):

| Model / Baseline | Precision | Recall | F1-Score | False-Positive Rate | Confusion Matrix (TN / FP / FN / TP) |
| --- | --- | --- | --- | --- | --- |
| **Isolation Forest (v1.1.0)** | **0.9195** | **0.9786** | **0.9481** | **0.0480** | `476 / 24 / 6 / 274` |
| **Rule-Based Baseline** | 0.9931 | 0.5143 | 0.6776 | 0.0020 | `499 / 1 / 136 / 144` |

- **Unseen Test Scenario Recall (Isolation Forest)**: `100.0%` (`80/80` across `unseen_low_and_slow_idor` and `unseen_mixed_burst_exfil`).
- **Overlapping Normal vs. Subtle Anomalies**: Isolation Forest catches `47/50` (`94%`) of `subtle_scraper` (rule baseline: `0/50`), while flagging `12/62` (`19.4%`) of `normal_power_browser` and `9/38` (`23.7%`) of `normal_brief_session`. This false-positive overlap demonstrates why ML-only anomaly alerts are recorded for analyst visibility without automatically blocking users.
