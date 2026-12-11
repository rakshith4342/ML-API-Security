# ML-Based API Security: Anomaly Detection and Risk Assessment (v1.1.0)

An end-to-end API security platform that monitors REST API requests, enforces conventional rule-based defenses, extracts per-user rolling-window behavioural features, detects anomalies using a Scikit-learn **Isolation Forest** model served over **FastAPI**, computes composite **0–100 risk scores**, enforces risk-based policies, and visualizes live telemetry in a dark-theme **React + Vite + Tailwind CSS** cybersecurity dashboard.

---

## Project Structure

```
ML-API-Security/
├── backend/       # Modular Express security middleware, rule/risk engines, MongoDB models, admin API
├── ml-service/    # Python synthetic data generator, Isolation Forest training, FastAPI inference API
├── dashboard/     # React + Vite + Tailwind CSS dark-mode security monitoring UI
├── demo-app/      # Homely Hub-style REST API demo app + standalone integration example
├── tests/         # ML pytest suite, Python/JS feature parity check, backend tests, 6 simulations
├── docs/          # Architecture, Feature Extraction, ML Training, Risk Scoring, Homely Hub guide
├── .env.example   # Environment variable template
└── README.md
```

---

## Prerequisites (Windows)

- **Node.js** `v20+` (`node -v`) and **npm**
- **Python** `3.11+` (`python --version`)
- **MongoDB**: either a local MongoDB Community Server running on `mongodb://127.0.0.1:27017` **or** set `USE_IN_MEMORY_DB=true` in `.env` to run with an embedded `mongodb-memory-server` instance for zero-install local evaluation.

---

## Local Setup on Windows (PowerShell)

### 1. Configure Environment Variables

```powershell
Copy-Item .env.example .env
```

Edit `.env` if needed. To run without installing MongoDB locally, set:
```env
USE_IN_MEMORY_DB=true
```

### 2. Setup & Train the Python ML Service (`ml-service/`)

```powershell
python -m venv ml-service\.venv
ml-service\.venv\Scripts\python.exe -m pip install -r ml-service\requirements.txt
cd ml-service
.\.venv\Scripts\python.exe -m app.train_model
cd ..
```

This generates explicitly marked synthetic datasets in `ml-service/data/`, trains and validates the Isolation Forest pipeline, compares it against the rule-based baseline, and saves `ml-service/models/isolation_forest_pipeline.joblib`.

### 3. Install Backend & Dashboard Dependencies

```powershell
cd backend
npm install
cd ..\dashboard
npm install
cd ..
```

---

## Running the Complete System Locally (Windows)

Open **3 PowerShell terminals** from the repository root:

### Terminal 1 — FastAPI ML Service (`http://127.0.0.1:8000`)

```powershell
cd ml-service
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Terminal 2 — Node.js Express Backend & Demo App (`http://127.0.0.1:5000`)

```powershell
cd backend
npm start
```

On startup, the backend connects to MongoDB, initializes default security rules, and seeds test accounts (`admin@mlsecurity.local`, `alice@homelyhub.test`, `bob@homelyhub.test`, `charlie@homelyhub.test`, `diana@homelyhub.test`) and 30 Homely Hub sample properties.

### Terminal 3 — React Security Monitoring Dashboard (`http://localhost:5173`)

```powershell
cd dashboard
npm run dev
```

Open `http://localhost:5173` and sign in with the seeded administrator credentials from `.env` (default `admin@mlsecurity.local` / `Admin@Security123!`).

---

## Running Automated Tests & Simulations

1. **ML Service & Model Tests (`pytest`)**:
   ```powershell
   $env:PYTHONPATH = "$PWD\ml-service"
   ml-service\.venv\Scripts\python.exe -m pytest tests\ml\test_ml_service.py -v
   ```

2. **Python ↔ Node.js Feature Parity Test**:
   ```powershell
   node tests\feature_parity.js
   ```

3. **Backend Security Engine & Demo App Integration Tests**:
   ```powershell
   cd backend
   npm test
   ```

4. **6-Scenario Security Simulation Suite** (against embedded or running local server):
   ```powershell
   # Self-contained embedded run (launches ML service + in-memory MongoDB + Express automatically):
   node tests\simulations\run_simulations.js --embedded

   # Or target already-running local servers (useful for populating the live Dashboard UI):
   node tests\simulations\run_simulations.js --base-url http://127.0.0.1:5000
   ```

---

## Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Feature Extraction Specification](docs/FEATURE_EXTRACTION.md)
- [ML Training & Evaluation](docs/ML_TRAINING_AND_EVALUATION.md)
- [Composite Risk Scoring Method](docs/RISK_SCORING.md)
- [Homely Hub Integration Guide](docs/HOMELY_HUB_INTEGRATION.md)
