const env = require('../config/env');

const ML_STATUS = {
  EVALUATED_NORMAL: 'Evaluated — Normal',
  EVALUATED_ANOMALY: 'Evaluated — Anomaly',
  NOT_EVALUATED: 'Not Evaluated',
  SERVICE_UNAVAILABLE: 'Service Unavailable',
  ML_DISABLED: 'ML Disabled',
};

function makeSkippedResult(status = ML_STATUS.NOT_EVALUATED, error = null) {
  return {
    evaluated: false,
    isAnomaly: null,
    rawPrediction: null,
    anomalyScore: null,
    decisionScore: null,
    topDeviatingFeatures: [],
    status,
    ...(error ? { error } : {}),
  };
}

async function predictUserAnomaly(userId, features) {
  try {
    const response = await fetch(`${env.mlServiceUrl}/predict`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ user_id: userId, features }),
      signal: AbortSignal.timeout(env.mlServiceTimeoutMs),
    });

    if (!response.ok) {
      return makeSkippedResult(
        ML_STATUS.SERVICE_UNAVAILABLE,
        `ML service returned HTTP ${response.status}`
      );
    }

    const data = await response.json();
    const isAnomaly = Boolean(data.is_anomaly);
    return {
      evaluated: true,
      isAnomaly,
      rawPrediction: Number(data.raw_prediction ?? 1),
      anomalyScore: Number(data.anomaly_score),
      decisionScore: Number(data.decision_score),
      modelVersion: data.model_version || '1.1.0',
      topDeviatingFeatures: data.top_deviating_features || [],
      status: isAnomaly ? ML_STATUS.EVALUATED_ANOMALY : ML_STATUS.EVALUATED_NORMAL,
    };
  } catch (err) {
    return makeSkippedResult(
      ML_STATUS.SERVICE_UNAVAILABLE,
      err.message || 'ML service unreachable'
    );
  }
}

async function getMlHealth() {
  try {
    const response = await fetch(`${env.mlServiceUrl}/health`, {
      signal: AbortSignal.timeout(env.mlServiceTimeoutMs),
    });
    if (!response.ok) {
      return { status: 'unavailable', model_loaded: false, httpStatus: response.status };
    }
    return await response.json();
  } catch (err) {
    return { status: 'unavailable', model_loaded: false, error: err.message };
  }
}

async function getMlModelInfo() {
  try {
    const response = await fetch(`${env.mlServiceUrl}/model/info`, {
      signal: AbortSignal.timeout(env.mlServiceTimeoutMs),
    });
    if (!response.ok) {
      return null;
    }
    return await response.json();
  } catch {
    return null;
  }
}

module.exports = {
  ML_STATUS,
  makeSkippedResult,
  predictUserAnomaly,
  getMlHealth,
  getMlModelInfo,
};
