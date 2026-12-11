const SecurityIncident = require('../models/SecurityIncident');
const { ML_STATUS } = require('./mlClient');

/**
 * Compute composite risk score (0-100), risk category (low/medium/high),
 * enforcement action (ALLOW/FLAG/RESTRICT/BLOCK), and transparent decision reasons.
 *
 * Separation of concerns:
 *   1. Anomaly detection (ML_STATUS.EVALUATED_ANOMALY) produces an ML alert even when
 *      composite risk is Low and action is ALLOW.
 *   2. Risk scoring combines rule violations, ML anomaly score, sensitive activity,
 *      and deduplicated historical enforcement episodes.
 *   3. Enforcement only blocks/restricts on critical rule violations or High composite risk.
 */
async function assessRisk({
  userId,
  endpoint,
  isSensitive,
  ruleResult,
  mlResult,
  features,
  config,
}) {
  const weights = config.riskWeights || {
    ruleViolationMax: 45,
    mlAnomalyMax: 30,
    sensitiveActivityMax: 15,
    historyMax: 10,
  };
  const thresholds = config.riskThresholds || {
    mediumMin: 40,
    highMin: 70,
  };

  const reasons = [];

  // 1. Conventional Rule Violations (0..ruleViolationMax)
  const ruleScore = Math.min(weights.ruleViolationMax, Number(ruleResult?.ruleScore || 0));
  for (const v of ruleResult?.violations || []) {
    reasons.push(`Rule [${v.code}]: ${v.message}`);
  }

  // 2. ML Anomaly Score (0..mlAnomalyMax)
  let mlScore = 0;
  if (mlResult?.evaluated && mlResult.anomalyScore !== null && mlResult.anomalyScore !== undefined) {
    mlScore = Math.round(mlResult.anomalyScore * weights.mlAnomalyMax);
    if (mlResult.isAnomaly) {
      const indicators = (mlResult.topDeviatingFeatures || [])
        .slice(0, 2)
        .map((f) => `${f.feature}=${f.value} (z=${f.z_score})`)
        .join(', ');
      reasons.push(
        `ML Isolation Forest flagged anomalous behaviour (anomalyScore=${mlResult.anomalyScore}, decisionScore=${mlResult.decisionScore}${indicators ? `; possible anomaly indicators (z-score deviations, non-causal): ${indicators}` : ''})`
      );
    } else if (mlResult.anomalyScore >= 0.4) {
      reasons.push(`Elevated ML anomaly score (${mlResult.anomalyScore}) within normal boundary`);
    }
  } else if (mlResult?.status === ML_STATUS.SERVICE_UNAVAILABLE) {
    reasons.push('ML service unavailable; evaluated using conventional rules and history');
  } else if (mlResult?.status === ML_STATUS.ML_DISABLED) {
    reasons.push('ML anomaly scoring disabled by policy; evaluated using conventional rules');
  }

  // 3. Sensitive Endpoint Activity (0..sensitiveActivityMax)
  let sensitiveScore = 0;
  if (isSensitive) {
    sensitiveScore += Math.round(weights.sensitiveActivityMax * 0.4);
    reasons.push(`Sensitive endpoint accessed (${endpoint})`);
  }
  const sensFreq = Number(features?.sensitive_endpoint_frequency || 0);
  if (sensFreq > 1.5) {
    const freqBonus = Math.min(
      weights.sensitiveActivityMax - sensitiveScore,
      Math.round((sensFreq - 1.0) * 2.2)
    );
    if (freqBonus > 0) {
      sensitiveScore += freqBonus;
      reasons.push(`High sensitive endpoint frequency (${sensFreq.toFixed(2)} req/min)`);
    }
  }
  sensitiveScore = Math.min(weights.sensitiveActivityMax, sensitiveScore);

  // 4. Historical Security Events (0..historyMax)
  // Count distinct grouped enforcement/flag episodes (excluding ML-only ALLOW alerts)
  // so duplicate bursts cannot artificially escalate risk into a block.
  let historyScore = 0;
  if (userId && userId !== 'anonymous') {
    const lookback = new Date(Date.now() - 30 * 60 * 1000);
    const distinctGroupKeys = await SecurityIncident.distinct('groupKey', {
      userId,
      lastSeenAt: { $gte: lookback },
      actionTaken: { $in: ['FLAG', 'RESTRICT', 'BLOCK'] },
    });
    if (distinctGroupKeys.length > 0) {
      historyScore = Math.min(weights.historyMax, distinctGroupKeys.length * 3);
      reasons.push(
        `Recent security history: ${distinctGroupKeys.length} distinct incident group(s) in last 30m`
      );
    }
  }

  const totalScore = Math.min(
    100,
    Math.max(0, Math.round(ruleScore + mlScore + sensitiveScore + historyScore))
  );

  let category = 'low';
  if (totalScore >= thresholds.highMin) {
    category = 'high';
  } else if (totalScore >= thresholds.mediumMin) {
    category = 'medium';
  }

  // Determine enforcement action independently from anomaly alert generation
  let action = 'ALLOW';
  if (ruleResult?.criticalViolation) {
    action = 'BLOCK';
  } else if (category === 'high') {
    action = config.highRiskPolicy === 'block_all' ? 'BLOCK' : 'RESTRICT';
  } else if (category === 'medium') {
    action = 'FLAG';
  }

  if (reasons.length === 0) {
    reasons.push('Normal user activity within configured thresholds');
  }

  return {
    score: totalScore,
    category,
    action,
    breakdown: {
      ruleScore,
      mlScore,
      sensitiveScore,
      historyScore,
    },
    reasons,
  };
}

module.exports = {
  assessRisk,
};
