const mongoose = require('mongoose');
const env = require('../config/env');
const ActivityLog = require('../models/ActivityLog');
const SecurityIncident = require('../models/SecurityIncident');
const UserSecurityState = require('../models/UserSecurityState');
const { getSecurityConfig } = require('../engines/configService');
const {
  isSensitiveEndpoint,
  normalizeEndpointAndResourceId,
  extractUserFeatures,
} = require('../engines/featureExtractor');
const { evaluateRules } = require('../engines/ruleEngine');
const { ML_STATUS, makeSkippedResult, predictUserAnomaly } = require('../engines/mlClient');
const { assessRisk } = require('../engines/riskEngine');
const { extractClientIp, sanitizePath } = require('../utils/sanitizer');

// Tracks pending async log writes per subject so rapid sequential requests
// observe up-to-date MongoDB activity logs without race conditions.
const pendingWrites = new Map();

function enqueueWrite(subjectKey, promise) {
  const prev = pendingWrites.get(subjectKey) || Promise.resolve();
  const next = prev
    .catch(() => { })
    .then(() => promise)
    .finally(() => {
      if (pendingWrites.get(subjectKey) === next) {
        pendingWrites.delete(subjectKey);
      }
    });
  pendingWrites.set(subjectKey, next);
  return next;
}

async function flushPendingWrites(subjectKey) {
  const p = pendingWrites.get(subjectKey);
  if (p) {
    await p.catch(() => { });
  }
}

async function flushAllPendingWrites() {
  while (pendingWrites.size > 0) {
    await Promise.allSettled([...pendingWrites.values()]);
  }
}

function classifyAlertType(riskAction, mlIsAnomaly) {
  if (riskAction === 'BLOCK') return 'RULE_BLOCK';
  if (riskAction === 'RESTRICT') return 'POLICY_RESTRICT';
  if (riskAction === 'FLAG') return 'POLICY_FLAG';
  if (mlIsAnomaly === true) return 'ML_ANOMALY_ALERT';
  return null;
}

async function upsertGroupedAlert({
  userId,
  userEmail,
  endpoint,
  method,
  ipAddress,
  sessionId,
  now,
  risk,
  ruleCodes,
  mlResult,
  features,
  alertType,
}) {
  const groupWindowMs = Math.max(10, env.alertGroupingWindowSeconds) * 1000;
  const windowCutoff = new Date(now.getTime() - groupWindowMs);
  const groupKey = `${userId}:${alertType}:${endpoint}`;

  const existing = await SecurityIncident.findOne({
    groupKey,
    status: { $ne: 'resolved' },
    lastSeenAt: { $gte: windowCutoff },
  });

  if (existing) {
    const mergedReasons = Array.from(new Set([...(existing.reasons || []), ...(risk.reasons || [])])).slice(0, 8);
    const mergedRules = Array.from(new Set([...(existing.ruleTriggers || []), ...ruleCodes]));
    await SecurityIncident.updateOne(
      { _id: existing._id },
      {
        $inc: { occurrenceCount: 1 },
        $set: {
          lastSeenAt: now,
          riskScore: Math.max(existing.riskScore, risk.score),
          riskCategory:
            risk.score >= existing.riskScore ? risk.category : existing.riskCategory,
          mlAnomalyDetected: existing.mlAnomalyDetected || Boolean(mlResult?.isAnomaly),
          mlEvaluationStatus: mlResult?.status || existing.mlEvaluationStatus,
          mlAnomalyScore:
            mlResult?.evaluated && mlResult.anomalyScore !== null
              ? Math.max(Number(existing.mlAnomalyScore ?? 0), Number(mlResult.anomalyScore))
              : existing.mlAnomalyScore,
          reasons: mergedReasons,
          ruleTriggers: mergedRules,
          featuresSnapshot: features || existing.featuresSnapshot,
        },
        $addToSet: { endpoints: endpoint },
      }
    );
    return;
  }

  await SecurityIncident.create({
    userId,
    userEmail,
    endpoint,
    endpoints: [endpoint],
    method,
    ipAddress,
    sessionId,
    timestamp: now,
    firstSeenAt: now,
    lastSeenAt: now,
    occurrenceCount: 1,
    groupKey,
    alertType,
    riskScore: risk.score,
    riskCategory: risk.category,
    actionTaken: risk.action,
    ruleTriggers: ruleCodes,
    mlAnomalyDetected: Boolean(mlResult?.isAnomaly),
    mlEvaluationStatus: mlResult?.status || ML_STATUS.NOT_EVALUATED,
    mlAnomalyScore: mlResult?.evaluated ? Number(mlResult.anomalyScore) : null,
    reasons: risk.reasons,
    featuresSnapshot: features || null,
  });
}

async function recordOutcome({
  userId,
  userEmail,
  userRole,
  endpoint,
  rawPath,
  resourceId,
  method,
  statusCode,
  responseTimeMs,
  ipAddress,
  sessionId,
  isSensitive,
  ruleResult,
  mlResult,
  risk,
  features,
}) {
  const now = new Date();
  const ruleCodes = (ruleResult?.violations || []).map((v) => v.code);
  const mlEvaluated = Boolean(mlResult?.evaluated);

  await ActivityLog.create({
    userId,
    userEmail,
    endpoint,
    rawPath,
    resourceId,
    method,
    timestamp: now,
    statusCode,
    responseTimeMs,
    ipAddress,
    sessionId,
    isSensitive,
    ruleViolations: ruleCodes,
    mlPrediction: {
      evaluated: mlEvaluated,
      isAnomaly: mlEvaluated ? Boolean(mlResult.isAnomaly) : null,
      anomalyScore: mlEvaluated ? Number(mlResult.anomalyScore) : null,
      decisionScore: mlEvaluated ? Number(mlResult.decisionScore) : null,
      status: mlResult?.status || ML_STATUS.NOT_EVALUATED,
      possibleIndicators: mlEvaluated ? mlResult.topDeviatingFeatures || [] : [],
    },
    riskAssessment: {
      score: risk.score,
      category: risk.category,
      action: risk.action,
      reasons: risk.reasons,
    },
  });

  // Record alert for enforcement actions OR any ML-detected anomaly (even when ALLOWED)
  const alertType = classifyAlertType(risk.action, mlResult?.isAnomaly);
  if (alertType) {
    await upsertGroupedAlert({
      userId,
      userEmail,
      endpoint,
      method,
      ipAddress,
      sessionId,
      now,
      risk,
      ruleCodes,
      mlResult,
      features,
      alertType,
    });
  }

  if (userId && userId !== 'anonymous') {
    const isAllowedNormal = risk.action === 'ALLOW' && mlResult?.isAnomaly !== true;
    const isAllowedAnomaly = risk.action === 'ALLOW' && mlResult?.isAnomaly === true;

    const setFields = {
      userEmail,
      role: userRole || 'user',
      latestRiskScore: risk.score,
      latestRiskCategory: risk.category,
      latestMlStatus: mlResult?.status || ML_STATUS.NOT_EVALUATED,
      lastSeenAt: now,
    };

    if (features) {
      setFields.latestFeatures = features;
    }

    if (mlEvaluated) {
      setFields.latestAnomalyScore = Number(mlResult.anomalyScore);
      setFields.latestIsAnomaly = Boolean(mlResult.isAnomaly);
      setFields.latestPredictionFeatures = features || null;
      setFields.latestPredictionAt = now;
    }

    const updateOps = {
      $set: setFields,
      $inc: {
        totalRequests: 1,
        allowedNormalCount: isAllowedNormal ? 1 : 0,
        allowedAnomalyCount: isAllowedAnomaly ? 1 : 0,
        flaggedCount: risk.action === 'FLAG' ? 1 : 0,
        blockedCount: risk.action === 'BLOCK' || risk.action === 'RESTRICT' ? 1 : 0,
        anomalyCount: mlResult?.isAnomaly === true ? 1 : 0,
      },
    };

    await UserSecurityState.findOneAndUpdate({ userId }, updateOps, {
      upsert: true,
      new: true,
    });
  }
}

/**
 * Modular Express security middleware for monitoring, rule enforcement,
 * per-user behavioural ML anomaly detection, and composite risk assessment.
 *
 * Fails closed (HTTP 503) when critical security checks or database queries fail,
 * while degrading gracefully when the ML service alone is unreachable.
 */
function createSecurityMiddleware(options = {}) {
  const skipPaths = options.skipPaths || [];

  return async function securityMiddleware(req, res, next) {
    const startNs = process.hrtime.bigint();
    const rawPath = sanitizePath(req.originalUrl || req.url);

    if (skipPaths.some((p) => rawPath.startsWith(p))) {
      return next();
    }

    // Fail closed if MongoDB connection is unavailable for critical security checks
    if (mongoose.connection.readyState !== 1) {
      return res.status(503).json({
        error: 'Security service unavailable',
        detail: 'Critical security checks could not be completed (database unavailable)',
      });
    }

    const userId = req.user?.userId || 'anonymous';
    const userEmail = req.user?.email || null;
    const userRole = req.user?.role || 'anonymous';
    const ipAddress = extractClientIp(req);
    const sessionId = req.sessionId || `anon_${ipAddress}`;
    const subjectKey = userId !== 'anonymous' ? `user:${userId}` : `ip:${ipAddress}`;

    try {
      await flushPendingWrites(subjectKey);

      const config = await getSecurityConfig();
      const { endpoint, resourceId } = normalizeEndpointAndResourceId(req);
      const isSensitive = isSensitiveEndpoint(endpoint, config.sensitiveEndpoints);

      // 1. Conventional Rule-Based Security Engine (runs independently of ML)
      const ruleResult = await evaluateRules({
        req,
        userId,
        ipAddress,
        isSensitive,
        config,
      });

      // 2. Per-User Rolling-Window Feature Extraction + ML Evaluation
      let features = null;
      let mlResult = config.mlEnabled
        ? makeSkippedResult(ML_STATUS.NOT_EVALUATED)
        : makeSkippedResult(ML_STATUS.ML_DISABLED);

      if (!ruleResult.criticalViolation && userId !== 'anonymous') {
        const windowStart = new Date(Date.now() - config.featureWindowSeconds * 1000);
        const userLogs = await ActivityLog.find({
          userId,
          timestamp: { $gte: windowStart },
        })
          .sort({ timestamp: 1 })
          .lean();

        const projectedLogs = [
          ...userLogs,
          {
            timestamp: new Date(),
            endpoint,
            method: req.method,
            statusCode: 200,
            responseTimeMs: 50,
            resourceId,
            isSensitive,
          },
        ];

        features = extractUserFeatures(
          projectedLogs,
          config.featureWindowSeconds,
          Date.now() / 1000.0,
          config.sensitiveEndpoints
        );

        if (!config.mlEnabled) {
          mlResult = makeSkippedResult(ML_STATUS.ML_DISABLED);
        } else if (features.total_requests >= config.minRequestsForMl) {
          mlResult = await predictUserAnomaly(userId, features);
        } else {
          mlResult = makeSkippedResult(ML_STATUS.NOT_EVALUATED);
        }
      }

      // 3. Risk Assessment Engine (0-100)
      const risk = await assessRisk({
        userId,
        endpoint,
        isSensitive,
        ruleResult,
        mlResult,
        features,
        config,
      });

      req.securityContext = {
        userId,
        endpoint,
        resourceId,
        isSensitive,
        features,
        mlResult,
        risk,
      };

      res.setHeader('X-Security-Action', risk.action);
      res.setHeader('X-Risk-Score', String(risk.score));
      res.setHeader('X-Risk-Category', risk.category);
      res.setHeader('X-ML-Status', String(mlResult.status).replace(/[—–]/g, '-'));//res.setHeader('X-ML-Status', mlResult.status);

      // 4. Enforce Critical Rule Blocks or High-Risk Policy Actions
      if (risk.action === 'BLOCK') {
        const statusCode = ruleResult.criticalViolation?.httpStatus || 403;
        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;

        await enqueueWrite(
          subjectKey,
          recordOutcome({
            userId,
            userEmail,
            userRole,
            endpoint,
            rawPath,
            resourceId,
            method: req.method,
            statusCode,
            responseTimeMs: Math.round(elapsedMs * 100) / 100,
            ipAddress,
            sessionId,
            isSensitive,
            ruleResult,
            mlResult,
            risk,
            features,
          })
        );

        return res.status(statusCode).json({
          error: 'Request blocked by API Security Engine',
          action: risk.action,
          riskScore: risk.score,
          riskCategory: risk.category,
          mlStatus: mlResult.status,
          reasons: risk.reasons,
        });
      }

      if (risk.action === 'RESTRICT') {
        const restrictUntil = new Date(
          Date.now() + (config.temporaryRestrictionMinutes || 10) * 60 * 1000
        );
        if (userId !== 'anonymous') {
          await UserSecurityState.findOneAndUpdate(
            { userId },
            {
              $set: {
                restrictedUntil: restrictUntil,
                restrictionReason: risk.reasons[0] || 'High risk score',
                requiresVerification: config.highRiskPolicy === 'require_verification',
              },
            },
            { upsert: true }
          );
        }

        const blockCurrent =
          isSensitive || config.highRiskPolicy === 'require_verification';

        if (blockCurrent) {
          const statusCode = 403;
          const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;

          await enqueueWrite(
            subjectKey,
            recordOutcome({
              userId,
              userEmail,
              userRole,
              endpoint,
              rawPath,
              resourceId,
              method: req.method,
              statusCode,
              responseTimeMs: Math.round(elapsedMs * 100) / 100,
              ipAddress,
              sessionId,
              isSensitive,
              ruleResult,
              mlResult,
              risk,
              features,
            })
          );

          return res.status(statusCode).json({
            error: 'Additional verification required / sensitive operations temporarily restricted',
            action: risk.action,
            riskScore: risk.score,
            riskCategory: risk.category,
            mlStatus: mlResult.status,
            restrictedUntil: restrictUntil.toISOString(),
            reasons: risk.reasons,
          });
        }
      }

      // 5. Allow request (ALLOW or FLAG) and record actual response status & timing on finish
      res.on('finish', () => {
        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        const finalNorm = normalizeEndpointAndResourceId(req);
        enqueueWrite(
          subjectKey,
          recordOutcome({
            userId,
            userEmail,
            userRole,
            endpoint: finalNorm.endpoint || endpoint,
            rawPath,
            resourceId: finalNorm.resourceId || resourceId,
            method: req.method,
            statusCode: res.statusCode,
            responseTimeMs: Math.round(elapsedMs * 100) / 100,
            ipAddress,
            sessionId,
            isSensitive,
            ruleResult,
            mlResult,
            risk,
            features,
          })
        );
      });

      return next();
    } catch (err) {
      // Fail-closed: never allow unverified traffic past a broken security pipeline
      console.error('[SecurityMiddleware] Critical failure:', err.message || err);
      return res.status(503).json({
        error: 'Security service unavailable',
        detail: 'Critical security checks could not be completed',
      });
    }
  };
}

module.exports = {
  createSecurityMiddleware,
  flushPendingWrites,
  flushAllPendingWrites,
};
