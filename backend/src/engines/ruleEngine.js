const ActivityLog = require('../models/ActivityLog');
const RateLimitCounter = require('../models/RateLimitCounter');
const UserSecurityState = require('../models/UserSecurityState');

const SUSPICIOUS_PATTERNS = [
  {
    name: 'sql_injection',
    regex: /(\b(union\s+select|select\s+.*\s+from|drop\s+table|insert\s+into|delete\s+from)\b|--\s*$|'\s*or\s*'?\d+'?\s*=\s*'?\d+)/i,
  },
  {
    name: 'xss_payload',
    regex: /(<\s*script\b|javascript:|onerror\s*=|onload\s*=)/i,
  },
  {
    name: 'path_traversal',
    regex: /(\.\.[/\\]{1,2})/,
  },
];

function containsNoSqlOperator(obj, depth = 0) {
  if (depth > 5 || obj === null || obj === undefined || typeof obj !== 'object') {
    return false;
  }
  for (const [key, val] of Object.entries(obj)) {
    if (key.startsWith('$') || key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return true;
    }
    if (containsNoSqlOperator(val, depth + 1)) {
      return true;
    }
  }
  return false;
}

function scanStringsForAttack(value, depth = 0) {
  if (depth > 5 || value === null || value === undefined) return null;
  if (typeof value === 'string') {
    for (const pattern of SUSPICIOUS_PATTERNS) {
      if (pattern.regex.test(value)) {
        return pattern.name;
      }
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const match = scanStringsForAttack(item, depth + 1);
      if (match) return match;
    }
    return null;
  }
  if (typeof value === 'object') {
    for (const val of Object.values(value)) {
      const match = scanStringsForAttack(val, depth + 1);
      if (match) return match;
    }
  }
  return null;
}

/**
 * Concurrency-safe atomic rate-limit counter increment backed by MongoDB.
 */
async function incrementAtomicRateCounter(subjectKey, windowSeconds) {
  const windowMs = Math.max(1000, Number(windowSeconds) * 1000);
  const nowMs = Date.now();
  const bucket = Math.floor(nowMs / windowMs);
  const key = `rl:${subjectKey}:${bucket}`;
  const windowStart = new Date(bucket * windowMs);
  const expiresAt = new Date((bucket + 2) * windowMs);

  try {
    const doc = await RateLimitCounter.findOneAndUpdate(
      { key },
      {
        $inc: { count: 1 },
        $setOnInsert: { windowStart, expiresAt },
      },
      { upsert: true, new: true }
    ).lean();
    return Number(doc?.count || 1);
  } catch (err) {
    // Handle rare concurrent upsert E11000 duplicate key race by retrying the atomic $inc
    if (err && err.code === 11000) {
      const doc = await RateLimitCounter.findOneAndUpdate(
        { key },
        { $inc: { count: 1 } },
        { new: true }
      ).lean();
      return Number(doc?.count || 1);
    }
    throw err;
  }
}

/**
 * Evaluate deterministic conventional security rules independently of ML.
 * Throws on database/infrastructure failure so middleware can fail closed (HTTP 503).
 */
async function evaluateRules({ req, userId, ipAddress, isSensitive, config }) {
  const violations = [];
  const now = new Date();

  // 1. Request payload & parameter validation
  if (containsNoSqlOperator(req.body) || containsNoSqlOperator(req.query)) {
    violations.push({
      code: 'NOSQL_INJECTION_ATTEMPT',
      severity: 'critical',
      httpStatus: 400,
      message: 'Blocked suspicious NoSQL operator or prototype key in request',
    });
  }

  const attackMatch =
    scanStringsForAttack(req.query) ||
    scanStringsForAttack(req.params) ||
    scanStringsForAttack(req.body);
  if (attackMatch) {
    violations.push({
      code: `INVALID_REQUEST_${attackMatch.toUpperCase()}`,
      severity: 'critical',
      httpStatus: 400,
      message: `Blocked malformed request matching ${attackMatch} signature`,
    });
  }

  // 2. Active user restriction check
  if (userId && userId !== 'anonymous') {
    const userState = await UserSecurityState.findOne({ userId }).lean();
    if (userState && userState.restrictedUntil && new Date(userState.restrictedUntil) > now) {
      const shouldBlock = config.highRiskPolicy === 'block_all' || isSensitive;
      if (shouldBlock) {
        violations.push({
          code: 'ACTIVE_USER_RESTRICTION',
          severity: 'critical',
          httpStatus: 403,
          message: `Access temporarily restricted until ${new Date(userState.restrictedUntil).toISOString()} (${userState.restrictionReason || 'High risk activity'})`,
        });
      }
    }
  }

  const subjectKey = userId && userId !== 'anonymous' ? `user:${userId}` : `ip:${ipAddress}`;
  const subjectFilter = userId && userId !== 'anonymous' ? { userId } : { ipAddress };

  // 3. Concurrency-safe atomic rate limiting check
  const currentBucketCount = await incrementAtomicRateCounter(
    subjectKey,
    config.rateLimitWindowSeconds
  );

  if (currentBucketCount > config.rateLimitMaxRequests) {
    violations.push({
      code: 'RATE_LIMIT_EXCEEDED',
      severity: 'critical',
      httpStatus: 429,
      message: `Rate limit exceeded: ${currentBucketCount} requests in ${config.rateLimitWindowSeconds}s bucket (limit ${config.rateLimitMaxRequests})`,
    });
  } else if (currentBucketCount >= Math.floor(config.rateLimitMaxRequests * 0.85)) {
    violations.push({
      code: 'RATE_LIMIT_APPROACHING',
      severity: 'medium',
      httpStatus: 200,
      message: `Approaching rate limit: ${currentBucketCount}/${config.rateLimitMaxRequests} requests in ${config.rateLimitWindowSeconds}s bucket`,
    });
  }

  // 4. Repeated failed request detection
  const failWindowStart = new Date(now.getTime() - config.failedRequestWindowSeconds * 1000);
  const recentFailedCount = await ActivityLog.countDocuments({
    ...subjectFilter,
    timestamp: { $gte: failWindowStart },
    statusCode: { $gte: 400 },
  });

  if (recentFailedCount >= config.failedRequestThreshold) {
    violations.push({
      code: 'REPEATED_FAILED_REQUESTS',
      severity: 'critical',
      httpStatus: 429,
      message: `Repeated failed requests detected: ${recentFailedCount} failures in ${config.failedRequestWindowSeconds}s (threshold ${config.failedRequestThreshold})`,
    });
  } else if (recentFailedCount >= Math.max(2, config.failedRequestThreshold - 1)) {
    violations.push({
      code: 'ELEVATED_FAILED_REQUESTS',
      severity: 'medium',
      httpStatus: 200,
      message: `Elevated failed request count: ${recentFailedCount} in ${config.failedRequestWindowSeconds}s`,
    });
  }

  const criticalViolation = violations.find((v) => v.severity === 'critical') || null;
  const maxRulePoints = config.riskWeights?.ruleViolationMax ?? 45;

  let ruleScore = 0;
  if (criticalViolation) {
    ruleScore = maxRulePoints;
  } else if (violations.length > 0) {
    ruleScore = Math.min(maxRulePoints, violations.length * Math.round(maxRulePoints * 0.55));
  }

  return {
    violations,
    criticalViolation,
    ruleScore,
    recentCount: currentBucketCount,
    recentFailedCount,
  };
}

module.exports = {
  evaluateRules,
  containsNoSqlOperator,
  scanStringsForAttack,
  incrementAtomicRateCounter,
};
