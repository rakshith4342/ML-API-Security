const featureSpec = require('../config/featureSpec');

const FEATURE_NAMES = featureSpec.feature_names;
const DEFAULT_WINDOW_SECONDS = Number(featureSpec.window_seconds || 300);
const DEFAULT_SENSITIVE_PATTERNS = featureSpec.sensitive_endpoint_patterns;

function round6(val) {
  return Math.round(val * 1e6) / 1e6;
}

function parseTimestamp(value) {
  if (typeof value === 'number') {
    return value > 1e12 ? value / 1000.0 : value;
  }
  if (value instanceof Date) {
    return value.getTime() / 1000.0;
  }
  if (typeof value === 'string') {
    const ms = Date.parse(value);
    if (!Number.isNaN(ms)) return ms / 1000.0;
  }
  throw new Error(`Unsupported timestamp format: ${String(value)}`);
}

function isSensitiveEndpoint(endpoint, sensitivePatterns = DEFAULT_SENSITIVE_PATTERNS) {
  const normalized = (endpoint || '/').split('?')[0].replace(/\/+$/, '') || '/';
  for (const pattern of sensitivePatterns) {
    const pat = pattern.replace(/\/+$/, '');
    if (normalized === pat || normalized.startsWith(`${pat}/`)) {
      return true;
    }
  }
  return false;
}

/**
 * Normalize an incoming Express request path into a canonical route pattern
 * and extract a resourceId if present.
 */
function normalizeEndpointAndResourceId(req) {
  const cleanPath = (req.originalUrl || req.path || '/').split('?')[0];

  // Prefer Express matched route template when available
  if (req.route && req.route.path) {
    const routePath = typeof req.route.path === 'string' ? req.route.path : '';
    const fullTemplate = `${req.baseUrl || ''}${routePath}`.replace(/\/+$/, '') || '/';
    const resourceId =
      req.params?.id || req.params?.propertyId || req.params?.bookingId || req.params?.userId || null;
    return { endpoint: fullTemplate, resourceId: resourceId ? String(resourceId) : null };
  }

  // Pre-route normalization for Mongo ObjectIds, UUIDs, or demo IDs (prop_*, book_*)
  const segments = cleanPath.split('/').filter(Boolean);
  let extractedId = null;
  const normalizedSegments = segments.map((seg) => {
    if (
      /^[a-f\d]{24}$/i.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
      /^(prop|book|user)_[a-zA-Z0-9_-]+$/i.test(seg) ||
      /^\d+$/.test(seg)
    ) {
      extractedId = seg;
      return ':id';
    }
    return seg;
  });

  const normalized = `/${normalizedSegments.join('/')}` || '/';
  return { endpoint: normalized, resourceId: extractedId };
}

/**
 * Extract the exact 11 behavioural features for a single user over a rolling window.
 * Must stay 100% consistent with ml-service/app/feature_extractor.py.
 */
function extractUserFeatures(
  logs,
  windowSeconds = DEFAULT_WINDOW_SECONDS,
  referenceTime = null,
  sensitivePatterns = DEFAULT_SENSITIVE_PATTERNS
) {
  const allLogs = Array.isArray(logs) ? logs : Array.from(logs || []);

  let refSec = referenceTime;
  if (refSec === null || refSec === undefined) {
    if (allLogs.length > 0) {
      refSec = Math.max(...allLogs.map((item) => parseTimestamp(item.timestamp)));
    } else {
      refSec = Date.now() / 1000.0;
    }
  } else if (refSec instanceof Date) {
    refSec = refSec.getTime() / 1000.0;
  } else if (refSec > 1e12) {
    refSec = refSec / 1000.0;
  }

  const windowStart = refSec - Number(windowSeconds);
  const filtered = [];
  for (const item of allLogs) {
    const ts = parseTimestamp(item.timestamp);
    if (ts >= windowStart && ts <= refSec) {
      filtered.push({ ...item, _ts: ts });
    }
  }

  filtered.sort((a, b) => a._ts - b._ts);

  const totalRequests = filtered.length;
  const windowMinutes = Math.max(Number(windowSeconds) / 60.0, 1e-6);

  if (totalRequests === 0) {
    const empty = {};
    for (const name of FEATURE_NAMES) {
      empty[name] = 0.0;
    }
    empty.avg_time_between_requests = Number(windowSeconds);
    return empty;
  }

  const requestFrequency = totalRequests / windowMinutes;

  let avgTimeBetween = Number(windowSeconds);
  if (totalRequests >= 2) {
    let diffSum = 0;
    for (let i = 1; i < totalRequests; i += 1) {
      diffSum += Math.max(0.0, filtered[i]._ts - filtered[i - 1]._ts);
    }
    avgTimeBetween = diffSum / (totalRequests - 1);
  }

  const endpoints = new Set();
  const resourceIds = new Set();
  let failedCount = 0;
  let sensitiveCount = 0;
  let getCount = 0;
  let postCount = 0;
  let totalResponseTime = 0.0;
  const targetCounter = new Map();

  for (const item of filtered) {
    const endpoint = String(item.endpoint || '/').split('?')[0];
    const method = String(item.method || 'GET').toUpperCase();
    const statusCode = Number(item.statusCode ?? 200);
    const respTime = Number(item.responseTimeMs ?? 0.0);
    const resourceId = item.resourceId;

    endpoints.add(endpoint);
    let targetKey;
    if (resourceId !== null && resourceId !== undefined && String(resourceId).trim() !== '') {
      const rid = String(resourceId).trim();
      resourceIds.add(rid);
      targetKey = `${endpoint}:${rid}`;
    } else {
      targetKey = `${endpoint}:__none__`;
    }
    targetCounter.set(targetKey, (targetCounter.get(targetKey) || 0) + 1);

    if (statusCode >= 400) {
      failedCount += 1;
    }

    const explicitSensitive = item.isSensitive;
    if (
      explicitSensitive === true ||
      ((explicitSensitive === null || explicitSensitive === undefined) &&
        isSensitiveEndpoint(endpoint, sensitivePatterns))
    ) {
      sensitiveCount += 1;
    }

    if (method === 'GET') {
      getCount += 1;
    } else if (method === 'POST') {
      postCount += 1;
    }

    totalResponseTime += respTime;
  }

  const failedRatio = failedCount / totalRequests;
  const sensitiveFrequency = sensitiveCount / windowMinutes;
  const getToPostRatio = getCount / (postCount + 1.0);
  const avgResponseTime = totalResponseTime / totalRequests;
  const repeatedResourceAccess =
    targetCounter.size > 0 ? Math.max(...targetCounter.values()) : 0.0;

  return {
    total_requests: totalRequests,
    request_frequency: round6(requestFrequency),
    avg_time_between_requests: round6(avgTimeBetween),
    unique_endpoints: endpoints.size,
    unique_resource_ids: resourceIds.size,
    failed_request_count: failedCount,
    failed_request_ratio: round6(failedRatio),
    sensitive_endpoint_frequency: round6(sensitiveFrequency),
    get_to_post_ratio: round6(getToPostRatio),
    avg_response_time: round6(avgResponseTime),
    repeated_resource_access: repeatedResourceAccess,
  };
}

module.exports = {
  FEATURE_NAMES,
  DEFAULT_WINDOW_SECONDS,
  parseTimestamp,
  isSensitiveEndpoint,
  normalizeEndpointAndResourceId,
  extractUserFeatures,
};
