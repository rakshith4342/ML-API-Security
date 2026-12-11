const { z } = require('zod');
const SecurityConfig = require('../models/SecurityConfig');
const env = require('../config/env');
const featureSpec = require('../config/featureSpec');

let cachedConfig = null;
let cacheExpiresAt = 0;
const CACHE_TTL_MS = 3000;

const configPatchSchema = z
  .object({
    rateLimitWindowSeconds: z.number().int().min(5).max(3600).optional(),
    rateLimitMaxRequests: z.number().int().min(1).max(10000).optional(),
    failedRequestWindowSeconds: z.number().int().min(10).max(3600).optional(),
    failedRequestThreshold: z.number().int().min(1).max(1000).optional(),
    featureWindowSeconds: z.number().int().min(30).max(3600).optional(),
    minRequestsForMl: z.number().int().min(1).max(100).optional(),
    sensitiveEndpoints: z
      .array(
        z
          .string()
          .trim()
          .regex(/^\/[^\s]*$/, 'Sensitive endpoint patterns must start with / and contain no whitespace')
      )
      .min(1, 'At least one sensitive endpoint pattern is required')
      .optional(),
    riskWeights: z
      .object({
        ruleViolationMax: z.number().min(0).max(100),
        mlAnomalyMax: z.number().min(0).max(100),
        sensitiveActivityMax: z.number().min(0).max(100),
        historyMax: z.number().min(0).max(100),
      })
      .refine(
        (w) =>
          w.ruleViolationMax + w.mlAnomalyMax + w.sensitiveActivityMax + w.historyMax > 0 &&
          w.ruleViolationMax + w.mlAnomalyMax + w.sensitiveActivityMax + w.historyMax <= 200,
        { message: 'Risk weights total must be between 1 and 200' }
      )
      .optional(),
    riskThresholds: z
      .object({
        mediumMin: z.number().int().min(1).max(98),
        highMin: z.number().int().min(2).max(99),
      })
      .refine((d) => d.highMin > d.mediumMin, {
        message: 'highMin must be greater than mediumMin',
      })
      .optional(),
    highRiskPolicy: z
      .enum(['restrict_sensitive', 'require_verification', 'block_all'])
      .optional(),
    temporaryRestrictionMinutes: z.number().int().min(1).max(1440).optional(),
    mlEnabled: z.boolean().optional(),
  })
  .strict();

function getDefaultConfigObject() {
  return {
    configKey: 'default',
    rateLimitWindowSeconds: env.rateLimitWindowSeconds,
    rateLimitMaxRequests: env.rateLimitMaxRequests,
    failedRequestWindowSeconds: env.failedRequestWindowSeconds,
    failedRequestThreshold: env.failedRequestThreshold,
    featureWindowSeconds: env.featureWindowSeconds,
    minRequestsForMl: env.minRequestsForMl,
    sensitiveEndpoints: [...featureSpec.sensitive_endpoint_patterns],
    riskWeights: {
      ruleViolationMax: 45,
      mlAnomalyMax: 30,
      sensitiveActivityMax: 15,
      historyMax: 10,
    },
    riskThresholds: {
      mediumMin: 40,
      highMin: 70,
    },
    highRiskPolicy: 'restrict_sensitive',
    temporaryRestrictionMinutes: 10,
    mlEnabled: true,
  };
}

async function getSecurityConfig(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedConfig && now < cacheExpiresAt) {
    return cachedConfig;
  }

  let doc = await SecurityConfig.findOne({ configKey: 'default' }).lean();
  if (!doc) {
    doc = await SecurityConfig.create(getDefaultConfigObject());
    doc = doc.toObject();
  }
  cachedConfig = doc;
  cacheExpiresAt = now + CACHE_TTL_MS;
  return cachedConfig;
}

async function updateSecurityConfig(patch) {
  const parsed = configPatchSchema.safeParse(patch);
  if (!parsed.success) {
    const err = new Error('Invalid security configuration');
    err.statusCode = 400;
    err.details = parsed.error.issues;
    throw err;
  }

  const clean = { ...parsed.data };
  if (clean.sensitiveEndpoints) {
    clean.sensitiveEndpoints = Array.from(new Set(clean.sensitiveEndpoints));
  }

  const updateData = { updatedAt: new Date(), ...clean };

  const updated = await SecurityConfig.findOneAndUpdate(
    { configKey: 'default' },
    { $set: updateData, $setOnInsert: { configKey: 'default' } },
    { new: true, upsert: true, runValidators: true }
  ).lean();

  cachedConfig = updated;
  cacheExpiresAt = Date.now() + CACHE_TTL_MS;
  return updated;
}

function invalidateConfigCache() {
  cachedConfig = null;
  cacheExpiresAt = 0;
}

module.exports = {
  configPatchSchema,
  getDefaultConfigObject,
  getSecurityConfig,
  updateSecurityConfig,
  invalidateConfigCache,
};
