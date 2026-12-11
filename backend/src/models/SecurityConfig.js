const mongoose = require('mongoose');
const env = require('../config/env');
const featureSpec = require('../config/featureSpec');

const SecurityConfigSchema = new mongoose.Schema(
  {
    configKey: { type: String, unique: true, default: 'default' },
    rateLimitWindowSeconds: { type: Number, default: env.rateLimitWindowSeconds, min: 5 },
    rateLimitMaxRequests: { type: Number, default: env.rateLimitMaxRequests, min: 1 },
    failedRequestWindowSeconds: { type: Number, default: env.failedRequestWindowSeconds, min: 10 },
    failedRequestThreshold: { type: Number, default: env.failedRequestThreshold, min: 1 },
    featureWindowSeconds: { type: Number, default: env.featureWindowSeconds, min: 30 },
    minRequestsForMl: { type: Number, default: env.minRequestsForMl, min: 1 },
    sensitiveEndpoints: {
      type: [String],
      default: featureSpec.sensitive_endpoint_patterns,
    },
    riskWeights: {
      ruleViolationMax: { type: Number, default: 45, min: 0, max: 100 },
      mlAnomalyMax: { type: Number, default: 30, min: 0, max: 100 },
      sensitiveActivityMax: { type: Number, default: 15, min: 0, max: 100 },
      historyMax: { type: Number, default: 10, min: 0, max: 100 },
    },
    riskThresholds: {
      mediumMin: { type: Number, default: 40, min: 1, max: 99 },
      highMin: { type: Number, default: 70, min: 2, max: 100 },
    },
    highRiskPolicy: {
      type: String,
      enum: ['restrict_sensitive', 'require_verification', 'block_all'],
      default: 'restrict_sensitive',
    },
    temporaryRestrictionMinutes: { type: Number, default: 10, min: 1 },
    mlEnabled: { type: Boolean, default: true },
    updatedAt: { type: Date, default: Date.now },
  },
  { versionKey: false }
);

module.exports = mongoose.model('SecurityConfig', SecurityConfigSchema);
