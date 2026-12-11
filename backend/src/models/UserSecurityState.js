const mongoose = require('mongoose');
const { ML_EVALUATION_STATUSES } = require('./ActivityLog');

const UserSecurityStateSchema = new mongoose.Schema(
  {
    userId: { type: String, required: true, unique: true, index: true },
    userEmail: { type: String, default: null },
    role: { type: String, default: 'user' },
    latestRiskScore: { type: Number, default: 0 },
    latestRiskCategory: { type: String, enum: ['low', 'medium', 'high'], default: 'low' },
    latestMlStatus: {
      type: String,
      enum: ML_EVALUATION_STATUSES,
      default: 'Not Evaluated',
    },
    latestAnomalyScore: { type: Number, default: null },
    latestIsAnomaly: { type: Boolean, default: null },
    latestFeatures: { type: mongoose.Schema.Types.Mixed, default: null },
    latestPredictionFeatures: { type: mongoose.Schema.Types.Mixed, default: null },
    latestPredictionAt: { type: Date, default: null },
    restrictedUntil: { type: Date, default: null },
    restrictionReason: { type: String, default: null },
    requiresVerification: { type: Boolean, default: false },
    totalRequests: { type: Number, default: 0 },
    allowedNormalCount: { type: Number, default: 0 },
    allowedAnomalyCount: { type: Number, default: 0 },
    flaggedCount: { type: Number, default: 0 },
    blockedCount: { type: Number, default: 0 },
    anomalyCount: { type: Number, default: 0 },
    lastSeenAt: { type: Date, default: Date.now },
  },
  { versionKey: false }
);

module.exports = mongoose.model('UserSecurityState', UserSecurityStateSchema);
