const mongoose = require('mongoose');

const ML_EVALUATION_STATUSES = [
  'Evaluated — Normal',
  'Evaluated — Anomaly',
  'Not Evaluated',
  'Service Unavailable',
  'ML Disabled',
];

const ActivityLogSchema = new mongoose.Schema(
  {
    userId: { type: String, required: true, index: true, default: 'anonymous' },
    userEmail: { type: String, default: null },
    endpoint: { type: String, required: true, index: true },
    rawPath: { type: String, required: true },
    resourceId: { type: String, default: null },
    method: { type: String, required: true, uppercase: true },
    timestamp: { type: Date, required: true, default: Date.now, index: true },
    statusCode: { type: Number, required: true },
    responseTimeMs: { type: Number, required: true, min: 0 },
    ipAddress: { type: String, required: true },
    sessionId: { type: String, required: true, index: true },
    isSensitive: { type: Boolean, default: false },
    ruleViolations: { type: [String], default: [] },
    mlPrediction: {
      evaluated: { type: Boolean, default: false },
      isAnomaly: { type: Boolean, default: null },
      anomalyScore: { type: Number, default: null },
      decisionScore: { type: Number, default: null },
      status: {
        type: String,
        enum: ML_EVALUATION_STATUSES,
        default: 'Not Evaluated',
      },
      possibleIndicators: { type: [mongoose.Schema.Types.Mixed], default: [] },
    },
    riskAssessment: {
      score: { type: Number, default: 0, min: 0, max: 100 },
      category: { type: String, enum: ['low', 'medium', 'high'], default: 'low' },
      action: { type: String, enum: ['ALLOW', 'FLAG', 'RESTRICT', 'BLOCK'], default: 'ALLOW' },
      reasons: { type: [String], default: [] },
    },
  },
  { versionKey: false }
);

ActivityLogSchema.index({ userId: 1, timestamp: -1 });
ActivityLogSchema.index({ 'riskAssessment.action': 1, timestamp: -1 });
ActivityLogSchema.index({ 'mlPrediction.status': 1, timestamp: -1 });

module.exports = mongoose.model('ActivityLog', ActivityLogSchema);
module.exports.ML_EVALUATION_STATUSES = ML_EVALUATION_STATUSES;
