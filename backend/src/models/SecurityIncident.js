const mongoose = require('mongoose');
const { ML_EVALUATION_STATUSES } = require('./ActivityLog');

const SecurityIncidentSchema = new mongoose.Schema(
  {
    userId: { type: String, required: true, index: true },
    userEmail: { type: String, default: null },
    endpoint: { type: String, required: true },
    endpoints: { type: [String], default: [] },
    method: { type: String, required: true },
    ipAddress: { type: String, required: true },
    sessionId: { type: String, required: true },
    timestamp: { type: Date, default: Date.now, index: true },
    firstSeenAt: { type: Date, default: Date.now },
    lastSeenAt: { type: Date, default: Date.now, index: true },
    occurrenceCount: { type: Number, default: 1, min: 1 },
    groupKey: { type: String, required: true, index: true },
    alertType: {
      type: String,
      enum: ['ML_ANOMALY_ALERT', 'POLICY_FLAG', 'POLICY_RESTRICT', 'RULE_BLOCK'],
      required: true,
      index: true,
    },
    riskScore: { type: Number, required: true, min: 0, max: 100 },
    riskCategory: { type: String, enum: ['low', 'medium', 'high'], required: true },
    actionTaken: { type: String, enum: ['ALLOW', 'FLAG', 'RESTRICT', 'BLOCK'], required: true },
    ruleTriggers: { type: [String], default: [] },
    mlAnomalyDetected: { type: Boolean, default: false },
    mlEvaluationStatus: {
      type: String,
      enum: ML_EVALUATION_STATUSES,
      default: 'Not Evaluated',
    },
    mlAnomalyScore: { type: Number, default: null },
    reasons: { type: [String], default: [] },
    featuresSnapshot: { type: mongoose.Schema.Types.Mixed, default: null },
    status: {
      type: String,
      enum: ['open', 'investigating', 'resolved'],
      default: 'open',
      index: true,
    },
  },
  { versionKey: false }
);

SecurityIncidentSchema.index({ groupKey: 1, status: 1, lastSeenAt: -1 });

module.exports = mongoose.model('SecurityIncident', SecurityIncidentSchema);
