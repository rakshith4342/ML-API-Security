const express = require('express');
const { z } = require('zod');
const ActivityLog = require('../models/ActivityLog');
const SecurityIncident = require('../models/SecurityIncident');
const UserSecurityState = require('../models/UserSecurityState');
const {
  configPatchSchema,
  getSecurityConfig,
  updateSecurityConfig,
} = require('../engines/configService');
const { extractUserFeatures } = require('../engines/featureExtractor');
const { ML_STATUS, getMlHealth, getMlModelInfo } = require('../engines/mlClient');
const { requireAuth, requireRole } = require('../middleware/auth');

function createSecurityRouter() {
  const router = express.Router();

  // All administrative security monitoring endpoints require authenticated admin role
  router.use(requireAuth, requireRole('admin'));

  router.get('/overview', async (_req, res) => {
    try {
      const [
        totalRequests,
        allowedNormalRequests,
        allowedAnomalousRequests,
        flaggedRequests,
        blockedRequests,
        restrictedRequests,
        detectedAnomalies,
        groupedAlertsCount,
        activeUsersList,
        riskDistAgg,
        mlStatusAgg,
        recentLogs,
        mlHealth,
      ] = await Promise.all([
        ActivityLog.countDocuments({}),
        ActivityLog.countDocuments({
          'riskAssessment.action': 'ALLOW',
          'mlPrediction.isAnomaly': { $ne: true },
        }),
        ActivityLog.countDocuments({
          'riskAssessment.action': 'ALLOW',
          'mlPrediction.isAnomaly': true,
        }),
        ActivityLog.countDocuments({ 'riskAssessment.action': 'FLAG' }),
        ActivityLog.countDocuments({ 'riskAssessment.action': 'BLOCK' }),
        ActivityLog.countDocuments({ 'riskAssessment.action': 'RESTRICT' }),
        ActivityLog.countDocuments({ 'mlPrediction.isAnomaly': true }),
        SecurityIncident.countDocuments({}),
        ActivityLog.distinct('userId', { userId: { $ne: 'anonymous' } }),
        ActivityLog.aggregate([
          { $group: { _id: '$riskAssessment.category', count: { $sum: 1 } } },
        ]),
        ActivityLog.aggregate([
          { $group: { _id: '$mlPrediction.status', count: { $sum: 1 } } },
        ]),
        ActivityLog.find({})
          .sort({ timestamp: -1 })
          .limit(300)
          .select('timestamp riskAssessment.action mlPrediction.isAnomaly')
          .lean(),
        getMlHealth(),
      ]);

      const riskDistribution = { low: 0, medium: 0, high: 0 };
      for (const item of riskDistAgg) {
        if (item._id && Object.prototype.hasOwnProperty.call(riskDistribution, item._id)) {
          riskDistribution[item._id] = item.count;
        }
      }

      const mlStatusBreakdown = {
        [ML_STATUS.EVALUATED_NORMAL]: 0,
        [ML_STATUS.EVALUATED_ANOMALY]: 0,
        [ML_STATUS.NOT_EVALUATED]: 0,
        [ML_STATUS.SERVICE_UNAVAILABLE]: 0,
        [ML_STATUS.ML_DISABLED]: 0,
      };
      for (const item of mlStatusAgg) {
        if (item._id && Object.prototype.hasOwnProperty.call(mlStatusBreakdown, item._id)) {
          mlStatusBreakdown[item._id] = item.count;
        }
      }

      // Build minute-bucketed traffic series from recent logs
      const bucketMap = new Map();
      for (const log of [...recentLogs].reverse()) {
        const d = new Date(log.timestamp);
        d.setSeconds(0, 0);
        const key = d.toISOString();
        if (!bucketMap.has(key)) {
          bucketMap.set(key, {
            time: d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
            timestamp: key,
            allowedNormal: 0,
            allowedAnomaly: 0,
            flagged: 0,
            blocked: 0,
            anomalies: 0,
          });
        }
        const entry = bucketMap.get(key);
        const action = log.riskAssessment?.action || 'ALLOW';
        const isAnom = log.mlPrediction?.isAnomaly === true;
        if (action === 'ALLOW') {
          if (isAnom) entry.allowedAnomaly += 1;
          else entry.allowedNormal += 1;
        } else if (action === 'FLAG') {
          entry.flagged += 1;
        } else {
          entry.blocked += 1;
        }
        if (isAnom) entry.anomalies += 1;
      }

      res.json({
        summary: {
          totalRequests,
          allowedRequests: allowedNormalRequests + allowedAnomalousRequests,
          allowedNormalRequests,
          allowedAnomalousRequests,
          flaggedRequests,
          blockedRequests: blockedRequests + restrictedRequests,
          strictBlockedRequests: blockedRequests,
          restrictedRequests,
          activeUsers: activeUsersList.length,
          detectedAnomalies,
          groupedAlertsCount,
        },
        riskDistribution,
        mlStatusBreakdown,
        trafficSeries: Array.from(bucketMap.values()).slice(-20),
        mlHealth,
      });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load security overview', detail: err.message });
    }
  });

  router.get('/users', async (_req, res) => {
    try {
      const users = await UserSecurityState.find({})
        .sort({ latestRiskScore: -1, lastSeenAt: -1 })
        .lean();
      res.json({ users });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load user activity', detail: err.message });
    }
  });

  router.get('/users/:userId', async (req, res) => {
    try {
      const { userId } = req.params;
      const config = await getSecurityConfig();
      const windowStart = new Date(Date.now() - config.featureWindowSeconds * 1000);

      const [userState, recentLogs, windowLogs, incidents] = await Promise.all([
        UserSecurityState.findOne({ userId }).lean(),
        ActivityLog.find({ userId }).sort({ timestamp: -1 }).limit(50).lean(),
        ActivityLog.find({ userId, timestamp: { $gte: windowStart } })
          .sort({ timestamp: 1 })
          .lean(),
        SecurityIncident.find({ userId }).sort({ lastSeenAt: -1 }).limit(25).lean(),
      ]);

      const liveFeatures = extractUserFeatures(
        windowLogs,
        config.featureWindowSeconds,
        Date.now() / 1000.0,
        config.sensitiveEndpoints
      );

      res.json({
        user: userState || { userId, totalRequests: recentLogs.length },
        liveFeatures,
        predictionFeatures: userState?.latestPredictionFeatures || null,
        predictionAt: userState?.latestPredictionAt || null,
        windowSeconds: config.featureWindowSeconds,
        recentLogs,
        incidents,
      });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load user detail', detail: err.message });
    }
  });

  router.post('/users/:userId/clear-restriction', async (req, res) => {
    try {
      const { userId } = req.params;
      const updated = await UserSecurityState.findOneAndUpdate(
        { userId },
        {
          $set: {
            restrictedUntil: null,
            restrictionReason: null,
            requiresVerification: false,
          },
        },
        { new: true }
      ).lean();

      if (!updated) {
        return res.status(404).json({ error: 'User security record not found' });
      }
      return res.json({ message: 'User restriction cleared', user: updated });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to clear restriction', detail: err.message });
    }
  });

  router.get('/incidents', async (req, res) => {
    try {
      const filter = {};
      if (req.query.category) filter.riskCategory = req.query.category;
      if (req.query.action) filter.actionTaken = req.query.action;
      if (req.query.alertType) filter.alertType = req.query.alertType;
      if (req.query.status) filter.status = req.query.status;
      if (req.query.userId) filter.userId = req.query.userId;

      const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)));
      const incidents = await SecurityIncident.find(filter)
        .sort({ lastSeenAt: -1, timestamp: -1 })
        .limit(limit)
        .lean();

      res.json({ incidents });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load security incidents', detail: err.message });
    }
  });

  router.patch('/incidents/:id', async (req, res) => {
    try {
      const parsed = z
        .object({ status: z.enum(['open', 'investigating', 'resolved']) })
        .safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid status', details: parsed.error.issues });
      }

      const updated = await SecurityIncident.findByIdAndUpdate(
        req.params.id,
        { $set: { status: parsed.data.status } },
        { new: true }
      ).lean();

      if (!updated) {
        return res.status(404).json({ error: 'Incident not found' });
      }
      return res.json({ incident: updated });
    } catch (err) {
      return res.status(500).json({ error: 'Failed to update incident', detail: err.message });
    }
  });

  router.get('/logs', async (req, res) => {
    try {
      const limit = Math.min(200, Math.max(1, Number(req.query.limit || 50)));
      const filter = {};
      if (req.query.userId) filter.userId = req.query.userId;
      const logs = await ActivityLog.find(filter)
        .sort({ timestamp: -1 })
        .limit(limit)
        .lean();
      res.json({ logs });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load activity logs', detail: err.message });
    }
  });

  router.get('/model', async (_req, res) => {
    try {
      const [health, info] = await Promise.all([getMlHealth(), getMlModelInfo()]);
      res.json({
        health,
        modelInfo: info,
      });
    } catch (err) {
      res.status(500).json({ error: 'Failed to query ML service', detail: err.message });
    }
  });

  router.get('/config', async (_req, res) => {
    try {
      const config = await getSecurityConfig(true);
      res.json({ config });
    } catch (err) {
      res.status(500).json({ error: 'Failed to load security configuration', detail: err.message });
    }
  });

  router.put('/config', async (req, res) => {
    try {
      const parsed = configPatchSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid security configuration',
          details: parsed.error.issues,
        });
      }
      const updated = await updateSecurityConfig(parsed.data);
      return res.json({ message: 'Security configuration updated', config: updated });
    } catch (err) {
      if (err.statusCode === 400) {
        return res.status(400).json({ error: err.message, details: err.details });
      }
      return res.status(500).json({ error: 'Failed to update security config', detail: err.message });
    }
  });

  return router;
}

module.exports = {
  createSecurityRouter,
};
