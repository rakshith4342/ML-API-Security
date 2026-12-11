const { createSecurityMiddleware, flushPendingWrites } = require('./middleware/securityMiddleware');
const { extractUserFromJwt, requireAuth, requireRole, issueJwtToken } = require('./middleware/auth');
const { getSecurityConfig, updateSecurityConfig } = require('./engines/configService');
const { createSecurityRouter } = require('./routes/securityRoutes');
const { extractUserFeatures } = require('./engines/featureExtractor');

module.exports = {
  createSecurityMiddleware,
  flushPendingWrites,
  extractUserFromJwt,
  requireAuth,
  requireRole,
  issueJwtToken,
  getSecurityConfig,
  updateSecurityConfig,
  createSecurityRouter,
  extractUserFeatures,
};
