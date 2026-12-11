const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const env = require('./config/env');
const { extractUserFromJwt } = require('./middleware/auth');
const { createSecurityMiddleware } = require('./middleware/securityMiddleware');
const { createSecurityRouter } = require('./routes/securityRoutes');
const { createDemoRouter } = require('../../demo-app');

function createApp() {
  const app = express();

  app.use(helmet());
  app.use(
    cors({
      origin: env.corsOrigin === '*' ? true : [env.corsOrigin, 'http://127.0.0.1:5173', 'http://localhost:5173'],
      credentials: true,
      exposedHeaders: ['X-Security-Action', 'X-Risk-Score', 'X-Risk-Category', 'X-ML-Status'],
    })
  );
  app.use(express.json({ limit: '256kb' }));

  // Health probe
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'ml-api-security-backend' });
  });

  // Extract JWT identity (if present) across API routes
  app.use(extractUserFromJwt);

  // Admin Security Monitoring Dashboard API (JWT + admin role protected)
  app.use('/api/security', createSecurityRouter());

  // Monitored Demo Application (Homely Hub) protected by modular Security Middleware
  app.use('/api/demo', createSecurityMiddleware(), createDemoRouter());

  // JSON parse / payload error handler
  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Malformed JSON body' });
    }
    console.error('[Backend] Unhandled error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}

module.exports = { createApp };
