/**
 * Standalone Demo App (Homely Hub) integration example.
 * Demonstrates plugging the modular security middleware from `backend/`
 * into an existing MERN Express application.
 */
const { express } = require('./lib/deps');
const path = require('path');
const cors = require(path.resolve(__dirname, '../backend/node_modules/cors'));
const { connectDatabase } = require('../backend/src/config/db');
const env = require('../backend/src/config/env');
const { extractUserFromJwt, createSecurityMiddleware } = require('../backend/src');
const { createDemoRouter, seedDemoDatabase } = require('./index');

async function startStandaloneDemo() {
  await connectDatabase();
  await seedDemoDatabase();

  const app = express();
  app.use(cors());
  app.use(express.json({ limit: '256kb' }));

  // Modular integration: 2 lines to protect any Express router (e.g., Homely Hub)
  app.use('/api/demo', extractUserFromJwt, createSecurityMiddleware());
  app.use('/api/demo', createDemoRouter());

  const port = Number(process.env.DEMO_PORT || 5001);
  app.listen(port, () => {
    console.log(`[Homely Hub Demo Standalone] Running on http://localhost:${port}`);
  });
}

if (require.main === module) {
  startStandaloneDemo().catch((err) => {
    console.error('Failed to start standalone demo:', err);
    process.exit(1);
  });
}

module.exports = { startStandaloneDemo };
