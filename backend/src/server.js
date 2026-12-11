const env = require('./config/env');
const { connectDatabase } = require('./config/db');
const { getSecurityConfig } = require('./engines/configService');
const { createApp } = require('./app');
const { seedDemoDatabase } = require('../../demo-app');

async function startServer() {
  const dbInfo = await connectDatabase();
  console.log(
    `[DB] Connected (${dbInfo.inMemory ? 'embedded mongodb-memory-server' : dbInfo.uri})`
  );

  await getSecurityConfig();
  const seeded = await seedDemoDatabase();
  console.log(
    `[Seed] Ready (${seeded.usersCount} demo/admin accounts, ${seeded.propertiesCount} properties)`
  );

  const app = createApp();
  const server = app.listen(env.port, () => {
    console.log(`[Backend] API Security Gateway running on http://localhost:${env.port}`);
    console.log(`[Backend] ML Service target: ${env.mlServiceUrl}`);
  });

  return server;
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error('[Backend] Startup failed:', err);
    process.exit(1);
  });
}

module.exports = { startServer };
