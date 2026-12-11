const { connectDatabase, disconnectDatabase } = require('../backend/src/config/db');
const { getSecurityConfig } = require('../backend/src/engines/configService');
const { seedDemoDatabase } = require('./seedData');

async function main() {
  const dbInfo = await connectDatabase();
  console.log(`[Seed] Connected (${dbInfo.inMemory ? 'in-memory' : dbInfo.uri})`);
  await getSecurityConfig();
  const res = await seedDemoDatabase();
  console.log('[Seed] Completed:', res);
  await disconnectDatabase();
}

main().catch((err) => {
  console.error('[Seed] Failed:', err);
  process.exit(1);
});
