const { createDemoRouter } = require('./routes/demoRoutes');
const { seedDemoDatabase } = require('./seedData');

module.exports = {
  createDemoRouter,
  seedDemoDatabase,
};
