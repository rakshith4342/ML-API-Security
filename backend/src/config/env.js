const path = require('path');
const dotenv = require('dotenv');

// Load root .env if present, else fall back to backend/.env
dotenv.config({ path: path.resolve(__dirname, '../../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../../.env') });

const config = {
  port: Number(process.env.PORT || 5000),
  nodeEnv: process.env.NODE_ENV || 'development',
  corsOrigin: process.env.CORS_ORIGIN || 'http://localhost:5173',
  trustProxy: String(process.env.TRUST_PROXY || 'false').toLowerCase() === 'true',
  trustedProxyIps: (process.env.TRUSTED_PROXY_IPS || '127.0.0.1,::1,::ffff:127.0.0.1')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
  alertGroupingWindowSeconds: Number(process.env.ALERT_GROUPING_WINDOW_SECONDS || 300),
  mongodbUri: process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/ml_api_security',
  useInMemoryDb: String(process.env.USE_IN_MEMORY_DB || 'false').toLowerCase() === 'true',
  jwtSecret: process.env.JWT_SECRET || 'dev-ml-api-security-secret-change-in-production',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '24h',
  mlServiceUrl: process.env.ML_SERVICE_URL || 'http://127.0.0.1:8000',
  mlServiceTimeoutMs: Number(process.env.ML_SERVICE_TIMEOUT_MS || 1500),
  featureWindowSeconds: Number(process.env.FEATURE_WINDOW_SECONDS || 300),
  minRequestsForMl: Number(process.env.MIN_REQUESTS_FOR_ML || 5),
  rateLimitWindowSeconds: Number(process.env.RATE_LIMIT_WINDOW_SECONDS || 60),
  rateLimitMaxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS || 40),
  failedRequestWindowSeconds: Number(process.env.FAILED_REQUEST_WINDOW_SECONDS || 120),
  failedRequestThreshold: Number(process.env.FAILED_REQUEST_THRESHOLD || 5),
  adminEmail: process.env.ADMIN_EMAIL || 'admin@mlsecurity.local',
  adminPassword: process.env.ADMIN_PASSWORD || 'Admin@Security123!',
  demoUserPassword: process.env.DEMO_USER_PASSWORD || 'DemoUser@123!',
};

module.exports = config;
