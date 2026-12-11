const { flushAllPendingWrites } = require('../../backend/src/middleware/securityMiddleware');
const { describe, it, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const mongoose = require('../../backend/node_modules/mongoose');// const mongoose = require('mongoose');
const { sanitizeObject, sanitizePath, extractClientIp } = require('../../backend/src/utils/sanitizer');
const { containsNoSqlOperator, scanStringsForAttack } = require('../../backend/src/engines/ruleEngine');
const { assessRisk } = require('../../backend/src/engines/riskEngine');
const { ML_STATUS } = require('../../backend/src/engines/mlClient');
const { connectDatabase, disconnectDatabase } = require('../../backend/src/config/db');
const { getSecurityConfig, updateSecurityConfig, invalidateConfigCache } = require('../../backend/src/engines/configService');
const { createApp } = require('../../backend/src/app');
const { seedDemoDatabase } = require('../../demo-app');
const { flushPendingWrites } = require('../../backend/src');
const ActivityLog = require('../../backend/src/models/ActivityLog');
const SecurityIncident = require('../../backend/src/models/SecurityIncident');
const RateLimitCounter = require('../../backend/src/models/RateLimitCounter');
const UserSecurityState = require('../../backend/src/models/UserSecurityState');
const env = require('../../backend/src/config/env');

describe('Sanitizer, Anti-Spoofing & Rule Validation Unit Tests', () => {
  it('never leaks passwords, tokens, or payment fields', () => {
    const cleaned = sanitizeObject({
      email: 'alice@homelyhub.test',
      password: 'SecretPassword123',
      token: 'jwt.abc.xyz',
      payment: {
        cardNumber: '4111-1111-1111-1111',
        cvv: '999',
        currency: 'USD',
      },
    });
    assert.equal(cleaned.email, 'alice@homelyhub.test');
    assert.equal(cleaned.password, '[REDACTED]');
    assert.equal(cleaned.token, '[REDACTED]');
    assert.equal(cleaned.payment.cardNumber, '[REDACTED]');
    assert.equal(cleaned.payment.cvv, '[REDACTED]');
    assert.equal(cleaned.payment.currency, 'USD');
    assert.equal(sanitizePath('/api/demo/properties?token=abc'), '/api/demo/properties');
  });

  it('ignores spoofed X-Forwarded-For headers when TRUST_PROXY is false', () => {
    const prevTrust = env.trustProxy;
    env.trustProxy = false;
    try {
      const ip = extractClientIp({
        headers: { 'x-forwarded-for': '203.0.113.99' },
        socket: { remoteAddress: '::ffff:127.0.0.1' },
      });
      assert.equal(ip, '127.0.0.1');
    } finally {
      env.trustProxy = prevTrust;
    }
  });

  it('detects NoSQL operators, SQLi, XSS, and path traversal', () => {
    assert.equal(containsNoSqlOperator({ email: { $ne: '' } }), true);
    assert.equal(containsNoSqlOperator({ __proto__: {} }), false);
    assert.equal(containsNoSqlOperator({ city: 'Bengaluru' }), false);
    assert.equal(scanStringsForAttack({ q: "' OR '1'='1" }), 'sql_injection');
    assert.equal(scanStringsForAttack({ q: '<script>alert(1)</script>' }), 'xss_payload');
    assert.equal(scanStringsForAttack({ path: '../../etc/passwd' }), 'path_traversal');
    assert.equal(scanStringsForAttack({ q: 'villa' }), null);
  });
});

describe('Risk Engine Policy Tests', () => {
  it('never blocks solely on an ML anomaly without rules or high composite risk', async () => {
    const risk = await assessRisk({
      userId: 'anonymous',
      endpoint: '/api/demo/properties/:id',
      isSensitive: false,
      ruleResult: { violations: [], criticalViolation: null, ruleScore: 0 },
      mlResult: {
        evaluated: true,
        isAnomaly: true,
        anomalyScore: 0.92,
        decisionScore: -0.18,
        status: ML_STATUS.EVALUATED_ANOMALY,
        topDeviatingFeatures: [{ feature: 'unique_resource_ids', value: 24, z_score: 4.1 }],
      },
      features: { sensitive_endpoint_frequency: 0 },
      config: {
        riskWeights: { ruleViolationMax: 45, mlAnomalyMax: 30, sensitiveActivityMax: 15, historyMax: 10 },
        riskThresholds: { mediumMin: 40, highMin: 70 },
        highRiskPolicy: 'restrict_sensitive',
      },
    });

    assert.notEqual(risk.action, 'BLOCK');
    assert.equal(risk.category, 'low');
    assert.ok(risk.score <= 30);
    assert.ok(risk.reasons.some((r) => r.includes('non-causal')));
  });

  it('blocks critical rule violations even when ML service is unavailable', async () => {
    const risk = await assessRisk({
      userId: 'anonymous',
      endpoint: '/api/demo/auth/login',
      isSensitive: true,
      ruleResult: {
        violations: [{ code: 'RATE_LIMIT_EXCEEDED', severity: 'critical', message: 'Too many requests' }],
        criticalViolation: { code: 'RATE_LIMIT_EXCEEDED', severity: 'critical', httpStatus: 429 },
        ruleScore: 45,
      },
      mlResult: { evaluated: false, anomalyScore: null, status: ML_STATUS.SERVICE_UNAVAILABLE },
      features: null,
      config: {
        riskWeights: { ruleViolationMax: 45, mlAnomalyMax: 30, sensitiveActivityMax: 15, historyMax: 10 },
        riskThresholds: { mediumMin: 40, highMin: 70 },
        highRiskPolicy: 'restrict_sensitive',
      },
    });

    assert.equal(risk.action, 'BLOCK');
    assert.ok(risk.reasons.some((r) => r.includes('RATE_LIMIT_EXCEEDED')));
    assert.ok(risk.reasons.some((r) => r.includes('ML service unavailable')));
  });
});

describe('Backend Security Middleware, Auth, Config & Resilience Tests', () => {
  let server;
  let baseUrl;
  const origMlUrl = env.mlServiceUrl;

  before(async () => {
    await connectDatabase({ useInMemory: true });
    await getSecurityConfig();
    await seedDemoDatabase();
    const app = createApp();
    await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  beforeEach(async () => {
    await Promise.all([
      ActivityLog.deleteMany({}),
      SecurityIncident.deleteMany({}),
      RateLimitCounter.deleteMany({}),
      UserSecurityState.deleteMany({}),
    ]);
    await updateSecurityConfig({
      rateLimitWindowSeconds: 60,
      rateLimitMaxRequests: 40,
      failedRequestWindowSeconds: 120,
      failedRequestThreshold: 5,
      mlEnabled: true,
    });
    invalidateConfigCache();
    env.mlServiceUrl = origMlUrl;
  });

  // after(async () => {
  //   env.mlServiceUrl = origMlUrl;
  //   if (server) {
  //     await new Promise((resolve) => server.close(resolve));
  //   }
  //   await disconnectDatabase();
  // });
  after(async () => {
    env.mlServiceUrl = origMlUrl;

    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }

    await flushAllPendingWrites();
    await disconnectDatabase();
  });

  it('supports normal user flow, unauthorized resource protection, and admin protection', async () => {
    const unauthOverview = await fetch(`${baseUrl}/api/security/overview`);
    assert.equal(unauthOverview.status, 401);

    // Register User A & User B
    const regA = await fetch(`${baseUrl}/api/demo/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'User A',
        email: 'usera.sec@homelyhub.test',
        password: 'TestPassword@123',
      }),
    });
    assert.equal(regA.status, 201);
    const dataA = await regA.json();

    const regB = await fetch(`${baseUrl}/api/demo/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'User B',
        email: 'userb.sec@homelyhub.test',
        password: 'TestPassword@123',
      }),
    });
    assert.equal(regB.status, 201);
    const dataB = await regB.json();

    // Regular user cannot access admin dashboard endpoints
    const forbiddenOverview = await fetch(`${baseUrl}/api/security/overview`, {
      headers: { Authorization: `Bearer ${dataA.token}` },
    });
    assert.equal(forbiddenOverview.status, 403);

    // User A creates a booking
    const bookRes = await fetch(`${baseUrl}/api/demo/bookings`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${dataA.token}`,
      },
      body: JSON.stringify({
        propertyId: 'prop_101',
        checkIn: '2027-01-10',
        checkOut: '2027-01-13',
        guests: 2,
      }),
    });
    assert.equal(bookRes.status, 201);
    const bookingCode = (await bookRes.json()).booking.bookingCode;

    // User B cannot view or cancel User A's private booking
    const readOther = await fetch(`${baseUrl}/api/demo/bookings/${bookingCode}`, {
      headers: { Authorization: `Bearer ${dataB.token}` },
    });
    assert.equal(readOther.status, 403);

    const cancelOther = await fetch(`${baseUrl}/api/demo/bookings/${bookingCode}/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${dataB.token}` },
    });
    assert.equal(cancelOther.status, 403);

    // User A can cancel own booking
    const cancelOwn = await fetch(`${baseUrl}/api/demo/bookings/${bookingCode}/cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${dataA.token}` },
    });
    assert.equal(cancelOwn.status, 200);
  });

  it('enforces concurrency-safe atomic rate limiting under parallel burst requests', async () => {
    const adminLogin = await fetch(`${baseUrl}/api/demo/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: env.adminEmail, password: env.adminPassword }),
    });
    const adminToken = (await adminLogin.json()).token;

    // Lower rate limit to 6 requests/window via Admin Config API
    const cfgRes = await fetch(`${baseUrl}/api/security/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ rateLimitMaxRequests: 6 }),
    });
    assert.equal(cfgRes.status, 200);

    const aliceLogin = await fetch(`${baseUrl}/api/demo/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@homelyhub.test', password: env.demoUserPassword }),
    });
    const aliceToken = (await aliceLogin.json()).token;

    // Fire 12 concurrent requests simultaneously
    const responses = await Promise.all(
      Array.from({ length: 12 }, (_, idx) =>
        fetch(`${baseUrl}/api/demo/properties/prop_${101 + idx}`, {
          headers: { Authorization: `Bearer ${aliceToken}` },
        })
      )
    );

    const okCount = responses.filter((r) => r.status === 200).length;
    const blockedCount = responses.filter((r) => r.status === 429).length;
    assert.equal(okCount, 6);
    assert.equal(blockedCount, 6);
  });

  it('prevents IP spoofing via X-Forwarded-For during repeated failed login attacks', async () => {
    const statuses = [];
    for (let i = 0; i < 7; i += 1) {
      const res = await fetch(`${baseUrl}/api/demo/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Forwarded-For': `198.51.100.${i + 1}`, // spoofed rotating IPs
        },
        body: JSON.stringify({ email: 'alice@homelyhub.test', password: 'wrong-password' }),
      });
      statuses.push(res.status);
    }
    assert.equal(statuses.slice(0, 5).every((s) => s === 401), true);
    assert.equal(statuses[5], 429);
    assert.equal(statuses[6], 429);
  });

  it('handles ML service failure gracefully with explicit Service Unavailable status and non-zero null score', async () => {
    // Point ML service URL to an unreachable closed port
    env.mlServiceUrl = 'http://127.0.0.1:19999';

    const aliceLogin = await fetch(`${baseUrl}/api/demo/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@homelyhub.test', password: env.demoUserPassword }),
    });
    const aliceData = await aliceLogin.json();

    let lastStatusHeader = null;
    for (let i = 0; i < 6; i += 1) {
      const res = await fetch(`${baseUrl}/api/demo/properties/prop_${101 + i}`, {
        headers: { Authorization: `Bearer ${aliceData.token}` },
      });
      assert.equal(res.status, 200);
      lastStatusHeader = res.headers.get('x-ml-status');
    }
    assert.equal(lastStatusHeader, ML_STATUS.SERVICE_UNAVAILABLE);

    // Conventional payload rule still blocks even when ML is down
    const sqliRes = await fetch(`${baseUrl}/api/demo/properties/search?q=' OR '1'='1`, {
      headers: { Authorization: `Bearer ${aliceData.token}` },
    });
    assert.equal(sqliRes.status, 400);

    await flushPendingWrites(`user:${aliceData.user.id}`);
    const latestLog = await ActivityLog.findOne({ userId: aliceData.user.id })
      .sort({ timestamp: -1 })
      .lean();
    assert.equal(latestLog.mlPrediction.evaluated, false);
    assert.equal(latestLog.mlPrediction.anomalyScore, null);
  });

  it('fails closed returning HTTP 503 when database/security checks fail unexpectedly', async () => {
    const origReadyState = Object.getOwnPropertyDescriptor(mongoose.connection, 'readyState');
    Object.defineProperty(mongoose.connection, 'readyState', {
      configurable: true,
      get: () => 0,
    });

    try {
      const res = await fetch(`${baseUrl}/api/demo/properties`);
      assert.equal(res.status, 503);
      const body = await res.json();
      assert.equal(body.error, 'Security service unavailable');
    } finally {
      if (origReadyState) {
        Object.defineProperty(mongoose.connection, 'readyState', origReadyState);
      } else {
        delete mongoose.connection.readyState;
      }
    }
  });

  it('rejects invalid security configuration and enforces saved valid config', async () => {
    const adminLogin = await fetch(`${baseUrl}/api/demo/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: env.adminEmail, password: env.adminPassword }),
    });
    const adminToken = (await adminLogin.json()).token;

    // Invalid thresholds (mediumMin >= highMin)
    const badThresholds = await fetch(`${baseUrl}/api/security/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ riskThresholds: { mediumMin: 80, highMin: 70 } }),
    });
    assert.equal(badThresholds.status, 400);

    // Invalid sensitive endpoint format
    const badEndpoint = await fetch(`${baseUrl}/api/security/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ sensitiveEndpoints: ['no-leading-slash'] }),
    });
    assert.equal(badEndpoint.status, 400);

    // Valid config update: disable ML and verify ML Disabled status is recorded
    const goodCfg = await fetch(`${baseUrl}/api/security/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ mlEnabled: false }),
    });
    assert.equal(goodCfg.status, 200);

    const bobLogin = await fetch(`${baseUrl}/api/demo/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'bob@homelyhub.test', password: env.demoUserPassword }),
    });
    const bobData = await bobLogin.json();

    const propRes = await fetch(`${baseUrl}/api/demo/properties`, {
      headers: { Authorization: `Bearer ${bobData.token}` },
    });
    assert.equal(propRes.status, 200);
    assert.equal(propRes.headers.get('x-ml-status'), ML_STATUS.ML_DISABLED);
  });
});
