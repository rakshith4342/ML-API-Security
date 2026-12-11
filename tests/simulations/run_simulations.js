/**
 * Automated Local Security Simulation Suite
 *
 * Runs 6 end-to-end scenarios against the local Demo Application:
 *   1. Normal user activity
 *   2. Unusual authenticated account activity (passes rules, allowed w/ grouped ML_ANOMALY_ALERT)
 *   3. Automated property-data harvesting (ML + rate limit block)
 *   4. Abnormal API request patterns (payload validation block)
 *   5. Excessive sensitive endpoint access (ML + sensitive + history -> RESTRICT)
 *   6. Repeated failed requests (rule-based brute-force block + anti-IP-spoofing)
 *
 * Usage:
 *   node tests/simulations/run_simulations.js --embedded
 *   node tests/simulations/run_simulations.js --base-url http://127.0.0.1:5000
 */

const assert = require('assert');
const path = require('path');
const { spawn } = require('child_process');
const env = require('../../backend/src/config/env');
const { connectDatabase, disconnectDatabase } = require('../../backend/src/config/db');
const { getSecurityConfig } = require('../../backend/src/engines/configService');
const { createApp } = require('../../backend/src/app');
const { seedDemoDatabase } = require('../../demo-app');
const { flushPendingWrites } = require('../../backend/src');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function apiCall(baseUrl, pathStr, { method = 'GET', token = null, body = null, headers: extraHeaders = {} } = {}) {
  const headers = { 'Content-Type': 'application/json', ...extraHeaders };
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(`${baseUrl}${pathStr}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  return {
    status: res.status,
    action: res.headers.get('x-security-action') || data.action || 'N/A',
    riskScore: Number(res.headers.get('x-risk-score') ?? data.riskScore ?? 0),
    riskCategory: res.headers.get('x-risk-category') || data.riskCategory || 'N/A',
    mlStatus: res.headers.get('x-ml-status') || data.mlStatus || 'N/A',
    data,
  };
}

async function waitForHealth(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${url}/health`);
      if (res.ok) return true;
    } catch {
      // retry
    }
    await sleep(300);
  }
  throw new Error(`Timed out waiting for ${url}/health`);
}

async function runSimulations(baseUrl) {
  console.log(`\nRunning 6 security simulation scenarios against ${baseUrl}\n`);

  const adminLogin = await apiCall(baseUrl, '/api/demo/auth/login', {
    method: 'POST',
    body: { email: env.adminEmail, password: env.adminPassword },
  });
  assert.equal(adminLogin.status, 200, 'Admin login must succeed');
  const adminToken = adminLogin.data.token;

  const results = [];

  // 1. Normal User Activity (Alice)
  {
    const login = await apiCall(baseUrl, '/api/demo/auth/login', {
      method: 'POST',
      body: { email: 'alice@homelyhub.test', password: env.demoUserPassword },
    });
    assert.equal(login.status, 200);
    const token = login.data.token;

    const actions = [];
    actions.push(await apiCall(baseUrl, '/api/demo/properties', { token }));
    actions.push(await apiCall(baseUrl, '/api/demo/properties/search?city=Bengaluru', { token }));
    actions.push(await apiCall(baseUrl, '/api/demo/properties/prop_101', { token }));
    actions.push(await apiCall(baseUrl, '/api/demo/properties/prop_102', { token }));
    actions.push(await apiCall(baseUrl, '/api/demo/profile', { token }));
    actions.push(
      await apiCall(baseUrl, '/api/demo/bookings', {
        method: 'POST',
        token,
        body: { propertyId: 'prop_102', checkIn: '2027-02-10', checkOut: '2027-02-12', guests: 1 },
      })
    );

    const allAllowed = actions.every((a) => a.status < 400 && a.action === 'ALLOW');
    assert(allAllowed, 'Scenario 1 normal user requests should all be allowed');
    results.push({
      scenario: '1. Normal User Activity (Alice)',
      requests: actions.length,
      statuses: actions.map((a) => a.status).join(','),
      actions: [...new Set(actions.map((a) => a.action))].join(','),
      maxRisk: Math.max(...actions.map((a) => a.riskScore)),
      passed: allAllowed,
    });
  }

  // 2. Unusual Authenticated Activity (Bob) — passes rules, allowed, generates grouped ML_ANOMALY_ALERT
  {
    const login = await apiCall(baseUrl, '/api/demo/auth/login', {
      method: 'POST',
      body: { email: 'bob@homelyhub.test', password: env.demoUserPassword },
    });
    assert.equal(login.status, 200);
    const token = login.data.token;
    const bobId = login.data.user.id;

    const responses = [];
    for (let i = 101; i <= 125; i += 1) {
      const r = await apiCall(baseUrl, `/api/demo/properties/prop_${i}`, { token });
      responses.push(r);
    }

    await flushPendingWrites(`user:${bobId}`);
    const bobDetail = await apiCall(baseUrl, `/api/security/users/${bobId}`, {
      token: adminToken,
    });
    const bobLogs = bobDetail.data.recentLogs || [];
    const mlAlertCount = bobLogs.filter(
      (l) => l.mlPrediction?.isAnomaly === true && l.riskAssessment?.action === 'ALLOW'
    ).length;
    const anyRuleTriggered = bobLogs.some((l) => (l.ruleViolations || []).length > 0);
    const bobIncidents = bobDetail.data.incidents || [];
    const groupedMlAlert = bobIncidents.find((inc) => inc.alertType === 'ML_ANOMALY_ALERT');

    assert(
      responses.every((r) => r.status === 200 && r.action === 'ALLOW'),
      'Scenario 2 ML-only anomaly requests should not be automatically blocked'
    );
    assert(
      mlAlertCount > 0 && !anyRuleTriggered && groupedMlAlert,
      'Scenario 2 should record a grouped ML_ANOMALY_ALERT even when allowed'
    );

    results.push({
      scenario: '2. Unusual Auth Activity (Bob - ML Alert)',
      requests: responses.length,
      mlDetected: true,
      groupedAlertOccurrences: groupedMlAlert.occurrenceCount,
      ruleTriggered: anyRuleTriggered,
      maxRisk: Math.max(...responses.map((r) => r.riskScore)),
      passed: true,
    });
  }

  // 3. Automated Property-Data Harvesting (Diana) — ML anomaly + Rate Limit BLOCK
  {
    const login = await apiCall(baseUrl, '/api/demo/auth/login', {
      method: 'POST',
      body: { email: 'diana@homelyhub.test', password: env.demoUserPassword },
    });
    assert.equal(login.status, 200);
    const token = login.data.token;
    const dianaId = login.data.user.id;

    const responses = [];
    for (let i = 0; i < 45; i += 1) {
      const code = 101 + (i % 30);
      const r = await apiCall(baseUrl, `/api/demo/properties/prop_${code}`, { token });
      responses.push(r);
    }

    await flushPendingWrites(`user:${dianaId}`);
    const dianaDetail = await apiCall(baseUrl, `/api/security/users/${dianaId}`, {
      token: adminToken,
    });
    const blockedCount = responses.filter((r) => r.status === 429 || r.action === 'BLOCK').length;
    const mlDetected = (dianaDetail.data.recentLogs || []).some(
      (l) => l.mlPrediction?.isAnomaly === true
    );
    assert(blockedCount > 0 && mlDetected, 'Scenario 3 should detect ML anomaly and block on rate limit');

    results.push({
      scenario: '3. Automated Property Harvesting (Diana)',
      requests: responses.length,
      mlDetected,
      blockedCount,
      maxRisk: Math.max(...responses.map((r) => r.riskScore)),
      passed: blockedCount > 0 && mlDetected,
    });
  }

  // 4. Abnormal API Request Patterns (Charlie — injection/validation rule block)
  {
    const login = await apiCall(baseUrl, '/api/demo/auth/login', {
      method: 'POST',
      body: { email: 'charlie@homelyhub.test', password: env.demoUserPassword },
    });
    assert.equal(login.status, 200);
    const token = login.data.token;

    const r1 = await apiCall(baseUrl, "/api/demo/properties/search?q=' OR '1'='1", { token });
    const r2 = await apiCall(baseUrl, '/api/demo/bookings', {
      method: 'POST',
      token,
      body: { propertyId: { $ne: '' }, checkIn: '2027-01-01', checkOut: '2027-01-02', guests: 1 },
    });

    const passed = r1.status === 400 && r1.action === 'BLOCK' && r2.status === 400 && r2.action === 'BLOCK';
    assert(passed, 'Scenario 4 malicious payloads must be blocked with 400');

    results.push({
      scenario: '4. Abnormal Request Patterns (Charlie)',
      requests: 2,
      statuses: `${r1.status},${r2.status}`,
      actions: `${r1.action},${r2.action}`,
      passed,
    });
  }

  // 5. Excessive Sensitive Endpoint Access (New user Eve)
  {
    const reg = await apiCall(baseUrl, '/api/demo/auth/register', {
      method: 'POST',
      body: {
        name: 'Eve Sensitive Tester',
        email: `eve.sim.${Date.now()}@homelyhub.test`,
        password: env.demoUserPassword,
      },
    });
    assert.equal(reg.status, 201);
    const token = reg.data.token;

    const responses = [];
    for (let i = 0; i < 36; i += 1) {
      const pathTarget = i % 2 === 0 ? '/api/demo/profile' : '/api/demo/bookings';
      const r = await apiCall(baseUrl, pathTarget, { token });
      responses.push(r);
    }

    const flaggedOrRestricted = responses.filter(
      (r) => r.action === 'FLAG' || r.action === 'RESTRICT' || r.action === 'BLOCK'
    );
    const restricted = responses.filter((r) => r.status === 403 || r.action === 'RESTRICT');
    assert(
      flaggedOrRestricted.length >= 1 && restricted.length >= 1,
      'Scenario 5 excessive sensitive access must flag and restrict sensitive operations'
    );

    results.push({
      scenario: '5. Excessive Sensitive Endpoint Access (Eve)',
      requests: responses.length,
      flaggedOrRestricted: flaggedOrRestricted.length,
      restricted403s: restricted.length,
      maxRisk: Math.max(...responses.map((r) => r.riskScore)),
      passed: restricted.length >= 1,
    });
  }

  // 6. Repeated Failed Requests (Brute-force login spray with spoofed X-Forwarded-For headers)
  {
    const responses = [];
    for (let i = 0; i < 8; i += 1) {
      const r = await apiCall(baseUrl, '/api/demo/auth/login', {
        method: 'POST',
        headers: { 'X-Forwarded-For': `198.51.100.${i + 10}` },
        body: { email: 'alice@homelyhub.test', password: `wrong-pass-${i}` },
      });
      responses.push(r);
    }
    const blocked = responses.filter((r) => r.status === 429 && r.action === 'BLOCK');
    assert(blocked.length >= 1, 'Scenario 6 repeated failed requests must trigger 429 BLOCK');

    results.push({
      scenario: '6. Repeated Failed Requests (Brute Force)',
      requests: responses.length,
      authFailures: responses.filter((r) => r.status === 401).length,
      ruleBlocks: blocked.length,
      passed: blocked.length >= 1,
    });
  }

  // Final Overview Verification
  const overview = await apiCall(baseUrl, '/api/security/overview', {
    token: adminToken,
  });
  assert.equal(overview.status, 200);
  assert(overview.data.summary.allowedAnomalousRequests > 0, 'Overview must track allowed anomalous requests');
  assert(overview.data.summary.groupedAlertsCount > 0, 'Overview must track grouped alerts');

  console.log('=== Simulation Results Summary ===');
  console.table(results);
  console.log('=== Backend Security Overview ===');
  console.log(JSON.stringify(overview.data.summary, null, 2));
  console.log('=== ML Status Breakdown ===');
  console.log(JSON.stringify(overview.data.mlStatusBreakdown, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  const embedded = args.includes('--embedded');
  const urlIdx = args.indexOf('--base-url');
  const targetUrl = urlIdx !== -1 ? args[urlIdx + 1] : 'http://127.0.0.1:5000';

  if (!embedded) {
    await runSimulations(targetUrl);
    return;
  }

  const mlDir = path.resolve(__dirname, '../../ml-service');
  const pyExe = path.join(mlDir, '.venv', 'Scripts', 'python.exe');
  const mlPort = 18000;
  env.mlServiceUrl = `http://127.0.0.1:${mlPort}`;

  const mlProc = spawn(
    pyExe,
    ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(mlPort)],
    { cwd: mlDir, stdio: 'pipe' }
  );

  let server;
  try {
    await waitForHealth(env.mlServiceUrl, 20000);
    await connectDatabase({ useInMemory: true });
    await getSecurityConfig();
    await seedDemoDatabase();

    const app = createApp();
    const baseUrl = await new Promise((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        resolve(`http://127.0.0.1:${addr.port}`);
      });
    });

    await runSimulations(baseUrl);
  } catch (err) {
    console.error('Simulation error:', err);
    process.exitCode = 1;
  } finally {
    await sleep(300);
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    await disconnectDatabase();
    mlProc.kill();
  }
}

main();
