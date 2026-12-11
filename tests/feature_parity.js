const assert = require('assert');
const path = require('path');
const { execFileSync } = require('child_process');
const { extractUserFeatures, FEATURE_NAMES } = require('../backend/src/engines/featureExtractor');

const refTime = 1796126400; // 2026-12-01T12:00:00Z in seconds
const sampleLogs = [
  {
    timestamp: new Date((refTime - 180) * 1000).toISOString(),
    endpoint: '/api/demo/properties',
    method: 'GET',
    statusCode: 200,
    responseTimeMs: 42.5,
    resourceId: null,
  },
  {
    timestamp: new Date((refTime - 120) * 1000).toISOString(),
    endpoint: '/api/demo/properties/:id',
    method: 'GET',
    statusCode: 200,
    responseTimeMs: 55.0,
    resourceId: 'prop_101',
  },
  {
    timestamp: new Date((refTime - 90) * 1000).toISOString(),
    endpoint: '/api/demo/properties/:id',
    method: 'GET',
    statusCode: 404,
    responseTimeMs: 31.2,
    resourceId: 'prop_999',
  },
  {
    timestamp: new Date((refTime - 45) * 1000).toISOString(),
    endpoint: '/api/demo/bookings',
    method: 'POST',
    statusCode: 201,
    responseTimeMs: 92.8,
    resourceId: null,
  },
  {
    timestamp: new Date((refTime - 15) * 1000).toISOString(),
    endpoint: '/api/demo/bookings/:id/cancel',
    method: 'POST',
    statusCode: 200,
    responseTimeMs: 74.0,
    resourceId: 'book_101',
  },
  // Out-of-window log (should be excluded by both Python & JS)
  {
    timestamp: new Date((refTime - 400) * 1000).toISOString(),
    endpoint: '/api/demo/profile',
    method: 'GET',
    statusCode: 200,
    responseTimeMs: 100.0,
    resourceId: null,
  },
];

const jsFeatures = extractUserFeatures(sampleLogs, 300, refTime);

const mlDir = path.resolve(__dirname, '../ml-service');
const pyExe = path.join(mlDir, '.venv', 'Scripts', 'python.exe');
const pyScript = `
import json, sys
from app.feature_extractor import extract_user_features
payload = json.loads(sys.stdin.read())
res = extract_user_features(payload["logs"], window_seconds=300, reference_time=payload["refTime"])
print(json.dumps(res))
`;

const pyOut = execFileSync(pyExe, ['-c', pyScript], {
  cwd: mlDir,
  input: JSON.stringify({ logs: sampleLogs, refTime }),
  encoding: 'utf-8',
});

const pyFeatures = JSON.parse(pyOut);

for (const name of FEATURE_NAMES) {
  const diff = Math.abs(jsFeatures[name] - pyFeatures[name]);
  assert(
    diff < 1e-5,
    `Parity mismatch for ${name}: JS=${jsFeatures[name]} vs Python=${pyFeatures[name]}`
  );
}

console.log('Feature extraction parity PASSED across all 11 features:');
console.log(jsFeatures);
