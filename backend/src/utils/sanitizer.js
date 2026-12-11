const env = require('../config/env');

const SENSITIVE_KEYS = new Set([
  'password',
  'pass',
  'passwd',
  'pwd',
  'token',
  'accesstoken',
  'refreshtoken',
  'authorization',
  'auth',
  'secret',
  'jwt',
  'cookie',
  'set-cookie',
  'cardnumber',
  'card_number',
  'cvv',
  'cvc',
  'pan',
  'creditcard',
  'bankaccount',
  'iban',
  'ssn',
]);

/**
 * Recursively redact sensitive fields (passwords, tokens, payment data)
 * so they are never persisted in logs or incidents.
 */
function sanitizeObject(value, depth = 0) {
  if (depth > 5 || value === null || value === undefined) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeObject(item, depth + 1));
  }
  if (typeof value === 'object') {
    const cleaned = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        cleaned[k] = '[REDACTED]';
      } else {
        cleaned[k] = sanitizeObject(v, depth + 1);
      }
    }
    return cleaned;
  }
  return value;
}

/**
 * Strip query strings from raw paths to avoid logging secret query params.
 */
function sanitizePath(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '/';
  return rawUrl.split('?')[0] || '/';
}

/**
 * Normalize IPv6-mapped IPv4 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1).
 */
function normalizeIp(ip) {
  if (!ip || typeof ip !== 'string') return '127.0.0.1';
  const trimmed = ip.trim();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

/**
 * Extract client IP safely without trusting spoofable forwarding headers
 * unless TRUST_PROXY=true and the direct peer socket is a trusted proxy.
 */
function extractClientIp(req) {
  const peerRaw = req.socket?.remoteAddress || req.connection?.remoteAddress || req.ip || '127.0.0.1';
  const peerIp = normalizeIp(peerRaw);

  if (env.trustProxy) {
    const isTrustedPeer =
      env.trustedProxyIps.includes(peerRaw) || env.trustedProxyIps.includes(peerIp);
    if (isTrustedPeer) {
      const fwd = req.headers['x-forwarded-for'];
      if (typeof fwd === 'string' && fwd.trim()) {
        const firstHop = fwd.split(',')[0].trim();
        if (firstHop && /^[a-fA-F0-9.:]{3,45}$/.test(firstHop)) {
          return normalizeIp(firstHop);
        }
      }
    }
  }

  return peerIp;
}

module.exports = {
  SENSITIVE_KEYS,
  sanitizeObject,
  sanitizePath,
  normalizeIp,
  extractClientIp,
};
