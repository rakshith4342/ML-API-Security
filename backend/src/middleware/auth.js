const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const env = require('../config/env');
const { extractClientIp } = require('../utils/sanitizer');

function parseBearerToken(req) {
  const header = req.headers.authorization;
  if (typeof header === 'string' && header.startsWith('Bearer ')) {
    return header.slice(7).trim();
  }
  return null;
}

/**
 * Populate req.user if a valid JWT is provided, without rejecting anonymous requests.
 * Attaches req.jwtError if a malformed/expired token was supplied.
 */
function extractUserFromJwt(req, _res, next) {
  const token = parseBearerToken(req);
  const ip = extractClientIp(req);
  const headerSid = req.headers['x-session-id'];

  if (token) {
    try {
      const decoded = jwt.verify(token, env.jwtSecret);
      req.user = {
        userId: String(decoded.userId || decoded.sub),
        email: decoded.email || null,
        role: decoded.role || 'user',
        sessionId: String(decoded.sid || headerSid || `sess_${decoded.userId}`),
      };
    } catch (err) {
      req.user = null;
      req.jwtError = err.message || 'Invalid or expired token';
    }
  } else {
    req.user = null;
  }

  req.sessionId =
    req.user?.sessionId ||
    (typeof headerSid === 'string' && headerSid.trim() ? headerSid.trim() : `anon_${ip}`);

  next();
}

/**
 * Enforce authenticated access. Must run after extractUserFromJwt.
 */
function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({
      error: 'Authentication required',
      detail: req.jwtError || 'Missing Bearer token',
    });
  }
  return next();
}

/**
 * Enforce role-based access control.
 */
function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        error: 'Forbidden',
        detail: `Required role: ${allowedRoles.join(' or ')}`,
      });
    }
    return next();
  };
}

function issueJwtToken({ userId, email, role, sessionId }) {
  const sid = sessionId || `sess_${uuidv4()}`;
  return {
    token: jwt.sign(
      { userId: String(userId), email, role, sid },
      env.jwtSecret,
      { expiresIn: env.jwtExpiresIn }
    ),
    sessionId: sid,
  };
}

module.exports = {
  extractUserFromJwt,
  requireAuth,
  requireRole,
  issueJwtToken,
};
