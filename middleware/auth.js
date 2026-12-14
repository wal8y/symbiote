const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const userService = require('../services/userService');

const WEAK_SECRETS = new Set([
  'super-secret-key-for-dev',
  'super-secret-key-change-this-in-production',
  'change-me-use-openssl-rand-hex-32',
  'change-me-to-a-strong-password',
]);

function loadJwtSecret() {
  const fromEnv = process.env.JWT_SECRET || '';
  if (fromEnv.length >= 32 && !WEAK_SECRETS.has(fromEnv)) return fromEnv;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('Set JWT_SECRET to a random string of at least 32 characters');
  }

  const file = path.join(process.cwd(), 'data', '.jwt-secret');
  try {
    const existing = fs.readFileSync(file, 'utf8').trim();
    if (existing.length >= 32) return existing;
  } catch (_) { /* generate below */ }

  const generated = crypto.randomBytes(32).toString('hex');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, generated, { mode: 0o600 });
  console.warn('  ⚠️  JWT_SECRET is missing or a known default. Wrote a local secret to data/.jwt-secret');
  return generated;
}

const JWT_SECRET = loadJwtSecret();

function signToken(user) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      role: user.role,
      name: user.name,
    },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function setAuthCookie(res, token) {
  const isProd = process.env.NODE_ENV === 'production';
  res.cookie('auth_token', token, {
    httpOnly: true,
    secure: isProd,
    sameSite: isProd ? 'strict' : 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

/**
 * Auth Middleware — protects dashboard routes
 */
const authenticate = (req, res, next) => {
  const token = req.cookies.auth_token;

  if (!token) {
    if (req.xhr || req.path.startsWith('/api/')) {
      return res.status(401).json({ success: false, error: 'Unauthorized' });
    }
    return res.redirect('/login.html');
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = {
      id: decoded.sub,
      email: decoded.email,
      role: decoded.role,
      name: decoded.name || decoded.email,
      username: decoded.email,
    };
    next();
  } catch (err) {
    res.clearCookie('auth_token');
    if (req.xhr || req.path.startsWith('/api/')) {
      return res.status(401).json({ success: false, error: 'Session expired' });
    }
    return res.redirect('/login.html');
  }
};

const requireAdmin = (req, res, next) => {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Admin access required' });
  }
  next();
};

const requireRole = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) {
    return res.status(403).json({ success: false, error: 'Insufficient permissions' });
  }
  next();
};

/**
 * Redirect to setup when no users exist (HTML routes).
 */
const redirectIfNeedsSetup = async (req, res, next) => {
  try {
    if (await userService.needsSetup()) {
      return res.redirect('/setup.html');
    }
  } catch (_) {
    /* continue — DB may be down */
  }
  next();
};

module.exports = {
  authenticate,
  requireAdmin,
  requireRole,
  redirectIfNeedsSetup,
  signToken,
  setAuthCookie,
  JWT_SECRET,
};
