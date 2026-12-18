const express = require('express');
const rateLimit = require('express-rate-limit');
const accessKey = require('../lib/accessKey');

const ROUTE = '/symbioticdashboard';

async function findAdminByEmail(email) {
  const { User } = require('../models');
  const user = await User.findOne({ where: { email } });
  if (!user || !user.active || user.role !== 'admin') return null;
  return user.toJSON ? user.toJSON() : user;
}

function defaultSignIn(res, user, secure) {
  const { signToken, setAuthCookie } = require('../middleware/auth');
  setAuthCookie(res, signToken(user), { sameSite: 'strict', secure });
}

function createAccessKeyRouter(options = {}) {
  const keyFile = options.keyFile || (() => accessKey.defaultKeyFile());
  const findUser = options.findUser || findAdminByEmail;
  const signIn = options.signIn || defaultSignIn;
  const now = options.now || (() => Date.now());
  const max = options.rateLimitMax ?? parseInt(process.env.ACCESS_KEY_RATE_LIMIT_MAX || '10', 10);

  const router = express.Router();
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    handler: (req, res) => res.status(429).type('text/plain').send('Too many requests'),
  });

  const deny = (res) => res.status(404).type('text/plain').send('Not found');

  router.get(ROUTE, (req, res, next) => {
    res.set({
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store, max-age=0',
      Pragma: 'no-cache',
      'X-Robots-Tag': 'noindex, nofollow',
    });
    next();
  }, limiter, async (req, res, next) => {
    try {
      const supplied = typeof req.query.key === 'string' ? req.query.key : '';
      const claim = accessKey.consumeKey(supplied, { file: keyFile(), now: now() });
      if (!claim) return deny(res);
      const user = await findUser(claim.email);
      if (!user) return deny(res);
      const secure = Boolean(req.secure || process.env.NODE_ENV === 'production');
      signIn(res, user, secure);
      res.redirect(303, '/');
    } catch (err) {
      next(err);
    }
  });

  router.all(ROUTE, (req, res) => deny(res));
  return router;
}

module.exports = { createAccessKeyRouter, ROUTE };
