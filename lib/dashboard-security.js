const rateLimit = require('express-rate-limit');

function getClientIp(req) {
  return (
    req.headers['cf-connecting-ip'] ||
    req.headers['x-real-ip'] ||
    req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
    req.connection?.remoteAddress ||
    req.socket?.remoteAddress ||
    req.ip ||
    'unknown'
  );
}

function isIpAllowed(ip, whitelist) {
  if (!whitelist || whitelist.length === 0) {
    return true;
  }
  
  const normalizedIp = ip === '::1' || ip === '::ffff:127.0.0.1' ? '127.0.0.1' : ip;
  
  return whitelist.some(allowedIp => {
    if (normalizedIp === allowedIp) return true;
    
    if (allowedIp.includes('/')) {
      const [network, bits] = allowedIp.split('/');
      return normalizedIp.startsWith(network.split('.').slice(0, parseInt(bits) / 8).join('.'));
    }
    
    if (allowedIp.includes('*')) {
      const pattern = allowedIp.replace(/\*/g, '\\d+').replace(/\./g, '\\.');
      return new RegExp(`^${pattern}$`).test(normalizedIp);
    }
    
    return false;
  });
}

function ipWhitelistMiddleware(config) {
  return (req, res, next) => {
    if (config.dashboardPublic || !config.dashboardIpWhitelist || config.dashboardIpWhitelist.length === 0) {
      return next();
    }
    
    const clientIp = getClientIp(req);
    
    if (!isIpAllowed(clientIp, config.dashboardIpWhitelist)) {
      console.warn(`[GhostTrace] Blocked dashboard access from ${clientIp}`);
      return res.status(403).json({
        success: false,
        error: 'Access denied: IP not whitelisted',
        message: 'This dashboard is private. Contact the administrator for access.',
      });
    }
    
    next();
  };
}

function createDashboardRateLimiter(config) {
  const limit = config.dashboardRateLimit ?? 100;

  if (limit <= 0) {
    return (_req, _res, next) => next();
  }

  return rateLimit({
    windowMs: 15 * 60 * 1000,
    max: limit,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: 'Too many requests to dashboard',
      message: 'Please try again later.',
    },
    skip: (req) => {
      return /\.(css|js|png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot)$/i.test(req.path);
    },
  });
}

function dashboardSecurity(config) {
  const ipWhitelist = ipWhitelistMiddleware(config);
  const rateLimiter = createDashboardRateLimiter(config);
  
  return (req, res, next) => {
    ipWhitelist(req, res, (err) => {
      if (err) return next(err);
      
      rateLimiter(req, res, next);
    });
  };
}

module.exports = {
  dashboardSecurity,
  ipWhitelistMiddleware,
  createDashboardRateLimiter,
  getClientIp,
  isIpAllowed,
};
