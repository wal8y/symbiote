const { redact } = require('../utils/redact');
const crypto = require('crypto');

class RouteLogger {
  constructor() {
    this.routes = new Map();
    this.logs = [];
    this.maxLogs = 1000;
  }

  registerRoute(method, path, options = {}) {
    const key = `${method}:${path}`;
    
    if (!this.routes.has(key)) {
      console.log(`[RouteLogger] Registering route: ${method} ${path}`);
      this.routes.set(key, {
        method,
        path,
        registeredAt: new Date(),
        requestCount: 0,
        options,
      });
    }
  }

  updateRouteFromRequest(req) {
    const method = req.method;
    const path = this.extractRoutePath(req);
    const key = `${method}:${path}`;
    
    if (!this.routes.has(key)) {
      this.registerRoute(method, path, {});
    }
    
    const route = this.routes.get(key);
    if (route) {
      route.requestCount++;
      route.lastRequest = new Date();
    }
    
    return key;
  }

  extractRoutePath(req) {
    let path = req.originalUrl || req.url || req.path;
    
    const queryIndex = path.indexOf('?');
    if (queryIndex !== -1) {
      path = path.substring(0, queryIndex);
    }
    
    return path;
  }

  logRequest(req, res, analysis) {
    this.updateRouteFromRequest(req);
    
    const log = {
      id: crypto.randomUUID(),
      timestamp: new Date(),
      method: req.method,
      path: this.extractRoutePath(req),
      fullUrl: req.originalUrl || req.url,
      ip: this.extractIp(req),
      userAgent: req.headers['user-agent'] || 'unknown',
      
      query: req.query,
      params: req.params,
      body: this.sanitizeBody(req.body),
      headers: this.sanitizeHeaders(req.headers),
      
      statusCode: res.statusCode,
      
      riskScore: analysis?.riskScore || 0,
      threatLevel: analysis?.threatLevel || 'none',
      blocked: analysis?.blocked || false,
      anomalies: analysis?.anomalies || [],
      
      clientDNA: req.clientDNA || 'unknown',
    };

    this.logs.unshift(log);
    
    if (this.logs.length > this.maxLogs) {
      this.logs = this.logs.slice(0, this.maxLogs);
    }

    return log;
  }

  getRoutes() {
    return Array.from(this.routes.values());
  }

  getLogs(filters = {}) {
    let filtered = [...this.logs];

    if (filters.method) {
      filtered = filtered.filter(log => log.method === filters.method);
    }

    if (filters.path) {
      filtered = filtered.filter(log => log.path.includes(filters.path));
    }

    if (filters.ip) {
      filtered = filtered.filter(log => log.ip === filters.ip);
    }

    if (filters.blocked !== undefined) {
      filtered = filtered.filter(log => log.blocked === filters.blocked);
    }

    if (filters.minRiskScore) {
      filtered = filtered.filter(log => log.riskScore >= filters.minRiskScore);
    }

    const limit = filters.limit || 100;
    const offset = filters.offset || 0;

    return {
      total: filtered.length,
      logs: filtered.slice(offset, offset + limit),
    };
  }

  getStats() {
    const totalRequests = this.logs.length;
    const blockedRequests = this.logs.filter(log => log.blocked).length;
    const highRiskRequests = this.logs.filter(log => log.riskScore >= 70).length;
    
    const uniqueIPs = new Set(this.logs.map(log => log.ip)).size;
    const uniquePaths = new Set(this.logs.map(log => log.path)).size;

    const methodCounts = {};
    this.logs.forEach(log => {
      methodCounts[log.method] = (methodCounts[log.method] || 0) + 1;
    });

    return {
      totalRequests,
      blockedRequests,
      highRiskRequests,
      uniqueIPs,
      uniquePaths,
      methodCounts,
      registeredRoutes: this.routes.size,
    };
  }

  extractIp(req) {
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

  sanitizeBody(body) {
    return redact(body);
  }

  sanitizeHeaders(headers) {
    const sanitized = { ...headers };
    const sensitiveHeaders = ['authorization', 'cookie', 'x-api-key'];

    for (const key of Object.keys(sanitized)) {
      if (sensitiveHeaders.includes(key.toLowerCase())) {
        sanitized[key] = '***REDACTED***';
      }
    }

    return sanitized;
  }

  clearLogs() {
    this.logs = [];
  }
}

const routeLogger = new RouteLogger();

module.exports = routeLogger;
