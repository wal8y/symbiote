const { redact } = require('../utils/redact');
const EventEmitter = require('events');
const crypto = require('crypto');
const logAiService = require('../services/logAiService');
const geoService = require('../services/geoService');

const logEmitter = new EventEmitter();
logEmitter.setMaxListeners(50);

class RequestLogger {
  static logs = [];
  static maxLogs = parseInt(process.env.LOG_MAX_ENTRIES || '2000', 10);

  static async logRequest(req, res, responseData = null, startTime = Date.now()) {
    const path = req.path || req.originalUrl?.split('?')[0];
    const ip = geoService.normalizeIp(
      req.ip || req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.connection?.remoteAddress
    );
    const geo = geoService.trackRequest(req, {
      method: req.method,
      path,
      statusCode: res.statusCode,
      responseTime: Date.now() - startTime,
    });

    const logEntry = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      method: req.method,
      path,
      ip,
      geo: {
        lat: geo.lat,
        lon: geo.lon,
        city: geo.city,
        country: geo.country,
        region: geo.region,
        private: geo.private,
      },
      userAgent: req.get('user-agent'),
      statusCode: res.statusCode,
      responseTime: Date.now() - startTime,
      requestBody: req.body ? JSON.stringify(redact(req.body)).substring(0, 500) : null,
      responseSize: responseData ? JSON.stringify(responseData).length : null,
      aiAnalysis: null,
      aiStatus: 'pending',
    };

    RequestLogger.logs.unshift(logEntry);
    if (RequestLogger.logs.length > RequestLogger.maxLogs) {
      RequestLogger.logs = RequestLogger.logs.slice(0, RequestLogger.maxLogs);
    }

    logEmitter.emit('log', logEntry);

    if (logAiService.shouldAnalyze(logEntry)) {
      logEntry.aiStatus = 'queued';
      logAiService.enqueue(logEntry);
    } else {
      logEntry.aiStatus = 'skipped';
    }

    return logEntry;
  }

  static getLogs(limit = 50) {
    return RequestLogger.logs.slice(0, limit);
  }

  static getById(id) {
    return RequestLogger.logs.find((l) => l.id === id) || null;
  }

  static clearLogs() {
    RequestLogger.logs = [];
  }

  static getFilteredLogs(filter = {}) {
    let filtered = [...RequestLogger.logs];
    if (filter.method) filtered = filtered.filter((l) => l.method === filter.method);
    if (filter.path) filtered = filtered.filter((l) => l.path?.includes(filter.path));
    if (filter.statusCode) filtered = filtered.filter((l) => l.statusCode === parseInt(filter.statusCode, 10));
    if (filter.aiOnly === 'true') filtered = filtered.filter((l) => l.aiAnalysis);
    if (filter.risk) filtered = filtered.filter((l) => l.aiAnalysis?.riskLevel === filter.risk);
    return filtered;
  }

  static on(event, fn) { logEmitter.on(event, fn); }
  static off(event, fn) { logEmitter.off(event, fn); }
  static emit(event, data) { logEmitter.emit(event, data); }

  static middleware() {
    return async (req, res, next) => {
      const startTime = Date.now();
      const originalJson = res.json;
      const originalSend = res.send;
      let responseSent = false;

      res.json = function (data) {
        if (!responseSent) {
          RequestLogger.logRequest(req, res, data, startTime);
          responseSent = true;
        }
        return originalJson.call(this, data);
      };

      res.send = function (data) {
        if (!responseSent) {
          RequestLogger.logRequest(req, res, data, startTime);
          responseSent = true;
        }
        return originalSend.call(this, data);
      };

      next();
    };
  }
}

logAiService.on('analyzed', ({ logId, analysis }) => {
  const log = RequestLogger.logs.find((l) => l.id === logId);
  if (log) {
    log.aiAnalysis = analysis;
    log.aiStatus = 'complete';
    logEmitter.emit('ai-analyzed', { logId, analysis, log });
  }
});

module.exports = RequestLogger;
