require('dotenv').config();
require('./lib/loadConfig').applyFileConfig();
const express    = require('express');
const cors       = require('cors');
const helmet     = require('helmet');
const rateLimit  = require('express-rate-limit');
const path       = require('path');
const cookieParser = require('cookie-parser');
const { createProxyMiddleware } = require('http-proxy-middleware');

const threatDetectionRoutes    = require('./routes/threatDetection');
const behavioralTrackingRoutes = require('./routes/behavioralTracking');
const loggerRoutes             = require('./routes/logger');
const dataSourceRoutes         = require('./routes/datasources');
const geoRoutes                = require('./routes/geo');
const labRoutes                = require('./routes/lab');
const dbConnector              = require('./core/dbConnector');
const alertRoutes              = require('./routes/alerts');
const incidentRoutes           = require('./routes/incidents');
const huntRoutes               = require('./routes/hunt');
const policyRoutes             = require('./routes/policies');
const auditRoutes              = require('./routes/audit');
const socRoutes                = require('./routes/soc');
const integrationRoutes        = require('./routes/integrations');
const aiRoutes                 = require('./routes/ai');
const mcpRoutes                = require('./routes/mcp');
const coreRoutes               = require('./routes/core');
const prefsRoutes              = require('./routes/prefs');
const { versionRouter, arcadeRouter } = require('./routes/arcadePlay');
const { errorHandler }         = require('./middleware/errorHandler');
const { apiNotFound }          = require('./middleware/notFound');
const { validateEnvironment }  = require('./config/security');
const { wrapRouter }           = require('./utils/wrapRouter');
const RequestLogger            = require('./middleware/requestLogger');
const createProtectionMiddleware = require('./middleware/protection');
const authRoutes = require('./routes/auth');
const { createAccessKeyRouter } = require('./routes/accessKey');
const eventRoutes = require('./routes/events');
const { authenticate, redirectIfNeedsSetup, requireRole } = require('./middleware/auth');

const { connectDB, isDbReady } = require('./config/database');

const app = express();
const PORT = parseInt(process.env.PORT || '3001', 10);
const HOST = process.env.HOST || '0.0.0.0';
const TARGET_ORIGIN = process.env.TARGET_ORIGIN || '';
const NODE_ENV = process.env.NODE_ENV || 'development';

const requireWriteRole = (roles) => (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  return requireRole(...roles)(req, res, next);
};

if (process.env.TRUST_PROXY === 'true') {
  app.set('trust proxy', 1);
}

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com', 'https://cdnjs.cloudflare.com', 'https://cdn.jsdelivr.net'],
      fontSrc: ["'self'", 'data:', 'https://fonts.gstatic.com', 'https://cdnjs.cloudflare.com'],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'", process.env.PUBLIC_URL || `http://localhost:${PORT}`, 'ws://localhost:*', 'wss://*'],
      upgradeInsecureRequests: null,
    },
  },
  hsts: NODE_ENV === 'production' ? { maxAge: 15552000, includeSubDomains: true } : false,
  crossOriginEmbedderPolicy: false,
}));

app.use(cors({
  origin: (process.env.ALLOWED_ORIGINS || '*').split(','),
  credentials: true,
}));

const apiRateLimitMax = parseInt(process.env.API_RATE_LIMIT_MAX || '500', 10);
if (apiRateLimitMax > 0) {
  app.use('/api/', rateLimit({
    windowMs: 15 * 60 * 1000,
    max: apiRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, error: 'Too many requests, please try again later.' },
  }));
}

app.use(express.json({ limit: process.env.BODY_LIMIT || '1mb' }));
app.use(express.urlencoded({ extended: true, limit: process.env.BODY_LIMIT || '1mb' }));
app.use(cookieParser());
app.use(createAccessKeyRouter());

app.use(RequestLogger.middleware());

app.use(createProtectionMiddleware({
  enableAnalysis:    true,
  blockOnThreat:     process.env.BLOCK_ON_THREAT !== 'false',
  riskBlockThreshold: parseInt(process.env.BLOCK_RISK_THRESHOLD || '70', 10),
  rateLimitPerWindow: parseInt(process.env.RATE_LIMIT || '120', 10),
  explainOnBlock:    true,
  allowlist: [
    '/health',
    '/favicon.ico',
    '/api/auth/login',
    '/api/auth/setup',
    '/api/auth/setup-status',
    '/setup.html',
    '/api/ai/status',
    '/api/dna',
    '/api/behavior/track',
    '/login.html',
    /^\/api\/(soc|alerts|incidents|hunt|policies|audit|threats|logger|sources|integrations|ai|mcp|core|geo|lab|prefs)\//,
    '/api/version',
    /^\/arcade-play\/(hexworm|volley|stackfall)$/,
    '/api/geo/stream',
    '/api/logger/logs/live',
    '/api/threats/feed',
    '/api/soc/feed',
    '/api/alerts/stream',
    '/api/sources/events/stream',
    /\.(css|js|html|png|jpeg|jpg|svg|ico|map|woff2?)$/,
    '/assets/',
    '/vendor/',
    '/api/v1/',
  ],
}));

app.use('/api/auth', authRoutes);
app.use('/api/v1', eventRoutes);

app.use('/api/behavior', wrapRouter(behavioralTrackingRoutes));

app.use('/api/soc', authenticate, wrapRouter(socRoutes));
app.use('/api/alerts', authenticate, requireWriteRole(['admin', 'analyst']), wrapRouter(alertRoutes));
app.use('/api/incidents', authenticate, requireWriteRole(['admin', 'analyst']), wrapRouter(incidentRoutes));
app.use('/api/hunt', authenticate, requireWriteRole(['admin', 'analyst']), wrapRouter(huntRoutes));
app.use('/api/policies', authenticate, requireRole('admin'), wrapRouter(policyRoutes));
app.use('/api/audit', authenticate, wrapRouter(auditRoutes));
app.use('/api/integrations', authenticate, requireRole('admin'), wrapRouter(integrationRoutes));
app.use('/api/ai', authenticate, requireRole('admin', 'analyst'), wrapRouter(aiRoutes));
app.use('/api/mcp', authenticate, requireRole('admin', 'analyst'), wrapRouter(mcpRoutes));
app.use('/api/core', authenticate, requireRole('admin', 'analyst'), wrapRouter(coreRoutes));
app.use('/api/threats', authenticate, requireWriteRole(['admin', 'analyst']), wrapRouter(threatDetectionRoutes));
app.use('/api/logger', authenticate, requireWriteRole(['admin', 'analyst']), wrapRouter(loggerRoutes));
app.use('/api/sources', authenticate, requireRole('admin'), wrapRouter(dataSourceRoutes));
app.use('/api/geo', authenticate, wrapRouter(geoRoutes));
app.use('/api/lab', authenticate, requireRole('admin', 'analyst'), wrapRouter(labRoutes));
app.use('/api/prefs', authenticate, wrapRouter(prefsRoutes));
app.use('/api/version', authenticate, versionRouter);
app.use('/arcade-play', authenticate, arcadeRouter);

app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.get('/setup.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'setup.html'));
});

app.get('/', redirectIfNeedsSetup, authenticate, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.get('/login.html', redirectIfNeedsSetup, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'login.html'));
});

app.get('/api/dna', (req, res) => {
  res.json({
    success: true,
    dna: req.clientDNA || null,
    dnaObj: req.clientDNAObj || null,
    analysis: req.protectionAnalysis || null,
  });
});

app.get('/health', async (req, res) => {
  const dbEnabled = process.env.DB_ENABLED !== 'false';
  const dbStatus = dbEnabled ? (isDbReady() ? 'up' : 'down') : 'disabled';
  const healthy = dbStatus !== 'down';
  let aiStatus = { configured: false };
  try {
    aiStatus = await require('./services/aiService').getStatus();
  } catch (_) {  }

  let version = '0.0.0';
  try {
    version = require('./package.json').version;
  } catch (_) {
  }
  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'OK' : 'DEGRADED',
    service: 'Symbiote',
    version,
    timestamp: new Date().toISOString(),
    uptime: process.uptime(),
    mode: NODE_ENV,
    checks: { database: dbStatus },
    ai: aiStatus,
  });
});

if (TARGET_ORIGIN) {
  app.use('/backend', createProxyMiddleware({
    target: TARGET_ORIGIN,
    changeOrigin: true,
    pathRewrite: { '^/backend': '' },
    on: {
      error: (err, req, res) => {
        res.status(502).json({ success: false, error: 'Upstream backend unavailable' });
      },
    },
  }));
}

app.get('*', redirectIfNeedsSetup, authenticate, (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  if (/\.[a-z0-9]{1,8}$/i.test(req.path)) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'), (err) => {
    if (err) next(err);
  });
});

app.use('/api', apiNotFound);
app.use(errorHandler);

async function start() {
  validateEnvironment();

  if (process.env.DB_ENABLED !== 'false') {
    await connectDB();
  }

  if (process.env.RESTORE_DATASOURCES !== 'false') {
    const restored = await dbConnector.restorePersisted();
    if (restored.length) {
      console.log(`  📡  Restored ${restored.filter((r) => r.ok).length}/${restored.length} data source(s)`);
    }
  }

  try {
    const removed = await require('./services/eventService').prune();
    if (removed) console.log(`  🧹  Pruned ${removed} event(s) past retention`);
  } catch (err) {
    console.warn(`  ⚠ Event retention prune failed: ${err.message}`);
  }

  const upstream = process.env.UPSTREAM_URL || TARGET_ORIGIN;
  let proxyServer = null;
  if (upstream && process.env.VENOM_PROXY !== 'false') {
    try {
      proxyServer = await require('./lib/proxyServer').startProxy({
        upstream,
        port: process.env.PROXY_PORT || '8080',
        serviceName: process.env.SERVICE_NAME || 'upstream',
      });
    } catch (err) {
      console.error(`  ❌ Proxy did not start: ${err.message}`);
    }
  }

  require('./services/coreAlertBridge').start();

  const server = app.listen(PORT, HOST, () => {
    const proxyPort = process.env.PROXY_PORT || '8080';
    console.log(`\n  Symbiote SOC`);
    console.log(`  ─────────────────────────────────────`);
    console.log(`  🌐  Dashboard:   http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT}`);
    console.log(`  🔒  Mode:        ${NODE_ENV}`);
    console.log(`  🗄️   Database:    ${process.env.DB_ENABLED === 'false' ? 'disabled' : isDbReady() ? 'connected' : 'unavailable'}`);
    console.log(`  🤖  AI:          ${process.env.GEMINI_API_KEY ? 'Gemini' : process.env.OLLAMA_ENABLED === 'true' ? 'Ollama' : 'Rule-based fallback'}`);
    if (proxyServer) {
      console.log(`  ➡️   Proxy:       http://localhost:${proxyPort} -> ${upstream}`);
    }
    console.log(`  ─────────────────────────────────────\n`);
  });

  const shutdown = (signal) => {
    console.log(`\n${signal} received — shutting down gracefully`);
    const closeProxy = proxyServer
      ? new Promise((resolve) => proxyServer.close(resolve))
      : Promise.resolve();
    closeProxy.finally(() => {
      server.close(() => {
        const { sequelize } = require('./config/database');
        sequelize.close().finally(() => process.exit(0));
      });
    });
    setTimeout(() => process.exit(1), 10000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

module.exports = app;
