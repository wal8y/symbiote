const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const createProtectionMiddleware = require('../middleware/protection');

function startProxy({ upstream, port, serviceName }) {
  if (!upstream) return Promise.resolve(null);
  const listenPort = parseInt(port || process.env.PROXY_PORT || '8080', 10);
  const dashboardPort = parseInt(process.env.PORT || process.env.GHOST_PORT || '3001', 10);
  if (listenPort === dashboardPort) {
    throw new Error(`Proxy port ${listenPort} is the dashboard port. Set PROXY_PORT to a different port.`);
  }

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: process.env.BODY_LIMIT || '1mb' }));
  app.get('/health', (_req, res) => {
    res.json({ status: 'OK', service: 'venom-proxy', upstream, serviceName });
  });
  app.use(createProtectionMiddleware({
    serviceName: serviceName || process.env.SERVICE_NAME || 'upstream',
    recordEvents: true,
    allowlist: ['/health'],
  }));
  app.use(createProxyMiddleware({
    target: upstream,
    changeOrigin: true,
    on: {
      proxyReq: (proxyReq, req) => {
        if (!req.body || typeof req.body !== 'object' || !Object.keys(req.body).length) return;
        const bodyData = JSON.stringify(req.body);
        proxyReq.setHeader('Content-Length', Buffer.byteLength(bodyData));
        proxyReq.write(bodyData);
      },
      error: (_err, _req, res) => {
        if (res.headersSent || typeof res.status !== 'function') return;
        res.status(502).json({ success: false, error: 'Upstream backend unavailable' });
      },
    },
  }));

  return new Promise((resolve, reject) => {
    const server = app.listen(listenPort, '0.0.0.0', () => resolve(server));
    server.on('error', reject);
  });
}

module.exports = { startProxy };
