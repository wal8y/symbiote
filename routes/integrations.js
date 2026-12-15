const express = require('express');
const router = express.Router();
const alertService = require('../services/alertService');
const auditService = require('../services/auditService');
const { assertUrl } = require('../utils/validate');
const webhookService = require('../services/webhookService');
const { catalog, getKind } = require('../lib/destinations');

router.get('/catalog', (req, res) => {
  res.json({ success: true, data: catalog() });
});

router.get('/webhooks', async (req, res, next) => {
  try {
    const data = await webhookService.list();
    res.json({ success: true, data });
  } catch (err) { next(err); }
});

router.post('/webhooks', async (req, res, next) => {
  try {
    const kind = req.body.kind || 'webhook';
    const spec = getKind(kind);
    if (!spec) return res.status(400).json({ success: false, error: 'Unknown integration' });
    let url = req.body.url || spec.defaultUrl || '';
    if (url) url = assertUrl(url, 'URL');
    const created = await webhookService.create({
      name: req.body.name,
      url,
      kind,
      events: req.body.events,
      config: req.body.config,
      secret: req.body.secret,
    });
    res.status(201).json({ success: true, data: created });
  } catch (err) {
    if (err.statusCode) return res.status(err.statusCode).json({ success: false, error: err.message });
    if (err.message) return res.status(400).json({ success: false, error: err.message });
    next(err);
  }
});

router.delete('/webhooks/:id', async (req, res, next) => {
  try {
    await webhookService.remove(req.params.id);
    res.json({ success: true });
  } catch (err) {
    if (err.statusCode) return res.status(err.statusCode).json({ success: false, error: err.message });
    next(err);
  }
});

router.post('/webhooks/:id/test', async (req, res, next) => {
  try {
    await webhookService.sendTest(req.params.id);
    res.json({ success: true });
  } catch (err) {
    if (err.statusCode) return res.status(err.statusCode).json({ success: false, error: err.message });
    next(err);
  }
});

router.post('/enrich', async (req, res, next) => {
  try {
    const ip = String(req.body.ip || '').trim();
    if (!isIp(ip)) return res.status(400).json({ success: false, error: 'A public IP address is required' });
    const data = await webhookService.enrich(ip);
    res.json({ success: true, data });
  } catch (err) { next(err); }
});

router.post('/ingest', async (req, res, next) => {
  try {
    const { title, severity, description, ip, metadata } = req.body;
    const alert = await alertService.createFromDetection({
      activity: {
        ipAddress: ip,
        metadata,
        activityType: 'external_ingest',
        service: req.body.service || 'external',
        endpoint: req.body.path || '/ingest',
        source: 'api',
      },
      anomalies: [{ type: 'external_alert', severity: severity || 'medium' }],
      riskScore: severity === 'critical' ? 90 : 50,
      profileKey: ip || 'external',
      explanation: description || title,
    });
    await auditService.log({ action: 'integration.ingest', actor: 'webhook', resourceType: 'alert', resourceId: alert?.id });
    res.status(201).json({ success: true, data: alert });
  } catch (err) { next(err); }
});

function isIp(ip) {
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return ip.split('.').every((part) => Number(part) <= 255);
  }
  return /^[0-9a-f:]{2,39}$/i.test(ip) && ip.includes(':');
}

module.exports = router;
