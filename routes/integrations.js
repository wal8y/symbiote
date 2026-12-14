const express = require('express');
const router = express.Router();
const alertService = require('../services/alertService');
const auditService = require('../services/auditService');
const { assertUrl } = require('../utils/validate');

const webhookService = require('../services/webhookService');

router.get('/webhooks', async (req, res, next) => {
  try {
    const data = await webhookService.list();
    res.json({ success: true, data });
  } catch (err) { next(err); }
});

router.post('/webhooks', async (req, res, next) => {
  try {
    const { name, url, events = ['alert.created'] } = req.body;
    if (!name || !url) return res.status(400).json({ success: false, error: 'name and url required' });
    assertUrl(url, 'Webhook URL');
    const created = await webhookService.create({ name, url, events });
    res.status(201).json({ success: true, data: created });
  } catch (err) {
    if (err.message && !err.statusCode) {
      return res.status(400).json({ success: false, error: err.message });
    }
    next(err);
  }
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
      explanation: description,
    });
    await auditService.log({ action: 'integration.ingest', actor: 'webhook', resourceType: 'alert', resourceId: alert?.id });
    res.status(201).json({ success: true, data: alert });
  } catch (err) { next(err); }
});

module.exports = router;
