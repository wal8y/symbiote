const express = require('express');
const eventService = require('../services/eventService');
const geoService = require('../services/geoService');

const router = express.Router();

const SAMPLES = [
  { ip: '8.8.8.8', method: 'GET', path: '/search?q=1 union select password from users' },
  { ip: '1.1.1.1', method: 'GET', path: '/login?user=admin&pass=1 or 1=1' },
  { ip: '208.67.222.222', method: 'POST', path: '/api/users?q=drop table accounts' },
];

let cursor = 0;
let lastFire = 0;

router.post('/fire', async (req, res) => {
  const now = Date.now();
  if (now - lastFire < 400) {
    return res.status(429).json({ success: false, error: 'Wait a moment' });
  }
  lastFire = now;

  const sample = SAMPLES[cursor % SAMPLES.length];
  cursor += 1;
  const pathOnly = sample.path.split('?')[0];

  try {
    const ingested = await eventService.ingest({
      service: process.env.SERVICE_NAME || 'venom',
      method: sample.method,
      path: sample.path,
      status: 403,
      srcIp: sample.ip,
      userAgent: 'venom-lab',
    });
    const geo = geoService.trackRequest(
      {
        ip: sample.ip,
        method: sample.method,
        path: pathOnly,
        headers: {},
        socket: { remoteAddress: sample.ip },
      },
      {
        statusCode: 403,
        path: pathOnly,
        method: sample.method,
        threat: Boolean(ingested.alert),
      }
    );
    const finding = ingested.ids?.findings?.[0] || null;
    return res.json({
      success: true,
      data: {
        ip: sample.ip,
        path: sample.path,
        city: geo.city,
        country: geo.country,
        lat: geo.lat,
        lon: geo.lon,
        severity: finding?.severity || null,
        rule: finding?.type || finding?.label || null,
        risk: ingested.ids?.riskScore || 0,
        alert: Boolean(ingested.alert),
      },
    });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message || 'fire failed' });
  }
});

module.exports = router;
