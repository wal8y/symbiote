const crypto = require('crypto');
const express = require('express');
const eventService = require('../services/eventService');
const { authenticate } = require('../middleware/auth');

const router = express.Router();

function requireIngestKey(req, res, next) {
  const expected = process.env.VENOM_INGEST_KEY || '';
  if (!expected) {
    if (process.env.NODE_ENV === 'production') {
      return res.status(503).json({ success: false, error: 'VENOM_INGEST_KEY is not set' });
    }
    return next();
  }

  const got = req.get('x-venom-key') || '';
  const a = Buffer.from(got);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ success: false, error: 'Invalid ingest key' });
  }
  return next();
}

router.post('/events', requireIngestKey, async (req, res, next) => {
  try {
    const result = await eventService.ingest(req.body || {});
    res.status(201).json({
      success: true,
      data: {
        id: result.event.id,
        service: result.event.service,
        flagged: !!result.ids?.flagged,
        alertId: result.alert?.id || null,
      },
    });
  } catch (err) {
    if (err.message && !err.statusCode) {
      return res.status(400).json({ success: false, error: err.message });
    }
    return next(err);
  }
});

router.get('/events', authenticate, async (req, res, next) => {
  try {
    const items = await eventService.list({
      service: req.query.service,
      limit: req.query.limit,
    });
    res.json({ success: true, items });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
