const express = require('express');
const router = express.Router();
const socService = require('../services/socService');
const threatDetectionService = require('../services/threatDetectionService');

router.get('/command-center', async (req, res, next) => {
  try {
    const data = await socService.getCommandCenter();
    res.json({ success: true, data });
  } catch (err) { next(err); }
});

router.get('/overview', async (req, res, next) => {
  try {
    res.json({ success: true, data: await socService.getOverview({ minutes: req.query.minutes }) });
  } catch (err) { next(err); }
});

router.get('/overview/stream', (req, res) => {
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders?.();
  const minutes = req.query.minutes;
  const every = Math.min(Math.max(parseInt(req.query.every, 10) || 5000, 3000), 60000);
  let open = true;
  let timer = null;
  req.on('close', () => { open = false; clearTimeout(timer); });
  const started = Date.now();
  const tick = async () => {
    if (!open) return;
    try {
      const data = await socService.getOverview({ minutes });
      if (open) res.write(`event: overview\ndata: ${JSON.stringify(data)}\n\n`);
    } catch (err) {
      if (open) res.write(`event: fail\ndata: ${JSON.stringify({ error: err.message })}\n\n`);
    }
    if (!open) return;
    if (Date.now() - started > 10 * 60 * 1000) { res.end(); return; }
    timer = setTimeout(tick, every);
  };
  tick();
});

router.get('/feed', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const send = async () => {
    const [command, detection] = await Promise.all([
      socService.getCommandCenter(),
      Promise.resolve(threatDetectionService.getAllStats()),
    ]);
    res.write(`data: ${JSON.stringify({ command, detection })}\n\n`);
  };

  send();
  const interval = setInterval(send, 3000);
  req.on('close', () => clearInterval(interval));
});

module.exports = router;
