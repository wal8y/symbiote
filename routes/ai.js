const express = require('express');
const router = express.Router();
const aiService = require('../services/aiService');
const aiConfigService = require('../services/aiConfigService');
const providerRegistry = require('../core/ai/providerRegistry');
const sampling = require('../core/ai/providers/mcpSampling');

function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Only an admin can change AI providers and limits' });
  }
  next();
}

function userKey(req) {
  const id = req.user && (req.user.id || req.user.email);
  return id ? String(id).slice(0, 128) : null;
}

function sendError(res, err, next) {
  if (err && (err.code === 'ai_limits' || err.status === 400)) {
    return res.status(err.status || 400).json({ success: false, error: err.message, code: err.code, reasons: err.reasons });
  }
  next(err);
}

router.get('/status', async (req, res, next) => {
  try {
    const status = await aiService.getStatus();
    res.json({ success: true, data: status });
  } catch (err) { next(err); }
});

router.get('/providers', (req, res) => {
  res.json({ success: true, data: providerRegistry.listProviders() });
});

router.get('/configs', async (req, res, next) => {
  try {
    const configs = await aiConfigService.list();
    res.json({ success: true, data: configs });
  } catch (err) { next(err); }
});

router.post('/configs', adminOnly, async (req, res, next) => {
  try {
    const { id, ...body } = req.body || {};
    const config = await aiConfigService.upsert(body);
    res.status(201).json({ success: true, data: config });
  } catch (err) { sendError(res, err, next); }
});

router.put('/configs/:id', adminOnly, async (req, res, next) => {
  try {
    const config = await aiConfigService.upsert({ ...req.body, id: req.params.id });
    res.json({ success: true, data: config });
  } catch (err) { sendError(res, err, next); }
});

router.delete('/configs/:id', adminOnly, async (req, res, next) => {
  try {
    await aiConfigService.remove(req.params.id);
    res.json({ success: true });
  } catch (err) { next(err); }
});

function mergeForTest(stored, body) {
  const out = { ...(stored || {}) };
  for (const key of ['name', 'provider', 'baseUrl', 'model']) {
    if (body[key]) out[key] = body[key];
  }
  if (body.apiKey && !String(body.apiKey).includes('•')) out.apiKey = body.apiKey;
  if (!out.provider) out.provider = body.provider;
  out.options = aiConfigService.cleanOptions(body.options, stored?.provider === out.provider ? stored.options : null, out.provider);
  return out;
}

router.post('/configs/:id/test', adminOnly, async (req, res, next) => {
  try {
    const stored = req.params.id && req.params.id !== 'new' ? await aiConfigService.getById(req.params.id) : null;
    const config = mergeForTest(stored, req.body || {});
    const result = await aiService.testProvider(config);
    res.json({ success: true, data: result });
  } catch (err) { sendError(res, err, next); }
});

router.get('/settings', (req, res) => {
  res.json({ success: true, data: aiConfigService.getGlobalSettings() });
});

router.patch('/settings', adminOnly, (req, res) => {
  const settings = aiConfigService.updateGlobalSettings(req.body);
  res.json({ success: true, data: settings });
});

router.get('/usage', async (req, res, next) => {
  try {
    res.json({ success: true, data: await aiService.usageOverview() });
  } catch (err) { next(err); }
});

router.get('/usage/:id', async (req, res, next) => {
  try {
    const days = Math.min(Math.max(parseInt(req.query.days, 10) || 14, 1), 60);
    res.json({ success: true, data: await aiService.usageFor(req.params.id, days) });
  } catch (err) { next(err); }
});

router.put('/limits/users', adminOnly, async (req, res, next) => {
  try {
    res.json({ success: true, data: await aiService.setUserLimits(req.body || {}) });
  } catch (err) { next(err); }
});

router.get('/agents', async (req, res, next) => {
  try {
    const configs = await aiConfigService.list();
    const meta = Object.fromEntries(providerRegistry.listProviders().map((p) => [p.id, p]));
    const clis = configs.filter((c) => c.kind === 'agent').map((c) => ({
      id: c.id,
      name: c.name,
      provider: c.provider,
      model: c.model,
      enabled: c.enabled !== false,
      binary: c.options?.agent?.binary || meta[c.provider]?.defaultBinary,
      account: c.options?.accountLabel || c.options?.agent?.configDir || 'default account',
      identity: c.options?.agent?.identity || null,
      identityError: c.options?.agent?.identityError || null,
      hasToken: Boolean(c.options?.agent?.hasToken),
      capabilities: c.options?.agent?.capabilities || [],
      untested: Boolean(meta[c.provider]?.untested),
    }));
    const bridges = await sampling.bridges();
    res.json({ success: true, data: { clis, bridges: bridges.bridges, queued: bridges.queued || 0, bridgeError: bridges.error || null } });
  } catch (err) { next(err); }
});

router.post('/complete', async (req, res, next) => {
  try {
    const { prompt, system, providerId, jsonMode, maxTokens } = req.body;
    if (!prompt) return res.status(400).json({ success: false, error: 'prompt required' });

    const result = await aiService.completeWithFallback({
      user: prompt,
      system,
      providerId,
      jsonMode,
      maxTokens,
      userId: userKey(req),
    });
    res.json({ success: true, data: result });
  } catch (err) { sendError(res, err, next); }
});

router.post('/stream', async (req, res) => {
  const { prompt, system, providerId } = req.body || {};
  if (!prompt) return res.status(400).json({ success: false, error: 'prompt required' });

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.flushHeaders?.();

  let summary = null;
  try {
    for await (const { chunk, provider, model, configName } of aiService.streamWithFallback({
      user: prompt,
      system,
      providerId,
      userId: userKey(req),
      onDone: (meta) => { summary = meta; },
    })) {
      res.write(`data: ${JSON.stringify({ chunk, provider, model, configName })}\n\n`);
    }
    res.write(`data: ${JSON.stringify({ done: true, ...(summary || {}) })}\n\n`);
    res.end();
  } catch (err) {
    res.write(`data: ${JSON.stringify({ error: err.message, code: err.code, reasons: err.reasons })}\n\n`);
    res.end();
  }
});

module.exports = router;
