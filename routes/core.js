const express = require('express');

const router = express.Router();
const base = () => (process.env.SYMBIOTE_CORE_URL || 'http://127.0.0.1:7701').replace(/\/+$/, '');
const token = () => process.env.SYMBIOTE_CORE_TOKEN || '';

const ALLOW = [
  ['GET', /^intel\/status$/, false],
  ['GET', /^intel\/lookup\/[0-9a-fA-F:.]{2,45}$/, false],
  ['GET', /^geo\/events$/, false],
  ['GET', /^ip-policy$/, false],
  ['POST', /^ip-policy$/, true],
  ['POST', /^intel\/refresh$/, true],
  ['GET', /^databases$/, false],
  ['POST', /^databases$/, true, 120000],
  ['DELETE', /^databases\/[\w.-]{1,64}$/, true],
  ['POST', /^databases\/[\w.-]{1,64}\/scan$/, false, 120000],
  ['POST', /^databases\/[\w.-]{1,64}\/protection$/, true],
  ['GET', /^db-findings$/, false],
  ['POST', /^db-findings\/[0-9a-f-]{36}\/(apply|rollback|dismiss)$/, true, 1800000],
  ['GET', /^db-threats$/, false],
  ['GET', /^requests$/, false],
  ['GET', /^requests\/[0-9a-f-]{36}$/, false],
  ['POST', /^ip-deny$/, true],
  ['GET', /^shield$/, false],
  ['GET', /^honeypot$/, false],
  ['POST', /^honeypot$/, true],
  ['GET', /^arcade\/sessions$/, false],
  ['GET', /^scan-findings$/, false],
  ['POST', /^scan-findings\/[0-9a-f-]{36}$/, false],
  ['POST', /^self-scan\/(gitleaks|nuclei)$/, true, 15000],
  ['GET', /^host\/(snapshot|history|processes|ports|detections|nodes)$/, false],
  ['POST', /^host\/nodes$/, true],
  ['DELETE', /^host\/nodes\/[0-9a-f]{16}$/, true],
  ['POST', /^host\/block$/, true],
  ['GET', /^agent-bridge$/, false],
  ['GET', /^overview$/, false, 15000],
];

async function call(method, path, query, body, timeoutMs = 10000) {
  const url = `${base()}/api/${path}${query ? `?${query}` : ''}`;
  const res = await fetch(url, {
    method,
    headers: {
      authorization: `Bearer ${token()}`,
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text.slice(0, 300) }; }
  return { status: res.status, data };
}

router.get('/health', async (req, res) => {
  const out = { url: base(), configured: Boolean(token()), reachable: false, authorized: false };
  try {
    const health = await fetch(`${base()}/api/health`, { signal: AbortSignal.timeout(3000) });
    out.reachable = health.ok;
    if (out.reachable && out.configured) {
      const probe = await call('GET', 'intel/status');
      out.authorized = probe.status === 200;
      if (!out.authorized) out.error = probe.data?.error || `HTTP ${probe.status}`;
    }
  } catch (err) {
    out.error = err.name === 'TimeoutError' ? 'timed out' : err.message;
  }
  res.json({ success: true, data: out });
});

router.get('/host/stream', async (req, res) => {
  if (!token()) return res.status(503).json({ success: false, error: 'SYMBIOTE_CORE_TOKEN is not set', code: 'not_configured' });
  const node = /^[0-9a-f]{16}$/.test(String(req.query.node || '')) ? String(req.query.node) : '';
  const query = new URLSearchParams({ processes: 'all', ...(node ? { node } : {}) }).toString();
  const detQuery = node ? `node=${node}` : '';
  res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
  res.flushHeaders();
  let open = true;
  req.on('close', () => { open = false; });
  const send = (event, data) => { if (open) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); };
  const started = Date.now();
  for (let tick = 0; open && Date.now() - started < 10 * 60 * 1000; tick++) {
    try {
      const snap = await call('GET', 'host/snapshot', query, undefined, 5000);
      if (snap.status >= 400) send('fail', { error: snap.data?.error || `core HTTP ${snap.status}` });
      else send('snapshot', snap.data);
      if (tick % 5 === 0) {
        const det = await call('GET', 'host/detections', detQuery, undefined, 5000);
        if (det.status < 400) send('detections', det.data);
      }
    } catch (err) {
      send('fail', { error: `Symbiote core unreachable at ${base()}: ${err.message}` });
    }
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  res.end();
});

router.all('/*', async (req, res) => {
  const path = req.params[0] || '';
  const rule = ALLOW.find(([m, re]) => m === req.method && re.test(path));
  if (!rule) return res.status(404).json({ success: false, error: 'Not a core endpoint' });
  if (rule[2] && req.user?.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Only an admin can make this change' });
  }
  if (!token()) {
    return res.status(503).json({ success: false, error: 'SYMBIOTE_CORE_TOKEN is not set', code: 'not_configured' });
  }
  try {
    const query = new URLSearchParams(req.query).toString();
    const { status, data } = await call(req.method, path, query, req.method === 'POST' ? req.body : undefined, rule[3]);
    if (status >= 400) return res.status(status).json({ success: false, error: data?.error || `core HTTP ${status}` });
    res.json({ success: true, data });
  } catch (err) {
    res.status(502).json({ success: false, error: `Symbiote core unreachable at ${base()}: ${err.message}`, code: 'unreachable' });
  }
});

module.exports = router;
module.exports.call = call;
