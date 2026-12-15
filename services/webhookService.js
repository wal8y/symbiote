const { isDbReady } = require('../config/database');
const { getKind, buildDelivery } = require('../lib/destinations');

const memory = new Map();

function publicWebhook(row) {
  const data = row.toJSON ? row.toJSON() : row;
  return {
    id: data.id,
    name: data.name,
    kind: data.kind || 'webhook',
    url: data.url || '',
    config: data.config || {},
    events: data.events || ['alert.created'],
    enabled: data.enabled !== false,
    hasSecret: Boolean(data.secret),
    createdAt: data.createdAt,
  };
}

async function listRaw() {
  if (!isDbReady()) return [...memory.values()];
  const { WebhookEndpoint } = require('../models');
  const rows = await WebhookEndpoint.findAll({ order: [['createdAt', 'ASC']] });
  return rows.map((row) => (row.toJSON ? row.toJSON() : row));
}

async function list() {
  const rows = await listRaw();
  return rows.map(publicWebhook);
}

function cleanConfig(input) {
  const src = input && typeof input === 'object' ? input : {};
  const out = {};
  for (const key of ['email', 'project', 'username']) {
    if (src[key]) out[key] = String(src[key]).slice(0, 128);
  }
  return out;
}

async function create({ name, url = '', kind = 'webhook', events, config, secret }) {
  const spec = getKind(kind);
  if (!spec) {
    const err = new Error('Unknown integration');
    err.statusCode = 400;
    throw err;
  }
  const payload = {
    name: name || spec.name,
    kind,
    url: url || spec.defaultUrl || '',
    events: spec.enrich ? [] : (events || ['alert.created']),
    config: cleanConfig(config),
    secret: secret ? String(secret).slice(0, 512) : null,
    enabled: true,
  };
  if (!payload.url && !spec.enrich && !spec.defaultUrl) {
    const err = new Error('url required');
    err.statusCode = 400;
    throw err;
  }
  if (spec.secret && !payload.secret && kind !== 'webhook') {
    const err = new Error(`${spec.secretLabel || 'Secret'} required`);
    err.statusCode = 400;
    throw err;
  }
  if (!isDbReady()) {
    const id = `mem-${Date.now()}`;
    const row = { id, ...payload, createdAt: new Date().toISOString() };
    memory.set(id, row);
    return publicWebhook(row);
  }
  const { WebhookEndpoint } = require('../models');
  const created = await WebhookEndpoint.create(payload);
  return publicWebhook(created);
}

async function remove(id) {
  if (!isDbReady()) {
    const ok = memory.delete(id);
    if (!ok) {
      const err = new Error('Not found');
      err.statusCode = 404;
      throw err;
    }
    return;
  }
  const { WebhookEndpoint } = require('../models');
  const n = await WebhookEndpoint.destroy({ where: { id } });
  if (!n) {
    const err = new Error('Not found');
    err.statusCode = 404;
    throw err;
  }
}

async function deliver(hook, eventName, body) {
  const spec = getKind(hook.kind || 'webhook');
  if (spec?.enrich) return;
  const delivery = buildDelivery(hook, eventName, body);
  if (!delivery.url) return;
  const response = await fetch(delivery.url, {
    method: 'POST',
    headers: delivery.headers,
    body: JSON.stringify(delivery.body),
    signal: AbortSignal.timeout(4000),
  });
  if (!response.ok) {
    const err = new Error(`${hook.name} returned ${response.status}`);
    err.statusCode = 502;
    throw err;
  }
}

async function dispatch(eventName, body) {
  let hooks = [];
  try {
    hooks = await listRaw();
  } catch (err) {
    console.warn('[Venom] webhook list failed:', err.message);
    return;
  }
  const targets = hooks.filter((hook) => hook.enabled !== false && (hook.events || []).includes(eventName));
  await Promise.all(targets.map(async (hook) => {
    try {
      await deliver(hook, eventName, body);
    } catch (err) {
      console.warn(`[Venom] webhook ${hook.name} failed: ${err.message}`);
    }
  }));
}

async function sendTest(id) {
  const hooks = await listRaw();
  const hook = hooks.find((row) => row.id === id);
  if (!hook) {
    const err = new Error('Not found');
    err.statusCode = 404;
    throw err;
  }
  if (getKind(hook.kind)?.enrich) {
    const err = new Error('Enrichment keys are checked from an IP lookup');
    err.statusCode = 400;
    throw err;
  }
  await deliver(hook, 'alert.test', {
    id: `test-${Date.now()}`,
    title: 'Symbiote test alert',
    severity: 'low',
    service: 'venom',
    ipAddress: '203.0.113.10',
    description: 'Sent from the integrations page.',
    detectedAt: new Date().toISOString(),
  });
}

async function enrich(ip) {
  const hooks = await listRaw();
  const wanted = hooks.filter((hook) => hook.enabled !== false && hook.secret && getKind(hook.kind)?.enrich);
  const results = [];
  for (const hook of wanted) {
    const { enrichRequest, summarizeEnrich } = require('../lib/destinations');
    const req = enrichRequest(hook.kind, hook.secret, ip);
    if (!req) continue;
    try {
      const response = await fetch(req.url, { headers: req.headers, signal: AbortSignal.timeout(4000) });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        results.push({ kind: hook.kind, error: `HTTP ${response.status}` });
      } else {
        results.push(summarizeEnrich(hook.kind, payload));
      }
    } catch (err) {
      results.push({ kind: hook.kind, error: err.message });
    }
  }
  return results;
}

module.exports = { list, create, remove, dispatch, sendTest, enrich };
