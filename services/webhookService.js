const { isDbReady } = require('../config/database');

const memory = new Map();

function publicWebhook(row) {
  const data = row.toJSON ? row.toJSON() : row;
  return {
    id: data.id,
    name: data.name,
    url: data.url,
    events: data.events || ['alert.created'],
    enabled: data.enabled !== false,
    createdAt: data.createdAt,
  };
}

async function list() {
  if (!isDbReady()) return [...memory.values()];
  const { WebhookEndpoint } = require('../models');
  const rows = await WebhookEndpoint.findAll({ order: [['createdAt', 'ASC']] });
  return rows.map(publicWebhook);
}

async function create({ name, url, events = ['alert.created'] }) {
  const payload = { name, url, events, enabled: true };
  if (!isDbReady()) {
    const id = `mem-${Date.now()}`;
    const row = { id, ...payload, createdAt: new Date().toISOString() };
    memory.set(id, row);
    return row;
  }
  const { WebhookEndpoint } = require('../models');
  const created = await WebhookEndpoint.create(payload);
  return publicWebhook(created);
}

async function dispatch(eventName, body) {
  let hooks = [];
  try {
    hooks = await list();
  } catch (err) {
    console.warn('[Venom] webhook list failed:', err.message);
    return;
  }

  const targets = hooks.filter((hook) => hook.enabled && (hook.events || []).includes(eventName));
  await Promise.all(targets.map(async (hook) => {
    try {
      const response = await fetch(hook.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-venom-event': eventName },
        body: JSON.stringify({ event: eventName, sentAt: new Date().toISOString(), data: body }),
        signal: AbortSignal.timeout(4000),
      });
      if (!response.ok) {
        console.warn(`[Venom] webhook ${hook.name} returned ${response.status}`);
      }
    } catch (err) {
      console.warn(`[Venom] webhook ${hook.name} failed: ${err.message}`);
    }
  }));
}

module.exports = { list, create, dispatch };
