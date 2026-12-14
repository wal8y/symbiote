const { Op } = require('sequelize');
const { normalizeEvent } = require('../lib/eventSchema');
const { isDbReady } = require('../config/database');
const idsEngine = require('../core/idsEngine');
const alertService = require('./alertService');

const memory = [];
const MEMORY_CAP = 500;

async function record(input) {
  const event = normalizeEvent(input);
  if (!isDbReady()) {
    const row = { id: `mem-${Date.now()}`, ...event };
    memory.unshift(row);
    memory.splice(MEMORY_CAP);
    return row;
  }

  const { SecurityEvent } = require('../models');
  const created = await SecurityEvent.create(event);
  return created.toJSON();
}

async function ingest(input) {
  const event = await record(input);
  const activity = {
    endpoint: event.path,
    rawUrl: event.query ? `${event.path}?${event.query}` : event.path,
    query: Object.fromEntries(new URLSearchParams(event.query || '')),
    body: {},
    method: event.method,
    userAgent: event.userAgent,
    ipAddress: event.srcIp,
    userId: event.userId,
    timestamp: event.occurredAt,
    service: event.service,
  };
  const ids = idsEngine.analyze(activity);
  let alert = null;
  const alertAt = parseInt(process.env.VENOM_ALERT_THRESHOLD || '40', 10);
  if (ids.flagged && ids.riskScore >= alertAt) {
    alert = await alertService.createFromDetection({
      activity,
      anomalies: ids.findings.map((finding) => ({ type: finding.type, severity: finding.severity })),
      riskScore: ids.riskScore,
      profileKey: event.srcIp || event.service,
      explanation: ids.findings.map((finding) => finding.description).join('; '),
    });
  }
  return { event, ids, alert };
}

async function list({ service, limit = 50 } = {}) {
  const cap = Math.min(parseInt(limit, 10) || 50, 200);
  if (!isDbReady()) {
    const items = service ? memory.filter((row) => row.service === service) : memory;
    return items.slice(0, cap);
  }
  const { SecurityEvent } = require('../models');
  const where = service ? { service } : {};
  const rows = await SecurityEvent.findAll({
    where,
    order: [['occurredAt', 'DESC']],
    limit: cap,
  });
  return rows.map((row) => row.toJSON());
}

async function prune() {
  if (!isDbReady()) return 0;
  const days = parseInt(process.env.EVENT_RETENTION_DAYS || '14', 10);
  if (!Number.isFinite(days) || days <= 0) return 0;
  const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  const { SecurityEvent } = require('../models');
  return SecurityEvent.destroy({ where: { occurredAt: { [Op.lt]: cutoff } } });
}

module.exports = { record, ingest, list, prune };
