const { Op } = require('sequelize');
const { isDbReady } = require('../config/database');

const memory = [];

function isSuppressed(list, { service, path, rule, now = Date.now() }) {
  const targetPath = path || '/';
  const targetRule = rule || '*';
  return list.some((row) => {
    if (row.expiresAt && new Date(row.expiresAt).getTime() <= now) return false;
    if (row.service && row.service !== '*' && row.service !== service) return false;
    if (row.rule && row.rule !== '*' && row.rule !== targetRule) return false;
    if (!row.path || row.path === '*') return true;
    return targetPath === row.path || targetPath.startsWith(row.path.endsWith('/') ? row.path : `${row.path}/`);
  });
}

function expiryFromNow() {
  const days = parseInt(process.env.SUPPRESSION_DAYS || '7', 10);
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000);
}

async function listActive() {
  if (!isDbReady()) return memory.filter((row) => !row.expiresAt || new Date(row.expiresAt).getTime() > Date.now());
  const { Suppression } = require('../models');
  return Suppression.findAll({
    where: {
      [Op.or]: [{ expiresAt: null }, { expiresAt: { [Op.gt]: new Date() } }],
    },
    raw: true,
  });
}

async function matches(query) {
  const rows = await listActive();
  return isSuppressed(rows, query);
}

async function createFromAlert(alert) {
  const raw = alert.rawActivity || {};
  const endpoint = raw.endpoint || raw.path || '/';
  const path = String(endpoint).split('?')[0] || '/';
  const rule = (Array.isArray(alert.anomalyTypes) && alert.anomalyTypes[0]) || '*';
  const row = {
    service: alert.service || '*',
    path,
    rule,
    expiresAt: expiryFromNow(),
    note: alert.resolutionNotes || 'Marked false positive',
    alertId: alert.id ? String(alert.id) : null,
  };

  if (!isDbReady()) {
    memory.push(row);
    return row;
  }

  const { Suppression } = require('../models');
  const created = await Suppression.create(row);
  return created.toJSON();
}

module.exports = {
  isSuppressed,
  matches,
  createFromAlert,
  listActive,
};
