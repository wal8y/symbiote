const { Op } = require('sequelize');
const { Incident, Alert } = require('../models');
const { isDbReady } = require('../config/database');
const auditService = require('./auditService');

const memoryIncidents = new Map();

function appendTimeline(incident, event) {
  const timeline = [...(incident.timeline || [])];
  timeline.push({ ...event, at: new Date().toISOString() });
  return timeline.slice(-100);
}

async function create({ title, summary, severity = 'medium', priority = 3, alertIds = [], assignedTo, tags = [], mitreTactics, actor = 'analyst' }) {
  const payload = {
    title,
    summary,
    severity,
    priority,
    status: 'open',
    assignedTo,
    tags,
    ...(mitreTactics ? { mitreTactics } : {}),
    alertCount: alertIds.length,
    timeline: [{ type: 'created', message: 'Incident opened', actor, at: new Date().toISOString() }],
  };

  if (isDbReady()) {
    const incident = await Incident.create(payload);
    if (alertIds.length) {
      await Alert.update(
        { incidentId: incident.id, status: 'escalated' },
        { where: { id: { [Op.in]: alertIds } } }
      );
    }
    await auditService.log({
      action: 'incident.created',
      actor,
      resourceType: 'incident',
      resourceId: incident.id,
    });
    return (await getById(incident.id));
  }

  const id = `inc-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
  const mem = { id, ...payload, alertIds: [...alertIds], createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
  memoryIncidents.set(id, mem);
  require('./alertService').linkMemory(alertIds, id);
  return withMemoryAlerts(mem);
}

function withMemoryAlerts(mem) {
  const alerts = require('./alertService').memoryByIds(mem.alertIds)
    .map((a) => ({ id: a.id, title: a.title, severity: a.severity, status: a.status, profileKey: a.profileKey, ipAddress: a.ipAddress, rawActivity: a.rawActivity, updatedAt: a.updatedAt }));
  return { ...mem, alerts };
}

async function attachCore(items) {
  const list = Array.isArray(items) ? items : [items];
  const ids = list.filter((i) => i && (i.tags || []).includes('symbiote-core')).map((i) => i.id);
  if (!ids.length) return items;
  let alerts;
  if (isDbReady()) {
    alerts = (await Alert.findAll({
      where: { incidentId: { [Op.in]: ids }, profileKey: { [Op.like]: 'core:%' } },
      attributes: ['id', 'incidentId', 'profileKey', 'ipAddress', 'severity', 'status', 'rawActivity', 'updatedAt'],
      order: [['updatedAt', 'DESC']],
    })).map((a) => a.toJSON());
  } else {
    alerts = list.flatMap((i) => require('./alertService').memoryByIds(i.alertIds || []).map((a) => ({ ...a, incidentId: i.id })));
  }
  for (const item of list) {
    if (!ids.includes(item.id)) continue;
    const mine = alerts.filter((a) => a.incidentId === item.id);
    const lead = mine.find((a) => a.rawActivity?.arcade) || mine[0];
    const key = (item.tags || []).find((t) => t.startsWith('core-key:'));
    item.core = {
      key: key ? key.slice(9) : null,
      kind: key ? key.slice(9).split(':')[0] : null,
      ip: lead?.ipAddress || null,
      alertId: lead?.id || null,
      coreAlertId: lead?.rawActivity?.coreAlertId || null,
      rule: lead?.rawActivity?.rule || null,
      arcade: lead?.rawActivity?.arcade || null,
    };
  }
  return items;
}

async function findByTag(tag) {
  if (isDbReady()) {
    const rows = await Incident.findAll({ attributes: ['id', 'tags', 'status'], order: [['createdAt', 'DESC']], limit: 2000 });
    const hit = rows.map((r) => r.toJSON()).find((r) => (r.tags || []).includes(tag));
    return hit ? getById(hit.id) : null;
  }
  const mem = [...memoryIncidents.values()].find((i) => (i.tags || []).includes(tag));
  return mem ? withMemoryAlerts(mem) : null;
}

async function syncExternal(id, { title, summary, severity, mitreTactics, tags, note, reopen, alertId, actor = 'symbiote-core' }) {
  const apply = (current) => {
    const updates = {};
    if (title && title !== current.title) updates.title = title;
    if (summary && summary !== current.summary) updates.summary = summary;
    if (severity && severity !== current.severity) updates.severity = severity;
    if (mitreTactics) updates.mitreTactics = [...new Set([...(current.mitreTactics || []), ...mitreTactics])];
    if (tags) updates.tags = [...new Set([...(current.tags || []), ...tags])];
    let timeline = current.timeline || [];
    if (reopen && ['resolved', 'closed', 'contained'].includes(current.status)) {
      updates.status = 'open';
      updates.closedAt = null;
      timeline = appendTimeline({ timeline }, { type: 'reopened', message: 'Reopened: new activity reported by Symbiote core', actor });
    }
    if (note) timeline = appendTimeline({ timeline }, { type: 'core_update', message: note, actor });
    if (timeline !== (current.timeline || [])) updates.timeline = timeline;
    return updates;
  };

  if (isDbReady()) {
    const incident = await Incident.findByPk(id);
    if (!incident) return null;
    if (alertId) {
      await Alert.update({ incidentId: id }, { where: { id: alertId } });
      await Alert.update({ status: 'escalated' }, { where: { id: alertId, status: 'new' } });
    }
    const updates = apply(incident.toJSON());
    if (alertId) updates.alertCount = await Alert.count({ where: { incidentId: id } });
    if (Object.keys(updates).length) await incident.update(updates);
    return getById(id);
  }

  const mem = memoryIncidents.get(id);
  if (!mem) return null;
  if (alertId && !(mem.alertIds || []).includes(alertId)) {
    mem.alertIds = [...(mem.alertIds || []), alertId];
    mem.alertCount = mem.alertIds.length;
    require('./alertService').linkMemory([alertId], id);
  }
  Object.assign(mem, apply(mem), { updatedAt: new Date().toISOString() });
  return withMemoryAlerts(mem);
}

async function list({ status, limit = 50, offset = 0 } = {}) {
  if (isDbReady()) {
    const where = {};
    if (status) where.status = status;
    const { rows, count } = await Incident.findAndCountAll({
      where,
      order: [['createdAt', 'DESC']],
      limit,
      offset,
      include: [{ model: Alert, as: 'alerts', attributes: ['id', 'title', 'severity', 'status'] }],
    });
    const items = rows.map((r) => r.toJSON());
    await attachCore(items);
    return { items, total: count };
  }

  let items = [...memoryIncidents.values()];
  if (status) items = items.filter((i) => i.status === status);
  items.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  const start = parseInt(offset, 10) || 0;
  const page = items.slice(start, start + (parseInt(limit, 10) || 50)).map(withMemoryAlerts);
  await attachCore(page);
  return { items: page, total: items.length };
}

async function getById(id) {
  if (isDbReady()) {
    const incident = await Incident.findByPk(id, {
      include: [{ model: Alert, as: 'alerts' }],
    });
    return incident ? attachCore(incident.toJSON()) : null;
  }
  const mem = memoryIncidents.get(id);
  return mem ? attachCore(withMemoryAlerts(mem)) : null;
}

async function update(id, { status, assignedTo, summary, actor = 'analyst' }) {
  const updates = {};
  if (status) updates.status = status;
  if (assignedTo !== undefined) updates.assignedTo = assignedTo;
  if (summary) updates.summary = summary;
  if (status === 'closed' || status === 'resolved') updates.closedAt = new Date();

  if (isDbReady()) {
    const incident = await Incident.findByPk(id);
    if (!incident) return null;
    updates.timeline = appendTimeline(incident.toJSON(), {
      type: 'status_change',
      message: `Status → ${status || incident.status}`,
      actor,
    });
    await incident.update(updates);
    await auditService.log({
      action: `incident.${status || 'updated'}`,
      actor,
      resourceType: 'incident',
      resourceId: id,
    });
    const out = await getById(id);
    await closeCoreAlerts(out, status, actor);
    return out;
  }

  const mem = memoryIncidents.get(id);
  if (!mem) return null;
  Object.assign(mem, updates);
  mem.timeline = appendTimeline(mem, { type: 'status_change', message: `Status → ${status}`, actor });
  const out = await getById(id);
  await closeCoreAlerts(out, status, actor);
  return out;
}

async function closeCoreAlerts(incident, status, actor) {
  if (!incident || !['resolved', 'closed'].includes(status)) return;
  const alertService = require('./alertService');
  for (const a of incident.alerts || []) {
    if (!String(a.profileKey || '').startsWith('core:')) continue;
    if (['resolved', 'false_positive'].includes(a.status)) continue;
    await alertService.updateStatus(a.id, { status: 'resolved', resolutionNotes: `Incident ${status}`, actor });
  }
}

async function addAlert(incidentId, alertId, actor = 'analyst') {
  if (isDbReady()) {
    const incident = await Incident.findByPk(incidentId);
    if (!incident) return null;
    await Alert.update({ incidentId, status: 'escalated' }, { where: { id: alertId } });
    const count = await Alert.count({ where: { incidentId } });
    await incident.update({
      alertCount: count,
      timeline: appendTimeline(incident.toJSON(), { type: 'alert_linked', message: `Alert ${alertId} linked`, actor }),
    });
    return getById(incidentId);
  }
  const mem = memoryIncidents.get(incidentId);
  if (!mem) return null;
  if (!(mem.alertIds || []).includes(alertId)) mem.alertIds = [...(mem.alertIds || []), alertId];
  mem.alertCount = mem.alertIds.length;
  require('./alertService').linkMemory([alertId], incidentId);
  mem.timeline = appendTimeline(mem, { type: 'alert_linked', message: `Alert ${alertId} linked`, actor });
  return getById(incidentId);
}

async function getStats() {
  if (isDbReady()) {
    const [byStatus, total] = await Promise.all([
      Incident.findAll({
        attributes: ['status', [Incident.sequelize.fn('COUNT', '*'), 'count']],
        group: ['status'],
        raw: true,
      }),
      Incident.count(),
    ]);
    return {
      total,
      byStatus: Object.fromEntries(byStatus.map((r) => [r.status, parseInt(r.count, 10)])),
    };
  }
  const items = [...memoryIncidents.values()];
  return {
    total: items.length,
    byStatus: items.reduce((acc, i) => { acc[i.status] = (acc[i.status] || 0) + 1; return acc; }, {}),
  };
}

module.exports = { create, list, getById, update, addAlert, getStats, findByTag, syncExternal, attachCore };
