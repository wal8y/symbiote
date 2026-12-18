const { Op } = require('sequelize');
const alertService = require('./alertService');
const incidentService = require('./incidentService');
const threatDetectionService = require('./threatDetectionService');
const { coverageMatrix } = require('../core/mitreMapper');
const { isDbReady } = require('../config/database');
const { Alert } = require('../models');

async function getCommandCenter() {
  try {
    let alertStats = { total: 0, byStatus: {}, bySeverity: {} };
    let incidentStats = { total: 0, byStatus: {} };
    let recentAlerts = [];

    try {
      [alertStats, incidentStats, recentAlerts] = await Promise.all([
        alertService.getStats(),
        incidentService.getStats(),
        alertService.recentForFeed(15),
      ]);
    } catch (err) {
      console.warn('[SOC] Alert/incident stats:', err.message);
    }

    const detectionStats = threatDetectionService.getAllStats();

    let mitreCoverage = {};
    try {
      if (isDbReady()) {
        const alerts = await Alert.findAll({
          attributes: ['mitreTactics', 'mitreTechniques', 'severity'],
          order: [['detectedAt', 'DESC']],
          limit: 500,
        });
        mitreCoverage = coverageMatrix(alerts.map((a) => a.toJSON()));
      } else {
        mitreCoverage = coverageMatrix(recentAlerts);
      }
    } catch (err) {
      console.warn('[SOC] MITRE coverage:', err.message);
      mitreCoverage = coverageMatrix(recentAlerts);
    }

    const openAlerts = (alertStats.byStatus?.new || 0) +
      (alertStats.byStatus?.acknowledged || 0) +
      (alertStats.byStatus?.investigating || 0) +
      (alertStats.byStatus?.escalated || 0);

    const version = require('../package.json').version;

    return {
      platform: 'Symbiote',
      version,
      persistence: isDbReady() ? 'sqlite' : 'memory',
      kpis: {
        openAlerts,
        totalAlerts: alertStats.total,
        openIncidents: (incidentStats.byStatus?.open || 0) + (incidentStats.byStatus?.investigating || 0),
        totalIncidents: incidentStats.total,
        activeProfiles: detectionStats.totalProfiles,
        criticalProfiles: detectionStats.criticalProfiles,
        totalThreats: detectionStats.globalStats?.totalThreats || 0,
        requestsAnalyzed: detectionStats.globalStats?.totalRequests || 0,
        mttdMinutes: estimateMttd(recentAlerts),
      },
      alertStats,
      incidentStats,
      detectionStats,
      recentAlerts,
      mitreCoverage,
      anomalyBreakdown: detectionStats.globalStats?.anomalyBreakdown || {},
      volume: await alertVolume(),
    };
  } catch (err) {
    console.warn('[SOC] Command center fallback:', err.message);
    return {
      platform: 'Symbiote',
      version: require('../package.json').version,
      persistence: isDbReady() ? 'sqlite' : 'memory',
      kpis: {
        openAlerts: 0,
        totalAlerts: 0,
        openIncidents: 0,
        totalIncidents: 0,
        activeProfiles: 0,
        criticalProfiles: 0,
        totalThreats: 0,
        requestsAnalyzed: 0,
        mttdMinutes: 0,
      },
      alertStats: { total: 0, byStatus: {}, bySeverity: {} },
      incidentStats: { total: 0, byStatus: {} },
      detectionStats: threatDetectionService.getAllStats(),
      recentAlerts: [],
      mitreCoverage: {},
      anomalyBreakdown: {},
      volume: [],
    };
  }
}

async function alertVolume() {
  const hours = 24 * 7;
  const start = new Date(Date.now() - (hours - 1) * 3600000);
  start.setMinutes(0, 0, 0);
  const grid = [];
  for (let i = 0; i < hours; i += 1) {
    const t = new Date(start.getTime() + i * 3600000);
    grid.push({
      t: t.toISOString(),
      hour: t.getUTCHours(),
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    });
  }
  const index = new Map(grid.map((bucket, i) => [bucket.t.slice(0, 13), i]));
  if (!isDbReady()) return grid;
  try {
    const rows = await Alert.findAll({
      attributes: ['severity', 'detectedAt'],
      where: { detectedAt: { [Op.gte]: start } },
      raw: true,
      limit: 8000,
    });
    rows.forEach((row) => {
      const key = new Date(row.detectedAt).toISOString().slice(0, 13);
      const bucket = grid[index.get(key)];
      if (!bucket) return;
      const sev = row.severity || 'info';
      if (bucket[sev] === undefined) bucket.info += 1;
      else bucket[sev] += 1;
    });
  } catch (err) {
    console.warn('[SOC] alert volume:', err.message);
  }
  return grid;
}

function estimateMttd(alerts) {
  if (!alerts?.length) return 0;
  const acknowledged = alerts.filter((a) => a.acknowledgedAt);
  if (!acknowledged.length) return null;
  const avg = acknowledged.reduce((sum, a) => {
    const d = new Date(a.acknowledgedAt) - new Date(a.detectedAt);
    return sum + d;
  }, 0) / acknowledged.length;
  return Math.round(avg / 60000);
}

const OPEN_STATUSES = ['new', 'acknowledged', 'investigating', 'escalated'];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

function coreCall() {
  return require('../routes/core').call;
}

async function openAlertsBySeverity() {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  try {
    if (isDbReady()) {
      const rows = await Alert.findAll({
        attributes: ['severity', [Alert.sequelize.fn('COUNT', '*'), 'count']],
        where: { status: { [Op.in]: OPEN_STATUSES } },
        group: ['severity'],
        raw: true,
      });
      rows.forEach((r) => { out[r.severity in out ? r.severity : 'info'] += parseInt(r.count, 10) || 0; });
    } else {
      const { items } = await alertService.list({ limit: 1000 });
      items.filter((a) => OPEN_STATUSES.includes(a.status)).forEach((a) => { out[a.severity in out ? a.severity : 'info'] += 1; });
    }
  } catch (err) {
    console.warn('[SOC] open alerts:', err.message);
  }
  return out;
}

async function coreOverview(minutes) {
  if (!process.env.SYMBIOTE_CORE_TOKEN) return { ok: false, reason: 'not_configured', error: 'SYMBIOTE_CORE_TOKEN is not set' };
  try {
    const { status, data } = await coreCall()('GET', 'overview', `minutes=${minutes}`, undefined, 8000);
    if (status >= 400) return { ok: false, reason: 'error', error: data?.error || `core HTTP ${status}` };
    return { ok: true, data };
  } catch (err) {
    return { ok: false, reason: 'unreachable', error: err.name === 'TimeoutError' ? 'timed out' : err.message };
  }
}

async function hostVitals() {
  if (!process.env.SYMBIOTE_CORE_TOKEN) return { ok: false, reason: 'not_configured' };
  try {
    const call = coreCall();
    const [snap, hist] = await Promise.all([
      call('GET', 'host/snapshot', 'processes=1', undefined, 5000),
      call('GET', 'host/history', '', undefined, 5000),
    ]);
    if (snap.status >= 400) return { ok: false, reason: 'error', error: snap.data?.error || `core HTTP ${snap.status}` };
    const body = snap.data || {};
    const s = body.snapshot;
    const points = (hist.status < 400 && Array.isArray(hist.data?.points) ? hist.data.points : []).slice(-60)
      .map((p) => ({ t: p.t, cpu: round(p.cpu), mem: round(p.mem), rx: Math.round(p.rx || 0), tx: Math.round(p.tx || 0) }));
    if (!s) return { ok: true, enabled: body.enabled !== false, sampling: body.sampling || 'idle', snapshot: null, points };
    const disks = (s.disks || []).filter((d) => d.total > 0).sort((a, b) => b.total - a.total).slice(0, 3)
      .map((d) => ({ mount: d.mount, used: d.used, total: d.total }));
    const temps = (s.temps || []).map((t) => t.celsius).filter((n) => Number.isFinite(n));
    return {
      ok: true,
      enabled: body.enabled !== false,
      sampling: body.sampling || 'idle',
      stale: !!body.stale,
      points,
      snapshot: {
        hostname: s.host?.hostname || '',
        os: s.host?.os || '',
        uptime: s.host?.uptime || 0,
        load: s.host?.load || [],
        cores: (s.cpu?.cores || []).length,
        cpu: round(s.cpu?.total),
        mem: { used: s.mem?.used || 0, total: s.mem?.total || 0 },
        swap: { used: s.mem?.swap_used || 0, total: s.mem?.swap_total || 0 },
        disks,
        rx: (s.net || []).reduce((n, i) => n + (i.rx_bps || 0), 0),
        tx: (s.net || []).reduce((n, i) => n + (i.tx_bps || 0), 0),
        temp: temps.length ? Math.max(...temps) : null,
        processes: s.process_count || 0,
        ports: (s.ports || []).length,
      },
      watch: body.status || null,
    };
  } catch (err) {
    return { ok: false, reason: 'unreachable', error: err.message };
  }
}

function round(n) {
  return Math.round((Number(n) || 0) * 10) / 10;
}

async function aiSummary() {
  try {
    const aiService = require('./aiService');
    const status = await aiService.getStatus();
    const def = status.defaultProvider;
    const out = {
      configured: !!status.configured,
      providers: (status.providers || []).filter((p) => p.enabled !== false).length,
      provider: def ? { id: def.id, name: def.name, provider: def.provider, model: def.model } : null,
      usage: null,
    };
    try {
      const overview = await aiService.usageOverview();
      const configs = overview.configs || [];
      const mine = (def && configs.find((c) => c.configId === def.id)) || configs[0];
      if (mine) {
        const tokens = (b) => (b?.input || 0) + (b?.output || 0);
        out.usage = {
          name: mine.name,
          model: mine.model,
          todayTokens: tokens(mine.today),
          todayRequests: mine.today?.requests || 0,
          todayCost: mine.today?.cost || 0,
          monthTokens: tokens(mine.month),
          dailyTokens: mine.limits?.dailyTokens || null,
          monthlyTokens: mine.limits?.monthlyTokens || null,
          requestsPerMinute: mine.limits?.requestsPerMinute || null,
          blocked: mine.blocked || null,
          history: (mine.history || []).map((h) => ({ day: h.day, tokens: tokens(h), requests: h.requests || 0 })),
        };
      }
      out.totalTodayTokens = configs.reduce((n, c) => n + (c.today?.input || 0) + (c.today?.output || 0), 0);
    } catch (err) {
      console.warn('[SOC] ai usage:', err.message);
    }
    return out;
  } catch (err) {
    return { configured: false, error: err.message };
  }
}

function posture({ open, core, incidents }) {
  const factors = [];
  const sev = { ...open };
  const coreOpen = core?.core_alerts?.open || {};
  for (const key of Object.keys(sev)) sev[key] = Math.max(sev[key] || 0, coreOpen[key] || 0);
  const alertPts = Math.min(45, (sev.critical || 0) * 25 + (sev.high || 0) * 8 + (sev.medium || 0) * 2);
  if (alertPts) factors.push({ label: 'Open alerts', detail: `${sev.critical || 0} critical, ${sev.high || 0} high`, points: alertPts });
  const totals = core?.totals || {};
  let blockPts = 0;
  if ((totals.requests || 0) >= 10) {
    const rate = (totals.blocked || 0) / totals.requests;
    blockPts = Math.min(25, Math.round(rate * 50));
    if (blockPts) factors.push({ label: 'Block rate', detail: `${Math.round(rate * 100)}% of ${totals.requests} requests`, points: blockPts });
  }
  const recent = (core?.series || []).slice(-5).reduce((n, b) => n + (b.blocked || 0) + (b.flagged || 0), 0);
  const livePts = Math.min(20, recent * 2);
  if (livePts) factors.push({ label: 'Active detections', detail: `${recent} in the last 5 min`, points: livePts });
  const incPts = Math.min(10, (incidents || 0) * 5);
  if (incPts) factors.push({ label: 'Open incidents', detail: `${incidents}`, points: incPts });
  const score = Math.min(100, alertPts + blockPts + livePts + incPts);
  const level = score >= 70 ? 'critical' : score >= 45 ? 'elevated' : score >= 20 ? 'guarded' : 'calm';
  return { score, level, factors, openBySeverity: sev };
}

async function getOverview({ minutes = 60 } = {}) {
  const m = Math.min(Math.max(parseInt(minutes, 10) || 60, 5), 1440);
  const [command, open, core, host, ai, incidents] = await Promise.all([
    getCommandCenter(),
    openAlertsBySeverity(),
    coreOverview(m),
    hostVitals(),
    aiSummary(),
    incidentService.list({ limit: 6 }).catch(() => ({ items: [] })),
  ]);
  const det = command.detectionStats || {};
  return {
    generatedAt: new Date().toISOString(),
    minutes: m,
    persistence: command.persistence,
    kpis: command.kpis,
    alertStats: command.alertStats,
    incidentStats: command.incidentStats,
    detection: {
      totalProfiles: det.totalProfiles || 0,
      criticalProfiles: det.criticalProfiles || 0,
      totalRequests: det.globalStats?.totalRequests || 0,
      totalThreats: det.globalStats?.totalThreats || 0,
    },
    anomalyBreakdown: command.anomalyBreakdown,
    mitreCoverage: command.mitreCoverage,
    volume: command.volume,
    recentAlerts: (command.recentAlerts || []).slice(0, 12).map((a) => ({
      id: a.id, title: a.title, severity: a.severity, status: a.status, detectedAt: a.detectedAt, ipAddress: a.ipAddress, source: a.source,
    })),
    recentIncidents: (incidents.items || []).slice(0, 6).map((i) => ({
      id: i.id, title: i.title, severity: i.severity, status: i.status, createdAt: i.createdAt, alertCount: i.alertCount,
    })),
    posture: posture({ open, core: core.ok ? core.data : null, incidents: command.kpis?.openIncidents || 0 }),
    core: core.ok ? { ok: true, ...core.data } : core,
    host,
    ai,
  };
}

module.exports = { getCommandCenter, getOverview };
