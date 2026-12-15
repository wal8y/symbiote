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
      (alertStats.byStatus?.investigating || 0);

    const version = process.env.GHOSTTRACE_VERSION || '0.0.0';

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
      version: '0.0.0',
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

module.exports = { getCommandCenter };
