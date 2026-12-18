const net = require('net');
const { ANOMALY_MAP, TACTIC_LABELS } = require('../core/mitreMapper');

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const RISK = { info: 10, low: 25, medium: 50, high: 75, critical: 95 };

const RULES = {
  arcade_trap: { title: 'Arcade honeypot player', category: 'deception', tactics: ['TA0043', 'TA0006'], techniques: ['T1595', 'T1552'] },
  honeypot: { title: 'Honeypot trap touched', category: 'deception', tactics: ['TA0043', 'TA0007'], techniques: ['T1595', 'T1083'] },
  honeytoken: { title: 'Honeytoken credential used', category: 'deception', tactics: ['TA0006', 'TA0001'], techniques: ['T1552', 'T1078'] },
  'host.ssh_bruteforce': { title: 'SSH brute force', category: 'host', tactics: ['TA0006'], techniques: ['T1110'] },
  'host.ssh_compromise': { title: 'Successful SSH login after failed attempts', category: 'host', tactics: ['TA0006', 'TA0001'], techniques: ['T1110', 'T1078'] },
  'host.new_port': { title: 'New listening port', category: 'host', tactics: ['TA0011', 'TA0005'], techniques: ['T1571', 'T1205'] },
  'host.file_changed': { title: 'Protected file changed', category: 'host', tactics: ['TA0003'], techniques: ['T1098'] },
  'host.miner': { title: 'Crypto miner process', category: 'host', tactics: ['TA0040'], techniques: ['T1496'] },
  'host.suspicious_process': { title: 'Suspicious process', category: 'host', tactics: ['TA0002'], techniques: ['T1059'] },
  'host.deleted_binary': { title: 'Process running from a deleted binary', category: 'host', tactics: ['TA0005'], techniques: ['T1070.004'] },
  'host.cpu_hog': { title: 'Sustained CPU hog', category: 'host', tactics: ['TA0040'], techniques: ['T1496'] },
  'host.memory_pressure': { title: 'Memory pressure', category: 'host', tactics: ['TA0040'], techniques: ['T1499'] },
  'host.disk_full': { title: 'Disk almost full', category: 'host', tactics: ['TA0040'], techniques: ['T1499'] },
  crs_sqli: { title: 'SQL injection blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_xss: { title: 'Cross-site scripting blocked (CRS)', category: 'waf', tactics: ['TA0001', 'TA0002'], techniques: ['T1189', 'T1059.007'] },
  crs_rce: { title: 'Remote code execution blocked (CRS)', category: 'waf', tactics: ['TA0001', 'TA0002'], techniques: ['T1190', 'T1059'] },
  crs_lfi: { title: 'Local file inclusion blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_rfi: { title: 'Remote file inclusion blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_scanner: { title: 'Vulnerability scanner detected (CRS)', category: 'waf', tactics: ['TA0043'], techniques: ['T1595.002'] },
  crs_session_fixation: { title: 'Session fixation blocked (CRS)', category: 'waf', tactics: ['TA0006'], techniques: ['T1539'] },
  crs_protocol: { title: 'HTTP protocol attack blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_php: { title: 'PHP injection blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_java: { title: 'Java attack blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_generic: { title: 'Generic attack blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  crs_other: { title: 'Attack blocked (CRS)', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
  db_union_injection: { title: 'UNION injection against database', category: 'database', tactics: ['TA0001'], techniques: ['T1190'] },
  db_time_based_injection: { title: 'Time-based injection against database', category: 'database', tactics: ['TA0001'], techniques: ['T1190'] },
  db_tautology: { title: 'Tautology injection against database', category: 'database', tactics: ['TA0001'], techniques: ['T1190'] },
  db_privilege_escalation: { title: 'Database privilege escalation', category: 'database', tactics: ['TA0004'], techniques: ['T1068'] },
  db_file_access: { title: 'Database file access', category: 'database', tactics: ['TA0009'], techniques: ['T1005'] },
  db_command_exec: { title: 'Command execution through database', category: 'database', tactics: ['TA0002'], techniques: ['T1059'] },
  db_vulnerability: { title: 'Database vulnerability', category: 'database', tactics: ['TA0001'], techniques: ['T1190'] },
  db_user: { title: 'Suspicious database user', category: 'database', tactics: ['TA0003'], techniques: ['T1136'] },
  secret_leak: { title: 'Secret committed to git', category: 'code', tactics: ['TA0006'], techniques: ['T1552.001'] },
  self_scan: { title: 'Self-scan finding', category: 'code', tactics: ['TA0001'], techniques: ['T1190'] },
  new_commit: { title: 'New commit deployed', category: 'code', tactics: [], techniques: [] },
  new_surface: { title: 'New attack surface in commit', category: 'code', tactics: ['TA0001'], techniques: ['T1190'] },
  denied_ip: { title: 'Denied address blocked', category: 'network', tactics: ['TA0001'], techniques: ['T1190'] },
  crowdsec_ban: { title: 'CrowdSec-banned address blocked', category: 'network', tactics: ['TA0043'], techniques: ['T1595'] },
  tor_exit: { title: 'Tor exit node blocked', category: 'network', tactics: ['TA0011'], techniques: ['T1090.003'] },
  spamhaus_drop: { title: 'Spamhaus DROP address blocked', category: 'network', tactics: ['TA0011'], techniques: ['T1583'] },
  datacenter_ip: { title: 'Datacenter address blocked', category: 'network', tactics: ['TA0043'], techniques: ['T1595'] },
  upstream_failure: { title: 'Upstream failure', category: 'availability', tactics: ['TA0040'], techniques: ['T1499'] },
  risk: { title: 'High-risk request', category: 'waf', tactics: ['TA0001'], techniques: ['T1190'] },
};

const FILE_TECHNIQUES = [
  [/authorized_keys/, ['TA0003'], ['T1098.004']],
  [/cron|crontab|anacron/, ['TA0003', 'TA0002'], ['T1053.003']],
  [/systemd|\.service$|init\.d|rc\.local/, ['TA0003'], ['T1543.002']],
  [/sudoers/, ['TA0004'], ['T1548.003']],
  [/\/etc\/(passwd|shadow|group|gshadow)/, ['TA0003'], ['T1136.001', 'T1098']],
  [/ld\.so\.preload/, ['TA0003', 'TA0005'], ['T1574.006']],
  [/pam\.d|sshd_config/, ['TA0006', 'TA0003'], ['T1556']],
  [/\.bashrc|\.profile|bash_profile|profile\.d/, ['TA0003'], ['T1546.004']],
  [/\/etc\/hosts$/, ['TA0040'], ['T1565.001']],
];

const ORIGIN_BLOCKS = new Set(['denied_ip', 'crowdsec_ban', 'tor_exit', 'spamhaus_drop', 'datacenter_ip']);

const VERDICT_WHO = {
  'AI agent / automation': 'agent',
  'likely AI agent / automation': 'likely_agent',
  'likely human': 'likely_human',
};

const VERDICT_TITLE = {
  agent: 'AI agent',
  likely_agent: 'Likely AI agent',
  likely_human: 'Human',
  unknown: 'Unknown client',
};

function normSeverity(s) {
  const v = String(s || '').toLowerCase();
  if (SEVERITIES.includes(v)) return v;
  if (v === 'warning' || v === 'warn') return 'medium';
  if (v === 'error') return 'high';
  return 'medium';
}

function humanize(rule) {
  const text = String(rule || 'alert').replace(/^host\./, '').replace(/[_.]+/g, ' ').trim();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/;
const isIp = (v) => net.isIP(String(v || '')) !== 0;

function extractIp(row) {
  const path = String(row.path || '');
  if (row.rule === 'arcade_trap' && path.startsWith('arcade/')) return isIp(path.slice(7)) ? path.slice(7) : null;
  if (row.rule === 'host.ssh_bruteforce' && isIp(path)) return path;
  if (row.rule === 'host.ssh_compromise' && path.includes(':')) {
    const head = path.slice(0, path.lastIndexOf(':'));
    if (isIp(head)) return head;
  }
  if (row.rule === 'host.new_port') return null;
  const msg = String(row.message || '');
  const m = msg.match(/from ([0-9a-f.:]+[0-9a-f])/i);
  if (m && isIp(m[1])) return m[1];
  const v4 = msg.match(IPV4);
  if (v4 && !/^(0\.0\.0\.0|127\.)/.test(v4[0])) return v4[0];
  return null;
}

function parseArcade(message) {
  const msg = String(message || '');
  const pick = (re) => { const m = msg.match(re); return m ? m[1].trim() : null; };
  const who = pick(/game \(([^)]*)\)\./);
  const verdict = VERDICT_WHO[who] || 'unknown';
  const games = pick(/Games: ([^.]*)\./);
  const score = msg.match(/Last score: (-?\d+) at stage (\d+)/);
  return {
    verdict,
    who: who || 'unknown client',
    games: games && games !== 'none yet' ? games.split(',').map((g) => g.trim()).filter(Boolean) : [],
    moves: Number(pick(/Moves: (\d+)/) || 0),
    timeWasted: pick(/Time wasted: ([^.]*)\./) || '0s',
    score: score ? Number(score[1]) : 0,
    stage: score ? Number(score[2]) : 0,
    pageLoads: Number(pick(/Page loads: (\d+)/) || 0),
    apiCalls: Number(pick(/API calls: (\d+)/) || 0),
    claims: Number(pick(/claims: (\d+)/) || 0),
    denied: /Address denied/.test(msg),
    reasons: pick(/Reasons: (.*?)\. UA:/),
    userAgent: pick(/UA: (.*)$/),
  };
}

function ruleInfo(row) {
  const rule = String(row.rule || '');
  let info = RULES[rule];
  if (!info && rule.startsWith('crs_')) info = RULES.crs_other;
  if (!info && /^cve/i.test(rule)) info = { title: 'Known vulnerability (CVE)', category: 'vulnerability', tactics: ['TA0001'], techniques: ['T1190'] };
  if (!info && rule.startsWith('db_')) info = { title: humanize(rule), category: 'database', tactics: ['TA0001'], techniques: ['T1190'] };
  if (!info && rule.startsWith('host.')) info = { title: humanize(rule), category: 'host', tactics: ['TA0002'], techniques: ['T1059'] };
  if (!info && ANOMALY_MAP[rule]) info = { title: humanize(rule), category: 'waf', ...ANOMALY_MAP[rule] };
  if (!info) info = { title: humanize(rule), category: 'core', tactics: [], techniques: [] };
  info = { ...info };
  if (rule === 'host.file_changed') {
    const target = String(row.path || row.message || '');
    const hit = FILE_TECHNIQUES.find(([re]) => re.test(target));
    if (hit) info = { ...info, tactics: hit[1], techniques: hit[2] };
  }
  return info;
}

function hostLabel(service) {
  const s = String(service || '');
  if (s.startsWith('host:')) return s.slice(5);
  if (s.startsWith('node:')) return s.slice(5);
  return null;
}

function mapAlert(row, ipOverride) {
  const info = ruleInfo(row);
  const severity = normSeverity(row.severity);
  const ip = extractIp(row) || ipOverride || null;
  const host = hostLabel(row.service);
  let title = info.title;
  let arcade = null;
  if (row.rule === 'arcade_trap') {
    arcade = parseArcade(row.message);
    title = `${VERDICT_TITLE[arcade.verdict]} trapped in arcade honeypot (${ip || 'unknown'})`;
  } else if (host) {
    title = `${info.title} on ${host}`;
  } else if ((row.rule === 'honeytoken' || row.rule === 'honeypot') && ip) {
    title = `${info.title} by ${ip}${row.path ? ` on ${row.path}` : ''}`;
  } else if (row.path && !String(row.service).startsWith('db:') && row.service !== 'git') {
    title = `${info.title} on ${row.path}`;
  } else if (String(row.service).startsWith('db:')) {
    title = `${info.title} (${String(row.service).slice(3)})`;
  }
  const labels = info.tactics.map((t) => TACTIC_LABELS[t] || t);
  return {
    title: title.slice(0, 500),
    description: String(row.message || '').slice(0, 4000),
    severity,
    source: 'external_monitor',
    service: String(row.service || 'symbiote').slice(0, 128),
    ipAddress: ip,
    anomalyTypes: [row.rule],
    mitreTactics: info.tactics,
    mitreTechniques: info.techniques,
    riskScore: RISK[severity],
    tags: [...new Set(['symbiote-core', info.category, ...labels.slice(0, 2)])],
    detectedAt: row.created_at ? new Date(row.created_at) : new Date(),
    rawActivity: {
      origin: 'symbiote_core',
      source: 'Symbiote core',
      coreAlertId: row.id,
      rule: row.rule,
      category: info.category,
      service: row.service,
      path: row.path || null,
      ip,
      host,
      message: row.message,
      coreStatus: row.status,
      coreCreatedAt: row.created_at,
      coreUpdatedAt: row.updated_at,
      repoPath: row.repo_path || null,
      commitSha: row.commit_sha || null,
      ...(arcade ? { arcade } : {}),
    },
  };
}

function toCoreStatus(status) {
  if (status === 'new') return 'open';
  if (status === 'acknowledged' || status === 'investigating') return 'acknowledged';
  if (status === 'resolved' || status === 'false_positive') return 'resolved';
  return null;
}

function fromCoreStatus(coreStatus, current) {
  if (coreStatus === 'resolved') return ['resolved', 'false_positive'].includes(current) ? null : 'resolved';
  if (coreStatus === 'acknowledged') return current === 'new' ? 'acknowledged' : null;
  if (coreStatus === 'open') return ['resolved', 'false_positive'].includes(current) ? 'new' : null;
  return null;
}

function incidentSeverity(sev) {
  return sev === 'info' ? 'low' : sev;
}

function arcadeSummary(ip, a) {
  const games = a.games.length ? a.games.join(', ') : 'none yet';
  return `${VERDICT_TITLE[a.verdict]} at ${ip} fell for the fake "win to unlock admin" arcade. Verdict: ${a.who}. Games: ${games}. Moves: ${a.moves}. Time wasted: ${a.timeWasted}. Last score ${a.score} at stage ${a.stage}; ${a.apiCalls} API calls, ${a.pageLoads} page loads, ${a.claims} token claims.${a.denied ? ' Address denied.' : ''} The game never ends and grants no privilege.`;
}

function incidentPlan(row, mapped) {
  const ip = mapped.ipAddress;
  const sev = incidentSeverity(mapped.severity);
  if (row.rule === 'arcade_trap') {
    const a = mapped.rawActivity.arcade;
    return {
      key: `arcade:${ip || row.id}`,
      kind: 'arcade',
      title: `${VERDICT_TITLE[a.verdict]} trapped in arcade honeypot (${ip || 'unknown'})`,
      summary: arcadeSummary(ip || 'unknown', a),
      severity: a.verdict === 'agent' || a.verdict === 'likely_agent' ? 'critical' : sev,
      priority: 1,
    };
  }
  if (row.rule === 'honeytoken') {
    return {
      key: `honeytoken:${ip || row.id}`,
      kind: 'honeytoken',
      title: `Honeytoken credential used${ip ? ` (${ip})` : ''}`,
      summary: `A planted bait credential was presented to the proxy${ip ? ` by ${ip}` : ''}. Whoever holds it read a decoy file or trap. Latest: ${row.message}`,
      severity: 'critical',
      priority: 1,
    };
  }
  if (row.rule === 'honeypot') {
    return {
      key: `honeypot:${ip || row.id}`,
      kind: 'honeypot',
      title: `Honeypot traps touched${ip ? ` by ${ip}` : ''}`,
      summary: `${ip || 'A client'} requested decoy paths that no legitimate user visits. Latest: ${row.message}`,
      severity: sev === 'critical' ? 'critical' : 'high',
      priority: 2,
    };
  }
  if (row.rule === 'host.ssh_compromise') {
    return {
      key: `ssh_compromise:${row.service}:${ip || row.id}`,
      kind: 'ssh_compromise',
      title: `Successful login after failed attempts${ip ? ` from ${ip}` : ''}${mapped.rawActivity.host ? ` on ${mapped.rawActivity.host}` : ''}`,
      summary: `${row.message}. Treat the account as compromised until verified.`,
      severity: 'critical',
      priority: 1,
    };
  }
  if (mapped.severity === 'critical' && !ORIGIN_BLOCKS.has(row.rule)) {
    return {
      key: `critical:${row.id}`,
      kind: 'critical',
      title: `[Core] ${mapped.title}`,
      summary: row.message,
      severity: 'critical',
      priority: 1,
    };
  }
  return null;
}

function arcadeNote(prev, next) {
  if (!prev) return null;
  const notes = [];
  if (prev.verdict !== next.verdict) notes.push(`Verdict changed: ${VERDICT_TITLE[prev.verdict]} → ${VERDICT_TITLE[next.verdict]}`);
  const fresh = next.games.filter((g) => !prev.games.includes(g));
  if (fresh.length) notes.push(`Started playing ${fresh.join(', ')}`);
  if (!prev.denied && next.denied) notes.push('Address denied at the proxy');
  const step = (n) => Math.floor(n / 100);
  if (step(next.moves) > step(prev.moves)) notes.push(`Passed ${step(next.moves) * 100} moves (${next.timeWasted} wasted)`);
  return notes.length ? notes.join('; ') : null;
}

function createBridge(opts = {}) {
  const core = opts.call ? { call: opts.call, token: opts.token || (() => 'test') } : (() => {
    const route = require('../routes/core');
    return { call: route.call, token: () => process.env.SYMBIOTE_CORE_TOKEN || '' };
  })();
  const alerts = opts.alerts || require('./alertService');
  const incidents = opts.incidents || require('./incidentService');
  const baseMs = opts.intervalMs || Math.max(2000, parseInt(process.env.SYMBIOTE_CORE_ALERTS_POLL_MS || '7000', 10) || 7000);
  const log = opts.log || console;
  const seen = new Map();
  const incidentIds = new Map();
  const ipCache = new Map();
  const state = { connected: false, lastError: null, lastSync: null, synced: 0, delay: baseMs, timer: null, running: false, stopped: true };

  async function enrichIp(row) {
    if (ipCache.has(row.id)) return ipCache.get(row.id);
    let ip = null;
    const s = String(row.service || '');
    if (row.path && !s.startsWith('host:') && !s.startsWith('node:') && !s.startsWith('db:') && s !== 'git') {
      try {
        const q = new URLSearchParams({ rule: row.rule, q: row.path, limit: '1' }).toString();
        const res = await core.call('GET', 'requests', q, undefined, 4000);
        const list = Array.isArray(res.data) ? res.data : (res.data?.items || res.data?.requests || []);
        ip = list[0]?.src_ip || null;
      } catch (_) {}
    }
    ipCache.set(row.id, ip);
    return ip;
  }

  async function findIncident(key) {
    const cached = incidentIds.get(key);
    if (cached) {
      const inc = await incidents.getById(cached);
      if (inc) return inc;
    }
    const inc = await incidents.findByTag(`core-key:${key}`);
    if (inc) incidentIds.set(key, inc.id);
    return inc;
  }

  async function syncIncident(row, mapped, alert, { created, prevArcade, wasResolved }) {
    const plan = incidentPlan(row, mapped);
    if (!plan) return null;
    let inc = await findIncident(plan.key);
    if (!inc) {
      if (row.status === 'resolved') return null;
      inc = await incidents.create({
        title: plan.title,
        summary: plan.summary,
        severity: plan.severity,
        priority: plan.priority,
        alertIds: [alert.id],
        tags: ['symbiote-core', `core-key:${plan.key}`, plan.kind],
        mitreTactics: mapped.mitreTactics,
        actor: 'symbiote-core',
      });
      incidentIds.set(plan.key, inc.id);
      return inc;
    }
    const linked = alert.incidentId === inc.id || (inc.alerts || []).some((a) => a.id === alert.id);
    let note = null;
    if (!linked) note = `Linked new core alert ${String(row.id).slice(0, 8)}`;
    if (row.rule === 'arcade_trap') {
      const earlier = (inc.alerts || [])
        .filter((a) => a.id !== alert.id && a.rawActivity?.arcade)
        .sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt))[0];
      const n = arcadeNote(prevArcade || earlier?.rawActivity?.arcade || null, mapped.rawActivity.arcade);
      if (n) note = note ? `${note}; ${n}` : n;
    }
    const severity = RANK[plan.severity] > RANK[inc.severity] ? plan.severity : undefined;
    return incidents.syncExternal(inc.id, {
      title: plan.title,
      summary: plan.summary,
      severity,
      mitreTactics: mapped.mitreTactics,
      alertId: linked ? undefined : alert.id,
      reopen: row.status !== 'resolved' && (created || wasResolved),
      note,
    });
  }

  async function syncRow(row) {
    const fp = `${row.status}|${row.updated_at}|${row.message}`;
    if (seen.get(row.id) === fp) return false;
    const key = `core:${row.id}`;
    const found = await alerts.findByProfileKey(key);
    const existing = found ? { ...found } : null;
    const fallbackIp = extractIp(row) ? null : (existing ? existing.ipAddress : await enrichIp(row));
    const mapped = mapAlert(row, fallbackIp);
    let alert;
    let created = false;
    let prevArcade = null;
    let wasResolved = false;
    if (existing) {
      prevArcade = existing.rawActivity?.arcade || null;
      const prevCore = existing.rawActivity?.coreStatus;
      const coreChanged = prevCore !== row.status;
      ({ alert } = await alerts.upsertExternal(key, mapped));
      if (coreChanged) {
        const next = fromCoreStatus(row.status, existing.status);
        if (next) {
          wasResolved = ['resolved', 'false_positive'].includes(existing.status) && next === 'new';
          alert = await alerts.updateStatus(existing.id, {
            status: next,
            resolutionNotes: next === 'resolved' ? 'Resolved in Symbiote core' : undefined,
            actor: 'symbiote-core',
            sync: false,
          }) || alert;
        }
      }
    } else {
      const status = row.status === 'resolved' ? 'resolved' : row.status === 'acknowledged' ? 'acknowledged' : 'new';
      const extra = status === 'resolved' ? { resolvedAt: new Date(), resolutionNotes: 'Resolved in Symbiote core' } : status === 'acknowledged' ? { acknowledgedAt: new Date() } : {};
      ({ alert, created } = await alerts.upsertExternal(key, { ...mapped, ...extra, status }));
    }
    const messageChanged = !existing || existing.description !== mapped.description || wasResolved;
    if (messageChanged || created) {
      await syncIncident(row, mapped, alert, { created, prevArcade, wasResolved });
    }
    seen.set(row.id, fp);
    state.synced++;
    return true;
  }

  async function tick() {
    if (!core.token()) {
      state.connected = false;
      return { ok: false, reason: 'not_configured' };
    }
    const res = await core.call('GET', 'alerts', null, undefined, 5000);
    if (res.status >= 400) {
      const err = new Error(res.data?.error || `core HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    const rows = Array.isArray(res.data) ? res.data : (res.data?.alerts || []);
    rows.sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
    let changed = 0;
    for (const row of rows) {
      if (!row?.id) continue;
      try {
        if (await syncRow(row)) changed++;
      } catch (err) {
        if (state.lastRowError !== err.message) log.warn(`[CoreAlerts] could not sync core alert ${row.id}: ${err.message}`);
        state.lastRowError = err.message;
      }
    }
    state.lastSync = new Date().toISOString();
    return { ok: true, total: rows.length, changed };
  }

  async function loop() {
    if (state.stopped) return;
    if (!state.running) {
      state.running = true;
      try {
        const out = await tick();
        if (out.ok) {
          if (!state.connected) log.log(`[CoreAlerts] syncing Symbiote core alerts into the Alert Queue (${out.total} seen)`);
          state.connected = true;
          state.lastError = null;
          state.delay = baseMs;
        } else {
          state.delay = 30000;
        }
      } catch (err) {
        if (state.connected) log.warn(`[CoreAlerts] lost Symbiote core (${err.message}); retrying quietly`);
        state.connected = false;
        state.lastError = err.message;
        state.delay = Math.min(60000, Math.max(baseMs, state.delay * 2));
      } finally {
        state.running = false;
      }
    }
    if (!state.stopped) {
      state.timer = setTimeout(loop, state.delay);
      state.timer.unref?.();
    }
  }

  function start(delayMs = 3000) {
    if (!state.stopped) return;
    state.stopped = false;
    state.timer = setTimeout(loop, delayMs);
    state.timer.unref?.();
  }

  function stop() {
    state.stopped = true;
    clearTimeout(state.timer);
  }

  async function pushStatus(alert) {
    const key = String(alert?.profileKey || '');
    if (!key.startsWith('core:')) return { pushed: false };
    const target = toCoreStatus(alert.status);
    if (!target || alert.rawActivity?.coreStatus === target) return { pushed: false };
    if (!core.token()) return { pushed: false, error: 'not_configured' };
    const coreId = key.slice(5);
    const res = await core.call('POST', `alerts/${encodeURIComponent(coreId)}/status`, null, { status: target }, 5000);
    if (res.status >= 400) throw new Error(res.data?.error || `core HTTP ${res.status}`);
    await alerts.upsertExternal(key, { rawActivity: { ...(alert.rawActivity || {}), coreStatus: target, coreUpdatedAt: res.data?.updated_at || alert.rawActivity?.coreUpdatedAt } });
    if (res.data?.updated_at) seen.set(coreId, `${target}|${res.data.updated_at}|${res.data.message}`);
    return { pushed: true, status: target };
  }

  return { tick, start, stop, pushStatus, syncRow, state, seen };
}

let shared = null;

function instance() {
  if (!shared) shared = createBridge();
  return shared;
}

function install(bridge) {
  if (shared && shared !== bridge) shared.stop();
  shared = bridge;
  return bridge;
}

function start() {
  if (['off', 'false', '0'].includes(String(process.env.SYMBIOTE_CORE_ALERTS || '').toLowerCase())) return null;
  const bridge = instance();
  bridge.start();
  return bridge;
}

async function pushStatus(alert) {
  return instance().pushStatus(alert);
}

function status() {
  const s = shared?.state;
  return s ? { connected: s.connected, lastSync: s.lastSync, lastError: s.lastError, synced: s.synced } : { connected: false };
}

module.exports = {
  createBridge,
  install,
  start,
  pushStatus,
  status,
  mapAlert,
  parseArcade,
  extractIp,
  incidentPlan,
  toCoreStatus,
  fromCoreStatus,
  ruleInfo,
};
