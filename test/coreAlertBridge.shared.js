const assert = require('node:assert/strict');

function arcadeMessage(ip, { who = 'AI agent / automation', games = 'Snake', moves = 20, wasted = '41s', score = 3, stage = 2, denied = false } = {}) {
  return `Arcade trap: ${ip} fell for the fake admin-unlock game (${who}). Games: ${games}. Moves: ${moves}. Time wasted: ${wasted}. Last score: ${score} at stage ${stage}. Page loads: 1, API calls: ${moves + 2}, claims: 1.${denied ? ' Address denied after the configured time limit.' : ''} Reasons: no browser page load; json api only. UA: python-requests/2.31`;
}

function fakeCore() {
  const alerts = new Map();
  const calls = [];
  let n = 0;
  let clock = Date.parse('2026-12-16T10:00:00Z');
  const stamp = () => new Date(clock += 1000).toISOString();
  const uuid = () => `00000000-0000-4000-8000-${String(++n).padStart(12, '0')}`;
  const core = {
    calls,
    alerts,
    down: false,
    requests: [],
    open(service, path, rule, severity, message) {
      for (const a of alerts.values()) {
        if (a.service === service && a.rule === rule && a.status === 'open' && (a.path || '') === (path || '')) {
          a.message = message;
          a.updated_at = stamp();
          return a;
        }
      }
      const t = stamp();
      const row = { id: uuid(), service, path, rule, severity, message, status: 'open', repo_path: null, commit_sha: null, created_at: t, updated_at: t };
      alerts.set(row.id, row);
      return row;
    },
    setStatus(id, status) {
      const a = alerts.get(id);
      a.status = status;
      a.updated_at = stamp();
      return a;
    },
    async call(method, path, query, body) {
      calls.push({ method, path, query, body });
      if (core.down) throw new Error('connect ECONNREFUSED');
      if (method === 'GET' && path === 'alerts') {
        return { status: 200, data: [...alerts.values()].sort((a, b) => b.updated_at.localeCompare(a.updated_at)).map((a) => ({ ...a })) };
      }
      const m = path.match(/^alerts\/([^/]+)\/status$/);
      if (method === 'POST' && m) {
        const a = alerts.get(decodeURIComponent(m[1]));
        if (!a) return { status: 404, data: { error: 'not found' } };
        if (!['open', 'acknowledged', 'resolved'].includes(body.status)) return { status: 400, data: { error: 'unknown alert status' } };
        return { status: 200, data: { ...core.setStatus(a.id, body.status) } };
      }
      if (method === 'GET' && path === 'requests') {
        const q = new URLSearchParams(query);
        return { status: 200, data: { items: core.requests.filter((r) => r.rule === q.get('rule') && r.path === q.get('q')) } };
      }
      return { status: 404, data: { error: 'Not a core endpoint' } };
    },
  };
  return core;
}

function register(test, { label, alertService, incidentService, bridgeModule }) {
  const core = fakeCore();
  const bridge = bridgeModule.install(bridgeModule.createBridge({ call: core.call, alerts: alertService, incidents: incidentService, log: { log() {}, warn() {} } }));
  const byCore = async (id) => alertService.findByProfileKey(`core:${id}`);
  const ip = '203.0.113.80';
  let arcadeId;

  test(`${label}: arcade player becomes one alert and one incident`, async () => {
    arcadeId = core.open('proxy', `arcade/${ip}`, 'arcade_trap', 'critical', arcadeMessage(ip)).id;
    const first = await bridge.tick();
    assert.equal(first.ok, true);
    await bridge.tick();
    const { items } = await alertService.list({ limit: 100 });
    const mine = items.filter((a) => a.profileKey === `core:${arcadeId}`);
    assert.equal(mine.length, 1);
    const a = mine[0];
    assert.equal(a.title, `AI agent trapped in arcade honeypot (${ip})`);
    assert.equal(a.ipAddress, ip);
    assert.equal(a.severity, 'critical');
    assert.equal(a.source, 'external_monitor');
    assert.equal(a.rawActivity.origin, 'symbiote_core');
    assert.equal(a.rawActivity.arcade.moves, 20);
    assert.deepEqual(a.mitreTechniques, ['T1595', 'T1552']);
    assert.ok(a.tags.includes('symbiote-core'));
    assert.equal(a.status, 'escalated');
    const incs = (await incidentService.list({})).items.filter((i) => (i.tags || []).includes(`core-key:arcade:${ip}`));
    assert.equal(incs.length, 1);
    assert.equal(incs[0].title, `AI agent trapped in arcade honeypot (${ip})`);
    assert.equal(incs[0].severity, 'critical');
    assert.match(incs[0].summary, /Moves: 20/);
    assert.equal(incs[0].core.kind, 'arcade');
    assert.equal(incs[0].core.ip, ip);
    assert.equal(incs[0].core.arcade.verdict, 'agent');
    assert.equal(incs[0].alertCount, 1);
  });

  test(`${label}: more moves update the alert and incident instead of duplicating`, async () => {
    core.open('proxy', `arcade/${ip}`, 'arcade_trap', 'critical', arcadeMessage(ip, { games: 'Snake, Pong', moves: 140, wasted: '3m 2s' }));
    const out = await bridge.tick();
    assert.equal(out.changed, 1);
    const all = (await alertService.list({ limit: 100 })).items.filter((x) => x.ipAddress === ip);
    assert.equal(all.length, 1);
    assert.match(all[0].description, /Moves: 140/);
    const incs = (await incidentService.list({})).items.filter((i) => (i.tags || []).includes(`core-key:arcade:${ip}`));
    assert.equal(incs.length, 1);
    assert.match(incs[0].summary, /Moves: 140/);
    assert.match(incs[0].summary, /3m 2s/);
    assert.deepEqual(incs[0].core.arcade.games, ['Snake', 'Pong']);
    const full = await incidentService.getById(incs[0].id);
    const notes = full.timeline.map((t) => t.message).join(' | ');
    assert.match(notes, /Started playing Pong/);
    assert.match(notes, /Passed 100 moves/);
    const again = await bridge.tick();
    assert.equal(again.changed, 0);
  });

  test(`${label}: honeytoken, ssh compromise and critical alerts open incidents; medium ones do not`, async () => {
    core.requests.push({ rule: 'honeytoken', path: '/api/admin', src_ip: '198.51.100.9' });
    core.open('proxy', '/api/admin', 'honeytoken', 'high', 'blocked honeytoken on /api/admin');
    core.open('host:web1', '203.0.113.7:root', 'host.ssh_compromise', 'critical', 'Successful login as root from 203.0.113.7 after 9 failed attempts');
    core.open('proxy', '/.env', 'honeypot', 'critical', 'blocked honeypot on /.env');
    core.open('host:web1', '/root/.ssh/authorized_keys', 'host.file_changed', 'medium', '/root/.ssh/authorized_keys changed: +1 line');
    await bridge.tick();
    const incs = (await incidentService.list({ limit: 100 })).items;
    const tagged = (k) => incs.filter((i) => (i.tags || []).some((t) => t.startsWith(`core-key:${k}`)));
    assert.equal(tagged('honeytoken:198.51.100.9').length, 1);
    assert.equal(tagged('ssh_compromise:host:web1:203.0.113.7').length, 1);
    assert.equal(tagged('honeypot:').length, 1);
    assert.match(tagged('honeypot:')[0].title, /Honeypot traps touched/);
    assert.equal(tagged('critical:').length, 0);
    core.open('proxy', '/login', 'crs_sqli', 'critical', 'blocked crs_sqli on /login');
    core.open('proxy', '/x', 'denied_ip', 'critical', 'blocked denied_ip on /x');
    await bridge.tick();
    const after = (await incidentService.list({ limit: 100 })).items.filter((i) => (i.tags || []).some((t) => t.startsWith('core-key:critical:')));
    assert.equal(after.length, 1);
    assert.match(after[0].title, /SQL injection blocked \(CRS\) on \/login/);
    const fileAlert = (await alertService.list({ limit: 100 })).items.find((a) => a.rawActivity?.rule === 'host.file_changed');
    assert.deepEqual(fileAlert.mitreTechniques, ['T1098.004']);
    assert.equal(fileAlert.title, 'Protected file changed on web1');
    assert.equal(fileAlert.incidentId || null, null);
    const ht = (await alertService.list({ limit: 100 })).items.find((a) => a.rawActivity?.rule === 'honeytoken');
    assert.equal(ht.ipAddress, '198.51.100.9');
  });

  test(`${label}: resolving in the console resolves in the core, and core resolutions come back`, async () => {
    const fileRow = [...core.alerts.values()].find((a) => a.rule === 'host.file_changed');
    const fileAlert = await byCore(fileRow.id);
    await alertService.updateStatus(fileAlert.id, { status: 'acknowledged' });
    assert.equal(core.alerts.get(fileRow.id).status, 'acknowledged');
    await alertService.updateStatus(fileAlert.id, { status: 'resolved', resolutionNotes: 'expected key rotation' });
    assert.equal(core.alerts.get(fileRow.id).status, 'resolved');
    const pushes = core.calls.filter((c) => c.method === 'POST').length;
    await bridge.tick();
    assert.equal((await byCore(fileRow.id)).status, 'resolved');
    assert.equal(core.calls.filter((c) => c.method === 'POST').length, pushes);

    const sshRow = [...core.alerts.values()].find((a) => a.rule === 'host.ssh_compromise');
    core.setStatus(sshRow.id, 'resolved');
    await bridge.tick();
    const ssh = await byCore(sshRow.id);
    assert.equal(ssh.status, 'resolved');
    assert.equal(core.calls.filter((c) => c.method === 'POST').length, pushes);
  });

  test(`${label}: closing the arcade incident resolves its core alert; new play reopens the same incident`, async () => {
    const inc = (await incidentService.list({ limit: 100 })).items.find((i) => (i.tags || []).includes(`core-key:arcade:${ip}`));
    await incidentService.update(inc.id, { status: 'resolved' });
    assert.equal(core.alerts.get(arcadeId).status, 'resolved');
    await bridge.tick();
    const fresh = core.open('proxy', `arcade/${ip}`, 'arcade_trap', 'critical', arcadeMessage(ip, { games: 'Snake, Pong, Tetris', moves: 160, wasted: '3m 40s' }));
    assert.notEqual(fresh.id, arcadeId);
    await bridge.tick();
    const incs = (await incidentService.list({ limit: 100 })).items.filter((i) => (i.tags || []).includes(`core-key:arcade:${ip}`));
    assert.equal(incs.length, 1);
    assert.equal(incs[0].status, 'open');
    assert.equal(incs[0].alertCount, 2);
    assert.match(incs[0].summary, /Moves: 160/);
    const linked = await byCore(fresh.id);
    assert.equal(linked.incidentId, incs[0].id);
    assert.equal(linked.status, 'escalated');
    const later = core.open('proxy', `arcade/${ip}`, 'arcade_trap', 'critical', arcadeMessage(ip, { who: 'likely AI agent / automation', games: 'Snake, Pong, Tetris', moves: 170, wasted: '3m 50s' }));
    assert.equal(later.id, fresh.id);
    await bridge.tick();
    const full = await incidentService.getById(incs[0].id);
    const notes = full.timeline.map((t) => t.message).join(' | ');
    assert.match(notes, /Linked new core alert .*Started playing Tetris/);
    assert.match(notes, /Verdict changed: AI agent → Likely AI agent/);
    assert.equal(full.title, `Likely AI agent trapped in arcade honeypot (${ip})`);
  });

  test(`${label}: unreachable core throws without touching the store and recovers`, async () => {
    const before = (await alertService.list({ limit: 200 })).total;
    core.down = true;
    await assert.rejects(bridge.tick(), /ECONNREFUSED/);
    core.down = false;
    const out = await bridge.tick();
    assert.equal(out.ok, true);
    assert.equal((await alertService.list({ limit: 200 })).total, before);
  });
}

module.exports = { register, fakeCore, arcadeMessage };
