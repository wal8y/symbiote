const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-bridge-mem-'));
process.env.SQLITE_PATH = path.join(tmp, 'unused.sqlite');

const bridgeModule = require('../services/coreAlertBridge');
const alertService = require('../services/alertService');
const incidentService = require('../services/incidentService');
const { register, arcadeMessage } = require('./coreAlertBridge.shared');

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const row = (over) => ({ id: 'a1', service: 'proxy', path: '/', rule: 'risk', severity: 'high', message: 'm', status: 'open', created_at: '2026-12-16T10:00:00Z', updated_at: '2026-12-16T10:00:00Z', ...over });

test('arcade messages parse into verdict, games, moves and time wasted', () => {
  const a = bridgeModule.parseArcade(arcadeMessage('203.0.113.80', { who: 'likely human', games: 'Snake, Tetris', moves: 7, wasted: '1m 5s', denied: true }));
  assert.equal(a.verdict, 'likely_human');
  assert.deepEqual(a.games, ['Snake', 'Tetris']);
  assert.equal(a.moves, 7);
  assert.equal(a.timeWasted, '1m 5s');
  assert.equal(a.denied, true);
  assert.equal(a.userAgent, 'python-requests/2.31');
  assert.equal(bridgeModule.parseArcade('Arcade trap: 1.2.3.4 fell for the fake admin-unlock game (likely AI agent / automation). Games: none yet. Moves: 0.').verdict, 'likely_agent');
});

test('rules map to titles, MITRE and severities', () => {
  const m = (over) => bridgeModule.mapAlert(row(over));
  const arcade = m({ rule: 'arcade_trap', path: 'arcade/203.0.113.80', severity: 'high', message: arcadeMessage('203.0.113.80', { who: 'likely human' }) });
  assert.equal(arcade.title, 'Human trapped in arcade honeypot (203.0.113.80)');
  assert.deepEqual(arcade.mitreTactics, ['TA0043', 'TA0006']);
  assert.ok(arcade.tags.includes('Reconnaissance'));
  assert.deepEqual(m({ rule: 'host.ssh_bruteforce', service: 'host:web1', path: '203.0.113.7', message: '12 failed logins from 203.0.113.7 within 5 min' }).mitreTechniques, ['T1110']);
  const brute = m({ rule: 'host.ssh_bruteforce', service: 'node:db2', path: '203.0.113.7', message: '12 failed logins from 203.0.113.7 within 5 min' });
  assert.equal(brute.title, 'SSH brute force on db2');
  assert.equal(brute.ipAddress, '203.0.113.7');
  const port = m({ rule: 'host.new_port', service: 'host:web1', path: 'tcp/4444', message: 'New listening port tcp/4444 on 0.0.0.0 opened by nc' });
  assert.deepEqual(port.mitreTechniques, ['T1571', 'T1205']);
  assert.equal(port.ipAddress, null);
  assert.deepEqual(m({ rule: 'host.file_changed', service: 'host:web1', path: '/etc/cron.d/x' }).mitreTechniques, ['T1053.003']);
  assert.deepEqual(m({ rule: 'host.file_changed', service: 'host:web1', path: '/etc/systemd/system/evil.service' }).mitreTechniques, ['T1543.002']);
  assert.deepEqual(m({ rule: 'host.file_changed', service: 'host:web1', path: '/root/.ssh/authorized_keys' }).mitreTechniques, ['T1098.004']);
  assert.deepEqual(m({ rule: 'host.file_changed', service: 'host:web1', path: '/opt/app/conf' }).mitreTechniques, ['T1098']);
  const sqli = m({ rule: 'crs_sqli', path: '/login', severity: 'critical' });
  assert.deepEqual(sqli.mitreTechniques, ['T1190']);
  assert.equal(sqli.title, 'SQL injection blocked (CRS) on /login');
  assert.equal(sqli.riskScore, 95);
  assert.deepEqual(m({ rule: 'secret_leak', service: 'git', path: 'src/a.js:3' }).mitreTechniques, ['T1552.001']);
  assert.deepEqual(m({ rule: 'crs_weird' }).mitreTechniques, ['T1190']);
  assert.deepEqual(m({ rule: 'sql_injection' }).mitreTechniques, ['T1190']);
  assert.equal(m({ rule: 'CVE-2024-1234', service: 'git' }).tags[1], 'vulnerability');
  assert.equal(m({ severity: 'warning' }).severity, 'medium');
  assert.equal(m({ severity: 'bogus' }).severity, 'medium');
  assert.equal(m({ rule: 'db_tautology', service: 'db:shop', path: 'k' }).title, 'Tautology injection against database (shop)');
  assert.equal(bridgeModule.extractIp(row({ rule: 'host.ssh_compromise', path: '2001:db8::5:root', message: 'Successful login as root from 2001:db8::5 after 3 failed attempts' })), '2001:db8::5');
});

test('status vocabularies translate both ways', () => {
  assert.equal(bridgeModule.toCoreStatus('new'), 'open');
  assert.equal(bridgeModule.toCoreStatus('investigating'), 'acknowledged');
  assert.equal(bridgeModule.toCoreStatus('false_positive'), 'resolved');
  assert.equal(bridgeModule.toCoreStatus('escalated'), null);
  assert.equal(bridgeModule.fromCoreStatus('resolved', 'escalated'), 'resolved');
  assert.equal(bridgeModule.fromCoreStatus('resolved', 'false_positive'), null);
  assert.equal(bridgeModule.fromCoreStatus('acknowledged', 'investigating'), null);
  assert.equal(bridgeModule.fromCoreStatus('open', 'resolved'), 'new');
});

test('incident plans pick the right key', () => {
  const plan = (over) => { const r = row(over); return bridgeModule.incidentPlan(r, bridgeModule.mapAlert(r)); };
  assert.equal(plan({ rule: 'arcade_trap', path: 'arcade/1.2.3.4', message: arcadeMessage('1.2.3.4') }).key, 'arcade:1.2.3.4');
  assert.equal(plan({ rule: 'crs_sqli', severity: 'critical' }).key, 'critical:a1');
  assert.equal(plan({ rule: 'crs_sqli', severity: 'high' }), null);
  assert.equal(plan({ rule: 'denied_ip', severity: 'critical' }), null);
  assert.equal(plan({ rule: 'honeypot', severity: 'critical', path: '/.env' }).key, 'honeypot:a1');
});

register(test, { label: 'memory', alertService, incidentService, bridgeModule });
