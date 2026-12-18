const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const takeover = require('../lib/installer/takeover');
const service = require('../lib/installer/service');
const discover = require('../lib/installer/discover');
const ai = require('../lib/installer/ai');
const store = require('../lib/installer/state');

test('nftables takeover redirects only external traffic and is idempotent', () => {
  const script = takeover.nftScript({ publicPort: 3000, proxyPort: 8081 });
  assert.match(script, /^table inet symbiote \{\}\ndelete table inet symbiote\n/);
  assert.match(script, /type nat hook prerouting priority -110; policy accept;/);
  assert.match(script, /iifname != "lo" tcp dport 3000 redirect to :8081/);
  assert.doesNotMatch(script, /output/);
  const plan = takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: 'nft' });
  assert.equal(plan.mechanism, 'nftables');
  assert.equal(plan.upstream, 'http://127.0.0.1:3000');
  assert.deepEqual(plan.apply[0].cmd, ['nft', '-f', '-']);
  assert.equal(plan.apply[0].privileged, true);
  assert.deepEqual(plan.undo[0].cmd, ['nft', 'delete', 'table', 'inet', 'symbiote']);
});

test('iptables takeover inserts and deletes the same rule for IPv4 and IPv6', () => {
  const plan = takeover.planTakeover({ platform: 'linux', publicPort: 80, proxyPort: 8081, firewall: 'iptables', ipv6: true });
  assert.equal(plan.apply.length, 2);
  const add = plan.apply[0].cmd;
  const del = plan.undo[0].cmd;
  assert.deepEqual(add.slice(0, 6), ['iptables', '-t', 'nat', '-I', 'PREROUTING', '1']);
  assert.deepEqual(add.slice(6), del.slice(5));
  assert.ok(add.includes('!') && add[add.indexOf('!') + 2] === 'lo');
  assert.equal(add[add.length - 1], '8081');
  assert.equal(plan.apply[1].cmd[0], 'ip6tables');
  const v4only = takeover.planTakeover({ platform: 'linux', publicPort: 80, proxyPort: 8081, firewall: 'iptables', ipv6: false });
  assert.equal(v4only.apply.length, 1);
});

test('macOS takeover loads a pf anchor and releases its enable token on undo', () => {
  const plan = takeover.planTakeover({ platform: 'darwin', publicPort: 3000, proxyPort: 8081 });
  assert.equal(plan.mechanism, 'pf');
  assert.match(plan.apply[0].input, /rdr pass on ! lo0 inet proto tcp from any to any port 3000 -> 127\.0\.0\.1 port 8081/);
  assert.match(plan.apply[0].input, /inet6 .* -> ::1 port 8081/);
  assert.deepEqual(plan.apply[0].cmd, ['pfctl', '-a', takeover.PF_ANCHOR, '-f', '-']);
  assert.equal(plan.apply[1].capture.name, 'pfToken');
  assert.deepEqual(plan.undo[1].cmd, ['pfctl', '-X', '{pfToken}']);
});

test('Windows takeover moves the backend to a private port and binds the proxy publicly', () => {
  const plan = takeover.planTakeover({ platform: 'win32', publicPort: 3000, proxyPort: 8081, privatePort: 13000 });
  assert.equal(plan.mechanism, 'rebind');
  assert.equal(plan.proxyPort, 3000);
  assert.equal(plan.upstream, 'http://127.0.0.1:13000');
  assert.ok(plan.manual.some((l) => l.includes('PORT=13000')));
  assert.equal(plan.apply[0].cmd[0], 'netsh');
  assert.equal(plan.undo[0].cmd[3], 'delete');
  assert.throws(() => takeover.windowsPlan({ publicPort: 3000, privatePort: 3000 }), /differ/);
});

test('ports are validated before any command is generated', () => {
  assert.throws(() => takeover.nftScript({ publicPort: '3000; rm -rf /', proxyPort: 8081 }), /TCP port/);
  assert.throws(() => takeover.planTakeover({ platform: 'linux', publicPort: 70000, proxyPort: 8081, firewall: 'nft' }), /TCP port/);
  assert.throws(() => takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: null }), /firewall/);
});

test('apply and undo run through sudo in order and stop on a required failure', async () => {
  const plan = takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: 'iptables', ipv6: true });
  const calls = [];
  const exec = async (cmd, { input }) => { calls.push({ cmd, input }); return { status: 0, stdout: '', stderr: '' }; };
  const applied = await takeover.runSteps(plan.apply, { exec, isRoot: false, platform: 'linux' });
  assert.equal(applied.ok, true);
  assert.deepEqual(calls.map((c) => c.cmd[0]), ['sudo', 'sudo']);
  assert.deepEqual(calls.map((c) => c.cmd[1]), ['iptables', 'ip6tables']);

  calls.length = 0;
  const asRoot = await takeover.runSteps(plan.undo, { exec, isRoot: true, platform: 'linux' });
  assert.equal(asRoot.ok, true);
  assert.equal(calls[0].cmd[0], 'iptables');
  assert.equal(calls[0].cmd[3], '-D');

  const failing = async () => ({ status: 1, stdout: '', stderr: 'permission denied' });
  const failed = await takeover.runSteps(plan.apply, { exec: failing, isRoot: true, platform: 'linux' });
  assert.equal(failed.ok, false);
  assert.equal(failed.results.length, 1);
  const optional = await takeover.runSteps(plan.undo, { exec: failing, isRoot: true, platform: 'linux' });
  assert.equal(optional.ok, true);
});

test('dry run renders every command and executes nothing', async () => {
  const plan = takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: 'nft' });
  let executed = 0;
  const out = await takeover.runSteps([...plan.apply, ...plan.undo], { dryRun: true, isRoot: false, platform: 'linux', exec: async () => { executed += 1; return { status: 0 }; } });
  assert.equal(executed, 0);
  assert.equal(out.results.length, 2);
  assert.match(out.results[0].command, /^sudo nft -f - <<'EOF'\n/);
  assert.match(out.results[0].command, /redirect to :8081/);
  assert.equal(out.results[1].command, 'sudo nft delete table inet symbiote');
});

test('the pf token captured on apply is substituted on undo', async () => {
  const plan = takeover.planTakeover({ platform: 'darwin', publicPort: 3000, proxyPort: 8081 });
  const exec = async (cmd) => (cmd.includes('-E') ? { status: 0, stdout: '', stderr: 'pf enabled\nToken : 1234567\n' } : { status: 0, stdout: '', stderr: '' });
  const applied = await takeover.runSteps(plan.apply, { exec, isRoot: true, platform: 'darwin' });
  assert.equal(applied.captures.pfToken, '1234567');
  const seen = [];
  await takeover.runSteps(plan.undo, { exec: async (cmd) => { seen.push(cmd); return { status: 0, stdout: '', stderr: '' }; }, isRoot: true, platform: 'darwin', captures: applied.captures });
  assert.deepEqual(seen[1], ['pfctl', '-X', '1234567']);
  const skipped = await takeover.runSteps(plan.undo, { exec: async () => ({ status: 0, stdout: '', stderr: '' }), isRoot: true, platform: 'darwin' });
  assert.equal(skipped.results[1].skipped, true);
});

test('compose edit publishes the backend port on loopback and can be undone', () => {
  const compose = [
    'services:',
    '  web:',
    '    ports:',
    '      - "3000:3000"',
    '      - 9229:9229',
    '  db:',
    '    ports:',
    "      - '127.0.0.1:5432:5432'",
    '',
  ].join('\n');
  const edit = takeover.composeEdit(compose, { publicPort: 3000, containerPort: 3000 });
  assert.equal(edit.changed, true);
  assert.equal(edit.changes.length, 1);
  assert.match(edit.text, /- "127\.0\.0\.1:3000:3000"/);
  assert.match(edit.text, /- 9229:9229/);
  assert.equal(takeover.composeEdit(edit.text, { publicPort: 3000 }).changed, false);
  assert.match(takeover.composeEdit('    - 0.0.0.0:8080:80/tcp', { publicPort: 8080 }).text, /- "127\.0\.0\.1:8080:80\/tcp"/);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-compose-'));
  const file = path.join(dir, 'docker-compose.yml');
  fs.writeFileSync(file, compose);
  const plan = takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: 'nft', docker: { name: 'web-1', service: 'web', containerPort: 3000, composeFile: file, composeText: compose } });
  assert.equal(plan.docker.composeChanges.length, 1);
  assert.match(plan.docker.recreate, /docker compose -f .* up -d web/);
  const change = takeover.applyComposeEdit(file, plan, path.join(dir, 'backups'));
  assert.equal(change.changed, true);
  assert.notEqual(fs.readFileSync(file, 'utf8'), compose);
  assert.equal(takeover.restoreBackup(change, { dryRun: true }).dryRun, true);
  assert.notEqual(fs.readFileSync(file, 'utf8'), compose);
  assert.equal(takeover.restoreBackup(change).ok, true);
  assert.equal(fs.readFileSync(file, 'utf8'), compose);
});

test('service plans start the supervisor and restore the takeover at boot', () => {
  const linuxTakeover = takeover.planTakeover({ platform: 'linux', publicPort: 3000, proxyPort: 8081, firewall: 'nft' });
  const p = service.plan({ platform: 'linux', node: '/usr/bin/node', cli: '/home/u/.symbiote/app/bin/symbiote.js', home: '/home/u/.symbiote', config: '/home/u/.config/symbiote', logs: '/tmp/l', takeover: linuxTakeover, userHome: '/home/u' });
  const unit = p.files[0];
  assert.equal(unit.path, '/home/u/.config/systemd/user/symbiote.service');
  assert.match(unit.content, /ExecStart=\/usr\/bin\/node \/home\/u\/\.symbiote\/app\/bin\/symbiote\.js up/);
  assert.match(unit.content, /WantedBy=default\.target/);
  const boot = p.files.find((f) => f.path.endsWith('symbiote-takeover.service'));
  assert.match(boot.content, /ExecStart=\/usr\/sbin\/nft -f \/etc\/symbiote\/takeover\.nft/);
  assert.ok(p.files.find((f) => f.path === '/etc/symbiote/takeover.nft').content.includes('redirect to :8081'));
  assert.ok(p.undo.some((s) => s.cmd && s.cmd.includes('disable')));

  const mac = service.plan({ platform: 'darwin', node: '/usr/local/bin/node', cli: '/Users/u/.symbiote/app/bin/symbiote.js', home: '/Users/u/.symbiote', config: '/c', logs: '/l', uid: 501, userHome: '/Users/u' });
  assert.match(mac.files[0].content, /<string>up<\/string>/);
  assert.deepEqual(mac.apply[0].cmd, ['launchctl', 'bootstrap', 'gui/501', mac.files[0].path]);

  const win = service.plan({ platform: 'win32', node: 'C:\\node\\node.exe', cli: 'C:\\Users\\u\\.symbiote\\app\\bin\\symbiote.js', home: 'h', config: 'c', logs: 'l' });
  assert.equal(win.apply[0].cmd[0], 'schtasks');
  assert.ok(win.apply[0].cmd.includes('"C:\\node\\node.exe" "C:\\Users\\u\\.symbiote\\app\\bin\\symbiote.js" up'));
});

test('listener tables from ss, lsof, netstat and docker are parsed', () => {
  const ss = [
    'LISTEN 0      511          0.0.0.0:3000       0.0.0.0:*    users:(("node",pid=4242,fd=20))',
    'LISTEN 0      4096       127.0.0.1:5432       0.0.0.0:*',
    'LISTEN 0      4096            [::]:8080          [::]:*    users:(("java",pid=7,fd=3))',
    'LISTEN 0      4096   127.0.0.53%lo:53         0.0.0.0:*',
  ].join('\n');
  const parsed = discover.parseSs(ss);
  assert.deepEqual(parsed[0], { host: '0.0.0.0', port: 3000, process: 'node', pid: 4242 });
  assert.equal(parsed[2].host, '::');
  assert.equal(parsed[3].host, '127.0.0.53');

  const lsof = 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 501 u 22u IPv6 0x1 0t0 TCP *:3000 (LISTEN)\npostgres 88 u 7u IPv4 0x2 0t0 TCP 127.0.0.1:5432 (LISTEN)';
  assert.deepEqual(discover.parseLsof(lsof).map((l) => [l.process, l.host, l.port]), [['node', '0.0.0.0', 3000], ['postgres', '127.0.0.1', 5432]]);

  const netstat = '  TCP    0.0.0.0:3000           0.0.0.0:0              LISTENING       1234\n  TCP    [::]:1433              [::]:0                 LISTENING       99';
  assert.deepEqual(discover.parseNetstat(netstat).map((l) => l.port), [3000, 1433]);
  assert.equal(discover.parseNetTcpJson('{"LocalAddress":"::","LocalPort":5000,"OwningProcess":4}')[0].port, 5000);

  const docker = JSON.stringify({ ID: 'abc', Names: 'shop-web-1', Image: 'shop', Ports: '0.0.0.0:3000->3000/tcp, [::]:3000->3000/tcp, 127.0.0.1:6379->6379/tcp', Labels: 'com.docker.compose.project.config_files=/srv/shop/compose.yml,com.docker.compose.service=web' });
  const [c] = discover.parseDockerPs(docker);
  assert.equal(c.composeFile, '/srv/shop/compose.yml');
  assert.equal(c.composeService, 'web');
  assert.deepEqual(c.published.map((p) => p.hostPort), [3000, 3000, 6379]);

  const merged = discover.mergeListeners(parsed, [c], { exclude: [8080] });
  assert.equal(merged.find((m) => m.port === 3000).container.composeService, 'web');
  assert.equal(merged.find((m) => m.port === 5432).public, false);
  assert.equal(merged.some((m) => m.port === 8080), false);
});

test('services are marked as backend or database by port, banner and HTTP probe', () => {
  assert.equal(discover.classifyBanner(Buffer.from('SSH-2.0-OpenSSH_9.6\r\n')).kind, 'ssh');
  const mysql = Buffer.concat([Buffer.from([0x4a, 0, 0, 0, 0x0a]), Buffer.from('8.0.36\0rest')]);
  assert.equal(discover.classifyBanner(mysql).kind, 'mysql');
  assert.deepEqual(discover.parseHttpHead('HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Powered-By: Express\r\n\r\n'), { kind: 'http', status: 200, server: 'nginx', poweredBy: 'Express' });
  const services = discover.annotate([
    { port: 5432, public: false, addresses: ['127.0.0.1'], probe: null },
    { port: 6379, public: false, addresses: ['127.0.0.1'], probe: null },
    { port: 3000, public: true, addresses: ['0.0.0.0'], process: 'node', probe: { kind: 'http', status: 200 } },
    { port: 39603, public: false, addresses: ['127.0.0.1'], process: 'claude', probe: { kind: 'http', status: 404 } },
    { port: 22, public: true, addresses: ['0.0.0.0'], probe: { kind: 'ssh' } },
  ]);
  assert.deepEqual(discover.guess(services), { backend: 3000, databases: [5432, 6379] });
  assert.equal(discover.probeHost(['127.0.0.53']), '127.0.0.53');
  assert.equal(discover.probeHost(['::']), '::1');
});

test('the AI answer is limited to discovered ports', () => {
  const services = [{ port: 3000 }, { port: 5432 }];
  assert.deepEqual(ai.sanitize(ai.extractJson('Sure: {"backend": 3000, "databases": [5432, 9999, 3000], "reason": "node app"}'), services), { backend: 3000, databases: [5432], reason: 'node app' });
  assert.equal(ai.sanitize(ai.extractJson('{"backend": 22}'), services).backend, null);
  assert.equal(ai.extractJson('no json'), null);
  const req = ai.request('anthropic', { apiKey: 'k', prompt: 'p' });
  assert.equal(req.url, 'https://api.anthropic.com/v1/messages');
  assert.equal(req.init.headers['anthropic-version'], '2023-06-01');
  assert.equal(ai.request('ollama', { prompt: 'p' }).url, 'http://127.0.0.1:11434/v1/chat/completions');
  assert.doesNotMatch(ai.buildPrompt([{ port: 3000, probe: { kind: 'http' } }], 'shop'), /password|secret/i);
});

test('setup state is written atomically with owner-only permissions', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-state-'));
  const file = path.join(dir, 'nested', 'state.json');
  store.save(file, { v: 1, secrets: { consoleToken: 't' } });
  assert.equal(store.load(file).secrets.consoleToken, 't');
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  store.update(file, (s) => { s.ports = { core: 1 }; return s; });
  assert.equal(store.load(file).ports.core, 1);
  assert.equal(fs.readdirSync(path.dirname(file)).length, 1);
});
