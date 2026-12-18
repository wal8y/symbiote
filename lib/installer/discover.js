const net = require('net');
const { spawnSync } = require('child_process');

const DB_PORTS = {
  5432: { kind: 'postgres', label: 'PostgreSQL', guard: true },
  3306: { kind: 'mysql', label: 'MySQL / MariaDB', guard: true },
  27017: { kind: 'mongodb', label: 'MongoDB', guard: false },
  6379: { kind: 'redis', label: 'Redis', guard: false },
  1433: { kind: 'mssql', label: 'Microsoft SQL Server', guard: false },
};

const APP_PORTS = new Set([80, 443, 3000, 4000, 5000, 5173, 8000, 8080, 8443, 8888, 9000]);
const APP_PROCESSES = /^(node|bun|deno|python\d?(\.\d+)?|gunicorn|uvicorn|java|ruby|puma|php(-fpm)?|go|dotnet|nginx|caddy|httpd|apache2|docker-proxy|rails|beam\.smp)$/i;

function splitHostPort(addr) {
  const s = String(addr).trim();
  const m = /^(.*)[:.](\d+|\*)$/.exec(s);
  if (!m) return null;
  let host = m[1].replace(/^\[|\]$/g, '').replace(/%.*$/, '');
  if (host === '*' || host === '') host = '0.0.0.0';
  const port = Number(m[2]);
  if (!Number.isInteger(port)) return null;
  return { host, port };
}

function isLoopback(host) {
  return host === '127.0.0.1' || host === '::1' || host.startsWith('127.') || host === 'localhost' || host === '::ffff:127.0.0.1';
}

function parseSs(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 4) continue;
    const start = /^(LISTEN|UNCONN)$/.test(parts[0]) ? 1 : 0;
    const local = parts.slice(start).find((p) => /[:.](\d+)$/.test(p) && !/^\d+$/.test(p));
    const hp = local && splitHostPort(local);
    if (!hp) continue;
    const proc = /users:\(\("([^"]+)",pid=(\d+)/.exec(line);
    out.push({ ...hp, process: proc ? proc[1] : null, pid: proc ? Number(proc[2]) : null });
  }
  return out;
}

function parseLsof(text) {
  const out = [];
  for (const line of String(text).split('\n').slice(1)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 9) continue;
    const name = parts.find((p) => /:(\d+)$/.test(p) && p !== '(LISTEN)');
    const hp = name && splitHostPort(name);
    if (!hp) continue;
    out.push({ ...hp, process: parts[0].replace(/\\x20/g, ' '), pid: Number(parts[1]) || null });
  }
  return out;
}

function parseNetstat(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts[0] !== 'TCP' || !/LISTEN/i.test(parts[3] || '')) continue;
    const hp = splitHostPort(parts[1]);
    if (hp) out.push({ ...hp, process: null, pid: Number(parts[4]) || null });
  }
  return out;
}

function parseNetTcpJson(text) {
  let rows;
  try { rows = JSON.parse(text); } catch (_) { return []; }
  if (!Array.isArray(rows)) rows = rows ? [rows] : [];
  return rows
    .filter((r) => r && Number.isInteger(Number(r.LocalPort)))
    .map((r) => ({ host: String(r.LocalAddress || '0.0.0.0'), port: Number(r.LocalPort), process: r.ProcessName || null, pid: Number(r.OwningProcess) || null }));
}

function parseDockerPs(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    if (!line.trim()) continue;
    let row;
    try { row = JSON.parse(line); } catch (_) { continue; }
    const labels = {};
    for (const pair of String(row.Labels || '').split(',')) {
      const i = pair.indexOf('=');
      if (i > 0) labels[pair.slice(0, i)] = pair.slice(i + 1);
    }
    const published = [];
    for (const spec of String(row.Ports || '').split(',')) {
      const m = /^\s*(.*?):(\d+)->(\d+)\/(tcp|udp)/.exec(spec);
      if (m && m[4] === 'tcp') published.push({ hostIp: m[1].replace(/^\[|\]$/g, '') || '0.0.0.0', hostPort: Number(m[2]), containerPort: Number(m[3]) });
    }
    out.push({
      id: row.ID,
      name: row.Names,
      image: row.Image,
      published,
      composeFile: (labels['com.docker.compose.project.config_files'] || '').split(',')[0] || null,
      composeService: labels['com.docker.compose.service'] || null,
      composeDir: labels['com.docker.compose.project.working_dir'] || null,
    });
  }
  return out;
}

function mergeListeners(listeners, containers = [], { exclude = [] } = {}) {
  const byPort = new Map();
  for (const l of listeners) {
    if (exclude.includes(l.port)) continue;
    const entry = byPort.get(l.port) || { port: l.port, addresses: [], process: null, pid: null, container: null };
    if (!entry.addresses.includes(l.host)) entry.addresses.push(l.host);
    entry.process = entry.process || l.process;
    entry.pid = entry.pid || l.pid;
    byPort.set(l.port, entry);
  }
  for (const c of containers) {
    for (const p of c.published) {
      if (exclude.includes(p.hostPort)) continue;
      const entry = byPort.get(p.hostPort) || { port: p.hostPort, addresses: [], process: 'docker', pid: null, container: null };
      if (!entry.addresses.includes(p.hostIp)) entry.addresses.push(p.hostIp);
      entry.container = { name: c.name, image: c.image, containerPort: p.containerPort, composeFile: c.composeFile, composeService: c.composeService };
      byPort.set(p.hostPort, entry);
    }
  }
  return [...byPort.values()]
    .map((e) => ({ ...e, public: e.addresses.some((a) => !isLoopback(a)) }))
    .sort((a, b) => a.port - b.port);
}

function run(cmd, args, timeout = 5000) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', timeout, windowsHide: true });
  if (r.error || r.status !== 0) return null;
  return r.stdout;
}

function listListeners(platform = process.platform) {
  if (platform === 'win32') {
    const ps = run('powershell', ['-NoProfile', '-Command',
      'Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{ LocalAddress=$_.LocalAddress; LocalPort=$_.LocalPort; OwningProcess=$_.OwningProcess; ProcessName=(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } } | ConvertTo-Json -Compress']);
    if (ps) return { source: 'Get-NetTCPConnection', listeners: parseNetTcpJson(ps) };
    const ns = run('netstat', ['-ano', '-p', 'TCP']);
    return { source: 'netstat', listeners: ns ? parseNetstat(ns) : [] };
  }
  if (platform === 'linux') {
    const ss = run('ss', ['-Hltnp']);
    if (ss != null) return { source: 'ss', listeners: parseSs(ss) };
  }
  const lsof = run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN']);
  if (lsof != null) return { source: 'lsof', listeners: parseLsof(lsof) };
  const ns = run('netstat', ['-an']);
  return { source: 'netstat', listeners: ns ? parseNetstatPosix(ns) : [] };
}

function parseNetstatPosix(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (!/^tcp/.test(parts[0] || '') || !/LISTEN/.test(line)) continue;
    const hp = splitHostPort(parts[3]);
    if (hp) out.push({ ...hp, process: null, pid: null });
  }
  return out;
}

function listContainers() {
  const out = run('docker', ['ps', '--format', '{{json .}}'], 8000);
  return out ? parseDockerPs(out) : [];
}

function classifyBanner(buf) {
  if (!buf || !buf.length) return null;
  const text = buf.toString('latin1');
  if (/^HTTP\/\d/.test(text)) return { kind: 'http' };
  if (buf.length > 5 && buf[4] === 0x0a && /\d+\.\d+/.test(text.slice(5, 40))) return { kind: 'mysql', detail: text.slice(5, 40).split('\0')[0] };
  if (text.startsWith('SSH-')) return { kind: 'ssh', detail: text.split('\r')[0] };
  if (/^220[ -]/.test(text)) return { kind: 'smtp-or-ftp', detail: text.split('\r')[0] };
  if (buf[0] === 0x15 && buf[1] === 0x03) return { kind: 'tls' };
  return { kind: 'unknown-banner' };
}

function parseHttpHead(text) {
  const m = /^HTTP\/(\d(?:\.\d)?) (\d{3})/.exec(text);
  if (!m) return null;
  const server = /\r\nserver:\s*([^\r\n]+)/i.exec(text);
  const powered = /\r\nx-powered-by:\s*([^\r\n]+)/i.exec(text);
  return { kind: 'http', status: Number(m[2]), server: server ? server[1].slice(0, 80) : null, poweredBy: powered ? powered[1].slice(0, 80) : null };
}

function probe(port, { host = '127.0.0.1', bannerWaitMs = 300, timeoutMs = 1500 } = {}) {
  return new Promise((resolve) => {
    const chunks = [];
    let phase = 'banner';
    let done = false;
    const finish = (result) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(result);
    };
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => finish(chunks.length ? classifyAll() : { kind: 'silent' }), timeoutMs);
    const classifyAll = () => {
      const buf = Buffer.concat(chunks);
      if (phase === 'http') return parseHttpHead(buf.toString('latin1')) || classifyBanner(buf) || { kind: 'unknown' };
      return classifyBanner(buf) || { kind: 'unknown' };
    };
    socket.on('connect', () => {
      setTimeout(() => {
        if (done) return;
        if (chunks.length) return finish(classifyAll());
        phase = 'http';
        socket.write(`GET / HTTP/1.1\r\nHost: localhost:${port}\r\nUser-Agent: symbiote-setup\r\nAccept: */*\r\nConnection: close\r\n\r\n`);
      }, bannerWaitMs);
    });
    socket.on('data', (d) => {
      chunks.push(d);
      if (phase === 'http' && Buffer.concat(chunks).includes('\r\n\r\n')) finish(classifyAll());
    });
    socket.on('end', () => finish(chunks.length ? classifyAll() : { kind: 'closed' }));
    socket.on('error', (err) => finish({ kind: 'unreachable', detail: err.code }));
  });
}

function probeHost(addresses) {
  if (addresses.includes('0.0.0.0')) return '127.0.0.1';
  if (addresses.includes('::')) return '::1';
  const v4 = addresses.find((a) => a.includes('.'));
  return v4 || addresses[0] || '127.0.0.1';
}

function classifyByPort(port) {
  return DB_PORTS[port] ? { ...DB_PORTS[port], by: 'port' } : null;
}

function scoreBackend(s) {
  if (s.role === 'database' || s.probe?.kind !== 'http') return -1;
  let score = 3;
  if (s.public) score += 2;
  if (s.process && APP_PROCESSES.test(s.process)) score += 1;
  if (s.container) score += 1;
  if (APP_PORTS.has(s.port)) score += 1;
  return score;
}

function annotate(services) {
  const out = services.map((s) => {
    const db = classifyByPort(s.port) || (s.probe && ['mysql'].includes(s.probe.kind) ? { kind: s.probe.kind, label: 'MySQL / MariaDB', guard: true, by: 'banner' } : null);
    return { ...s, role: db ? 'database' : s.probe?.kind === 'http' ? 'http' : 'other', db };
  });
  for (const s of out) s.score = scoreBackend(s);
  return out;
}

function guess(services) {
  const backends = services.filter((s) => s.score >= 0).sort((a, b) => b.score - a.score || a.port - b.port);
  return {
    backend: backends[0] ? backends[0].port : null,
    databases: services.filter((s) => s.role === 'database').map((s) => s.port),
  };
}

async function discover({ platform = process.platform, exclude = [], probeHttp = true, docker = true } = {}) {
  const { source, listeners } = listListeners(platform);
  const containers = docker ? listContainers() : [];
  const merged = mergeListeners(listeners, containers, { exclude });
  const probed = [];
  for (const s of merged) {
    if (classifyByPort(s.port) || !probeHttp) {
      probed.push({ ...s, probe: null });
      continue;
    }
    const host = probeHost(s.addresses);
    probed.push({ ...s, probe: await probe(s.port, { host }) });
  }
  const services = annotate(probed);
  return { source, containers, services, guess: guess(services) };
}

function describe(s) {
  const bits = [];
  if (s.db) bits.push(s.db.label);
  else if (s.probe?.kind === 'http') bits.push(`HTTP ${s.probe.status}${s.probe.server ? ` ${s.probe.server}` : ''}${s.probe.poweredBy ? ` (${s.probe.poweredBy})` : ''}`);
  else if (s.probe) bits.push(s.probe.kind);
  if (s.process) bits.push(s.process);
  if (s.container) bits.push(`container ${s.container.name}`);
  bits.push(s.public ? 'public' : 'loopback only');
  return bits.join(' · ');
}

module.exports = {
  DB_PORTS,
  splitHostPort,
  isLoopback,
  parseSs,
  parseLsof,
  parseNetstat,
  parseNetTcpJson,
  parseDockerPs,
  mergeListeners,
  classifyBanner,
  parseHttpHead,
  annotate,
  guess,
  probe,
  probeHost,
  discover,
  describe,
};
