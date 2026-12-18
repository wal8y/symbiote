const fs = require('fs');
const net = require('net');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

function resolveBinary(L) {
  return L.binCandidates.find((p) => {
    try { return fs.statSync(p).isFile(); } catch (_) { return false; }
  }) || null;
}

function daemonEnv(state, L) {
  return {
    DATA_DIR: L.coreData,
    SYMBIOTE_PORT: String(state.ports.core),
    PROXY_PORT: String(state.ports.proxy),
    HOST: state.bind?.core || '0.0.0.0',
    CONSOLE_HOST: '127.0.0.1',
    PROXY_HOST: state.bind?.core || '0.0.0.0',
    SYMBIOTE_INGEST_KEY: state.secrets.ingestKey,
    JWT_SECRET: state.secrets.coreJwt,
    RUST_LOG: process.env.RUST_LOG || 'symbioted=info,symbiote=info',
  };
}

function consoleEnv(state, L) {
  return {
    PORT: String(state.ports.console),
    HOST: state.bind?.console || '0.0.0.0',
    SYMBIOTE_CORE_URL: `http://127.0.0.1:${state.ports.core}`,
    SYMBIOTE_CORE_TOKEN: state.secrets.consoleToken || '',
    SQLITE_PATH: path.join(L.consoleData, 'console.sqlite'),
    JWT_SECRET: state.secrets.consoleJwt,
    SYMBIOTE_ACCESS_KEY_FILE: L.keyFile,
    SYMBIOTE_MCP_BIN: state.binary || '',
    VENOM_PROXY: 'false',
    UPSTREAM_URL: '',
    TARGET_ORIGIN: '',
  };
}

function cleanEnv(extra) {
  const base = { ...process.env };
  for (const k of ['UPSTREAM_URL', 'SERVICE_NAME', 'SYMBIOTE_CONFIG', 'VENOM_CONFIG', 'DATABASE_URL', 'PORT', 'PROXY_PORT', 'SYMBIOTE_PORT', 'DATA_DIR', 'NODE_OPTIONS']) delete base[k];
  return { ...base, ...extra };
}

function pidFile(L) { return path.join(L.run, 'symbiote.pid'); }

function readPid(L) {
  try {
    const pid = Number(fs.readFileSync(pidFile(L), 'utf8').trim());
    if (!pid) return null;
    process.kill(pid, 0);
    return pid;
  } catch (_) {
    return null;
  }
}

function openLog(L, name) {
  fs.mkdirSync(L.logs, { recursive: true, mode: 0o700 });
  return fs.openSync(path.join(L.logs, name), 'a', 0o600);
}

function supervise(state, L, { onExit } = {}) {
  const binary = state.binary || resolveBinary(L);
  if (!binary) throw new Error('The symbiote core binary was not found. Run the installer again or set SYMBIOTE_BIN.');
  fs.mkdirSync(L.coreData, { recursive: true, mode: 0o700 });
  fs.mkdirSync(L.consoleData, { recursive: true, mode: 0o700 });
  const core = spawn(binary, ['run'], {
    cwd: L.coreData,
    env: cleanEnv(daemonEnv(state, L)),
    stdio: ['ignore', openLog(L, 'core.log'), openLog(L, 'core.log')],
    windowsHide: true,
  });
  const consoleProc = spawn(process.execPath, [path.join(L.app, 'server.js')], {
    cwd: L.consoleData,
    env: cleanEnv(consoleEnv(state, L)),
    stdio: ['ignore', openLog(L, 'console.log'), openLog(L, 'console.log')],
    windowsHide: true,
  });
  let stopping = false;
  const children = [core, consoleProc];
  const stop = (signal = 'SIGTERM') => {
    stopping = true;
    for (const c of children) if (c.exitCode == null) c.kill(signal);
  };
  let exited = 0;
  for (const c of children) {
    c.on('exit', (code) => {
      exited += 1;
      if (!stopping) stop();
      if (exited === children.length && onExit) onExit(stopping && code === null ? 0 : code || 0);
    });
  }
  return { core, console: consoleProc, stop };
}

function startDetached(L, cliPath) {
  const existing = readPid(L);
  if (existing) return { pid: existing, already: true };
  fs.mkdirSync(L.run, { recursive: true, mode: 0o700 });
  const log = openLog(L, 'supervisor.log');
  const child = spawn(process.execPath, [cliPath, 'up'], {
    detached: true,
    stdio: ['ignore', log, log],
    env: { ...process.env, SYMBIOTE_HOME: L.home, SYMBIOTE_CONFIG_DIR: L.config },
    windowsHide: true,
  });
  child.unref();
  fs.writeFileSync(pidFile(L), `${child.pid}\n`, { mode: 0o600 });
  return { pid: child.pid, already: false };
}

async function stopDetached(L, { timeoutMs = 15000 } = {}) {
  const pid = readPid(L);
  if (!pid) return false;
  if (process.platform === 'win32') {
    spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
  } else {
    try { process.kill(pid, 'SIGTERM'); } catch (_) { return false; }
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { process.kill(pid, 0); } catch (_) { break; }
    await new Promise((r) => setTimeout(r, 200));
  }
  try { process.kill(pid, 0); process.kill(pid, 'SIGKILL'); } catch (_) { }
  try { fs.unlinkSync(pidFile(L)); } catch (_) { }
  return true;
}

function portFree(port, host = '0.0.0.0') {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.listen({ port, host, exclusive: true }, () => srv.close(() => resolve(true)));
  });
}

async function pickPort(preferred, { avoid = [], span = 200 } = {}) {
  for (let p = preferred; p < preferred + span && p <= 65535; p += 1) {
    if (avoid.includes(p)) continue;
    if (await portFree(p)) return p;
  }
  throw new Error(`No free port near ${preferred}`);
}

module.exports = { resolveBinary, daemonEnv, consoleEnv, supervise, startDetached, stopDetached, readPid, portFree, pickPort, pidFile };
