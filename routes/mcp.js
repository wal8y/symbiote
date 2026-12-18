const express = require('express');
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');

const router = express.Router();
const ROOT = path.resolve(__dirname, '..');
const RUST = path.join(ROOT, 'rust');
const PROTOCOL = '2025-06-18';
const DATA_DIR = path.resolve(process.env.SYMBIOTE_DATA_DIR || path.join(ROOT, 'data'));

function findBinary() {
  const ext = process.platform === 'win32' ? '.exe' : '';
  const candidates = [process.env.SYMBIOTE_MCP_BIN];
  for (const profile of ['release', 'debug']) {
    for (const name of ['symbiote', 'symbioted']) candidates.push(path.join(RUST, 'target', profile, name + ext));
  }
  for (const file of candidates.filter(Boolean)) {
    try {
      const st = fs.statSync(file);
      if (st.isFile()) return { path: file, builtAt: st.mtime.toISOString() };
    } catch {  }
  }
  return null;
}

router.get('/info', (req, res) => {
  const bin = findBinary();
  res.json({
    success: true,
    data: {
      protocol: PROTOCOL,
      transport: 'stdio',
      binary: bin?.path || null,
      builtAt: bin?.builtAt || null,
      command: bin?.path || 'symbiote',
      args: ['mcp'],
      cwd: ROOT,
      dataDir: DATA_DIR,
      buildCommand: 'cargo build --release --manifest-path rust/Cargo.toml -p symbioted',
      devCommand: 'cargo run --manifest-path rust/Cargo.toml -p symbioted -- mcp',
      tokenEnv: 'SYMBIOTE_MCP_TOKEN',
    },
  });
});

router.post('/test', (req, res) => {
  if (req.user?.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Only an admin can run the MCP test' });
  }
  const bin = findBinary();
  if (!bin) {
    return res.json({ success: false, error: 'The symbiote MCP binary is not built yet', code: 'not_built' });
  }

  const started = Date.now();
  const child = spawn(bin.path, ['mcp'], { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, DATA_DIR } });
  let out = '';
  let err = '';
  let done = false;
  const replies = {};

  const finish = (status, body) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    child.kill();
    res.status(status).json(body);
  };
  const timer = setTimeout(() => finish(200, {
    success: false, error: 'No reply from symbioted within 8s', stderr: err.slice(-800),
  }), 8000);

  child.on('error', (e) => finish(200, { success: false, error: e.message }));
  child.on('exit', (code) => {
    if (!done) finish(200, { success: false, error: `symbioted exited with code ${code}`, stderr: err.slice(-800) });
  });
  child.stderr.on('data', (d) => { err += d; });
  child.stdout.on('data', (d) => {
    out += d;
    let nl;
    while ((nl = out.indexOf('\n')) >= 0) {
      const line = out.slice(0, nl).trim();
      out = out.slice(nl + 1);
      if (!line) continue;
      try {
        const msg = JSON.parse(line);
        if (msg.id != null) replies[msg.id] = msg;
      } catch {  }
    }
    if (replies[1] && replies[2]) {
      if (replies[1].error || replies[2].error) {
        return finish(200, { success: false, error: (replies[1].error || replies[2].error).message || 'JSON-RPC error' });
      }
      finish(200, {
        success: true,
        data: {
          ms: Date.now() - started,
          serverInfo: replies[1].result?.serverInfo || null,
          protocolVersion: replies[1].result?.protocolVersion || null,
          tools: (replies[2].result?.tools || []).map((t) => ({ name: t.name, description: t.description })),
        },
      });
    }
  });

  const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'symbiote-console', version: '1' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
});

module.exports = router;
module.exports.findBinary = findBinary;
module.exports.DATA_DIR = DATA_DIR;
