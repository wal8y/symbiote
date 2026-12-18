const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const BIN = process.env.SYMBIOTE_MCP_BIN || path.join(__dirname, '..', 'rust', 'target', 'debug', process.platform === 'win32' ? 'symbiote.exe' : 'symbiote');
const enabled = process.env.SYMBIOTE_E2E === '1' && fs.existsSync(BIN);
const CONSOLE = Number(process.env.E2E_CONSOLE_PORT || 7741);
const PROXY = Number(process.env.E2E_PROXY_PORT || 8821);
const base = `http://127.0.0.1:${CONSOLE}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, ms = 20000) {
  const end = Date.now() + ms;
  for (;;) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (_) {  }
    if (Date.now() > end) throw new Error('timed out waiting');
    await sleep(200);
  }
}

function fakeClient({ dir, token, answer }) {
  const child = spawn(BIN, ['mcp'], {
    env: { PATH: process.env.PATH, HOME: dir, DATA_DIR: path.join(dir, 'data'), SYMBIOTE_PORT: String(CONSOLE), SYMBIOTE_MCP_TOKEN: token, SYMBIOTE_CORE_URL: base },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const seen = [];
  let buf = '';
  const send = (o) => child.stdin.write(`${JSON.stringify(o)}\n`);
  child.stdout.on('data', (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      let msg;
      try { msg = JSON.parse(line); } catch (_) { continue; }
      seen.push(msg);
      if (msg.method === 'sampling/createMessage') {
        send({ jsonrpc: '2.0', id: msg.id, result: { role: 'assistant', content: { type: 'text', text: answer(msg.params) }, model: 'fake-model-1', stopReason: 'endTurn' } });
      }
    }
  });
  send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: { sampling: {} }, clientInfo: { name: 'Fake Sampling Client', version: '1' } } });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  return { child, seen };
}

test('an MCP client with sampling answers prompts for the console', { skip: !enabled && 'set SYMBIOTE_E2E=1 and build the symbiote binary' }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-sampling-'));
  const daemon = spawn(BIN, ['run'], {
    env: { PATH: process.env.PATH, HOME: dir, DATA_DIR: path.join(dir, 'data'), SYMBIOTE_PORT: String(CONSOLE), PROXY_PORT: String(PROXY), HOST: '127.0.0.1', UPSTREAM_URL: 'http://127.0.0.1:9' },
    stdio: 'ignore',
  });
  let client;
  t.after(() => {
    client?.child.kill();
    daemon.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  await waitFor(async () => (await fetch(`${base}/api/health`)).ok);
  await fetch(`${base}/api/setup`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'admin@example.com', name: 'Admin', password: 'correct-horse-9', provider: 'ollama' }) });
  const login = await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: 'admin@example.com', password: 'correct-horse-9' }) });
  const cookie = login.headers.get('set-cookie').split(';')[0];
  const minted = await (await fetch(`${base}/api/mcp-tokens`, { method: 'POST', headers: { 'content-type': 'application/json', cookie }, body: JSON.stringify({ email: 'admin@example.com' }) })).json();

  process.env.SYMBIOTE_CORE_URL = base;
  process.env.SYMBIOTE_CORE_TOKEN = minted.token;
  const sampling = require('../core/ai/providers/mcpSampling');

  await assert.rejects(sampling.complete({ config: { options: {} }, user: 'hi' }), /No MCP client/);

  client = fakeClient({ dir, token: minted.token, answer: (p) => `pong:${p.messages[0].content.text}:${p.systemPrompt}:${p.maxTokens}` });
  const listed = await waitFor(async () => {
    const out = await sampling.bridges();
    return out.bridges.find((b) => b.connected) || null;
  });
  assert.equal(listed.client, 'Fake Sampling Client');
  assert.equal(listed.user, 'admin@example.com');

  const out = await sampling.complete({ config: { options: { agent: { timeoutSec: 20 } } }, system: 'sys', user: 'ping', maxTokens: 77 });
  assert.equal(out.text, 'pong:ping:sys:77');
  assert.equal(out.model, 'Fake Sampling Client / fake-model-1');
  assert.equal(out.usage.estimated, true);

  const toolsReply = client.seen.find((m) => m.id === 2);
  assert.ok(toolsReply.result.tools.length > 10);
  assert.ok(!client.seen.some((m) => m.error && m.error.code === -32601));

  client.child.stdin.end();
  await waitFor(async () => (await sampling.bridges()).bridges.length === 0, 10000);
});
