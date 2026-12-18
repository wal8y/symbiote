const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const cli = require('../core/ai/agentCli');
const identity = require('../core/ai/agentIdentity');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-agent-'));
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function stub(name, body) {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, `#!${process.execPath}\n${body}`, { mode: 0o755 });
  return file;
}

test('claude-code runs with only the Symbiote MCP server and no shell or file tools', () => {
  const args = cli.buildArgs('claude-code', { model: 'sonnet', maxTurns: 4, system: 'sys', stream: false, mcpJson: '/x/mcp.json', budgetUsd: 0.5 });
  const at = (flag) => args[args.indexOf(flag) + 1];
  assert.equal(args[0], '-p');
  assert.equal(at('--output-format'), 'json');
  assert.equal(at('--mcp-config'), '/x/mcp.json');
  assert.ok(args.includes('--strict-mcp-config'));
  assert.equal(at('--tools'), '');
  assert.equal(at('--allowedTools'), 'mcp__symbiote');
  const denied = at('--disallowedTools').split(',');
  for (const tool of ['Bash', 'Edit', 'Write', 'WebFetch', 'WebSearch', 'Read', 'NotebookEdit']) assert.ok(denied.includes(tool), tool);
  assert.equal(at('--permission-mode'), 'dontAsk');
  assert.equal(at('--max-turns'), '4');
  assert.equal(at('--model'), 'sonnet');
  assert.equal(at('--system-prompt'), 'sys');
  assert.equal(at('--max-budget-usd'), '0.50');
  assert.ok(args.includes('--no-session-persistence'));
  assert.ok(!args.includes('--dangerously-skip-permissions'));
  const streaming = cli.buildArgs('claude-code', { maxTurns: 2, stream: true, mcpJson: '/x' });
  assert.equal(streaming[streaming.indexOf('--output-format') + 1], 'stream-json');
  assert.ok(streaming.includes('--verbose') && streaming.includes('--include-partial-messages'));
});

test('codex and gemini run read-only with the Symbiote server', () => {
  const codex = cli.buildArgs('codex', { model: 'gpt-5', wrapper: '/w/symbiote-mcp.sh' });
  assert.equal(codex[0], 'exec');
  assert.equal(codex[codex.indexOf('--sandbox') + 1], 'read-only');
  assert.ok(codex.some((a) => a.startsWith('mcp_servers.symbiote.command=')));
  assert.equal(codex.at(-1), '-');
  const gemini = cli.buildArgs('gemini-cli', { model: 'gemini-2.5-pro' });
  assert.equal(gemini[gemini.indexOf('--allowed-mcp-server-names') + 1], 'symbiote');
  assert.ok(!gemini.includes('--yolo'));
});

test('the agent environment carries no inherited secrets', () => {
  const source = {
    PATH: '/usr/bin', HOME: '/home/me', LANG: 'C.UTF-8',
    DATABASE_URL: 'postgres://x', DB_PASSWORD: 'pw', JWT_SECRET: 'j', OPENAI_API_KEY: 'sk-other',
    SYMBIOTE_CORE_TOKEN: 'core', ANTHROPIC_API_KEY: 'sk-ant-env', AWS_SECRET_ACCESS_KEY: 'aws',
  };
  const config = { provider: 'claude-code', apiKey: '', options: { agent: { configDir: '/home/me/.claude-work' } } };
  const env = cli.agentEnv(config, cli.agentOptions(config), source);
  for (const key of ['DATABASE_URL', 'DB_PASSWORD', 'JWT_SECRET', 'OPENAI_API_KEY', 'SYMBIOTE_CORE_TOKEN', 'ANTHROPIC_API_KEY', 'AWS_SECRET_ACCESS_KEY']) {
    assert.equal(env[key], undefined, key);
  }
  assert.equal(env.PATH, '/usr/bin');
  assert.equal(env.HOME, '/home/me');
  assert.equal(env.CLAUDE_CONFIG_DIR, '/home/me/.claude-work');
  const withKey = { provider: 'claude-code', apiKey: 'sk-ant-own', options: {} };
  assert.equal(cli.agentEnv(withKey, cli.agentOptions(withKey), source).ANTHROPIC_API_KEY, 'sk-ant-own');
  const codex = { provider: 'codex', options: { agent: { configDir: '/acct/codex' } } };
  assert.equal(cli.agentEnv(codex, cli.agentOptions(codex), source).CODEX_HOME, '/acct/codex');
});

test('agent options have safe defaults and caps', () => {
  const o = cli.agentOptions({ provider: 'claude-code', options: { agent: { maxTurns: 500, timeoutSec: 99999 } } });
  assert.equal(o.binary, 'claude');
  assert.equal(o.maxTurns, 50);
  assert.equal(o.timeoutMs, 1800 * 1000);
  assert.deepEqual(identity.cleanCapabilities(['manage_users', 'manage_ai']), ['read_monitor']);
  assert.deepEqual(identity.cleanCapabilities(undefined), ['read_monitor', 'investigate']);
});

test('the workspace keeps the MCP token out of the working directory', () => {
  const ws = cli.prepareWorkspace({ baseDir: tmp, configId: 'cfg-1', mcpBinary: '/bin/symbiote', dataDir: '/data', token: 'tok-123' });
  assert.ok(ws.work.startsWith(ws.home));
  assert.deepEqual(fs.readdirSync(ws.work), []);
  const json = JSON.parse(fs.readFileSync(ws.mcpJson, 'utf8'));
  assert.equal(json.mcpServers.symbiote.env.SYMBIOTE_MCP_TOKEN, 'tok-123');
  assert.deepEqual(json.mcpServers.symbiote.args, ['mcp']);
  assert.equal(fs.statSync(ws.mcpJson).mode & 0o077, 0);
});

test('parses claude, codex and gemini output', () => {
  const claude = cli.parseClaudeJson(JSON.stringify({ type: 'result', result: 'hi', usage: { input_tokens: 10, output_tokens: 3, cache_read_input_tokens: 5 }, total_cost_usd: 0.002, modelUsage: { 'claude-x': {} } }));
  assert.deepEqual([claude.text, claude.usage.input, claude.usage.output, claude.usage.costUsd, claude.model], ['hi', 15, 3, 0.002, 'claude-x']);
  assert.throws(() => cli.parseClaudeJson(JSON.stringify({ type: 'result', is_error: true, result: 'Not logged in' })), /Not logged in/);
  const codex = cli.parseCodexJsonl([
    JSON.stringify({ type: 'item.completed', item: { type: 'agent_message', text: 'done' } }),
    JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 7, output_tokens: 2 } }),
  ].join('\n'));
  assert.deepEqual([codex.text, codex.usage.input, codex.usage.output, codex.usage.estimated], ['done', 7, 2, false]);
  const gemini = cli.parseGeminiJson(JSON.stringify({ response: 'g', stats: { models: { 'gemini-2.5-pro': { tokens: { prompt: 4, candidates: 1 } } } } }));
  assert.deepEqual([gemini.text, gemini.usage.input, gemini.model], ['g', 4, 'gemini-2.5-pro']);
});

test('run reads a stub CLI and passes the prompt on stdin', async () => {
  const bin = stub('fake-claude', `let s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.stringify({type:'result',result:'echo:'+s+':'+process.argv.length,usage:{input_tokens:1,output_tokens:2}})));`);
  const out = await cli.run({ kind: 'claude-code', bin, args: ['-p'], env: cli.scrubEnv(process.env), cwd: tmp, input: 'question', timeoutMs: 10000 });
  assert.equal(out.text, 'echo:question:3');
  assert.deepEqual([out.usage.input, out.usage.output], [1, 2]);
});

test('run kills a CLI that hangs and one that floods output', async () => {
  const hang = stub('hang', 'setInterval(()=>{},1000);');
  const started = Date.now();
  await assert.rejects(cli.run({ kind: 'claude-code', bin: hang, args: [], env: cli.scrubEnv(process.env), cwd: tmp, input: '', timeoutMs: 400 }), /time limit/);
  assert.ok(Date.now() - started < 5000);
  const flood = stub('flood', `const b='x'.repeat(65536);const w=()=>{while(process.stdout.write(b)){}process.stdout.once('drain',w)};w();`);
  await assert.rejects(cli.run({ kind: 'claude-code', bin: flood, args: [], env: cli.scrubEnv(process.env), cwd: tmp, input: '', timeoutMs: 10000, maxBytes: 200000 }), /exceeded/);
  await assert.rejects(cli.run({ kind: 'claude-code', bin: path.join(tmp, 'missing'), args: [], env: {}, cwd: tmp, input: '', timeoutMs: 1000 }), /not found/);
});

test('streamClaude yields text deltas then usage', async () => {
  const lines = [
    { type: 'system', subtype: 'init' },
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'Hel' } } },
    { type: 'stream_event', event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'lo' } } },
    { type: 'assistant', message: { content: [{ type: 'text', text: 'Hello' }] } },
    { type: 'result', result: 'Hello', usage: { input_tokens: 3, output_tokens: 1 } },
  ].map((l) => JSON.stringify(l)).join('\\n');
  const bin = stub('stream', `process.stdin.resume();process.stdin.on('end',()=>process.stdout.write("${lines.replace(/"/g, '\\"')}\\n"));`);
  const out = [];
  for await (const piece of cli.streamClaude({ bin, args: [], env: cli.scrubEnv(process.env), cwd: tmp, input: 'x', timeoutMs: 10000 })) out.push(piece);
  assert.deepEqual(out.slice(0, 2), ['Hel', 'lo']);
  assert.equal(out.length, 3);
  assert.deepEqual([out[2].usage.input, out[2].usage.output], [3, 1]);
});

test('the Test button only asks the CLI for its version', async () => {
  const bin = stub('versioned', `if(process.argv.includes('--version')){console.log('1.2.3 (Fake)')}else{process.exit(9)}`);
  assert.equal(await cli.version({ bin, env: cli.scrubEnv(process.env) }), '1.2.3 (Fake)');
});
