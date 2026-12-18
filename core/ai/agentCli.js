const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { spawn } = require('child_process');

const KINDS = {
  'claude-code': { bin: 'claude', keyEnv: 'ANTHROPIC_API_KEY', homeEnv: 'CLAUDE_CONFIG_DIR' },
  codex: { bin: 'codex', keyEnv: 'OPENAI_API_KEY', homeEnv: 'CODEX_HOME' },
  'gemini-cli': { bin: 'gemini', keyEnv: 'GEMINI_API_KEY', homeEnv: 'HOME' },
};

const DENIED_CLAUDE_TOOLS = [
  'Bash', 'BashOutput', 'KillShell', 'PowerShell', 'Edit', 'MultiEdit', 'Write', 'NotebookEdit',
  'Read', 'Glob', 'Grep', 'LS', 'WebFetch', 'WebSearch', 'Task', 'Agent', 'TodoWrite', 'Skill',
  'SlashCommand', 'ExitPlanMode',
];
const DENIED_GEMINI_TOOLS = [
  'run_shell_command', 'write_file', 'replace', 'read_file', 'read_many_files', 'list_directory',
  'glob', 'search_file_content', 'web_fetch', 'google_web_search', 'save_memory',
];
const PASS_ENV = ['PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'TZ', 'TMPDIR', 'SystemRoot', 'APPDATA', 'LOCALAPPDATA', 'USERPROFILE'];
const MAX_OUTPUT = 4 * 1024 * 1024;
const MCP_SERVER = 'symbiote';

function agentOptions(config) {
  const kind = config.provider;
  const raw = config.options?.agent || {};
  const meta = KINDS[kind];
  const turns = Math.floor(Number(raw.maxTurns));
  const timeout = Math.floor(Number(raw.timeoutSec));
  return {
    kind,
    binary: (typeof raw.binary === 'string' && raw.binary.trim()) || meta?.bin || '',
    configDir: typeof raw.configDir === 'string' ? raw.configDir.trim() : '',
    maxTurns: Number.isFinite(turns) && turns > 0 ? Math.min(turns, 50) : 6,
    timeoutMs: (Number.isFinite(timeout) && timeout > 0 ? Math.min(timeout, 1800) : 180) * 1000,
    token: raw.token || '',
  };
}

function scrubEnv(source, extra = {}) {
  const env = {};
  for (const key of PASS_ENV) if (source[key]) env[key] = source[key];
  env.TERM = 'dumb';
  env.NO_COLOR = '1';
  env.CI = '1';
  for (const [key, value] of Object.entries(extra)) if (value) env[key] = String(value);
  return env;
}

function agentEnv(config, opts, source = process.env) {
  const meta = KINDS[opts.kind];
  const extra = { DISABLE_AUTOUPDATER: '1' };
  if (opts.configDir && meta?.homeEnv) extra[meta.homeEnv] = opts.configDir;
  if (config.apiKey && meta?.keyEnv) extra[meta.keyEnv] = config.apiKey;
  return scrubEnv(source, extra);
}

function quoteSh(text) {
  return `'${String(text).replace(/'/g, `'\\''`)}'`;
}

function prepareWorkspace({ baseDir, configId, mcpBinary, dataDir, token, coreUrl }) {
  const id = String(configId || 'adhoc').replace(/[^\w-]/g, '').slice(0, 64) || 'adhoc';
  const home = path.join(baseDir, 'agents', id);
  const work = path.join(home, 'work');
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const env = { DATA_DIR: dataDir, SYMBIOTE_MCP_TOKEN: token, SYMBIOTE_SAMPLING_BRIDGE: 'off' };
  if (coreUrl) env.SYMBIOTE_CORE_URL = coreUrl;
  const mcpJson = path.join(home, 'mcp.json');
  fs.writeFileSync(mcpJson, JSON.stringify({ mcpServers: { [MCP_SERVER]: { type: 'stdio', command: mcpBinary, args: ['mcp'], env } } }), { mode: 0o600 });
  const isWin = process.platform === 'win32';
  const wrapper = path.join(home, isWin ? 'symbiote-mcp.cmd' : 'symbiote-mcp.sh');
  const body = isWin
    ? `@echo off\r\n${Object.entries(env).map(([k, v]) => `set "${k}=${v}"`).join('\r\n')}\r\n"${mcpBinary}" mcp\r\n`
    : `#!/bin/sh\n${Object.entries(env).map(([k, v]) => `export ${k}=${quoteSh(v)}`).join('\n')}\nexec ${quoteSh(mcpBinary)} mcp\n`;
  fs.writeFileSync(wrapper, body, { mode: 0o700 });
  return { home, work, mcpJson, wrapper };
}

function writeGeminiSettings(work, wrapper) {
  const dir = path.join(work, '.gemini');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(dir, 'settings.json'), JSON.stringify({
    mcpServers: { [MCP_SERVER]: { command: wrapper, args: [], trust: true } },
    excludeTools: DENIED_GEMINI_TOOLS,
    allowMCPServers: [MCP_SERVER],
  }), { mode: 0o600 });
}

function buildArgs(kind, { model, maxTurns, system, stream, mcpJson, wrapper, budgetUsd }) {
  if (kind === 'claude-code') {
    const args = ['-p', '--output-format', stream ? 'stream-json' : 'json'];
    if (stream) args.push('--verbose', '--include-partial-messages');
    if (model) args.push('--model', model);
    args.push(
      '--max-turns', String(maxTurns),
      '--mcp-config', mcpJson,
      '--strict-mcp-config',
      '--tools', '',
      '--allowedTools', `mcp__${MCP_SERVER}`,
      '--disallowedTools', DENIED_CLAUDE_TOOLS.join(','),
      '--permission-mode', 'dontAsk',
      '--setting-sources', '',
      '--disable-slash-commands',
      '--no-session-persistence',
    );
    if (system) args.push('--system-prompt', system);
    if (budgetUsd !== null && budgetUsd !== undefined) args.push('--max-budget-usd', String(Math.max(0.01, budgetUsd).toFixed(2)));
    return args;
  }
  if (kind === 'codex') {
    const args = [
      'exec', '--json',
      '--sandbox', 'read-only',
      '--skip-git-repo-check',
      '-c', `mcp_servers.${MCP_SERVER}.command=${JSON.stringify(wrapper)}`,
      '-c', `mcp_servers.${MCP_SERVER}.args=[]`,
    ];
    if (model) args.push('-m', model);
    args.push('-');
    return args;
  }
  if (kind === 'gemini-cli') {
    const args = ['--output-format', 'json', '--allowed-mcp-server-names', MCP_SERVER];
    if (model) args.push('-m', model);
    return args;
  }
  throw new Error(`unknown agent kind ${kind}`);
}

function promptFor(kind, system, user) {
  if (kind === 'claude-code' || !system) return user;
  return `${system}\n\n${user}`;
}

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function parseClaudeJson(stdout) {
  const lines = String(stdout).trim().split('\n').filter(Boolean);
  let data = null;
  for (let i = lines.length - 1; i >= 0 && !data; i--) {
    try {
      const parsed = JSON.parse(lines[i]);
      if (parsed && (parsed.type === 'result' || 'result' in parsed)) data = parsed;
    } catch (_) {  }
  }
  if (!data) {
    try { data = JSON.parse(stdout); } catch (_) { throw new Error('Claude Code returned output that is not JSON'); }
  }
  const usage = data.usage || {};
  const models = Object.keys(data.modelUsage || {});
  const out = {
    text: typeof data.result === 'string' ? data.result : '',
    usage: {
      input: num(usage.input_tokens) + num(usage.cache_creation_input_tokens) + num(usage.cache_read_input_tokens),
      output: num(usage.output_tokens),
      costUsd: Number.isFinite(data.total_cost_usd) ? data.total_cost_usd : undefined,
      estimated: !data.usage,
    },
    model: models[0] || null,
    turns: data.num_turns,
    denials: Array.isArray(data.permission_denials) ? data.permission_denials.length : 0,
  };
  if (data.is_error || data.subtype && data.subtype.startsWith('error')) {
    throw new Error(`Claude Code: ${out.text || data.api_error || data.subtype || 'error'}`.slice(0, 400));
  }
  return out;
}

function parseCodexJsonl(stdout) {
  let text = '';
  const usage = { input: 0, output: 0, estimated: true };
  let error = null;
  for (const line of String(stdout).split('\n')) {
    if (!line.trim()) continue;
    let ev;
    try { ev = JSON.parse(line); } catch (_) { continue; }
    const item = ev.item || {};
    if (ev.type === 'item.completed' && (item.type === 'agent_message' || item.item_type === 'assistant_message')) text = item.text || text;
    if (ev.msg?.type === 'agent_message') text = ev.msg.message || text;
    const u = ev.type === 'turn.completed' ? ev.usage : ev.msg?.type === 'token_count' ? (ev.msg.info?.total_token_usage || ev.msg) : null;
    if (u) {
      usage.input = num(u.input_tokens);
      usage.output = num(u.output_tokens);
      usage.estimated = false;
    }
    if (ev.type === 'turn.failed' || ev.type === 'error') error = ev.error?.message || ev.message || 'Codex failed';
  }
  if (!text && error) throw new Error(`Codex: ${error}`.slice(0, 400));
  return { text, usage, model: null };
}

function parseGeminiJson(stdout) {
  let data;
  try { data = JSON.parse(stdout); } catch (_) {
    const start = stdout.indexOf('{');
    try { data = JSON.parse(stdout.slice(start)); } catch (__) { return { text: String(stdout).trim(), usage: { input: 0, output: 0, estimated: true }, model: null }; }
  }
  if (data.error) throw new Error(`Gemini CLI: ${data.error.message || data.error}`.slice(0, 400));
  const models = data.stats?.models || {};
  const usage = { input: 0, output: 0, estimated: true };
  for (const m of Object.values(models)) {
    const t = m.tokens || {};
    usage.input += num(t.prompt ?? t.input);
    usage.output += num(t.candidates ?? t.output);
    usage.estimated = false;
  }
  return { text: data.response || '', usage, model: Object.keys(models)[0] || null };
}

function parseOutput(kind, stdout) {
  if (kind === 'claude-code') return parseClaudeJson(stdout);
  if (kind === 'codex') return parseCodexJsonl(stdout);
  return parseGeminiJson(stdout);
}

function killTree(child, signal) {
  if (!child.pid) return;
  try {
    if (process.platform !== 'win32') process.kill(-child.pid, signal);
    else child.kill(signal);
  } catch (_) {
    try { child.kill(signal); } catch (__) {  }
  }
}

function launch({ bin, args, env, cwd, input, timeoutMs }) {
  const child = spawn(bin, args, {
    cwd,
    env,
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: process.platform !== 'win32',
    windowsHide: true,
  });
  const state = { timedOut: false, overflow: false, stderr: '' };
  const timer = setTimeout(() => {
    state.timedOut = true;
    killTree(child, 'SIGTERM');
    setTimeout(() => killTree(child, 'SIGKILL'), 2000).unref?.();
  }, timeoutMs);
  timer.unref?.();
  child.stderr.on('data', (d) => {
    if (state.stderr.length < 8192) state.stderr += d;
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input || '');
  const done = new Promise((resolve) => {
    child.on('error', (err) => { clearTimeout(timer); resolve({ code: null, error: err }); });
    child.on('close', (code) => { clearTimeout(timer); resolve({ code }); });
  });
  return { child, state, done, stop: () => { clearTimeout(timer); killTree(child, 'SIGTERM'); } };
}

function failure(kind, run, exit) {
  if (exit.error) {
    return new Error(exit.error.code === 'ENOENT' ? `${kind}: the CLI was not found. Set its path in the provider form.` : `${kind}: ${exit.error.message}`);
  }
  if (run.state.timedOut) return new Error(`${kind}: no answer within the time limit; the agent was stopped`);
  if (run.state.overflow) return new Error(`${kind}: output exceeded ${MAX_OUTPUT} bytes; the agent was stopped`);
  return null;
}

async function run({ kind, bin, args, env, cwd, input, timeoutMs, maxBytes = MAX_OUTPUT }) {
  const runState = launch({ bin, args, env, cwd, input, timeoutMs });
  let stdout = '';
  runState.child.stdout.on('data', (d) => {
    stdout += d;
    if (stdout.length > maxBytes) {
      runState.state.overflow = true;
      runState.stop();
    }
  });
  const exit = await runState.done;
  const fail = failure(kind, runState, exit);
  if (fail) throw fail;
  try {
    return parseOutput(kind, stdout);
  } catch (err) {
    if (exit.code) throw new Error(`${err.message}${runState.state.stderr ? `: ${runState.state.stderr.trim().slice(-300)}` : ` (exit ${exit.code})`}`);
    throw err;
  }
}

async function* streamClaude({ bin, args, env, cwd, input, timeoutMs, maxBytes = MAX_OUTPUT }) {
  const runState = launch({ bin, args, env, cwd, input, timeoutMs });
  const rl = readline.createInterface({ input: runState.child.stdout, crlfDelay: Infinity });
  let bytes = 0;
  let sawDelta = false;
  let result = null;
  let finished = false;
  try {
    for await (const line of rl) {
      bytes += line.length + 1;
      if (bytes > maxBytes) {
        runState.state.overflow = true;
        runState.stop();
        break;
      }
      let ev;
      try { ev = JSON.parse(line); } catch (_) { continue; }
      if (ev.type === 'stream_event') {
        const delta = ev.event?.delta;
        if (ev.event?.type === 'content_block_delta' && delta?.type === 'text_delta' && delta.text) {
          sawDelta = true;
          yield delta.text;
        }
        if (ev.event?.type === 'message_start') sawDelta = false;
      } else if (ev.type === 'assistant' && !sawDelta) {
        for (const block of ev.message?.content || []) if (block.type === 'text' && block.text) yield block.text;
      } else if (ev.type === 'result') {
        result = ev;
      }
    }
    const exit = await runState.done;
    finished = true;
    const fail = failure('claude-code', runState, exit);
    if (fail) throw fail;
    if (!result) throw new Error(`claude-code: the stream ended without a result${runState.state.stderr ? `: ${runState.state.stderr.trim().slice(-300)}` : ''}`);
    const parsed = parseClaudeJson(JSON.stringify(result));
    yield { usage: parsed.usage, model: parsed.model };
  } finally {
    if (!finished) runState.stop();
  }
}

async function version({ bin, env, timeoutMs = 15000 }) {
  const runState = launch({ bin, args: ['--version'], env, cwd: undefined, input: '', timeoutMs });
  let stdout = '';
  runState.child.stdout.on('data', (d) => { if (stdout.length < 4096) stdout += d; });
  const exit = await runState.done;
  const fail = failure(path.basename(bin), runState, exit);
  if (fail) throw fail;
  if (exit.code) throw new Error(`${path.basename(bin)} --version exited with ${exit.code}: ${runState.state.stderr.trim().slice(-200)}`);
  return stdout.trim().split('\n')[0].slice(0, 120);
}

module.exports = {
  KINDS,
  DENIED_CLAUDE_TOOLS,
  DENIED_GEMINI_TOOLS,
  PASS_ENV,
  agentOptions,
  scrubEnv,
  agentEnv,
  prepareWorkspace,
  writeGeminiSettings,
  buildArgs,
  promptFor,
  parseClaudeJson,
  parseCodexJsonl,
  parseGeminiJson,
  run,
  streamClaude,
  version,
};
