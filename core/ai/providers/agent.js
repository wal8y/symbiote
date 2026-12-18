const cli = require('../agentCli');
const identity = require('../agentIdentity');
const { aiDir } = require('../../../lib/aiUsage');

async function ensureToken(config) {
  const saved = config.options?.agent?.token;
  if (saved) return saved;
  const created = await identity.provision(config, { rotate: true });
  if (!created.token) throw new Error('The core did not return an MCP token for the agent');
  if (config.id) {
    await require('../../../services/aiConfigService').storeAgentToken(config.id, created.token, created);
  }
  return created.token;
}

async function prepare(config, { system, user, model, stream, budgetUsd }) {
  const opts = cli.agentOptions(config);
  const mcp = require('../../../routes/mcp');
  const bin = mcp.findBinary();
  if (!bin) throw new Error('The symbiote binary is not built yet; agent providers reach Symbiote through `symbiote mcp`');
  const token = await ensureToken(config);
  const ws = cli.prepareWorkspace({
    baseDir: aiDir(),
    configId: config.id,
    mcpBinary: bin.path,
    dataDir: mcp.DATA_DIR,
    token,
    coreUrl: process.env.SYMBIOTE_CORE_URL,
  });
  if (opts.kind === 'gemini-cli') cli.writeGeminiSettings(ws.work, ws.wrapper);
  const useStream = Boolean(stream && opts.kind === 'claude-code');
  return {
    kind: opts.kind,
    bin: opts.binary,
    args: cli.buildArgs(opts.kind, {
      model,
      maxTurns: opts.maxTurns,
      system,
      stream: useStream,
      mcpJson: ws.mcpJson,
      wrapper: ws.wrapper,
      budgetUsd,
    }),
    env: cli.agentEnv(config, opts),
    cwd: ws.work,
    input: cli.promptFor(opts.kind, system, user),
    timeoutMs: opts.timeoutMs,
    stream: useStream,
  };
}

async function complete(o) {
  const plan = await prepare(o.config, { ...o, stream: false });
  const out = await cli.run(plan);
  return { text: out.text, usage: out.usage, model: out.model || o.model };
}

async function* stream(o) {
  const plan = await prepare(o.config, { ...o, stream: true });
  if (plan.stream) {
    yield* cli.streamClaude(plan);
    return;
  }
  const out = await cli.run(plan);
  if (out.text) yield out.text;
  yield { usage: out.usage, model: out.model || o.model };
}

async function test(config) {
  const opts = cli.agentOptions(config);
  const started = Date.now();
  const versionText = await cli.version({ bin: opts.binary, env: cli.agentEnv(config, opts) });
  return { latencyMs: Date.now() - started, sample: versionText };
}

module.exports = { complete, stream, test, ensureToken };
