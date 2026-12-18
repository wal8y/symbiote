const { estimateTokens } = require('../../../lib/aiLimits');

function coreCall() {
  return require('../../../routes/core').call;
}

async function complete({ config, system, user, model, maxTokens }) {
  if (!process.env.SYMBIOTE_CORE_TOKEN) {
    throw new Error('MCP sampling needs the Symbiote core: set SYMBIOTE_CORE_TOKEN');
  }
  const timeoutSec = Math.min(Math.max(Number(config.options?.agent?.timeoutSec) || 120, 5), 300);
  const { status, data } = await coreCall()('POST', 'agent-bridge/jobs', '', {
    system: system || '',
    user,
    max_tokens: maxTokens || 1024,
    model: model || null,
    bridge: config.options?.agent?.bridge || null,
    timeout_ms: timeoutSec * 1000,
  }, timeoutSec * 1000 + 5000);
  if (status === 409) throw new Error('No MCP client with sampling is connected to Symbiote right now');
  if (status >= 400) throw new Error(data?.error || `core HTTP ${status}`);
  const text = data?.text || '';
  return {
    text,
    model: [data?.client, data?.model].filter(Boolean).join(' / ') || model || 'mcp-sampling',
    usage: { input: estimateTokens(`${system || ''}${user}`), output: estimateTokens(text), estimated: true },
  };
}

async function bridges() {
  if (!process.env.SYMBIOTE_CORE_TOKEN) return { bridges: [], error: 'SYMBIOTE_CORE_TOKEN is not set' };
  try {
    const { status, data } = await coreCall()('GET', 'agent-bridge', '', undefined, 5000);
    if (status >= 400) return { bridges: [], error: data?.error || `core HTTP ${status}` };
    return { bridges: data?.bridges || [], queued: data?.queued || 0 };
  } catch (err) {
    return { bridges: [], error: err.message };
  }
}

async function test() {
  const started = Date.now();
  const { bridges: list, error } = await bridges();
  if (error) throw new Error(error);
  const live = list.filter((b) => b.connected);
  if (!live.length) throw new Error('No MCP client with sampling is connected. Start one with SYMBIOTE_MCP_TOKEN set.');
  return { latencyMs: Date.now() - started, sample: `${live.length} connected: ${live.map((b) => b.client).join(', ')}` };
}

module.exports = { complete, test, bridges };
