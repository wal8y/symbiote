const openaiAdapter = require('./providers/openaiCompatible');
const anthropicAdapter = require('./providers/anthropic');
const geminiAdapter = require('./providers/gemini');
const ollamaAdapter = require('./providers/ollama');
const agentAdapter = require('./providers/agent');
const samplingAdapter = require('./providers/mcpSampling');
const { estimateTokens } = require('../../lib/aiLimits');

const PROVIDER_META = {
  openai: {
    id: 'openai',
    name: 'OpenAI',
    description: 'GPT models',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: 'https://api.openai.com/v1',
    adapter: 'openai_compatible',
    envKey: 'OPENAI_API_KEY',
    models: ['gpt-4o', 'gpt-4o-mini', 'gpt-4-turbo', 'gpt-3.5-turbo'],
  },
  anthropic: {
    id: 'anthropic',
    name: 'Anthropic Claude',
    description: 'Claude Opus, Sonnet and Haiku',
    defaultModel: 'claude-sonnet-5-5',
    adapter: 'anthropic',
    envKey: 'ANTHROPIC_API_KEY',
    models: ['claude-sonnet-5-5', 'claude-opus-5-5', 'claude-haiku-5-5'],
  },
  gemini: {
    id: 'gemini',
    name: 'Google Gemini',
    description: 'Gemini Flash and Pro',
    defaultModel: 'gemini-2.5-flash',
    adapter: 'gemini',
    envKey: 'GEMINI_API_KEY',
    models: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-2.0-flash'],
  },
  grok: {
    id: 'grok',
    name: 'xAI Grok',
    description: 'Grok models',
    defaultModel: 'grok-2-latest',
    defaultBaseUrl: 'https://api.x.ai/v1',
    adapter: 'openai_compatible',
    envKey: 'GROK_API_KEY',
    models: ['grok-2-latest', 'grok-beta'],
  },
  ollama: {
    id: 'ollama',
    name: 'Ollama (Local)',
    description: 'Local models, no key',
    defaultModel: 'llama3',
    defaultBaseUrl: 'http://localhost:11434',
    adapter: 'ollama',
    envKey: null,
    models: ['llama3', 'mistral', 'codellama', 'phi3'],
  },
  custom: {
    id: 'custom',
    name: 'Custom Endpoint',
    description: 'Any OpenAI-compatible API (LM Studio, vLLM, etc.)',
    defaultModel: '',
    defaultBaseUrl: 'http://localhost:8080/v1',
    adapter: 'openai_compatible',
    envKey: 'CUSTOM_AI_API_KEY',
    models: [],
  },
  'claude-code': {
    id: 'claude-code',
    name: 'Claude Code',
    description: 'Signed-in Claude Code, headless',
    defaultModel: 'sonnet',
    adapter: 'agent',
    kind: 'agent',
    envKey: null,
    keyOptional: true,
    accountEnv: 'CLAUDE_CONFIG_DIR',
    defaultBinary: 'claude',
    models: ['sonnet', 'opus', 'haiku'],
  },
  codex: {
    id: 'codex',
    name: 'Codex CLI',
    description: 'codex exec, read-only sandbox',
    defaultModel: '',
    adapter: 'agent',
    kind: 'agent',
    envKey: null,
    keyOptional: true,
    accountEnv: 'CODEX_HOME',
    defaultBinary: 'codex',
    untested: true,
    models: ['gpt-5-codex', 'gpt-5'],
  },
  'gemini-cli': {
    id: 'gemini-cli',
    name: 'Gemini CLI',
    description: 'gemini, Symbiote tools only',
    defaultModel: 'gemini-2.5-pro',
    adapter: 'agent',
    kind: 'agent',
    envKey: null,
    keyOptional: true,
    accountEnv: 'HOME',
    defaultBinary: 'gemini',
    untested: true,
    models: ['gemini-2.5-pro', 'gemini-2.5-flash'],
  },
  'mcp-sampling': {
    id: 'mcp-sampling',
    name: 'MCP client model',
    description: 'Sampling from a connected client',
    defaultModel: '',
    adapter: 'sampling',
    kind: 'sampling',
    envKey: null,
    keyOptional: true,
    models: [],
  },
};

const PROVIDER_IDS = Object.keys(PROVIDER_META);

function needsKey(provider) {
  const meta = PROVIDER_META[provider];
  if (!meta) return true;
  return !(provider === 'ollama' || meta.keyOptional);
}

function kindOf(provider) {
  return PROVIDER_META[provider]?.kind || 'api';
}

function getAdapter(type) {
  switch (type) {
    case 'anthropic': return anthropicAdapter;
    case 'gemini': return geminiAdapter;
    case 'ollama': return ollamaAdapter;
    case 'agent': return agentAdapter;
    case 'sampling': return samplingAdapter;
    case 'openai_compatible':
    default: return openaiAdapter;
  }
}

function listProviders() {
  return Object.values(PROVIDER_META).map((p) => ({
    id: p.id,
    name: p.name,
    description: p.description,
    defaultModel: p.defaultModel,
    defaultBaseUrl: p.defaultBaseUrl,
    models: p.models,
    kind: p.kind || 'api',
    keyOptional: Boolean(p.keyOptional) || p.id === 'ollama',
    accountEnv: p.accountEnv || null,
    defaultBinary: p.defaultBinary || null,
    untested: Boolean(p.untested),
  }));
}

function resolveConfig(config) {
  const meta = PROVIDER_META[config.provider] || PROVIDER_META.custom;
  const adapterType = meta.adapter;
  return {
    ...config,
    provider: config.provider || meta.id,
    model: config.model || meta.defaultModel,
    baseUrl: config.baseUrl || meta.defaultBaseUrl,
    apiKey: config.apiKey || (meta.envKey ? process.env[meta.envKey] : '') || '',
    kind: meta.kind || 'api',
    adapterType,
    adapter: getAdapter(adapterType),
  };
}

function normalizeResult(raw, { system, user }) {
  const result = typeof raw === 'string' ? { text: raw } : (raw || { text: '' });
  const text = result.text || '';
  const usage = result.usage && (result.usage.input || result.usage.output || result.usage.estimated === false)
    ? { input: result.usage.input || 0, output: result.usage.output || 0, estimated: Boolean(result.usage.estimated), costUsd: result.usage.costUsd }
    : { input: estimateTokens(`${system || ''}${user || ''}`), output: estimateTokens(text), estimated: true };
  return { text, usage, model: result.model || null };
}

async function complete(config, { system, user, jsonMode = false, maxTokens = 2048, temperature = 0.3, budgetUsd = null }) {
  const resolved = resolveConfig(config);
  if (!resolved.apiKey && needsKey(resolved.provider)) {
    throw new Error(`API key required for provider "${resolved.provider}"`);
  }
  const raw = await resolved.adapter.complete({
    apiKey: resolved.apiKey,
    baseUrl: resolved.baseUrl,
    model: resolved.model,
    system,
    user,
    jsonMode,
    maxTokens,
    temperature,
    budgetUsd,
    config: resolved,
  });
  const out = normalizeResult(raw, { system, user });
  return {
    text: out.text,
    provider: resolved.provider,
    model: out.model || resolved.model,
    usage: out.usage,
  };
}

async function* stream(config, { system, user, maxTokens = 2048, temperature = 0.3, budgetUsd = null }) {
  const resolved = resolveConfig(config);
  if (!resolved.adapter.stream) {
    const result = await complete(config, { system, user, maxTokens, temperature, budgetUsd });
    yield result.text;
    yield { usage: result.usage, model: result.model };
    return;
  }
  if (!resolved.apiKey && needsKey(resolved.provider)) {
    throw new Error(`API key required for provider "${resolved.provider}"`);
  }
  yield* resolved.adapter.stream({
    apiKey: resolved.apiKey,
    baseUrl: resolved.baseUrl,
    model: resolved.model,
    system,
    user,
    maxTokens,
    temperature,
    budgetUsd,
    config: resolved,
  });
}

async function testConnection(config) {
  const resolved = resolveConfig(config);
  const start = Date.now();
  if (resolved.adapter.test) {
    try {
      const out = await resolved.adapter.test(resolved);
      return { ok: true, latencyMs: out.latencyMs, sample: out.sample, provider: resolved.provider, model: resolved.model, probe: resolved.kind === 'agent' ? 'version' : 'bridges' };
    } catch (err) {
      return { ok: false, latencyMs: Date.now() - start, error: err.message, provider: resolved.provider };
    }
  }
  try {
    const { text } = await complete(config, {
      system: 'You are a test assistant.',
      user: 'Reply with exactly: OK',
      maxTokens: 16,
      temperature: 0,
    });
    return {
      ok: true,
      latencyMs: Date.now() - start,
      sample: (text || '').slice(0, 80),
      provider: resolved.provider,
      model: resolved.model,
    };
  } catch (err) {
    return { ok: false, latencyMs: Date.now() - start, error: err.message, provider: resolved.provider };
  }
}

module.exports = {
  PROVIDER_META,
  PROVIDER_IDS,
  needsKey,
  kindOf,
  listProviders,
  resolveConfig,
  complete,
  stream,
  testConnection,
};
