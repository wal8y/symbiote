const path = require('path');
const { AiProviderConfig } = require('../models');
const { isDbReady, sequelize } = require('../config/database');
const { PROVIDER_META, PROVIDER_IDS, needsKey, kindOf } = require('../core/ai/providerRegistry');
const { normalizeLimits, positiveInt } = require('../lib/aiLimits');
const identity = require('../core/ai/agentIdentity');

let memoryConfigs = [];
let memorySettings = {
  liveLogAnalysis: process.env.AI_LIVE_LOGS !== 'false',
  fallbackChain: true,
};
let enumChecked = false;

function maskKey(key) {
  if (!key || key.length < 8) return key ? '••••••••' : '';
  return `${'•'.repeat(12)}${key.slice(-4)}`;
}

function configFromEnv() {
  const configs = [];
  const mappings = [
    { provider: 'openai', env: 'OPENAI_API_KEY', model: process.env.OPENAI_MODEL },
    { provider: 'anthropic', env: 'ANTHROPIC_API_KEY', model: process.env.ANTHROPIC_MODEL },
    { provider: 'gemini', env: 'GEMINI_API_KEY', model: process.env.GEMINI_MODEL },
    { provider: 'grok', env: 'GROK_API_KEY', model: process.env.GROK_MODEL },
    { provider: 'ollama', env: null, model: process.env.OLLAMA_MODEL, enabled: process.env.OLLAMA_ENABLED === 'true' },
    { provider: 'custom', env: 'CUSTOM_AI_API_KEY', model: process.env.CUSTOM_AI_MODEL, baseUrl: process.env.CUSTOM_AI_BASE_URL },
  ];

  let priority = 0;
  for (const m of mappings) {
    const key = m.env ? process.env[m.env] : '';
    const enabled = m.provider === 'ollama' ? m.enabled : !!key;
    if (!enabled && m.provider !== 'ollama') continue;
    if (m.provider === 'ollama' && !m.enabled) continue;

    const meta = PROVIDER_META[m.provider];
    configs.push({
      id: `env-${m.provider}`,
      name: `${meta.name} (env)`,
      provider: m.provider,
      apiKey: key,
      baseUrl: m.baseUrl || meta.defaultBaseUrl,
      model: m.model || meta.defaultModel,
      enabled: true,
      isDefault: priority === 0,
      priority: priority++,
      options: memorySettings,
      _fromEnv: true,
    });
  }
  return configs;
}

async function seedFromEnv() {
  if (!isDbReady()) return;
  const count = await AiProviderConfig.count();
  if (count > 0) return;

  const envConfigs = configFromEnv();
  for (const c of envConfigs) {
    await AiProviderConfig.create({
      name: c.name,
      provider: c.provider,
      apiKey: c.apiKey,
      baseUrl: c.baseUrl,
      model: c.model,
      enabled: c.enabled,
      isDefault: c.isDefault,
      priority: c.priority,
      options: c.options,
    });
  }
}

function publicView(raw) {
  const j = { ...raw, options: { ...(raw.options || {}) } };
  const agent = j.options.agent ? { ...j.options.agent } : null;
  if (agent) {
    agent.hasToken = Boolean(agent.token);
    delete agent.token;
    j.options.agent = agent;
  }
  j.kind = kindOf(j.provider);
  j.hasApiKey = !!(raw.apiKey && raw.apiKey.length > 0) || !needsKey(j.provider);
  j.apiKey = maskKey(raw.apiKey);
  return j;
}

function plain(r) {
  return r && r.toJSON ? r.toJSON() : { ...r };
}

async function list({ includeSecrets = false } = {}) {
  let rows = [];
  if (isDbReady()) {
    rows = await AiProviderConfig.findAll({ order: [['priority', 'ASC'], ['name', 'ASC']] });
  } else {
    rows = [...memoryConfigs, ...configFromEnv()];
  }

  return rows.map((r) => {
    const raw = plain(r);
    if (!includeSecrets) return publicView(raw);
    return { ...raw, kind: kindOf(raw.provider), hasApiKey: !!(raw.apiKey && raw.apiKey.length > 0) || !needsKey(raw.provider) };
  });
}

async function getById(id, { includeSecrets = true } = {}) {
  if (!id) return null;
  if (isDbReady() && !String(id).startsWith('env-')) {
    const row = await AiProviderConfig.findByPk(id).catch(() => null);
    if (row) return includeSecrets ? plain(row) : publicView(plain(row));
  }
  const all = await list({ includeSecrets });
  return all.find((c) => c.id === id) || null;
}

async function getDefault() {
  if (isDbReady()) {
    let row = await AiProviderConfig.findOne({ where: { isDefault: true, enabled: true } });
    if (!row) {
      row = await AiProviderConfig.findOne({ where: { enabled: true }, order: [['priority', 'ASC']] });
    }
    if (row) return row.toJSON();
  }
  return memoryConfigs.find((c) => c.isDefault && c.enabled !== false)
    || memoryConfigs.find((c) => c.enabled !== false)
    || configFromEnv()[0]
    || null;
}

function usable(c) {
  return Boolean(c.apiKey) || !needsKey(c.provider);
}

function byDefaultThenPriority(a, b) {
  if (Boolean(a.isDefault) !== Boolean(b.isDefault)) return a.isDefault ? -1 : 1;
  return (a.priority || 0) - (b.priority || 0);
}

async function getFallbackChain() {
  if (isDbReady()) {
    const rows = await AiProviderConfig.findAll({
      where: { enabled: true },
      order: [['priority', 'ASC']],
    });
    return rows.map((r) => r.toJSON()).filter(usable).sort(byDefaultThenPriority);
  }
  return [
    ...memoryConfigs.filter((c) => c.enabled !== false && usable(c)).sort(byDefaultThenPriority),
    ...configFromEnv(),
  ];
}

function cleanPath(value, label) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string' || value.length > 512 || /[\0\r\n]/.test(value)) {
    throw Object.assign(new Error(`${label} is not a valid path`), { status: 400 });
  }
  return value.trim();
}

function cleanAgent(input, previous, provider) {
  const kind = kindOf(provider);
  if (kind === 'api') return undefined;
  const src = input && typeof input === 'object' ? input : {};
  const out = {};
  if (kind === 'agent') {
    const binary = cleanPath(src.binary, 'Binary path');
    if (binary && /[\\/]/.test(binary) && !path.isAbsolute(binary)) {
      throw Object.assign(new Error('Binary path must be absolute or a plain command name'), { status: 400 });
    }
    out.binary = binary || PROVIDER_META[provider]?.defaultBinary || '';
    const configDir = cleanPath(src.configDir, 'Account folder');
    if (configDir && !path.isAbsolute(configDir)) {
      throw Object.assign(new Error('Account folder must be an absolute path'), { status: 400 });
    }
    out.configDir = configDir;
    out.capabilities = identity.cleanCapabilities(src.capabilities ?? previous?.capabilities);
    out.maxTurns = Math.min(positiveInt(src.maxTurns) || 6, 50);
  }
  if (kind === 'sampling') {
    out.bridge = typeof src.bridge === 'string' && /^[A-Za-z0-9-]{8,64}$/.test(src.bridge) ? src.bridge : '';
  }
  out.timeoutSec = Math.min(positiveInt(src.timeoutSec) || (kind === 'agent' ? 180 : 120), kind === 'agent' ? 1800 : 300);
  if (previous?.token) out.token = previous.token;
  if (previous?.identity) out.identity = previous.identity;
  return out;
}

function cleanOptions(input, previous, provider) {
  const src = input && typeof input === 'object' ? input : {};
  const prev = previous || {};
  const out = { ...memorySettings, ...prev };
  for (const key of ['temperature', 'maxTokens', 'liveLogAnalysis', 'analyzeSlowMs', 'analyzeStatusCodes']) {
    if (src[key] !== undefined) out[key] = src[key];
  }
  if (src.accountLabel !== undefined) {
    out.accountLabel = typeof src.accountLabel === 'string' ? src.accountLabel.replace(/[\u0000-\u001f]/g, '').trim().slice(0, 60) : '';
  }
  if (src.limits !== undefined || prev.limits) out.limits = normalizeLimits(src.limits !== undefined ? src.limits : prev.limits);
  const agent = cleanAgent(src.agent !== undefined ? src.agent : prev.agent, prev.agent, provider);
  if (agent) out.agent = agent;
  else delete out.agent;
  return out;
}

async function ensureEnumValue(provider) {
  if (enumChecked || !isDbReady() || sequelize.getDialect() !== 'postgres') return;
  enumChecked = true;
  for (const value of PROVIDER_IDS) {
    try {
      await sequelize.query(`ALTER TYPE "enum_ai_provider_configs_provider" ADD VALUE IF NOT EXISTS '${value.replace(/'/g, '')}'`);
    } catch (err) {
      if (value === provider) console.warn(`Could not extend the provider enum: ${err.message}`);
    }
  }
}

async function attachIdentity(saved) {
  if (kindOf(saved.provider) !== 'agent' || saved.enabled === false) return saved;
  const agent = saved.options?.agent || {};
  try {
    const created = await identity.provision(saved, { rotate: !agent.token });
    const next = { ...agent, identity: { email: created.email, capabilities: created.capabilities, at: new Date().toISOString() } };
    delete next.identityError;
    if (created.token) next.token = created.token;
    return await patchOptions(saved.id, { agent: next });
  } catch (err) {
    return await patchOptions(saved.id, { agent: { ...agent, identityError: err.message.slice(0, 300) } });
  }
}

async function patchOptions(id, patch) {
  if (isDbReady() && !String(id).startsWith('ai-')) {
    const row = await AiProviderConfig.findByPk(id);
    if (!row) return null;
    row.options = { ...(row.options || {}), ...patch };
    row.changed('options', true);
    await row.save();
    return row.toJSON();
  }
  const idx = memoryConfigs.findIndex((c) => c.id === id);
  if (idx < 0) return null;
  memoryConfigs[idx] = { ...memoryConfigs[idx], options: { ...(memoryConfigs[idx].options || {}), ...patch } };
  return memoryConfigs[idx];
}

async function storeAgentToken(id, token, info = {}) {
  const current = await getById(id);
  if (!current) return null;
  const agent = { ...(current.options?.agent || {}), token };
  if (info.email) agent.identity = { email: info.email, capabilities: info.capabilities, at: new Date().toISOString() };
  delete agent.identityError;
  return patchOptions(id, { agent });
}

async function upsert(data) {
  const provider = data.provider;
  if (!PROVIDER_IDS.includes(provider)) {
    throw Object.assign(new Error(`Unknown provider "${String(provider).slice(0, 40)}"`), { status: 400 });
  }
  const existing = data.id && !String(data.id).startsWith('env-') ? await getById(data.id) : null;
  const payload = {
    name: String(data.name || PROVIDER_META[provider].name).slice(0, 128),
    provider,
    apiKey: data.apiKey,
    baseUrl: data.baseUrl,
    model: data.model,
    enabled: data.enabled !== false,
    isDefault: !!data.isDefault,
    priority: Number.isFinite(Number(data.priority)) ? Number(data.priority) : (existing?.priority ?? 0),
    options: cleanOptions(data.options, existing?.provider === provider ? existing.options : null, provider),
  };
  if (!data.apiKey || String(data.apiKey).includes('•')) delete payload.apiKey;

  let saved;
  if (isDbReady()) {
    await ensureEnumValue(provider);
    if (data.isDefault) {
      await AiProviderConfig.update({ isDefault: false }, { where: {} });
    }
    let row = existing ? await AiProviderConfig.findByPk(existing.id) : null;
    if (row) await row.update(payload);
    else row = await AiProviderConfig.create(payload);
    saved = row.toJSON();
  } else if (existing && memoryConfigs.some((c) => c.id === existing.id)) {
    if (data.isDefault) memoryConfigs = memoryConfigs.map((c) => ({ ...c, isDefault: false }));
    const idx = memoryConfigs.findIndex((c) => c.id === existing.id);
    memoryConfigs[idx] = { ...memoryConfigs[idx], ...payload };
    saved = memoryConfigs[idx];
  } else {
    if (data.isDefault) memoryConfigs = memoryConfigs.map((c) => ({ ...c, isDefault: false }));
    saved = { id: `ai-${Date.now()}${Math.floor(Math.random() * 1000)}`, ...payload };
    memoryConfigs.push(saved);
  }
  const final = (await attachIdentity(saved)) || saved;
  return publicView(plain(final));
}

async function remove(id) {
  if (String(id).startsWith('env-')) throw new Error('Cannot delete env-based config');
  const existing = await getById(id);
  if (existing && kindOf(existing.provider) === 'agent') await identity.retire(existing);
  if (isDbReady()) {
    await AiProviderConfig.destroy({ where: { id } });
  } else {
    memoryConfigs = memoryConfigs.filter((c) => c.id !== id);
  }
  try { await require('../lib/aiUsage').defaultStore.forget(id); } catch (_) {  }
  return true;
}

function getGlobalSettings() {
  return { ...memorySettings };
}

function updateGlobalSettings(patch) {
  const allowed = {};
  for (const key of ['liveLogAnalysis', 'fallbackChain', 'analyzeSlowMs']) if (patch && patch[key] !== undefined) allowed[key] = patch[key];
  memorySettings = { ...memorySettings, ...allowed };
  return memorySettings;
}

function resetMemory() {
  memoryConfigs = [];
}

module.exports = {
  seedFromEnv,
  list,
  getById,
  getDefault,
  getFallbackChain,
  upsert,
  remove,
  storeAgentToken,
  getGlobalSettings,
  updateGlobalSettings,
  maskKey,
  publicView,
  cleanOptions,
  resetMemory,
};
