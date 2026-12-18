const providerRegistry = require('../core/ai/providerRegistry');
const aiConfigService = require('./aiConfigService');
const limits = require('../lib/aiLimits');
const usageLib = require('../lib/aiUsage');

const SOC_SYSTEM = `You are an expert SOC analyst AI embedded in BehavioralDNA, an open-source MDR platform.
Be concise, actionable, and security-focused. Use MITRE ATT&CK references when relevant.`;

let usage = usageLib.defaultStore;

function useUsageStore(store) {
  usage = store;
}

async function resolveChain(providerId) {
  if (providerId) {
    const one = await aiConfigService.getById(providerId);
    if (one) return [one];
  }
  let chain = await aiConfigService.getFallbackChain();
  if (!chain.length) {
    chain = (await aiConfigService.list({ includeSecrets: true })).filter((c) => c.enabled);
  }
  return chain;
}

async function checkUser(userId) {
  if (!userId) return;
  const settings = await usage.getSettings();
  const verdict = limits.evaluateUser(settings, await usage.userToday(userId));
  if (!verdict.ok) {
    throw new limits.AiLimitError(`AI limit reached: ${verdict.reason}`, [{ scope: 'user', reason: verdict.reason }], 'user');
  }
}

async function gate(config, maxTokens) {
  if (config.enabled === false) return { ok: false, reason: 'turned off' };
  const snap = await usage.snapshot(config.id);
  const verdict = limits.evaluate(config, snap, { maxTokens, recent: snap.recent });
  return { ...verdict, budgetUsd: limits.remainingCost(config, snap) };
}

function exhausted(skipped, errors) {
  const parts = [
    ...skipped.map((s) => `${s.name}: ${s.reason}`),
    ...errors,
  ];
  if (skipped.length && !errors.length) {
    return new limits.AiLimitError(`Every AI provider is over its limits (${parts.join('; ')})`, skipped, 'provider');
  }
  return new Error(parts.length ? parts.join('; ') : 'No AI provider configured');
}

async function account(config, { userId, result, error, ms }) {
  const ok = !error;
  const u = result?.usage || { input: 0, output: 0, estimated: true };
  const lim = limits.normalizeLimits(config.options?.limits);
  const model = result?.model || config.model;
  await usage.record({
    configId: config.id,
    userId,
    model,
    provider: config.provider,
    input: u.input,
    output: u.output,
    estimated: u.estimated,
    costUsd: limits.costOf(lim, model, u),
    ok,
    error: error ? error.message : null,
    ms,
  });
}

async function completeWithFallback({ system, user, jsonMode, maxTokens, temperature, providerId, userId }) {
  await checkUser(userId);
  const chain = await resolveChain(providerId);
  const errors = [];
  const skipped = [];
  for (const config of chain) {
    const wanted = maxTokens || config.options?.maxTokens || 2048;
    const verdict = await gate(config, wanted);
    if (!verdict.ok) {
      skipped.push({ id: config.id, name: config.name, reason: verdict.reason, code: verdict.code });
      continue;
    }
    usage.hit(config.id);
    const started = Date.now();
    try {
      const result = await providerRegistry.complete(config, {
        system: system || SOC_SYSTEM,
        user,
        jsonMode,
        maxTokens: verdict.maxTokens || wanted,
        temperature: temperature ?? config.options?.temperature ?? 0.3,
        budgetUsd: verdict.budgetUsd,
      });
      await account(config, { userId, result, ms: Date.now() - started });
      return { ...result, configId: config.id, configName: config.name, skipped };
    } catch (err) {
      await account(config, { userId, error: err, ms: Date.now() - started });
      errors.push(`${config.name || config.provider}: ${err.message}`);
    }
  }
  throw exhausted(skipped, errors);
}

async function* streamWithFallback(opts) {
  await checkUser(opts.userId);
  const chain = await resolveChain(opts.providerId);
  const errors = [];
  const skipped = [];
  for (const config of chain) {
    const wanted = opts.maxTokens || config.options?.maxTokens || 2048;
    const verdict = await gate(config, wanted);
    if (!verdict.ok) {
      skipped.push({ id: config.id, name: config.name, reason: verdict.reason, code: verdict.code });
      continue;
    }
    usage.hit(config.id);
    const started = Date.now();
    let text = '';
    let reported = null;
    let model = config.model;
    let sent = false;
    try {
      for await (const piece of providerRegistry.stream(config, {
        system: opts.system || SOC_SYSTEM,
        user: opts.user,
        maxTokens: verdict.maxTokens || wanted,
        temperature: opts.temperature ?? config.options?.temperature ?? 0.3,
        budgetUsd: verdict.budgetUsd,
      })) {
        if (piece && typeof piece === 'object') {
          if (piece.usage) reported = piece.usage;
          if (piece.model) model = piece.model;
          continue;
        }
        if (!piece) continue;
        text += piece;
        sent = true;
        yield { chunk: piece, provider: config.provider, model, configName: config.name };
      }
    } catch (err) {
      await account(config, { userId: opts.userId, error: err, ms: Date.now() - started });
      if (sent) throw err;
      errors.push(`${config.name || config.provider}: ${err.message}`);
      continue;
    }
    const finalUsage = reported || {
      input: limits.estimateTokens(`${opts.system || SOC_SYSTEM}${opts.user}`),
      output: limits.estimateTokens(text),
      estimated: true,
    };
    const result = { usage: finalUsage, model };
    await account(config, { userId: opts.userId, result, ms: Date.now() - started });
    if (typeof opts.onDone === 'function') {
      opts.onDone({ provider: config.provider, model, configId: config.id, configName: config.name, usage: finalUsage, skipped });
    }
    return;
  }
  throw exhausted(skipped, errors);
}

async function testProvider(config) {
  return providerRegistry.testConnection(config);
}

async function usageFor(configId, days = 14) {
  const config = await aiConfigService.getById(configId, { includeSecrets: false });
  const snap = await usage.snapshot(configId);
  return {
    configId,
    limits: limits.normalizeLimits(config?.options?.limits),
    today: snap.today,
    month: snap.month,
    last: snap.last,
    recent: snap.recent,
    history: await usage.history(configId, days),
  };
}

async function usageOverview() {
  const configs = await aiConfigService.list();
  const out = [];
  for (const c of configs) {
    const snap = await usage.snapshot(c.id);
    const verdict = limits.evaluate(c, snap, { recent: snap.recent });
    out.push({
      configId: c.id,
      name: c.name,
      provider: c.provider,
      model: c.model,
      limits: limits.normalizeLimits(c.options?.limits),
      today: snap.today,
      month: snap.month,
      last: snap.last,
      recent: snap.recent,
      blocked: verdict.ok ? null : verdict.reason,
      history: await usage.history(c.id, 14),
    });
  }
  return { configs: out, settings: await usage.getSettings() };
}

async function setUserLimits(patch) {
  const clean = {};
  if ('userDailyTokens' in patch) clean.userDailyTokens = limits.positiveInt(patch.userDailyTokens);
  if ('userDailyRequests' in patch) clean.userDailyRequests = limits.positiveInt(patch.userDailyRequests);
  return usage.setSettings(clean);
}

async function getStatus() {
  const configs = await aiConfigService.list();
  const settings = aiConfigService.getGlobalSettings();
  const defaultProvider = await aiConfigService.getDefault();
  return {
    configured: configs.some((c) => c.enabled !== false && c.hasApiKey),
    defaultProvider: defaultProvider ? {
      id: defaultProvider.id,
      name: defaultProvider.name,
      provider: defaultProvider.provider,
      model: defaultProvider.model,
    } : null,
    providers: configs,
    settings,
    available: providerRegistry.listProviders(),
  };
}

module.exports = {
  completeWithFallback,
  streamWithFallback,
  testProvider,
  getStatus,
  usageFor,
  usageOverview,
  setUserLimits,
  useUsageStore,
  SOC_SYSTEM,
};
