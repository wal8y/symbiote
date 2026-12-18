const NUMERIC = [
  'maxTokensPerRequest',
  'requestsPerMinute',
  'dailyTokens',
  'dailyInputTokens',
  'dailyOutputTokens',
  'monthlyTokens',
  'monthlyInputTokens',
  'monthlyOutputTokens',
];
const MAX_MODELS = 40;
const MAX_PRICES = 60;

class AiLimitError extends Error {
  constructor(message, reasons = [], scope = 'provider') {
    super(message);
    this.code = 'ai_limits';
    this.status = 429;
    this.reasons = reasons;
    this.scope = scope;
  }
}

function positiveInt(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Math.floor(Number(value));
  return Number.isFinite(n) && n > 0 ? Math.min(n, 1e12) : null;
}

function positiveMoney(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) && n >= 0 ? Math.round(n * 1e6) / 1e6 : null;
}

function modelName(value) {
  if (typeof value !== 'string') return '';
  const text = value.trim();
  return /^[\w.:/@*+-]{1,128}$/.test(text) ? text : '';
}

function normalizeLimits(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const out = { enforce: src.enforce !== false };
  for (const key of NUMERIC) out[key] = positiveInt(src[key]);
  out.dailyCostUsd = positiveMoney(src.dailyCostUsd);
  const models = Array.isArray(src.allowedModels)
    ? src.allowedModels
    : typeof src.allowedModels === 'string' ? src.allowedModels.split(/[\s,]+/) : [];
  out.allowedModels = [...new Set(models.map(modelName).filter(Boolean))].slice(0, MAX_MODELS);
  const prices = {};
  if (src.prices && typeof src.prices === 'object' && !Array.isArray(src.prices)) {
    for (const [model, price] of Object.entries(src.prices).slice(0, MAX_PRICES)) {
      const name = modelName(model);
      if (!name || !price || typeof price !== 'object') continue;
      const input = positiveMoney(price.input);
      const output = positiveMoney(price.output);
      if (input === null && output === null) continue;
      prices[name] = { input: input || 0, output: output || 0 };
    }
  }
  out.prices = prices;
  return out;
}

function estimateTokens(text) {
  if (!text) return 0;
  return Math.ceil(String(text).length / 4);
}

function priceFor(limits, model) {
  const prices = limits?.prices || {};
  return prices[model] || prices['*'] || null;
}

function costOf(limits, model, usage) {
  if (usage && Number.isFinite(usage.costUsd)) return usage.costUsd;
  const price = priceFor(limits, model);
  if (!price || !usage) return 0;
  return ((usage.input || 0) * price.input + (usage.output || 0) * price.output) / 1e6;
}

function fmt(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function evaluate(config, snapshot, { maxTokens, recent = 0 } = {}) {
  const limits = normalizeLimits(config?.options?.limits);
  const model = config?.model || '';
  let effective = maxTokens;
  if (limits.maxTokensPerRequest && (!effective || effective > limits.maxTokensPerRequest)) {
    effective = limits.maxTokensPerRequest;
  }
  if (!limits.enforce) return { ok: true, maxTokens: effective, limits };
  const deny = (reason, code) => ({ ok: false, reason, code, maxTokens: effective, limits });
  if (limits.allowedModels.length && !limits.allowedModels.includes(model)) {
    return deny(`model ${model || '(default)'} is not on the allowed list`, 'model');
  }
  if (limits.requestsPerMinute && recent >= limits.requestsPerMinute) {
    return deny(`rate limit of ${limits.requestsPerMinute} requests per minute reached`, 'rpm');
  }
  const day = snapshot?.today || {};
  const month = snapshot?.month || {};
  const checks = [
    ['dailyTokens', (day.input || 0) + (day.output || 0), 'daily token budget'],
    ['dailyInputTokens', day.input || 0, 'daily input token budget'],
    ['dailyOutputTokens', day.output || 0, 'daily output token budget'],
    ['monthlyTokens', (month.input || 0) + (month.output || 0), 'monthly token budget'],
    ['monthlyInputTokens', month.input || 0, 'monthly input token budget'],
    ['monthlyOutputTokens', month.output || 0, 'monthly output token budget'],
  ];
  for (const [key, used, label] of checks) {
    if (limits[key] && used >= limits[key]) {
      return deny(`${label} used up (${fmt(used)} of ${fmt(limits[key])})`, key);
    }
  }
  if (limits.dailyCostUsd !== null && (day.cost || 0) >= limits.dailyCostUsd) {
    return deny(`daily cost cap of $${limits.dailyCostUsd} reached ($${(day.cost || 0).toFixed(4)} spent)`, 'cost');
  }
  return { ok: true, maxTokens: effective, limits };
}

function remainingCost(config, snapshot) {
  const limits = normalizeLimits(config?.options?.limits);
  if (!limits.enforce || limits.dailyCostUsd === null) return null;
  return Math.max(0, limits.dailyCostUsd - (snapshot?.today?.cost || 0));
}

function evaluateUser(settings, today) {
  const tokens = positiveInt(settings?.userDailyTokens);
  const requests = positiveInt(settings?.userDailyRequests);
  if (tokens && (today?.tokens || 0) >= tokens) {
    return { ok: false, reason: `your daily AI allowance of ${fmt(tokens)} tokens is used up` };
  }
  if (requests && (today?.requests || 0) >= requests) {
    return { ok: false, reason: `your daily AI allowance of ${fmt(requests)} requests is used up` };
  }
  return { ok: true };
}

module.exports = {
  AiLimitError,
  normalizeLimits,
  estimateTokens,
  costOf,
  evaluate,
  evaluateUser,
  remainingCost,
  positiveInt,
};
