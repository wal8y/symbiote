const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-ai-'));
process.env.SYMBIOTE_AI_DIR = tmp;

const limits = require('../lib/aiLimits');
const { createUsageStore } = require('../lib/aiUsage');
const providerRegistry = require('../core/ai/providerRegistry');
const aiConfigService = require('../services/aiConfigService');
const aiService = require('../services/aiService');

function clock(start = '2026-12-16T10:00:00Z') {
  let t = new Date(start).getTime();
  const now = () => new Date(t);
  now.advance = (ms) => { t += ms; };
  return now;
}

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test('limits are normalized and junk is dropped', () => {
  const l = limits.normalizeLimits({
    dailyTokens: '1000', monthlyTokens: -5, requestsPerMinute: 'x', allowedModels: 'gpt-4o, bad!model, gpt-4o',
    dailyCostUsd: '0.5', prices: { 'gpt-4o': { input: 2.5, output: 10 }, '': { input: 1 } },
  });
  assert.equal(l.dailyTokens, 1000);
  assert.equal(l.monthlyTokens, null);
  assert.equal(l.requestsPerMinute, null);
  assert.deepEqual(l.allowedModels, ['gpt-4o']);
  assert.equal(l.dailyCostUsd, 0.5);
  assert.deepEqual(Object.keys(l.prices), ['gpt-4o']);
  assert.equal(l.enforce, true);
});

test('evaluate enforces models, rpm, budgets and cost', () => {
  const config = (lim, model = 'm1') => ({ model, options: { limits: lim } });
  const snap = { today: { input: 600, output: 400, cost: 0.2 }, month: { input: 5000, output: 3000 } };
  assert.equal(limits.evaluate(config({ allowedModels: ['m2'] }), snap).code, 'model');
  assert.equal(limits.evaluate(config({ requestsPerMinute: 3 }), snap, { recent: 3 }).code, 'rpm');
  assert.equal(limits.evaluate(config({ requestsPerMinute: 3 }), snap, { recent: 2 }).ok, true);
  assert.equal(limits.evaluate(config({ dailyTokens: 1000 }), snap).code, 'dailyTokens');
  assert.equal(limits.evaluate(config({ dailyTokens: 1001 }), snap).ok, true);
  assert.equal(limits.evaluate(config({ dailyOutputTokens: 400 }), snap).code, 'dailyOutputTokens');
  assert.equal(limits.evaluate(config({ monthlyInputTokens: 5000 }), snap).code, 'monthlyInputTokens');
  assert.equal(limits.evaluate(config({ monthlyTokens: 9000 }), snap).ok, true);
  assert.equal(limits.evaluate(config({ dailyCostUsd: 0.2 }), snap).code, 'cost');
  assert.equal(limits.evaluate(config({ dailyTokens: 10, enforce: false }), snap).ok, true);
  assert.equal(limits.evaluate(config({ maxTokensPerRequest: 256 }), snap, { maxTokens: 2048 }).maxTokens, 256);
  assert.equal(limits.evaluate(config({ maxTokensPerRequest: 256 }), snap, { maxTokens: 100 }).maxTokens, 100);
  assert.equal(limits.remainingCost(config({ dailyCostUsd: 0.5 }), snap).toFixed(2), '0.30');
});

test('cost uses the reported value first, then the price table', () => {
  const lim = limits.normalizeLimits({ prices: { m1: { input: 3, output: 15 }, '*': { input: 1, output: 1 } } });
  assert.equal(limits.costOf(lim, 'm1', { input: 1e6, output: 1e6 }), 18);
  assert.equal(limits.costOf(lim, 'other', { input: 1e6, output: 0 }), 1);
  assert.equal(limits.costOf(lim, 'm1', { input: 1e6, output: 0, costUsd: 0.01 }), 0.01);
  assert.equal(limits.estimateTokens('abcdefgh'), 2);
});

test('usage accounting adds up per day and month and survives a reload', async () => {
  const file = path.join(tmp, 'u1.json');
  const now = clock();
  const store = createUsageStore({ file, now });
  await store.record({ configId: 'c1', userId: 'u1', model: 'm1', input: 100, output: 50, costUsd: 0.01 });
  await store.record({ configId: 'c1', userId: 'u1', model: 'm1', input: 10, output: 5, estimated: true });
  await store.record({ configId: 'c1', userId: 'u1', model: 'm1', ok: false, error: 'boom' });
  now.advance(86400000);
  await store.record({ configId: 'c1', model: 'm1', input: 1, output: 1 });
  const snap = await store.snapshot('c1');
  assert.deepEqual([snap.today.input, snap.today.output, snap.today.requests], [1, 1, 1]);
  assert.deepEqual([snap.month.input, snap.month.output, snap.month.requests, snap.month.errors, snap.month.estimated], [111, 56, 4, 1, 1]);
  assert.equal(snap.last.lastError, 'boom');
  assert.equal(snap.last.ok, true);
  const hist = await store.history('c1', 3);
  assert.equal(hist.length, 3);
  assert.equal(hist[1].input, 110);
  assert.equal((await store.userToday('u1')).tokens, 0);
  await store.flush();
  const again = createUsageStore({ file, now });
  assert.equal((await again.snapshot('c1')).month.input, 111);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test('requests per minute slide out after a minute', async () => {
  const now = clock();
  const store = createUsageStore({ now });
  store.hit('c'); store.hit('c');
  assert.equal(store.recentCount('c'), 2);
  now.advance(61000);
  assert.equal(store.recentCount('c'), 0);
});

test('the fallback chain skips over-limit providers and reports when all are exhausted', async (t) => {
  aiConfigService.resetMemory();
  const now = clock();
  const store = createUsageStore({ now });
  aiService.useUsageStore(store);
  const calls = [];
  const original = providerRegistry.complete;
  providerRegistry.complete = async (config) => {
    calls.push(config.name);
    return { text: `hi from ${config.name}`, provider: config.provider, model: config.model, usage: { input: 40, output: 20, estimated: false } };
  };
  t.after(() => { providerRegistry.complete = original; aiConfigService.resetMemory(); });

  const a = await aiConfigService.upsert({ name: 'Primary', provider: 'openai', apiKey: 'sk-test-aaaaaaaa', model: 'gpt-4o', isDefault: true, options: { limits: { dailyTokens: 50, requestsPerMinute: 5 } } });
  await aiConfigService.upsert({ name: 'Backup', provider: 'ollama', model: 'llama3', priority: 5, options: { limits: { monthlyTokens: 60 } } });

  const first = await aiService.completeWithFallback({ user: 'q', userId: 'u1' });
  assert.equal(first.configName, 'Primary');
  const second = await aiService.completeWithFallback({ user: 'q', userId: 'u1' });
  assert.equal(second.configName, 'Backup');
  assert.equal(second.skipped[0].code, 'dailyTokens');
  await assert.rejects(aiService.completeWithFallback({ user: 'q' }), (err) => {
    assert.equal(err.code, 'ai_limits');
    assert.equal(err.reasons.length, 2);
    assert.match(err.message, /Primary: daily token budget/);
    assert.match(err.message, /Backup: monthly token budget/);
    return true;
  });
  assert.deepEqual(calls, ['Primary', 'Backup']);
  const usage = await aiService.usageFor(a.id);
  assert.equal(usage.today.input + usage.today.output, 60);
  assert.equal(usage.today.requests, 1);
  assert.equal(usage.limits.dailyTokens, 50);
});

test('rpm and per-user limits stop requests', async (t) => {
  aiConfigService.resetMemory();
  const store = createUsageStore({ now: clock() });
  aiService.useUsageStore(store);
  const original = providerRegistry.complete;
  providerRegistry.complete = async (config) => ({ text: 'ok', provider: config.provider, model: config.model, usage: { input: 5, output: 5 } });
  t.after(() => { providerRegistry.complete = original; aiConfigService.resetMemory(); });
  await aiConfigService.upsert({ name: 'Only', provider: 'ollama', model: 'llama3', options: { limits: { requestsPerMinute: 2 } } });
  await aiService.completeWithFallback({ user: 'q' });
  await aiService.completeWithFallback({ user: 'q' });
  await assert.rejects(aiService.completeWithFallback({ user: 'q' }), /requests per minute/);

  aiConfigService.resetMemory();
  await aiConfigService.upsert({ name: 'Open', provider: 'ollama', model: 'llama3' });
  await aiService.setUserLimits({ userDailyRequests: 1 });
  await aiService.completeWithFallback({ user: 'q', userId: 'alice' });
  await assert.rejects(aiService.completeWithFallback({ user: 'q', userId: 'alice' }), (err) => err.scope === 'user' && /allowance/.test(err.message));
  await aiService.completeWithFallback({ user: 'q', userId: 'bob' });
});

test('streaming falls through to the next provider and reports usage', async (t) => {
  aiConfigService.resetMemory();
  aiService.useUsageStore(createUsageStore({ now: clock() }));
  const original = providerRegistry.stream;
  providerRegistry.stream = async function* (config) {
    if (config.name === 'Broken') throw new Error('down');
    yield 'hel';
    yield 'lo';
    yield { usage: { input: 9, output: 2, estimated: false }, model: 'real-model' };
  };
  t.after(() => { providerRegistry.stream = original; aiConfigService.resetMemory(); });
  await aiConfigService.upsert({ name: 'Broken', provider: 'ollama', model: 'a', isDefault: true });
  await aiConfigService.upsert({ name: 'Works', provider: 'ollama', model: 'b', priority: 3 });
  let done = null;
  let text = '';
  for await (const ev of aiService.streamWithFallback({ user: 'q', onDone: (m) => { done = m; } })) text += ev.chunk;
  assert.equal(text, 'hello');
  assert.equal(done.configName, 'Works');
  assert.equal(done.model, 'real-model');
  assert.deepEqual([done.usage.input, done.usage.output], [9, 2]);
});

test('agent provider secrets never reach the browser view', async (t) => {
  aiConfigService.resetMemory();
  t.after(() => aiConfigService.resetMemory());
  const saved = { id: 'x', provider: 'claude-code', apiKey: '', options: { agent: { token: 'secret-token', binary: 'claude' } } };
  const view = aiConfigService.publicView(saved);
  assert.equal(view.options.agent.token, undefined);
  assert.equal(view.options.agent.hasToken, true);
  assert.equal(view.hasApiKey, true);
  assert.throws(() => aiConfigService.cleanOptions({ agent: { binary: 'rel/path/claude' } }, null, 'claude-code'), /absolute/);
  assert.throws(() => aiConfigService.cleanOptions({ agent: { configDir: 'relative' } }, null, 'claude-code'), /absolute/);
  const opts = aiConfigService.cleanOptions({ agent: { capabilities: ['manage_users', 'scan'] } }, { agent: { token: 'keep' } }, 'claude-code');
  assert.deepEqual(opts.agent.capabilities, ['scan']);
  assert.equal(opts.agent.token, 'keep');
  await assert.rejects(aiConfigService.upsert({ name: 'x', provider: 'rm -rf' }), /Unknown provider/);
});
