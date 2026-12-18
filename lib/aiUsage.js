const fs = require('fs');
const path = require('path');

const KEEP_DAYS = 62;
const RPM_WINDOW_MS = 60_000;
const ROOT = path.resolve(__dirname, '..');

function aiDir() {
  if (process.env.SYMBIOTE_AI_DIR) return path.resolve(process.env.SYMBIOTE_AI_DIR);
  return path.join(path.resolve(process.env.SYMBIOTE_DATA_DIR || path.join(ROOT, 'data')), 'ai');
}

function dayOf(date = new Date()) {
  return new Date(date).toISOString().slice(0, 10);
}

function emptyBucket() {
  return { input: 0, output: 0, requests: 0, errors: 0, cost: 0, estimated: 0 };
}

function addInto(target, source) {
  for (const key of Object.keys(emptyBucket())) target[key] = (target[key] || 0) + (source[key] || 0);
  return target;
}

function createUsageStore({ file, dbReady = () => false, model = null, now = () => new Date() } = {}) {
  const state = { configs: {}, users: {}, settings: {} };
  const recent = new Map();
  const dirty = new Set();
  let loaded = null;
  let timer = null;
  let tableReady = null;

  const usingDb = () => Boolean(model && dbReady());

  async function ensureTable() {
    if (!tableReady) {
      tableReady = model().sync().catch((err) => {
        tableReady = null;
        throw err;
      });
    }
    return tableReady;
  }

  function prune() {
    const cutoff = dayOf(new Date(now().getTime() - KEEP_DAYS * 86400000));
    for (const scope of [state.configs, state.users]) {
      for (const entry of Object.values(scope)) {
        for (const day of Object.keys(entry.days || {})) if (day < cutoff) delete entry.days[day];
      }
    }
  }

  async function load() {
    if (loaded) return loaded;
    loaded = (async () => {
      try {
        if (usingDb()) {
          await ensureTable();
          const rows = await model().findAll();
          for (const row of rows) {
            const { scope, key, day, data } = row.get ? row.get({ plain: true }) : row;
            if (scope === 'settings') state.settings = data || {};
            else if (scope === 'config' || scope === 'user') {
              const bag = scope === 'config' ? state.configs : state.users;
              bag[key] = bag[key] || { days: {}, last: null };
              if (day === 'last') bag[key].last = data;
              else bag[key].days[day] = { ...emptyBucket(), ...(data || {}) };
            }
          }
        } else if (file && fs.existsSync(file)) {
          const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
          state.configs = parsed.configs || {};
          state.users = parsed.users || {};
          state.settings = parsed.settings || {};
        }
      } catch (err) {
        console.warn(`AI usage could not be loaded: ${err.message}`);
      }
      prune();
    })();
    return loaded;
  }

  function entry(scope, key) {
    const bag = scope === 'config' ? state.configs : state.users;
    if (!bag[key]) bag[key] = { days: {}, last: null };
    return bag[key];
  }

  function schedule() {
    if (timer) return;
    timer = setTimeout(() => {
      timer = null;
      flush().catch((err) => console.warn(`AI usage could not be saved: ${err.message}`));
    }, 800);
    timer.unref?.();
  }

  async function flush() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (usingDb()) {
      await ensureTable();
      const items = [...dirty];
      dirty.clear();
      for (const item of items) {
        const [scope, key, day] = item.split('\u0001');
        let data;
        if (scope === 'settings') data = state.settings;
        else {
          const e = entry(scope, key);
          data = day === 'last' ? e.last : e.days[day];
        }
        if (data === undefined) continue;
        await model().upsert({ scope, key, day, data });
      }
      return;
    }
    dirty.clear();
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ configs: state.configs, users: state.users, settings: state.settings }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  }

  function mark(scope, key, day) {
    dirty.add([scope, key, day].join('\u0001'));
    schedule();
  }

  function hit(configId) {
    const t = now().getTime();
    const list = (recent.get(configId) || []).filter((x) => t - x < RPM_WINDOW_MS);
    list.push(t);
    recent.set(configId, list);
  }

  function recentCount(configId) {
    const t = now().getTime();
    const list = (recent.get(configId) || []).filter((x) => t - x < RPM_WINDOW_MS);
    recent.set(configId, list);
    return list.length;
  }

  async function record({ configId, userId, model: usedModel, provider, input = 0, output = 0, estimated = false, costUsd = 0, ok = true, error = null, ms = null }) {
    await load();
    const day = dayOf(now());
    const bucket = {
      input: Math.max(0, Math.round(input)),
      output: Math.max(0, Math.round(output)),
      requests: 1,
      errors: ok ? 0 : 1,
      cost: Math.max(0, costUsd || 0),
      estimated: estimated ? 1 : 0,
    };
    if (configId) {
      const e = entry('config', configId);
      e.days[day] = addInto(e.days[day] || emptyBucket(), bucket);
      e.last = {
        at: now().toISOString(),
        model: usedModel || null,
        provider: provider || null,
        ok,
        error: error ? String(error).slice(0, 300) : (ok ? null : 'failed'),
        lastError: ok ? (e.last?.lastError || null) : String(error || 'failed').slice(0, 300),
        lastErrorAt: ok ? (e.last?.lastErrorAt || null) : now().toISOString(),
        input: bucket.input,
        output: bucket.output,
        estimated: Boolean(estimated),
        ms,
      };
      mark('config', configId, day);
      mark('config', configId, 'last');
    }
    if (userId && ok) {
      const u = entry('user', userId);
      u.days[day] = addInto(u.days[day] || emptyBucket(), bucket);
      mark('user', userId, day);
    }
  }

  async function snapshot(configId) {
    await load();
    const e = state.configs[configId] || { days: {}, last: null };
    const today = dayOf(now());
    const month = today.slice(0, 7);
    const sumMonth = emptyBucket();
    for (const [day, bucket] of Object.entries(e.days)) if (day.startsWith(month)) addInto(sumMonth, bucket);
    return {
      today: { ...emptyBucket(), ...(e.days[today] || {}) },
      month: sumMonth,
      last: e.last,
      recent: recentCount(configId),
    };
  }

  async function history(configId, days = 14) {
    await load();
    const e = state.configs[configId] || { days: {} };
    const out = [];
    const end = now().getTime();
    for (let i = days - 1; i >= 0; i--) {
      const day = dayOf(new Date(end - i * 86400000));
      out.push({ day, ...emptyBucket(), ...(e.days[day] || {}) });
    }
    return out;
  }

  async function userToday(userId) {
    await load();
    const bucket = state.users[userId]?.days?.[dayOf(now())] || emptyBucket();
    return { tokens: bucket.input + bucket.output, requests: bucket.requests };
  }

  async function getSettings() {
    await load();
    return { ...state.settings };
  }

  async function setSettings(patch) {
    await load();
    state.settings = { ...state.settings, ...patch };
    mark('settings', 'global', '-');
    return { ...state.settings };
  }

  async function forget(configId) {
    await load();
    delete state.configs[configId];
    recent.delete(configId);
    if (usingDb()) {
      await ensureTable();
      await model().destroy({ where: { scope: 'config', key: configId } });
    } else schedule();
  }

  return { load, record, snapshot, history, userToday, getSettings, setSettings, hit, recentCount, flush, forget };
}

const defaultStore = createUsageStore({
  file: path.join(aiDir(), 'usage.json'),
  dbReady: () => {
    try { return require('../config/database').isDbReady(); } catch (_) { return false; }
  },
  model: () => require('../models/AiUsage'),
});

module.exports = { createUsageStore, defaultStore, aiDir, dayOf };
