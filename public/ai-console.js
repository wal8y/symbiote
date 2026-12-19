(() => {
'use strict';
const API = '/api';

async function api(path, opts = {}) {
  const res = await fetch(`${API}${path}`, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s ?? '';
  return d.innerHTML;
}

let logsLiveSSE = null;
let logsRefreshQueued = false;
let providerMeta = [];
let selectedLogId = null;
let configs = [];
let choice = null;
let usage = { configs: [], settings: {} };

const PRESETS = [
  { key: 'deepseek', provider: 'custom', name: 'DeepSeek', description: 'DeepSeek V3 and R1', defaultModel: 'deepseek-chat', defaultBaseUrl: 'https://api.deepseek.com/v1', models: ['deepseek-chat', 'deepseek-reasoner'] },
];
const MARKS = { openai: 'AI', anthropic: 'A\\', gemini: 'G', grok: 'xAI', ollama: 'OL', custom: '{ }', deepseek: 'DS', 'claude-code': 'CC', codex: 'CX', 'gemini-cli': 'GC', 'mcp-sampling': '⇄' };
const CAPS = [
  ['read_monitor', 'Read alerts, traffic and findings'],
  ['investigate', 'Run AI investigations'],
  ['scan', 'Start repo and database scans'],
  ['attach_service', 'Change protection (block IPs, honeypot, policy)'],
  ['approve_patch', 'Apply or roll back fixes'],
];
const HOME_LABEL = { CLAUDE_CONFIG_DIR: 'Account folder (CLAUDE_CONFIG_DIR)', CODEX_HOME: 'Account folder (CODEX_HOME)', HOME: 'Account home folder' };
const AGENT_HINT = {
  'claude-code': 'Runs <code>claude -p</code> headless in an empty folder with only the Symbiote MCP server attached. Uses the account signed in to Claude Code unless you point it at another account folder or paste an API key.',
  codex: 'Runs <code>codex exec</code> in a read-only sandbox with the Symbiote MCP server. Not yet verified against a live Codex install.',
  'gemini-cli': 'Runs the Gemini CLI non-interactively with only the Symbiote MCP server allowed. Not yet verified against a live Gemini CLI install.',
  'mcp-sampling': 'When an MCP client that supports sampling is connected to <code>symbiote mcp</code>, Symbiote sends prompts back to it and the client\'s own model answers. The client may ask its user to approve each request.',
};
const LIMIT_FIELDS = [
  ['lim-maxtok', 'maxTokensPerRequest'],
  ['lim-rpm', 'requestsPerMinute'],
  ['lim-day', 'dailyTokens'],
  ['lim-day-in', 'dailyInputTokens'],
  ['lim-day-out', 'dailyOutputTokens'],
  ['lim-month', 'monthlyTokens'],
  ['lim-month-in', 'monthlyInputTokens'],
  ['lim-month-out', 'monthlyOutputTokens'],
  ['lim-cost', 'dailyCostUsd'],
];
const $ = (id) => document.getElementById(id);
const fmt = (n) => Number(n || 0).toLocaleString('en-US');
const compact = (n) => {
  n = Number(n || 0);
  if (n >= 1e6) return `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(n >= 1e4 ? 0 : 1)}k`;
  return String(n);
};
const ago = (iso) => {
  if (!iso) return '';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
const metaFor = (id) => providerMeta.find((p) => p.id === id) || {};

function tiles() {
  const api = providerMeta.filter((p) => (p.kind || 'api') === 'api');
  const agents = providerMeta.filter((p) => p.kind && p.kind !== 'api');
  return [
    ...api.filter((p) => p.id !== 'custom').map((p) => ({ ...p, key: p.id, provider: p.id })),
    ...PRESETS,
    ...api.filter((p) => p.id === 'custom').map((p) => ({ ...p, key: p.id, provider: p.id, name: 'Custom endpoint', description: 'Any OpenAI-compatible API' })),
    ...agents.map((p) => ({ ...p, key: p.id, provider: p.id })),
  ];
}

function tileFor(config) {
  if (config.provider === 'custom') {
    const preset = PRESETS.find((p) => config.baseUrl && config.baseUrl.startsWith(p.defaultBaseUrl));
    if (preset) return preset;
  }
  return tiles().find((t) => t.key === config.provider) || tiles()[0];
}

function renderCaps(selected) {
  const box = $('aeCaps');
  if (!box) return;
  const on = new Set(selected || ['read_monitor', 'investigate']);
  box.innerHTML = CAPS.map(([id, label]) => `
    <label class="check ae-cap"><input type="checkbox" value="${id}" ${on.has(id) ? 'checked' : ''}> <span><b>${esc(id.replace('_', ' '))}</b><small>${esc(label)}</small></span></label>`).join('');
}

function selectTile(tile, { keepValues = false } = {}) {
  choice = tile;
  $('aic-provider').value = tile.provider;
  document.querySelectorAll('.ae-tile').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.key === tile.key)));
  $('aeModels').innerHTML = (tile.models || []).map((m) => `<option value="${esc(m)}">`).join('');
  $('aic-model').placeholder = tile.defaultModel || (tile.kind === 'sampling' ? 'client decides' : 'model name');
  const kind = tile.kind || 'api';
  const local = tile.provider === 'ollama';
  $('aeKeyGroup').hidden = local || kind === 'sampling';
  $('aeBaseGroup').hidden = !(local || tile.provider === 'custom');
  $('aic-base').placeholder = tile.defaultBaseUrl || 'https://host/v1';
  const editing = $('aiConfigForm').dataset.editId;
  $('aic-key').placeholder = kind === 'agent'
    ? 'Optional: use an API key instead of the signed-in account'
    : editing ? 'Leave blank to keep the saved key' : 'Paste the key';
  $('aeKeyHint').textContent = kind === 'agent' ? 'Leave empty to use the account the CLI is signed in to.' : editing ? '' : 'Stored on the server and never shown again.';
  const agentBox = $('aeAgent');
  agentBox.hidden = kind === 'api';
  agentBox.dataset.kind = kind;
  $('aeAgentTitle').textContent = kind === 'sampling' ? 'MCP client model' : `${tile.name} agent`;
  $('aeAgentHint').innerHTML = AGENT_HINT[tile.provider] || '';
  for (const id of ['aeBinGroup', 'aeHomeGroup', 'aeTurnsGroup', 'aeCapsGroup']) $(id).hidden = kind !== 'agent';
  $('aeHomeLabel').textContent = HOME_LABEL[tile.accountEnv] || 'Account folder';
  $('aic-bin').placeholder = tile.defaultBinary || '';
  if (!keepValues) {
    $('aic-model').value = tile.defaultModel || '';
    $('aic-base').value = tile.key === 'deepseek' ? tile.defaultBaseUrl : '';
    if (!editing && !$('aic-name').dataset.touched) $('aic-name').value = tile.name;
    $('aic-bin').value = '';
    $('aic-home').value = '';
    $('aic-turns').value = 6;
    $('aic-timeout').value = kind === 'sampling' ? 120 : 180;
    renderCaps(null);
  }
  $('aic-testBtn').textContent = kind === 'agent' ? 'Check CLI' : kind === 'sampling' ? 'Check clients' : 'Test connection';
  $('aic-testResult').textContent = '';
}

function priceRow(model = '', price = {}) {
  const row = document.createElement('div');
  row.className = 'ae-price';
  row.innerHTML = `
    <input class="p-model" placeholder="model or *" spellcheck="false" value="${esc(model)}" aria-label="Model">
    <input class="p-in" type="number" min="0" step="0.01" placeholder="input $" value="${price.input ?? ''}" aria-label="Input price per million tokens">
    <input class="p-out" type="number" min="0" step="0.01" placeholder="output $" value="${price.output ?? ''}" aria-label="Output price per million tokens">
    <button type="button" class="btn-xs" data-act="rm-price" aria-label="Remove price">×</button>`;
  return row;
}

function fillLimits(limits) {
  const l = limits || {};
  $('lim-enforce').checked = l.enforce !== false;
  $('lim-models').value = (l.allowedModels || []).join(', ');
  for (const [id, key] of LIMIT_FIELDS) $(id).value = l[key] ?? '';
  const box = $('limPrices');
  box.replaceChildren(...Object.entries(l.prices || {}).map(([m, p]) => priceRow(m, p)));
  summarizeLimits();
}

function readLimits() {
  const out = { enforce: $('lim-enforce').checked, allowedModels: $('lim-models').value };
  for (const [id, key] of LIMIT_FIELDS) out[key] = $(id).value === '' ? null : Number($(id).value);
  out.prices = {};
  document.querySelectorAll('#limPrices .ae-price').forEach((row) => {
    const model = row.querySelector('.p-model').value.trim();
    if (!model) return;
    out.prices[model] = { input: row.querySelector('.p-in').value, output: row.querySelector('.p-out').value };
  });
  return out;
}

function summarizeLimits() {
  const l = readLimits();
  const parts = [];
  if (!l.enforce) parts.push('not enforced');
  if (l.dailyTokens) parts.push(`${compact(l.dailyTokens)}/day`);
  if (l.monthlyTokens) parts.push(`${compact(l.monthlyTokens)}/month`);
  if (l.requestsPerMinute) parts.push(`${l.requestsPerMinute} rpm`);
  if (l.dailyCostUsd !== null && l.dailyCostUsd !== undefined) parts.push(`$${l.dailyCostUsd}/day`);
  if (l.maxTokensPerRequest) parts.push(`${compact(l.maxTokensPerRequest)} per request`);
  if (String(l.allowedModels).trim()) parts.push('model allowlist');
  $('aeLimitsSummary').textContent = parts.length ? parts.join(' · ') : 'no limits';
}

async function loadProviderMeta() {
  if (providerMeta.length) return;
  const { data } = await api('/ai/providers');
  providerMeta = data;
  const box = $('aeTiles');
  if (!box) return;
  const list = tiles();
  const firstAgent = list.findIndex((t) => t.kind && t.kind !== 'api');
  box.innerHTML = list.map((t, i) => `
    ${i === firstAgent ? '<div class="ae-tiles-sep">Agents and connected clients</div>' : ''}
    <button type="button" class="ae-tile ${t.kind && t.kind !== 'api' ? 'is-agent' : ''}" role="radio" aria-checked="false" data-key="${esc(t.key)}">
      <span class="ae-mark">${esc(MARKS[t.key] || t.name.slice(0, 2))}</span>
      <span><b>${esc(t.name)}${t.untested ? ' <em>beta</em>' : ''}</b><small>${esc(t.description || '')}</small></span>
    </button>`).join('');
  box.addEventListener('click', (e) => {
    const b = e.target.closest('.ae-tile');
    if (b) selectTile(tiles().find((t) => t.key === b.dataset.key));
  });
  $('aic-name').addEventListener('input', () => { $('aic-name').dataset.touched = '1'; });
  $('aeCancelEdit').addEventListener('click', resetForm);
  $('limAddPrice').addEventListener('click', () => $('limPrices').appendChild(priceRow()));
  $('limPrices').addEventListener('click', (e) => {
    if (e.target.dataset.act === 'rm-price') { e.target.closest('.ae-price').remove(); summarizeLimits(); }
  });
  $('aeLimits').addEventListener('input', summarizeLimits);
  $('aeAgentsRefresh').addEventListener('click', loadAgents);
  $('aeUserSave').addEventListener('click', saveUserLimits);
  resetForm();
}

function resetForm() {
  const form = $('aiConfigForm');
  delete form.dataset.editId;
  form.reset();
  delete $('aic-name').dataset.touched;
  $('aeFormTitle').textContent = 'Add a provider';
  $('aeSave').textContent = 'Save provider';
  $('aeCancelEdit').hidden = true;
  $('aic-default').checked = !configs.some((c) => c.isDefault);
  fillLimits(null);
  $('aeLimits').open = false;
  selectTile(tiles()[0]);
  renderConfigs();
}

function usageOf(id) {
  return usage.configs.find((u) => u.configId === id) || null;
}

function meter(label, used, cap) {
  const pct = cap ? Math.min(100, Math.round((used / cap) * 100)) : 0;
  const tone = !cap ? '' : pct >= 100 ? 'is-full' : pct >= 80 ? 'is-warn' : '';
  return `
    <div class="ae-meter ${tone}">
      <div class="ae-meter-top"><span>${esc(label)}</span><b>${compact(used)}${cap ? ` <i>/ ${compact(cap)}</i>` : ''}</b></div>
      <div class="ae-meter-bar"><span style="width:${cap ? pct : 0}%"></span></div>
    </div>`;
}

function spark(history) {
  if (!history?.length) return '';
  const totals = history.map((d) => d.input + d.output);
  const max = Math.max(1, ...totals);
  const w = 6;
  const gap = 3;
  const h = 34;
  const bars = totals.map((v, i) => {
    const bh = v ? Math.max(2, Math.round((v / max) * h)) : 1;
    return `<rect x="${i * (w + gap)}" y="${h - bh}" width="${w}" height="${bh}" rx="1" class="${v ? '' : 'is-zero'}"><title>${esc(history[i].day)}: ${fmt(v)} tokens, ${history[i].requests} requests</title></rect>`;
  }).join('');
  return `<svg class="ae-spark" viewBox="0 0 ${totals.length * (w + gap) - gap} ${h}" preserveAspectRatio="none" role="img" aria-label="Tokens per day, last ${totals.length} days">${bars}</svg>`;
}

function renderUsage() {
  const box = $('aeUsage');
  if (!box) return;
  if (!usage.configs.length) {
    box.innerHTML = '<div class="ae-empty">Usage appears here after the first answer.</div>';
    return;
  }
  box.innerHTML = usage.configs.map((u) => {
    const l = u.limits || {};
    const t = u.today || {};
    const m = u.month || {};
    const dayTotal = (t.input || 0) + (t.output || 0);
    const monthTotal = (m.input || 0) + (m.output || 0);
    const last = u.last || {};
    const err = last.lastError;
    return `
      <div class="ae-ucard ${u.blocked ? 'is-blocked' : ''}">
        <div class="ae-ucard-head">
          <span class="ae-mark">${esc(MARKS[u.provider] || '?')}</span>
          <div><b>${esc(u.name)}</b><small>${esc(u.model || 'default model')}</small></div>
          ${configs.find((c) => c.id === u.configId)?.enabled === false ? '<span class="ae-chip">off</span>' : u.blocked ? '<span class="ae-chip bad">paused</span>' : t.requests ? '<span class="ae-chip ok">active</span>' : '<span class="ae-chip">idle</span>'}
        </div>
        ${meter('Today', dayTotal, l.dailyTokens)}
        ${meter('This month', monthTotal, l.monthlyTokens)}
        <div class="ae-ustats">
          <span><b>${fmt(t.requests)}</b> requests today</span>
          <span><b>${compact(t.input)}</b> in · <b>${compact(t.output)}</b> out</span>
          ${t.cost ? `<span><b>$${Number(t.cost).toFixed(4)}</b>${l.dailyCostUsd !== null && l.dailyCostUsd !== undefined ? ` of $${l.dailyCostUsd}` : ''}</span>` : ''}
          ${t.estimated ? `<span class="ae-est" title="${t.estimated} of today's answers had no usage numbers; tokens were estimated at 4 characters per token">≈ estimated</span>` : ''}
        </div>
        <div class="ae-spark-wrap">${spark(u.history)}<small>14 days</small></div>
        ${u.blocked ? `<div class="ae-ublock">Skipped in the fallback chain: ${esc(u.blocked)}</div>` : ''}
        ${err ? `<div class="ae-uerr" title="${esc(err)}">Last error ${esc(ago(last.lastErrorAt))}: ${esc(err)}</div>` : ''}
      </div>`;
  }).join('');
}

async function loadUsage() {
  try {
    ({ data: usage } = await api('/ai/usage'));
    const s = usage.settings || {};
    if (document.activeElement !== $('aeUserTokens')) $('aeUserTokens').value = s.userDailyTokens ?? '';
    if (document.activeElement !== $('aeUserRequests')) $('aeUserRequests').value = s.userDailyRequests ?? '';
  } catch (e) {
    usage = { configs: [], settings: {} };
  }
  renderUsage();
  renderConfigs();
}

async function saveUserLimits() {
  const out = $('aeUserResult');
  try {
    await api('/ai/limits/users', {
      method: 'PUT',
      body: JSON.stringify({ userDailyTokens: $('aeUserTokens').value || null, userDailyRequests: $('aeUserRequests').value || null }),
    });
    out.className = 'ae-result ok';
    out.textContent = 'Saved';
  } catch (e) {
    out.className = 'ae-result bad';
    out.textContent = e.message;
  }
  setTimeout(() => { out.textContent = ''; }, 2500);
}

function statusChip(ok, label) {
  return `<span class="ae-chip ${ok === true ? 'ok' : ok === false ? 'bad' : ''}">${esc(label)}</span>`;
}

async function loadAgents() {
  const box = $('aeAgentsList');
  if (!box) return;
  let data;
  try {
    ({ data } = await api('/ai/agents'));
  } catch (e) {
    box.innerHTML = `<div class="ae-empty">${esc(e.message)}</div>`;
    return;
  }
  const clis = data.clis.map((a) => `
    <div class="ae-agent-row" data-id="${esc(a.id)}">
      <span class="ae-mark">${esc(MARKS[a.provider] || '?')}</span>
      <div class="ae-agent-body">
        <b>${esc(a.name)}</b>${a.untested ? '<span class="ae-tag muted">beta</span>' : ''}
        <small>${esc(a.binary)} · ${esc(a.account)}</small>
        <small>${a.identity ? `as <code>${esc(a.identity.email)}</code> · ${esc((a.identity.capabilities || []).filter((c) => c !== 'use_mcp').join(', '))}` : esc(a.identityError || 'identity not created yet')}</small>
        <span class="ae-agent-test" role="status"></span>
      </div>
      <div class="ae-agent-side">
        ${!a.enabled ? statusChip(null, 'off') : a.identityError ? statusChip(false, 'no identity') : a.hasToken ? statusChip(true, 'ready') : statusChip(null, 'pending')}
        <button type="button" class="btn-xs" data-act="test-agent">Test</button>
      </div>
    </div>`).join('');
  const bridges = (data.bridges || []).map((b) => `
    <div class="ae-agent-row">
      <span class="ae-mark">⇄</span>
      <div class="ae-agent-body">
        <b>${esc(b.client)}</b>
        <small>sampling over MCP · as <code>${esc(b.user)}</code></small>
        <small>connected ${esc(ago(b.since))} · ${fmt(b.jobs)} answered</small>
      </div>
      <div class="ae-agent-side">${b.connected ? statusChip(true, b.busy ? 'answering' : 'connected') : statusChip(null, `seen ${ago(b.last_seen)}`)}</div>
    </div>`).join('');
  const note = data.bridgeError
    ? `<p class="ae-hint">Sampling clients: ${esc(data.bridgeError)}</p>`
    : bridges ? '' : '<p class="ae-hint">No MCP client with sampling is connected. Clients that support sampling show up here once they start <code>symbiote mcp</code> with a token.</p>';
  box.innerHTML = (clis || bridges) ? `${clis}${bridges}${note}` : `<div class="ae-empty">No agents yet. Add Claude Code, Codex, Gemini CLI or an MCP client from the tiles.</div>${note}`;
}

$('aeAgentsList')?.addEventListener('click', async (e) => {
  if (e.target.dataset.act !== 'test-agent') return;
  const row = e.target.closest('.ae-agent-row');
  const out = row.querySelector('.ae-agent-test');
  out.className = 'ae-agent-test';
  out.textContent = 'checking…';
  try {
    const { data } = await api(`/ai/configs/${encodeURIComponent(row.dataset.id)}/test`, { method: 'POST', body: '{}' });
    out.className = `ae-agent-test ${data.ok ? 'ok' : 'bad'}`;
    out.textContent = data.ok ? `${data.sample} (${data.latencyMs} ms)` : data.error;
  } catch (err) {
    out.className = 'ae-agent-test bad';
    out.textContent = err.message;
  }
});

function renderConfigs() {
  const box = $('aiConfigsList');
  if (!box) return;
  const editing = $('aiConfigForm')?.dataset.editId;
  box.innerHTML = configs.length ? configs.map((c) => {
    const fromEnv = String(c.id).startsWith('env-');
    const u = usageOf(c.id);
    const kind = c.kind || 'api';
    const access = kind === 'agent'
      ? (c.options?.accountLabel || (c.options?.agent?.configDir ? 'custom account' : 'signed-in account'))
      : kind === 'sampling' ? 'connected MCP client' : (c.options?.accountLabel || (c.hasApiKey ? 'key saved' : 'no key'));
    return `
      <div class="ae-item ${c.enabled === false ? 'is-off' : ''} ${editing === c.id ? 'is-editing' : ''}" data-id="${esc(c.id)}">
        <span class="ae-mark">${esc(MARKS[tileFor(c).key] || '?')}</span>
        <div class="ae-item-body">
          <b>${esc(c.name)}</b>${c.isDefault ? '<span class="ae-tag">default</span>' : ''}${kind !== 'api' ? `<span class="ae-tag alt">${kind}</span>` : ''}${c.enabled === false ? '<span class="ae-tag muted">off</span>' : ''}${fromEnv ? '<span class="ae-tag muted">env</span>' : ''}${u?.blocked ? '<span class="ae-tag warn">limit</span>' : ''}
          <small>${esc(tileFor(c).name)} · ${esc(c.model || 'default model')} · ${esc(access)}</small>
        </div>
        <div class="ae-item-actions">
          ${fromEnv ? '' : '<button type="button" class="btn-xs" data-act="edit">Edit</button><button type="button" class="btn-xs btn-danger" data-act="delete">Delete</button>'}
        </div>
      </div>`;
  }).join('') : '<div class="ae-empty">No providers yet. Pick one on the left, or set OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY or GROK_API_KEY.</div>';
}

async function loadAiConfigs() {
  try {
    ({ data: configs } = await api('/ai/configs'));
    renderConfigs();
  } catch (e) {
    $('aiConfigsList').innerHTML = `<div class="ae-empty" style="color:var(--red)">${esc(e.message)}</div>`;
  }
}

function editConfig(id) {
  const c = configs.find((x) => x.id === id);
  if (!c) return;
  const form = $('aiConfigForm');
  form.dataset.editId = id;
  $('aeFormTitle').textContent = `Edit ${c.name}`;
  $('aeSave').textContent = 'Save changes';
  $('aeCancelEdit').hidden = false;
  selectTile(tileFor(c), { keepValues: true });
  $('aic-name').value = c.name;
  $('aic-model').value = c.model || '';
  $('aic-base').value = c.baseUrl || '';
  $('aic-key').value = '';
  $('aic-account').value = c.options?.accountLabel || '';
  const agent = c.options?.agent || {};
  $('aic-bin').value = agent.binary && agent.binary !== tileFor(c).defaultBinary ? agent.binary : '';
  $('aic-home').value = agent.configDir || '';
  $('aic-turns').value = agent.maxTurns || 6;
  $('aic-timeout').value = agent.timeoutSec || 180;
  renderCaps(agent.capabilities);
  fillLimits(c.options?.limits);
  $('aeLimits').open = $('aeLimitsSummary').textContent !== 'no limits';
  $('aic-default').checked = !!c.isDefault;
  $('aic-enabled').checked = c.enabled !== false;
  renderConfigs();
  $('aic-name').focus();
}

$('aiConfigsList')?.addEventListener('click', async (e) => {
  const act = e.target.dataset.act;
  const id = e.target.closest('.ae-item')?.dataset.id;
  if (!act || !id) return;
  if (act === 'edit') return editConfig(id);
  const c = configs.find((x) => x.id === id);
  if (!confirm(`Delete ${c ? c.name : 'this provider'}? Its saved key, usage history and agent identity are removed too.`)) return;
  try {
    await api(`/ai/configs/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if ($('aiConfigForm').dataset.editId === id) resetForm();
    await refreshAll();
  } catch (err) { alert(err.message); }
});

function formBody() {
  const kind = choice?.kind || 'api';
  const options = { accountLabel: $('aic-account').value.trim(), limits: readLimits() };
  if (kind !== 'api') {
    options.agent = {
      binary: $('aic-bin').value.trim(),
      configDir: $('aic-home').value.trim(),
      maxTurns: Number($('aic-turns').value) || 6,
      timeoutSec: Number($('aic-timeout').value) || 180,
      capabilities: [...document.querySelectorAll('#aeCaps input:checked')].map((i) => i.value),
    };
  }
  return {
    name: $('aic-name').value.trim() || choice?.name,
    provider: $('aic-provider').value,
    apiKey: $('aic-key').value.trim(),
    baseUrl: $('aic-base').value.trim(),
    model: $('aic-model').value.trim(),
    options,
  };
}

$('aiConfigForm')?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const form = e.target;
  const editId = form.dataset.editId;
  const body = { ...formBody(), isDefault: $('aic-default').checked, enabled: $('aic-enabled').checked };
  if (editId) body.id = editId;
  const meta = metaFor(body.provider);
  if (!editId && !body.apiKey && !meta.keyOptional && body.provider !== 'custom') {
    showResult(false, 'Paste an API key first.');
    return;
  }
  const btn = $('aeSave');
  btn.disabled = true;
  try {
    let saved;
    if (editId) ({ data: saved } = await api(`/ai/configs/${encodeURIComponent(editId)}`, { method: 'PUT', body: JSON.stringify(body) }));
    else ({ data: saved } = await api('/ai/configs', { method: 'POST', body: JSON.stringify(body) }));
    await refreshAll();
    resetForm();
    const idErr = saved?.options?.agent?.identityError;
    showResult(!idErr, idErr ? `Saved ${body.name}, but: ${idErr}` : `Saved ${body.name}.`);
  } catch (err) {
    showResult(false, err.message);
  } finally {
    btn.disabled = false;
  }
});

function showResult(ok, text) {
  const box = $('aic-testResult');
  box.className = `ae-result ${ok ? 'ok' : 'bad'}`;
  box.textContent = text;
}

$('aic-testBtn')?.addEventListener('click', async () => {
  const box = $('aic-testResult');
  box.className = 'ae-result';
  box.textContent = 'Testing…';
  try {
    const editId = $('aiConfigForm').dataset.editId;
    const { data } = await api(`/ai/configs/${editId ? encodeURIComponent(editId) : 'new'}/test`, { method: 'POST', body: JSON.stringify(formBody()) });
    if (data.ok) showResult(true, data.probe === 'version' ? `Found ${data.sample} in ${data.latencyMs} ms (no model call made)` : `Connected in ${data.latencyMs} ms${data.sample ? `: "${String(data.sample).slice(0, 60)}"` : ''}`);
    else showResult(false, data.error || 'The provider did not answer.');
  } catch (e) {
    showResult(false, e.message);
  }
});

$('aic-liveLogs')?.addEventListener('change', async (e) => {
  await api('/ai/settings', { method: 'PATCH', body: JSON.stringify({ liveLogAnalysis: e.target.checked }) }).catch(() => {});
});

$('aic-slowMs')?.addEventListener('change', async (e) => {
  await api('/ai/settings', { method: 'PATCH', body: JSON.stringify({ analyzeSlowMs: parseInt(e.target.value, 10) }) }).catch(() => {});
});

$('aic-playBtn')?.addEventListener('click', async () => {
  const prompt = $('aic-playground').value.trim();
  const out = $('aic-playOut');
  if (!prompt) return;
  out.hidden = false;
  out.textContent = 'Thinking…';
  try {
    const { data } = await api('/ai/complete', { method: 'POST', body: JSON.stringify({ prompt }) });
    const u = data.usage || {};
    out.textContent = `[${data.configName || data.provider} · ${data.model} · ${fmt((u.input || 0) + (u.output || 0))} tokens${u.estimated ? ' est.' : ''}]\n\n${data.text}`;
    loadUsage();
  } catch (e) {
    out.textContent = `Error: ${e.message}`;
  }
});

async function refreshAll() {
  await loadAiConfigs();
  await Promise.all([loadUsage(), loadAgents()]);
  updateAiStatusBadge();
  window.SymbioteAssistant?.refreshProvider?.();
}

async function loadAiSettings() {
  try {
    const { data } = await api('/ai/settings');
    const live = $('aic-liveLogs');
    if (live) live.checked = data.liveLogAnalysis !== false;
    const slow = $('aic-slowMs');
    if (slow && data.analyzeSlowMs) slow.value = data.analyzeSlowMs;
  } catch (_) {}
}

function renderLogRow(log) {
  const risk = log.aiAnalysis?.riskLevel || (log.aiStatus === 'queued' ? '…' : '—');
  const riskCls = log.aiAnalysis?.riskLevel || '';
  return `
    <div class="pb-table-row cols-logs-ai" data-log-id="${log.id}" style="cursor:pointer">
      <span class="mono">${esc(log.method)}</span>
      <span class="mono" style="overflow:hidden;text-overflow:ellipsis">${esc(log.path)}</span>
      <span class="mono" style="color:${log.statusCode>=400?'var(--red)':'var(--green)'}">${log.statusCode}</span>
      <span class="ai-log-risk ${esc(riskCls)}">${esc(risk)}</span>
      <span class="mono" style="font-size:10px">${new Date(log.timestamp).toLocaleTimeString()}</span>
    </div>
  `;
}

function showLogAiPanel(log) {
  const box = document.getElementById('logAiContent');
  if (!box) return;
  selectedLogId = log.id;

  if (!log.aiAnalysis) {
    const note = log.aiStatus === 'queued'
      ? '<i class="fas fa-spinner fa-spin"></i> Queued for live AI analysis.'
      : 'No AI analysis yet.';
    box.innerHTML = `
      <p style="font-size:12px;color:var(--text-dim)">${note}</p>
      <button class="btn-sm btn-accent" style="margin-top:10px" data-log-act="analyze" data-id="${esc(log.id)}">
        <i class="fas fa-robot"></i> Analyze now
      </button>
      <button class="btn-sm" style="margin-top:6px" data-log-act="stream" data-id="${esc(log.id)}">
        <i class="fas fa-stream"></i> Stream live
      </button>`;
    return;
  }

  const a = log.aiAnalysis;
  box.innerHTML = `
    <div class="ai-insight-box">
      <span class="badge">${esc(a.provider || 'ai')}</span>
      <span class="ai-log-risk ${esc(a.riskLevel)}">${esc(a.riskLevel)} risk</span>
      <p style="margin-top:10px">${esc(a.summary || a.explanation || '')}</p>
      ${(a.threatTypes || []).length ? `<p><strong>Threats:</strong> ${esc(a.threatTypes.join(', '))}</p>` : ''}
      ${(a.mitreTechniques || []).length ? `<p class="mono" style="font-size:11px">MITRE: ${esc(a.mitreTechniques.join(', '))}</p>` : ''}
      ${(a.recommendedActions || []).length ? `<ul>${a.recommendedActions.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    </div>`;
}

window.analyzeLogNow = async (id) => {
  const box = document.getElementById('logAiContent');
  box.innerHTML = '<p><i class="fas fa-spinner fa-spin"></i> Analyzing...</p>';
  try {
    const { data } = await api(`/logger/logs/${id}/analyze`, { method: 'POST', body: '{}' });
    const log = { id, aiAnalysis: data, aiStatus: 'complete' };
    showLogAiPanel(log);
    if (window.loadLogsEnhanced) window.loadLogsEnhanced();
  } catch (e) {
    box.innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`;
  }
};

window.streamLogAi = async (id) => {
  const box = document.getElementById('logAiContent');
  box.textContent = '';
  box.textContent = 'Starting stream...\n';
  try {
    const res = await fetch(`${API}/logger/logs/${id}/analyze?stream=true`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    });
    if (!res.ok || !res.body) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || res.statusText);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let started = false;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        try {
          const d = JSON.parse(line.slice(6));
          if (d.chunk) {
            if (!started) { box.textContent = ''; started = true; }
            box.textContent += d.chunk;
          } else if (d.type === 'error') {
            box.textContent = `Error: ${d.error}. Use "Analyze now" instead.`;
          }
        } catch (_) {}
      }
    }
  } catch (e) {
    box.textContent = `Error: ${e.message}. Use "Analyze now" instead.`;
  }
};

window.loadLogsEnhanced = async function() {
  const el = document.getElementById('logsTable');
  if (!el) return;
  const method = document.getElementById('logMethodFilter')?.value;
  const aiOnly = document.getElementById('logAiFilter')?.value === 'aiOnly';
  const params = new URLSearchParams({ limit: 80 });
  if (method) params.set('method', method);
  if (aiOnly) params.set('aiOnly', 'true');

  try {
    const { data } = await api(`/logger/logs?${params}`);
    if (!data.length) {
      el.innerHTML = '<div class="empty-state"><p>No logs yet — make requests to the app</p></div>';
      return;
    }
    el.innerHTML = data.map(renderLogRow).join('');
    el.querySelectorAll('[data-log-id]').forEach((row) => {
      row.addEventListener('click', () => {
        const log = data.find((l) => l.id === row.dataset.logId);
        if (log) showLogAiPanel(log);
      });
    });
  } catch (e) {
    el.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
};

function startLogsLiveSSE() {
  if (logsLiveSSE) logsLiveSSE.close();
  logsLiveSSE = new EventSource(`${API}/logger/logs/live`);

  logsLiveSSE.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data);
      if (msg.type === 'log' || msg.type === 'ai') {
        if (document.getElementById('page-logs')?.classList.contains('active') && !logsRefreshQueued) {
          logsRefreshQueued = true;
          setTimeout(() => { logsRefreshQueued = false; window.loadLogsEnhanced?.(); }, 800);
        }
        if (msg.type === 'ai' && msg.log?.id === selectedLogId) {
          showLogAiPanel(msg.log);
        }
      }
    } catch (_) {}
  };

  logsLiveSSE.onopen = () => {
    const badge = document.getElementById('liveAiBadge');
    if (badge) badge.innerHTML = '<i class="fas fa-circle" style="color:var(--green)"></i> Live AI';
  };

  logsLiveSSE.onerror = () => {
    const badge = document.getElementById('liveAiBadge');
    if (badge) badge.innerHTML = '<i class="fas fa-circle" style="color:var(--orange)"></i> Reconnecting';
  };
}

document.getElementById('logAiContent')?.addEventListener('click', (event) => {
  const btn = event.target.closest('[data-log-act]');
  if (!btn) return;
  if (btn.dataset.logAct === 'stream') window.streamLogAi(btn.dataset.id);
  else window.analyzeLogNow(btn.dataset.id);
});

document.getElementById('analyzeBatchBtn')?.addEventListener('click', async () => {
  const btn = document.getElementById('analyzeBatchBtn');
  btn.disabled = true;
  try {
    await api('/logger/logs/analyze-batch', { method: 'POST', body: JSON.stringify({ limit: 15 }) });
    window.loadLogsEnhanced?.();
  } catch (e) { alert(e.message); }
  btn.disabled = false;
});

async function updateAiStatusBadge() {
  try {
    const { data } = await api('/ai/status');
    const dot = document.getElementById('aeDot');
    if (dot) {
      const def = configs.find((c) => c.isDefault) || configs.find((c) => c.enabled !== false);
      dot.className = `ae-dot ${data.configured ? 'on' : 'off'}`;
      document.getElementById('aeStatusTitle').textContent = data.configured
        ? `AI analysis active${def ? ` · ${def.name}` : ''}`
        : 'No AI provider connected';
      document.getElementById('aeStatusSub').textContent = data.configured
        ? 'Alerts, investigations and request logs are analyzed by the default provider, with the others as fallback.'
        : 'Symbiote is using rule-based analysis only. Add a provider below to turn on AI investigations.';
    }
    const el = document.getElementById('aiStatus');
    if (el) {
      el.textContent = data.configured
        ? `${data.defaultProvider?.provider || 'AI'} ready`
        : 'Rules only';
      el.style.color = data.configured ? 'var(--accent)' : 'var(--text-dim)';
    }
    const sidebarDot = document.getElementById('sidebarDot');
    if (sidebarDot && data.configured) sidebarDot.classList.add('green');
  } catch (_) {}
}

async function loadAiSettingsPage() {
  await loadProviderMeta();
  await loadAiConfigs();
  if (!$('aiConfigForm').dataset.editId) $('aic-default').checked = !configs.some((c) => c.isDefault);
  await loadAiSettings();
  await Promise.all([loadUsage(), loadAgents()]);
  updateAiStatusBadge();
}

function patchNavigateAi() {
  const orig = window.navigate;
  if (!orig || orig._aiPatched) return;
  window.navigate = function(page) {
    orig(page);
    if (page === 'ai-settings') loadAiSettingsPage();
    if (page === 'logs') {
      window.loadLogsEnhanced?.();
      startLogsLiveSSE();
    }
  };
  window.navigate._aiPatched = true;
}

window.loadLogs = window.loadLogsEnhanced;

document.addEventListener('DOMContentLoaded', () => {
  setTimeout(() => {
    patchNavigateAi();
    updateAiStatusBadge();
    startLogsLiveSSE();
  }, 700);
});

window.AI = { loadAiSettingsPage, loadLogsEnhanced, updateAiStatusBadge, loadUsage, loadAgents };
})();
