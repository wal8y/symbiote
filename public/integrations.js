(() => {
'use strict';

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const state = { catalog: [], dests: [], schema: null, settings: null, tab: 'list', adding: null, open: {}, timer: null };

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function call(path, opts = {}) {
  const res = await fetch(`/api/integrations${path}`, {
    credentials: 'include',
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
  });
  let data = {};
  try { data = await res.json(); } catch { data = {}; }
  if (!res.ok || data.success === false) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data.data;
}

function toast(message, kind) {
  if (window.GT?.toast) window.GT.toast(message, kind);
}

function ago(stamp) {
  if (!stamp) return 'never';
  const secs = Math.max(0, (Date.now() - new Date(stamp).getTime()) / 1000);
  if (secs < 60) return `${Math.round(secs)}s ago`;
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`;
  return `${Math.round(secs / 86400)}d ago`;
}

function spec(kind) {
  return state.catalog.find((k) => k.kind === kind) || { kind, name: kind, code: '?', fields: [], mode: 'event', group: '' };
}

function health(dest) {
  const h = dest.health || {};
  if (!dest.enabled) return ['off', 'Disabled'];
  if (h.breaker === 'open') return ['bad', `Circuit open${h.retryInSeconds != null ? ` · retry ${h.retryInSeconds}s` : ''}`];
  if (h.breaker === 'halfOpen') return ['warn', 'Recovering'];
  if (dest.lastStatus === 'failed') return ['warn', 'Last delivery failed'];
  if (dest.lastStatus === 'ok') return ['ok', 'Healthy'];
  return ['idle', 'Waiting for events'];
}

function routingSummary(dest) {
  const r = dest.routing || {};
  const parts = [];
  if (r.minSeverity && r.minSeverity !== 'info') parts.push(`≥ ${r.minSeverity}`);
  if (r.includeRules?.length) parts.push(`rules ${r.includeRules.join(', ')}`);
  if (r.excludeRules?.length) parts.push(`not ${r.excludeRules.join(', ')}`);
  if (r.includeCategories?.length) parts.push(`only ${r.includeCategories.join(', ')}`);
  if (r.excludeCategories?.length) parts.push(`skip ${r.excludeCategories.join(', ')}`);
  const mode = spec(dest.kind).mode;
  if (mode === 'siem') parts.push(`batch ${r.batchSize} / ${r.flushSeconds}s`);
  if (r.digestSeconds) parts.push(`digest ${r.digestSeconds}s`);
  if (r.ratePerMinute) parts.push(`${r.ratePerMinute}/min`);
  if (r.quietHours?.enabled) parts.push(`quiet ${r.quietHours.start}–${r.quietHours.end}`);
  if (r.sendResolved === false) parts.push('no resolves');
  return parts.join(' · ') || 'Everything in the selected streams';
}

function render() {
  const root = document.getElementById('notifyHub');
  if (!root) return;
  const active = state.dests.filter((d) => d.enabled && spec(d.kind).mode !== 'enrich');
  const delivered = active.reduce((n, d) => n + (d.delivered || 0), 0);
  const dead = state.dests.reduce((n, d) => n + (d.deadLetters || 0), 0);
  const open = active.filter((d) => d.health?.breaker === 'open').length;
  root.innerHTML = `
    <div class="ops-kpis nh-kpis">
      <div><span class="ops-k">Active destinations</span><strong>${active.length}</strong></div>
      <div><span class="ops-k">Events delivered</span><strong>${delivered.toLocaleString()}</strong></div>
      <div><span class="ops-k">Dead letters</span><strong class="${dead ? 'nh-warn-text' : ''}">${dead.toLocaleString()}</strong></div>
      <div><span class="ops-k">Circuits open</span><strong class="${open ? 'nh-bad-text' : ''}">${open}</strong></div>
    </div>
    <nav class="nh-tabs" role="tablist">
      ${[['list', 'Destinations'], ['add', 'Add destination'], ['schema', 'Formats & fields'], ['enrich', 'Enrichment']].map(([id, label]) => `
        <button type="button" role="tab" class="nh-tab ${state.tab === id ? 'is-on' : ''}" data-tab="${id}" aria-selected="${state.tab === id}">${label}</button>`).join('')}
    </nav>
    <div class="nh-body">${panel()}</div>`;
}

function panel() {
  if (state.tab === 'add') return addPanel();
  if (state.tab === 'schema') return schemaPanel();
  if (state.tab === 'enrich') return enrichPanel();
  return listPanel();
}

function listPanel() {
  const items = state.dests.filter((d) => spec(d.kind).mode !== 'enrich');
  if (!items.length) {
    return `<div class="nh-empty">
      <strong>No destinations yet</strong>
      <p>Send alerts to Slack, Teams, PagerDuty or email, and stream alerts, incidents, audit and request events into Splunk, Elastic, Sentinel or any syslog SIEM.</p>
      <button type="button" class="btn-sm btn-primary" data-tab="add">Add destination</button>
    </div>`;
  }
  return items.map(card).join('');
}

function card(dest) {
  const s = spec(dest.kind);
  const [tone, label] = health(dest);
  const h = dest.health || {};
  const drawer = state.open[dest.id];
  return `
    <article class="nh-card ${dest.enabled ? '' : 'is-off'}" data-id="${esc(dest.id)}">
      <header class="nh-card-head">
        <span class="nh-code">${esc(s.code)}</span>
        <div class="nh-title">
          <strong>${esc(dest.name)}</strong>
          <span>${esc(s.name)} · ${esc(dest.url || dest.config?.host || '')}</span>
        </div>
        <span class="nh-pill nh-${tone}">${esc(label)}</span>
      </header>
      <div class="nh-streams">
        ${(dest.streams || []).map((st) => `<span class="nh-chip">${esc(st)}</span>`).join('')}
        <span class="nh-route">${esc(routingSummary(dest))}</span>
      </div>
      <dl class="nh-stats">
        <div><dt>Delivered</dt><dd>${(dest.delivered || 0).toLocaleString()}</dd></div>
        <div><dt>Dead letters</dt><dd class="${dest.deadLetters ? 'nh-warn-text' : ''}">${(dest.deadLetters || 0).toLocaleString()}</dd></div>
        <div><dt>Queue</dt><dd>${h.queued || 0}${h.digestPending ? ` + ${h.digestPending} in digest` : ''}</dd></div>
        <div><dt>Last delivery</dt><dd>${esc(ago(dest.lastDeliveryAt))}</dd></div>
      </dl>
      ${dest.lastError && dest.lastStatus === 'failed' ? `<p class="nh-error" title="${esc(dest.lastError)}">${esc(dest.lastError.slice(0, 220))}</p>` : ''}
      <footer class="nh-actions">
        <button type="button" class="btn-sm" data-act="test" data-id="${esc(dest.id)}">Send test</button>
        <button type="button" class="btn-sm ${drawer === 'edit' ? 'is-on' : ''}" data-act="edit" data-id="${esc(dest.id)}">Edit routing</button>
        <button type="button" class="btn-sm ${drawer === 'log' ? 'is-on' : ''}" data-act="log" data-id="${esc(dest.id)}">Delivery log</button>
        <button type="button" class="btn-sm" data-act="toggle" data-id="${esc(dest.id)}">${dest.enabled ? 'Pause' : 'Resume'}</button>
        ${h.breaker && h.breaker !== 'closed' ? `<button type="button" class="btn-sm" data-act="reset" data-id="${esc(dest.id)}">Retry now</button>` : ''}
        ${dest.signed ? `<button type="button" class="btn-sm" data-act="secret" data-id="${esc(dest.id)}">Signing secret</button>` : ''}
        <button type="button" class="btn-sm nh-danger" data-act="remove" data-id="${esc(dest.id)}">Remove</button>
        <span class="nh-result" data-result="${esc(dest.id)}"></span>
      </footer>
      ${drawer === 'edit' ? `<div class="nh-drawer">${form(s, dest)}</div>` : ''}
      ${drawer === 'log' ? `<div class="nh-drawer" data-log="${esc(dest.id)}"><p class="ops-empty">Loading…</p></div>` : ''}
    </article>`;
}

function addPanel() {
  const groups = new Map();
  state.catalog.filter((k) => k.mode !== 'enrich').forEach((k) => {
    if (!groups.has(k.group)) groups.set(k.group, []);
    groups.get(k.group).push(k);
  });
  const picker = [...groups.entries()].map(([group, kinds]) => `
    <section class="nh-pick-group">
      <h3>${esc(group)}</h3>
      <div class="nh-pick-grid">
        ${kinds.map((k) => `
          <button type="button" class="nh-pick ${state.adding === k.kind ? 'is-on' : ''}" data-pick="${esc(k.kind)}">
            <span class="nh-code">${esc(k.code)}</span>
            <strong>${esc(k.name)}</strong>
            <small>${esc(k.hint)}</small>
          </button>`).join('')}
      </div>
    </section>`).join('');
  const chosen = state.adding ? spec(state.adding) : null;
  return `${picker}${chosen ? `<div class="nh-new" id="nhNewForm"><h3>New ${esc(chosen.name)} destination</h3>${form(chosen, null)}</div>` : ''}`;
}

function input(key, label, value, opts = {}) {
  const type = opts.type || 'text';
  const attrs = `data-k="${esc(key)}" ${opts.placeholder ? `placeholder="${esc(opts.placeholder)}"` : ''} ${opts.required ? 'required' : ''} autocomplete="${type === 'password' ? 'new-password' : 'off'}"`;
  if (opts.options) {
    return `<label class="nh-field">${esc(label)}<select ${attrs}>${opts.options.map((o) => `<option value="${esc(o)}" ${String(value) === String(o) ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
  }
  return `<label class="nh-field ${opts.wide ? 'is-wide' : ''}">${esc(label)}<input type="${type}" ${attrs} value="${esc(value ?? '')}"></label>`;
}

function toggle(key, label, checked, hint) {
  return `<label class="nh-toggle"><input type="checkbox" data-k="${esc(key)}" ${checked ? 'checked' : ''}><span>${esc(label)}</span>${hint ? `<small>${esc(hint)}</small>` : ''}</label>`;
}

function form(s, dest) {
  const cfg = dest?.config || {};
  const r = dest?.routing || { minSeverity: 'info', sendResolved: true, requestsFlaggedOnly: true, batchSize: 100, flushSeconds: 5, digestSeconds: 0, ratePerMinute: 0, quietHours: {} };
  const q = r.quietHours || {};
  const streams = dest?.streams || s.defaultStreams || ['alerts'];
  const streamDefs = state.schema?.streams || [];
  const fields = (s.fields || []).map((f) => input(`config.${f.key}`, f.label, cfg[f.key] ?? f.default ?? '', {
    placeholder: f.placeholder, options: f.type === 'select' ? f.options : null, type: f.type === 'number' ? 'number' : 'text', required: f.required,
  })).join('');
  const urlField = s.urlLabel ? input('url', s.urlLabel, dest ? (dest.urlSealed ? '' : dest.url) : '', {
    placeholder: dest?.urlSealed ? `${dest.url} (stored sealed, leave blank to keep)` : (s.defaultUrl || 'https://'), wide: true, required: s.urlRequired && !dest,
  }) : '';
  const secretField = s.secretLabel ? input('secret', s.secretLabel, '', {
    type: 'password', placeholder: dest?.hasSecret ? 'Saved, leave blank to keep' : (s.secretRequired ? 'Required' : 'Optional'), required: s.secretRequired && !dest,
  }) : '';
  const chatLike = s.mode === 'chat' || s.mode === 'email';
  const delivery = s.mode === 'siem' ? `
      ${input('routing.batchSize', 'Batch size', r.batchSize, { type: 'number' })}
      ${input('routing.flushSeconds', 'Flush every (s)', r.flushSeconds, { type: 'number' })}` : `
      ${chatLike ? input('routing.digestSeconds', 'Digest window (s, 0 = instant)', r.digestSeconds, { type: 'number' }) : ''}
      ${input('routing.ratePerMinute', chatLike ? 'Max messages / min (excess goes to digest)' : 'Max events / min (0 = no limit)', r.ratePerMinute, { type: 'number' })}`;
  const quiet = chatLike ? `
    <fieldset class="nh-set">
      <legend>Quiet hours</legend>
      ${toggle('routing.quietHours.enabled', 'Hold non-urgent messages and send them as one digest when quiet hours end', q.enabled)}
      ${input('routing.quietHours.start', 'From', q.start || '22:00', { placeholder: '22:00' })}
      ${input('routing.quietHours.end', 'Until', q.end || '07:00', { placeholder: '07:00' })}
      ${input('routing.quietHours.utcOffsetMinutes', 'UTC offset (min)', q.utcOffsetMinutes ?? -new Date().getTimezoneOffset(), { type: 'number' })}
      ${input('routing.quietHours.bypassSeverity', 'Always send at or above', q.bypassSeverity || 'critical', { options: SEVERITIES })}
    </fieldset>` : '';
  return `
    <form class="nh-form" data-kind="${esc(s.kind)}" ${dest ? `data-edit="${esc(dest.id)}"` : ''} novalidate>
      <fieldset class="nh-set">
        <legend>Connection</legend>
        ${input('name', 'Name', dest?.name || s.name)}
        ${urlField}
        ${fields}
        ${secretField}
        ${toggle('allowPrivate', 'Allow private network', dest?.allowPrivate, 'Needed for on-prem SIEMs and internal relays (10.x, 192.168.x, localhost).')}
      </fieldset>
      <fieldset class="nh-set">
        <legend>Streams</legend>
        <div class="nh-stream-pick">
          ${streamDefs.map((st) => `
            <label class="nh-stream ${s.mode === 'ticket' && !['alerts', 'host'].includes(st.id) ? 'is-disabled' : ''}">
              <input type="checkbox" data-stream="${esc(st.id)}" ${streams.includes(st.id) ? 'checked' : ''} ${s.mode === 'ticket' && !['alerts', 'host'].includes(st.id) ? 'disabled' : ''}>
              <span><strong>${esc(st.label)}</strong><small>${esc(st.hint)}</small></span>
            </label>`).join('')}
        </div>
      </fieldset>
      <fieldset class="nh-set">
        <legend>Filters</legend>
        ${input('routing.minSeverity', 'Minimum severity', r.minSeverity || 'info', { options: SEVERITIES })}
        ${input('routing.includeRules', 'Only these rules (comma, * suffix)', (r.includeRules || []).join(', '), { placeholder: 'sqli, host.*' })}
        ${input('routing.excludeRules', 'Never these rules', (r.excludeRules || []).join(', '), { placeholder: 'scanner*' })}
        ${input('routing.includeCategories', 'Only categories', (r.includeCategories || []).join(', '), { placeholder: 'waf, auth, host' })}
        ${input('routing.excludeCategories', 'Skip categories', (r.excludeCategories || []).join(', '))}
        <div class="nh-toggles">
          ${toggle('routing.sendResolved', s.resolves ? 'Resolve upstream when the alert is resolved' : 'Send resolved alerts', r.sendResolved !== false)}
          ${toggle('routing.sendUpdates', 'Send alert and incident updates', r.sendUpdates)}
          ${toggle('routing.requestsFlaggedOnly', 'Requests: only flagged or blocked', r.requestsFlaggedOnly !== false)}
        </div>
      </fieldset>
      <fieldset class="nh-set">
        <legend>Delivery</legend>
        ${delivery}
        <p class="nh-note">Retries at 2 s, 8 s and 30 s. After 5 straight failures the circuit opens and backs off (30 s doubling to 10 min) while up to 1000 events wait in the queue; anything beyond that is counted as a dead letter.</p>
      </fieldset>
      ${quiet}
      <div class="nh-form-actions">
        <button type="submit" class="btn-sm btn-primary">${dest ? 'Save changes' : 'Save and send test'}</button>
        <button type="button" class="btn-sm" data-act="cancel">Cancel</button>
        <span class="nh-result" data-form-result></span>
      </div>
    </form>`;
}

function readForm(formEl) {
  const body = { config: {}, routing: { quietHours: {} } };
  formEl.querySelectorAll('[data-k]').forEach((el) => {
    const path = el.dataset.k.split('.');
    let value = el.type === 'checkbox' ? el.checked : el.value.trim();
    if (el.type === 'number' && value !== '') value = Number(value);
    if (/Rules|Categories/.test(path[path.length - 1])) value = String(value).split(',').map((v) => v.trim()).filter(Boolean);
    let cursor = body;
    path.slice(0, -1).forEach((p) => { cursor[p] = cursor[p] || {}; cursor = cursor[p]; });
    cursor[path[path.length - 1]] = value;
  });
  body.streams = [...formEl.querySelectorAll('[data-stream]')].filter((el) => el.checked).map((el) => el.dataset.stream);
  if (!body.url) delete body.url;
  if (!body.secret) delete body.secret;
  return body;
}

function schemaPanel() {
  const sc = state.schema;
  if (!sc) return '<p class="ops-empty">Loading…</p>';
  const rows = sc.fields.map((f) => `<tr><td class="mono">${esc(f.field)}</td><td class="mono">${esc(f.cef)}</td><td class="mono">${esc(f.leef)}</td><td class="mono">${esc(f.gelf)}</td><td class="mono">${esc(f.sentinel)}</td><td>${esc(f.note)}</td></tr>`).join('');
  return `
    <section class="nh-set nh-settings">
      <legend>Links in messages</legend>
      <p class="nh-note">Chat cards, emails and PagerDuty incidents link back to this console. Set the address your team opens it on.</p>
      <form class="nh-base" id="nhBase">
        <label class="nh-field is-wide">Dashboard URL<input data-base value="${esc(state.settings?.baseUrl || '')}" placeholder="https://soc.example.com"></label>
        <button type="submit" class="btn-sm">Save</button>
      </form>
    </section>
    <p class="nh-note">Every event is mapped to one schema: ECS ${esc(sc.ecsVersion)} JSON for Splunk, Elastic, JSON lines and webhooks; CEF and LEEF for syslog; GELF for Graylog; flat columns for Sentinel. Paths drop the query string and mask credentials.</p>
    <div class="nh-table-wrap">
      <table class="nh-table">
        <thead><tr><th>ECS field</th><th>CEF</th><th>LEEF</th><th>GELF</th><th>Sentinel</th><th>Meaning</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <div class="nh-examples">
      ${[['CEF', sc.examples.cef], ['LEEF 2.0', sc.examples.leef], ['RFC 5424 syslog (CEF body)', sc.examples.syslog], ['ECS JSON', JSON.stringify(sc.examples.ecs, null, 2)]].map(([t, body]) => `
        <figure><figcaption>${esc(t)}</figcaption><pre>${esc(body)}</pre></figure>`).join('')}
    </div>`;
}

function enrichPanel() {
  const kinds = state.catalog.filter((k) => k.mode === 'enrich');
  return `<p class="nh-note">Enrichment keys are used on demand from IP lookups, never on every alert. Keys are sealed on the server.</p>` + kinds.map((k) => {
    const saved = state.dests.filter((d) => d.kind === k.kind);
    return `
      <article class="nh-card" data-kind="${esc(k.kind)}">
        <header class="nh-card-head">
          <span class="nh-code">${esc(k.code)}</span>
          <div class="nh-title"><strong>${esc(k.name)}</strong><span>${esc(k.hint)}</span></div>
          <span class="nh-pill ${saved.length ? 'nh-ok' : 'nh-off'}">${saved.length ? 'Key saved' : 'No key'}</span>
        </header>
        <form class="nh-enrich" data-enrich="${esc(k.kind)}">
          ${saved.length ? '' : input('secret', k.secretLabel || 'API key', '', { type: 'password' })}
          ${saved.length ? '' : '<button type="button" class="btn-sm" data-act="enrich-save">Save key</button>'}
          ${input('ip', 'IP to check', '', { placeholder: '203.0.113.10' })}
          <button type="button" class="btn-sm" data-act="lookup">Check</button>
          ${saved.map((d) => `<button type="button" class="btn-sm nh-danger" data-act="remove" data-id="${esc(d.id)}">Remove key</button>`).join('')}
          <span class="nh-result" data-lookup></span>
        </form>
      </article>`;
  }).join('');
}

async function loadLog(id) {
  const box = document.querySelector(`[data-log="${CSS.escape(id)}"]`);
  if (!box) return;
  try {
    const rows = await call(`/webhooks/${encodeURIComponent(id)}/deliveries?limit=50`);
    box.innerHTML = rows.length ? `
      <table class="nh-table nh-log">
        <thead><tr><th>When</th><th>Event</th><th>Result</th><th>HTTP</th><th>Attempts</th><th>Error</th></tr></thead>
        <tbody>${rows.map((r) => `<tr>
          <td title="${esc(r.createdAt)}">${esc(ago(r.createdAt))}</td>
          <td class="mono">${esc(r.event)}</td>
          <td><span class="nh-pill ${r.ok ? 'nh-ok' : 'nh-bad'}">${r.ok ? 'delivered' : 'failed'}</span></td>
          <td class="mono">${esc(r.httpStatus ?? '—')}</td>
          <td>${esc(r.attempts)}</td>
          <td class="nh-log-err">${esc(r.error || '')}</td></tr>`).join('')}</tbody>
      </table>` : '<p class="ops-empty">Nothing delivered yet.</p>';
  } catch (e) {
    box.innerHTML = `<p class="ops-empty">${esc(e.message)}</p>`;
  }
}

async function refresh(full) {
  try {
    if (full || !state.catalog.length) {
      const [catalog, schema, settings] = await Promise.all([call('/catalog'), call('/schema'), call('/settings')]);
      state.catalog = catalog;
      state.schema = schema;
      state.settings = settings;
    }
    state.dests = await call('/webhooks');
  } catch (e) {
    const root = document.getElementById('notifyHub');
    if (root) root.innerHTML = `<p class="ops-empty">${esc(e.message)}</p>`;
    return;
  }
  const focused = document.activeElement && document.activeElement.closest?.('#notifyHub form');
  if (focused && !full) return;
  render();
  Object.entries(state.open).forEach(([id, what]) => { if (what === 'log') loadLog(id); });
}

function visible() {
  const page = document.getElementById('page-integrations');
  return page && page.offsetParent !== null && !document.hidden;
}

async function load() {
  await refresh(true);
  clearInterval(state.timer);
  state.timer = setInterval(() => { if (visible()) refresh(false); }, 10000);
}

async function runTest(id, out) {
  if (out) out.textContent = 'Sending…';
  try {
    const result = await call(`/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST', body: JSON.stringify({ severity: 'low' }) });
    const msg = `Delivered${result.status ? ` (HTTP ${result.status})` : ''}${result.resolved != null ? `, resolve ${result.resolved ? 'sent' : 'failed'}` : ''}`;
    if (out) out.textContent = msg;
    toast(msg, 'success');
  } catch (e) {
    if (out) out.textContent = e.message;
    toast(e.message, 'error');
  }
  refresh(false);
}

async function onClick(event) {
  const tab = event.target.closest('[data-tab]');
  if (tab) {
    state.tab = tab.dataset.tab;
    render();
    return;
  }
  const pick = event.target.closest('[data-pick]');
  if (pick) {
    state.adding = pick.dataset.pick;
    render();
    document.getElementById('nhNewForm')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    return;
  }
  const button = event.target.closest('button[data-act]');
  if (!button) return;
  const id = button.dataset.id;
  const act = button.dataset.act;
  const out = id ? document.querySelector(`[data-result="${CSS.escape(id)}"]`) : null;
  try {
    if (act === 'test') await runTest(id, out);
    else if (act === 'edit' || act === 'log') {
      state.open[id] = state.open[id] === act ? null : act;
      render();
      if (state.open[id] === 'log') loadLog(id);
    } else if (act === 'cancel') {
      const edit = button.closest('form')?.dataset.edit;
      if (edit) state.open[edit] = null; else state.adding = null;
      render();
    } else if (act === 'toggle') {
      const dest = state.dests.find((d) => d.id === id);
      await call(`/webhooks/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled: !dest?.enabled }) });
      await refresh(false);
    } else if (act === 'reset') {
      await call(`/webhooks/${encodeURIComponent(id)}/reset`, { method: 'POST', body: '{}' });
      toast('Circuit closed; retrying now', 'success');
      await refresh(false);
    } else if (act === 'secret') {
      const data = await call(`/webhooks/${encodeURIComponent(id)}/signing-secret`);
      if (out) out.textContent = `${data.signingSecret} · ${data.header} = ${data.scheme}`;
    } else if (act === 'remove') {
      const dest = state.dests.find((d) => d.id === id);
      if (!window.confirm(`Remove ${dest?.name || 'this destination'}?`)) return;
      await call(`/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
      toast('Removed', 'success');
      await refresh(false);
    } else if (act === 'enrich-save') {
      const f = button.closest('form');
      const secret = f.querySelector('[data-k="secret"]').value.trim();
      await call('/webhooks', { method: 'POST', body: JSON.stringify({ kind: f.dataset.enrich, secret }) });
      toast('Key saved', 'success');
      await refresh(false);
    } else if (act === 'lookup') {
      const f = button.closest('form');
      const result = f.querySelector('[data-lookup]');
      const ip = f.querySelector('[data-k="ip"]').value.trim();
      const res = await fetch('/api/integrations/enrich', { method: 'POST', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ip }) });
      const data = (await res.json()).data || [];
      const mine = data.find((item) => item.kind === f.dataset.enrich);
      const intel = data.find((item) => item.kind === 'intel');
      const base = intel ? `${intel.verdict || ''} ${intel.country || ''} ${intel.org || ''}`.trim() : '';
      if (!mine) result.textContent = base ? `${base} · save a key for vendor reputation` : 'Save a key first';
      else if (mine.error) result.textContent = mine.error;
      else if (mine.kind === 'virustotal') result.textContent = `${mine.malicious} malicious · ${mine.suspicious} suspicious · ${mine.harmless} harmless`;
      else result.textContent = `confidence ${mine.confidence ?? '—'} · ${mine.reports ?? 0} reports${mine.country ? ` · ${mine.country}` : ''}`;
    }
  } catch (e) {
    if (out) out.textContent = e.message;
    toast(e.message, 'error');
  }
}

async function onSubmit(event) {
  const formEl = event.target;
  if (!formEl.closest('#notifyHub')) return;
  event.preventDefault();
  if (formEl.id === 'nhBase') {
    try {
      state.settings = await call('/settings', { method: 'PUT', body: JSON.stringify({ baseUrl: formEl.querySelector('[data-base]').value.trim() }) });
      toast('Saved', 'success');
    } catch (e) { toast(e.message, 'error'); }
    return;
  }
  if (!formEl.classList.contains('nh-form')) return;
  const out = formEl.querySelector('[data-form-result]');
  const body = readForm(formEl);
  const editId = formEl.dataset.edit;
  try {
    if (editId) {
      await call(`/webhooks/${encodeURIComponent(editId)}`, { method: 'PATCH', body: JSON.stringify(body) });
      state.open[editId] = null;
      toast('Saved', 'success');
      await refresh(false);
    } else {
      body.kind = formEl.dataset.kind;
      if (out) out.textContent = 'Saving…';
      const created = await call('/webhooks', { method: 'POST', body: JSON.stringify(body) });
      state.adding = null;
      state.tab = 'list';
      await refresh(false);
      if (created.signingSecret) {
        const slot = document.querySelector(`[data-result="${CSS.escape(created.id)}"]`);
        if (slot) slot.textContent = `Signing secret: ${created.signingSecret}`;
      }
      await runTest(created.id, document.querySelector(`[data-result="${CSS.escape(created.id)}"]`));
    }
  } catch (e) {
    if (out) out.textContent = e.message;
    toast(e.message, 'error');
  }
}

document.addEventListener('click', (event) => { if (event.target.closest('#notifyHub')) onClick(event); });
document.addEventListener('submit', onSubmit);

window.NotifyHub = { load, refresh };
})();
