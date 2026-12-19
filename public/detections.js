(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const state = { rules: [], current: null, kinds: [], feeds: [], timer: null, poll: null, tab: 'sigma', built: false, iocOffset: 0 };
  const TEMPLATE = `title: Block sqlmap scans
id: ${''}
status: experimental
description: Blocks requests sent by the sqlmap SQL injection tool.
author: me
logsource:
    category: webserver
detection:
    selection:
        cs-user-agent|contains: 'sqlmap'
    condition: selection
falsepositives:
    - Authorized penetration tests
level: high
tags:
    - attack.reconnaissance
    - attack.t1595.002
`.replace('id: \n', '');

  async function api(path, opts = {}) {
    const res = await fetch(`/api/detections/${path}`, {
      credentials: 'include',
      headers: opts.body ? { 'Content-Type': 'application/json' } : undefined,
      ...opts,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) {
      const err = new Error(json.error || `HTTP ${res.status}`);
      err.details = json;
      throw err;
    }
    return json;
  }

  function toast(message, kind) {
    if (window.GT?.toast) window.GT.toast(message, kind);
  }

  function ago(iso) {
    if (!iso) return 'never';
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return `${Math.round(s)}s ago`;
    if (s < 3600) return `${Math.round(s / 60)}m ago`;
    if (s < 86400) return `${Math.round(s / 3600)}h ago`;
    return `${Math.round(s / 86400)}d ago`;
  }

  function bytes(n) {
    const v = Number(n) || 0;
    if (v < 1024) return `${v} B`;
    if (v < 1048576) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / 1048576).toFixed(1)} MB`;
  }

  function level(l) {
    const map = { critical: 'crit', high: 'high', medium: 'med', low: 'low', informational: 'info' };
    return `<span class="dx-lvl dx-lvl-${map[l] || 'info'}">${esc(l)}</span>`;
  }

  function setTab(tab) {
    state.tab = tab;
    $('page-detections').dataset.tab = tab;
    document.querySelectorAll('#dxBar .dx-tab').forEach((b) => b.classList.toggle('is-on', b.dataset.tab === tab));
    if (tab === 'intel') { loadFeeds(); loadIocs(); } else { loadRules(); loadHq(); }
  }

  async function loadSummary() {
    try {
      const { data } = await api('summary');
      const lat = data.latency || {};
      const tiles = [
        ['Sigma rules active', `${data.rules.active}<small> / ${data.rules.total}</small>`, `${data.rules.builtin} built-in · ${data.rules.custom} custom · ${data.rules.sigmahq} SigmaHQ`],
        ['Rule hits', Number(data.rules.hits || 0).toLocaleString(), data.rules.problems ? `${data.rules.problems} rules need attention` : 'all rules compile'],
        ['Proxy overhead', lat.samples ? `${lat.p50Micros.toFixed(0)}<small> µs p50</small>` : '—', lat.samples ? `p99 ${lat.p99Micros.toFixed(0)} µs over ${lat.samples} requests` : 'no proxied requests yet'],
        ['Indicators', Number(data.intel.indicators || 0).toLocaleString(), `${data.intel.feeds} feeds${data.intel.failing ? ` · ${data.intel.failing} failing` : ''}`],
      ];
      $('dxTiles').innerHTML = tiles.map(([k, v, s]) => `<div class="dx-tile"><span>${esc(k)}</span><b>${v}</b><em>${esc(s)}</em></div>`).join('');
    } catch (err) {
      $('dxTiles').innerHTML = `<div class="dx-tile dx-bad"><span>Detections</span><em>${esc(err.message)}</em></div>`;
    }
  }

  async function loadRules() {
    const q = new URLSearchParams({ q: $('dxRuleSearch').value, origin: $('dxRuleOrigin').value, level: $('dxRuleLevel').value, enabled: $('dxRuleEnabled').value });
    try {
      const res = await api(`sigma/rules?${q}`);
      state.rules = res.items || [];
      renderRules();
    } catch (err) {
      $('dxRules').innerHTML = `<div class="dx-empty">${esc(err.message)}</div>`;
    }
  }

  function renderRules() {
    if (!state.rules.length) {
      $('dxRules').innerHTML = '<div class="dx-empty">No rules match these filters.</div>';
      return;
    }
    const rows = state.rules.map((r) => `
      <tr data-id="${esc(r.id)}" class="${state.current?.id === r.id ? 'is-sel' : ''}${r.enabled ? '' : ' is-off'}">
        <td class="dx-title"><button type="button" class="dx-link" data-act="open">${esc(r.title)}</button>
          <div class="dx-sub"><code>${esc(r.rule)}</code>${(r.techniques || []).slice(0, 4).map((t) => `<span class="dx-chip">${esc(t)}</span>`).join('')}${r.problem ? `<span class="dx-chip dx-chip-bad" title="${esc(r.problem)}">problem</span>` : ''}</div></td>
        <td>${level(r.level)}</td>
        <td class="dx-dim">${esc(r.logsource)}</td>
        <td><span class="dx-origin dx-origin-${esc(r.origin)}">${esc(r.origin)}</span></td>
        <td class="dx-num">${Number(r.hits || 0).toLocaleString()}<div class="dx-sub">${r.lastHitAt ? ago(r.lastHitAt) : ''}</div></td>
        <td><select class="dx-input dx-mini" data-act="action" aria-label="Action">${['alert', 'block', 'log'].map((a) => `<option value="${a}"${r.action === a ? ' selected' : ''}>${a === 'log' ? 'log only' : a}</option>`).join('')}</select></td>
        <td><input type="checkbox" class="switch" data-act="toggle" aria-label="Enabled"${r.enabled ? ' checked' : ''}></td>
      </tr>`).join('');
    $('dxRules').innerHTML = `<table class="dx-table"><thead><tr><th>Rule</th><th>Level</th><th>Logsource</th><th>Source</th><th class="dx-num">Hits</th><th>Action</th><th>On</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  function gutter() {
    const lines = $('dxYaml').value.split('\n').length;
    const bad = new Set((state.diag || []).map((d) => d.line));
    $('dxGutter').innerHTML = Array.from({ length: lines }, (_, i) => (bad.has(i + 1) ? `<span class="dx-bad-line">${i + 1}</span>` : String(i + 1))).join('\n');
  }

  function editable() {
    return !state.current || state.current.origin === 'custom';
  }

  function openEditor(rule) {
    state.current = rule;
    $('dxYaml').value = rule ? rule.yaml : TEMPLATE;
    $('dxYaml').readOnly = !editable();
    $('dxEditorTitle').textContent = rule ? rule.title : 'New rule';
    $('dxEditorMeta').textContent = rule ? `${rule.origin} · ${rule.rule}${editable() ? '' : ' · read-only'}` : 'custom rule';
    $('dxAction').value = rule?.action || 'alert';
    $('dxEnabled').checked = rule ? rule.enabled : true;
    $('dxDuplicate').hidden = !rule || rule.origin === 'custom';
    $('dxDelete').hidden = !rule || rule.origin === 'builtin';
    $('dxSave').textContent = rule ? (editable() ? 'Save changes' : 'Save action') : 'Save rule';
    $('dxTestOut').innerHTML = '';
    validate();
    renderRules();
  }

  async function validate() {
    clearTimeout(state.timer);
    const yaml = $('dxYaml').value;
    try {
      const { data } = await api('sigma/validate', { method: 'POST', body: JSON.stringify({ yaml }) });
      state.diag = data.errors || [];
      if (data.valid) {
        $('dxDiag').innerHTML = data.rules.map((r) => `<div class="dx-ok">Valid: <b>${esc(r.title)}</b> · ${esc(r.logsource)} · ${r.phase === 'response' ? 'runs after the upstream answers' : 'runs before forwarding'}${r.techniques.length ? ` · ${r.techniques.map(esc).join(', ')}` : ''}<div class="dx-sub">fields: ${r.fields.map(esc).join(', ') || 'keywords only'}</div></div>`).join('');
      } else {
        $('dxDiag').innerHTML = state.diag.length
          ? state.diag.map((d) => `<button type="button" class="dx-err" data-line="${d.line}"><b>line ${d.line}${d.column ? `:${d.column}` : ''}</b> ${esc(d.message)}</button>`).join('')
          : '<span class="dx-dim">Nothing to check yet.</span>';
      }
    } catch (err) {
      $('dxDiag').innerHTML = `<span class="dx-err">${esc(err.message)}</span>`;
    }
    gutter();
  }

  function jumpTo(line) {
    const ta = $('dxYaml');
    const lines = ta.value.split('\n');
    const start = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0);
    ta.focus();
    ta.setSelectionRange(start, start + (lines[line - 1] || '').length);
    ta.scrollTop = Math.max(0, (line - 4) * 18);
  }

  async function save() {
    const body = { yaml: $('dxYaml').value, action: $('dxAction').value, enabled: $('dxEnabled').checked };
    try {
      if (state.current) {
        const { data } = await api(`sigma/rules/${encodeURIComponent(state.current.id)}`, { method: 'PUT', body: JSON.stringify(editable() ? body : { action: body.action, enabled: body.enabled }) });
        toast('Rule saved', 'success');
        await loadRules();
        openEditor(data);
      } else {
        const { data } = await api('sigma/rules', { method: 'POST', body: JSON.stringify(body) });
        toast(`${data.length} rule${data.length === 1 ? '' : 's'} added`, 'success');
        await loadRules();
        if (data[0]) openEditor(data[0]);
      }
      loadSummary();
    } catch (err) {
      const errors = err.details?.errors;
      if (Array.isArray(errors)) {
        state.diag = errors;
        $('dxDiag').innerHTML = errors.map((d) => `<button type="button" class="dx-err" data-line="${d.line}"><b>line ${d.line}</b> ${esc(d.message)}</button>`).join('');
        gutter();
      }
      toast(err.message, 'error');
    }
  }

  async function test() {
    const out = $('dxTestOut');
    out.innerHTML = '<span class="dx-dim">Replaying the last 24 hours…</span>';
    try {
      const { data } = await api('sigma/test', { method: 'POST', body: JSON.stringify({ yaml: $('dxYaml').value, hours: 24 }) });
      if (!data.valid && !data.scanned) {
        out.innerHTML = '<span class="dx-err">Fix the errors first.</span>';
        return;
      }
      const samples = (data.samples || []).slice(0, 8).map((s) => `<tr><td class="dx-dim">${esc(s.at ? ago(s.at) : s.source)}</td><td>${esc(s.ip || '')}</td><td class="dx-mono">${esc(s.method ? `${s.method} ${s.path}${s.query ? '?' + s.query : ''}` : (s.message || s.line || s.rule || ''))}</td></tr>`).join('');
      out.innerHTML = `<div class="dx-test-head"><b>Would have matched ${Number(data.matched).toLocaleString()}</b> of ${Number(data.scanned).toLocaleString()} events in the last ${data.hours}h</div>${samples ? `<table class="dx-table dx-compact"><tbody>${samples}</tbody></table>` : ''}`;
    } catch (err) {
      out.innerHTML = `<span class="dx-err">${esc(err.message)}</span>`;
    }
  }

  async function loadFields() {
    try {
      const { data } = await api('sigma/fields');
      $('dxFields').innerHTML = data.map((s) => `<h5>${esc(s.label)} <span class="dx-dim">${esc(s.logsource)}</span></h5><table class="dx-table dx-compact"><tbody>${s.fields.map((f) => `<tr><td class="dx-mono">${esc(f.name)}</td><td class="dx-dim">${esc(f.doc)}${f.aliases.length ? ` <i>(also ${f.aliases.map(esc).join(', ')})</i>` : ''}</td></tr>`).join('')}</tbody></table>`).join('');
    } catch { }
  }

  async function loadHq() {
    try {
      const res = await api('sigma/sigmahq');
      const s = res.data || {};
      $('dxHqLicense').textContent = `${res.license} Pinned release ${res.version} (${res.archive}, sha256 ${res.sha256.slice(0, 16)}…).`;
      $('dxHqState').textContent = s.state === 'running' ? 'importing…' : s.state === 'done' ? `${s.imported} rules imported ${ago(s.finishedAt)}` : s.state === 'error' ? 'last import failed' : 'not imported';
      const reasons = Object.entries(s.skippedReasons || {}).sort((a, b) => b[1] - a[1]).slice(0, 8);
      $('dxHqReport').innerHTML = s.state === 'error'
        ? `<div class="dx-err">${esc(s.error)}</div>`
        : s.state === 'done' ? `<div class="dx-dim">Scanned ${s.scanned} rules; ${s.skipped} skipped: ${reasons.map(([k, v]) => `${esc(k)} (${v})`).join(' · ')}</div>` : '';
      if (s.state === 'running') {
        clearTimeout(state.poll);
        state.poll = setTimeout(() => { loadHq(); loadRules(); loadSummary(); }, 2500);
      }
    } catch (err) {
      $('dxHqState').textContent = err.message;
    }
  }

  async function loadFeeds() {
    try {
      const res = await api('intel/feeds');
      state.feeds = res.data || [];
      state.kinds = res.kinds || [];
      if (!$('dxFeedKind').options.length) {
        $('dxFeedKind').innerHTML = state.kinds.map((k) => `<option value="${esc(k.id)}">${esc(k.label)}</option>`).join('');
        kindChanged();
      }
      $('dxIocFeed').innerHTML = '<option value="">Any feed</option>' + state.feeds.map((f) => `<option value="${esc(f.id)}">${esc(f.name)}</option>`).join('');
      const rows = state.feeds.map((f) => `
        <tr data-id="${esc(f.id)}" class="${f.enabled ? '' : 'is-off'}">
          <td class="dx-title"><b>${esc(f.name)}</b><div class="dx-sub">${esc(f.kind)}${f.url ? ` · ${esc(f.url.replace(/^https?:\/\//, '').slice(0, 60))}` : ''}</div><div class="dx-sub dx-lic">${esc(f.license)}</div></td>
          <td><span class="dx-status dx-st-${esc(f.running ? 'running' : f.status)}">${esc(f.running ? 'running' : f.status.replace('_', ' '))}</span>${f.lastError ? `<div class="dx-sub dx-errtext" title="${esc(f.lastError)}">${esc(f.lastError.slice(0, 90))}</div>` : ''}</td>
          <td class="dx-num">${Number(f.active || 0).toLocaleString()}<div class="dx-sub">${Object.entries(f.counts || {}).map(([k, n]) => `${esc(k)} ${n}`).join(' · ')}</div></td>
          <td class="dx-dim">${f.kind === 'manual' ? '—' : `${ago(f.lastRunAt)}<div class="dx-sub">ok ${ago(f.lastOkAt)} · ${bytes(f.fetchedBytes)}</div>`}</td>
          <td><select class="dx-input dx-mini" data-act="feed-action" aria-label="On match">${['alert', 'block'].map((a) => `<option value="${a}"${f.action === a ? ' selected' : ''}>${a}</option>`).join('')}</select></td>
          <td><input type="checkbox" class="switch" data-act="feed-toggle" aria-label="Enabled"${f.enabled ? ' checked' : ''}></td>
          <td class="dx-acts">${f.kind === 'manual' ? '' : '<button type="button" class="btn-sm" data-act="feed-refresh">Refresh</button> <button type="button" class="btn-sm dx-danger" data-act="feed-delete">Remove</button>'}</td>
        </tr>`).join('');
      $('dxFeeds').innerHTML = `<table class="dx-table"><thead><tr><th>Feed</th><th>Status</th><th class="dx-num">Indicators</th><th>Last refresh</th><th>On match</th><th>On</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
      $('dxFeedNote').textContent = `${state.feeds.length} feeds · refreshed on schedule with ETag and If-Modified-Since`;
    } catch (err) {
      $('dxFeeds').innerHTML = `<div class="dx-empty">${esc(err.message)}</div>`;
    }
  }

  function kindChanged() {
    const kind = $('dxFeedKind').value;
    const spec = state.kinds.find((k) => k.id === kind) || {};
    $('dxFeedUrl').placeholder = spec.defaultUrl || (kind === 'taxii' ? 'https://taxii.example/api1/ (API root)' : kind === 'misp' ? 'https://misp.example' : 'https://');
    $('dxFeedKeyWrap').firstChild.textContent = spec.keyLabel || 'API key (optional)';
    $('dxFeedName').placeholder = spec.label || '';
    $('dxFeedLicense').textContent = spec.license ? `Terms: ${spec.license}` : '';
    document.querySelectorAll('#dxFeedForm .dx-kind').forEach((el) => { el.hidden = !el.dataset.kinds.split(' ').includes(kind); });
  }

  async function addFeed(e) {
    e.preventDefault();
    const kind = $('dxFeedKind').value;
    const config = {};
    if (kind === 'csv') {
      const col = $('dxFeedColumn').value.trim();
      if (col) config.column = /^\d+$/.test(col) ? Number(col) : col;
      if ($('dxFeedDelim').value) config.delimiter = $('dxFeedDelim').value;
    }
    if (kind === 'csv' || kind === 'txt') config.iocKind = $('dxFeedIocKind').value;
    if (kind === 'threatfox') config.days = Number($('dxFeedDays').value) || 1;
    if (kind === 'taxii') config.collection = $('dxFeedCollection').value;
    if ($('dxFeedSha').value.trim()) config.sha256 = $('dxFeedSha').value.trim();
    try {
      await api('intel/feeds', { method: 'POST', body: JSON.stringify({ kind, name: $('dxFeedName').value || undefined, url: $('dxFeedUrl').value, key: $('dxFeedKey').value || undefined, action: $('dxFeedAction').value, interval: Number($('dxFeedInterval').value), config, allowPrivate: $('dxFeedPrivate').checked }) });
      toast('Feed added; first download starts within a minute', 'success');
      $('dxFeedKey').value = '';
      loadFeeds();
      loadSummary();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function discover() {
    try {
      const { data } = await api('intel/taxii/collections', { method: 'POST', body: JSON.stringify({ url: $('dxFeedUrl').value, key: $('dxFeedKey').value || undefined, allowPrivate: $('dxFeedPrivate').checked }) });
      $('dxFeedCollection').innerHTML = data.length ? data.map((c) => `<option value="${esc(c.id)}">${esc(c.title || c.id)}${c.canRead === false ? ' (no read access)' : ''}</option>`).join('') : '<option value="">No collections</option>';
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function loadIocs(append) {
    const q = new URLSearchParams({ q: $('dxIocSearch').value, kind: $('dxIocKind').value, feed: $('dxIocFeed').value, expired: $('dxIocExpired').checked, limit: 50, offset: append ? state.iocOffset : 0 });
    try {
      const res = await api(`intel/iocs?${q}`);
      const feedName = (id) => state.feeds.find((f) => f.id === id)?.name || id;
      const now = Date.now();
      const rows = (res.items || []).map((i) => `
        <tr data-id="${i.id}" class="${i.expiresAt && new Date(i.expiresAt).getTime() < now ? 'is-off' : ''}">
          <td class="dx-mono dx-val">${esc(i.value)}</td><td><span class="dx-chip">${esc(i.kind)}</span></td>
          <td>${esc(feedName(i.feedId))}${i.source && i.source !== feedName(i.feedId) ? `<div class="dx-sub">${esc(i.source)}</div>` : ''}</td>
          <td class="dx-num">${i.confidence}</td>
          <td class="dx-dim">${esc((i.tags || '').split(',').map((t) => t.trim()).filter((t) => t && t !== i.source && t !== feedName(i.feedId)).join(', ').slice(0, 60))}</td>
          <td class="dx-dim">${ago(i.firstSeen)}<div class="dx-sub">seen ${ago(i.lastSeen)}</div></td>
          <td class="dx-dim">${i.expiresAt ? new Date(i.expiresAt).toLocaleDateString() : 'never'}</td>
          <td><button type="button" class="btn-sm" data-act="ioc-expire">Expire</button></td>
        </tr>`).join('');
      state.iocOffset = (append ? state.iocOffset : 0) + (res.items || []).length;
      const more = state.iocOffset < res.total ? `<button type="button" class="btn-sm dx-more" data-act="ioc-more">Show more (${(res.total - state.iocOffset).toLocaleString()} left)</button>` : '';
      if (append) {
        $('dxIocs').querySelector('tbody')?.insertAdjacentHTML('beforeend', rows);
        $('dxIocs').querySelector('.dx-more')?.remove();
        $('dxIocs').insertAdjacentHTML('beforeend', more);
      } else {
        $('dxIocs').innerHTML = res.total ? `<table class="dx-table"><thead><tr><th>Indicator</th><th>Type</th><th>Feed</th><th class="dx-num">Conf.</th><th>Tags</th><th>First seen</th><th>Expires</th><th></th></tr></thead><tbody>${rows}</tbody></table>${more}` : '<div class="dx-empty">No indicators yet. Add a feed or an indicator below.</div>';
      }
    } catch (err) {
      $('dxIocs').innerHTML = `<div class="dx-empty">${esc(err.message)}</div>`;
    }
  }

  async function lookup() {
    const value = $('dxLookup').value.trim();
    if (!value) return;
    try {
      const { data } = await api(`intel/lookup?value=${encodeURIComponent(value)}`);
      const list = data.stored || [];
      $('dxLookupOut').innerHTML = list.length
        ? list.map((m) => `<span class="dx-hit">${esc(m.kind)} ${esc(m.value)} · ${esc(m.source)} · confidence ${m.confidence}</span>`).join(' ')
        : '<span class="dx-clean">not listed in any feed</span>';
    } catch (err) {
      $('dxLookupOut').textContent = err.message;
    }
  }

  async function addIoc(e) {
    e.preventDefault();
    try {
      const { data } = await api('intel/iocs', { method: 'POST', body: JSON.stringify({ value: $('dxIocValue').value, kind: $('dxIocAddKind').value || undefined, confidence: Number($('dxIocConf').value), tags: $('dxIocTags').value, expiresInDays: Number($('dxIocDays').value) || undefined }) });
      toast(`Added ${data.kind} ${data.value}`, 'success');
      $('dxIocValue').value = '';
      loadIocs();
      loadFeeds();
      loadSummary();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function bind() {
    document.querySelectorAll('#dxBar .dx-tab').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
    let typing;
    ['dxRuleSearch'].forEach((id) => $(id).addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(loadRules, 250); }));
    ['dxRuleOrigin', 'dxRuleLevel', 'dxRuleEnabled'].forEach((id) => $(id).addEventListener('change', loadRules));
    $('dxNewRule').addEventListener('click', () => { openEditor(null); $('dxYaml').focus(); });
    $('dxYaml').addEventListener('input', () => { gutter(); clearTimeout(state.timer); state.timer = setTimeout(validate, 350); });
    $('dxYaml').addEventListener('scroll', () => { $('dxGutter').scrollTop = $('dxYaml').scrollTop; });
    $('dxYaml').addEventListener('keydown', (e) => {
      if (e.key === 'Tab' && !$('dxYaml').readOnly) {
        e.preventDefault();
        const ta = e.target;
        const p = ta.selectionStart;
        ta.setRangeText('    ', p, ta.selectionEnd, 'end');
        gutter();
      }
    });
    $('dxDiag').addEventListener('click', (e) => { const b = e.target.closest('[data-line]'); if (b) jumpTo(Number(b.dataset.line)); });
    $('dxSave').addEventListener('click', save);
    $('dxTest').addEventListener('click', test);
    $('dxDuplicate').addEventListener('click', () => {
      const yaml = $('dxYaml').value.replace(/^id:.*$/m, '').replace(/^title:\s*(.*)$/m, (_, t) => `title: ${t} (custom)`);
      state.current = null;
      openEditor(null);
      $('dxYaml').value = yaml;
      validate();
    });
    $('dxDelete').addEventListener('click', async () => {
      if (!state.current || !confirm(`Delete "${state.current.title}"?`)) return;
      try {
        await api(`sigma/rules/${encodeURIComponent(state.current.id)}`, { method: 'DELETE' });
        openEditor(null);
        loadRules();
        loadSummary();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('dxRules').addEventListener('click', async (e) => {
      const row = e.target.closest('tr[data-id]');
      if (!row || e.target.closest('[data-act="open"]') === null) return;
      try {
        const { data } = await api(`sigma/rules/${encodeURIComponent(row.dataset.id)}`);
        openEditor(data);
        $('dxEditorCard').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } catch (err) { toast(err.message, 'error'); }
    });
    $('dxRules').addEventListener('change', async (e) => {
      const row = e.target.closest('tr[data-id]');
      if (!row) return;
      const body = e.target.dataset.act === 'toggle' ? { enabled: e.target.checked } : { action: e.target.value };
      try {
        await api(`sigma/rules/${encodeURIComponent(row.dataset.id)}`, { method: 'PUT', body: JSON.stringify(body) });
        row.classList.toggle('is-off', e.target.dataset.act === 'toggle' && !e.target.checked);
        loadSummary();
      } catch (err) { toast(err.message, 'error'); loadRules(); }
    });
    $('dxHqImport').addEventListener('click', async () => {
      try {
        await api('sigma/sigmahq', { method: 'POST', body: JSON.stringify({ acceptLicense: $('dxHqAccept').checked }) });
        toast('Downloading the pinned SigmaHQ release…', 'success');
        loadHq();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('dxHqRemove').addEventListener('click', async () => {
      if (!confirm('Remove every imported SigmaHQ rule?')) return;
      try {
        const { data } = await api('sigma/sigmahq', { method: 'DELETE' });
        toast(`${data.removed} rules removed`, 'success');
        loadHq(); loadRules(); loadSummary();
      } catch (err) { toast(err.message, 'error'); }
    });
    $('dxFeedKind').addEventListener('change', kindChanged);
    $('dxFeedForm').addEventListener('submit', addFeed);
    $('dxDiscover').addEventListener('click', discover);
    $('dxFeeds').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      const row = e.target.closest('tr[data-id]');
      if (!btn || !row) return;
      const id = encodeURIComponent(row.dataset.id);
      try {
        if (btn.dataset.act === 'feed-refresh') {
          btn.disabled = true;
          btn.textContent = 'Refreshing…';
          const { data } = await api(`intel/feeds/${id}/refresh`, { method: 'POST', body: '{}' });
          toast(data.notModified ? 'Feed unchanged since last download' : `${data.added} indicators loaded`, 'success');
        } else if (btn.dataset.act === 'feed-delete') {
          if (!confirm('Remove this feed and its indicators?')) return;
          await api(`intel/feeds/${id}`, { method: 'DELETE' });
        }
      } catch (err) { toast(err.message, 'error'); }
      loadFeeds(); loadIocs(); loadSummary();
    });
    $('dxFeeds').addEventListener('change', async (e) => {
      const row = e.target.closest('tr[data-id]');
      if (!row) return;
      const body = e.target.dataset.act === 'feed-toggle' ? { enabled: e.target.checked } : { action: e.target.value };
      try { await api(`intel/feeds/${encodeURIComponent(row.dataset.id)}`, { method: 'PUT', body: JSON.stringify(body) }); } catch (err) { toast(err.message, 'error'); }
      loadFeeds();
    });
    ['dxIocSearch'].forEach((id) => $(id).addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(() => loadIocs(), 250); }));
    ['dxIocKind', 'dxIocFeed', 'dxIocExpired'].forEach((id) => $(id).addEventListener('change', () => loadIocs()));
    $('dxIocs').addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-act]');
      if (!btn) return;
      if (btn.dataset.act === 'ioc-more') { loadIocs(true); return; }
      const row = e.target.closest('tr[data-id]');
      try { await api(`intel/iocs/${row.dataset.id}/expire`, { method: 'POST', body: '{}' }); loadIocs(); loadSummary(); } catch (err) { toast(err.message, 'error'); }
    });
    $('dxIocForm').addEventListener('submit', addIoc);
    $('dxLookupBtn').addEventListener('click', lookup);
    $('dxLookup').addEventListener('keydown', (e) => { if (e.key === 'Enter') lookup(); });
  }

  function activate() {
    if (!state.built) {
      state.built = true;
      bind();
      loadFields();
      openEditor(null);
    }
    loadSummary();
    setTab(state.tab);
  }

  function init() {
    const page = $('page-detections');
    if (!page) return;
    let was = false;
    const check = () => {
      const now = page.classList.contains('active');
      if (now && !was) activate();
      was = now;
    };
    new MutationObserver(check).observe(page, { attributes: true, attributeFilter: ['class'] });
    check();
  }

  window.SymbioteDetections = { reload: () => activate() };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
