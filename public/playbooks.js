(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const FINAL = ['succeeded', 'failed', 'rejected', 'cancelled'];
  const SEVERITIES = ['low', 'medium', 'high', 'critical'];
  const VERDICTS = [['agent', 'AI agent'], ['likely_agent', 'Likely AI agent'], ['likely_human', 'Likely human'], ['human', 'Human']];
  const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved', 'closed'];
  const EVENT_LABELS = { created: 'is created', updated: 'is updated', status_changed: 'changes status' };
  const CRON_PRESETS = [['*/5 * * * *', 'Every 5 minutes'], ['0 * * * *', 'Every hour'], ['0 8 * * *', 'Every day at 08:00'], ['0 8 * * 1', 'Mondays at 08:00']];
  const STATUS_LABEL = { queued: 'Queued', running: 'Running', waiting: 'Waiting', waiting_approval: 'Needs approval', succeeded: 'Succeeded', failed: 'Failed', rejected: 'Rejected', cancelled: 'Cancelled', simulated: 'Simulated', skipped: 'Skipped', then: 'Then', else: 'Else', approved: 'Approved' };

  const S = {
    catalog: null, list: [], tab: 'playbooks', pending: 0,
    draft: null, row: null, dirty: false, focus: null, validation: null, dry: null,
    alerts: null, incidents: null, versions: [], diff: null,
    runs: [], runFilter: { playbookId: '', status: '' }, runId: null, run: null, runTimer: null,
    approvals: [], history: [], drag: null, booted: false,
  };

  async function api(path, opts = {}) {
    const res = await fetch(`/api/playbooks${path}`, {
      credentials: 'same-origin',
      headers: opts.body ? { 'Content-Type': 'application/json' } : undefined,
      ...opts,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) {
      const err = new Error(json.error || `HTTP ${res.status}`);
      err.validation = json.validation;
      throw err;
    }
    return json;
  }

  function toast(message, kind) {
    if (window.GT?.toast) window.GT.toast(message, kind || 'info');
  }

  function icon(name) {
    return `<i class="fas fa-${esc(name)}" aria-hidden="true"></i>`;
  }

  function ago(iso) {
    if (!iso) return 'never';
    const s = Math.round((Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 0) return `in ${fmtDur(-s * 1000)}`;
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  function fmtDur(ms) {
    if (ms == null) return '';
    if (ms < 1000) return `${ms} ms`;
    if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
    if (ms < 3600000) return `${Math.round(ms / 60000)} min`;
    return `${(ms / 3600000).toFixed(1)} h`;
  }

  function badge(status) {
    return `<span class="pbk-status pbk-s-${esc(status)}">${esc(STATUS_LABEL[status] || status)}</span>`;
  }

  function trig(kind) {
    return (S.catalog?.triggers || []).find((t) => t.type === kind) || { label: kind, icon: 'bolt', events: [] };
  }

  function act(key) {
    return (S.catalog?.actions || []).find((a) => a.key === key);
  }

  function canEdit() { return !!S.catalog?.permissions?.canEdit; }
  function canRun() { return !!S.catalog?.permissions?.canRun; }

  function getPath(obj, path) {
    return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
  }

  function setPath(obj, path, value) {
    const keys = path.split('.');
    let o = obj;
    for (let i = 0; i < keys.length - 1; i++) {
      const k = keys[i];
      if (o[k] == null || typeof o[k] !== 'object') o[k] = /^\d+$/.test(keys[i + 1]) ? [] : {};
      o = o[k];
    }
    o[keys[keys.length - 1]] = value;
  }

  function mount() {
    const page = $('page-playbooks');
    if (!page || page.dataset.ready) return;
    page.dataset.ready = '1';
    page.innerHTML = `
      <div class="pbk-head">
        <div class="pbk-tabs" role="tablist">
          <button type="button" data-tab="playbooks" class="is-on">${icon('bolt')} Playbooks</button>
          <button type="button" data-tab="runs">${icon('list')} Runs</button>
          <button type="button" data-tab="approvals">${icon('user-check')} Approvals <span class="pbk-count" id="pbkApprovalCount" hidden>0</span></button>
          <button type="button" data-tab="templates">${icon('wand-magic-sparkles')} Templates</button>
        </div>
        <div class="pbk-head-actions">
          <button type="button" class="btn-primary btn-sm" id="pbkNew">${icon('plus')} New playbook</button>
        </div>
      </div>
      <div id="pbkBody" class="pbk-body"></div>`;
    if (!$('pbkDialog')) {
      const dlg = document.createElement('div');
      dlg.id = 'pbkDialog';
      dlg.className = 'pbk-dialog';
      dlg.hidden = true;
      document.body.appendChild(dlg);
      dlg.addEventListener('click', onClick);
      dlg.addEventListener('input', onInput);
      dlg.addEventListener('change', onChange);
    }
    page.addEventListener('click', onClick);
    page.addEventListener('input', onInput);
    page.addEventListener('change', onChange);
    page.addEventListener('focusin', (e) => {
      const el = e.target;
      if (el.matches?.('[data-bind][data-vars], [data-cbind][data-vars]')) S.focus = el;
    });
    page.addEventListener('dragstart', onDragStart);
    page.addEventListener('dragover', onDragOver);
    page.addEventListener('drop', onDrop);
    page.addEventListener('dragend', () => { S.drag = null; page.querySelectorAll('.pbk-drop').forEach((x) => x.classList.remove('pbk-drop')); });
    window.addEventListener('beforeunload', (e) => { if (S.dirty) e.preventDefault(); });
  }

  async function ensureCatalog() {
    if (S.catalog) return;
    const json = await api('/catalog');
    S.catalog = json.data;
  }

  async function activate() {
    mount();
    try {
      await ensureCatalog();
    } catch (err) {
      $('pbkBody').innerHTML = `<div class="pbk-empty pbk-error">${esc(err.message)}</div>`;
      return;
    }
    $('pbkNew').hidden = !canEdit();
    if (S.tab === 'builder' && S.draft) return renderBuilder();
    showTab(S.tab === 'builder' ? 'playbooks' : S.tab);
  }

  function setTabButtons(tab) {
    document.querySelectorAll('#page-playbooks .pbk-tabs button').forEach((b) => b.classList.toggle('is-on', b.dataset.tab === tab));
  }

  async function showTab(tab) {
    if (S.tab === 'builder' && S.dirty && tab !== 'builder' && !window.confirm('Leave without saving your changes?')) return;
    if (tab !== 'builder') { S.dirty = false; S.draft = null; }
    stopRunTimer();
    S.tab = tab;
    setTabButtons(tab);
    if (tab === 'playbooks') return loadList();
    if (tab === 'runs') return loadRuns();
    if (tab === 'approvals') return loadApprovals();
    if (tab === 'templates') return renderTemplates();
  }

  async function loadList() {
    const body = $('pbkBody');
    try {
      const json = await api('');
      S.list = json.items || [];
      setPending(json.pendingApprovals || 0);
    } catch (err) {
      body.innerHTML = `<div class="pbk-empty pbk-error">${esc(err.message)}</div>`;
      return;
    }
    if (S.tab !== 'playbooks') return;
    if (!S.list.length) {
      body.innerHTML = `<div class="pbk-empty">
        <div class="pbk-empty-icon">${icon('bolt')}</div>
        <h3>No playbooks yet</h3>
        <p>A playbook reacts to alerts for you: block an attacker, open an incident, page someone, ask the AI. Start from a template or build one step by step.</p>
        <div class="pbk-row">${canEdit() ? `<button type="button" class="btn-primary btn-sm" data-tab-go="templates">${icon('wand-magic-sparkles')} Browse templates</button><button type="button" class="btn-sm" data-act="new">${icon('plus')} Start from scratch</button>` : '<span class="pbk-dim">Ask an administrator to create playbooks.</span>'}</div>
      </div>`;
      return;
    }
    body.innerHTML = `<div class="pbk-cards">${S.list.map(card).join('')}</div>`;
  }

  function counts(r) {
    const c = r.runs24h || {};
    const ok = c.succeeded || 0;
    const bad = (c.failed || 0) + (c.rejected || 0);
    const wait = (c.waiting_approval || 0) + (c.waiting || 0) + (c.running || 0) + (c.queued || 0);
    return `<span title="Succeeded in 24h" class="pbk-c-ok">${icon('check')} ${ok}</span><span title="Failed or rejected in 24h" class="pbk-c-bad">${icon('xmark')} ${bad}</span><span title="In progress" class="pbk-c-wait">${icon('hourglass-half')} ${wait}</span>${r.skipped ? `<span title="Skipped by rate limit or loop protection since start" class="pbk-dim">${r.skipped} skipped</span>` : ''}`;
  }

  function triggerLine(r) {
    const t = trig(r.triggerKind);
    const tr = r.trigger || {};
    if (r.triggerKind === 'schedule') return `${t.label} · <code>${esc(tr.cron || '')}</code> ${esc(cronText(tr.cron || ''))}`;
    if (r.triggerKind === 'manual') return t.label;
    const events = (tr.events && tr.events.length ? tr.events : ['created']).map((e) => EVENT_LABELS[e] || e).join(' or ');
    return `${esc(t.label)} ${esc(events)}`;
  }

  function card(r) {
    const t = trig(r.triggerKind);
    return `<div class="pbk-pb ${r.enabled ? 'is-on' : ''}" data-id="${esc(r.id)}">
      <div class="pbk-pb-top">
        <span class="pbk-pb-icon">${icon(t.icon)}</span>
        <div class="pbk-grow">
          <div class="pbk-pb-name">${esc(r.name)}</div>
          <div class="pbk-pb-trigger">${triggerLine(r)}</div>
        </div>
        <label class="pbk-toggle" title="${r.valid ? 'Turn on or off' : 'Fix the errors before turning it on'}"><input type="checkbox" class="switch" data-enable="${esc(r.id)}" ${r.enabled ? 'checked' : ''} ${canEdit() ? '' : 'disabled'}> <span>${r.enabled ? 'On' : 'Off'}</span></label>
      </div>
      ${r.description ? `<p class="pbk-pb-desc">${esc(r.description)}</p>` : ''}
      <div class="pbk-pb-meta">
        <span>${r.stepCount} step${r.stepCount === 1 ? '' : 's'}</span><span>v${r.version}</span><span>Last run ${esc(ago(r.lastRunAt))}</span>
        ${r.valid ? '' : `<span class="pbk-c-bad">${icon('triangle-exclamation')} needs fixing</span>`}
      </div>
      <div class="pbk-pb-stats">${counts(r)}</div>
      <div class="pbk-pb-actions">
        <button type="button" class="btn-sm" data-act="edit" data-id="${esc(r.id)}">${icon(canEdit() ? 'pen' : 'eye')} ${canEdit() ? 'Edit' : 'View'}</button>
        ${canRun() ? `<button type="button" class="btn-sm" data-act="run" data-id="${esc(r.id)}">${icon('play')} Run now</button>` : ''}
        <button type="button" class="btn-sm" data-act="runs" data-id="${esc(r.id)}">${icon('list')} Runs</button>
        ${canEdit() ? `<button type="button" class="btn-sm pbk-danger" data-act="delete" data-id="${esc(r.id)}">${icon('trash')}</button>` : ''}
      </div>
    </div>`;
  }

  function renderTemplates() {
    const list = S.catalog?.templates || [];
    $('pbkBody').innerHTML = `
      <p class="pbk-lead">Ready-made playbooks. Pick one, choose where notifications go, then adjust anything you like before turning it on.</p>
      <div class="pbk-cards">${list.map((t) => `
        <div class="pbk-pb pbk-tpl">
          <div class="pbk-pb-top"><span class="pbk-pb-icon">${icon(t.icon)}</span><div class="pbk-grow"><div class="pbk-pb-name">${esc(t.name)}</div>
          <div class="pbk-pb-trigger">${triggerLine({ triggerKind: t.definition.trigger.type, trigger: t.definition.trigger })}</div></div></div>
          <p class="pbk-pb-desc">${esc(t.summary)}</p>
          <ol class="pbk-tpl-steps">${flatSteps(t.definition.steps).map((s) => `<li>${icon(act(s.action)?.icon || 'code-branch')} ${esc(s.name || act(s.action)?.label || s.action)}</li>`).join('')}</ol>
          <div class="pbk-pb-actions">${canEdit() ? `<button type="button" class="btn-primary btn-sm" data-act="use-template" data-key="${esc(t.key)}">${icon('copy')} Use this template</button>` : '<span class="pbk-dim">Only editors can add playbooks.</span>'}</div>
        </div>`).join('')}</div>`;
  }

  function flatSteps(steps, out = []) {
    (steps || []).forEach((s) => {
      out.push(s);
      if (s.action === 'branch') { flatSteps(s.then, out); flatSteps(s.else, out); }
    });
    return out;
  }

  function useTemplate(key) {
    const t = (S.catalog?.templates || []).find((x) => x.key === key);
    if (!t) return;
    const needsDest = flatSteps(t.definition.steps).some((s) => s.action === 'notify');
    const dests = S.catalog.destinations || [];
    dialog(`
      <h3>${icon('copy')} ${esc(t.name)}</h3>
      <label class="pbk-field"><span>Name</span><input type="text" id="pbkTplName" value="${esc(t.name)}" maxlength="120"></label>
      ${needsDest ? `<label class="pbk-field"><span>Send notifications to</span>
        ${dests.length ? `<select id="pbkTplDest">${dests.map((d) => `<option value="${esc(d.id)}">${esc(d.name)} (${esc(d.kind)})</option>`).join('')}</select>` : '<em class="pbk-warn">No destinations yet. Add one on the Integrations page; you can pick it later in the notify step.</em>'}</label>` : ''}
      <p class="pbk-dim">The copy starts turned off so you can test it first.</p>
      <div class="pbk-row pbk-end"><button type="button" class="btn-sm" data-act="close-dialog">Cancel</button><button type="button" class="btn-primary btn-sm" data-act="clone-template" data-key="${esc(key)}">Create playbook</button></div>`);
  }

  async function cloneTemplate(key) {
    try {
      const json = await api(`/templates/${encodeURIComponent(key)}/clone`, { method: 'POST', body: JSON.stringify({ name: $('pbkTplName')?.value || '', destination: $('pbkTplDest')?.value || null }) });
      closeDialog();
      toast('Playbook created from the template. Test it, then turn it on.', 'success');
      openBuilder(json.data);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function blank() {
    return { name: '', description: '', trigger: { type: 'alert', events: ['created'], filters: {} }, conditions: { match: 'all', rules: [] }, steps: [], settings: { maxRunsPerHour: 60, rerunOnUpdate: false, stepTimeoutSecs: 30, maxRetries: 2 } };
  }

  function normalize(def) {
    const d = Object.assign(blank(), clone(def || {}));
    d.trigger = Object.assign({ type: 'alert', events: [], filters: {} }, d.trigger || {});
    d.trigger.filters = d.trigger.filters || {};
    d.conditions = Object.assign({ match: 'all', rules: [] }, d.conditions || {});
    d.settings = Object.assign(blank().settings, d.settings || {});
    return d;
  }

  async function openBuilder(row) {
    stopRunTimer();
    S.row = row && row.id ? row : null;
    if (row && row.id && !row.definition) {
      try { S.row = (await api(`/${encodeURIComponent(row.id)}`)).data; } catch (err) { toast(err.message, 'error'); return; }
    }
    S.draft = normalize(S.row ? S.row.definition : null);
    S.dirty = false;
    S.validation = S.row?.validation || null;
    S.dry = null;
    S.diff = null;
    S.versions = [];
    S.tab = 'builder';
    setTabButtons('playbooks');
    renderBuilder();
    validate(true);
    if (S.row) loadVersions();
  }

  function renderBuilder() {
    const d = S.draft;
    const ro = !canEdit();
    $('pbkBody').innerHTML = `
      <div class="pbk-builder ${ro ? 'is-readonly' : ''}">
        <div class="pbk-main">
          <div class="pbk-crumbs"><button type="button" class="btn-sm" data-act="back">${icon('arrow-left')} All playbooks</button>
            <span class="pbk-dim">${S.row ? `Version ${S.row.version} · ${S.row.enabled ? '<b class="pbk-on">On</b>' : 'Off'} · owner ${esc(S.row.owner)}` : 'New playbook'}</span>
            <span id="pbkDirty" class="pbk-dirty" ${S.dirty ? '' : 'hidden'}>Unsaved changes</span></div>
          <section class="pbk-card">
            <label class="pbk-field"><span>Name</span><input type="text" data-bind="name" value="${esc(d.name)}" maxlength="120" placeholder="e.g. Block brute force sources"></label>
            <label class="pbk-field"><span>What it is for (optional)</span><textarea data-bind="description" rows="2" maxlength="2000" placeholder="A sentence for your team">${esc(d.description)}</textarea></label>
          </section>
          <section class="pbk-card pbk-section"><h3><span class="pbk-num">1</span> When this happens</h3><div id="pbkTrigger">${triggerEditor()}</div></section>
          <section class="pbk-card pbk-section"><h3><span class="pbk-num">2</span> Only if <small>(optional)</small></h3><div id="pbkConditions">${conditionsEditor(d.conditions, 'conditions')}</div></section>
          <section class="pbk-card pbk-section"><h3><span class="pbk-num">3</span> Then do these steps, in order</h3><div id="pbkSteps">${stepsEditor(d.steps, 'steps', 0)}</div></section>
          <section class="pbk-card pbk-section"><details><summary><h3><span class="pbk-num">${icon('shield-halved')}</span> Safety limits</h3></summary>${settingsEditor()}</details></section>
          ${ro ? '' : `<div class="pbk-savebar">
            <input type="text" id="pbkNote" placeholder="What changed? (optional, kept in the history)" maxlength="200">
            <button type="button" class="btn-sm" data-act="validate">${icon('circle-check')} Check</button>
            <button type="button" class="btn-sm" data-act="save">${icon('floppy-disk')} Save</button>
            ${S.row?.enabled ? '' : `<button type="button" class="btn-primary btn-sm" data-act="save-enable">${icon('power-off')} Save and turn on</button>`}
          </div>`}
        </div>
        <aside class="pbk-side">
          <section class="pbk-card"><h4>${icon('code')} Insert a value</h4><p class="pbk-dim">Click a field in a step, then click a value to insert it, like <code>{{alert.ip}}</code>.</p><div id="pbkVars">${varsPanel()}</div></section>
          <section class="pbk-card"><h4>${icon('circle-check')} Check</h4><div id="pbkValidation">${validationPanel()}</div></section>
          <section class="pbk-card"><h4>${icon('flask')} Test with a past ${d.trigger.type === 'incident' ? 'incident' : 'alert'}</h4><div id="pbkDry">${dryPanel()}</div></section>
          ${S.row ? `<section class="pbk-card"><h4>${icon('clock-rotate-left')} Version history</h4><div id="pbkVersions">${versionsPanel()}</div></section>` : ''}
        </aside>
      </div>`;
    if (ro) $('pbkBody').querySelectorAll('.pbk-main input, .pbk-main select, .pbk-main textarea').forEach((el) => { el.disabled = true; });
    loadSubjects();
  }

  function chips(name, values, selected, labels) {
    return `<div class="pbk-chips">${values.map((v, i) => `<label class="pbk-chip"><input type="checkbox" data-chip="${esc(name)}" value="${esc(v)}" ${selected.includes(v) ? 'checked' : ''}><span>${esc(labels ? labels[i] : v)}</span></label>`).join('')}</div>`;
  }

  function cronText(cron) {
    const p = String(cron || '').trim().split(/\s+/);
    const f = p.length === 6 ? p.slice(1) : p;
    if (f.length !== 5) return '';
    const [m, h, dom, mon, dow] = f;
    const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
    if (p.length === 6 && /^\*\/\d+$/.test(p[0])) return `(every ${p[0].slice(2)} seconds)`;
    if (/^\*\/\d+$/.test(m) && h === '*' && dom === '*' && mon === '*' && dow === '*') return `(every ${m.slice(2)} minutes)`;
    if (/^\d+$/.test(m) && h === '*' && dom === '*') return `(every hour at :${m.padStart(2, '0')})`;
    if (/^\d+$/.test(m) && /^\d+$/.test(h) && dom === '*' && mon === '*') {
      const at = `${h.padStart(2, '0')}:${m.padStart(2, '0')} UTC`;
      if (dow === '*') return `(every day at ${at})`;
      if (/^\d$/.test(dow)) return `(every ${days[Number(dow) % 7]} at ${at})`;
    }
    return '(custom schedule, UTC)';
  }

  function triggerEditor() {
    const d = S.draft;
    const t = d.trigger;
    const f = t.filters || {};
    const types = S.catalog.triggers.map((x) => `
      <button type="button" class="pbk-trig ${x.type === t.type ? 'is-on' : ''}" data-trigger="${esc(x.type)}">
        <span>${icon(x.icon)}</span><b>${esc(x.label)}</b><small>${esc(x.help)}</small>
      </button>`).join('');
    const def = trig(t.type);
    let extra = '';
    if (def.events.length) {
      const events = t.events && t.events.length ? t.events : [def.events[0]];
      extra += `<div class="pbk-field"><span>Run when it</span>${chips('events', def.events, events, def.events.map((e) => EVENT_LABELS[e] || e))}</div>`;
    }
    if (t.type === 'schedule') {
      extra += `<label class="pbk-field"><span>Schedule (cron, UTC)</span><div class="pbk-row"><input type="text" data-bind="trigger.cron" value="${esc(t.cron || '')}" placeholder="0 8 * * *" class="pbk-mono"><span class="pbk-dim" id="pbkCronText">${esc(cronText(t.cron))}</span></div></label>
        <div class="pbk-row pbk-wrap">${CRON_PRESETS.map(([c, l]) => `<button type="button" class="btn-xs" data-cron="${esc(c)}">${esc(l)}</button>`).join('')}</div>`;
    } else if (t.type === 'manual') {
      extra += '<p class="pbk-dim">This playbook only runs when someone presses <b>Run now</b> and picks an alert or incident.</p>';
    } else if (t.type === 'incident') {
      extra += `<div class="pbk-field"><span>Severity</span>${chips('severities', SEVERITIES, f.severities || [])}</div>
        <div class="pbk-field"><span>Status (after the change)</span>${chips('statuses', INCIDENT_STATUSES, f.statuses || [])}</div>
        <label class="pbk-field"><span>Title or summary contains</span><input type="text" data-bind="trigger.filters.text" value="${esc(f.text || '')}"></label>`;
    } else {
      extra += `<div class="pbk-field"><span>Severity is any of <small>(none ticked = all)</small></span>${chips('severities', SEVERITIES, f.severities || [])}</div>
        <div class="pbk-grid2">
          <label class="pbk-field"><span>…or at least</span><select data-bind="trigger.filters.minSeverity"><option value="">any severity</option>${SEVERITIES.map((s) => `<option ${f.minSeverity === s ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
          <label class="pbk-field"><span>Rule name <small>(* wildcard, commas)</small></span><input type="text" data-bind="trigger.filters.rules" value="${esc(f.rules || '')}" placeholder="behavior.brute_force, crs_*" class="pbk-mono"></label>
          <label class="pbk-field"><span>Source IP in <small>(IPs or CIDRs)</small></span><input type="text" data-bind="trigger.filters.ips" value="${esc(f.ips || '')}" placeholder="0.0.0.0/0" class="pbk-mono"></label>
          <label class="pbk-field"><span>Service <small>(* wildcard)</small></span><input type="text" data-bind="trigger.filters.services" value="${esc(f.services || '')}" class="pbk-mono"></label>
          <label class="pbk-field"><span>MITRE technique</span><input type="text" data-bind="trigger.filters.techniques" value="${esc(f.techniques || '')}" placeholder="T1110, T1190" class="pbk-mono"></label>
          <label class="pbk-field"><span>Text contains</span><input type="text" data-bind="trigger.filters.text" value="${esc(f.text || '')}"></label>
          <label class="pbk-field"><span>Category <small>(commas)</small></span><input type="text" data-list="trigger.filters.categories" value="${esc((f.categories || []).join(', '))}" placeholder="waf, behavior, host, deception"></label>
          <label class="pbk-field"><span>Source <small>(commas)</small></span><input type="text" data-list="trigger.filters.sources" value="${esc((f.sources || []).join(', '))}" placeholder="behavioral_dna, external_monitor"></label>
        </div>
        ${t.type === 'arcade' ? `<div class="pbk-field"><span>Arcade player is</span>${chips('verdicts', VERDICTS.map((v) => v[0]), f.verdicts || [], VERDICTS.map((v) => v[1]))}</div>` : ''}`;
    }
    return `<div class="pbk-trigs">${types}</div><div class="pbk-trig-extra">${extra}</div>`;
  }

  function varOptions(selected) {
    const vars = variables();
    let html = vars.map((v) => `<option value="${esc(v.path)}" ${v.path === selected ? 'selected' : ''}>${esc(v.group)}: ${esc(v.label)}</option>`).join('');
    if (selected && !vars.some((v) => v.path === selected)) html = `<option value="${esc(selected)}" selected>${esc(selected)}</option>` + html;
    return `<option value="">choose a value…</option>${html}`;
  }

  function conditionsEditor(cond, base) {
    const ops = S.catalog.ops;
    const rows = (cond.rules || []).map((r, i) => {
      const p = `${base}.rules.${i}`;
      const noValue = ['exists', 'not_exists', 'is_true', 'is_false'].includes(r.op);
      return `<div class="pbk-cond">
        <select data-cbind="${p}.field">${varOptions(r.field)}</select>
        <select data-cbind="${p}.op">${ops.map((o) => `<option value="${o.value}" ${o.value === r.op ? 'selected' : ''}>${esc(o.label)}</option>`).join('')}</select>
        <input type="text" data-cbind="${p}.value" data-vars="1" value="${esc(typeof r.value === 'string' ? r.value : (r.value == null ? '' : JSON.stringify(r.value)))}" ${noValue ? 'hidden' : ''} placeholder="value">
        <button type="button" class="pbk-icon-btn" data-act="cond-del" data-path="${p}" title="Remove">${icon('xmark')}</button>
      </div>`;
    }).join('');
    return `${(cond.rules || []).length > 1 ? `<div class="pbk-row pbk-small">Match <select data-cbind="${base}.match"><option value="all" ${cond.match !== 'any' ? 'selected' : ''}>all of these</option><option value="any" ${cond.match === 'any' ? 'selected' : ''}>any of these</option></select></div>` : ''}
      ${rows || (base === 'conditions' ? '<p class="pbk-dim">No extra checks: every matching event runs the steps.</p>' : '')}
      <button type="button" class="btn-xs" data-act="cond-add" data-path="${base}">${icon('plus')} Add a check</button>`;
  }

  function fieldInput(f, value, p) {
    const v = value === undefined ? (f.default ?? '') : value;
    const attrs = `data-bind="${p}.params.${f.key}" data-vars="1"`;
    switch (f.type) {
      case 'textarea': return `<textarea ${attrs} rows="3">${esc(v)}</textarea>`;
      case 'json': return `<textarea ${attrs} rows="4" class="pbk-mono">${esc(typeof v === 'string' ? v : JSON.stringify(v, null, 2))}</textarea>`;
      case 'number': return `<input type="text" inputmode="numeric" ${attrs} data-num="1" value="${esc(v)}">`;
      case 'bool': return `<input type="checkbox" class="switch" data-bind="${p}.params.${f.key}" data-bool="1" ${v === true || v === 'true' ? 'checked' : ''}>`;
      case 'secret': return `<input type="password" data-bind="${p}.params.${f.key}" value="${esc(v)}" autocomplete="new-password" placeholder="${v ? '' : 'not set'}">`;
      case 'select': {
        const opts = f.options || [];
        const custom = v && !opts.some((o) => o.value === v);
        return `<select data-bind="${p}.params.${f.key}">${custom ? `<option value="${esc(v)}" selected>${esc(v)}</option>` : ''}${opts.map((o) => `<option value="${esc(o.value)}" ${o.value === v ? 'selected' : ''}>${esc(o.label)}</option>`).join('')}</select>`;
      }
      case 'destination': {
        const dests = S.catalog.destinations || [];
        if (!dests.length) return `<em class="pbk-warn">No destinations yet. Add one on the Integrations page.</em>`;
        return `<select data-bind="${p}.params.${f.key}"><option value="">choose…</option>${dests.map((d) => `<option value="${esc(d.id)}" ${d.id === v ? 'selected' : ''}>${esc(d.name)} (${esc(d.kind)})${d.enabled ? '' : ' (off)'}</option>`).join('')}</select>`;
      }
      default: return `<input type="text" ${attrs} value="${esc(v)}">`;
    }
  }

  function stepCard(s, p, n, depth) {
    if (s.action === 'branch') {
      return `<div class="pbk-step pbk-branch" data-step="${esc(p)}">
        <div class="pbk-step-head" draggable="true" data-drag="${esc(p)}">
          <span class="pbk-grip" title="Drag to reorder">${icon('grip-vertical')}</span><span class="pbk-step-n">${n}</span>
          <span class="pbk-step-icon">${icon('code-branch')}</span>
          <input type="text" class="pbk-step-name" data-bind="${p}.name" value="${esc(s.name || '')}" placeholder="If…">
          ${stepTools(p)}
        </div>
        <div class="pbk-branch-if"><b>If</b>${conditionsEditor(s.if || { match: 'all', rules: [] }, `${p}.if`)}</div>
        <div class="pbk-branch-arm"><b class="pbk-then">Then</b>${stepsEditor(s.then || [], `${p}.then`, depth + 1)}</div>
        <div class="pbk-branch-arm"><b class="pbk-else">Otherwise</b>${stepsEditor(s.else || [], `${p}.else`, depth + 1)}</div>
      </div>`;
    }
    const a = act(s.action) || { label: s.action, icon: 'question', fields: [], help: '' };
    const params = s.params || {};
    const fields = a.fields.map((f) => `<label class="pbk-field ${f.type === 'textarea' || f.type === 'json' ? 'pbk-wide' : ''}"><span>${esc(f.label)}${f.required ? '' : ' <small>(optional)</small>'}</span>${fieldInput(f, params[f.key], p)}${f.help ? `<small class="pbk-dim">${esc(f.help)}</small>` : ''}</label>`).join('');
    const outs = (a.outputs || []).length ? `<div class="pbk-outs">Later steps can use ${a.outputs.slice(0, 6).map((o) => `<code>{{steps.${esc(s.id)}.${esc(o)}}}</code>`).join(' ')}</div>` : '';
    return `<div class="pbk-step" data-step="${esc(p)}">
      <div class="pbk-step-head" draggable="true" data-drag="${esc(p)}">
        <span class="pbk-grip" title="Drag to reorder">${icon('grip-vertical')}</span><span class="pbk-step-n">${n}</span>
        <span class="pbk-step-icon">${icon(a.icon)}</span>
        <input type="text" class="pbk-step-name" data-bind="${p}.name" value="${esc(s.name || '')}" placeholder="${esc(a.label)}">
        <span class="pbk-step-kind">${esc(a.label)}</span>
        ${stepTools(p)}
      </div>
      <p class="pbk-step-help">${esc(a.help)}</p>
      <div class="pbk-step-body">${fields || '<p class="pbk-dim">Nothing to set.</p>'}</div>
      ${outs}
      <details class="pbk-adv"><summary>More options</summary>
        <div class="pbk-grid3">
          <label class="pbk-field"><span>Step id</span><input type="text" data-bind="${p}.id" value="${esc(s.id)}" class="pbk-mono" maxlength="40"></label>
          <label class="pbk-field"><span>Time limit (s)</span><input type="text" data-bind="${p}.timeoutSecs" data-num="1" value="${esc(s.timeoutSecs ?? '')}" placeholder="${esc(S.draft.settings.stepTimeoutSecs)}"></label>
          ${a.network ? `<label class="pbk-field"><span>Retries</span><input type="text" data-bind="${p}.retries" data-num="1" value="${esc(s.retries ?? '')}" placeholder="${esc(S.draft.settings.maxRetries)}"></label>` : ''}
        </div>
        <label class="pbk-check"><input type="checkbox" data-bind="${p}.continueOnError" data-bool="1" ${s.continueOnError ? 'checked' : ''}> Keep going if this step fails</label>
      </details>
    </div>`;
  }

  function stepTools(p) {
    return `<span class="pbk-step-tools">
      <button type="button" class="pbk-icon-btn" data-act="step-up" data-path="${esc(p)}" title="Move up">${icon('arrow-up')}</button>
      <button type="button" class="pbk-icon-btn" data-act="step-down" data-path="${esc(p)}" title="Move down">${icon('arrow-down')}</button>
      <button type="button" class="pbk-icon-btn" data-act="step-copy" data-path="${esc(p)}" title="Duplicate">${icon('copy')}</button>
      <button type="button" class="pbk-icon-btn pbk-danger" data-act="step-del" data-path="${esc(p)}" title="Remove">${icon('trash')}</button>
    </span>`;
  }

  function stepsEditor(steps, base, depth) {
    const list = (steps || []).map((s, i) => stepCard(s, `${base}.${i}`, i + 1, depth)).join('');
    return `<div class="pbk-steps" data-list="${esc(base)}">${list || `<p class="pbk-dim pbk-dropzone" data-dropzone="${esc(base)}">No steps yet.</p>`}</div>
      <button type="button" class="btn-sm pbk-add" data-act="step-add" data-path="${esc(base)}" data-depth="${depth}">${icon('plus')} Add a step</button>`;
  }

  function settingsEditor() {
    const s = S.draft.settings;
    return `<div class="pbk-grid2">
      <label class="pbk-field"><span>At most this many runs per hour <small>(0 = no limit)</small></span><input type="text" data-bind="settings.maxRunsPerHour" data-num="1" value="${esc(s.maxRunsPerHour)}"></label>
      <label class="pbk-field"><span>Time limit per step (s)</span><input type="text" data-bind="settings.stepTimeoutSecs" data-num="1" value="${esc(s.stepTimeoutSecs)}"></label>
      <label class="pbk-field"><span>Retries for notifications, webhooks and AI</span><input type="text" data-bind="settings.maxRetries" data-num="1" value="${esc(s.maxRetries)}"></label>
      <label class="pbk-check"><input type="checkbox" data-bind="settings.rerunOnUpdate" data-bool="1" ${s.rerunOnUpdate ? 'checked' : ''}> Run again every time the same alert changes <small class="pbk-dim">(normally once per alert per version)</small></label>
    </div>
    <p class="pbk-dim">A playbook never restarts itself from its own changes, and chains of playbooks stop after 4 hops.</p>`;
  }

  function variables() {
    const t = S.draft?.trigger?.type || 'alert';
    const base = (S.catalog?.variables?.[t] || []).slice();
    flatSteps(S.draft?.steps || []).forEach((s) => {
      const a = act(s.action);
      (a?.outputs || []).forEach((o) => base.push({ path: `steps.${s.id}.${o}`, label: `${s.name || a.label}: ${o}`, group: 'Steps' }));
      if (s.action === 'branch') base.push({ path: `steps.${s.id}.result`, label: `${s.name || 'If'}: result`, group: 'Steps' });
    });
    return base;
  }

  function varsPanel() {
    const groups = {};
    variables().forEach((v) => { (groups[v.group] = groups[v.group] || []).push(v); });
    const filters = (S.catalog.filters || []).map((f) => `<code title="${esc(f.help)}">|${esc(f.name)}</code>`).join(' ');
    return Object.entries(groups).map(([g, list]) => `<div class="pbk-vgroup"><b>${esc(g)}</b><div class="pbk-vars">${list.map((v) => `<button type="button" class="pbk-var" data-var="${esc(v.path)}" title="${esc(v.path)}">${esc(v.label)}</button>`).join('')}</div></div>`).join('')
      + `<details class="pbk-adv"><summary>Formatting</summary><p class="pbk-dim">Add a filter after a value: <code>{{alert.severity|upper}}</code>, <code>{{alert.ip|default:"unknown"}}</code>. Missing values become empty.</p><p>${filters}</p></details>`;
  }

  function validationPanel() {
    const v = S.validation;
    if (!v) return '<p class="pbk-dim">Checking…</p>';
    const errors = v.errors || [];
    const warnings = v.warnings || [];
    if (!errors.length && !warnings.length) return `<p class="pbk-ok">${icon('circle-check')} Ready to run.</p>`;
    const line = (p, cls) => `<li class="${cls}">${p.path ? `<code>${esc(p.path)}</code> ` : ''}${esc(p.message)}</li>`;
    return `<ul class="pbk-issues">${errors.map((p) => line(p, 'pbk-err')).join('')}${warnings.map((p) => line(p, 'pbk-wrn')).join('')}</ul>`;
  }

  function subjectSelect() {
    const t = S.draft.trigger.type;
    const useIncident = t === 'incident';
    const list = useIncident ? S.incidents : S.alerts;
    if (list == null) return '<p class="pbk-dim">Loading…</p>';
    if (!list.length) return `<p class="pbk-dim">No ${useIncident ? 'incidents' : 'alerts'} yet to test with.</p>`;
    return `<select id="pbkDrySubject" data-kind="${useIncident ? 'incident' : 'alert'}">${list.map((x) => `<option value="${esc(x.id)}">[${esc((x.severity || '').toUpperCase())}] ${esc((x.title || x.id).slice(0, 90))}${x.ipAddress ? ` · ${esc(x.ipAddress)}` : ''}</option>`).join('')}</select>`;
  }

  function dryPanel() {
    const t = S.draft.trigger.type;
    const noSubject = t === 'schedule';
    return `<p class="pbk-dim">A test shows what every step would do. Nothing is blocked, sent or changed.</p>
      ${noSubject ? '' : `<div id="pbkDrySel">${subjectSelect()}</div>`}
      <button type="button" class="btn-primary btn-sm" data-act="dry-run" ${canRun() ? '' : 'disabled'}>${icon('flask')} Run a test</button>
      <div id="pbkDryOut">${S.dry ? dryResult(S.dry) : ''}</div>`;
  }

  function dryResult(res) {
    if (!res.ok) return `<p class="pbk-err">Fix the errors above first.</p>`;
    const run = res.run;
    return `<div class="pbk-dry-head">${badge(run.status)} ${res.triggerMatches ? '<span class="pbk-ok">The trigger matches this input.</span>' : '<span class="pbk-wrn">The trigger would not match this input.</span>'}</div>
      ${run.error ? `<p class="pbk-err">${esc(run.error)}</p>` : ''}${timeline(run.steps || [])}`;
  }

  async function loadSubjects() {
    if (S.draft?.trigger?.type === 'schedule') return;
    const isIncident = S.draft?.trigger?.type === 'incident';
    if ((isIncident ? S.incidents : S.alerts) != null) return;
    try {
      const res = await fetch(isIncident ? '/api/incidents?limit=50' : '/api/alerts?limit=50&view=soc', { credentials: 'same-origin' });
      const json = await res.json();
      const items = (json.items || []).map((x) => ({ id: x.id, title: x.title, severity: x.severity, ipAddress: x.ipAddress }));
      if (isIncident) S.incidents = items; else S.alerts = items;
    } catch {
      if (isIncident) S.incidents = []; else S.alerts = [];
    }
    const sel = $('pbkDrySel');
    if (sel) sel.innerHTML = subjectSelect();
  }

  function versionsPanel() {
    if (!S.versions.length) return '<p class="pbk-dim">Loading…</p>';
    return `<ul class="pbk-versions">${S.versions.map((v) => `<li>
      <div><b>v${v.version}</b> <span class="pbk-dim">${esc(ago(v.createdAt))} by ${esc(v.author)}</span>${v.note ? `<div class="pbk-dim">${esc(v.note)}</div>` : ''}</div>
      <span class="pbk-row"><button type="button" class="btn-xs" data-act="diff" data-v="${v.version}">Compare</button>${canEdit() && v.version !== S.row.version ? `<button type="button" class="btn-xs" data-act="restore" data-v="${v.version}">Restore</button>` : ''}</span>
    </li>`).join('')}</ul>${S.diff ? diffView(S.diff) : ''}`;
  }

  function diffLines(a, b) {
    const x = a.split('\n').slice(0, 1500);
    const y = b.split('\n').slice(0, 1500);
    const n = x.length;
    const m = y.length;
    const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = x[i] === y[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    const out = [];
    let i = 0; let j = 0;
    while (i < n && j < m) {
      if (x[i] === y[j]) { out.push([' ', x[i]]); i++; j++; } else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push(['-', x[i++]]); } else { out.push(['+', y[j++]]); }
    }
    while (i < n) out.push(['-', x[i++]]);
    while (j < m) out.push(['+', y[j++]]);
    return out;
  }

  function diffView(diff) {
    const lines = diffLines(diff.from, diff.to);
    const changed = lines.filter((l) => l[0] !== ' ').length;
    const keep = new Set();
    lines.forEach((l, i) => { if (l[0] !== ' ') for (let k = Math.max(0, i - 2); k <= Math.min(lines.length - 1, i + 2); k++) keep.add(k); });
    let last = -1;
    const body = lines.map((l, i) => {
      if (!keep.has(i)) return '';
      const gap = last >= 0 && i > last + 1 ? '<div class="pbk-d-gap">⋯</div>' : '';
      last = i;
      return `${gap}<div class="pbk-d-${l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : 'same'}">${esc(l[0])} ${esc(l[1])}</div>`;
    }).join('');
    return `<div class="pbk-diff"><div class="pbk-dim">${esc(diff.label)} · ${changed} changed line${changed === 1 ? '' : 's'}</div>${changed ? `<pre>${body}</pre>` : '<p class="pbk-dim">No differences.</p>'}</div>`;
  }

  async function loadVersions() {
    try {
      const json = await api(`/${encodeURIComponent(S.row.id)}/versions`);
      S.versions = json.items || [];
    } catch (err) { S.versions = []; }
    const el = $('pbkVersions');
    if (el) el.innerHTML = versionsPanel();
  }

  function showDiff(version) {
    const v = S.versions.find((x) => x.version === Number(version));
    if (!v) return;
    S.diff = { label: `v${v.version} → your current draft`, from: JSON.stringify(v.definition, null, 2), to: JSON.stringify(cleanDraft(), null, 2) };
    $('pbkVersions').innerHTML = versionsPanel();
  }

  async function restore(version) {
    if (!window.confirm(`Restore version ${version}? It is saved as a new version.`)) return;
    try {
      const json = await api(`/${encodeURIComponent(S.row.id)}/versions/${version}/restore`, { method: 'POST', body: '{}' });
      toast(`Restored version ${version}`, 'success');
      openBuilder(json.data);
    } catch (err) { toast(err.message, 'error'); }
  }

  function cleanDraft() {
    const d = clone(S.draft);
    const fix = (steps) => (steps || []).forEach((s) => {
      if (s.action === 'branch') { s.then = s.then || []; s.else = s.else || []; fix(s.then); fix(s.else); delete s.params; } else { delete s.then; delete s.else; delete s.if; }
      ['timeoutSecs', 'retries'].forEach((k) => { if (s[k] === '' || s[k] == null) delete s[k]; });
    });
    fix(d.steps);
    return d;
  }

  let validateTimer = null;
  function validate(now) {
    clearTimeout(validateTimer);
    validateTimer = setTimeout(async () => {
      if (!S.draft) return;
      try {
        const json = await api('/validate', { method: 'POST', body: JSON.stringify({ definition: cleanDraft() }) });
        S.validation = json.data;
      } catch (err) {
        S.validation = { errors: [{ path: '', message: err.message }], warnings: [] };
      }
      const el = $('pbkValidation');
      if (el) el.innerHTML = validationPanel();
    }, now ? 0 : 500);
  }

  function markDirty() {
    S.dirty = true;
    const el = $('pbkDirty');
    if (el) el.hidden = false;
    validate(false);
  }

  function refresh(part) {
    if (part === 'trigger') { $('pbkTrigger').innerHTML = triggerEditor(); }
    if (part === 'conditions' || part === 'all') $('pbkConditions').innerHTML = conditionsEditor(S.draft.conditions, 'conditions');
    if (part === 'steps' || part === 'all') $('pbkSteps').innerHTML = stepsEditor(S.draft.steps, 'steps', 0);
    $('pbkVars').innerHTML = varsPanel();
  }

  function parentList(path) {
    const keys = path.split('.');
    const index = Number(keys.pop());
    return { list: getPath(S.draft, keys.join('.')), index, base: keys.join('.') };
  }

  function uniqueId(action) {
    const used = new Set(flatSteps(S.draft.steps).map((s) => s.id));
    const stem = { set_alert_status: 'status', create_incident: 'incident', ai_investigate: 'ai', enrich_ip: 'enrich', block_ip: 'block', branch: 'check' }[action] || action.replace(/_.*/, '');
    let id = stem;
    let n = 2;
    while (used.has(id)) id = `${stem}${n++}`;
    return id;
  }

  function addStepPicker(path, depth) {
    const groups = {};
    S.catalog.actions.forEach((a) => { (groups[a.group] = groups[a.group] || []).push(a); });
    dialog(`<h3>${icon('plus')} Add a step</h3>
      <div class="pbk-picker">
        ${Object.entries(groups).map(([g, list]) => `<div><h5>${esc(g)}</h5>${list.map((a) => `<button type="button" class="pbk-pick" data-act="pick" data-action="${esc(a.key)}" data-path="${esc(path)}"><span>${icon(a.icon)}</span><b>${esc(a.label)}</b><small>${esc(a.help)}</small></button>`).join('')}</div>`).join('')}
        ${depth < 3 ? `<div><h5>Decide</h5><button type="button" class="pbk-pick" data-act="pick" data-action="branch" data-path="${esc(path)}"><span>${icon('code-branch')}</span><b>If / otherwise</b><small>Do different things depending on a value, for example the result of an approval or a lookup.</small></button></div>` : ''}
      </div>
      <div class="pbk-row pbk-end"><button type="button" class="btn-sm" data-act="close-dialog">Cancel</button></div>`, 'wide');
  }

  function pickAction(action, path) {
    const list = getPath(S.draft, path);
    const id = uniqueId(action);
    if (action === 'branch') {
      list.push({ id, name: '', action: 'branch', if: { match: 'all', rules: [] }, then: [], else: [] });
    } else {
      const a = act(action);
      const params = {};
      (a.fields || []).forEach((f) => { if (f.default != null) params[f.key] = f.type === 'number' ? Number(f.default) : f.type === 'bool' ? f.default === 'true' : f.default; });
      list.push({ id, name: '', action, params });
    }
    closeDialog();
    refresh('steps');
    markDirty();
    const cards = document.querySelectorAll(`[data-list="${CSS.escape(path)}"] > .pbk-step`);
    cards[cards.length - 1]?.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  function moveStep(path, delta) {
    const { list, index } = parentList(path);
    const to = index + delta;
    if (!list || to < 0 || to >= list.length) return;
    const [item] = list.splice(index, 1);
    list.splice(to, 0, item);
    refresh('steps');
    markDirty();
  }

  function onDragStart(e) {
    const head = e.target.closest?.('[data-drag]');
    if (!head || !canEdit()) return;
    S.drag = head.dataset.drag;
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', S.drag);
  }

  function dropTarget(e) {
    const step = e.target.closest?.('.pbk-step');
    if (!S.drag || !step) return null;
    const p = step.dataset.step;
    const a = S.drag.split('.'); const b = p.split('.');
    a.pop(); b.pop();
    if (a.join('.') !== b.join('.') || p === S.drag) return null;
    return { el: step, path: p };
  }

  function onDragOver(e) {
    const t = dropTarget(e);
    if (!t) return;
    e.preventDefault();
    document.querySelectorAll('.pbk-drop').forEach((x) => x.classList.remove('pbk-drop'));
    t.el.classList.add('pbk-drop');
  }

  function onDrop(e) {
    const t = dropTarget(e);
    if (!t) return;
    e.preventDefault();
    const from = parentList(S.drag);
    const to = parentList(t.path);
    const [item] = from.list.splice(from.index, 1);
    from.list.splice(to.index, 0, item);
    S.drag = null;
    refresh('steps');
    markDirty();
  }

  function insertVar(path) {
    const el = S.focus && document.body.contains(S.focus) ? S.focus : null;
    const token = `{{${path}}}`;
    if (!el) { toast('Click a text field in a step first', 'info'); return; }
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? el.value.length;
    el.value = el.value.slice(0, start) + token + el.value.slice(end);
    el.focus();
    el.setSelectionRange(start + token.length, start + token.length);
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function bindValue(el) {
    if (el.dataset.bool) return el.checked;
    if (el.dataset.num) {
      const raw = el.value.trim();
      if (raw === '') return '';
      return /^-?\d+(\.\d+)?$/.test(raw) ? Number(raw) : raw;
    }
    return el.value;
  }

  function onInput(e) {
    const el = e.target;
    if (!S.draft) return;
    if (el.dataset.bind && el.tagName !== 'SELECT' && !el.dataset.bool) {
      setPath(S.draft, el.dataset.bind, bindValue(el));
      if (el.dataset.bind === 'trigger.cron') { const t = $('pbkCronText'); if (t) t.textContent = cronText(el.value); }
      if (el.dataset.bind.endsWith('.id') || el.dataset.bind.endsWith('.name')) $('pbkVars').innerHTML = varsPanel();
      markDirty();
    } else if (el.dataset.cbind && el.tagName === 'INPUT') {
      setPath(S.draft, el.dataset.cbind, el.value);
      markDirty();
    } else if (el.dataset.list) {
      setPath(S.draft, el.dataset.list, el.value.split(',').map((x) => x.trim()).filter(Boolean));
      markDirty();
    }
  }

  function onChange(e) {
    const el = e.target;
    if (el.dataset.enable) return toggleEnable(el.dataset.enable, el.checked, el);
    if (!S.draft) return;
    if (el.dataset.bind && (el.tagName === 'SELECT' || el.dataset.bool)) {
      setPath(S.draft, el.dataset.bind, bindValue(el));
      markDirty();
    } else if (el.dataset.cbind && el.tagName === 'SELECT') {
      setPath(S.draft, el.dataset.cbind, el.value);
      markDirty();
      if (el.dataset.cbind.endsWith('.op')) {
        const input = el.parentElement.querySelector('input[data-cbind]');
        if (input) input.hidden = ['exists', 'not_exists', 'is_true', 'is_false'].includes(el.value);
      }
    } else if (el.dataset.chip) {
      const name = el.dataset.chip;
      const box = el.closest('.pbk-chips');
      const values = [...box.querySelectorAll('input:checked')].map((x) => x.value);
      if (name === 'events') S.draft.trigger.events = values;
      else setPath(S.draft, `trigger.filters.${name}`, values);
      markDirty();
    }
  }

  async function toggleEnable(id, enabled, el) {
    try {
      await api(`/${encodeURIComponent(id)}/enable`, { method: 'POST', body: JSON.stringify({ enabled }) });
      toast(enabled ? 'Playbook is on' : 'Playbook is off', 'success');
      if (S.tab === 'playbooks') loadList();
    } catch (err) {
      el.checked = !enabled;
      toast(err.message, 'error');
    }
  }

  async function save(enable) {
    const def = cleanDraft();
    const note = $('pbkNote')?.value || '';
    try {
      let json;
      if (S.row) {
        json = await api(`/${encodeURIComponent(S.row.id)}`, { method: 'PUT', body: JSON.stringify({ definition: def, note }) });
        if (enable) json = await api(`/${encodeURIComponent(S.row.id)}/enable`, { method: 'POST', body: JSON.stringify({ enabled: true }) }).then(() => api(`/${encodeURIComponent(S.row.id)}`));
      } else {
        json = await api('', { method: 'POST', body: JSON.stringify({ definition: def, enabled: !!enable }) });
      }
      S.dirty = false;
      toast(enable ? 'Saved and turned on' : `Saved as version ${json.data.version}`, 'success');
      openBuilder(json.data);
    } catch (err) {
      if (err.validation) { S.validation = err.validation; $('pbkValidation').innerHTML = validationPanel(); }
      toast(err.message, 'error');
    }
  }

  async function dryRun() {
    const out = $('pbkDryOut');
    const sel = $('pbkDrySubject');
    const body = { definition: cleanDraft(), playbookId: S.row?.id || null };
    if (sel) body[sel.dataset.kind === 'incident' ? 'incidentId' : 'alertId'] = sel.value;
    out.innerHTML = `<p class="pbk-dim">${icon('spinner')} Testing…</p>`;
    try {
      const json = await api('/dry-run', { method: 'POST', body: JSON.stringify(body) });
      S.dry = json.data;
      if (!json.data.ok) { S.validation = json.data.validation; $('pbkValidation').innerHTML = validationPanel(); }
      out.innerHTML = dryResult(S.dry);
    } catch (err) {
      out.innerHTML = `<p class="pbk-err">${esc(err.message)}</p>`;
    }
  }

  function timeline(steps) {
    if (!steps.length) return '<p class="pbk-dim">No steps ran.</p>';
    return `<ol class="pbk-tl">${steps.map((s, i) => {
      const a = act(s.action);
      const label = s.name || a?.label || (s.action === 'branch' ? 'If' : s.action);
      const io = (s.input && Object.keys(s.input).length) || (s.output && Object.keys(s.output || {}).length);
      return `<li class="pbk-tl-item pbk-t-${esc(s.status)}">
        <span class="pbk-tl-dot">${icon(a?.icon || (s.action === 'branch' ? 'code-branch' : 'circle'))}</span>
        <div class="pbk-tl-body">
          <div class="pbk-tl-head"><b>${esc(label)}</b>${badge(s.status)}<span class="pbk-dim">${esc(fmtDur(s.durationMs))}${s.attempts > 1 ? ` · ${s.attempts} attempts` : ''}</span></div>
          <div class="pbk-tl-sum">${esc(s.summary || '')}</div>
          ${s.error ? `<div class="pbk-err">${esc(s.error)}</div>` : ''}
          ${s.input && s.input._missing ? `<div class="pbk-wrn">Empty values: ${s.input._missing.map((m) => `<code>${esc(m)}</code>`).join(' ')}</div>` : ''}
          ${io ? `<details class="pbk-adv"><summary>Details</summary><div class="pbk-io"><div><b>Input</b><pre>${esc(JSON.stringify(s.input, null, 2))}</pre></div><div><b>Output</b><pre>${esc(JSON.stringify(s.output, null, 2))}</pre></div></div></details>` : ''}
        </div>
        <span class="pbk-tl-n">${i + 1}</span>
      </li>`;
    }).join('')}</ol>`;
  }

  async function loadRuns() {
    const f = S.runFilter;
    const q = new URLSearchParams({ limit: '100' });
    if (f.playbookId) q.set('playbookId', f.playbookId);
    if (f.status) q.set('status', f.status);
    if (!S.list.length) { try { S.list = (await api('')).items || []; } catch { S.list = []; } }
    let items = [];
    try { items = (await api(`/runs?${q}`)).items || []; } catch (err) { $('pbkBody').innerHTML = `<div class="pbk-empty pbk-error">${esc(err.message)}</div>`; return; }
    if (S.tab !== 'runs') return;
    S.runs = items;
    $('pbkBody').innerHTML = `
      <div class="pbk-row pbk-filters">
        <select id="pbkRunPlaybook" data-runfilter="playbookId"><option value="">All playbooks</option>${S.list.map((p) => `<option value="${esc(p.id)}" ${p.id === f.playbookId ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select>
        <select data-runfilter="status"><option value="">Any status</option>${['succeeded', 'failed', 'waiting_approval', 'waiting', 'running', 'rejected', 'cancelled'].map((s) => `<option value="${s}" ${s === f.status ? 'selected' : ''}>${esc(STATUS_LABEL[s])}</option>`).join('')}</select>
        <button type="button" class="btn-sm" data-act="runs-refresh">${icon('sync')} Refresh</button>
      </div>
      <div class="pbk-runs-wrap">
        <div class="pbk-runs">${items.length ? items.map((r) => `
          <button type="button" class="pbk-run ${r.id === S.runId ? 'is-on' : ''}" data-run="${esc(r.id)}">
            ${badge(r.status)}<b>${esc(r.playbookName)}</b>
            <span class="pbk-dim">${esc(r.triggerKind)}${r.triggerEvent ? ` · ${esc(r.triggerEvent)}` : ''} · v${r.version}</span>
            <span class="pbk-dim pbk-right">${esc(ago(r.createdAt))}${r.durationMs != null ? ` · ${esc(fmtDur(r.durationMs))}` : ''}</span>
          </button>`).join('') : '<p class="pbk-dim pbk-pad">No runs yet.</p>'}</div>
        <div class="pbk-run-detail" id="pbkRunDetail">${S.runId ? '' : '<p class="pbk-dim pbk-pad">Pick a run to see each step.</p>'}</div>
      </div>`;
    document.querySelectorAll('[data-runfilter]').forEach((el) => el.addEventListener('change', () => { S.runFilter[el.dataset.runfilter] = el.value; loadRuns(); }));
    if (S.runId) showRun(S.runId);
  }

  function stopRunTimer() {
    if (S.runTimer) { clearTimeout(S.runTimer); S.runTimer = null; }
  }

  async function showRun(id) {
    stopRunTimer();
    S.runId = id;
    document.querySelectorAll('.pbk-run').forEach((b) => b.classList.toggle('is-on', b.dataset.run === id));
    const el = $('pbkRunDetail');
    if (!el) return;
    let run;
    try { run = (await api(`/runs/${encodeURIComponent(id)}`)).data; } catch (err) { el.innerHTML = `<p class="pbk-err">${esc(err.message)}</p>`; return; }
    S.run = run;
    const subject = run.subjectType ? `${run.subjectType} <code>${esc((run.subjectId || '').slice(0, 8))}</code>` : 'no alert or incident';
    const alert = run.context?.alert;
    const pending = (run.approvals || []).find((a) => a.status === 'pending');
    el.innerHTML = `
      <div class="pbk-run-top">
        <div><h3>${esc(run.playbookName)} <small class="pbk-dim">v${run.version}</small></h3>
        <div class="pbk-dim">${badge(run.status)} started by ${esc(run.startedBy)} · ${esc(new Date(run.createdAt).toLocaleString())} · ${subject}${run.durationMs != null ? ` · took ${esc(fmtDur(run.durationMs))}` : ''}</div></div>
        ${!FINAL.includes(run.status) && canRun() ? `<button type="button" class="btn-sm pbk-danger" data-act="cancel-run" data-id="${esc(run.id)}">${icon('stop')} Cancel</button>` : ''}
      </div>
      ${alert && alert.title ? `<div class="pbk-subject">${icon('bell')} <b>${esc(alert.title)}</b> <span class="pbk-sev pbk-sev-${esc(alert.severity)}">${esc(alert.severity)}</span> ${alert.ip ? `<code>${esc(alert.ip)}</code>` : ''}</div>` : ''}
      ${run.error ? `<div class="pbk-err pbk-pad">${esc(run.error)}</div>` : ''}
      ${pending ? `<div class="pbk-approval-inline">${approvalCard(pending, run)}</div>` : ''}
      ${run.status === 'waiting' && run.resumeAt ? `<p class="pbk-wrn">Waiting until ${esc(new Date(run.resumeAt).toLocaleString())}</p>` : ''}
      ${timeline(run.steps || [])}`;
    if (!FINAL.includes(run.status)) S.runTimer = setTimeout(() => { if (S.runId === id && $('pbkRunDetail')) showRun(id); }, 1500);
  }

  function approvalCard(a, run) {
    const al = a.alert || run?.context?.alert || {};
    const pending = a.status === 'pending';
    return `<div class="pbk-appr ${pending ? 'is-pending' : ''}" data-approval="${esc(a.id)}">
      <div class="pbk-appr-head">${icon('user-check')} <b>${esc(a.playbookName)}</b> ${pending ? `<span class="pbk-dim">answer within ${esc(ago(a.expiresAt).replace('in ', ''))} (then ${a.onTimeout === 'approve' ? 'approved' : 'rejected'} automatically)</span>` : badge(a.status === 'expired' ? 'rejected' : a.status)}</div>
      <p class="pbk-appr-msg">${esc(a.message)}</p>
      ${al.title ? `<div class="pbk-dim">${icon('bell')} ${esc(al.title)} ${al.ip ? `<code>${esc(al.ip)}</code>` : ''} ${al.severity ? `<span class="pbk-sev pbk-sev-${esc(al.severity)}">${esc(al.severity)}</span>` : ''}</div>` : ''}
      ${pending && canRun() ? `<textarea rows="2" placeholder="Comment (optional)" data-comment="${esc(a.id)}"></textarea>
        <div class="pbk-row"><button type="button" class="btn-primary btn-sm" data-act="approve" data-id="${esc(a.id)}">${icon('check')} Approve</button><button type="button" class="btn-sm pbk-danger" data-act="reject" data-id="${esc(a.id)}">${icon('xmark')} Reject</button>
        <button type="button" class="btn-sm" data-act="open-run" data-id="${esc(a.runId)}">${icon('list')} See the run</button></div>`
        : `<div class="pbk-dim">${a.decidedBy ? `${esc(a.decidedBy)} · ${esc(ago(a.decidedAt))}` : ''}${a.comment ? ` · “${esc(a.comment)}”` : ''} <button type="button" class="btn-xs" data-act="open-run" data-id="${esc(a.runId)}">See the run</button></div>`}
    </div>`;
  }

  async function loadApprovals() {
    let pending = []; let recent = [];
    try {
      const p = await api('/approvals?status=pending');
      pending = p.items || [];
      setPending(p.pending || 0);
      recent = ((await api('/approvals?status=all&limit=30')).items || []).filter((a) => a.status !== 'pending');
    } catch (err) { $('pbkBody').innerHTML = `<div class="pbk-empty pbk-error">${esc(err.message)}</div>`; return; }
    if (S.tab !== 'approvals') return;
    $('pbkBody').innerHTML = `
      <h3 class="pbk-h">Waiting for you <span class="pbk-dim">(${pending.length})</span></h3>
      ${pending.length ? `<div class="pbk-appr-list">${pending.map((a) => approvalCard(a)).join('')}</div>` : '<p class="pbk-empty-small">Nothing to approve. Playbooks with an “Ask for approval” step pause here.</p>'}
      <h3 class="pbk-h">Decided recently</h3>
      ${recent.length ? `<div class="pbk-appr-list">${recent.map((a) => approvalCard(a)).join('')}</div>` : '<p class="pbk-dim">None yet.</p>'}`;
  }

  async function decide(id, decision) {
    const comment = document.querySelector(`[data-comment="${CSS.escape(id)}"]`)?.value || '';
    try {
      await api(`/approvals/${encodeURIComponent(id)}`, { method: 'POST', body: JSON.stringify({ decision, comment }) });
      toast(decision === 'approve' ? 'Approved: the run continues' : 'Rejected', decision === 'approve' ? 'success' : 'info');
      pollPending();
      if (S.tab === 'approvals') loadApprovals(); else if (S.runId) showRun(S.runId);
    } catch (err) { toast(err.message, 'error'); }
  }

  function setPending(n) {
    S.pending = n;
    const b = $('playbookBadge');
    if (b) { b.textContent = String(n); b.style.display = n ? '' : 'none'; }
    const c = $('pbkApprovalCount');
    if (c) { c.textContent = String(n); c.hidden = !n; }
  }

  async function pollPending() {
    try {
      const res = await fetch('/api/playbooks/approvals?status=pending&limit=1', { credentials: 'same-origin' });
      if (!res.ok) return;
      const json = await res.json();
      setPending(json.pending || 0);
    } catch {}
  }

  async function runDialog(id) {
    const p = S.list.find((x) => x.id === id) || { id, name: 'Playbook', triggerKind: 'alert' };
    const useIncident = p.triggerKind === 'incident';
    if (!S.draft) S.draft = { trigger: { type: p.triggerKind } };
    const prev = S.draft;
    S.draft = { trigger: { type: p.triggerKind } };
    await loadSubjects();
    const select = subjectSelect();
    S.draft = prev && prev.steps ? prev : null;
    dialog(`<h3>${icon('play')} Run “${esc(p.name)}” now</h3>
      ${p.triggerKind === 'schedule' ? '<p>This runs the scheduled steps once, right now.</p>' : `<label class="pbk-field"><span>${useIncident ? 'Incident' : 'Alert'} to work on</span>${select.replace('id="pbkDrySubject"', 'id="pbkRunSubject"')}</label>`}
      <p class="pbk-dim">This is a real run: blocks, notifications and changes happen. Use “Run a test” in the editor to rehearse.</p>
      <div class="pbk-row pbk-end"><button type="button" class="btn-sm" data-act="close-dialog">Cancel</button><button type="button" class="btn-primary btn-sm" data-act="run-confirm" data-id="${esc(id)}">${icon('play')} Run</button></div>`);
  }

  async function runConfirm(id) {
    const sel = $('pbkRunSubject');
    const body = {};
    if (sel && sel.value) body[sel.dataset.kind === 'incident' ? 'incidentId' : 'alertId'] = sel.value;
    try {
      const json = await api(`/${encodeURIComponent(id)}/run`, { method: 'POST', body: JSON.stringify(body) });
      closeDialog();
      toast('Run started', 'success');
      S.runId = json.data.id;
      S.runFilter = { playbookId: id, status: '' };
      showTab('runs');
    } catch (err) { toast(err.message, 'error'); }
  }

  function dialog(html, cls) {
    const d = $('pbkDialog');
    d.innerHTML = `<div class="pbk-dialog-box ${cls || ''}" role="dialog" aria-modal="true">${html}</div>`;
    d.hidden = false;
    d.querySelector('input, select, button')?.focus();
  }

  function closeDialog() {
    const d = $('pbkDialog');
    d.hidden = true;
    d.innerHTML = '';
  }

  async function onClick(e) {
    const tabBtn = e.target.closest('.pbk-tabs button');
    if (tabBtn) return showTab(tabBtn.dataset.tab);
    const go = e.target.closest('[data-tab-go]');
    if (go) return showTab(go.dataset.tabGo);
    if (e.target.id === 'pbkDialog') return closeDialog();
    if (e.target.closest('#pbkNew')) { S.draft = null; return openBuilder(null); }
    const trigBtn = e.target.closest('[data-trigger]');
    if (trigBtn && S.draft && canEdit()) {
      const type = trigBtn.dataset.trigger;
      const before = S.draft.trigger.type;
      S.draft.trigger = { type, events: trig(type).events.length ? [trig(type).events[0]] : [], filters: {}, cron: type === 'schedule' ? (S.draft.trigger.cron || '0 8 * * *') : undefined };
      refresh('trigger');
      if ((before === 'incident') !== (type === 'incident') || type === 'schedule' || before === 'schedule') { $('pbkDry').innerHTML = dryPanel(); loadSubjects(); }
      return markDirty();
    }
    const cronBtn = e.target.closest('[data-cron]');
    if (cronBtn && S.draft) { S.draft.trigger.cron = cronBtn.dataset.cron; refresh('trigger'); return markDirty(); }
    const v = e.target.closest('[data-var]');
    if (v) return insertVar(v.dataset.var);
    const runBtn = e.target.closest('[data-run]');
    if (runBtn) return showRun(runBtn.dataset.run);
    const b = e.target.closest('[data-act]');
    if (!b) return;
    const id = b.dataset.id;
    const path = b.dataset.path;
    switch (b.dataset.act) {
      case 'new': S.draft = null; return openBuilder(null);
      case 'edit': return openBuilder({ id });
      case 'back': return showTab('playbooks');
      case 'run': return runDialog(id);
      case 'run-confirm': return runConfirm(id);
      case 'runs': S.runFilter = { playbookId: id, status: '' }; S.runId = null; return showTab('runs');
      case 'runs-refresh': return loadRuns();
      case 'delete': {
        const p = S.list.find((x) => x.id === id);
        if (!window.confirm(`Delete “${p?.name || 'this playbook'}”? Its run history stays.`)) return;
        try { await api(`/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Deleted', 'success'); loadList(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
      case 'use-template': return useTemplate(b.dataset.key);
      case 'clone-template': return cloneTemplate(b.dataset.key);
      case 'close-dialog': return closeDialog();
      case 'validate': validate(true); return toast('Checked: see the panel on the right', 'info');
      case 'save': return save(false);
      case 'save-enable': return save(true);
      case 'dry-run': return dryRun();
      case 'cond-add': {
        const cond = getPath(S.draft, path) || {};
        cond.rules = cond.rules || [];
        cond.rules.push({ field: '', op: 'eq', value: '' });
        if (!cond.match) cond.match = 'all';
        setPath(S.draft, path, cond);
        refresh(path === 'conditions' ? 'conditions' : 'steps');
        return markDirty();
      }
      case 'cond-del': {
        const { list, index } = parentList(path);
        list.splice(index, 1);
        refresh(path.startsWith('conditions') ? 'conditions' : 'steps');
        return markDirty();
      }
      case 'step-add': return addStepPicker(path, Number(b.dataset.depth || 0));
      case 'pick': return pickAction(b.dataset.action, path);
      case 'step-up': return moveStep(path, -1);
      case 'step-down': return moveStep(path, 1);
      case 'step-del': {
        if (!window.confirm('Remove this step?')) return;
        const { list, index } = parentList(path);
        list.splice(index, 1);
        refresh('steps');
        return markDirty();
      }
      case 'step-copy': {
        const { list, index } = parentList(path);
        const copy = clone(list[index]);
        const reid = (s) => { s.id = uniqueId(s.action); (s.then || []).forEach(reid); (s.else || []).forEach(reid); };
        list.splice(index + 1, 0, copy);
        reid(copy);
        refresh('steps');
        return markDirty();
      }
      case 'diff': return showDiff(b.dataset.v);
      case 'restore': return restore(b.dataset.v);
      case 'approve': return decide(id, 'approve');
      case 'reject': return decide(id, 'reject');
      case 'open-run': S.runId = id; S.runFilter = { playbookId: '', status: '' }; return showTab('runs');
      case 'cancel-run':
        if (!window.confirm('Cancel this run? Steps already done are not undone.')) return;
        try { await api(`/runs/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: '{}' }); toast('Run cancelled', 'info'); showRun(id); pollPending(); } catch (err) { toast(err.message, 'error'); }
        return;
      default:
    }
  }

  function boot() {
    const page = $('page-playbooks');
    if (!page) return;
    const check = () => { if (page.classList.contains('active')) activate(); else { stopRunTimer(); if ($('pbkDialog') && !$('pbkDialog').hidden) closeDialog(); } };
    new MutationObserver(check).observe(page, { attributes: true, attributeFilter: ['class'] });
    check();
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !$('pbkDialog')?.hidden) closeDialog(); });
    pollPending();
    setInterval(() => { if (!document.hidden) pollPending(); }, 20000);
  }

  window.SymbiotePlaybooks = { activate, pollPending };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
