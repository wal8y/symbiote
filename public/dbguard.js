(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const SEV = ['critical', 'high', 'medium', 'low', 'info'];
  const POLL_MS = 10000;
  let timer = null;
  let busy = false;
  let targets = [];

  async function api(path, opts = {}) {
    const res = await fetch(`/api/core/${path}`, {
      credentials: 'include',
      headers: opts.body ? { 'Content-Type': 'application/json' } : undefined,
      ...opts,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) {
      const err = new Error(json.error || `HTTP ${res.status}`);
      err.code = json.code;
      throw err;
    }
    return json.data;
  }

  const when = (iso) => (iso ? new Date(iso).toLocaleString() : 'never');

  function banner(message) {
    const el = $('dgBanner');
    if (!el) return;
    el.hidden = !message;
    el.innerHTML = message || '';
  }

  function renderTargets() {
    const el = $('dgTargets');
    const filter = $('dgFilterDb');
    const keep = filter.value;
    filter.innerHTML = '<option value="">All databases</option>' + targets.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join('');
    filter.value = targets.some((t) => t.name === keep) ? keep : '';
    if (!targets.length) {
      el.innerHTML = '<div class="dg-empty">No databases yet. Connect one to audit its security settings, version, privileges and indexes.</div>';
      return;
    }
    el.innerHTML = targets.map((t) => {
      const o = t.open || {};
      const pills = SEV.slice(0, 4).map((s) => (o[s] ? `<span class="dg-sev dg-sev-${s}">${o[s]} ${s}</span>` : '')).join('');
      return `<div class="dg-target" data-name="${esc(t.name)}">
        <div class="dg-target-head">
          <b>${esc(t.name)}</b>
          <span class="dg-engine">${esc(t.engine)} ${esc(t.version || '')}</span>
          ${t.last_error ? '<span class="dg-sev dg-sev-high">unreachable</span>' : ''}
        </div>
        <code class="dg-dsn">${esc(t.display)}</code>
        <div class="dg-dim">as ${esc(t.db_user || '?')} · last audit ${esc(when(t.last_scan_at))}${t.last_error ? ` · ${esc(t.last_error)}` : ''}</div>
        <div class="dg-row dg-pills">${pills || '<span class="dg-ok">no open findings</span>'}${o.fixable ? `<span class="dg-dim">${o.fixable} fixable</span>` : ''}</div>
        <div class="dg-row">
          <button type="button" class="dg-btn" data-act="scan">Audit now</button>
          <label class="check" title="Terminate sessions caught running attack queries"><input type="checkbox" class="switch" data-act="protect" ${t.terminate_threats ? 'checked' : ''}> kill attack sessions</label>
          <button type="button" class="dg-btn dg-btn-quiet" data-act="remove">Remove</button>
        </div>
      </div>`;
    }).join('');
  }

  async function loadTargets() {
    targets = await api('databases');
    renderTargets();
  }

  function findingCard(f) {
    const closed = !['open', 'failed'].includes(f.status);
    const actions = [];
    if (!closed && f.fix_sql) actions.push('<button type="button" class="btn-accent dg-small" data-act="apply">Apply fix</button>');
    if (!closed) actions.push('<button type="button" class="dg-btn dg-btn-quiet" data-act="dismiss">Accept risk</button>');
    if (f.status === 'applied' && f.rollback_sql) actions.push('<button type="button" class="dg-btn" data-act="rollback">Roll back</button>');
    return `<details class="dg-finding ${closed ? 'is-closed' : ''}" data-id="${esc(f.id)}">
      <summary>
        <span class="dg-sev dg-sev-${esc(f.severity)}">${esc(f.severity)}</span>
        <span class="dg-cat">${esc(f.category)}</span>
        <span class="dg-title">${esc(f.title)}</span>
        <span class="dg-where">${esc(f.target)}</span>
        ${f.status !== 'open' ? `<span class="dg-status dg-status-${esc(f.status)}">${esc(f.status.replace('_', ' '))}</span>` : ''}
      </summary>
      <p class="dg-detail">${esc(f.detail).replace(/\n/g, '<br>')}</p>
      ${f.fix_sql ? `<div class="dg-sql-label">fix</div><pre class="dg-sql">${esc(f.fix_sql)}</pre>` : '<p class="dg-dim">No automatic fix: this needs a configuration or account change outside SQL.</p>'}
      ${f.rollback_sql ? `<div class="dg-sql-label">rollback</div><pre class="dg-sql dg-sql-dim">${esc(f.rollback_sql)}</pre>` : ''}
      ${f.result ? `<p class="dg-result">${esc(f.result)}</p>` : ''}
      <div class="dg-row">${actions.join('')}</div>
    </details>`;
  }

  async function loadFindings() {
    const db = $('dgFilterDb').value;
    const cat = $('dgFilterCat').value;
    const all = $('dgShowClosed').checked;
    const open = new Set([...document.querySelectorAll('#dgFindings details[open]')].map((d) => d.dataset.id));
    const rows = (await api(`db-findings?${new URLSearchParams({ ...(db ? { database: db } : {}), ...(all ? { all: '1' } : {}) })}`))
      .filter((f) => !cat || f.category === cat);
    const el = $('dgFindings');
    el.innerHTML = rows.length
      ? rows.map(findingCard).join('')
      : `<div class="dg-empty">${targets.length ? 'Nothing open. Audits run every 10 minutes.' : 'Connect a database to see findings.'}</div>`;
    el.querySelectorAll('details').forEach((d) => { if (open.has(d.dataset.id)) d.open = true; });
  }

  async function loadThreats() {
    const rows = await api('db-threats');
    $('dgThreats').innerHTML = rows.length
      ? rows.map((t) => `<div class="dg-threat">
          <div class="dg-row dg-row-between"><span class="dg-sev dg-sev-${esc(t.severity)}">${esc(t.rule.replace(/^db_/, '').replace(/_/g, ' '))}</span><span class="dg-dim">${esc(when(t.seen_at))}</span></div>
          <code class="dg-q">${esc(t.query)}</code>
          <div class="dg-dim">${esc(t.target)}${t.db_user ? ` · ${esc(t.db_user)}` : ''}${t.client ? ` · ${esc(t.client)}` : ''}</div>
          ${t.action && t.action !== 'alerted' ? `<div class="dg-action">${esc(t.action)}</div>` : ''}
        </div>`).join('')
      : '<div class="dg-empty">No attack queries seen.</div>';
  }

  async function refresh() {
    if (busy) return;
    try {
      await loadTargets();
      await Promise.all([loadFindings(), loadThreats()]);
      banner(null);
    } catch (err) {
      if (err.code === 'not_configured' || err.code === 'unreachable') {
        banner(`<b>Symbiote core not connected.</b> ${esc(err.message)}. Start the core and set <code>SYMBIOTE_CORE_TOKEN</code> (see the README).`);
      } else {
        banner(esc(err.message));
      }
    }
  }

  async function withBusy(button, label, fn) {
    busy = true;
    const original = button?.textContent;
    if (button) { button.disabled = true; button.textContent = label; }
    try { return await fn(); }
    finally {
      busy = false;
      if (button) { button.disabled = false; button.textContent = original; }
    }
  }

  async function onTargetClick(e) {
    const card = e.target.closest('.dg-target');
    const act = e.target.dataset.act;
    if (!card || !act) return;
    const name = card.dataset.name;
    try {
      if (act === 'scan') {
        await withBusy(e.target, 'Auditing…', () => api(`databases/${encodeURIComponent(name)}/scan`, { method: 'POST' }));
      } else if (act === 'remove') {
        if (!confirm(`Stop monitoring ${name} and delete its findings? The database itself is not touched.`)) return;
        await api(`databases/${encodeURIComponent(name)}`, { method: 'DELETE' });
      } else if (act === 'protect') {
        await api(`databases/${encodeURIComponent(name)}/protection`, { method: 'POST', body: JSON.stringify({ terminate_threats: e.target.checked }) });
      }
      await refresh();
    } catch (err) {
      alert(err.message);
      refresh();
    }
  }

  async function onFindingClick(e) {
    const act = e.target.dataset.act;
    const card = e.target.closest('.dg-finding');
    if (!act || !card) return;
    const id = card.dataset.id;
    const sql = card.querySelector(act === 'rollback' ? '.dg-sql-dim' : '.dg-sql')?.textContent || '';
    const prompts = {
      apply: `Run this on ${card.querySelector('.dg-where').textContent}?\n\n${sql}\n\nSymbiote re-audits afterwards to confirm the problem is gone.`,
      rollback: `Undo the fix with:\n\n${sql}`,
      dismiss: 'Accept this risk and hide the finding? It reopens if a later audit finds it again after a fix.',
    };
    if (!confirm(prompts[act])) return;
    try {
      const label = { apply: 'Applying…', rollback: 'Rolling back…', dismiss: 'Saving…' }[act];
      await withBusy(e.target, label, () => api(`db-findings/${id}/${act}`, { method: 'POST' }));
      await refresh();
    } catch (err) {
      alert(err.message);
    }
  }

  async function onAdd(e) {
    e.preventDefault();
    const note = $('dgAddNote');
    const body = { name: $('dgName').value.trim(), connection_string: $('dgDsn').value.trim(), terminate_threats: $('dgTerminate').checked };
    try {
      const out = await withBusy($('dgAddBtn'), 'Connecting…', () => api('databases', { method: 'POST', body: JSON.stringify(body) }));
      $('dgDsn').value = '';
      $('dgName').value = '';
      $('dgAddForm').hidden = true;
      note.textContent = '';
      await refresh();
      $('dgFilterDb').value = out.database;
      loadFindings();
    } catch (err) {
      note.textContent = err.message;
      note.classList.add('dg-error');
    }
  }

  function activate() {
    refresh();
    clearInterval(timer);
    timer = setInterval(() => {
      if ($('page-databases')?.classList.contains('active') && !document.hidden) refresh();
    }, POLL_MS);
  }

  function init() {
    const page = $('page-databases');
    if (!page) return;
    $('dgAddToggle').addEventListener('click', () => { $('dgAddForm').hidden = !$('dgAddForm').hidden; if (!$('dgAddForm').hidden) $('dgName').focus(); });
    $('dgAddForm').addEventListener('submit', onAdd);
    $('dgTargets').addEventListener('click', onTargetClick);
    $('dgTargets').addEventListener('change', onTargetClick);
    $('dgFindings').addEventListener('click', onFindingClick);
    ['dgFilterDb', 'dgFilterCat', 'dgShowClosed'].forEach((id) => $(id).addEventListener('change', () => loadFindings().catch(() => {})));
    new MutationObserver(() => { if (page.classList.contains('active')) activate(); }).observe(page, { attributes: true, attributeFilter: ['class'] });
    if (page.classList.contains('active')) activate();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
