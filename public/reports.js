(function () {
  'use strict';

  const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
  const state = { kinds: [], kind: 'executive', destinations: [], reports: [], schedules: [], editing: null, loaded: false, busy: false };
  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function canWrite() {
    const role = window._currentUser?.role;
    return role === 'admin' || role === 'analyst';
  }

  function isAdmin() {
    return window._currentUser?.role === 'admin';
  }

  function localTz() {
    try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; }
  }

  function when(ts) {
    if (!ts) return '—';
    const d = new Date(ts);
    return Number.isNaN(d.getTime()) ? esc(ts) : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  }

  function size(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return Math.round(n / 1024) + ' KB';
    return n + ' B';
  }

  function toast(msg, type) {
    if (window.GT?.toast) window.GT.toast(msg, type || 'info');
  }

  async function api(path, options) {
    return window.apiFetch(path, { silent: true, ...(options || {}) });
  }

  function kindLabel(id) {
    return state.kinds.find((k) => k.id === id)?.label || id;
  }

  function renderKinds() {
    const root = $('rpKinds');
    root.innerHTML = state.kinds.map((k) => `
      <button type="button" class="rp-kind${k.id === state.kind ? ' is-on' : ''}" role="radio" aria-checked="${k.id === state.kind}" data-kind="${esc(k.id)}">
        <b>${esc(k.label)}</b><span>${esc(k.description)}</span>
      </button>`).join('');
    const filter = $('rpFilter');
    const current = filter.value;
    filter.innerHTML = '<option value="">All types</option>' + state.kinds.map((k) => `<option value="${esc(k.id)}">${esc(k.label)}</option>`).join('');
    filter.value = current;
  }

  function destChecks(name, selected) {
    if (!state.destinations.length) {
      return '<span class="rp-dim">No notification destinations yet. Add one under Integrations to deliver reports.</span>';
    }
    return state.destinations.map((d) => `
      <label class="check rp-chip${d.enabled ? '' : ' is-off'}"><input type="checkbox" name="${name}" value="${esc(d.id)}"${selected.includes(d.id) ? ' checked' : ''}${d.enabled ? '' : ' disabled'}> ${esc(d.name)} <small>${esc(d.kind)}</small></label>`).join('');
  }

  function renderDest() {
    $('rpDest').innerHTML = `<span class="rp-label">Deliver to</span>${destChecks('rpDeliver', [])}`;
  }

  function fileLinks(r) {
    const files = r.files || [];
    const csv = files.filter((f) => f.format.startsWith('csv:'));
    const links = [];
    if (files.some((f) => f.format === 'html')) links.push(`<button type="button" class="btn-xs" data-view="${esc(r.id)}">View</button>`);
    if (files.some((f) => f.format === 'html')) links.push(`<a class="btn-xs" href="/api/reports/${encodeURIComponent(r.id)}/html" download>HTML</a>`);
    const pdf = files.find((f) => f.format === 'pdf');
    if (pdf) links.push(`<a class="btn-xs" href="/api/reports/${encodeURIComponent(r.id)}/pdf" download title="${size(pdf.size)}">PDF</a>`);
    if (csv.length) {
      links.push(`<details class="rp-csv"><summary class="btn-xs">CSV ${csv.length}</summary><div>${csv.map((f) => `<a href="/api/reports/${encodeURIComponent(r.id)}/${encodeURIComponent(f.format)}" download>${esc(f.format.slice(4).replace(/_/g, ' '))} <small>${size(f.size)}</small></a>`).join('')}</div></details>`);
    }
    return links.join('');
  }

  function deliveryBadge(r) {
    const list = Array.isArray(r.deliveries) ? r.deliveries : [];
    if (!list.length) return '<span class="rp-dim">—</span>';
    const ok = list.filter((d) => d.ok).length;
    const bad = list.length - ok;
    const title = list.map((d) => `${d.ok ? 'sent' : 'failed'}: ${d.detail || ''}`).join('\n');
    return `<span class="rp-tag ${bad ? 'rp-bad' : 'rp-ok'}" title="${esc(title)}">${ok}/${list.length} sent</span>`;
  }

  function renderHistory() {
    const root = $('rpHistory');
    if (!state.reports.length) {
      root.innerHTML = '<div class="rp-empty">No reports yet. Generate one above or add a schedule.</div>';
      return;
    }
    root.innerHTML = `<div class="rp-table-wrap"><table class="rp-table">
      <thead><tr><th>Report</th><th>Period</th><th>Headline</th><th>By</th><th>Delivery</th><th>Files</th><th></th></tr></thead>
      <tbody>${state.reports.map((r) => `
        <tr>
          <td><b>${esc(kindLabel(r.kind))}</b><div class="rp-dim">${when(r.createdAt)}</div></td>
          <td class="rp-nowrap">${esc(r.summary?.periodLabel || '')}</td>
          <td class="rp-headline">${esc(r.summary?.headline || '')}</td>
          <td class="rp-dim">${esc(r.createdBy || '')}</td>
          <td>${deliveryBadge(r)}</td>
          <td class="rp-files">${fileLinks(r)}</td>
          <td>${canWrite() ? `<button type="button" class="rp-del" data-del-report="${esc(r.id)}" title="Delete report" aria-label="Delete report">×</button>` : ''}</td>
        </tr>`).join('')}</tbody></table></div>`;
  }

  function cadence(s) {
    const t = `${String(s.hour).padStart(2, '0')}:${String(s.minute).padStart(2, '0')}`;
    if (s.frequency === 'daily') return `Daily at ${t}`;
    if (s.frequency === 'weekly') return `${WEEKDAYS[(s.weekday || 1) - 1]}s at ${t}`;
    return `Monthly on day ${s.dayOfMonth} at ${t}`;
  }

  function renderSchedules() {
    const root = $('rpSchedules');
    $('rpNewSchedule').hidden = !canWrite();
    if (!state.schedules.length) {
      root.innerHTML = '<div class="rp-empty">No schedules. Reports only run when you generate them.</div>';
      return;
    }
    const names = new Map(state.destinations.map((d) => [d.id, d.name]));
    root.innerHTML = `<div class="rp-table-wrap"><table class="rp-table">
      <thead><tr><th>Name</th><th>When</th><th>Formats</th><th>Recipients</th><th>Next run</th><th>Last run</th><th>On</th><th></th></tr></thead>
      <tbody>${state.schedules.map((s) => `
        <tr>
          <td><b>${esc(s.name)}</b><div class="rp-dim">${esc(s.kindLabel || kindLabel(s.kind))}</div></td>
          <td class="rp-nowrap">${esc(cadence(s))}<div class="rp-dim">${esc(s.timezone)}</div></td>
          <td class="rp-dim">${esc((s.formats || []).join(', '))}</td>
          <td>${(s.destinations || []).map((d) => `<span class="rp-tag">${esc(names.get(d) || 'missing')}</span>`).join(' ') || '<span class="rp-dim">history only</span>'}</td>
          <td class="rp-nowrap">${s.enabled ? when(s.nextRunAt) : '<span class="rp-dim">paused</span>'}</td>
          <td class="rp-nowrap">${when(s.lastRunAt)}${s.lastStatus ? `<div class="rp-tag ${s.lastStatus === 'ok' ? 'rp-ok' : s.lastStatus === 'running' ? '' : 'rp-bad'}">${esc(s.lastStatus)}</div>` : ''}</td>
          <td><input type="checkbox" class="switch" data-toggle-sched="${esc(s.id)}" ${s.enabled ? 'checked' : ''} ${canWrite() ? '' : 'disabled'} aria-label="Enabled"></td>
          <td class="rp-files">${canWrite() ? `<button type="button" class="btn-xs" data-run-sched="${esc(s.id)}">Run now</button><button type="button" class="btn-xs" data-edit-sched="${esc(s.id)}">Edit</button><button type="button" class="rp-del" data-del-sched="${esc(s.id)}" title="Delete schedule" aria-label="Delete schedule">×</button>` : ''}</td>
        </tr>`).join('')}</tbody></table></div>`;
  }

  function scheduleForm(s) {
    const form = $('rpSchedForm');
    state.editing = s ? s.id : null;
    const v = s || { name: '', kind: state.kind, frequency: 'weekly', hour: 8, minute: 0, weekday: 1, dayOfMonth: 1, timezone: localTz(), formats: ['html', 'pdf'], destinations: [] };
    form.innerHTML = `
      <div class="rp-form">
        <label>Name<input type="text" name="name" maxlength="80" value="${esc(v.name)}" placeholder="Weekly executive summary"></label>
        <label>Report<select name="kind">${state.kinds.map((k) => `<option value="${esc(k.id)}"${k.id === v.kind ? ' selected' : ''}>${esc(k.label)}</option>`).join('')}</select></label>
        <label>Frequency<select name="frequency">${['daily', 'weekly', 'monthly'].map((f) => `<option value="${f}"${f === v.frequency ? ' selected' : ''}>${f[0].toUpperCase() + f.slice(1)}</option>`).join('')}</select></label>
        <label class="rp-f-weekly">Day<select name="weekday">${WEEKDAYS.map((d, i) => `<option value="${i + 1}"${i + 1 === v.weekday ? ' selected' : ''}>${d}</option>`).join('')}</select></label>
        <label class="rp-f-monthly">Day of month<input type="number" name="dayOfMonth" min="1" max="28" value="${v.dayOfMonth}"></label>
        <label>Time<input type="time" name="time" value="${String(v.hour).padStart(2, '0')}:${String(v.minute).padStart(2, '0')}"></label>
        <label>Timezone<input type="text" name="timezone" list="rpTzList" value="${esc(v.timezone)}" spellcheck="false"></label>
        <div class="rp-formats"><span>Formats</span><label class="check"><input type="checkbox" checked disabled> HTML</label><label class="check"><input type="checkbox" name="pdf"${v.formats.includes('pdf') ? ' checked' : ''}> PDF</label><label class="check"><input type="checkbox" name="csv"${v.formats.includes('csv') ? ' checked' : ''}> CSV</label></div>
      </div>
      <div class="rp-dest"><span class="rp-label">Send to</span>${destChecks('schedDest', v.destinations || [])}</div>
      <div class="rp-actions"><button type="submit" class="btn-primary btn-sm">${s ? 'Save schedule' : 'Create schedule'}</button><button type="button" class="btn-sm" data-cancel-sched>Cancel</button></div>`;
    form.hidden = false;
    syncFrequency();
    form.querySelector('[name="name"]').focus();
  }

  function syncFrequency() {
    const form = $('rpSchedForm');
    const f = form.querySelector('[name="frequency"]')?.value;
    form.querySelectorAll('.rp-f-weekly').forEach((el) => { el.hidden = f !== 'weekly'; });
    form.querySelectorAll('.rp-f-monthly').forEach((el) => { el.hidden = f !== 'monthly'; });
  }

  async function saveSchedule(e) {
    e.preventDefault();
    const form = $('rpSchedForm');
    const val = (n) => form.querySelector(`[name="${n}"]`);
    const [hour, minute] = (val('time').value || '08:00').split(':').map((x) => parseInt(x, 10) || 0);
    const formats = ['html'];
    if (val('pdf').checked) formats.push('pdf');
    if (val('csv').checked) formats.push('csv');
    const body = {
      name: val('name').value.trim(),
      kind: val('kind').value,
      frequency: val('frequency').value,
      weekday: parseInt(val('weekday').value, 10),
      dayOfMonth: parseInt(val('dayOfMonth').value, 10),
      hour, minute,
      timezone: val('timezone').value.trim() || 'UTC',
      formats,
      destinations: [...form.querySelectorAll('input[name="schedDest"]:checked')].map((x) => x.value),
    };
    try {
      if (state.editing) await api(`/api/reports/schedules/${encodeURIComponent(state.editing)}`, { method: 'PUT', body: JSON.stringify(body) });
      else await api('/api/reports/schedules', { method: 'POST', body: JSON.stringify({ ...body, enabled: true }) });
      form.hidden = true;
      state.editing = null;
      toast('Schedule saved', 'success');
      await loadSchedules();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function generate() {
    if (state.busy) return;
    const days = $('rpDays').value;
    const formats = ['html'];
    if ($('rpPdf').checked) formats.push('pdf');
    if ($('rpCsv').checked) formats.push('csv');
    const body = { kind: state.kind, timezone: $('rpTz').value.trim() || 'UTC', formats, destinations: [...document.querySelectorAll('input[name="rpDeliver"]:checked')].map((x) => x.value) };
    if (days === 'custom') {
      if (!$('rpFrom').value || !$('rpTo').value) { toast('Pick both dates', 'error'); return; }
      body.from = $('rpFrom').value;
      body.to = $('rpTo').value;
    } else {
      body.days = parseInt(days, 10);
    }
    state.busy = true;
    const btn = $('rpGenerate');
    btn.disabled = true;
    $('rpStatus').textContent = 'Building report…';
    try {
      const res = await api('/api/reports/generate', { method: 'POST', body: JSON.stringify(body) });
      const r = res.data || {};
      const sent = (r.deliveries || []).filter((d) => d.ok).length;
      const failed = (r.deliveries || []).length - sent;
      $('rpStatus').innerHTML = `Ready in ${r.elapsedMs ?? 0} ms · <button type="button" class="rp-link" data-view="${esc(r.id)}">open it</button>${sent ? ` · sent to ${sent}` : ''}${failed ? ` · <span class="rp-bad-text">${failed} delivery failed</span>` : ''}`;
      await loadHistory();
    } catch (err) {
      $('rpStatus').textContent = err.message;
      toast(err.message, 'error');
    } finally {
      state.busy = false;
      btn.disabled = !canWrite();
    }
  }

  function preview(id) {
    closePreview();
    const r = state.reports.find((x) => x.id === id);
    const shell = document.createElement('div');
    shell.className = 'rp-preview';
    shell.id = 'rpPreview';
    shell.setAttribute('role', 'dialog');
    shell.setAttribute('aria-modal', 'true');
    shell.innerHTML = `
      <div class="rp-preview-bar">
        <b>${esc(r ? kindLabel(r.kind) : 'Report')}</b><span class="rp-dim">${esc(r?.summary?.periodLabel || '')}</span>
        <span class="rp-grow"></span>
        <a class="btn-xs" href="/api/reports/${encodeURIComponent(id)}/html?inline=1" target="_blank" rel="noopener">Open in tab</a>
        ${r?.files?.some((f) => f.format === 'pdf') ? `<a class="btn-xs" href="/api/reports/${encodeURIComponent(id)}/pdf" download>PDF</a>` : ''}
        <button type="button" class="btn-xs" data-close-preview>Close</button>
      </div>
      <iframe title="Report preview" src="/api/reports/${encodeURIComponent(id)}/html?inline=1"></iframe>`;
    shell.addEventListener('click', (e) => { if (e.target === shell || e.target.closest('[data-close-preview]')) closePreview(); });
    document.body.appendChild(shell);
    shell.querySelector('[data-close-preview]').focus();
  }

  function closePreview() {
    $('rpPreview')?.remove();
  }

  async function loadHistory() {
    const kind = $('rpFilter').value;
    const res = await api(`/api/reports?limit=100${kind ? `&kind=${encodeURIComponent(kind)}` : ''}`);
    state.reports = res.items || [];
    renderHistory();
  }

  async function loadSchedules() {
    const res = await api('/api/reports/schedules');
    state.schedules = res.items || [];
    renderSchedules();
  }

  async function loadRetention() {
    const root = $('rpRetention');
    try {
      const res = await api('/api/reports/settings');
      const d = res.data || {};
      if (isAdmin()) {
        root.innerHTML = `<span>Keep reports for</span><input type="number" id="rpKeepDays" min="1" max="3650" value="${d.retentionDays}"><span>days, at most</span><input type="number" id="rpKeepMax" min="1" max="10000" value="${d.maxReports}"><span>reports</span><button type="button" class="btn-xs" id="rpKeepSave">Save</button>`;
      } else {
        root.innerHTML = `<span class="rp-dim">Reports are kept for ${d.retentionDays} days, at most ${d.maxReports}.</span>`;
      }
    } catch {
      root.textContent = '';
    }
  }

  async function load() {
    try {
      const [kinds, dests] = await Promise.all([api('/api/reports/kinds'), api('/api/reports/destinations').catch(() => ({ data: [] }))]);
      state.kinds = kinds.data || [];
      state.destinations = dests.data || [];
      if (!state.kinds.some((k) => k.id === state.kind) && state.kinds[0]) state.kind = state.kinds[0].id;
      renderKinds();
      renderDest();
      $('rpGenerate').disabled = !canWrite();
      if (!canWrite()) $('rpStatus').textContent = 'Viewers can read and download reports; analysts generate them.';
      await Promise.all([loadHistory(), loadSchedules(), loadRetention()]);
    } catch (err) {
      $('rpHistory').innerHTML = `<div class="rp-empty">${esc(err.message)}</div>`;
    }
  }

  function fillTimezones() {
    const tz = $('rpTz');
    if (!tz.value) tz.value = localTz();
    let zones = [];
    try { zones = Intl.supportedValuesOf ? Intl.supportedValuesOf('timeZone') : []; } catch { zones = []; }
    if (!zones.includes('UTC')) zones.unshift('UTC');
    $('rpTzList').innerHTML = zones.map((z) => `<option value="${esc(z)}"></option>`).join('');
  }

  function bind() {
    const page = $('page-reports');
    if (!page || page.dataset.rpBound) return;
    page.dataset.rpBound = '1';
    fillTimezones();
    const today = new Date();
    $('rpTo').value = today.toISOString().slice(0, 10);
    $('rpFrom').value = new Date(today.getTime() - 7 * 86400000).toISOString().slice(0, 10);
    $('rpDays').addEventListener('change', () => {
      page.querySelectorAll('.rp-custom').forEach((el) => { el.hidden = $('rpDays').value !== 'custom'; });
    });
    $('rpKinds').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-kind]');
      if (!btn) return;
      state.kind = btn.dataset.kind;
      renderKinds();
    });
    $('rpGenerate').addEventListener('click', generate);
    $('rpFilter').addEventListener('change', () => loadHistory().catch((err) => toast(err.message, 'error')));
    $('rpNewSchedule').addEventListener('click', () => scheduleForm(null));
    $('rpSchedForm').addEventListener('submit', saveSchedule);
    $('rpSchedForm').addEventListener('change', (e) => { if (e.target.name === 'frequency') syncFrequency(); });
    $('rpSchedForm').addEventListener('click', (e) => {
      if (e.target.closest('[data-cancel-sched]')) { $('rpSchedForm').hidden = true; state.editing = null; }
    });
    page.addEventListener('click', async (e) => {
      const view = e.target.closest('[data-view]');
      if (view) { preview(view.dataset.view); return; }
      const delReport = e.target.closest('[data-del-report]');
      if (delReport) {
        if (!confirm('Delete this report and its files?')) return;
        try { await api(`/api/reports/${encodeURIComponent(delReport.dataset.delReport)}`, { method: 'DELETE' }); await loadHistory(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
      const run = e.target.closest('[data-run-sched]');
      if (run) {
        run.disabled = true;
        try {
          const res = await api(`/api/reports/schedules/${encodeURIComponent(run.dataset.runSched)}/run`, { method: 'POST', body: '{}' });
          const failed = (res.data?.deliveries || []).filter((d) => !d.ok).length;
          toast(failed ? `Report built; ${failed} delivery failed` : 'Report built and sent', failed ? 'error' : 'success');
          await Promise.all([loadHistory(), loadSchedules()]);
        } catch (err) { toast(err.message, 'error'); } finally { run.disabled = false; }
        return;
      }
      const edit = e.target.closest('[data-edit-sched]');
      if (edit) { scheduleForm(state.schedules.find((s) => s.id === edit.dataset.editSched)); return; }
      const del = e.target.closest('[data-del-sched]');
      if (del) {
        if (!confirm('Delete this schedule?')) return;
        try { await api(`/api/reports/schedules/${encodeURIComponent(del.dataset.delSched)}`, { method: 'DELETE' }); await loadSchedules(); } catch (err) { toast(err.message, 'error'); }
        return;
      }
      if (e.target.id === 'rpKeepSave') {
        try {
          const res = await api('/api/reports/settings', { method: 'PUT', body: JSON.stringify({ retentionDays: parseInt($('rpKeepDays').value, 10), maxReports: parseInt($('rpKeepMax').value, 10) }) });
          toast(res.data?.removed ? `Retention saved; removed ${res.data.removed}` : 'Retention saved', 'success');
          await loadHistory();
        } catch (err) { toast(err.message, 'error'); }
      }
    });
    page.addEventListener('change', async (e) => {
      const t = e.target.closest('[data-toggle-sched]');
      if (!t) return;
      try { await api(`/api/reports/schedules/${encodeURIComponent(t.dataset.toggleSched)}`, { method: 'PATCH', body: JSON.stringify({ enabled: t.checked }) }); await loadSchedules(); } catch (err) { toast(err.message, 'error'); t.checked = !t.checked; }
    });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closePreview(); });
  }

  function open() {
    bind();
    load();
  }

  function watch() {
    const page = $('page-reports');
    if (!page || page.dataset.rpWatched) return;
    page.dataset.rpWatched = '1';
    let active = page.classList.contains('active');
    if (active) open();
    new MutationObserver(() => {
      const now = page.classList.contains('active');
      if (now && !active) open();
      active = now;
    }).observe(page, { attributes: true, attributeFilter: ['class'] });
  }

  window.Reports = { open, reload: load };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', watch);
  else watch();
})();
