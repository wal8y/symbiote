(() => {
'use strict';

const API = '/api';
let socSSE = null;

const SEV_CLASS = { critical: 'badge-critical', high: 'badge-high', medium: 'badge-medium', low: 'badge-low', info: 'badge-low' };

async function api(path, opts = {}) {
  const fullPath = path.startsWith('/api') ? path : `${API}${path}`;
  if (window.apiFetch) {
    return window.apiFetch(fullPath, { ...opts, context: opts.context || 'SOC' });
  }
  const res = await fetch(fullPath, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || res.statusText);
    err.status = res.status;
    if (!opts.silent && window.GT?.handleApiError) window.GT.handleApiError(err, 'SOC');
    throw err;
  }
  return data;
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s ?? '';
  return d.innerHTML;
}

function fmtTime(d) {
  return d ? new Date(d).toLocaleString() : '—';
}

const VERDICTS = { agent: ['AI agent', 'critical'], likely_agent: ['Likely agent', 'high'], likely_human: ['Human', 'low'], unknown: ['Unknown', 'info'] };

function isCore(a) {
  return a?.rawActivity?.origin === 'symbiote_core' || String(a?.profileKey || '').startsWith('core:') || (a?.tags || []).includes('symbiote-core');
}

function coreChip() {
  return '<span class="core-chip" title="Raised by the Symbiote core daemon">core</span>';
}

function coreJumps(ip) {
  if (!ip) return '';
  return `<div class="core-jumps">
    <button type="button" class="btn-xs" data-core-jump="defense" data-ip="${esc(ip)}">Active Defense</button>
    <button type="button" class="btn-xs" data-core-jump="requests" data-ip="${esc(ip)}">Request Inspector · ${esc(ip)}</button>
  </div>`;
}

function arcadeBlock(ar, ip) {
  if (!ar) return coreJumps(ip);
  const [label, tone] = VERDICTS[ar.verdict] || VERDICTS.unknown;
  return `<dl class="core-arcade">
    <div><dt>Verdict</dt><dd><span class="badge ${SEV_CLASS[tone]}">${esc(label)}</span></dd></div>
    <div><dt>Games</dt><dd title="${esc((ar.games || []).join(', '))}">${esc((ar.games || []).join(', ') || '—')}</dd></div>
    <div><dt>Moves</dt><dd>${Number(ar.moves || 0).toLocaleString()}</dd></div>
    <div><dt>Time wasted</dt><dd>${esc(ar.timeWasted || '0s')}</dd></div>
  </dl>${coreJumps(ip)}`;
}

function coreJump(section, ip) {
  document.getElementById('pbDrawer')?.classList.remove('open');
  document.getElementById('pbDrawerBackdrop')?.classList.remove('open');
  document.getElementById(`nav-${section}`)?.click();
  setTimeout(() => {
    if (section === 'requests') {
      const box = document.getElementById('riIp');
      if (box) {
        box.value = ip;
        box.dispatchEvent(new Event('input', { bubbles: true }));
      }
    } else if (window.SymbioteDefense?.focusArcade) {
      window.SymbioteDefense.focusArcade(ip);
    }
  }, 60);
}

document.addEventListener('click', (e) => {
  const btn = e.target.closest?.('[data-core-jump]');
  if (!btn) return;
  e.stopPropagation();
  e.preventDefault();
  coreJump(btn.dataset.coreJump, btn.dataset.ip);
}, true);

function socNavigate(page) {
  if (page === 'alerts') loadAlerts();
  if (page === 'incidents') loadIncidents();
  if (page === 'hunt') loadHuntIocs();
  if (page === 'mitre') loadMitre();
  if (page === 'integrations') loadIntegrations();
  if (page === 'audit') loadAudit();
  if (page === 'dashboard') {
    if (window.loadDashboard) window.loadDashboard();
    else loadCommandCenter();
  }
}

function patchNavigate() {
  const orig = window.navigate;
  if (!orig || orig._socPatched) return;
  window.navigate = function(page) {
    orig(page);
    socNavigate(page);
  };
  window.navigate._socPatched = true;
}

async function loadCommandCenter() {
  if (window.CommandCenter?.refresh) return window.CommandCenter.refresh();
  const main = window.loadCommandCenter;
  if (main && main !== loadCommandCenter) return main();
  return undefined;
}

function renderRecentSocAlerts() {
  window.CommandCenter?.render?.();
}

async function loadAlerts() {
  const status = document.getElementById('alertStatusFilter')?.value;
  const severity = document.getElementById('alertSeverityFilter')?.value;
  const q = document.getElementById('alertSearch')?.value;
  const params = new URLSearchParams({ limit: 100 });
  if (status) params.set('status', status);
  if (severity) params.set('severity', severity);
  if (q) params.set('q', q);

  const table = document.getElementById('alertsTable');
  if (!table) return;
  table.innerHTML = '<div class="empty-state"><i class="fas fa-spinner fa-spin"></i></div>';

  try {
    const { items } = await api(`/alerts?${params}`);
    if (!items.length) {
      table.innerHTML = '<div class="empty-state"><p>No alerts match filters</p></div>';
      return;
    }
    table.innerHTML = items.map((a) => `
      <div class="pb-table-row cols-alerts" data-alert-id="${a.id}">
        <span class="mono">${fmtTime(a.detectedAt)}</span>
        <span><span class="badge ${SEV_CLASS[a.severity]}">${esc(a.severity)}</span></span>
        <span><strong>${esc(a.title)}</strong>${isCore(a) ? coreChip() : ''}<br><small style="color:var(--text-dim)">${esc(a.ipAddress || (isCore(a) ? a.service : a.profileKey) || '')}</small></span>
        <span class="mono" style="font-size:10px">${(a.mitreTechniques || []).slice(0,2).join(', ')}</span>
        <span>${esc(a.status)}</span>
        <span class="alert-actions">
          ${a.status === 'new' ? `<button type="button" class="btn-xs" data-ack-alert="${a.id}">Ack</button>` : ''}
          <button type="button" class="btn-xs btn-resolve" data-resolve-alert="${a.id}">Resolve</button>
        </span>
      </div>
    `).join('');

    document.getElementById('alertBadge').textContent = items.filter((it) => ['new','acknowledged','investigating'].includes(it.status)).length;
  } catch (e) {
    table.innerHTML = `<div class="empty-state"><p>${esc(e.message)}</p></div>`;
  }
}

async function ackAlert(id) {
  await api(`/alerts/${id}/acknowledge`, { method: 'POST' });
  loadAlerts();
}

async function resolveAlert(id) {
  const notes = prompt('Resolution notes (optional):') || '';
  await api(`/alerts/${id}/resolve`, { method: 'POST', body: JSON.stringify({ notes }) });
  loadAlerts();
}

async function openAlertDrawer(id) {
  try {
    const { data: a } = await api(`/alerts/${id}`);
    document.getElementById('pbDrawerTitle').innerHTML = `<i class="fas fa-bell"></i> Alert ${esc(a.id?.slice(0,8))}`;
    document.getElementById('pbDrawerContent').innerHTML = `
      <div class="field-box"><div class="field-label">Title</div><div class="field-value">${esc(a.title)}</div></div>
      <div class="field-box"><div class="field-label">Severity / Status</div>
        <span class="badge ${SEV_CLASS[a.severity]}">${esc(a.severity)}</span>
        <span class="badge">${esc(a.status)}</span></div>
      <div class="field-box"><div class="field-label">MITRE</div>
        <div class="field-value mono">${(a.mitreTactics||[]).join(', ')} → ${(a.mitreTechniques||[]).join(', ')}</div></div>
      <div class="field-box"><div class="field-label">Risk Score</div><div class="field-value">${a.riskScore}/100</div></div>
      <div class="field-box"><div class="field-label">Anomalies</div><div class="field-value">${(a.anomalyTypes||[]).join(', ')}</div></div>
      ${isCore(a) ? `<div class="field-box"><div class="field-label">Source</div><div class="field-value">Symbiote core ${coreChip()}</div>
        <div class="field-value mono" style="font-size:11px">${esc(a.rawActivity?.rule || '')} · ${esc(a.service || '')}${a.rawActivity?.path ? ` · ${esc(a.rawActivity.path)}` : ''}${a.ipAddress ? ` · ${esc(a.ipAddress)}` : ''}</div>
        <div class="field-value" style="font-size:12px;margin-top:6px;word-break:normal;overflow-wrap:anywhere">${esc(a.description || '')}</div>
        ${arcadeBlock(a.rawActivity?.arcade, a.ipAddress)}</div>` : ''}
      ${a.aiExplanation ? `<div class="field-box"><div class="field-label">AI Triage</div><div class="field-value" style="font-size:12px">${esc(a.aiExplanation)}</div></div>` : ''}
      <div class="field-box"><div class="field-label">Raw Activity</div>
        <pre class="mono" style="font-size:10px;max-height:120px;overflow:auto">${esc(JSON.stringify(a.rawActivity,null,2))}</pre></div>
      <button type="button" class="btn-primary" style="margin-top:12px" data-escalate-alert="${a.id}">Escalate to Incident</button>
    `;
    document.getElementById('pbDrawer')?.classList.add('open');
    document.getElementById('pbDrawerBackdrop')?.classList.add('open');
  } catch (e) { alert(e.message); }
}

async function createIncidentFromAlert(alertId) {
  const title = prompt('Incident title:', 'Security incident from alert');
  if (!title) return;
  await api('/incidents', { method: 'POST', body: JSON.stringify({ title, alertIds: [alertId], severity: 'high' }) });
  window.navigate('incidents');
}

window.openAlertDrawer = openAlertDrawer;
window.ackAlert = ackAlert;
window.resolveAlert = resolveAlert;
window.createIncidentFromAlert = createIncidentFromAlert;

async function loadIncidents() {
  const grid = document.getElementById('incidentsGrid');
  if (!grid) return;
  const status = document.getElementById('incidentStatusFilter')?.value;
  const params = status ? `?status=${status}` : '';
  try {
    const { items } = await api(`/incidents${params}`);
    grid.innerHTML = items.length ? items.map((i) => `
      <div class="incident-card" data-incident-id="${i.id}">
        <div style="display:flex;justify-content:space-between">
          <span><span class="badge ${SEV_CLASS[i.severity]}">${esc(i.severity)}</span>${i.core ? coreChip() : ''}</span>
          <span style="font-size:11px;color:var(--text-dim)">P${i.priority}</span>
        </div>
        <h3>${esc(i.title)}</h3>
        <p style="font-size:12px;color:var(--text-dim)">${esc(i.summary || 'No summary')}</p>
        ${i.core ? arcadeBlock(i.core.arcade, i.core.ip) : ''}
        <div style="margin-top:10px;font-size:11px">
          <span class="badge">${esc(i.status)}</span>
          <span style="margin-left:8px">${i.alertCount || 0} alerts</span>
        </div>
      </div>
    `).join('') : '<div class="empty-state"><p>No incidents — escalate from Alert Queue</p></div>';
  } catch (e) {
    grid.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
}

async function openIncidentDrawer(id) {
  const { data: i } = await api(`/incidents/${id}`);
  document.getElementById('pbDrawerTitle').innerHTML = `<i class="fas fa-file-medical"></i> ${esc(i.title)}`;
  document.getElementById('pbDrawerContent').innerHTML = `
    <div class="field-box"><div class="field-label">Status</div>
      <select id="incStatus" data-incident-id="${i.id}">
        ${['open','investigating','contained','resolved','closed'].map((s) =>
          `<option value="${s}" ${i.status===s?'selected':''}>${s}</option>`).join('')}
      </select></div>
    ${i.core ? `<div class="field-box"><div class="field-label">Symbiote core ${coreChip()}</div>
      <div class="field-value" style="font-size:12px;word-break:normal;overflow-wrap:anywhere">${esc(i.summary || '')}</div>${arcadeBlock(i.core.arcade, i.core.ip)}</div>` : ''}
    <div class="field-box"><div class="field-label">Timeline</div>
      ${(i.timeline||[]).slice(-8).reverse().map((t) =>
        `<div style="font-size:11px;margin-bottom:4px"><span class="mono">${fmtTime(t.at)}</span> ${esc(t.message)}</div>`).join('') || '<p>No events</p>'}
    </div>
    <div class="field-box"><div class="field-label">Linked Alerts (${(i.alerts||[]).length})</div>
      ${(i.alerts||[]).map((a) => `<div style="font-size:11px">• ${esc(a.title)} (${esc(a.severity)})</div>`).join('') || 'None'}
    </div>
  `;
  document.getElementById('pbDrawer')?.classList.add('open');
  document.getElementById('pbDrawerBackdrop')?.classList.add('open');
}

async function updateIncident(id, status) {
  await api(`/incidents/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
  loadIncidents();
}

window.openIncidentDrawer = openIncidentDrawer;
window.updateIncident = updateIncident;

document.getElementById('newIncidentBtn')?.addEventListener('click', async () => {
  const title = prompt('Incident title:');
  if (!title) return;
  await api('/incidents', { method: 'POST', body: JSON.stringify({ title, severity: 'medium' }) });
  loadIncidents();
});

document.getElementById('huntRunBtn')?.addEventListener('click', async () => {
  const body = {
    q: document.getElementById('huntQ')?.value,
    ip: document.getElementById('huntIp')?.value,
    mitreTechnique: document.getElementById('huntMitre')?.value,
    severity: document.getElementById('huntSeverity')?.value,
  };
  const box = document.getElementById('huntResults');
  box.innerHTML = '<div class="empty-state"><i class="fas fa-spinner fa-spin"></i></div>';
  try {
    const { data } = await api('/hunt/query', { method: 'POST', body: JSON.stringify(body) });
    const alerts = data.alerts || [];
    box.innerHTML = alerts.length ? alerts.map((a) => `
      <div class="pb-table-row" style="padding:12px;border-bottom:1px solid var(--border);cursor:pointer" data-alert-id="${a.id}">
        <span class="badge ${SEV_CLASS[a.severity]}">${esc(a.severity)}</span>
        <strong style="margin-left:8px">${esc(a.title)}</strong>
        <span style="float:right;font-size:11px;color:var(--text-dim)">${fmtTime(a.detectedAt)}</span>
      </div>
    `).join('') : '<div class="empty-state"><p>No hunt results</p></div>';
  } catch (e) {
    box.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
});

async function loadHuntIocs() {
  const box = document.getElementById('huntIocs');
  if (!box) return;
  try {
    const { data } = await api('/hunt/iocs');
    const ips = (data.topIps || []).map(([ip, c]) => `<span class="ioc-chip">${esc(ip)} (${c})</span>`).join('');
    const techs = (data.topTechniques || []).map(([t, c]) => `<span class="ioc-chip">${esc(t)} (${c})</span>`).join('');
    box.innerHTML = `<div><strong>IPs</strong><br>${ips || '—'}</div><div style="margin-top:10px"><strong>MITRE Techniques</strong><br>${techs || '—'}</div>`;
  } catch (_) {}
}

async function loadMitre() {
  const box = document.getElementById('mitreMatrix');
  if (!box) return;
  try {
    const { data } = await api('/soc/command-center');
    const matrix = data.mitreCoverage || {};
    box.innerHTML = Object.entries(matrix).map(([id, m]) => `
      <div class="mitre-tactic">
        <h4>${esc(m.label || id)}</h4>
        <div class="count">${m.count || 0}</div>
        <small style="color:var(--text-dim)">${Object.keys(m.techniques || {}).length} techniques</small>
      </div>
    `).join('') || '<div class="empty-state"><p>Run detections to populate MITRE coverage</p></div>';
  } catch (e) {
    box.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
}

window.loadPolicies = async function loadPoliciesBackend() {
  const grid = document.getElementById('policiesGrid');
  if (!grid) return;
  try {
    const { data } = await api('/policies');
    grid.innerHTML = data.map((p) => `
      <div class="pb-table-row" style="grid-template-columns:2fr 1fr 1fr 1fr 1fr;display:grid;gap:16px;padding:12px 16px">
        <span><strong>${esc(p.name)}</strong><br><small>${esc(p.description || '')}</small></span>
        <span>risk ≥ ${p.riskBlockThreshold}</span>
        <span>${p.rateLimitPerWindow}/min</span>
        <span>${p.blockOnThreat ? 'Block' : 'Observe'}</span>
        <span><span class="badge ${p.enabled ? 'badge-low' : ''}">${p.enabled ? 'Active' : 'Disabled'}</span></span>
      </div>
    `).join('');
  } catch (e) {
    grid.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
};

async function loadIntegrations() {
  if (window.NotifyHub) return window.NotifyHub.load();
  const box = document.getElementById('integrationCatalog');
  if (!box) return;
  try {
    const [catalogRes, hooksRes] = await Promise.all([
      api('/integrations/catalog'),
      api('/integrations/webhooks'),
    ]);
    const hooks = hooksRes.data || [];
    const groups = new Map();
    (catalogRes.data || []).forEach((item) => {
      if (!groups.has(item.group)) groups.set(item.group, []);
      groups.get(item.group).push(item);
    });
    box.innerHTML = [...groups.entries()].map(([group, items]) => `
      <section class="int-group">
        <h3>${esc(group)}</h3>
        ${items.map((item) => integrationRow(item, hooks.filter((hook) => hook.kind === item.kind))).join('')}
      </section>
    `).join('');
  } catch (e) {
    box.innerHTML = `<p class="ops-empty">${esc(e.message)}</p>`;
  }
}

function integrationRow(item, saved) {
  const on = saved.length > 0;
  const fields = (item.fields || []).map((field) => `
    <label>${esc(field.label)}
      <input data-config="${esc(field.key)}" autocomplete="off">
    </label>
  `).join('');
  const urlField = item.enrich ? '' : `
    <label>${esc(item.urlLabel || 'URL')}
      <input data-field="url" placeholder="${esc(item.defaultUrl || 'https://')}" autocomplete="off">
    </label>`;
  const secretField = item.secret ? `
    <label>${esc(item.secretLabel || 'Secret')}
      <input data-field="secret" type="password" autocomplete="new-password" placeholder="${on ? 'Saved' : ''}">
    </label>` : '';
  const lookup = item.enrich ? `
    <label>IP
      <input data-field="ip" placeholder="203.0.113.10" autocomplete="off">
    </label>
    <button type="button" class="btn-sm" data-act="lookup" data-kind="${esc(item.kind)}">Check</button>
    <p class="int-result" data-result="${esc(item.kind)}"></p>` : `
    <label>Minimum severity
      <select data-config="minSeverity"><option value="">Any</option><option value="medium">Medium+</option><option value="high">High+</option><option value="critical">Critical</option></select>
    </label>
    <label class="check"><input data-flag="allowPrivate" type="checkbox"> Allow private network</label>
    <button type="button" class="btn-sm btn-primary" data-act="save" data-kind="${esc(item.kind)}">Save</button>
    <p class="int-result" data-result="${esc(item.kind)}"></p>`;
  const existing = saved.map((hook) => `
    <div class="int-saved">
      <span class="mono">${esc(hook.url || item.name)}</span>
      <span>${hook.hasSecret ? 'key stored' : 'no key'}${hook.allowPrivate ? ' · private ok' : ''}${hook.lastStatus ? ` · last ${esc(hook.lastStatus)}` : ''}</span>
      ${hook.lastError ? `<span class="int-error" title="${esc(hook.lastError)}">${esc(hook.lastError.slice(0, 80))}</span>` : ''}
      ${item.enrich ? '' : `<button type="button" class="btn-xs" data-act="test" data-id="${esc(hook.id)}">Test</button>`}
      ${hook.signed ? `<button type="button" class="btn-xs" data-act="secret" data-id="${esc(hook.id)}">Signing secret</button>` : ''}
      <button type="button" class="btn-xs" data-act="remove" data-id="${esc(hook.id)}">Remove</button>
    </div>
  `).join('');
  return `
    <article class="int-row" data-kind="${esc(item.kind)}">
      <span class="int-code">${esc(item.code)}</span>
      <div>
        <strong>${esc(item.name)}</strong>
        <span class="int-status">${on ? 'On' : 'Off'}</span>
        <p>${esc(item.hint)}</p>
        ${existing}
      </div>
      <form class="int-form">
        ${urlField}
        ${fields}
        ${secretField}
        ${lookup}
      </form>
    </article>`;
}

document.getElementById('integrationCatalog')?.addEventListener('submit', (event) => event.preventDefault());
document.getElementById('integrationCatalog')?.addEventListener('click', async (event) => {
  const button = event.target.closest('button');
  if (!button) return;
  const row = button.closest('.int-row');
  const act = button.dataset.act;
  try {
    if (act === 'save') {
      const body = { kind: button.dataset.kind, config: {} };
      row.querySelectorAll('[data-field]').forEach((input) => { body[input.dataset.field] = input.value.trim(); });
      row.querySelectorAll('[data-config]').forEach((input) => { body.config[input.dataset.config] = input.value.trim(); });
      row.querySelectorAll('[data-flag]').forEach((input) => { body[input.dataset.flag] = input.checked; });
      const { data } = await api('/integrations/webhooks', { method: 'POST', body: JSON.stringify(body) });
      if (window.GT) window.GT.toast('Saved', 'success');
      await loadIntegrations();
      if (data?.signingSecret) {
        const out = document.querySelector(`#integrationCatalog [data-result="${CSS.escape(button.dataset.kind)}"]`);
        if (out) out.textContent = `Signing secret (verify X-Symbiote-Signature): ${data.signingSecret}`;
      }
    } else if (act === 'secret') {
      const { data } = await api(`/integrations/webhooks/${button.dataset.id}/signing-secret`);
      const out = row.querySelector('[data-result]');
      if (out) out.textContent = `Signing secret: ${data.signingSecret} · header X-Symbiote-Signature = sha256=HMAC(secret, timestamp + "." + body)`;
    } else if (act === 'test') {
      await api(`/integrations/webhooks/${button.dataset.id}/test`, { method: 'POST', body: '{}' });
      if (window.GT) window.GT.toast('Test sent', 'success');
    } else if (act === 'remove') {
      await api(`/integrations/webhooks/${button.dataset.id}`, { method: 'DELETE' });
      loadIntegrations();
    } else if (act === 'lookup') {
      const ip = row.querySelector('[data-field="ip"]')?.value.trim();
      const result = row.querySelector('[data-result]');
      const { data } = await api('/integrations/enrich', { method: 'POST', body: JSON.stringify({ ip }) });
      const mine = (data || []).find((item) => item.kind === button.dataset.kind);
      if (!mine) result.textContent = 'Save a key first';
      else if (mine.error) result.textContent = mine.error;
      else if (mine.kind === 'virustotal') result.textContent = `${mine.malicious} malicious · ${mine.suspicious} suspicious · ${mine.harmless} harmless`;
      else result.textContent = `confidence ${mine.confidence ?? '—'} · ${mine.reports ?? 0} reports${mine.country ? ' · ' + mine.country : ''}`;
    }
  } catch (e) {
    if (window.GT) window.GT.toast(e.message, 'error');
  }
});

async function loadAudit() {
  const table = document.getElementById('auditTable');
  if (!table) return;
  try {
    const { items } = await api('/audit?limit=100');
    table.innerHTML = items.length ? items.map((l) => `
      <div class="pb-table-row cols-audit">
        <span class="mono">${fmtTime(l.createdAt)}</span>
        <span>${esc(l.actor)}</span>
        <span>${esc(l.action)}</span>
        <span class="mono">${esc(l.resourceType)} ${esc(l.resourceId || '')}</span>
      </div>
    `).join('') : '<div class="empty-state"><p>No audit entries</p></div>';
  } catch (e) {
    table.innerHTML = `<div class="empty-state">${esc(e.message)}</div>`;
  }
}

window.resolveThreatEvent = async function(id) {
  try {
    await api(`/alerts/${id}/resolve`, { method: 'POST', body: JSON.stringify({ notes: 'Resolved from telemetry view' }) });
    if (window.loadThreats) window.loadThreats();
    loadAlerts();
  } catch (e) { alert(e.message); }
};

function startSocSSE() {
  if (socSSE) socSSE.close();
  socSSE = new EventSource(`${API}/soc/feed`);
  socSSE.onmessage = (e) => {
    try {
      const { command } = JSON.parse(e.data);
      if (command?.kpis && document.getElementById('alertBadge')) {
        document.getElementById('alertBadge').textContent = command.kpis.openAlerts || 0;
      }
      if (typeof currentPage !== 'undefined' && currentPage === 'dashboard') {
        renderRecentSocAlerts(command?.recentAlerts || []);
      }
      if (typeof currentPage !== 'undefined' && currentPage === 'mitre') loadMitre();
    } catch (_) {}
  };
}

function bindSocDelegatedClicks() {
  if (bindSocDelegatedClicks._done) return;
  bindSocDelegatedClicks._done = true;

  document.getElementById('alertsTable')?.addEventListener('click', (e) => {
    const ack = e.target.closest('[data-ack-alert]');
    if (ack) {
      e.stopPropagation();
      ackAlert(ack.dataset.ackAlert);
      return;
    }
    const resolve = e.target.closest('[data-resolve-alert]');
    if (resolve) {
      e.stopPropagation();
      resolveAlert(resolve.dataset.resolveAlert);
      return;
    }
    if (e.target.closest('.alert-actions')) return;
    const row = e.target.closest('[data-alert-id]');
    if (row) openAlertDrawer(row.dataset.alertId);
  });

  document.getElementById('recentThreats')?.addEventListener('click', (e) => {
    const row = e.target.closest('[data-alert-id]');
    if (row) openAlertDrawer(row.dataset.alertId);
  });

  document.getElementById('huntResults')?.addEventListener('click', (e) => {
    const row = e.target.closest('[data-alert-id]');
    if (row) openAlertDrawer(row.dataset.alertId);
  });

  document.getElementById('incidentsGrid')?.addEventListener('click', (e) => {
    const card = e.target.closest('[data-incident-id]');
    if (card) openIncidentDrawer(card.dataset.incidentId);
  });

  document.getElementById('pbDrawerContent')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-escalate-alert]');
    if (btn) createIncidentFromAlert(btn.dataset.escalateAlert);
  });

  document.getElementById('pbDrawerContent')?.addEventListener('change', (e) => {
    const sel = e.target.closest('#incStatus[data-incident-id]');
    if (sel) updateIncident(sel.dataset.incidentId, sel.value);
  });
}

document.getElementById('refreshAlertsBtn')?.addEventListener('click', loadAlerts);
document.getElementById('alertStatusFilter')?.addEventListener('change', loadAlerts);
document.getElementById('alertSeverityFilter')?.addEventListener('change', loadAlerts);
document.getElementById('incidentStatusFilter')?.addEventListener('change', loadIncidents);

const titles = {
  dashboard: 'Overview', threats: 'Live Telemetry', profiles: 'Behavioral Profiles',
  analyze: 'AI Triage', logs: 'Request Logs', sources: 'Data Sources', policies: 'Policies',
  alerts: 'Alert Queue', incidents: 'Incidents', playbooks: 'Playbooks', hunt: 'Threat Hunt', mitre: 'MITRE ATT&CK', detections: 'Detections',
  integrations: 'Integrations', audit: 'Audit Trail', reports: 'Reports', users: 'Team', settings: 'Settings', chat: 'Symbiote AI', globe: 'Global Traffic', databases: 'Database Security', 'ai-settings': 'AI Engine', requests: 'Request Inspector', defense: 'Active Defense', infra: 'Infrastructure',
};

document.addEventListener('DOMContentLoaded', () => {
  patchNavigate();
  bindSocDelegatedClicks();
  startSocSSE();
});

window.SOC = { loadAlerts, loadIncidents, loadCommandCenter, loadMitre, loadIntegrations, loadAudit, loadHuntIocs, titles };
})();
