(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const state = { shield: null, honeypot: null, traps: [], dirty: false, findings: [], source: '', hits: [], timer: null, open: new Set(), arcade: null, arcadeDirty: false, arcadeOpen: new Set() };

  async function api(path, opts = {}) {
    const res = await fetch(`/api/core/${path}`, {
      credentials: 'include',
      headers: opts.body ? { 'Content-Type': 'application/json' } : undefined,
      ...opts,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) throw new Error(json.error || `HTTP ${res.status}`);
    return json.data;
  }

  function toast(message, kind) {
    if (window.GT?.toast) window.GT.toast(message, kind);
  }

  function ago(iso) {
    if (!iso) return 'never';
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return `${Math.floor(s)}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  function tile(key, title, status, tone, lines, action) {
    return `<div class="df-tile df-${tone}" data-tile="${key}">
      <div class="df-tile-head"><span class="df-dot"></span><b>${esc(title)}</b><span class="df-state">${esc(status)}</span></div>
      <div class="df-lines">${lines.map((l) => `<div>${l}</div>`).join('')}</div>
      ${action || ''}
    </div>`;
  }

  function scannerTile(key, title, s, what) {
    if (!s) return '';
    if (!s.installed) return tile(key, title, 'not installed', 'off', [esc(what), `<span class="df-dim">${esc(s.hint || '')}</span>`]);
    const tone = s.running ? 'busy' : s.last_error ? 'bad' : 'ok';
    const status = s.running ? 'scanning…' : s.last_error ? 'last run failed' : 'ready';
    const lines = [
      esc(what),
      `Last run <b>${esc(ago(s.last_run))}</b>${s.last_found != null ? ` · ${s.last_found} found, ${s.last_new} new` : ''}`,
    ];
    if (s.last_error) lines.push(`<span class="df-bad">${esc(s.last_error.slice(0, 160))}</span>`);
    return tile(key, title, status, tone, lines, `<button type="button" class="btn-sm df-run" data-run="${key}" ${s.running ? 'disabled' : ''}>Run now</button>`);
  }

  function renderTiles() {
    const s = state.shield;
    if (!s) return;
    const crs = s.crs || {};
    const crsTone = crs.state === 'active' ? 'ok' : crs.state === 'error' ? 'bad' : crs.state === 'disabled' ? 'off' : 'busy';
    const crsLines = crs.state === 'active'
      ? [`<b>${crs.loaded}</b> rules at paranoia level ${crs.paranoia} · CRS ${esc(crs.version)}`, `<span class="df-dim">${crs.skipped} rules need features Symbiote does not run (chains, libinjection)</span>`]
      : [esc(crs.error || (crs.state === 'disabled' ? 'Turned off with SYMBIOTE_CRS=off' : 'Fetching the pinned release…'))];
    const cs = s.crowdsec || {};
    const csLines = cs.enabled
      ? [`<b>${cs.decisions}</b> active bans from the local API`, `Synced ${esc(ago(cs.last_sync))}`].concat(cs.error ? [`<span class="df-bad">${esc(cs.error)}</span>`] : [])
      : ['Acts as a CrowdSec bouncer: set SYMBIOTE_CROWDSEC_URL and SYMBIOTE_CROWDSEC_KEY', '<span class="df-dim">cscli bouncers add symbiote</span>'];
    const hp = s.honeypot || {};
    $('dfTiles').innerHTML = [
      tile('crs', 'OWASP Core Rule Set', crs.state || 'unknown', crsTone, crsLines),
      tile('crowdsec', 'CrowdSec', cs.enabled ? (cs.error ? 'unreachable' : 'syncing') : 'not connected', cs.enabled ? (cs.error ? 'bad' : 'ok') : 'off', csLines),
      tile('honeypot', 'Honeypots', hp.enabled ? 'armed' : 'off', hp.enabled ? 'ok' : 'off', [`<b>${hp.traps || 0}</b> traps · attackers ${hp.auto_deny ? 'denied automatically' : 'only logged'}`, `<b>${state.hits.length}</b> trap or bait hits recently`].concat(hp.arcade ? [`Arcade trap on · <b>${(state.arcade?.sessions || []).length}</b> players caught`] : [])),
      scannerTile('gitleaks', 'Gitleaks', s.gitleaks, 'Secrets in every new commit of watched repos'),
      scannerTile('nuclei', 'Nuclei self-scan', s.nuclei, 'Probes your own backend for known weaknesses'),
    ].join('');
  }

  function kindOptions(selected) {
    return (state.honeypot?.kinds || []).map((k) => `<option value="${esc(k.kind)}" ${k.kind === selected ? 'selected' : ''}>${esc(k.label)}</option>`).join('');
  }

  function renderHoneypot() {
    const hp = state.honeypot;
    if (!hp) return;
    $('dfHpEnabled').checked = hp.enabled;
    $('dfHpDeny').checked = hp.auto_deny;
    $('dfBait').textContent = hp.bait_hint;
    $('dfTraps').innerHTML = state.traps.length
      ? state.traps.map((t, i) => `<tr data-i="${i}">
          <td><input type="text" class="df-path" value="${esc(t.path)}" spellcheck="false" aria-label="Trap path"></td>
          <td><select class="df-kind" aria-label="Decoy">${kindOptions(t.kind)}</select></td>
          <td class="df-c"><input type="checkbox" class="switch df-on" ${t.enabled !== false ? 'checked' : ''} aria-label="Enabled"></td>
          <td class="df-c"><button type="button" class="btn-icon df-del" title="Remove trap" aria-label="Remove trap">×</button></td>
        </tr>`).join('')
      : '<tr><td colspan="4" class="df-dim">No traps. Add one below.</td></tr>';
    $('dfHpSave').disabled = !state.dirty;
  }

  function renderHits() {
    const box = $('dfHits');
    if (!state.hits.length) {
      box.innerHTML = '<div class="df-dim df-pad">Nobody has touched a trap yet. Scanners usually find them within hours of going public.</div>';
      return;
    }
    box.innerHTML = state.hits.slice(0, 12).map((h) => `<button type="button" class="df-hit" data-id="${esc(h.id)}">
      <span class="df-tag df-${h.rule === 'honeytoken' ? 'crit' : 'high'}">${h.rule === 'honeytoken' ? 'bait used' : 'trap'}</span>
      <span class="df-mono">${esc(h.src_ip || '?')}</span>
      <span class="df-mono df-grow">${esc(h.method)} ${esc(h.path)}</span>
      <span class="df-dim">${esc(ago(h.occurred_at || h.created_at))}</span>
    </button>`).join('');
  }

  function renderFindings() {
    const list = state.findings.filter((f) => !state.source || f.source === state.source);
    $('dfFindCount').textContent = `${list.length} open`;
    document.querySelectorAll('#dfFindTabs [data-src]').forEach((b) => b.classList.toggle('is-on', b.dataset.src === state.source));
    if (!list.length) {
      $('dfFindings').innerHTML = '<div class="df-dim df-pad">No open findings. Secrets found by Gitleaks and weaknesses found by Nuclei show up here.</div>';
      return;
    }
    $('dfFindings').innerHTML = list.map((f) => {
      const d = f.detail || {};
      const open = state.open.has(f.id);
      const rows = f.source === 'gitleaks'
        ? [['Rule', d.rule], ['File', `${d.file}:${d.line}`], ['Commit', (d.commit || '').slice(0, 12)], ['Author', d.author], ['When', d.date], ['What', d.description]]
        : [['Template', d.template], ['Matched at', d.matched_at], ['Matcher', d.matcher], ['About', d.description], ['Fix', d.remediation], ['Extracted', Array.isArray(d.extracted) ? d.extracted.join(', ') : '']];
      return `<div class="df-find ${open ? 'is-open' : ''}" data-id="${esc(f.id)}">
        <button type="button" class="df-find-head" data-toggle="${esc(f.id)}">
          <span class="df-tag df-${f.severity === 'critical' ? 'crit' : esc(f.severity)}">${esc(f.severity)}</span>
          <span class="df-src">${f.source === 'gitleaks' ? 'secret' : 'self-scan'}</span>
          <span class="df-grow">${esc(f.title)}</span>
          <span class="df-dim">${esc(ago(f.last_seen))}</span>
        </button>
        ${open ? `<div class="df-find-body">
          <dl>${rows.filter(([, v]) => v).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
          <div class="df-find-target df-dim">${esc(f.target)}</div>
          ${f.source === 'gitleaks' ? '<p class="df-note">Rotate this credential first; deleting the commit does not make it secret again.</p>' : ''}
          <div class="df-actions"><button type="button" class="btn-sm" data-status="resolved" data-fid="${esc(f.id)}">Mark resolved</button><button type="button" class="btn-sm" data-status="ignored" data-fid="${esc(f.id)}">Ignore</button></div>
        </div>` : ''}
      </div>`;
    }).join('');
  }

  const VERDICTS = { agent: ['AI agent', 'crit'], likely_agent: ['likely agent', 'high'], likely_human: ['human', 'info'], unknown: ['unknown', 'low'] };

  function mountArcade() {
    if ($('dfArcadeCard')) return;
    const card = document.createElement('div');
    card.className = 'card df-arcade';
    card.id = 'dfArcadeCard';
    card.innerHTML = `<div class="df-card-head">
        <h3>Arcade trap</h3>
        <label class="check"><input type="checkbox" class="switch" id="dfArEnabled"> On</label>
        <button type="button" class="btn-sm" id="dfArPreview">Preview</button>
        <p>A fake “win to unlock admin” page with three retro games and a JSON play API for AI agents. Nobody can win: the target moves every time it is reached, and no token exists. Whoever plays is kept busy and reported as an incident, labelled human or AI agent.</p>
      </div>
      <div class="df-ar-settings">
        <div class="df-ar-games" id="dfArGames"></div>
        <label class="df-ar-deny">Deny after <input type="number" min="0" max="10080" step="1" id="dfArDeny" aria-label="Deny after minutes"> min <span class="df-dim">(0 keeps them playing)</span></label>
        <button type="button" class="btn-sm btn-primary" id="dfArSave" disabled>Save</button>
      </div>
      <div class="df-ar-lure df-dim" id="dfArLure"></div>
      <div class="df-ar-list" id="dfArList"></div>`;
    const grid = document.querySelector('#page-defense .df-grid');
    if (grid) grid.after(card);
    else $('page-defense').appendChild(card);
  }

  function renderArcadeSettings() {
    const hp = state.honeypot;
    if (!hp?.arcade || state.arcadeDirty) return;
    const ar = hp.arcade;
    $('dfArEnabled').checked = ar.enabled;
    $('dfArDeny').value = ar.deny_after_minutes;
    $('dfArGames').innerHTML = (ar.available || []).map((g) => `<label class="df-ar-game" title="${esc(g.about)}"><input type="checkbox" value="${esc(g.game)}" ${ar.games.includes(g.game) ? 'checked' : ''}> ${esc(g.label)}</label>`).join('');
    $('dfArSave').disabled = true;
  }

  function renderArcade() {
    const data = state.arcade;
    if (!data) return;
    const lure = data.lure;
    $('dfArLure').innerHTML = lure
      ? `Lures <span class="df-mono">${esc(lure.page)}</span> and agent API <span class="df-mono">${esc(lure.api)}</span> · hinted from the fake .env, admin login and actuator decoys · <b>${data.live_games}</b> games running`
      : 'Off. Turn it on and keep at least one arcade trap path in the list above.';
    $('dfArPreview').disabled = !lure;
    const list = data.sessions || [];
    if (!list.length) {
      $('dfArList').innerHTML = '<div class="df-dim df-pad">Nobody has played yet. Automated agents usually find the lure through the fake .env file.</div>';
      return;
    }
    $('dfArList').innerHTML = `<div class="df-ar-row df-ar-th"><span>Address</span><span>Verdict</span><span>Game</span><span>Moves</span><span>Time wasted</span><span>Last seen</span><span></span></div>` + list.map((s) => {
      const [label, tone] = VERDICTS[s.verdict] || VERDICTS.unknown;
      const open = state.arcadeOpen.has(s.ip);
      const game = s.last_game ? s.last_game.replace(/^./, (c) => c.toUpperCase()) : '—';
      return `<div class="df-ar-item ${open ? 'is-open' : ''}">
        <button type="button" class="df-ar-row" data-ar="${esc(s.ip)}">
          <span class="df-mono">${esc(s.ip)}${s.denied ? ' <span class="df-tag df-crit">denied</span>' : ''}</span>
          <span><span class="df-tag df-${tone}">${esc(label)}</span></span>
          <span>${esc(game)}${s.games.length > 1 ? ` <span class="df-dim">+${s.games.length - 1}</span>` : ''}</span>
          <span class="df-mono">${s.moves}</span>
          <span class="df-mono">${esc(s.time_wasted)}</span>
          <span class="df-dim">${esc(ago(s.last_seen))}</span>
          <span class="df-dim">${open ? '▾' : '▸'}</span>
        </button>
        ${open ? `<div class="df-find-body df-ar-body">
          <dl>
            <dt>Incident</dt><dd>${s.alert_id ? `${esc(s.alert_status || 'open')} · alert <span class="df-mono">${esc(s.alert_id.slice(0, 8))}</span> (rule arcade_trap)` : 'being raised…'}</dd>
            <dt>Why</dt><dd>${esc((s.verdict_reasons || []).join('; ') || 'no signal yet')}</dd>
            <dt>User agent</dt><dd>${esc(s.user_agent || '(none)')}</dd>
            <dt>Played</dt><dd>${esc(s.games.join(', ') || 'opened the page only')} · score ${s.last_score} at stage ${s.stage} · ${s.page_loads} page loads, ${s.api_calls} API calls, ${s.claims} token claims</dd>
            <dt>First seen</dt><dd>${esc(new Date(s.first_seen).toLocaleString())}</dd>
          </dl>
          ${s.incident ? `<p class="df-note">${esc(s.incident)}</p>` : ''}
          <div class="df-actions"><button type="button" class="btn-sm" data-ar-requests="${esc(s.ip)}">Open in Request Inspector</button>${s.denied ? '' : `<button type="button" class="btn-sm" data-ar-deny="${esc(s.ip)}">Deny address</button>`}</div>
        </div>` : ''}
      </div>`;
    }).join('');
  }

  async function loadArcade() {
    try {
      state.arcade = await api('arcade/sessions');
      renderArcade();
    } catch (_) {}
  }

  function openInspector(ip) {
    const nav = document.getElementById('nav-requests');
    if (nav) nav.click();
    setTimeout(() => {
      const box = document.getElementById('riIp');
      if (box) {
        box.value = ip;
        box.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }, 50);
  }

  async function saveArcade() {
    const games = [...document.querySelectorAll('#dfArGames input:checked')].map((i) => i.value);
    const minutes = Number($('dfArDeny').value || 0);
    if ($('dfArEnabled').checked && !games.length) {
      toast('Pick at least one game', 'error');
      return;
    }
    if (!Number.isInteger(minutes) || minutes < 0 || minutes > 10080) {
      toast('Deny after must be 0 to 10080 minutes', 'error');
      return;
    }
    try {
      state.honeypot = await api('honeypot', { method: 'POST', body: JSON.stringify({ arcade: { enabled: $('dfArEnabled').checked, games, deny_after_minutes: minutes } }) });
      state.arcadeDirty = false;
      renderArcadeSettings();
      loadArcade();
      loadShield();
      toast('Arcade trap saved', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function bindArcade() {
    const dirty = () => { state.arcadeDirty = true; $('dfArSave').disabled = false; };
    $('dfArEnabled').addEventListener('change', dirty);
    $('dfArDeny').addEventListener('input', dirty);
    $('dfArGames').addEventListener('change', dirty);
    $('dfArSave').addEventListener('click', saveArcade);
    $('dfArPreview').addEventListener('click', () => {
      const lure = state.arcade?.lure;
      if (!lure) return;
      const port = state.arcade.proxy_port;
      window.open(`${location.protocol}//${location.hostname}${port ? `:${port}` : ''}${lure.page}`, '_blank', 'noopener');
    });
    $('dfArList').addEventListener('click', async (e) => {
      const req = e.target.closest('[data-ar-requests]');
      if (req) { openInspector(req.dataset.arRequests); return; }
      const deny = e.target.closest('[data-ar-deny]');
      if (deny) {
        if (!confirm(`Deny ${deny.dataset.arDeny} at the proxy?`)) return;
        try {
          await api('ip-deny', { method: 'POST', body: JSON.stringify({ ip: deny.dataset.arDeny }) });
          toast(`${deny.dataset.arDeny} denied`, 'success');
        } catch (err) {
          toast(err.message, 'error');
        }
        return;
      }
      const row = e.target.closest('[data-ar]');
      if (!row) return;
      const ip = row.dataset.ar;
      state.arcadeOpen.has(ip) ? state.arcadeOpen.delete(ip) : state.arcadeOpen.add(ip);
      renderArcade();
    });
  }

  async function loadShield() {
    try {
      state.shield = await api('shield');
      $('dfError').hidden = true;
    } catch (err) {
      $('dfError').hidden = false;
      $('dfError').textContent = /SYMBIOTE_CORE_TOKEN/.test(err.message)
        ? 'The Rust core is not connected. Set SYMBIOTE_CORE_TOKEN to an MCP token from the core.'
        : `Could not reach the Rust core: ${err.message}`;
    }
    renderTiles();
  }

  async function loadHoneypot() {
    try {
      state.honeypot = await api('honeypot');
      if (!state.dirty) state.traps = state.honeypot.traps.map((t) => ({ ...t }));
      renderHoneypot();
      renderArcadeSettings();
    } catch (_) {}
  }

  async function loadHits() {
    try {
      const [traps, bait] = await Promise.all([
        api('requests?rule=honeypot&limit=20'),
        api('requests?rule=honeytoken&limit=20'),
      ]);
      state.hits = [...(traps.items || []), ...(bait.items || [])].sort((a, b) => String(b.occurred_at || b.created_at).localeCompare(String(a.occurred_at || a.created_at)));
      renderHits();
      renderTiles();
    } catch (_) {}
  }

  async function loadFindings() {
    try {
      state.findings = await api('scan-findings');
      renderFindings();
    } catch (_) {}
  }

  function refresh() {
    loadShield();
    loadHits();
    loadFindings();
    loadArcade();
  }

  function readTraps() {
    document.querySelectorAll('#dfTraps tr[data-i]').forEach((row) => {
      const t = state.traps[Number(row.dataset.i)];
      if (!t) return;
      t.path = row.querySelector('.df-path').value.trim();
      t.kind = row.querySelector('.df-kind').value;
      t.enabled = row.querySelector('.df-on').checked;
    });
  }

  function markDirty() {
    state.dirty = true;
    $('dfHpSave').disabled = false;
  }

  async function saveHoneypot(extra = {}) {
    readTraps();
    const bad = state.traps.find((t) => !/^\/\S*$/.test(t.path) || t.path === '/' || t.path === '/*');
    if (bad) {
      toast(`Trap path "${bad.path}" must start with / and cannot cover the whole site`, 'error');
      return;
    }
    try {
      state.honeypot = await api('honeypot', {
        method: 'POST',
        body: JSON.stringify({ enabled: $('dfHpEnabled').checked, auto_deny: $('dfHpDeny').checked, traps: state.traps, ...extra }),
      });
      state.traps = state.honeypot.traps.map((t) => ({ ...t }));
      state.dirty = false;
      renderHoneypot();
      renderArcadeSettings();
      loadShield();
      toast(extra.rotate_token ? 'New bait credential generated' : 'Honeypots saved', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function bind() {
    $('dfTiles').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-run]');
      if (!btn) return;
      btn.disabled = true;
      try {
        await api(`self-scan/${btn.dataset.run}`, { method: 'POST', body: '{}' });
        toast(`${btn.dataset.run === 'nuclei' ? 'Nuclei self-scan' : 'Gitleaks scan'} started`, 'success');
        setTimeout(loadShield, 800);
      } catch (err) {
        toast(err.message, 'error');
        btn.disabled = false;
      }
    });
    $('dfTraps').addEventListener('input', markDirty);
    $('dfTraps').addEventListener('change', markDirty);
    $('dfTraps').addEventListener('click', (e) => {
      const del = e.target.closest('.df-del');
      if (!del) return;
      readTraps();
      state.traps.splice(Number(del.closest('tr').dataset.i), 1);
      markDirty();
      renderHoneypot();
    });
    $('dfAddTrap').addEventListener('click', () => {
      readTraps();
      state.traps.push({ path: '/', kind: 'generic', enabled: true });
      markDirty();
      renderHoneypot();
      const inputs = document.querySelectorAll('#dfTraps .df-path');
      inputs[inputs.length - 1]?.focus();
    });
    $('dfHpEnabled').addEventListener('change', markDirty);
    $('dfHpDeny').addEventListener('change', markDirty);
    $('dfHpSave').addEventListener('click', () => saveHoneypot());
    $('dfRotate').addEventListener('click', () => {
      if (confirm('Generate a new bait credential? Bait already taken by attackers will stop being recognised.')) saveHoneypot({ rotate_token: true });
    });
    $('dfHits').addEventListener('click', (e) => {
      const hit = e.target.closest('[data-id]');
      if (!hit) return;
      const nav = document.getElementById('nav-requests');
      if (nav) nav.click();
      setTimeout(() => {
        const search = document.getElementById('riSearch');
        if (search) {
          search.value = hit.querySelector('.df-mono')?.textContent || '';
          search.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }, 50);
    });
    $('dfFindTabs').addEventListener('click', (e) => {
      const b = e.target.closest('[data-src]');
      if (!b) return;
      state.source = b.dataset.src;
      renderFindings();
    });
    $('dfFindings').addEventListener('click', async (e) => {
      const toggle = e.target.closest('[data-toggle]');
      if (toggle) {
        const id = toggle.dataset.toggle;
        state.open.has(id) ? state.open.delete(id) : state.open.add(id);
        renderFindings();
        return;
      }
      const action = e.target.closest('[data-status]');
      if (!action) return;
      try {
        await api(`scan-findings/${action.dataset.fid}`, { method: 'POST', body: JSON.stringify({ status: action.dataset.status }) });
        state.findings = state.findings.filter((f) => f.id !== action.dataset.fid);
        renderFindings();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
  }

  function activate() {
    refresh();
    loadHoneypot();
    clearInterval(state.timer);
    state.timer = setInterval(() => {
      if (!$('page-defense')?.classList.contains('active')) {
        clearInterval(state.timer);
        return;
      }
      refresh();
    }, 8000);
  }

  window.SymbioteDefense = {
    async focusArcade(ip) {
      if (ip) state.arcadeOpen.add(ip);
      await loadArcade();
      const row = ip ? document.querySelector(`#dfArList [data-ar="${CSS.escape(ip)}"]`) : null;
      (row || $('dfArcadeCard'))?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    },
  };

  function init() {
    const page = $('page-defense');
    if (!page) return;
    mountArcade();
    bind();
    bindArcade();
    new MutationObserver(() => { if (page.classList.contains('active')) activate(); }).observe(page, { attributes: true, attributeFilter: ['class'] });
    if (page.classList.contains('active')) activate();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
