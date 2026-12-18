(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const POLL_MS = 5000;
  const PAGE = 100;
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

  const RULES = {
    sql_injection: ['SQL injection', 'critical'],
    sql_timebased: ['Time-based SQL injection', 'critical'],
    sql_ddl: ['SQL DDL statement', 'critical'],
    sql_comment: ['SQL comment', 'high'],
    xss_attempt: ['Cross-site scripting', 'high'],
    path_traversal: ['Path traversal', 'high'],
    lfi_attempt: ['Local file inclusion', 'critical'],
    command_injection: ['Command injection', 'critical'],
    code_exec: ['Code execution', 'critical'],
    ssrf: ['Server-side request forgery', 'high'],
    log4shell: ['Log4Shell', 'critical'],
    template_injection: ['Template injection', 'high'],
    web_shell: ['Web shell', 'critical'],
    xxe: ['XML external entity', 'critical'],
    shellshock: ['Shellshock', 'critical'],
    deserialization: ['Unsafe deserialization', 'high'],
    prototype_pollution: ['Prototype pollution', 'high'],
    nosql_injection: ['NoSQL injection', 'high'],
    oast_callback: ['Out-of-band callback', 'high'],
    null_byte: ['Null byte', 'high'],
    scanner: ['Security scanner', 'high'],
    sensitive_file: ['Secret file probe', 'high'],
    recon_probe: ['Recon probe', 'low'],
    crlf_injection: ['CRLF injection', 'high'],
    double_encoding: ['Double encoding', 'medium'],
    open_redirect: ['Open redirect', 'medium'],
    dangerous_upload: ['Dangerous upload', 'high'],
    unusual_method: ['Unusual method', 'medium'],
    prompt_injection: ['Prompt injection', 'critical'],
    honeypot: ['Honeypot trap', 'critical'],
    honeytoken: ['Bait credential used', 'critical'],
    arcade_trap: ['Arcade trap', 'high'],
    crowdsec_ban: ['CrowdSec ban', 'critical'],
    crs_sqli: ['CRS: SQL injection', 'high'],
    crs_xss: ['CRS: Cross-site scripting', 'high'],
    crs_rce: ['CRS: Remote command execution', 'high'],
    crs_lfi: ['CRS: Local file inclusion', 'high'],
    crs_rfi: ['CRS: Remote file inclusion', 'high'],
    crs_php: ['CRS: PHP injection', 'high'],
    crs_java: ['CRS: Java attack', 'high'],
    crs_generic: ['CRS: Generic attack', 'high'],
    crs_protocol: ['CRS: Protocol violation', 'low'],
    crs_scanner: ['CRS: Scanner', 'high'],
    crs_session_fixation: ['CRS: Session fixation', 'high'],
    automation_ua: ['Automation client', 'medium'],
    missing_user_agent: ['No user agent', 'medium'],
    sensitive_endpoint_bot: ['Bot on sensitive path', 'high'],
    rate_limit: ['Rate limit', 'medium'],
    datacenter_ip: ['Datacenter IP', 'medium'],
    tor_exit: ['Tor exit node', 'medium'],
    spamhaus_drop: ['Spamhaus DROP', 'high'],
    denied_ip: ['Denied IP', 'high'],
    upstream_failure: ['Upstream failure', 'medium'],
  };
  const ruleName = (r) => (RULES[r] ? RULES[r][0] : String(r || '').replace(/_/g, ' '));
  const ruleSev = (r) => (RULES[r] ? RULES[r][1] : 'medium');

  const SECTIONS = [
    ['request', 'Request'],
    ['path', 'Path'],
    ['query', 'Query'],
    ['header', 'Headers'],
    ['cookie', 'Cookies'],
    ['body', 'Body'],
  ];

  const state = { items: [], rules: [], denied: [], rule: '', selected: null, detail: null, raw: false, timer: null, loading: false, more: true };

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

  function ago(iso) {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return `${Math.floor(s)}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    if (s < 86400) return `${Math.floor(s / 3600)}h`;
    return new Date(iso).toLocaleDateString();
  }

  function verdict(e) {
    if (e.blocked) return ['blocked', 'Blocked'];
    if (e.risk_score > 0 || e.rule) return ['flagged', 'Flagged'];
    return ['clean', 'Clean'];
  }

  function bytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function highlight(text, hits) {
    const value = String(text ?? '');
    const lower = value.toLowerCase();
    const ranges = [];
    for (const h of hits || []) {
      if (!h.matched || h.in_name) continue;
      const at = lower.indexOf(String(h.matched).toLowerCase());
      if (at >= 0) ranges.push([at, at + h.matched.length, h]);
    }
    ranges.sort((a, b) => a[0] - b[0]);
    let out = '';
    let pos = 0;
    for (const [start, end, h] of ranges) {
      if (start < pos) continue;
      out += esc(value.slice(pos, start));
      out += `<mark class="ri-hit ri-sev-${esc(h.severity)}" title="${esc(`${ruleName(h.rule)}: ${h.title}`)}">${esc(value.slice(start, end))}</mark>`;
      pos = end;
    }
    return out + esc(value.slice(pos));
  }

  function nameHighlight(name, hits) {
    return highlight(name, (hits || []).filter((h) => h.in_name).map((h) => ({ ...h, in_name: false })));
  }

  function filters(extra = {}) {
    const params = new URLSearchParams({ limit: String(PAGE) });
    const q = $('riSearch').value.trim();
    const ip = $('riIp').value.trim();
    const method = $('riMethod').value;
    if (q) params.set('q', q);
    if (ip) params.set('ip', ip);
    if (method) params.set('method', method);
    if (state.rule) params.set('rule', state.rule);
    if ($('riFlagged').checked) params.set('flagged', '1');
    for (const [k, v] of Object.entries(extra)) params.set(k, v);
    return params;
  }

  function banner(html) {
    const el = $('riBanner');
    el.hidden = !html;
    el.innerHTML = html || '';
  }

  async function load({ append = false } = {}) {
    if (state.loading) return;
    state.loading = true;
    try {
      const extra = append && state.items.length ? { before: state.items[state.items.length - 1].occurred_at } : {};
      const data = await api(`requests?${filters(extra)}`);
      state.items = append ? state.items.concat(data.items) : data.items;
      state.rules = data.rules || [];
      state.denied = data.denied || [];
      state.more = data.items.length === PAGE;
      banner(null);
      renderRules();
      renderList();
      if (!append && !state.selected && state.items.length) select(state.items[0].id);
    } catch (err) {
      if (err.code === 'not_configured' || err.code === 'unreachable') {
        banner(`<b>Symbiote core not connected.</b> ${esc(err.message)}. Start the core and set <code>SYMBIOTE_CORE_TOKEN</code> to inspect proxied requests.`);
      } else {
        banner(esc(err.message));
      }
    } finally {
      state.loading = false;
    }
  }

  function renderRules() {
    const el = $('riRules');
    const chips = state.rules.map((r) => `<button type="button" class="ri-chip ri-sev-${ruleSev(r.rule)} ${state.rule === r.rule ? 'is-on' : ''}" data-rule="${esc(r.rule)}">${esc(ruleName(r.rule))}<b>${r.count}</b></button>`);
    el.innerHTML = chips.length
      ? `<span class="ri-dim">last 24h</span>${chips.join('')}${state.rule ? '<button type="button" class="ri-chip ri-clear" data-rule="">clear filter</button>' : ''}`
      : '';
  }

  function renderList() {
    const el = $('riList');
    $('riCount').textContent = `${state.items.length}${state.more ? '+' : ''} request${state.items.length === 1 ? '' : 's'}`;
    $('riMore').hidden = !state.more;
    if (!state.items.length) {
      el.innerHTML = `<div class="ri-none">${$('riFlagged').checked ? 'No flagged requests match. Turn off “Flagged only” to see all traffic.' : 'No requests match.'}</div>`;
      return;
    }
    el.innerHTML = state.items.map((i) => {
      const [cls] = verdict(i);
      const rules = i.rules.length ? i.rules : i.rule ? [i.rule] : [];
      const chips = rules.slice(0, 2).map((r) => `<span class="ri-tag ri-sev-${ruleSev(r)}">${esc(ruleName(r))}</span>`).join('') + (rules.length > 2 ? `<span class="ri-tag">+${rules.length - 2}</span>` : '');
      return `<div class="ri-row is-${cls} ${state.selected === i.id ? 'is-selected' : ''}" role="option" data-id="${esc(i.id)}">
        <span class="ri-method m-${esc(i.method)}">${esc(i.method)}</span>
        <span class="ri-url">${esc(i.path)}${i.query ? `<span class="ri-q">?${esc(i.query)}</span>` : ''}</span>
        <span class="ri-status">${i.status ?? ''}</span>
        <span class="ri-meta">${chips}<span class="ri-ip">${esc(i.src_ip || '')}</span><span class="ri-dim">${ago(i.occurred_at)}</span></span>
      </div>`;
    }).join('');
  }

  async function select(id) {
    state.selected = id;
    document.querySelectorAll('.ri-row').forEach((r) => r.classList.toggle('is-selected', r.dataset.id === id));
    const row = document.querySelector(`.ri-row[data-id="${CSS.escape(id)}"]`);
    row?.scrollIntoView({ block: 'nearest' });
    try {
      const data = await api(`requests/${encodeURIComponent(id)}`);
      if (state.selected !== id) return;
      state.detail = data;
      renderInspector();
      intel(data.event.src_ip);
    } catch (err) {
      $('riInspector').innerHTML = `<div class="ri-empty"><p>${esc(err.message)}</p></div>`;
    }
  }

  async function intel(ip) {
    const el = $('riIntel');
    if (!el || !ip) return;
    try {
      const i = await api(`intel/lookup/${encodeURIComponent(ip)}`);
      const bits = [i.country_name || i.country, i.city, i.asn_org || i.org, i.datacenter ? `datacenter: ${i.datacenter}` : null, i.tor ? 'Tor exit' : null, i.listed ? 'Spamhaus DROP' : null, i.private ? 'private network' : null].filter(Boolean);
      el.textContent = bits.length ? bits.join(' · ') : 'no intel';
    } catch (_) {
      el.textContent = '';
    }
  }

  function allHits(detail) {
    const out = [];
    for (const p of detail?.parts || []) for (const h of p.hits || []) out.push({ part: p, hit: h });
    return out.sort((a, b) => (SEV_RANK[b.hit.severity] || 0) - (SEV_RANK[a.hit.severity] || 0));
  }

  function anatomy(detail) {
    const groups = SECTIONS.map(([loc, label]) => {
      const parts = detail.parts.filter((p) => p.location === loc);
      const size = loc === 'body' ? detail.body_size : parts.reduce((n, p) => n + (p.size || 0) + (p.name || '').length, 0);
      const hits = parts.flatMap((p) => p.hits || []);
      const worst = hits.reduce((w, h) => ((SEV_RANK[h.severity] || 0) > (SEV_RANK[w] || 0) ? h.severity : w), '');
      return { loc, label, parts, size, hits, worst };
    }).filter((g) => g.parts.length || (g.loc === 'body' && detail.body_size));
    const total = groups.reduce((n, g) => n + Math.sqrt(g.size + 16), 0);
    return `<div class="ri-anatomy" role="list">${groups.map((g) => {
      const sub = g.loc === 'body' ? `${detail.body_kind} · ${bytes(detail.body_size)}` : g.loc === 'request' || g.loc === 'path' ? bytes(g.size) : `${g.parts.length} · ${bytes(g.size)}`;
      return `<button type="button" role="listitem" class="ri-seg ${g.worst ? `is-hit ri-sev-${g.worst}` : ''}" style="flex-grow:${(Math.sqrt(g.size + 16) / total * 100).toFixed(2)}" data-jump="${g.loc}">
        <span class="ri-seg-label">${g.label}${g.hits.length ? ` <b>${g.hits.length}</b>` : ''}</span><span class="ri-seg-sub">${esc(sub)}</span>
      </button>`;
    }).join('')}</div>`;
  }

  function partRow(p, index) {
    const value = p.redacted
      ? `<span class="ri-redacted">${p.value ? `${esc(p.value)} ` : ''}hidden · ${p.size} chars</span>`
      : p.value === '' && p.note ? '' : `<code class="ri-val">${highlight(p.value, p.hits)}${p.truncated ? `<span class="ri-dim"> … ${bytes(p.size)} total</span>` : ''}</code>`;
    const raw = p.raw ? `<div class="ri-raw">sent as <code>${highlight(p.raw, (p.hits || []).filter((h) => h.rule === 'double_encoding'))}</code></div>` : '';
    const note = p.note ? `<div class="ri-note">${esc(p.note)}</div>` : '';
    const tags = (p.hits || []).map((h) => `<span class="ri-tag ri-sev-${esc(h.severity)}" title="${esc(h.title)}">${esc(ruleName(h.rule))}</span>`).join('');
    return `<tr class="${p.hits?.length ? 'has-hit' : ''}" id="ri-part-${index}">
      <th scope="row"><code>${nameHighlight(p.name, p.hits)}</code></th>
      <td>${value}${raw}${note}</td>
      <td class="ri-tags">${tags}</td>
    </tr>`;
  }

  function sectionsHtml(detail) {
    const index = new Map(detail.parts.map((p, i) => [p, i]));
    return SECTIONS.filter(([loc]) => loc !== 'request').map(([loc, label]) => {
      const parts = detail.parts.filter((p) => p.location === loc);
      if (!parts.length) return '';
      const hits = parts.reduce((n, p) => n + (p.hits?.length || 0), 0);
      return `<section class="ri-section" id="ri-sec-${loc}">
        <h5>${label}<span class="ri-dim">${parts.length} part${parts.length === 1 ? '' : 's'}${hits ? ` · <b class="ri-bad">${hits} hit${hits === 1 ? '' : 's'}</b>` : ''}</span></h5>
        <table class="ri-table"><tbody>${parts.map((p) => partRow(p, index.get(p))).join('')}</tbody></table>
      </section>`;
    }).join('');
  }

  function rawHttp(e, detail) {
    const lines = [];
    const all = (loc) => detail.parts.filter((p) => p.location === loc);
    const shown = (p) => (p.redacted ? `${p.value ? `${p.value} ` : ''}[hidden ${p.size} chars]` : p.value);
    lines.push(highlight(`${detail.method} ${detail.path}${detail.query ? `?${detail.query}` : ''} HTTP/1.1`, all('path').concat(all('query')).flatMap((p) => p.raw ? [] : p.hits || [])));
    for (const p of all('header')) lines.push(`<span class="ri-hn">${esc(p.name)}</span>: ${p.redacted ? esc(shown(p)) : highlight(p.value, p.hits)}`);
    const cookies = all('cookie');
    if (cookies.length) lines.push(`<span class="ri-hn">cookie</span>: ${cookies.map((p) => `${esc(p.name)}=${p.redacted ? esc(`[hidden ${p.size}]`) : highlight(p.value, p.hits)}`).join('; ')}`);
    lines.push('');
    const body = all('body');
    if (detail.body_kind === 'json' || detail.body_kind === 'form' || detail.body_kind === 'multipart') {
      lines.push(`<span class="ri-dim">${detail.body_kind} body, ${body.length} field${body.length === 1 ? '' : 's'}</span>`);
      for (const p of body) lines.push(`<span class="ri-hn">${nameHighlight(p.name, p.hits)}</span> = ${p.redacted ? esc(shown(p)) : highlight(p.value, p.hits)}${p.note ? ` <span class="ri-dim">(${esc(p.note)})</span>` : ''}`);
    } else {
      for (const p of body) lines.push(p.value ? highlight(p.value, p.hits) : `<span class="ri-dim">${esc(p.note || '')}</span>`);
    }
    return `<pre class="ri-http">${lines.join('\n')}</pre><p class="ri-dim">Reconstructed from the captured parts. Secrets are hidden; long values are cut at 2048 characters.</p>`;
  }

  function curl(e, detail) {
    const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
    const parts = [`curl -X ${detail.method}`];
    for (const p of detail.parts.filter((x) => x.location === 'header')) {
      if (['host', 'content-length'].includes(p.name)) continue;
      parts.push(`-H ${q(`${p.name}: ${p.redacted ? '<redacted>' : p.value}`)}`);
    }
    const cookies = detail.parts.filter((x) => x.location === 'cookie');
    if (cookies.length) parts.push(`-b ${q(cookies.map((p) => `${p.name}=${p.redacted ? '<redacted>' : p.value}`).join('; '))}`);
    const body = detail.parts.filter((x) => x.location === 'body');
    if (detail.body_kind === 'json') {
      const obj = {};
      for (const p of body) obj[p.name] = p.redacted ? '<redacted>' : p.value;
      parts.push(`--data ${q(JSON.stringify(obj))}`);
    } else if (detail.body_kind === 'form') {
      parts.push(`--data ${q(body.map((p) => `${encodeURIComponent(p.name)}=${encodeURIComponent(p.redacted ? '<redacted>' : p.value)}`).join('&'))}`);
    } else if (body.length && body[0].value) {
      parts.push(`--data-binary ${q(body[0].value)}`);
    }
    parts.push(q(`http://YOUR-HOST${detail.path}${detail.query ? `?${detail.query}` : ''}`));
    return parts.join(' \\\n  ');
  }

  function renderInspector() {
    const { event: e, detail, ip_denied: denied } = state.detail;
    const [cls, label] = verdict(e);
    const el = $('riInspector');
    if (!detail) {
      el.innerHTML = `<div class="ri-head"><span class="ri-verdict is-${cls}">${label}</span><code class="ri-line">${esc(e.method)} ${esc(e.path)}${e.query ? `?${esc(e.query)}` : ''}</code></div>
        <div class="ri-empty"><p>No breakdown was captured for this request.</p><small>${e.rule ? `It was stopped by <b>${esc(ruleName(e.rule))}</b> before inspection.` : 'Request capture may be off (SYMBIOTE_REQUEST_CAPTURE), or the request is older than the capture history.'}</small></div>`;
      return;
    }
    const hits = allHits(detail);
    const lineHits = detail.parts.filter((p) => p.location === 'path' || p.location === 'query').flatMap((p) => (p.raw ? [] : p.hits || []));
    const topRule = detail.rules[0] || e.rule;
    el.innerHTML = `
      <div class="ri-head">
        <span class="ri-verdict is-${cls}">${label}</span>
        <div class="ri-risk" title="Risk score ${e.risk_score} of 100"><span style="width:${Math.min(100, e.risk_score)}%"></span></div>
        <span class="ri-dim">risk ${e.risk_score} · ${e.status ?? '—'} · ${esc(e.service)} · ${esc(new Date(e.occurred_at).toLocaleString())}</span>
      </div>
      <code class="ri-line"><span class="ri-method m-${esc(e.method)}">${esc(e.method)}</span> ${highlight(`${detail.path}${detail.query ? `?${detail.query}` : ''}`, lineHits)}</code>
      <div class="ri-source">
        <span><b>${esc(e.src_ip || 'unknown')}</b> <span id="riIntel" class="ri-dim"></span>${denied ? ' <span class="ri-tag ri-sev-high">denied</span>' : ''}</span>
        <span class="ri-dim ri-ua" title="${esc(e.user_agent || '')}">${esc(e.user_agent || 'no user agent')}</span>
      </div>
      <div class="ri-actions">
        ${e.src_ip ? `<button type="button" class="btn-sm ${denied ? '' : 'btn-danger'}" data-act="${denied ? 'unblock' : 'block'}">${denied ? 'Unblock IP' : 'Block IP'}</button><button type="button" class="btn-sm" data-act="same-ip">Same IP</button>` : ''}
        ${topRule ? `<button type="button" class="btn-sm" data-act="same-rule">More ${esc(ruleName(topRule))}</button>` : ''}
        <button type="button" class="btn-sm" data-act="curl">Copy as curl</button>
        <button type="button" class="btn-sm" data-act="raw">${state.raw ? 'Show parts' : 'Show raw HTTP'}</button>
      </div>
      ${anatomy(detail)}
      ${hits.length ? `<div class="ri-findings">${hits.map(({ part, hit }) => `
        <button type="button" class="ri-finding" data-part="${detail.parts.indexOf(part)}">
          <span class="ri-tag ri-sev-${esc(hit.severity)}">${esc(hit.severity)}</span>
          <span class="ri-f-title"><b>${esc(ruleName(hit.rule))}</b> · ${esc(hit.title)}</span>
          <span class="ri-f-where">${esc(part.location)} <code>${esc(part.name)}</code></span>
          <code class="ri-f-match">${esc(hit.matched)}</code>
        </button>`).join('')}</div>` : `<div class="ri-clean">No attack patterns in any part of this request.${e.rule ? ` Flagged by <b>${esc(ruleName(e.rule))}</b> from request behaviour.` : ''}</div>`}
      ${detail.omitted ? `<p class="ri-dim">${detail.omitted} clean parts not stored (over the 400-part limit).</p>` : ''}
      <div class="ri-body">${state.raw ? rawHttp(e, detail) : sectionsHtml(detail)}</div>`;
  }

  async function onInspectorClick(ev) {
    const jump = ev.target.closest('[data-jump]');
    if (jump) {
      if (state.raw) { state.raw = false; renderInspector(); }
      document.getElementById(`ri-sec-${jump.dataset.jump}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      return;
    }
    const finding = ev.target.closest('[data-part]');
    if (finding) {
      if (state.raw) { state.raw = false; renderInspector(); }
      const row = document.getElementById(`ri-part-${finding.dataset.part}`);
      if (row) {
        row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        row.classList.remove('is-flash');
        void row.offsetWidth;
        row.classList.add('is-flash');
      }
      return;
    }
    const act = ev.target.closest('[data-act]')?.dataset.act;
    if (!act || !state.detail) return;
    const e = state.detail.event;
    if (act === 'raw') {
      state.raw = !state.raw;
      renderInspector();
      intel(e.src_ip);
    } else if (act === 'same-ip') {
      $('riIp').value = e.src_ip;
      state.rule = '';
      $('riFlagged').checked = false;
      reload();
    } else if (act === 'same-rule') {
      state.rule = state.detail.detail?.rules?.[0] || e.rule;
      $('riIp').value = '';
      reload();
    } else if (act === 'curl') {
      const text = curl(e, state.detail.detail || { method: e.method, path: e.path, query: e.query, parts: [] });
      try {
        await navigator.clipboard.writeText(text);
        ev.target.textContent = 'Copied';
        setTimeout(() => { ev.target.textContent = 'Copy as curl'; }, 1500);
      } catch (_) {
        prompt('Copy the command:', text);
      }
    } else if (act === 'block' || act === 'unblock') {
      const block = act === 'block';
      if (!confirm(block ? `Deny ${e.src_ip} at the proxy for every service? Its requests get 403 until you unblock it.` : `Let ${e.src_ip} through the proxy again?`)) return;
      try {
        await api('ip-deny', { method: 'POST', body: JSON.stringify({ ip: e.src_ip, denied: block }) });
        state.detail.ip_denied = block;
        renderInspector();
        intel(e.src_ip);
      } catch (err) {
        alert(err.message);
      }
    }
  }

  function reload() {
    state.selected = null;
    state.items = [];
    load();
  }

  function onListKey(ev) {
    if (!['ArrowDown', 'ArrowUp', 'j', 'k'].includes(ev.key)) return;
    ev.preventDefault();
    const i = state.items.findIndex((x) => x.id === state.selected);
    const next = state.items[Math.min(state.items.length - 1, Math.max(0, i + (ev.key === 'ArrowDown' || ev.key === 'j' ? 1 : -1)))];
    if (next && next.id !== state.selected) select(next.id);
  }

  async function poll() {
    if (!$('page-requests')?.classList.contains('active') || document.hidden || !$('riLive').checked || state.loading) return;
    const top = state.items[0]?.id;
    try {
      const data = await api(`requests?${filters()}`);
      if (data.items[0]?.id === top) return;
      const known = new Set(state.items.map((x) => x.id));
      const fresh = data.items.filter((x) => !known.has(x.id));
      state.items = fresh.concat(state.items).slice(0, Math.max(PAGE, state.items.length));
      state.rules = data.rules || state.rules;
      renderRules();
      renderList();
      fresh.forEach((x) => document.querySelector(`.ri-row[data-id="${CSS.escape(x.id)}"]`)?.classList.add('is-new'));
    } catch (_) {}
  }

  function activate() {
    if (!state.items.length) load();
    clearInterval(state.timer);
    state.timer = setInterval(poll, POLL_MS);
  }

  function init() {
    const page = $('page-requests');
    if (!page) return;
    let debounce;
    $('riSearch').addEventListener('input', () => { clearTimeout(debounce); debounce = setTimeout(reload, 300); });
    $('riIp').addEventListener('input', () => { clearTimeout(debounce); debounce = setTimeout(reload, 400); });
    $('riMethod').addEventListener('change', reload);
    $('riFlagged').addEventListener('change', reload);
    $('riRules').addEventListener('click', (ev) => {
      const chip = ev.target.closest('[data-rule]');
      if (!chip) return;
      state.rule = state.rule === chip.dataset.rule ? '' : chip.dataset.rule;
      reload();
    });
    $('riList').addEventListener('click', (ev) => {
      const row = ev.target.closest('.ri-row');
      if (row) select(row.dataset.id);
    });
    $('riList').addEventListener('keydown', onListKey);
    $('riMore').addEventListener('click', () => load({ append: true }));
    $('riInspector').addEventListener('click', onInspectorClick);
    new MutationObserver(() => { if (page.classList.contains('active')) activate(); }).observe(page, { attributes: true, attributeFilter: ['class'] });
    if (page.classList.contains('active')) activate();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
