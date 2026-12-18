(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const MIN_KEY = 'symbiote.cc.minutes';
  const HOME_KEY = 'symbiote.home';
  const WINDOWS = [15, 60, 360, 1440];
  const reduced = () => window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isLight = () => document.documentElement.getAttribute('data-theme') === 'light';

  const FAMILIES = [
    ['sqli', 'SQL injection', /^(sql_|crs_sqli|nosql)/, '#f7768e', '#be123c'],
    ['xss', 'Cross-site scripting', /^(xss|crs_xss)/, '#ff9e64', '#c2410c'],
    ['rce', 'Code execution', /^(command_injection|code_exec|crs_rce|crs_php|crs_java|shellshock|log4shell|web_shell|deserialization|template_injection|crs_generic)/, '#e0af68', '#a16207'],
    ['lfi', 'File access', /^(path_traversal|lfi|crs_lfi|crs_rfi|null_byte|sensitive_file|dangerous_upload)/, '#9ece6a', '#15803d'],
    ['honeypot', 'Honeypot & bait', /^(honeypot|honeytoken)$/, '#bb9af7', '#7e22ce'],
    ['arcade', 'Arcade trap', /^arcade_trap$/, '#7dcfff', '#0369a1'],
    ['reputation', 'IP reputation', /^(crowdsec_ban|denied_ip|tor_exit|datacenter_ip|listed_ip|blocked_country|country_block)/, '#f43f5e', '#9f1239'],
    ['rate', 'Rate limit', /^rate_limit$/, '#73daca', '#0f766e'],
    ['bots', 'Scanners & bots', /^(scanner|crs_scanner|automation_ua|missing_user_agent|sensitive_endpoint_bot|recon_probe|risk)/, '#7aa2f7', '#1d4ed8'],
    ['protocol', 'Protocol abuse', /^(crs_protocol|crs_session|crlf|double_encoding|unusual_method|open_redirect|ssrf|xxe|oast|prototype_pollution)/, '#c0caf5', '#475569'],
    ['ai', 'Prompt injection', /^prompt_injection/, '#e879f9', '#a21caf'],
  ];
  const OTHER = ['other', 'Other', null, '#565f89', '#64748b'];

  const RULE_LABELS = {
    sql_injection: 'SQL injection', xss_attempt: 'XSS', path_traversal: 'Path traversal', lfi_attempt: 'LFI', command_injection: 'Command injection',
    honeypot: 'Honeypot trap', honeytoken: 'Bait credential', arcade_trap: 'Arcade trap', crowdsec_ban: 'CrowdSec ban', denied_ip: 'Denied IP',
    rate_limit: 'Rate limit', scanner: 'Scanner', crs_sqli: 'CRS SQLi', crs_xss: 'CRS XSS', crs_rce: 'CRS RCE', crs_lfi: 'CRS LFI', crs_rfi: 'CRS RFI',
    crs_php: 'CRS PHP', crs_java: 'CRS Java', crs_generic: 'CRS generic', crs_protocol: 'CRS protocol', crs_scanner: 'CRS scanner',
    automation_ua: 'Automation UA', missing_user_agent: 'No user agent', sensitive_file: 'Secret file probe', recon_probe: 'Recon probe',
    prompt_injection: 'Prompt injection', tor_exit: 'Tor exit', datacenter_ip: 'Datacenter IP', risk: 'Risk score',
  };

  const TACTIC_ORDER = ['TA0043', 'TA0001', 'TA0002', 'TA0003', 'TA0004', 'TA0005', 'TA0006', 'TA0007', 'TA0008', 'TA0009', 'TA0010', 'TA0011', 'TA0040'];
  const TACTIC_SHORT = {
    TA0043: 'Recon', TA0001: 'Initial access', TA0002: 'Execution', TA0003: 'Persistence', TA0004: 'Priv. escalation', TA0005: 'Defense evasion',
    TA0006: 'Credential access', TA0007: 'Discovery', TA0008: 'Lateral movement', TA0009: 'Collection', TA0010: 'Exfiltration', TA0011: 'Command & control', TA0040: 'Impact',
  };

  const state = {
    minutes: WINDOWS.includes(Number(localStorage.getItem(MIN_KEY))) ? Number(localStorage.getItem(MIN_KEY)) : 60,
    data: null,
    es: null,
    retryTimer: null,
    chart: null,
    feed: 'all',
    seen: new Set(),
    firstFeed: true,
    gauge: 0,
    gaugeRaf: 0,
    topo: null,
    topoLoading: null,
    map: null,
    countryFeature: new Map(),
    hotType: null,
    lastAt: 0,
  };

  function fmt(n) {
    const v = Number(n) || 0;
    const a = Math.abs(v);
    if (a < 1000) return String(Math.round(v * 10) / 10);
    if (a < 1e6) return `${(v / 1e3).toFixed(a < 1e4 ? 1 : 0)}k`;
    if (a < 1e9) return `${(v / 1e6).toFixed(a < 1e7 ? 1 : 0)}M`;
    return `${(v / 1e9).toFixed(1)}B`;
  }

  function bytes(n, rate) {
    const v = Number(n) || 0;
    const units = ['B', 'K', 'M', 'G', 'T'];
    let i = 0;
    let x = v;
    while (x >= 1024 && i < units.length - 1) { x /= 1024; i += 1; }
    return `${x >= 100 || i === 0 ? Math.round(x) : x.toFixed(1)}${units[i]}${rate ? '/s' : ''}`;
  }

  function ago(ts) {
    const t = new Date(ts).getTime();
    if (!Number.isFinite(t)) return '';
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 60) return `${Math.floor(s)}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  function duration(secs) {
    const s = Number(secs) || 0;
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
    return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
  }

  function windowLabel(m) {
    return m >= 60 ? `${m / 60}h` : `${m}m`;
  }

  function cssVar(name, fallback) {
    const page = $('page-dashboard');
    const v = page ? getComputedStyle(page).getPropertyValue(name).trim() : '';
    return v || fallback;
  }

  function family(rule) {
    const r = String(rule || '');
    return FAMILIES.find((f) => f[2].test(r)) || OTHER;
  }

  function familyColor(f) {
    return isLight() ? f[4] : f[3];
  }

  function ruleLabel(rule) {
    if (!rule) return '';
    return RULE_LABELS[rule] || String(rule).replace(/_/g, ' ');
  }

  function go(page) {
    if (typeof window.navigate === 'function') window.navigate(page);
  }

  function inspectIp(ip) {
    const box = $('riIp');
    if (box && ip) {
      box.value = ip;
      box.dispatchEvent(new Event('input', { bubbles: true }));
    }
    go('requests');
  }

  function home() {
    try {
      const saved = JSON.parse(localStorage.getItem(HOME_KEY) || 'null');
      if (saved && Number.isFinite(saved.lat) && Number.isFinite(saved.lon)) return { lat: saved.lat, lon: saved.lon, guessed: false };
    } catch (_) {}
    return { lat: 35, lon: Math.max(-170, Math.min(170, -new Date().getTimezoneOffset() / 4)), guessed: true };
  }

  function spark(values, opts = {}) {
    const list = (values || []).map((v) => Number(v) || 0);
    if (list.length < 2) return '<svg class="cc-spark" viewBox="0 0 100 26" preserveAspectRatio="none"><line class="base" x1="0" y1="25" x2="100" y2="25"/></svg>';
    const max = Math.max(opts.max || 0, ...list, 1);
    const step = 100 / (list.length - 1);
    const pts = list.map((v, i) => [i * step, 25 - (v / max) * 23]);
    const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(2)},${p[1].toFixed(2)}`).join('');
    const area = `${line}L100,26L0,26Z`;
    return `<svg class="cc-spark" viewBox="0 0 100 26" preserveAspectRatio="none" aria-hidden="true"><line class="base" x1="0" y1="25.5" x2="100" y2="25.5"/><path class="area" d="${area}"/><path class="line" d="${line}"/></svg>`;
  }

  function delta(cur, prev) {
    const c = Number(cur) || 0;
    const p = Number(prev) || 0;
    if (!c && !p) return '';
    if (!p) return '<span class="d-up">▲ new</span>';
    const pct = Math.round(((c - p) / p) * 100);
    if (!pct) return '<span>± 0%</span>';
    return pct > 0 ? `<span class="d-up">▲ ${pct}%</span>` : `<span class="d-down">▼ ${Math.abs(pct)}%</span>`;
  }

  function setLive(mode, text) {
    const el = $('ccLive');
    if (!el) return;
    el.dataset.state = mode;
    $('ccLiveText').textContent = text;
  }

  function active() {
    const page = $('page-dashboard');
    return !!page && page.classList.contains('active') && !document.hidden;
  }

  function connect() {
    if (state.es || !window.EventSource) return;
    clearTimeout(state.retryTimer);
    const es = new EventSource(`/api/soc/overview/stream?minutes=${state.minutes}`);
    state.es = es;
    setLive(state.data ? 'retry' : 'idle', state.data ? 'reconnecting' : 'connecting');
    es.addEventListener('overview', (e) => {
      try {
        render(JSON.parse(e.data));
        setLive('live', 'live');
      } catch (err) {
        console.warn('command center render', err);
      }
    });
    es.addEventListener('fail', () => setLive('retry', 'degraded'));
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED) {
        disconnect();
        setLive('retry', 'offline');
        state.retryTimer = setTimeout(() => { if (active()) connect(); }, 10000);
      } else {
        setLive('retry', 'reconnecting');
      }
    };
  }

  function disconnect() {
    clearTimeout(state.retryTimer);
    if (state.es) {
      state.es.close();
      state.es = null;
    }
  }

  function sync() {
    if (active()) connect();
    else {
      disconnect();
      setLive('idle', 'paused');
    }
  }

  async function refresh() {
    if (state.es && state.es.readyState === EventSource.OPEN) return;
    try {
      const fetcher = window.apiFetch || ((p) => fetch(p, { credentials: 'include' }).then((r) => r.json()));
      const res = await fetcher(`/api/soc/overview?minutes=${state.minutes}`, { silent: true });
      if (res && res.data) render(res.data);
    } catch (err) {
      setLive('retry', 'offline');
    }
    sync();
  }

  function render(d) {
    state.data = d;
    state.lastAt = Date.now();
    const core = d.core && d.core.ok ? d.core : null;
    const steps = [
      () => renderBar(d, core),
      () => renderPosture(d),
      () => renderKpis(d, core),
      () => renderTraffic(d, core),
      () => renderLayers(d, core),
      () => renderMap(d, core),
      () => renderTypes(d, core),
      () => renderIps(d, core),
      () => renderFeed(d, core),
      () => renderHeat(d.volume || []),
      () => renderMitre(d.mitreCoverage || {}),
      () => renderHost(d.host || {}),
      () => renderAi(d.ai || {}),
    ];
    steps.forEach((fn) => {
      try { fn(); } catch (err) { console.warn('command center panel', err); }
    });
  }

  function coreReason(d) {
    const c = d.core || {};
    if (c.reason === 'not_configured') return 'Core link not configured';
    if (c.reason === 'unreachable') return 'Symbiote core is unreachable';
    return c.error || 'Symbiote core is unavailable';
  }

  function renderBar(d, core) {
    const t = new Date(d.generatedAt || Date.now());
    $('ccUpdated').textContent = `updated ${t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
    const proxy = $('ccProxy');
    if (core && core.proxy) {
      const host = location.hostname || 'localhost';
      proxy.innerHTML = `proxy <b>${esc(`${location.protocol}//${host}:${core.proxy.port}`)}</b>${core.proxy.service ? ` → ${esc(core.proxy.service)}` : ''}`;
    } else {
      proxy.innerHTML = `<span style="color:var(--cc-warn)">${esc(coreReason(d))}</span>`;
    }
    document.querySelectorAll('#ccWindow button').forEach((b) => b.classList.toggle('is-on', Number(b.dataset.min) === state.minutes));
  }

  function renderPosture(d) {
    const p = d.posture || { score: 0, level: 'calm', factors: [] };
    const box = $('ccGauge');
    if (!box.querySelector('svg')) {
      const pt = (v, r) => [120 + r * Math.cos(Math.PI - (v / 100) * Math.PI), 120 - r * Math.sin(Math.PI - (v / 100) * Math.PI)];
      const seg = (a0, a1, color) => {
        const [x0, y0] = pt(a0, 112);
        const [x1, y1] = pt(a1, 112);
        return `<path d="M${x0.toFixed(2)},${y0.toFixed(2)} A112,112 0 0 1 ${x1.toFixed(2)},${y1.toFixed(2)}" stroke="${color}" stroke-width="3" fill="none"/>`;
      };
      const labels = [0, 20, 45, 70, 100].map((v) => {
        const [x, y] = pt(v, 124);
        return `<text class="g-max" x="${x.toFixed(1)}" y="${(y + 3).toFixed(1)}" text-anchor="middle">${v}</text>`;
      }).join('');
      box.innerHTML = `
        <svg viewBox="-12 -12 264 150" role="img" aria-label="Threat level gauge">
          <g class="g-bands">${seg(0, 19.5, 'var(--cc-ok)')}${seg(20.5, 44.5, 'var(--cc-low)')}${seg(45.5, 69.5, 'var(--cc-high)')}${seg(70.5, 100, 'var(--cc-crit)')}</g>
          ${labels}
          <path class="g-track" d="M26,120 A94,94 0 0 1 214,120" stroke-width="16" fill="none"/>
          <path class="g-value" d="M26,120 A94,94 0 0 1 214,120" stroke-width="16" fill="none" pathLength="100" stroke-dasharray="0 100"/>
          <circle class="g-dot" cx="26" cy="120" r="5"/>
          <text class="g-score" x="120" y="108" text-anchor="middle">0</text>
          <text class="g-max" x="120" y="128" text-anchor="middle">threat level</text>
        </svg>
        <div class="cc-level"><i></i><span></span></div>
        <div class="cc-factors"></div>`;
    }
    const tone = `cc-tone-${p.level}`;
    box.className = `cc-gauge ${tone}`;
    box.querySelector('.cc-level span').textContent = p.level;
    const factors = box.querySelector('.cc-factors');
    factors.innerHTML = (p.factors || []).length
      ? p.factors.map((f) => `<div><span>${esc(f.label)} · ${esc(f.detail)}</span><b>+${f.points}</b></div>`).join('')
      : '<p class="cc-dim">No open alerts, blocks or live detections</p>';
    const sev = p.openBySeverity || {};
    $('ccPostureMeta').textContent = `${sev.critical || 0} critical · ${sev.high || 0} high open`;
    animateGauge(Number(p.score) || 0);
  }

  function animateGauge(target) {
    const box = $('ccGauge');
    const apply = (v) => {
      const ang = Math.PI - (v / 100) * Math.PI;
      const dot = box.querySelector('.g-dot');
      dot.setAttribute('cx', (120 + 94 * Math.cos(ang)).toFixed(2));
      dot.setAttribute('cy', (120 - 94 * Math.sin(ang)).toFixed(2));
      box.querySelector('.g-value').setAttribute('stroke-dasharray', `${v.toFixed(2)} 100`);
      box.querySelector('.g-score').textContent = String(Math.round(v));
    };
    cancelAnimationFrame(state.gaugeRaf);
    const from = state.gauge;
    if (reduced() || Math.abs(target - from) < 0.5 || !active()) {
      state.gauge = target;
      apply(target);
      return;
    }
    const start = performance.now();
    const tick = (now) => {
      const k = Math.min(1, (now - start) / 700);
      const e = 1 - Math.pow(1 - k, 3);
      state.gauge = from + (target - from) * e;
      apply(state.gauge);
      if (k < 1) state.gaugeRaf = requestAnimationFrame(tick);
    };
    state.gaugeRaf = requestAnimationFrame(tick);
  }

  function tile({ key, label, value, unit, sub, tone, sparkValues, meter, go: page, good }) {
    const visual = sparkValues ? spark(sparkValues) : `<div class="meter"><i style="width:${Math.max(0, Math.min(100, meter || 0)).toFixed(1)}%"></i></div>`;
    return `<div class="cc-kpi ${tone}${good ? ' good' : ''}" data-kpi="${key}"${page ? ` data-go="${page}" role="button" tabindex="0"` : ''}>
      <span class="k">${esc(label)}</span>
      <span class="v">${value}${unit ? `<small>${esc(unit)}</small>` : ''}</span>
      <span class="s">${sub || '&nbsp;'}</span>
      ${visual}
    </div>`;
  }

  function renderKpis(d, core) {
    const tiles = [];
    const w = windowLabel(state.minutes);
    const series = core ? core.series || [] : [];
    const totals = core ? core.totals || {} : {};
    const prev = core ? core.previous || {} : {};
    const perMin = core && state.minutes ? (totals.requests || 0) / state.minutes : 0;
    tiles.push(tile({
      key: 'requests', label: `requests · ${w}`, tone: 't-allowed', go: 'requests', good: true,
      value: core ? fmt(totals.requests) : '—',
      sub: core ? `${perMin >= 10 ? Math.round(perMin) : perMin.toFixed(1)}/min ${delta(totals.requests, prev.requests)}` : 'core offline',
      sparkValues: series.map((b) => b.total),
    }));
    const rate = totals.requests ? Math.round(((totals.blocked || 0) / totals.requests) * 100) : 0;
    tiles.push(tile({
      key: 'blocked', label: `blocked · ${w}`, tone: 't-blocked', go: 'requests',
      value: core ? fmt(totals.blocked) : '—',
      sub: core ? `${rate}% of traffic ${delta(totals.blocked, prev.blocked)}` : 'core offline',
      sparkValues: series.map((b) => b.blocked),
    }));
    const sev = (d.posture && d.posture.openBySeverity) || {};
    const open = Object.values(sev).reduce((n, v) => n + (Number(v) || 0), 0);
    const vol = (d.volume || []).slice(-24).map((b) => (b.critical || 0) + (b.high || 0) + (b.medium || 0) + (b.low || 0) + (b.info || 0));
    tiles.push(tile({
      key: 'alerts', label: 'open alerts', tone: open ? (sev.critical ? 't-bad' : 't-warn') : 't-ok', go: 'alerts',
      value: fmt(open), sub: `${sev.critical || 0} crit · ${sev.high || 0} high`, sparkValues: vol,
    }));
    const k = d.kpis || {};
    tiles.push(tile({
      key: 'incidents', label: 'open incidents', tone: k.openIncidents ? 't-warn' : 't-ok', go: 'incidents',
      value: fmt(k.openIncidents || 0), sub: `${fmt(k.totalIncidents || 0)} total`,
      meter: k.totalIncidents ? ((k.openIncidents || 0) / k.totalIncidents) * 100 : 0,
    }));
    const hp = core ? core.honeypot_hits || {} : {};
    const traps = core && core.shield && core.shield.honeypot ? core.shield.honeypot.traps : 0;
    tiles.push(tile({
      key: 'honeypot', label: 'trap catches · 24h', tone: 't-accent', go: 'defense',
      value: core ? fmt(hp.day || 0) : '—', sub: core ? `${fmt(hp.window || 0)} in ${w} · ${traps} traps` : 'core offline',
      meter: core && totals.blocked ? Math.min(100, ((hp.window || 0) / totals.blocked) * 100) : 0,
    }));
    const ar = core ? core.arcade || {} : {};
    tiles.push(tile({
      key: 'arcade', label: 'arcade players', tone: 't-low', go: 'defense',
      value: core ? fmt(ar.players || 0) : '—',
      sub: core ? `${ar.live_games || 0} live · ${duration(ar.time_wasted_secs || 0)} wasted` : 'core offline',
      meter: ar.players ? Math.min(100, ((ar.live_games || 0) / ar.players) * 100) : 0,
    }));
    const h = d.host || {};
    const snap = h.snapshot;
    const memPct = snap && snap.mem.total ? (snap.mem.used / snap.mem.total) * 100 : 0;
    const cpu = snap ? snap.cpu : 0;
    tiles.push(tile({
      key: 'host', label: 'host health', tone: !snap ? 't-low' : cpu > 85 || memPct > 90 ? 't-bad' : cpu > 60 || memPct > 75 ? 't-warn' : 't-ok', go: 'infra',
      value: snap ? `${Math.round(cpu)}` : '—', unit: snap ? '% cpu' : '',
      sub: snap ? `mem ${Math.round(memPct)}% · load ${(snap.load[0] || 0).toFixed(2)}` : h.ok === false ? 'monitor offline' : 'warming up',
      sparkValues: (h.points || []).map((p) => p.cpu),
    }));
    tiles.push(tile({
      key: 'sources', label: `unique sources · ${w}`, tone: 't-accent', go: 'globe',
      value: core ? fmt(totals.ips || 0) : '—',
      sub: core ? `${(core.countries || []).filter((c) => c.country !== 'LAN' && c.country !== '??').length} countries ${delta(totals.ips, prev.ips)}` : 'core offline',
      sparkValues: core ? (core.hourly || []).map((b) => b.total) : null,
    }));
    $('ccKpis').innerHTML = tiles.join('');
  }

  function trafficColors() {
    return {
      allowed: cssVar('--cc-allowed', '#8b7cf6'),
      flagged: cssVar('--cc-flagged', '#e0af68'),
      blocked: cssVar('--cc-blocked', '#f7768e'),
      grid: cssVar('--cc-track', 'rgba(150,150,150,.15)'),
      text: getComputedStyle(document.documentElement).getPropertyValue('--text-dim').trim() || '#9aa3c0',
    };
  }

  function alpha(color, a) {
    return `color-mix(in srgb, ${color} ${Math.round(a * 100)}%, transparent)`;
  }

  function ensureChart() {
    const canvas = $('ccTrafficChart');
    if (!canvas || !window.Chart) return null;
    if (state.chart) return state.chart;
    const c = trafficColors();
    const ds = (label, color) => ({
      label, data: [], borderColor: color, backgroundColor: alpha(color, 0.28), fill: true, borderWidth: 1.4,
      pointRadius: 0, pointHoverRadius: 3, tension: 0.32, stack: 'v',
    });
    state.chart = new window.Chart(canvas.getContext('2d'), {
      type: 'line',
      data: { labels: [], datasets: [ds('allowed', c.allowed), ds('flagged', c.flagged), ds('blocked', c.blocked)] },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
          legend: { display: false },
          tooltip: { backgroundColor: isLight() ? '#ffffff' : '#0b0b12', titleColor: c.text, bodyColor: c.text, borderColor: cssVar('--cc-line', '#555'), borderWidth: 1, cornerRadius: 0, padding: 8, titleFont: { family: 'ui-monospace, monospace', size: 11 }, bodyFont: { family: 'ui-monospace, monospace', size: 11 } },
        },
        scales: {
          x: { grid: { display: false }, border: { color: c.grid }, ticks: { color: c.text, font: { family: 'ui-monospace, monospace', size: 10 }, maxRotation: 0, autoSkip: true, maxTicksLimit: 8 } },
          y: { stacked: true, beginAtZero: true, grid: { color: c.grid }, border: { display: false }, ticks: { color: c.text, font: { family: 'ui-monospace, monospace', size: 10 }, precision: 0, maxTicksLimit: 5 } },
        },
      },
    });
    return state.chart;
  }

  function recolorChart() {
    if (!state.chart) return;
    const c = trafficColors();
    const [a, f, b] = state.chart.data.datasets;
    [[a, c.allowed], [f, c.flagged], [b, c.blocked]].forEach(([ds, color]) => { ds.borderColor = color; ds.backgroundColor = alpha(color, 0.28); });
    const o = state.chart.options;
    o.scales.x.ticks.color = c.text;
    o.scales.y.ticks.color = c.text;
    o.scales.y.grid.color = c.grid;
    o.scales.x.border.color = c.grid;
    o.plugins.tooltip.backgroundColor = isLight() ? '#ffffff' : '#0b0b12';
    o.plugins.tooltip.titleColor = c.text;
    o.plugins.tooltip.bodyColor = c.text;
    state.chart.update('none');
  }

  function renderTraffic(d, core) {
    const empty = $('ccTrafficEmpty');
    const chart = ensureChart();
    const series = core ? core.series || [] : [];
    const step = core ? core.step_seconds || 60 : 60;
    if (chart) {
      chart.data.labels = series.map((b) => new Date(b.t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
      chart.data.datasets[0].data = series.map((b) => b.allowed);
      chart.data.datasets[1].data = series.map((b) => b.flagged);
      chart.data.datasets[2].data = series.map((b) => b.blocked);
      chart.update('none');
    }
    const total = series.reduce((n, b) => n + (b.total || 0), 0);
    const peak = series.reduce((m, b) => Math.max(m, b.total || 0), 0);
    const last = series.length ? series[series.length - 1].total || 0 : 0;
    $('ccTrafficMeta').textContent = core ? `${fmt(total)} req · peak ${fmt(peak)}/${step >= 600 ? '10m' : 'min'}` : '';
    $('ccRate').textContent = core ? `${fmt(last)} req ${step >= 600 ? 'this 10m' : 'this min'}` : '';
    if (!core) {
      empty.hidden = false;
      empty.innerHTML = `<b>${esc(coreReason(d))}</b><span>Traffic appears once the Rust core is running and linked.</span>`;
    } else if (!total) {
      empty.hidden = false;
      const port = core.proxy ? core.proxy.port : '';
      empty.innerHTML = `<b>No proxied traffic in the last ${windowLabel(state.minutes)}</b><span>Send requests through <code>${esc(`${location.protocol}//${location.hostname}:${port}`)}</code> to see them here.</span>`;
    } else {
      empty.hidden = true;
    }
  }

  function layer(cls, name, detail, stateText, count, page) {
    const c = Number(count) || 0;
    return `<div class="cc-layer ${cls}" data-go="${page || ''}" title="${esc(detail || '')}">
      <i class="dot"></i>
      <span class="name">${esc(name)}${detail ? `<small>${esc(detail)}</small>` : ''}</span>
      <span class="state">${esc(stateText)}</span>
      <span class="count${c ? '' : ' zero'}">${count == null ? '' : fmt(c)}</span>
    </div>`;
  }

  function renderLayers(d, core) {
    const out = [];
    const rules = core ? core.rules || [] : [];
    const hits = (test) => rules.filter((r) => test(r.rule)).reduce((n, r) => n + r.hits, 0);
    if (!core) {
      out.push(layer('bad', 'Rust core', coreReason(d), 'down', null, 'infra'));
    } else {
      const s = core.shield || {};
      out.push(layer('on', 'Reverse proxy', `:${core.proxy.port}${core.proxy.service ? ` → ${core.proxy.service}` : ''}`, 'on', core.totals.requests, 'requests'));
      const crs = s.crs || {};
      const crsState = !crs.enabled ? 'off' : crs.state === 'active' ? 'on' : crs.state || 'loading';
      out.push(layer(!crs.enabled ? 'off' : crs.state === 'active' ? 'on' : crs.state === 'error' ? 'bad' : 'warn', 'OWASP CRS', crs.loaded ? `${crs.loaded} rules · PL${crs.paranoia || 1}` : crs.error || '', crsState, hits((r) => r.startsWith('crs_')), 'defense'));
      const cs = s.crowdsec || {};
      out.push(layer(!cs.enabled ? 'off' : cs.error ? 'bad' : 'on', 'CrowdSec', cs.enabled ? `${fmt(cs.decisions || 0)} bans synced` : 'not configured', cs.enabled ? (cs.error ? 'error' : 'on') : 'off', hits((r) => r === 'crowdsec_ban'), 'defense'));
      const hp = s.honeypot || {};
      out.push(layer(hp.enabled ? 'on' : 'off', 'Honeypots', hp.enabled ? `${hp.traps} traps${hp.auto_deny ? ' · auto-deny' : ''}` : 'disabled', hp.enabled ? 'armed' : 'off', hits((r) => r === 'honeypot' || r === 'honeytoken'), 'defense'));
      const ar = core.arcade || {};
      out.push(layer(ar.enabled ? 'on' : 'off', 'Arcade trap', ar.enabled ? `${ar.players || 0} players · ${ar.live_games || 0} live` : 'disabled', ar.enabled ? 'armed' : 'off', hits((r) => r === 'arcade_trap'), 'defense'));
      out.push(layer('on', 'IP policy & rate limit', 'deny · geo · per-IP', 'on', hits((r) => r === 'denied_ip' || r === 'rate_limit' || r === 'tor_exit' || r === 'datacenter_ip'), 'globe'));
      const gl = s.gitleaks || {};
      const open = s.scan_open || {};
      out.push(layer(gl.running ? 'warn' : gl.installed ? 'on' : 'off', 'Gitleaks', gl.installed ? (gl.last_run ? `last run ${ago(gl.last_run)}` : 'ready') : 'not installed', gl.running ? 'running' : gl.installed ? 'ready' : 'off', gl.installed ? open.gitleaks || 0 : null, 'defense'));
      const nu = s.nuclei || {};
      out.push(layer(nu.running ? 'warn' : nu.installed ? 'on' : 'off', 'Nuclei', nu.installed ? (nu.last_run ? `last run ${ago(nu.last_run)}` : 'ready') : 'not installed', nu.running ? 'running' : nu.installed ? 'ready' : 'off', nu.installed ? open.nuclei || 0 : null, 'defense'));
      const db = core.db_guard || {};
      out.push(layer(db.targets ? (db.open_findings ? 'warn' : 'on') : 'off', 'Database guard', db.targets ? `${db.targets} db · ${db.protected} enforcing · ${db.open_findings} findings` : 'no database attached', db.targets ? 'watching' : 'off', db.targets ? db.threats_day : null, 'databases'));
    }
    const h = d.host || {};
    const hs = h.snapshot;
    out.push(layer(h.ok && hs ? (h.stale ? 'warn' : 'on') : h.ok ? 'warn' : 'off', 'Host monitor', hs ? `${hs.hostname} · ${h.sampling}` : h.ok ? 'warming up' : 'unavailable', hs ? (h.stale ? 'stale' : 'live') : h.ok ? 'idle' : 'off', null, 'infra'));
    const ai = d.ai || {};
    out.push(layer(ai.provider ? (ai.usage && ai.usage.blocked ? 'warn' : 'on') : 'off', 'AI provider', ai.provider ? `${ai.provider.provider} · ${ai.provider.model || 'default'}` : 'rules-only mode', ai.provider ? (ai.usage && ai.usage.blocked ? 'capped' : 'ready') : 'off', ai.usage ? ai.usage.todayRequests : null, 'ai-settings'));
    $('ccLayerList').innerHTML = out.join('');
    const onCount = (out.join('').match(/class="cc-layer on"/g) || []).length;
    $('ccLayersMeta').textContent = `${onCount}/${out.length} active · hits in ${windowLabel(state.minutes)}`;
  }

  function loadTopo() {
    if (state.topo) return Promise.resolve(state.topo);
    if (!state.topoLoading) {
      state.topoLoading = fetch('/assets/countries-110m.json')
        .then((r) => { if (!r.ok) throw new Error('map data'); return r.json(); })
        .then((topo) => {
          state.topo = window.topojson.feature(topo, topo.objects.countries).features;
          return state.topo;
        })
        .catch((err) => { state.topoLoading = null; throw err; });
    }
    return state.topoLoading;
  }

  function buildMap(stage) {
    const d3 = window.d3;
    const w = Math.max(200, stage.clientWidth);
    const h = Math.max(150, stage.clientHeight);
    const projection = d3.geoNaturalEarth1().fitExtent([[6, 6], [w - 6, h - 6]], { type: 'Sphere' });
    const path = d3.geoPath(projection);
    d3.select(stage).select('svg').remove();
    const svg = d3.select(stage).append('svg').attr('viewBox', `0 0 ${w} ${h}`).attr('aria-label', 'Map of attack origins');
    svg.append('path').attr('class', 'sphere').attr('d', path({ type: 'Sphere' }));
    svg.append('path').attr('class', 'grat').attr('d', path(d3.geoGraticule10()));
    const land = svg.append('g').attr('class', 'lands').selectAll('path').data(state.topo).join('path').attr('class', 'land').attr('d', path);
    svg.append('g').attr('class', 'arcs');
    svg.append('g').attr('class', 'flows');
    svg.append('g').attr('class', 'nodes');
    const hg = svg.append('g').attr('class', 'homeg');
    hg.append('circle').attr('class', 'home-ring').attr('r', 6);
    hg.append('circle').attr('class', 'home').attr('r', 4.5);
    hg.append('text').attr('class', 'home-label').attr('dy', -10).attr('text-anchor', 'middle');
    let tip = stage.querySelector('.cc-map-tip');
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'cc-map-tip';
      tip.hidden = true;
      stage.appendChild(tip);
    }
    state.map = { svg, projection, w, h, land, tip };
  }

  function arcPath(a, b) {
    const dx = b[0] - a[0];
    const dy = b[1] - a[1];
    const dist = Math.hypot(dx, dy) || 1;
    const mx = (a[0] + b[0]) / 2;
    const my = (a[1] + b[1]) / 2;
    const lift = Math.min(120, dist * 0.28);
    const nx = -dy / dist;
    const ny = dx / dist;
    const sign = ny > 0 ? -1 : 1;
    return `M${a[0].toFixed(1)},${a[1].toFixed(1)}Q${(mx + nx * lift * sign).toFixed(1)},${(my + ny * lift * sign).toFixed(1)} ${b[0].toFixed(1)},${b[1].toFixed(1)}`;
  }

  function featureFor(code, lon, lat) {
    if (!code || code === 'LAN' || code === '??') return null;
    if (state.countryFeature.has(code)) return state.countryFeature.get(code);
    const f = state.topo.find((ft) => window.d3.geoContains(ft, [lon, lat])) || null;
    state.countryFeature.set(code, f);
    return f;
  }

  async function renderMap(d, core) {
    const stage = $('ccMapStage');
    const empty = $('ccMapEmpty');
    const origins = core ? core.origins || [] : [];
    const countries = core ? core.countries || [] : [];
    renderCountries(countries, core, d);
    const geoKnown = countries.filter((c) => c.country !== 'LAN' && c.country !== '??').length;
    $('ccMapMeta').textContent = core ? `${origins.length} located sources · ${geoKnown} countries` : '';
    if (!window.d3 || !window.topojson) {
      empty.hidden = false;
      empty.innerHTML = '<b>Map libraries did not load</b>';
      return;
    }
    try { await loadTopo(); } catch (_) {
      empty.hidden = false;
      empty.innerHTML = '<b>World map data unavailable</b>';
      return;
    }
    if (!state.map || Math.abs(state.map.w - stage.clientWidth) > 2 || Math.abs(state.map.h - stage.clientHeight) > 2) {
      if (stage.clientWidth < 50) return;
      buildMap(stage);
    }
    const m = state.map;
    const hm = home();
    const hp = m.projection([hm.lon, hm.lat]);
    m.svg.select('.homeg').attr('transform', `translate(${hp[0].toFixed(1)},${hp[1].toFixed(1)})`);
    m.svg.select('.home-label').text(hm.guessed ? 'you (guessed)' : 'you');

    const byCountry = new Map();
    countries.forEach((c) => {
      if (c.lat == null || c.lon == null) return;
      const f = featureFor(c.country, c.lon, c.lat);
      if (f) byCountry.set(f, (byCountry.get(f) || 0) + c.requests);
    });
    const maxC = Math.max(1, ...byCountry.values());
    m.land.classed('hit', (f) => byCountry.has(f)).style('--w', (f) => (byCountry.has(f) ? Math.sqrt(byCountry.get(f) / maxC).toFixed(3) : null));

    const top = origins.slice().sort((a, b) => (b.blocked + b.requests) - (a.blocked + a.requests)).slice(0, 48);
    const maxR = Math.max(1, ...top.map((o) => o.requests));
    const width = (o) => 0.7 + Math.sqrt(o.requests / maxR) * 2.6;
    const kind = (o) => (o.blocked ? 'blocked' : o.flagged ? 'flagged' : '');
    const pts = top.map((o) => ({ o, p: m.projection([o.lon, o.lat]) })).filter((x) => x.p);
    const d3 = window.d3;
    m.svg.select('.arcs').selectAll('path').data(pts, (x) => x.o.ip).join('path')
      .attr('class', (x) => `arc ${kind(x.o)}`)
      .style('--sw', (x) => width(x.o).toFixed(2))
      .attr('d', (x) => arcPath(x.p, hp));
    m.svg.select('.flows').selectAll('path').data(reduced() ? [] : pts.slice(0, 28), (x) => x.o.ip).join('path')
      .attr('class', (x) => `flow ${kind(x.o)}`)
      .style('--sw', (x) => width(x.o).toFixed(2))
      .style('--delay', (x, i) => `${-((i * 0.37) % 1.8).toFixed(2)}s`)
      .attr('d', (x) => arcPath(x.p, hp));
    m.svg.select('.nodes').selectAll('circle').data(pts, (x) => x.o.ip).join('circle')
      .attr('class', (x) => `node ${kind(x.o)}`)
      .attr('cx', (x) => x.p[0].toFixed(1))
      .attr('cy', (x) => x.p[1].toFixed(1))
      .attr('r', (x) => (2.4 + Math.sqrt(x.o.requests / maxR) * 7).toFixed(1))
      .on('mouseenter', (ev, x) => {
        const o = x.o;
        m.tip.hidden = false;
        m.tip.innerHTML = `<b>${esc(o.ip)}</b> ${esc(o.country || '')}<br>${esc([o.city, o.country_name].filter(Boolean).join(', '))}<br>${fmt(o.requests)} req · ${fmt(o.blocked)} blocked${o.rule ? `<br>${esc(ruleLabel(o.rule))}` : ''}`;
        const r = m.svg.node().getBoundingClientRect();
        const sx = r.width / m.w;
        const left = x.p[0] * sx + 12;
        m.tip.style.left = `${Math.min(left, r.width - 190)}px`;
        m.tip.style.top = `${Math.max(4, x.p[1] * sx - 10)}px`;
      })
      .on('mouseleave', () => { m.tip.hidden = true; })
      .on('click', (ev, x) => inspectIp(x.o.ip));
    d3.select(stage).select('.homeg').raise();

    if (!core) {
      empty.hidden = false;
      empty.innerHTML = `<b>${esc(coreReason(d))}</b>`;
    } else if (!origins.length) {
      empty.hidden = false;
      const lan = countries.find((c) => c.country === 'LAN');
      empty.innerHTML = lan
        ? `<b>Only private-network traffic in the last ${windowLabel(state.minutes)}</b><span>${fmt(lan.requests)} requests from LAN addresses have no location.</span>`
        : `<b>No located attackers in the last ${windowLabel(state.minutes)}</b><span>Origins appear here as soon as public IPs hit the proxy.</span>`;
    } else {
      empty.hidden = true;
    }
  }

  function renderCountries(countries, core, d) {
    const list = $('ccCountries');
    if (!core) { list.innerHTML = ''; return; }
    const rows = countries.slice(0, 9);
    if (!rows.length) { list.innerHTML = '<li class="cc-dim">No sources yet</li>'; return; }
    const max = Math.max(1, ...rows.map((c) => c.requests));
    list.innerHTML = rows.map((c) => {
      const a = (c.requests / max) * 100;
      const b = (c.blocked / max) * 100;
      return `<li title="${esc(c.name)} · ${c.requests} requests · ${c.blocked} blocked"><span class="cc">${esc(c.country)}</span><span class="nm">${esc(c.name)}</span><span class="n">${fmt(c.requests)}</span><span class="bar"><i style="width:${a.toFixed(1)}%"></i><i class="b" style="width:${b.toFixed(1)}%"></i></span></li>`;
    }).join('');
  }

  function renderTypes(d, core) {
    const wrap = $('ccDonut');
    const list = $('ccTypeList');
    const rules = core ? core.rules || [] : [];
    const fam = new Map();
    rules.forEach((r) => {
      const f = family(r.rule);
      const cur = fam.get(f[0]) || { f, hits: 0, rules: [] };
      cur.hits += r.hits;
      cur.rules.push(r);
      fam.set(f[0], cur);
    });
    const data = [...fam.values()].sort((a, b) => b.hits - a.hits);
    const total = data.reduce((n, x) => n + x.hits, 0);
    $('ccTypesMeta').textContent = core ? `${fmt(total)} rule hits · ${windowLabel(state.minutes)}` : '';
    const d3 = window.d3;
    const size = 190;
    const r = size / 2;
    if (!d3) return;
    let svg = d3.select(wrap).select('svg');
    if (svg.empty()) {
      svg = d3.select(wrap).append('svg').attr('viewBox', `${-r} ${-r} ${size} ${size}`);
      svg.append('circle').attr('class', 'ring').attr('r', r - 16).attr('stroke-width', 26);
      svg.append('g').attr('class', 'slices');
      svg.append('text').attr('class', 'c-total').attr('text-anchor', 'middle').attr('dy', 4);
      svg.append('text').attr('class', 'c-label').attr('text-anchor', 'middle').attr('dy', 22);
    }
    const arc = d3.arc().innerRadius(r - 30).outerRadius(r - 2).padAngle(0.012);
    const pie = d3.pie().sort(null).value((x) => x.hits);
    const center = (x) => {
      svg.select('.c-total').text(x ? fmt(x.hits) : fmt(total));
      svg.select('.c-label').text(x ? x.f[1].slice(0, 20) : total ? 'rule hits' : 'no attacks');
    };
    const wrapEl = wrap.parentElement;
    const hot = (key) => {
      state.hotType = key;
      wrapEl.classList.toggle('hovering', !!key);
      svg.selectAll('.slice').classed('is-hot', (x) => x.data.f[0] === key);
      list.querySelectorAll('li').forEach((li) => li.classList.toggle('is-hot', li.dataset.key === key));
      center(data.find((x) => x.f[0] === key));
    };
    svg.select('.slices').selectAll('path').data(pie(data), (x) => x.data.f[0]).join('path')
      .attr('class', 'slice')
      .attr('fill', (x) => familyColor(x.data.f))
      .attr('d', arc)
      .on('mouseenter', (ev, x) => hot(x.data.f[0]))
      .on('mouseleave', () => hot(null))
      .on('click', () => go('requests'));
    center(null);
    list.innerHTML = data.length
      ? data.slice(0, 10).map((x) => `<li data-key="${x.f[0]}" title="${esc(x.rules.map((r2) => `${ruleLabel(r2.rule)}: ${r2.hits}`).join('\n'))}"><i style="background:${familyColor(x.f)}"></i><span class="nm">${esc(x.f[1])}</span><span class="n">${fmt(x.hits)}</span></li>`).join('')
      : `<li class="cc-dim" style="grid-column:1/-1;display:block;cursor:default">${core ? `Nothing detected in the last ${windowLabel(state.minutes)}` : esc(coreReason(d))}</li>`;
    list.onmouseover = (ev) => { const li = ev.target.closest('li[data-key]'); if (li) hot(li.dataset.key); };
    list.onmouseleave = () => hot(null);
  }

  function renderIps(d, core) {
    const box = $('ccIpTable');
    const rows = core ? core.top_ips || [] : [];
    if (!rows.length) {
      box.innerHTML = `<div class="cc-note">${core ? `<b>No sources in the last ${windowLabel(state.minutes)}</b><br>Each client that sends a request through the proxy shows up here with its verdict.` : `<b>${esc(coreReason(d))}</b>`}</div>`;
      return;
    }
    const max = Math.max(1, ...rows.map((r) => r.requests));
    const head = '<div class="cc-tr cc-th"><span>source</span><span>geo</span><span>requests</span><span>verdict</span><span>last rule</span><span class="num">risk</span></div>';
    const body = rows.slice(0, 10).map((r) => {
      const allowed = Math.max(0, r.requests - r.blocked - r.flagged);
      const scale = (n) => ((n / max) * 100).toFixed(2);
      return `<div class="cc-tr" data-ip="${esc(r.ip)}" title="${esc([r.city, r.country_name, r.org].filter(Boolean).join(' · '))}">
        <span class="ip mono">${esc(r.ip)}</span>
        <span class="geo">${esc(r.country || (r.verdict === 'private' ? 'LAN' : '··'))}</span>
        <span class="cc-vol"><span class="track"><i class="a" style="width:${scale(allowed)}%"></i><i class="f" style="width:${scale(r.flagged)}%"></i><i class="b" style="width:${scale(r.blocked)}%"></i></span><b>${fmt(r.requests)}</b></span>
        <span><span class="cc-chip v-${esc(r.verdict || 'unknown')}">${esc(r.verdict || 'unknown')}</span></span>
        <span class="rule">${esc(ruleLabel(r.rule) || '—')}</span>
        <span class="num">${r.risk || 0}</span>
      </div>`;
    }).join('');
    box.innerHTML = `${head}<div class="cc-tbody">${body}</div>`;
  }

  function feedItems(d, core) {
    const items = [];
    (core ? core.recent || [] : []).forEach((r) => {
      const label = ruleLabel(r.rule || (r.rules || [])[0]) || 'flagged';
      items.push({
        kind: 'request', key: `r:${r.id}`, at: r.at, ip: r.ip,
        chip: r.blocked ? ['blocked', 's-blocked'] : ['flagged', 's-flagged'],
        title: `${r.method} ${r.path}`,
        sub: `${r.ip || ''}${r.country ? ` ${r.country}` : ''} · ${label}${r.status ? ` · ${r.status}` : ''}`,
      });
    });
    (d.recentAlerts || []).forEach((a) => {
      items.push({
        kind: 'alert', key: `a:${a.id}`, id: a.id, at: a.detectedAt,
        chip: [a.severity || 'medium', `s-${a.severity || 'medium'}`],
        title: a.title || 'Alert', sub: `alert · ${a.status || 'new'}${a.ipAddress ? ` · ${a.ipAddress}` : ''}`,
      });
    });
    (d.recentIncidents || []).forEach((i) => {
      items.push({
        kind: 'incident', key: `i:${i.id}`, id: i.id, at: i.createdAt,
        chip: [i.severity || 'medium', `s-${i.severity || 'medium'}`],
        title: i.title || 'Incident', sub: `incident · ${i.status || 'open'} · ${i.alertCount || 0} alerts`,
      });
    });
    return items.sort((a, b) => new Date(b.at) - new Date(a.at)).slice(0, 40);
  }

  function renderFeed(d, core) {
    const box = $('recentThreats');
    const all = feedItems(d, core);
    const items = state.feed === 'all' ? all : all.filter((x) => x.kind === state.feed);
    if (!items.length) {
      const what = state.feed === 'all' ? 'events' : `${state.feed}s`;
      box.innerHTML = `<div class="cc-note"><b>No recent ${what}</b><br>Blocked requests, alerts and incidents stream in here as they happen.</div>`;
      return;
    }
    box.innerHTML = items.map((x) => {
      const fresh = !state.firstFeed && !state.seen.has(x.key);
      const attr = x.kind === 'alert' ? `data-alert-id="${esc(x.id)}"` : x.kind === 'incident' ? `data-incident="${esc(x.id)}"` : `data-req-ip="${esc(x.ip || '')}"`;
      return `<div class="cc-ev${fresh ? ' is-new' : ''}" ${attr}>
        <span class="cc-chip ${x.chip[1]}">${esc(x.chip[0])}</span>
        <span class="what"><b>${esc(x.title)}</b><small>${esc(x.sub)}</small></span>
        <time datetime="${esc(x.at)}">${esc(ago(x.at))}</time>
      </div>`;
    }).join('');
    all.forEach((x) => state.seen.add(x.key));
    if (state.seen.size > 2000) state.seen = new Set(all.map((x) => x.key));
    state.firstFeed = false;
  }

  function renderHeat(volume) {
    const box = $('volumeHeat');
    const byHour = new Map();
    let total = 0;
    let peak = 0;
    (volume || []).forEach((b) => {
      const n = (b.critical || 0) + (b.high || 0) + (b.medium || 0) + (b.low || 0) + (b.info || 0);
      byHour.set(String(b.t).slice(0, 13), { n, crit: (b.critical || 0) > 0, sev: b });
      total += n;
      peak = Math.max(peak, n);
    });
    const now = new Date();
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const hours = Array.from({ length: 24 }, (_, h) => `<span>${h % 6 === 0 ? String(h).padStart(2, '0') : ''}</span>`).join('');
    const rows = [`<div class="cc-hrow cc-hhead"><span></span>${hours}<span>total</span></div>`];
    for (let i = 6; i >= 0; i -= 1) {
      const day = new Date(today - i * 86400000);
      const iso = day.toISOString().slice(0, 10);
      let dayTotal = 0;
      const cells = Array.from({ length: 24 }, (_, h) => {
        const key = `${iso}T${String(h).padStart(2, '0')}`;
        const cell = byHour.get(key);
        const isNow = i === 0 && h === now.getUTCHours();
        if (!cell || !cell.n) return `<i class="cc-hcell${isNow ? ' now' : ''}" title="${iso} ${String(h).padStart(2, '0')}:00 UTC · 0"></i>`;
        dayTotal += cell.n;
        const w = Math.sqrt(cell.n / Math.max(1, peak));
        const s = cell.sev;
        const detail = ['critical', 'high', 'medium', 'low'].filter((k) => s[k]).map((k) => `${s[k]} ${k}`).join(', ');
        return `<i class="cc-hcell on${cell.crit ? ' crit' : ''}${isNow ? ' now' : ''}" style="--w:${w.toFixed(3)}" title="${iso} ${String(h).padStart(2, '0')}:00 UTC · ${cell.n} alerts (${detail})"></i>`;
      }).join('');
      const label = day.toLocaleDateString([], { weekday: 'short', day: '2-digit', timeZone: 'UTC' });
      rows.push(`<div class="cc-hrow"><span>${esc(label)}</span>${cells}<span>${dayTotal || '·'}</span></div>`);
    }
    const scale = [0.12, 0.35, 0.6, 0.85, 1].map((w) => `<i style="background:color-mix(in srgb, var(--accent) ${Math.round(w * 85 + 12)}%, transparent)"></i>`).join('');
    rows.push(`<div class="cc-hscale">${total ? `${fmt(total)} alerts · peak ${peak}/h ·` : 'no alerts in 7 days ·'} less ${scale} more · <i style="box-shadow: inset 0 0 0 1.5px var(--cc-crit)"></i> critical</div>`);
    box.innerHTML = rows.join('');
    $('ccHeatMeta').textContent = 'UTC';
  }

  function renderMitre(cov) {
    const box = $('ccMitreGrid');
    const entries = TACTIC_ORDER.map((id) => [id, cov[id] || { label: TACTIC_SHORT[id], count: 0 }]);
    const max = Math.max(1, ...entries.map(([, v]) => v.count || 0));
    const seen = entries.filter(([, v]) => v.count > 0).length;
    box.innerHTML = entries.map(([id, v]) => {
      const w = v.count ? 0.08 + (v.count / max) * 0.6 : 0;
      const techs = Object.entries(v.techniques || {}).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([t, n]) => `${t} ×${n}`).join(', ');
      return `<div class="cc-tac${v.count ? ' hot' : ''}${w > 0.45 ? ' strong' : ''}" style="--w:${w.toFixed(3)}" title="${esc(`${id} ${v.label || ''}${techs ? `\n${techs}` : ''}`)}" data-go="mitre"><span>${esc(TACTIC_SHORT[id] || v.label)}</span><b>${v.count || 0}</b></div>`;
    }).join('');
    $('ccMitreMeta').textContent = `${seen}/${TACTIC_ORDER.length} tactics seen`;
  }

  function vital(k, v, visual, tone) {
    return `<div class="cc-vital ${tone || ''}"><span class="k">${k}</span><span class="v">${v}</span>${visual}</div>`;
  }

  function renderHost(h) {
    const box = $('ccHostBody');
    if (!h.ok) {
      box.innerHTML = `<div class="cc-note"><b>Host monitor unavailable</b><br>${esc(h.reason === 'not_configured' ? 'Link the Rust core to see CPU, memory, disk and network.' : h.error || 'The core did not answer.')}</div>`;
      return;
    }
    const s = h.snapshot;
    if (!s) {
      box.innerHTML = `<div class="cc-note"><b>${h.enabled === false ? 'Host monitoring is turned off' : 'Collecting the first sample'}</b><br>${h.enabled === false ? 'Enable it with SYMBIOTE_HOST_MONITOR.' : 'Vitals appear within a few seconds.'}</div>`;
      return;
    }
    const pts = h.points || [];
    const memPct = s.mem.total ? (s.mem.used / s.mem.total) * 100 : 0;
    const disk = s.disks[0];
    const diskPct = disk && disk.total ? (disk.used / disk.total) * 100 : 0;
    const bar = (pct, tone) => `<div class="bar" style="--tone:${tone}"><i style="width:${Math.min(100, pct).toFixed(1)}%"></i></div>`;
    const toneFor = (pct) => (pct > 90 ? 'var(--cc-bad)' : pct > 75 ? 'var(--cc-warn)' : 'var(--cc-allowed)');
    const up = s.uptime ? duration(s.uptime) : '';
    box.innerHTML = [
      vital('cpu', `${s.cpu.toFixed(1)}%`, spark(pts.map((p) => p.cpu), { max: 100 })),
      vital('mem', `${Math.round(memPct)}% <small class="cc-dim">${bytes(s.mem.used)}</small>`, spark(pts.map((p) => p.mem), { max: 100 })),
      vital('disk', `${Math.round(diskPct)}%`, disk ? bar(diskPct, toneFor(diskPct)) : '<span class="cc-dim">no disks</span>'),
      vital('net', `${bytes(s.rx + s.tx, true)}`, spark(pts.map((p) => (p.rx || 0) + (p.tx || 0)))),
      `<div class="cc-hostline"><span><b>${esc(s.hostname)}</b></span>${up ? `<span>up <b>${esc(up)}</b></span>` : ''}<span>load <b>${(s.load[0] || 0).toFixed(2)}</b></span><span><b>${s.processes}</b> procs</span><span><b>${s.ports}</b> ports</span>${s.temp != null ? `<span><b>${Math.round(s.temp)}°C</b></span>` : ''}${disk ? `<span>${esc(disk.mount)} <b>${bytes(disk.total - disk.used)}</b> free</span>` : ''}</div>`,
    ].join('');
  }

  function ring(pct, label, sub, tone) {
    const r = 34;
    const c = 2 * Math.PI * r;
    const v = Math.max(0, Math.min(1, pct));
    return `<div class="cc-ring" style="--tone:${tone}"><svg viewBox="0 0 84 84"><circle class="r-track" cx="42" cy="42" r="${r}" stroke-width="8"/><circle class="r-val" cx="42" cy="42" r="${r}" stroke-width="8" stroke-dasharray="${(c * v).toFixed(2)} ${c.toFixed(2)}"/><text x="42" y="44" text-anchor="middle">${esc(label)}</text><text class="sub" x="42" y="58" text-anchor="middle">${esc(sub)}</text></svg></div>`;
  }

  function renderAi(ai) {
    const box = $('ccAiBody');
    if (!ai.provider) {
      box.innerHTML = `<div class="cc-note"><b>No AI provider configured</b><br>Symbiote is running in rules-only mode. Add a provider and set token budgets in the AI Engine.</div>`;
      return;
    }
    const u = ai.usage || {};
    const used = u.todayTokens || 0;
    const cap = u.dailyTokens;
    const pct = cap ? used / cap : 0;
    const tone = !cap ? 'var(--accent)' : pct >= 0.9 ? 'var(--cc-bad)' : pct >= 0.7 ? 'var(--cc-warn)' : 'var(--cc-ok)';
    const hist = u.history || [];
    const maxH = Math.max(1, ...hist.map((x) => x.tokens));
    const bars = hist.map((x, i) => `<i class="${i === hist.length - 1 ? 'today' : ''}" style="height:${Math.max(2, (x.tokens / maxH) * 100).toFixed(1)}%" title="${esc(x.day)} · ${x.tokens} tokens · ${x.requests} requests"></i>`).join('');
    box.innerHTML = `
      <div class="cc-ai-top">
        ${ring(cap ? pct : used ? 1 : 0, fmt(used), cap ? `of ${fmt(cap)}` : 'no cap', tone)}
        <div class="cc-ai-facts">
          <span class="model">${esc(ai.provider.model || u.model || 'default model')}</span>
          <span>${esc(ai.provider.name || ai.provider.provider)} · ${esc(ai.provider.provider)}</span>
          <span><b>${fmt(u.todayRequests || 0)}</b> requests today${u.requestsPerMinute ? ` · ${fmt(u.requestsPerMinute)}/min cap` : ''}</span>
          <span><b>${fmt(u.monthTokens || 0)}</b> tokens this month${u.monthlyTokens ? ` / ${fmt(u.monthlyTokens)}` : ''}${u.todayCost ? ` · $${Number(u.todayCost).toFixed(2)} today` : ''}</span>
          ${u.blocked ? `<span style="color:var(--cc-bad)">capped: ${esc(u.blocked)}</span>` : `<span>${ai.providers} provider${ai.providers === 1 ? '' : 's'} enabled</span>`}
        </div>
      </div>
      ${hist.length ? `<div class="cc-bars" aria-label="Tokens per day, last ${hist.length} days">${bars}</div><div class="cc-bars-label"><span>${esc(hist[0].day.slice(5))}</span><span>tokens / day</span><span>today</span></div>` : ''}`;
  }

  function bind() {
    const page = $('page-dashboard');
    if (!page) return;
    $('ccWindow').addEventListener('click', (ev) => {
      const b = ev.target.closest('button[data-min]');
      if (!b) return;
      const m = Number(b.dataset.min);
      if (!WINDOWS.includes(m) || m === state.minutes) return;
      state.minutes = m;
      localStorage.setItem(MIN_KEY, String(m));
      document.querySelectorAll('#ccWindow button').forEach((x) => x.classList.toggle('is-on', x === b));
      disconnect();
      sync();
    });
    $('ccFeedFilter').addEventListener('click', (ev) => {
      const b = ev.target.closest('button[data-feed]');
      if (!b) return;
      state.feed = b.dataset.feed;
      document.querySelectorAll('#ccFeedFilter button').forEach((x) => x.classList.toggle('is-on', x === b));
      if (state.data) renderFeed(state.data, state.data.core && state.data.core.ok ? state.data.core : null);
    });
    $('recentThreats').addEventListener('click', (ev) => {
      if (ev.target.closest('[data-alert-id]')) return;
      const inc = ev.target.closest('[data-incident]');
      if (inc) { go('incidents'); return; }
      const req = ev.target.closest('[data-req-ip]');
      if (req) inspectIp(req.dataset.reqIp);
    });
    $('ccIpTable').addEventListener('click', (ev) => {
      const row = ev.target.closest('[data-ip]');
      if (row) inspectIp(row.dataset.ip);
    });
    page.addEventListener('click', (ev) => {
      const el = ev.target.closest('[data-go]');
      if (el && el.dataset.go && page.contains(el)) go(el.dataset.go);
    });
    page.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Enter' && ev.key !== ' ') return;
      const el = ev.target.closest('.cc-kpi[data-go]');
      if (el) { ev.preventDefault(); go(el.dataset.go); }
    });
    document.querySelectorAll('#ccWindow button').forEach((x) => x.classList.toggle('is-on', Number(x.dataset.min) === state.minutes));
    new MutationObserver(sync).observe(page, { attributes: true, attributeFilter: ['class'] });
    document.addEventListener('visibilitychange', sync);
    new MutationObserver(() => {
      recolorChart();
      if (state.data) {
        const core = state.data.core && state.data.core.ok ? state.data.core : null;
        try { renderTypes(state.data, core); } catch (_) {}
      }
    }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    if (window.ResizeObserver) {
      let t = null;
      new ResizeObserver(() => {
        clearTimeout(t);
        t = setTimeout(() => {
          if (!active() || !state.data || !state.map) return;
          const stage = $('ccMapStage');
          if (Math.abs(state.map.w - stage.clientWidth) > 2 || Math.abs(state.map.h - stage.clientHeight) > 2) {
            renderMap(state.data, state.data.core && state.data.core.ok ? state.data.core : null);
          }
        }, 150);
      }).observe($('ccMapStage'));
    }
    setInterval(() => {
      if (!active()) return;
      document.querySelectorAll('#recentThreats time[datetime]').forEach((t) => { t.textContent = ago(t.getAttribute('datetime')); });
    }, 5000);
    sync();
  }

  window.CommandCenter = { refresh, render: () => state.data && render(state.data) };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
