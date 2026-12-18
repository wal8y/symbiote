(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const HISTORY = 300;
  const saved = (() => { try { return JSON.parse(localStorage.getItem('ix.prefs') || '{}'); } catch { return {}; } })();
  const state = {
    node: saved.node || 'local',
    sort: saved.sort || 'cpu',
    reverse: !!saved.reverse,
    filter: '',
    selected: null,
    expanded: false,
    frozen: false,
    snap: null,
    meta: null,
    history: [],
    detections: null,
    nodes: [],
    localName: '',
    stream: null,
    pollTimer: null,
    nodesTimer: null,
    built: false,
    showNodes: false,
    showHelp: false,
    blockResult: null,
    newToken: null,
    lastError: '',
    charW: 7.2,
  };

  function persist() {
    try { localStorage.setItem('ix.prefs', JSON.stringify({ node: state.node, sort: state.sort, reverse: state.reverse })); } catch { }
  }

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

  function bytes(n, digits = 1) {
    const units = ['B', 'K', 'M', 'G', 'T', 'P'];
    let v = Number(n) || 0;
    let u = 0;
    while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
    return u === 0 ? `${Math.round(v)}${units[u]}` : `${v.toFixed(v >= 100 ? 0 : digits)}${units[u]}`;
  }

  function rate(n) {
    return `${bytes(n)}/s`;
  }

  function uptime(s) {
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m` : `${m}m`;
  }

  function ago(iso) {
    if (!iso) return '';
    const t = typeof iso === 'number' ? iso : new Date(iso).getTime();
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 60) return `${Math.floor(s)}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  const LEFT = [0x40, 0x04, 0x02, 0x01];
  const RIGHT = [0x80, 0x20, 0x10, 0x08];

  function braille(values, width, height, max, invert) {
    const need = width * 2;
    const series = values.slice(-need);
    while (series.length < need) series.unshift(null);
    const dots = height * 4;
    const levels = series.map((v) => (v == null ? -1 : Math.max(v > 0 ? 1 : 0, Math.min(dots, Math.round((v / (max || 1)) * dots)))));
    const rows = [];
    for (let r = 0; r < height; r++) {
      let line = '';
      for (let c = 0; c < width; c++) {
        let code = 0;
        for (let k = 0; k < 4; k++) {
          const idx = invert ? r * 4 + (3 - k) : (height - 1 - r) * 4 + k;
          if (levels[c * 2] > idx) code |= LEFT[invert ? 3 - k : k];
          if (levels[c * 2 + 1] > idx) code |= RIGHT[invert ? 3 - k : k];
        }
        line += String.fromCharCode(0x2800 + code);
      }
      rows.push(line);
    }
    return rows;
  }

  function tier(frac) {
    return frac >= 0.85 ? 3 : frac >= 0.6 ? 2 : frac >= 0.3 ? 1 : 0;
  }

  function graphHtml(values, width, height, max, invert) {
    const rows = braille(values, width, height, max, invert);
    return rows.map((line, r) => {
      const frac = invert ? (r + 1) / height : (height - r) / height;
      return `<div class="ix-brl ix-t${tier(frac)}">${line}</div>`;
    }).join('');
  }

  function spark(values, width) {
    const line = braille(values, width, 1, 100, false)[0];
    return line;
  }

  function meter(pct, label, right) {
    const p = Math.max(0, Math.min(100, pct || 0));
    return `<div class="ix-mrow"><span class="ix-mlabel">${label}</span><span class="ix-meter"><i style="left:${p.toFixed(1)}%"></i></span><span class="ix-mval">${right}</span></div>`;
  }

  function pctTone(p) {
    return p >= 90 ? 'ix-hot' : p >= 70 ? 'ix-warm' : '';
  }

  function cols(el) {
    if (!el) return 40;
    return Math.max(10, Math.floor((el.clientWidth - 4) / state.charW));
  }

  function measure() {
    const probe = document.createElement('span');
    probe.className = 'ix-probe';
    probe.textContent = '⣿'.repeat(50);
    $('ixRoot').appendChild(probe);
    const w = probe.getBoundingClientRect().width / 50;
    probe.remove();
    if (w > 2) state.charW = w;
  }

  function box(id, n, title, extra, body) {
    return `<section class="ix-box" id="${id}"><header><span class="ix-btitle"><sup>${n}</sup>${title}</span>${extra || ''}</header><div class="ix-body">${body || ''}</div></section>`;
  }

  function build() {
    const root = $('ixRoot');
    if (!root || state.built) return;
    root.innerHTML = `
      <div class="ix-bar">
        <label class="ix-host"><span>host</span><select id="ixHost" aria-label="Host"></select></label>
        <span class="ix-info" id="ixInfo">connecting…</span>
        <span class="ix-live" id="ixLive"><i></i><b>idle</b></span>
        <button type="button" class="btn-sm" id="ixNodesBtn">Nodes</button>
        <button type="button" class="btn-sm ix-keys" id="ixHelpBtn" title="Keyboard shortcuts">?</button>
      </div>
      <div class="ix-error" id="ixError" hidden></div>
      <div class="ix-nodes" id="ixNodes" hidden></div>
      <div class="ix-help" id="ixHelp" hidden></div>
      ${box('ixCpu', 1, 'cpu', '<span class="ix-hint" id="ixCpuHint"></span>', '<div class="ix-cpu"><div class="ix-cpu-graph"><div class="ix-glabel" id="ixCpuLabel"></div><div class="ix-graph" id="ixCpuGraph"></div></div><div class="ix-cores" id="ixCores"></div></div>')}
      <div class="ix-mid">
        <div class="ix-col">
          ${box('ixMem', 2, 'mem', '<span class="ix-hint" id="ixMemHint"></span>', '<div id="ixMemBody"></div><div class="ix-sub">disks</div><div id="ixDisks"></div>')}
          ${box('ixNet', 3, 'net', '<span class="ix-hint" id="ixNetHint"></span>', '<div class="ix-netrow"><span class="ix-nlabel">▼ down</span><span id="ixRx"></span></div><div class="ix-graph" id="ixRxGraph"></div><div class="ix-graph" id="ixTxGraph"></div><div class="ix-netrow"><span class="ix-nlabel">▲ up</span><span id="ixTx"></span></div><div class="ix-ifaces" id="ixIfaces"></div>')}
        </div>
        ${box('ixProc', 4, 'proc', '<span class="ix-filter"><input id="ixFilter" type="search" placeholder="filter (f)" autocomplete="off" spellcheck="false"></span><span class="ix-hint" id="ixProcHint"></span>', '<div class="ix-tablewrap" id="ixProcWrap"><table class="ix-table ix-proc"><thead><tr><th data-sort="pid" class="ix-r">pid</th><th data-sort="name">name</th><th>user</th><th data-sort="cpu" class="ix-r">cpu%</th><th data-sort="mem" class="ix-r">mem</th><th class="ix-wide">command</th></tr></thead><tbody id="ixProcBody"></tbody></table></div><div class="ix-detail" id="ixDetail" hidden></div>')}
      </div>
      <div class="ix-low">
        ${box('ixPorts', 5, 'ports', '<span class="ix-hint" id="ixPortsHint"></span>', '<div class="ix-tablewrap ix-short"><table class="ix-table"><thead><tr><th>proto</th><th>address</th><th class="ix-r">port</th><th>process</th></tr></thead><tbody id="ixPortsBody"></tbody></table></div>')}
        ${box('ixDet', 6, 'threats', '<span class="ix-hint" id="ixDetHint"></span>', '<div class="ix-watch" id="ixWatch"></div><div class="ix-block" id="ixBlock" hidden></div><div class="ix-dets" id="ixDets"></div>')}
      </div>`;
    state.built = true;
    measure();
    bind();
  }

  function renderBar() {
    const sel = $('ixHost');
    const opts = [`<option value="local">${esc(state.localName || 'this host')} (local)</option>`]
      .concat(state.nodes.map((n) => `<option value="${esc(n.id)}">${n.online ? '● ' : '○ '}${esc(n.name)}${n.hostname && n.hostname !== n.name ? ` · ${esc(n.hostname)}` : ''}</option>`));
    const html = opts.join('');
    if (sel.dataset.html !== html) {
      sel.innerHTML = html;
      sel.dataset.html = html;
    }
    if (state.node !== 'local' && !state.nodes.some((n) => n.id === state.node)) {
      state.node = 'local';
    }
    sel.value = state.node;
    const s = state.snap;
    const m = state.meta || {};
    if (s) {
      const h = s.host;
      $('ixInfo').innerHTML = `<b>${esc(h.hostname)}</b> <span>${esc(h.os)}</span> <span>${esc(h.kernel)}</span> <span>up ${uptime(h.uptime)}</span> <span>load ${h.load.map((x) => x.toFixed(2)).join(' ')}</span>`;
    } else if (m.enabled === false) {
      $('ixInfo').textContent = 'Host monitoring is turned off (SYMBIOTE_HOST_MONITOR=off).';
    }
    const live = $('ixLive');
    const mode = state.frozen ? 'paused' : m.stale ? 'stale' : (m.sampling || 'idle');
    live.className = `ix-live ix-m-${mode}`;
    live.querySelector('b').textContent = mode === 'push' ? `node · ${ago(Date.now() - (m.age_ms || 0))}` : mode;
  }

  function renderCpu() {
    const s = state.snap;
    if (!s) return;
    const g = $('ixCpuGraph');
    const width = cols(g);
    g.innerHTML = graphHtml(state.history.map((p) => p.cpu), width, 6, 100, false);
    $('ixCpuLabel').innerHTML = `<b class="${pctTone(s.cpu.total)}">${s.cpu.total.toFixed(1)}%</b> total`;
    $('ixCpuHint').textContent = `${s.cpu.cores.length} threads · ${s.host.cpu_brand || s.host.arch}`;
    const cores = $('ixCores');
    const temps = s.temps || [];
    const ncol = Math.max(1, Math.min(s.cpu.cores.length, Math.floor((cores.clientWidth + 14) / 204)));
    const cw = Math.max(4, Math.min(30, Math.floor((cores.clientWidth / ncol - 14 - state.charW * 19) / state.charW)));
    cores.innerHTML = s.cpu.cores.map((c, i) => {
      const series = state.history.map((p) => (p.cores || [])[i] ?? 0);
      return `<div class="ix-core"><span class="ix-cn">C${i}</span><span class="ix-spark">${spark(series, cw)}</span><span class="ix-cp ${pctTone(c.usage)}">${Math.round(c.usage).toString().padStart(3)}%</span><span class="ix-cf">${c.freq ? (c.freq / 1000).toFixed(1) + 'G' : ''}</span></div>`;
    }).join('') + (temps.length ? `<div class="ix-temps">${temps.slice(0, 6).map((t) => `<span class="${t.critical && t.celsius >= t.critical - 10 ? 'ix-hot' : ''}">${esc(t.label.replace(/^coretemp\s*/i, ''))} ${Math.round(t.celsius)}°C</span>`).join('')}</div>` : '');
  }

  function renderMem() {
    const s = state.snap;
    if (!s) return;
    const m = s.mem;
    const memPct = m.total ? (m.used / m.total) * 100 : 0;
    const swapPct = m.swap_total ? (m.swap_used / m.swap_total) * 100 : 0;
    $('ixMemHint').textContent = bytes(m.total);
    $('ixMemBody').innerHTML = [
      meter(memPct, 'used', `${bytes(m.used)} <em>${memPct.toFixed(0)}%</em>`),
      meter(m.total ? (m.available / m.total) * 100 : 0, 'avail', `${bytes(m.available)}`),
      m.swap_total ? meter(swapPct, 'swap', `${bytes(m.swap_used)} <em>${swapPct.toFixed(0)}%</em>`) : '<div class="ix-dim">no swap</div>',
    ].join('');
    $('ixDisks').innerHTML = s.disks.map((d) => {
      const p = d.total ? (d.used / d.total) * 100 : 0;
      const io = d.read_bps || d.write_bps ? `<span class="ix-io">r ${rate(d.read_bps)} w ${rate(d.write_bps)}</span>` : '';
      return `<div class="ix-disk"><div class="ix-dhead"><b title="${esc(d.name)} · ${esc(d.fs)}">${esc(d.mount)}</b>${io}</div>${meter(p, esc(d.fs), `${bytes(d.total - d.used)} free <em class="${pctTone(p)}">${p.toFixed(0)}%</em>`)}</div>`;
    }).join('') || '<div class="ix-dim">no disks reported</div>';
  }

  function renderNet() {
    const s = state.snap;
    if (!s) return;
    const rx = state.history.map((p) => p.rx);
    const tx = state.history.map((p) => p.tx);
    const max = Math.max(1024, ...rx, ...tx);
    const g = $('ixRxGraph');
    const width = cols(g);
    g.innerHTML = graphHtml(rx, width, 3, max, false);
    $('ixTxGraph').innerHTML = graphHtml(tx, width, 3, max, true);
    const cur = state.history[state.history.length - 1] || {};
    $('ixRx').innerHTML = `<b>${rate(cur.rx || 0)}</b> <span class="ix-dim">peak ${rate(Math.max(0, ...rx))}</span>`;
    $('ixTx').innerHTML = `<b>${rate(cur.tx || 0)}</b> <span class="ix-dim">peak ${rate(Math.max(0, ...tx))}</span>`;
    $('ixNetHint').textContent = `scale ${rate(max)}`;
    const busy = s.net.filter((n) => n.rx_total || n.tx_total).sort((a, b) => (b.rx_bps + b.tx_bps) - (a.rx_bps + a.tx_bps) || (b.rx_total + b.tx_total) - (a.rx_total + a.tx_total)).slice(0, 4);
    $('ixIfaces').innerHTML = busy.map((n) => `<div><b>${esc(n.iface)}</b><span>▼ ${rate(n.rx_bps)}</span><span>▲ ${rate(n.tx_bps)}</span><span class="ix-dim">Σ ${bytes(n.rx_total)} / ${bytes(n.tx_total)}</span></div>`).join('');
  }

  function processes() {
    const s = state.snap;
    if (!s) return [];
    const q = state.filter.trim().toLowerCase();
    let list = s.processes;
    if (q) list = list.filter((p) => p.name.toLowerCase().includes(q) || (p.cmd || '').toLowerCase().includes(q) || String(p.pid) === q || (p.user || '').toLowerCase() === q);
    const key = state.sort;
    const cmp = {
      cpu: (a, b) => b.cpu - a.cpu || b.mem - a.mem,
      mem: (a, b) => b.mem - a.mem,
      pid: (a, b) => a.pid - b.pid,
      name: (a, b) => a.name.localeCompare(b.name),
    }[key] || ((a, b) => b.cpu - a.cpu);
    list = list.slice().sort(cmp);
    if (state.reverse) list.reverse();
    return list;
  }

  function renderProc() {
    const s = state.snap;
    if (!s) return;
    const list = processes();
    const shown = list.slice(0, 400);
    const total = s.mem.total || 1;
    if (state.selected != null && !list.some((p) => p.pid === state.selected)) state.selected = null;
    $('ixProcBody').innerHTML = shown.map((p) => {
      const cpu = Math.min(100, p.cpu);
      const flags = [p.deleted ? '<span class="ix-flag" title="binary deleted from disk">del</span>' : '', /^\/(tmp|dev\/shm|var\/tmp)\//.test(p.exe || '') ? '<span class="ix-flag" title="runs from a temp dir">tmp</span>' : ''].join('');
      return `<tr data-pid="${p.pid}" class="${p.pid === state.selected ? 'is-sel' : ''}"><td class="ix-r ix-dim">${p.pid}</td><td class="ix-name">${esc(p.name)}${flags}</td><td class="ix-dim">${esc(p.user || '')}</td><td class="ix-r"><span class="ix-pbar"><i style="width:${cpu.toFixed(0)}%"></i></span><b class="${pctTone(p.cpu)}">${p.cpu.toFixed(1)}</b></td><td class="ix-r" title="${((p.mem / total) * 100).toFixed(1)}% of RAM">${bytes(p.mem)}</td><td class="ix-wide ix-cmd">${esc(p.cmd || p.exe || '')}</td></tr>`;
    }).join('') || `<tr><td colspan="6" class="ix-dim ix-pad">${state.filter ? 'no process matches the filter' : 'no processes'}</td></tr>`;
    document.querySelectorAll('#ixProc th[data-sort]').forEach((th) => {
      th.classList.toggle('is-sort', th.dataset.sort === state.sort);
      th.dataset.dir = th.dataset.sort === state.sort ? (state.reverse ? '▲' : '▼') : '';
    });
    $('ixProcHint').textContent = `${list.length}${list.length !== s.process_count ? `/${s.process_count}` : ''} procs · sort ${state.sort}${state.reverse ? ' ↑' : ''}`;
    renderDetail();
  }

  function renderDetail() {
    const el = $('ixDetail');
    const p = state.expanded && state.snap?.processes.find((x) => x.pid === state.selected);
    if (!p) { el.hidden = true; return; }
    el.hidden = false;
    el.innerHTML = `<div><b>${esc(p.name)}</b> pid ${p.pid}${p.ppid ? ` · parent ${p.ppid}` : ''} · ${esc(p.user || '?')} · ${esc(p.status)} · started ${p.start ? new Date(p.start * 1000).toLocaleString() : '?'}</div><div class="ix-dim">exe ${esc(p.exe || 'unknown')}${p.deleted ? ' <span class="ix-flag">deleted from disk</span>' : ''}</div><div class="ix-cmdfull">${esc(p.cmd || '')}</div>`;
  }

  function renderPorts() {
    const s = state.snap;
    if (!s) return;
    const ports = s.ports.slice().sort((a, b) => a.proto.localeCompare(b.proto) || a.port - b.port);
    const exposed = ports.filter((p) => p.proto === 'tcp' && !(p.addr.startsWith('127.') || p.addr === '::1')).length;
    $('ixPortsHint').textContent = `${ports.length} listening · ${exposed} tcp exposed`;
    $('ixPortsBody').innerHTML = ports.map((p) => {
      const local = p.addr.startsWith('127.') || p.addr === '::1';
      return `<tr><td class="ix-dim">${esc(p.proto)}</td><td class="${local ? 'ix-dim' : 'ix-exposed'}">${esc(p.addr)}</td><td class="ix-r"><b>${p.port}</b></td><td>${p.process ? esc(p.process) : '<span class="ix-dim">?</span>'}${p.pid ? ` <span class="ix-dim">${p.pid}</span>` : ''}</td></tr>`;
    }).join('') || '<tr><td colspan="4" class="ix-dim ix-pad">no listening sockets visible</td></tr>';
  }

  const RULES = {
    'host.ssh_bruteforce': 'ssh brute force',
    'host.ssh_compromise': 'login after failures',
    'host.new_port': 'new port',
    'host.suspicious_process': 'temp-dir binary',
    'host.deleted_binary': 'deleted binary',
    'host.miner': 'miner',
    'host.cpu_hog': 'cpu hog',
    'host.file_changed': 'file changed',
    'host.disk_full': 'disk full',
    'host.memory_pressure': 'memory',
  };

  function ipOf(d) {
    const path = String(d.path || '');
    if (d.rule === 'host.ssh_bruteforce') return path;
    if (d.rule === 'host.ssh_compromise' && path.includes(':')) return path.slice(0, path.lastIndexOf(':'));
    return null;
  }

  function renderDetections() {
    const data = state.detections;
    const st = data?.status || state.meta?.status;
    const watch = $('ixWatch');
    if (st) {
      const a = st.auth || {};
      const authTone = a.state === 'ok' ? 'ok' : a.state === 'needs_permission' ? 'warn' : 'off';
      const authText = a.state === 'ok' ? `auth log ${esc(a.source)}` : a.state === 'needs_permission' ? 'auth log needs permission' : 'no auth log';
      const fails = (st.failed_logins || []).slice(0, 3).map(([ip, n]) => `<span class="ix-chip ix-warn">${esc(ip)} ×${n}</span>`).join('');
      watch.innerHTML = `<span class="ix-chip ix-${authTone}" title="${esc(a.detail || '')}">${authText}</span>`
        + `<span class="ix-chip ${st.learning_ports ? 'ix-warn' : 'ix-ok'}">${st.learning_ports ? `learning ports ${st.learn_remaining_secs}s` : `${st.known_ports} known ports`}</span>`
        + `<span class="ix-chip ix-ok" title="${esc((st.integrity_unreadable || []).join(', '))}">${st.integrity_watched} files watched${(st.integrity_unreadable || []).length ? ` · ${st.integrity_unreadable.length} unreadable` : ''}</span>`
        + `<span class="ix-chip ix-off">ssh ≥${st.fail_threshold} fails / ${Math.round(st.fail_window_secs / 60)}m</span>` + fails
        + (a.state === 'needs_permission' ? `<div class="ix-note">${esc(a.detail)}</div>` : '');
    } else {
      watch.innerHTML = '<span class="ix-dim">waiting for the first scan…</span>';
    }
    if (!data) return;
    const rank = { critical: 0, high: 1, medium: 2, low: 3 };
    const list = (data.detections || []).slice().sort((a, b) => (rank[a.severity] ?? 4) - (rank[b.severity] ?? 4) || String(b.updated_at).localeCompare(String(a.updated_at)));
    $('ixDetHint').textContent = `${list.length} open`;
    $('ixDets').innerHTML = list.map((d) => {
      const ip = ipOf(d);
      return `<div class="ix-det ix-sev-${esc(d.severity)}"><span class="ix-tag">${esc(d.severity)}</span><div class="ix-dmain"><div class="ix-dmsg">${esc(d.message)}</div><div class="ix-dim">${esc(RULES[d.rule] || d.rule)} · ${esc(ago(d.updated_at))}${d.status !== 'open' ? ` · ${esc(d.status)}` : ''}</div></div>${ip ? `<button type="button" class="btn-sm" data-block="${esc(ip)}">Block IP</button>` : ''}</div>`;
    }).join('') || '<div class="ix-calm">No open host threats. Brute force, new ports, miners, temp-dir binaries and changes to accounts, keys, cron and systemd show up here.</div>';
  }

  function renderBlock() {
    const el = $('ixBlock');
    const r = state.blockResult;
    if (!r) { el.hidden = true; return; }
    el.hidden = false;
    const cmds = Object.entries(r.commands || {});
    el.innerHTML = `<div class="ix-bhead"><b>${esc(r.ip)}</b> ${esc(r.deny_list === 'added' ? 'added to the Symbiote deny list' : r.deny_list)}<button type="button" class="ix-x" data-close-block aria-label="Close">×</button></div><div class="ix-dim">${esc(r.note)}</div>${cmds.map(([k, v]) => `<div class="ix-cmdrow"><span>${esc(k)}</span><code>${esc(v)}</code><button type="button" class="btn-sm" data-copy="${esc(v)}">Copy</button></div>`).join('')}`;
  }

  function renderNodes() {
    const el = $('ixNodes');
    el.hidden = !state.showNodes;
    if (!state.showNodes) return;
    const token = state.newToken;
    el.innerHTML = `<div class="ix-nhead"><b>Remote nodes</b><span class="ix-dim">Run <code>symbiote node</code> on each VPS. It pushes metrics and host detections here every few seconds over HTTPS with its own token.</span><button type="button" class="ix-x" data-close-nodes aria-label="Close">×</button></div>
      ${token ? `<div class="ix-token"><div>Token for <b>${esc(token.node.name)}</b>. It is shown once; Symbiote keeps only a hash.</div><div class="ix-cmdrow"><span>run</span><code>${esc(`symbiote node --server <symbiote core URL> --token ${token.token}`)}</code><button type="button" class="btn-sm" data-copy="${esc(`symbiote node --server <symbiote core URL> --token ${token.token}`)}">Copy</button></div></div>` : ''}
      <div class="ix-nlist">${state.nodes.map((n) => `<div class="ix-node"><span class="ix-dot ${n.online ? 'is-on' : ''}"></span><b>${esc(n.name)}</b><span class="ix-dim">${n.hostname ? esc(n.hostname) + ' · ' : ''}${n.last_seen ? `seen ${ago(n.last_seen)}` : 'never connected'}</span><button type="button" class="btn-sm" data-view="${esc(n.id)}">View</button><button type="button" class="btn-sm ix-danger" data-revoke="${esc(n.id)}" data-name="${esc(n.name)}">Revoke</button></div>`).join('') || '<div class="ix-dim">No nodes yet.</div>'}</div>
      <form class="ix-nform" id="ixNodeForm"><input id="ixNodeName" placeholder="node name, e.g. web-01" maxlength="48" pattern="[A-Za-z0-9._-]+" required><button type="submit" class="btn-sm btn-primary">Add node</button></form>`;
  }

  function renderHelp() {
    const el = $('ixHelp');
    el.hidden = !state.showHelp;
    if (!state.showHelp) return;
    const keys = [['f or /', 'filter processes'], ['c m p n', 'sort by cpu, memory, pid, name'], ['r', 'reverse sort'], ['↑ ↓', 'select a process'], ['enter', 'process details'], ['esc', 'clear filter and selection'], ['space', 'pause or resume updates'], ['h', 'next host'], ['?', 'this help']];
    el.innerHTML = keys.map(([k, v]) => `<span><kbd>${esc(k)}</kbd>${esc(v)}</span>`).join('');
  }

  function renderAll() {
    renderBar();
    renderCpu();
    renderMem();
    renderNet();
    renderProc();
    renderPorts();
    renderDetections();
  }

  function showError(message) {
    const el = $('ixError');
    if (!el) return;
    el.hidden = !message;
    el.textContent = message || '';
  }

  function onSnapshot(data) {
    if (state.frozen) return;
    state.meta = data;
    if (data.name && state.node === 'local') state.localName = data.name;
    showError('');
    if (!data.snapshot) {
      renderBar();
      $('ixInfo').textContent = data.enabled === false ? 'Host monitoring is turned off (SYMBIOTE_HOST_MONITOR=off).' : 'Collecting the first sample…';
      return;
    }
    const snap = data.snapshot;
    const last = state.history[state.history.length - 1];
    if (!last || snap.taken_at > last.t) {
      state.history.push({
        t: snap.taken_at,
        cpu: snap.cpu.total,
        cores: snap.cpu.cores.map((c) => c.usage),
        mem: snap.mem.total ? (snap.mem.used / snap.mem.total) * 100 : 0,
        rx: snap.net.reduce((a, n) => a + n.rx_bps, 0),
        tx: snap.net.reduce((a, n) => a + n.tx_bps, 0),
      });
      while (state.history.length > HISTORY) state.history.shift();
    }
    state.snap = snap;
    renderAll();
  }

  function closeStream() {
    if (state.stream) { state.stream.close(); state.stream = null; }
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }

  function openStream() {
    closeStream();
    const qs = state.node !== 'local' ? `?node=${encodeURIComponent(state.node)}` : '';
    const es = new EventSource(`/api/core/host/stream${qs}`, { withCredentials: true });
    state.stream = es;
    es.addEventListener('snapshot', (e) => { try { onSnapshot(JSON.parse(e.data)); } catch { } });
    es.addEventListener('detections', (e) => { try { state.detections = JSON.parse(e.data); renderDetections(); } catch { } });
    es.addEventListener('fail', (e) => {
      let message = '';
      try { message = JSON.parse(e.data).error || ''; } catch { }
      if (state.node !== 'local' && /no data from that node/.test(message)) {
        const n = state.nodes.find((x) => x.id === state.node);
        showError('');
        $('ixInfo').textContent = `Waiting for ${n ? n.name : 'this node'} to push its first snapshot. Start it with: symbiote node --server <symbiote core URL> --token <its token>`;
        return;
      }
      showError(message);
    });
    es.onerror = () => {
      if (es.readyState === EventSource.CLOSED && state.stream === es) {
        state.stream = null;
        fallbackPoll();
      }
    };
  }

  async function pollOnce() {
    if (!active()) return closeStream();
    try {
      const qs = new URLSearchParams({ processes: 'all', ...(state.node !== 'local' ? { node: state.node } : {}) }).toString();
      onSnapshot(await api(`host/snapshot?${qs}`));
    } catch (err) {
      showError(err.message);
    }
  }

  function fallbackPoll() {
    clearInterval(state.pollTimer);
    pollOnce();
    loadDetections();
    state.pollTimer = setInterval(() => { pollOnce(); }, 4000);
  }

  async function loadHistory() {
    try {
      const qs = state.node !== 'local' ? `?node=${encodeURIComponent(state.node)}` : '';
      const data = await api(`host/history${qs}`);
      state.history = (data.points || []).map((p) => ({ t: p.t, cpu: p.cpu, cores: p.cores, mem: p.mem, rx: p.rx, tx: p.tx }));
    } catch {
      state.history = [];
    }
  }

  async function loadDetections() {
    try {
      const qs = state.node !== 'local' ? `?node=${encodeURIComponent(state.node)}` : '';
      state.detections = await api(`host/detections${qs}`);
      renderDetections();
    } catch (err) {
      showError(err.message);
    }
  }

  async function loadNodes() {
    try {
      const data = await api('host/nodes');
      state.nodes = data.nodes || [];
      if (data.local?.name) state.localName = data.local.name;
      renderBar();
      renderNodes();
    } catch (err) {
      showError(err.message);
    }
  }

  async function switchHost(id) {
    state.node = id || 'local';
    persist();
    state.snap = null;
    state.meta = null;
    state.detections = null;
    state.selected = null;
    state.history = [];
    renderBar();
    $('ixInfo').textContent = 'loading…';
    await loadHistory();
    openStream();
  }

  function active() {
    return !!$('page-infra')?.classList.contains('active');
  }

  function typing(e) {
    const t = e.target;
    return t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
  }

  function setSort(key) {
    if (state.sort === key) state.reverse = !state.reverse;
    else { state.sort = key; state.reverse = false; }
    persist();
    renderProc();
  }

  function moveSelection(step) {
    const list = processes().slice(0, 400);
    if (!list.length) return;
    let i = list.findIndex((p) => p.pid === state.selected);
    i = i < 0 ? 0 : Math.max(0, Math.min(list.length - 1, i + step));
    state.selected = list[i].pid;
    renderProc();
    const row = document.querySelector(`#ixProcBody tr[data-pid="${state.selected}"]`);
    if (row) row.scrollIntoView({ block: 'nearest' });
  }

  function onKey(e) {
    if (!active() || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target?.id === 'ixFilter') {
      if (e.key === 'Escape') { e.target.value = ''; state.filter = ''; e.target.blur(); renderProc(); }
      if (e.key === 'Enter' || e.key === 'ArrowDown') { e.target.blur(); moveSelection(0); }
      return;
    }
    if (typing(e)) return;
    const k = e.key;
    const map = { c: 'cpu', m: 'mem', p: 'pid', n: 'name' };
    if (k === 'f' || k === '/') { e.preventDefault(); $('ixFilter').focus(); }
    else if (map[k]) { state.sort = map[k]; persist(); renderProc(); }
    else if (k === 'r') { state.reverse = !state.reverse; persist(); renderProc(); }
    else if (k === 'ArrowDown' || k === 'j') { e.preventDefault(); moveSelection(1); }
    else if (k === 'ArrowUp' || k === 'k') { e.preventDefault(); moveSelection(-1); }
    else if (k === 'Enter') { state.expanded = !state.expanded; renderDetail(); }
    else if (k === 'Escape') { state.filter = ''; $('ixFilter').value = ''; state.selected = null; state.expanded = false; state.showHelp = false; renderHelp(); renderProc(); }
    else if (k === ' ') { e.preventDefault(); state.frozen = !state.frozen; renderBar(); }
    else if (k === '?') { state.showHelp = !state.showHelp; renderHelp(); }
    else if (k === 'h') {
      const ids = ['local'].concat(state.nodes.map((n) => n.id));
      switchHost(ids[(ids.indexOf(state.node) + 1) % ids.length]);
    }
  }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast('Copied', 'success'); } catch { toast('Copy failed; select the text instead', 'error'); }
  }

  function bind() {
    $('ixHost').addEventListener('change', (e) => switchHost(e.target.value));
    $('ixFilter').addEventListener('input', (e) => { state.filter = e.target.value; renderProc(); });
    $('ixNodesBtn').addEventListener('click', () => { state.showNodes = !state.showNodes; renderNodes(); if (state.showNodes) loadNodes(); });
    $('ixHelpBtn').addEventListener('click', () => { state.showHelp = !state.showHelp; renderHelp(); });
    $('ixProc').addEventListener('click', (e) => {
      const th = e.target.closest('th[data-sort]');
      if (th) { setSort(th.dataset.sort); return; }
      const tr = e.target.closest('tr[data-pid]');
      if (tr) {
        const pid = Number(tr.dataset.pid);
        state.expanded = state.selected === pid ? !state.expanded : true;
        state.selected = pid;
        renderProc();
      }
    });
    $('ixRoot').addEventListener('click', async (e) => {
      const c = e.target.closest('[data-copy]');
      if (c) return copy(c.dataset.copy);
      if (e.target.closest('[data-close-block]')) { state.blockResult = null; renderBlock(); return; }
      if (e.target.closest('[data-close-nodes]')) { state.showNodes = false; state.newToken = null; renderNodes(); return; }
      const v = e.target.closest('[data-view]');
      if (v) { state.showNodes = false; renderNodes(); switchHost(v.dataset.view); return; }
      const b = e.target.closest('[data-block]');
      if (b) {
        const ip = b.dataset.block;
        if (!window.confirm(`Add ${ip} to the Symbiote deny list? You will also get the firewall command to drop it at the host.`)) return;
        b.disabled = true;
        try {
          state.blockResult = await api('host/block', { method: 'POST', body: JSON.stringify({ ip }) });
          renderBlock();
          toast(`${ip} denied at the proxy`, 'success');
        } catch (err) {
          toast(err.message, 'error');
        } finally {
          b.disabled = false;
        }
        return;
      }
      const r = e.target.closest('[data-revoke]');
      if (r) {
        if (!window.confirm(`Revoke node ${r.dataset.name}? Its token stops working immediately.`)) return;
        try {
          await api(`host/nodes/${encodeURIComponent(r.dataset.revoke)}`, { method: 'DELETE' });
          toast(`Revoked ${r.dataset.name}`, 'success');
          if (state.node === r.dataset.revoke) switchHost('local');
          loadNodes();
        } catch (err) {
          toast(err.message, 'error');
        }
      }
    });
    $('ixRoot').addEventListener('submit', async (e) => {
      if (e.target.id !== 'ixNodeForm') return;
      e.preventDefault();
      const name = $('ixNodeName').value.trim();
      try {
        state.newToken = await api('host/nodes', { method: 'POST', body: JSON.stringify({ name }) });
        await loadNodes();
      } catch (err) {
        toast(err.message, 'error');
      }
    });
    document.addEventListener('keydown', onKey);
    window.addEventListener('resize', () => { if (active() && state.snap) { measure(); renderAll(); } });
  }

  async function activate() {
    build();
    measure();
    await loadNodes();
    await switchHost(state.node);
    clearInterval(state.nodesTimer);
    state.nodesTimer = setInterval(() => {
      if (!active()) return deactivate();
      loadNodes();
    }, 20000);
  }

  function deactivate() {
    closeStream();
    clearInterval(state.nodesTimer);
    state.nodesTimer = null;
  }

  function init() {
    const page = $('page-infra');
    if (!page) return;
    let was = false;
    const check = () => {
      const now = page.classList.contains('active');
      if (now && !was) activate();
      if (!now && was) deactivate();
      was = now;
    };
    new MutationObserver(check).observe(page, { attributes: true, attributeFilter: ['class'] });
    document.addEventListener('visibilitychange', () => {
      if (!active()) return;
      if (document.hidden) closeStream();
      else if (!state.stream && !state.pollTimer) openStream();
    });
    check();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
