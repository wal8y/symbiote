(function () {
  'use strict';

  const API = '/api';
  const HISTORY_KEY = 'symbiote.chat';
  const MAX_TURNS = 8;
  const SYSTEM = [
    'You are Symbiote AI, the analyst built into the Symbiote SOC console.',
    'Symbiote sits in front of HTTP backends as a proxy, records request events, detects attacks, and raises alerts.',
    'Answer concisely and practically. Use short paragraphs, bullet lists and `code` where useful.',
    'When LIVE CONSOLE CONTEXT is provided, ground your answer in it and cite concrete values (IPs, counts, rules).',
    'If the context does not contain what is asked, say so instead of guessing.',
  ].join(' ');

  const CHIPS = [
    'Summarize what is happening right now',
    'Which source IPs look most dangerous?',
    'Explain the latest alert and what to do',
    'How do I connect an agent to Symbiote over MCP?',
  ];

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function md(text) {
    const blocks = [];
    let s = esc(text).replace(/```(\w+)?\n?([\s\S]*?)```/g, (_, lang, code) => {
      blocks.push(`<pre class="sa-code"><code>${code.replace(/\n$/, '')}</code></pre>`);
      return `\u0000${blocks.length - 1}\u0000`;
    });
    s = s
      .replace(/`([^`\n]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>')
      .replace(/^#{1,4}\s+(.+)$/gm, '<strong class="sa-h">$1</strong>')
      .replace(/^\s*[-*]\s+(.+)$/gm, '<span class="sa-li">$1</span>')
      .replace(/\n/g, '<br>')
      .replace(/<\/span><br>/g, '</span>')
      .replace(/(<br>){3,}/g, '<br><br>');
    return s.replace(/\u0000(\d+)\u0000/g, (_, i) => blocks[+i]);
  }

  let history = [];
  let busy = false;
  let ctxCache = { at: 0, text: '' };

  function loadHistory() {
    try { history = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]').slice(-40); } catch { history = []; }
  }
  function saveHistory() {
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history.slice(-40))); } catch {  }
  }

  function msgEl(role, html, meta) {
    const el = document.createElement('div');
    el.className = `sa-msg sa-msg--${role}`;
    el.innerHTML = `<div class="sa-who">${role === 'user' ? 'you' : 'symbiote'} <span>›</span></div><div class="sa-body">${html}</div>${meta ? `<div class="sa-meta">${esc(meta)}</div>` : ''}`;
    return el;
  }

  function render() {
    const box = $('saMsgs');
    if (!box) return;
    box.replaceChildren();
    if (!history.length) {
      const empty = document.createElement('div');
      empty.className = 'sa-empty';
      empty.innerHTML = '<span class="sa-blink">▌</span> ask about alerts, traffic, incidents or setup. live console context is attached when the toggle is on.';
      box.appendChild(empty);
    }
    for (const m of history) box.appendChild(msgEl(m.role, m.role === 'user' ? esc(m.text).replace(/\n/g, '<br>') : md(m.text), m.meta));
    box.scrollTop = box.scrollHeight;
  }

  async function liveContext() {
    if (!$('saCtx')?.checked) return '';
    if (Date.now() - ctxCache.at < 15000) return ctxCache.text;
    try {
      const res = await fetch(`${API}/soc/command-center`, { credentials: 'include' });
      const json = await res.json();
      let text = JSON.stringify(json.data ?? json);
      if (text.length > 6000) text = text.slice(0, 6000) + '…(truncated)';
      ctxCache = { at: Date.now(), text };
    } catch { ctxCache = { at: Date.now(), text: '' }; }
    return ctxCache.text;
  }

  function buildPrompt(question, context) {
    const turns = history.slice(-MAX_TURNS * 2 - 1, -1)
      .map((m) => `${m.role === 'user' ? 'User' : 'Symbiote'}: ${m.text}`).join('\n\n');
    return [
      context ? `LIVE CONSOLE CONTEXT (JSON from the command center):\n${context}` : '',
      turns ? `CONVERSATION SO FAR:\n${turns}` : '',
      `User: ${question}\n\nSymbiote:`,
    ].filter(Boolean).join('\n\n');
  }

  async function streamReply(prompt, onChunk) {
    const res = await fetch(`${API}/ai/stream`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt, system: SYSTEM }),
    });
    if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '', meta = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const line = buf.slice(0, i).replace(/^data:\s?/, '');
        buf = buf.slice(i + 2);
        if (!line) continue;
        const ev = JSON.parse(line);
        if (ev.error) throw Object.assign(new Error(ev.error), { code: ev.code, reasons: ev.reasons });
        if (ev.chunk) { onChunk(ev.chunk); if (ev.provider) meta = metaText(ev); }
        if (ev.done && ev.provider) meta = metaText(ev);
      }
    }
    return meta;
  }

  function metaText(ev) {
    const who = ev.configName || ev.provider;
    const model = ev.model && ev.model !== who ? ev.model : '';
    const u = ev.usage;
    const tokens = u ? `${((u.input || 0) + (u.output || 0)).toLocaleString('en-US')} tokens${u.estimated ? ' (est.)' : ''}` : '';
    return [who, model, tokens].filter(Boolean).join(' · ');
  }

  function limitText(err) {
    const reasons = (err.reasons || []).map((r) => `- **${r.name || 'you'}**: ${r.reason}`).join('\n');
    const own = (err.reasons || []).some((r) => r.scope === 'user');
    return own
      ? `**Your AI allowance for today is used up.** ${err.reasons[0].reason}. An admin can raise it under **AI Engine**.`
      : `**Every AI provider is over its limit right now.**\n${reasons}\n\nAn admin can raise the budgets under **AI Engine** → Limits and budget, or add another provider to the fallback chain.`;
  }

  async function completeReply(prompt) {
    const res = await fetch(`${API}/ai/complete`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt, system: SYSTEM }),
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) throw Object.assign(new Error(json.error || `HTTP ${res.status}`), { code: json.code, reasons: json.reasons });
    return { text: json.data?.text || '', meta: metaText(json.data || {}) };
  }

  async function send(question) {
    question = question.trim();
    if (!question || busy) return;
    busy = true;
    $('saSend').disabled = true;
    history.push({ role: 'user', text: question });
    saveHistory();
    render();

    const box = $('saMsgs');
    const el = msgEl('assistant', '<span class="sa-thinking">thinking<span>.</span><span>.</span><span>.</span></span>');
    box.appendChild(el);
    box.scrollTop = box.scrollHeight;
    const body = el.querySelector('.sa-body');

    const prompt = buildPrompt(question, await liveContext());
    let text = '';
    let meta = '';
    try {
      try {
        meta = await streamReply(prompt, (chunk) => {
          text += chunk;
          body.innerHTML = md(text) + '<span class="sa-blink">▌</span>';
          box.scrollTop = box.scrollHeight;
        });
        if (!text) throw new Error('empty stream');
      } catch (streamErr) {
        if (text || streamErr.code === 'ai_limits') throw streamErr;
        const r = await completeReply(prompt);
        text = r.text; meta = r.meta;
      }
      history.push({ role: 'assistant', text, meta });
    } catch (err) {
      const noProvider = /no ai provider|not configured|api key/i.test(err.message);
      history.push({
        role: 'assistant',
        text: err.code === 'ai_limits' ? limitText(err) : noProvider
          ? '**No AI provider is set up yet.** Open **AI Engine** in the sidebar, add OpenAI, Claude, Gemini, Grok or a local Ollama model, then ask again.'
          : `Could not get an answer: \`${err.message}\``,
        meta: err.code === 'ai_limits' ? 'limit reached' : 'error',
      });
    }
    saveHistory();
    render();
    busy = false;
    $('saSend').disabled = false;
    $('saText')?.focus();
  }

  async function providerBadge() {
    const el = $('saProvider');
    if (!el) return;
    try {
      const res = await fetch(`${API}/ai/status`, { credentials: 'include' });
      const { data } = await res.json();
      const p = data?.defaultProvider;
      el.className = 'sa-provider ' + (p ? 'is-on' : 'is-off');
      el.innerHTML = p
        ? `<i></i> ${esc(p.name || p.provider)} <span>${esc(p.model || '')}</span>`
        : '<i></i> no provider · <a href="#" data-goto="ai-settings">set one up</a>';
    } catch {
      el.className = 'sa-provider is-off';
      el.textContent = 'provider status unavailable';
    }
  }

  let mcpInfo = null;
  let snippetTab = 'claude-code';

  function snippet(tab) {
    if (!mcpInfo) return '';
    const built = !!mcpInfo.binary;
    const root = mcpInfo.cwd;
    const command = built ? mcpInfo.command : 'cargo';
    const args = built ? ['mcp'] : ['run', '--quiet', '--manifest-path', `${root}/rust/Cargo.toml`, '-p', 'symbioted', '--', 'mcp'];
    const env = { DATA_DIR: mcpInfo.dataDir, [mcpInfo.tokenEnv]: '<your-token>' };
    const json = { mcpServers: { symbiote: { command, args, env } } };
    if (tab === 'claude-code') {
      return `claude mcp add symbiote \\\n  -e DATA_DIR=${mcpInfo.dataDir} \\\n  -e ${mcpInfo.tokenEnv}=<your-token> \\\n  -- ${command} ${args.join(' ')}`;
    }
    if (tab === 'cursor') return `// .cursor/mcp.json\n${JSON.stringify(json, null, 2)}`;
    return `// claude_desktop_config.json\n${JSON.stringify(json, null, 2)}`;
  }

  function renderSnippet() {
    const pre = $('saSnippet');
    if (pre) pre.textContent = snippet(snippetTab);
    document.querySelectorAll('[data-sa-tab]').forEach((b) => b.classList.toggle('is-active', b.dataset.saTab === snippetTab));
  }

  async function loadMcp() {
    const status = $('saMcpStatus');
    try {
      const res = await fetch(`${API}/mcp/info`, { credentials: 'include' });
      const json = await res.json();
      if (!res.ok || json.success === false) throw new Error(json.error || `HTTP ${res.status}`);
      mcpInfo = json.data;
      status.innerHTML = `
        <div class="sa-kv"><span>server</span><b class="${mcpInfo.binary ? 'ok' : 'warn'}">${mcpInfo.binary ? 'built' : 'not built'}</b></div>
        <div class="sa-kv"><span>binary</span><code title="${esc(mcpInfo.binary || '')}">${esc(mcpInfo.binary ? mcpInfo.binary.replace(mcpInfo.cwd + '/', '') : mcpInfo.buildCommand)}</code></div>
        <div class="sa-kv"><span>transport</span><b>${esc(mcpInfo.transport)} · json-rpc ${esc(mcpInfo.protocol)}</b></div>
        <div class="sa-kv"><span>auth</span><b>bearer token · <code>${esc(mcpInfo.tokenEnv)}</code></b></div>`;
      renderSnippet();
    } catch (err) {
      status.innerHTML = `<div class="sa-kv"><span>server</span><b class="warn">unavailable</b></div><div class="sa-note">${esc(err.message)}</div>`;
    }
  }

  async function testMcp() {
    const out = $('saMcpTest');
    const btn = $('saMcpTestBtn');
    btn.disabled = true;
    out.innerHTML = '<span class="sa-thinking">connecting<span>.</span><span>.</span><span>.</span></span>';
    try {
      const res = await fetch(`${API}/mcp/test`, { method: 'POST', credentials: 'include' });
      const json = await res.json();
      if (!json.success) throw new Error(json.error + (json.stderr ? `\n${json.stderr}` : ''));
      const d = json.data;
      out.innerHTML = `
        <div class="sa-ok">● connected to ${esc(d.serverInfo?.name || 'symbiote')} ${esc(d.serverInfo?.version || '')} in ${d.ms} ms</div>
        <div class="sa-tools">${d.tools.map((t) => `<div><code>${esc(t.name)}</code><span>${esc(t.description || '')}</span></div>`).join('')}</div>`;
    } catch (err) {
      out.innerHTML = `<div class="sa-err">● ${esc(err.message).replace(/\n/g, '<br>')}</div>`;
    }
    btn.disabled = false;
  }

  function init() {
    if (!$('page-chat')) return;
    loadHistory();
    render();

    const chips = $('saChips');
    CHIPS.forEach((c) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'sa-chip';
      b.textContent = c;
      b.addEventListener('click', () => send(c));
      chips.appendChild(b);
    });

    const ta = $('saText');
    const autosize = () => { ta.style.height = 'auto'; ta.style.height = Math.min(ta.scrollHeight, 160) + 'px'; };
    ta.addEventListener('input', autosize);
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); $('saForm').requestSubmit(); }
    });
    $('saForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const q = ta.value;
      ta.value = '';
      autosize();
      send(q);
    });
    $('saClear').addEventListener('click', () => { history = []; saveHistory(); render(); });

    document.addEventListener('click', (e) => {
      const go = e.target.closest('[data-goto]');
      if (go) { e.preventDefault(); window.navigate?.(go.dataset.goto); }
      const tab = e.target.closest('[data-sa-tab]');
      if (tab) { snippetTab = tab.dataset.saTab; renderSnippet(); }
    });
    $('saCopy').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(snippet(snippetTab).replace(/^\/\/.*\n/, ''));
        $('saCopy').textContent = 'copied';
      } catch { $('saCopy').textContent = 'select + copy'; }
      setTimeout(() => { $('saCopy').textContent = 'copy'; }, 1400);
    });
    $('saMcpTestBtn').addEventListener('click', testMcp);

    const heroCanvas = document.querySelector('.sa-hero-field');
    if (heroCanvas && window.SymbioteField) {
      window.SymbioteField.mount(heroCanvas, { fps: 30, transparent: true, intensity: 0.9 });
    }

    providerBadge();
    loadMcp();
  }

  const BACKDROP_KEY = 'symbiote.backdrop';
  let backdrop = null;
  function setBackdrop(on) {
    document.documentElement.classList.toggle('sf-app', on);
    if (on && !backdrop && window.SymbioteField) {
      const host = document.createElement('div');
      host.className = 'sf-app-backdrop';
      host.setAttribute('aria-hidden', 'true');
      host.innerHTML = '<canvas></canvas>';
      document.body.prepend(host);
      backdrop = { host, field: window.SymbioteField.mount(host.firstChild, { fps: 24, intensity: 0.7, transparent: true }) };
    } else if (!on && backdrop) {
      backdrop.field.stop();
      backdrop.host.remove();
      backdrop = null;
    }
  }
  function initBackdrop() {
    let on = true;
    try { on = localStorage.getItem(BACKDROP_KEY) !== 'off'; } catch {  }
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) on = false;
    setBackdrop(on);
    const box = $('setBackdrop');
    if (box) {
      box.checked = on;
      box.addEventListener('change', () => {
        try { localStorage.setItem(BACKDROP_KEY, box.checked ? 'on' : 'off'); } catch {  }
        setBackdrop(box.checked);
      });
    }
  }

  const start = () => { init(); initBackdrop(); };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();

  window.SymbioteAssistant = { send, reloadMcp: loadMcp, refreshProvider: providerBadge };
})();
