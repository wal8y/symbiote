(function () {
  'use strict';
  const TAPS = 7;
  const GAP_MS = 1500;
  let games = ['hexworm', 'volley', 'stackfall'];
  let count = 0;
  let last = 0;
  let overlay = null;

  function toast(msg) {
    if (window.GT && typeof window.GT.toast === 'function') window.GT.toast(msg, 'info');
  }

  function fill(version) {
    document.querySelectorAll('[data-version]').forEach((el) => { el.textContent = version; });
  }

  fetch('/api/version', { credentials: 'include' })
    .then((r) => (r.ok ? r.json() : null))
    .then((body) => {
      if (!body || !body.data) return;
      fill(body.data.version);
      if (Array.isArray(body.data.games) && body.data.games.length) games = body.data.games;
    })
    .catch(() => {});

  function close() {
    if (!overlay) return;
    overlay.remove();
    overlay = null;
    document.removeEventListener('keydown', onKey, true);
  }

  function onKey(e) {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
  }

  const NAMES = { hexworm: 'Hexworm', volley: 'Neon Volley', stackfall: 'Stackfall' };

  function pickGame() {
    let lastGame = '';
    try { lastGame = sessionStorage.getItem('symbiote.arcade.last') || ''; } catch (e) {}
    const pool = games.length > 1 ? games.filter((g) => g !== lastGame) : games;
    return pool[Math.floor(Math.random() * pool.length)];
  }

  function open() {
    if (overlay) return;
    overlay = document.createElement('div');
    overlay.className = 'egg-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-label', 'Symbiote Arcade');
    const frame = document.createElement('div');
    frame.className = 'egg-frame';
    const bar = document.createElement('div');
    bar.className = 'egg-bar';
    const tabs = document.createElement('div');
    tabs.className = 'egg-tabs';
    tabs.setAttribute('role', 'tablist');
    const shut = document.createElement('button');
    shut.type = 'button';
    shut.className = 'egg-close';
    shut.setAttribute('aria-label', 'Close the arcade');
    shut.textContent = '✕';
    const iframe = document.createElement('iframe');
    iframe.title = 'Symbiote Arcade';

    function load(game) {
      try { sessionStorage.setItem('symbiote.arcade.last', game); } catch (e) {}
      iframe.src = '/arcade-play/' + encodeURIComponent(game);
      tabs.querySelectorAll('button').forEach((b) => {
        const on = b.dataset.game === game;
        b.classList.toggle('on', on);
        b.setAttribute('aria-selected', on ? 'true' : 'false');
      });
    }

    games.forEach((g) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.dataset.game = g;
      b.setAttribute('role', 'tab');
      b.textContent = NAMES[g] || g;
      b.addEventListener('click', () => load(g));
      tabs.append(b);
    });

    bar.append(tabs, shut);
    frame.append(bar, iframe);
    overlay.append(frame);
    overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });
    shut.addEventListener('click', close);
    document.addEventListener('keydown', onKey, true);
    document.body.append(overlay);
    iframe.addEventListener('load', () => { try { iframe.contentWindow.focus(); } catch (e) {} });
    load(pickGame());
  }

  window.addEventListener('message', (e) => {
    if (e.origin === location.origin && e.data && e.data.symbioteArcade === 'close') close();
  });

  document.addEventListener('click', (e) => {
    const tap = e.target.closest('[data-version-tap]');
    if (!tap) return;
    const now = Date.now();
    count = now - last > GAP_MS ? 1 : count + 1;
    last = now;
    tap.classList.remove('egg-pulse');
    void tap.offsetWidth;
    tap.classList.add('egg-pulse');
    const left = TAPS - count;
    if (left <= 0) {
      count = 0;
      open();
    } else if (left <= 3) {
      toast(left === 1 ? 'One more…' : left + ' more…');
    }
  });

  window.SymbioteEaster = { open, close };
})();
