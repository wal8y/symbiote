(function () {
  'use strict';

  const KEY_MODE = 'venom.bootIntro';
  const KEY_MOTION = 'venom.motion';
  const KEY_PLAYED = 'venom.bootIntro.played';
  const root = document.documentElement;

  const store = {
    get(area, k) { try { return window[area].getItem(k); } catch { return null; } },
    set(area, k, v) { try { window[area].setItem(k, v); } catch {  } },
  };
  const reducedMotion = () => window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
  const mode = () => store.get('localStorage', KEY_MODE) || 'always';
  const motionOn = () => store.get('localStorage', KEY_MOTION) !== 'off' && !reducedMotion();

  function shouldPlay() {
    if (reducedMotion() || mode() === 'off' || !window.SymbioteField) return false;
    if (mode() === 'session' && store.get('sessionStorage', KEY_PLAYED)) return false;
    return true;
  }

  const LOG = [
    ['attaching symbiote to host', 'ok'],
    ['loading detection plugins', 'ok'],
    ['syncing threat intelligence', 'ok'],
    ['opening command center', 'ready'],
  ];

  let overlay = null;
  let field = null;
  let finished = false;
  let timers = [];

  const later = (fn, ms) => timers.push(setTimeout(fn, ms));
  const wait = (ms) => new Promise((r) => later(r, ms));

  function build() {
    overlay = document.createElement('div');
    overlay.id = 'bootIntro';
    overlay.setAttribute('role', 'status');
    overlay.setAttribute('aria-label', 'Starting Symbiote');
    overlay.innerHTML = `
      <canvas class="bi-field" aria-hidden="true"></canvas>
      <div class="bi-info">
        <div class="bi-tag"></div>
        <div class="bi-log"></div>
        <div class="bi-bar"><span></span></div>
      </div>
      <div class="bi-foot">
        <span>symbiote <b>soc</b></span>
        <button type="button" class="bi-skip">skip <kbd>any key</kbd></button>
      </div>`;
    document.body.appendChild(overlay);
  }

  function placeInfo() {
    if (!overlay || !field) return;
    const r = field.wordmarkRect();
    const info = overlay.querySelector('.bi-info');
    info.style.top = `${r.top + r.height + Math.max(18, r.height * 0.35)}px`;
    info.style.width = `${Math.max(320, Math.min(r.width, 560))}px`;
  }

  function type(el, text, speed) {
    const start = performance.now();
    return new Promise((resolve) => {
      const step = (now) => {
        if (finished) return resolve();
        const n = Math.min(text.length, 1 + Math.floor((now - start) / speed));
        el.textContent = text.slice(0, n);
        if (n < text.length) requestAnimationFrame(step); else resolve();
      };
      requestAnimationFrame(step);
    });
  }

  function etch(duration) {
    const start = performance.now();
    return new Promise((resolve) => {
      const f = (now) => {
        const p = finished ? 1 : Math.min(1, (now - start) / duration);
        field?.etch(p);
        if (p < 1) requestAnimationFrame(f); else resolve();
      };
      requestAnimationFrame(f);
    });
  }

  async function run() {
    build();
    field = window.SymbioteField.mount(overlay.querySelector('.bi-field'), { wordmark: true });
    placeInfo();
    addEventListener('resize', placeInfo);
    overlay.querySelector('.bi-skip').addEventListener('click', (e) => { e.stopPropagation(); finish(true); });
    overlay.addEventListener('click', () => finish(true));
    addEventListener('keydown', onKey, true);
    store.set('sessionStorage', KEY_PLAYED, '1');

    requestAnimationFrame(() => overlay.classList.add('bi-in'));
    await wait(150);
    if (finished) return;
    await etch(900);
    if (finished) return;
    overlay.classList.add('bi-ready');
    await type(overlay.querySelector('.bi-tag'), 'security operations · symbiotic defense', 9);

    const log = overlay.querySelector('.bi-log');
    const bar = overlay.querySelector('.bi-bar span');
    for (let i = 0; i < LOG.length && !finished; i++) {
      const [label, status] = LOG[i];
      const line = document.createElement('div');
      line.className = 'bi-line';
      line.innerHTML = '<span class="bi-caret">›</span> <span class="bi-label"></span><span class="bi-dots"></span><span class="bi-ok"></span>';
      log.appendChild(line);
      await type(line.querySelector('.bi-label'), label, 7);
      line.querySelector('.bi-dots').textContent = ' ' + '.'.repeat(Math.max(3, 30 - label.length)) + ' ';
      await wait(60);
      line.querySelector('.bi-ok').textContent = status;
      bar.style.width = `${((i + 1) / LOG.length) * 100}%`;
    }
    if (!finished) later(() => finish(false), 500);
  }

  function onKey(e) {
    if (e.key === 'Tab') return;
    e.preventDefault();
    e.stopPropagation();
    finish(true);
  }

  function finish(skipped) {
    if (finished && !overlay) return;
    finished = true;
    removeEventListener('keydown', onKey, true);
    removeEventListener('resize', placeInfo);
    timers.forEach(clearTimeout); timers = [];
    if (!overlay) { reveal(); return; }
    const el = overlay, f = field;
    overlay = null; field = null;
    el.classList.add(skipped ? 'bi-out-fast' : 'bi-out');
    reveal();
    setTimeout(() => { f?.stop(); el.remove(); }, skipped ? 280 : 700);
  }

  function reveal() {
    root.classList.remove('boot-pending');
    if (!motionOn()) return;
    document.querySelectorAll('.page.active .card, .page.active .stat-card')
      .forEach((c, i) => c.style.setProperty('--mi', Math.min(i, 14)));
    document.querySelectorAll('.sidebar .nav-item')
      .forEach((n, i) => n.style.setProperty('--mi', Math.min(i, 20)));
    root.classList.add('motion-go');
    setTimeout(() => root.classList.remove('motion-go'), 1800);
  }

  const syncMotionClass = () => root.classList.toggle('motion-on', motionOn());

  function replay() {
    if (reducedMotion() || !window.SymbioteField || overlay) return;
    finished = false;
    run();
  }

  function bindSettings() {
    const sel = document.getElementById('setBootIntro');
    const mot = document.getElementById('setMotion');
    const note = document.getElementById('setReducedNote');
    if (sel) {
      sel.value = mode();
      sel.addEventListener('change', () => store.set('localStorage', KEY_MODE, sel.value));
    }
    if (mot) {
      mot.checked = store.get('localStorage', KEY_MOTION) !== 'off';
      mot.addEventListener('change', () => {
        store.set('localStorage', KEY_MOTION, mot.checked ? 'on' : 'off');
        syncMotionClass();
      });
    }
    if (note) note.hidden = !reducedMotion();
    document.getElementById('setReplayIntro')?.addEventListener('click', replay);
  }

  syncMotionClass();
  if (shouldPlay()) root.classList.add('boot-pending');
  setTimeout(() => root.classList.remove('boot-pending'), 9000);

  const ready = () => {
    if (shouldPlay()) run(); else reveal();
    bindSettings();
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready);
  else ready();

  window.VenomIntro = { replay, skip: () => finish(true) };
})();
