(function () {
  'use strict';

  const PALETTES = {
    dark: { bg: '#07040d', tiers: ['#2a1248', '#5b21b6', '#a855f7', '#c084fc', '#f3e8ff'] },
    light: { bg: '#f6f8fa', tiers: ['#e6dcf6', '#c9adf0', '#9d5ce6', '#7e22ce', '#3b0764'] },
  };
  const themeName = () => (document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark');
  let PALETTE = PALETTES[themeName()];
  const GLYPHS = [['.', '·'], [':', '-'], ['=', '+'], ['*', '#'], ['%', '@']];
  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => v / 16 - 0.5);

  const LETTERS = {
    S: ['███████╗', '██╔════╝', '███████╗', '╚════██║', '███████║', '╚══════╝'],
    Y: ['██╗   ██╗', '╚██╗ ██╔╝', ' ╚████╔╝ ', '  ╚██╔╝  ', '   ██║   ', '   ╚═╝   '],
    M: ['███╗   ███╗', '████╗ ████║', '██╔████╔██║', '██║╚██╔╝██║', '██║ ╚═╝ ██║', '╚═╝     ╚═╝'],
    B: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔══██╗', '██████╔╝', '╚═════╝ '],
    I: ['██╗', '██║', '██║', '██║', '██║', '╚═╝'],
    O: [' ██████╗ ', '██╔═══██╗', '██║   ██║', '██║   ██║', '╚██████╔╝', ' ╚═════╝ '],
    T: ['████████╗', '╚══██╔══╝', '   ██║   ', '   ██║   ', '   ██║   ', '   ╚═╝   '],
    E: ['███████╗', '██╔════╝', '█████╗  ', '██╔══╝  ', '███████╗', '╚══════╝'],
  };
  function wordRows(text) {
    const rows = ['', '', '', '', '', ''];
    for (const ch of text) {
      const g = LETTERS[ch];
      const w = Math.max(...g.map((r) => r.length));
      g.forEach((r, i) => { rows[i] += r.padEnd(w, ' ') + ' '; });
    }
    return rows.map((r) => r.slice(0, -1));
  }
  const BANDS = { dark: [4, 4, 3, 2, 2, 1], light: [4, 4, 3, 3, 2, 2] };

  function makeNoise(seed) {
    const N = 128;
    let s = seed >>> 0;
    const rnd = () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296);
    let g = new Float32Array(N * N).map(rnd);
    for (let pass = 0; pass < 2; pass++) {
      const o = new Float32Array(N * N);
      for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) {
        let a = 0;
        for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) a += g[((y + dy + N) % N) * N + ((x + dx + N) % N)];
        o[y * N + x] = a / 9;
      }
      g = o;
    }
    let lo = Infinity, hi = -Infinity;
    for (const v of g) { if (v < lo) lo = v; if (v > hi) hi = v; }
    for (let i = 0; i < g.length; i++) g[i] = (g[i] - lo) / (hi - lo || 1);
    return (x, y) => {
      const xi = Math.floor(x), yi = Math.floor(y), fx = x - xi, fy = y - yi;
      const x0 = ((xi % N) + N) % N, y0 = ((yi % N) + N) % N, x1 = (x0 + 1) % N, y1 = (y0 + 1) % N;
      const u = fx * fx * (3 - 2 * fx), v = fy * fy * (3 - 2 * fy);
      const a = g[y0 * N + x0], b = g[y0 * N + x1], c = g[y1 * N + x0], d = g[y1 * N + x1];
      return (a * (1 - u) + b * u) * (1 - v) + (c * (1 - u) + d * u) * v;
    };
  }

  function mount(canvas, opts = {}) {
    const ctx = canvas.getContext('2d', { alpha: !!opts.transparent });
    const minFrame = 1000 / (opts.fps || 60);
    const intensity = opts.intensity ?? 1;
    let lastFrame = 0;
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    const noise = makeNoise(10407530);
    const wm = opts.wordmark ? wordRows(opts.text || 'SYMBIOTE') : null;
    const wmW = wm ? wm[0].length : 0;
    const wmH = wm ? wm.length : 0;

    let W = 0, H = 0, dpr = 1, cw = 10, ch = 17, cols = 0, rows = 0, ox = 0, oy = 0;
    let mask = new Float32Array(0), settle = new Float32Array(0);
    let etchP = opts.wordmark ? 0 : 1;
    let running = true;
    const pointer = { x: -1e4, y: -1e4, s: 0, target: 0 };
    const ripples = [];
    let nextPulse = 0;
    const t0 = performance.now();
    const quiet = opts.quiet || null;

    function layout() {
      const r = canvas.parentElement.getBoundingClientRect();
      W = r.width; H = r.height; dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      canvas.style.width = W + 'px'; canvas.style.height = H + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cw = wm ? Math.max(5, Math.min(15, Math.floor(Math.min(W * 0.78, 1000) / wmW))) : 11;
      ch = Math.round(cw * 1.7);
      cols = Math.ceil(W / cw) + 1; rows = Math.ceil(H / ch) + 1;
      ox = Math.round((cols - 1 - wmW) / 2); oy = Math.round(rows * 0.4 - wmH / 2);
      ctx.font = `600 ${Math.round(ch * 0.82)}px "JetBrains Mono", ui-monospace, monospace`;
      ctx.textBaseline = 'middle'; ctx.textAlign = 'center';

      const q = quiet?.getBoundingClientRect();
      const cr = canvas.getBoundingClientRect();
      mask = new Float32Array(cols * rows);
      for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) {
        const px = x * cw + cw / 2, py = y * ch + ch / 2;
        const nx = (px / W) * 2 - 1, ny = (py / H) * 2 - 1;
        const s = Math.sqrt(nx * nx + ny * ny * 0.82);
        let m = Math.min(1, Math.max(0, (s - 0.32) / 0.85));
        m = 0.08 + 0.92 * m * m;
        if (q) {
          const qx = q.left - cr.left, qy = q.top - cr.top;
          const dx = Math.max(qx - px, 0, px - (qx + q.width)), dy = Math.max(qy - py, 0, py - (qy + q.height));
          m *= Math.min(1, Math.hypot(dx, dy) / 160) ** 2;
        }
        mask[y * cols + x] = m;
      }
      if (wm) {
        settle = new Float32Array(wmW * wmH);
        for (let y = 0; y < wmH; y++) for (let x = 0; x < wmW; x++) settle[y * wmW + x] = (x / wmW) * 0.72 + Math.random() * 0.28;
      }
    }

    function ringField(px, py, t) {
      const cx = W / 2, cy = wm ? (oy + wmH / 2) * ch : H / 2;
      const d = Math.hypot(px - cx, (py - cy) * 1.15);
      const maxR = Math.hypot(W, H) * 0.6;
      let v = 0;
      for (let k = 0; k < 4; k++) {
        const r = ((t * 120 + k * maxR / 4) % maxR);
        const fade = 1 - r / maxR;
        v += Math.exp(-(((d - r) / 26) ** 2)) * (0.35 + 0.65 * fade);
      }
      return v;
    }

    function frame(now) {
      if (!running) return;
      if (document.hidden || now - lastFrame < minFrame - 1) { requestAnimationFrame(frame); return; }
      lastFrame = now;
      const t = reduced ? 0 : (now - t0) / 1000;

      if (!reduced && now >= nextPulse) {
        const px = W * (0.5 + 0.42 * Math.sin(t * 0.65)), py = H * (0.5 + 0.36 * Math.sin(t * 0.39 + 1.1));
        ripples.push({ x: px, y: py, born: now, life: 1.6 + Math.random() * 0.8, speed: 260 });
        nextPulse = now + 1400 + Math.random() * 1600;
      }
      for (let i = ripples.length - 1; i >= 0; i--) if ((now - ripples[i].born) / 1000 > ripples[i].life) ripples.splice(i, 1);
      pointer.s += (pointer.target - pointer.s) * 0.12;

      PALETTE = PALETTES[opts.theme || themeName()];
      if (opts.transparent) ctx.clearRect(0, 0, W, H);
      else { ctx.fillStyle = PALETTE.bg; ctx.fillRect(0, 0, W, H); }

      const buckets = [[], [], [], [], []];
      const reach = cw * 11;
      for (let y = 0; y < rows; y++) {
        for (let x = 0; x < cols; x++) {
          const wx = x - ox, wy = y - oy;
          if (wm && wx >= 0 && wy >= 0 && wx < wmW && wy < wmH && wm[wy][wx] !== ' ') continue;
          const px = x * cw + cw / 2, py = y * ch + ch / 2;
          const m = mask[y * cols + x];
          const fx = x / 9, fy = y / 9 * 1.7;
          let v = m * (0.62 * noise(fx + t * 0.14, fy - t * 0.055) + 0.38 * noise(fx * 0.55 - t * 0.08, fy * 0.55 + t * 0.06));
          v = v * v * 1.6;
          v += ringField(px, py, t) * (0.46 + 0.4 * m);
          for (const r of ripples) {
            const age = (now - r.born) / 1000, rad = age * r.speed, amp = (1 - age / r.life) ** 1.7;
            v += Math.exp(-(((Math.hypot(px - r.x, py - r.y) - rad) / 22) ** 2)) * amp * 0.9;
          }
          if (pointer.s > 0.01) {
            const d = Math.hypot(px - pointer.x, py - pointer.y);
            if (d < reach * 2) v += Math.exp(-((d / reach) ** 2)) * pointer.s * 0.9;
          }
          const q = v * intensity * 5 + BAYER[(y & 3) * 4 + (x & 3)] * 0.9;
          if (q < 0.6) continue;
          const tier = Math.min(4, Math.floor(q - 0.6));
          buckets[tier].push(x, y);
        }
      }
      for (let k = 0; k < 5; k++) {
        const b = buckets[k];
        if (!b.length) continue;
        ctx.fillStyle = PALETTE.tiers[k];
        const g = GLYPHS[k];
        for (let i = 0; i < b.length; i += 2) {
          const x = b[i], y = b[i + 1];
          ctx.fillText(g[(x * 7 + y * 13) & 1], x * cw + cw / 2, y * ch + ch / 2);
        }
      }

      if (wm) drawWordmark(t);
      requestAnimationFrame(frame);
    }

    function drawWordmark(t) {
      const NOISE = '░▒▓#%&@*';
      for (let y = 0; y < wmH; y++) {
        for (let x = 0; x < wmW; x++) {
          const c = wm[y][x];
          if (c === ' ') continue;
          const s = settle[y * wmW + x];
          const X = (ox + x) * cw, Y = (oy + y) * ch;
          if (etchP < s) {
            if (etchP >= s - 0.2) {
              ctx.fillStyle = PALETTE.tiers[2];
              ctx.fillText(NOISE[(Math.random() * NOISE.length) | 0], X + cw / 2, Y + ch / 2);
            }
            continue;
          }
          if (c === '█') {
            const sweep = Math.exp(-(((x - ((t * 26) % (wmW + 40)) + 20) / 6) ** 2));
            ctx.fillStyle = sweep > 0.5 ? PALETTE.tiers[4] : PALETTE.tiers[BANDS[PALETTE === PALETTES.light ? 'light' : 'dark'][y]];
            ctx.fillRect(X, Y, cw, ch);
          } else {
            ctx.fillStyle = PALETTE.tiers[PALETTE === PALETTES.light ? 2 : 1];
            ctx.fillText(c, X + cw / 2, Y + ch / 2);
          }
        }
      }
    }

    const onMove = (e) => {
      const r = canvas.getBoundingClientRect();
      pointer.x = e.clientX - r.left; pointer.y = e.clientY - r.top; pointer.target = 1;
    };
    const onLeave = () => { pointer.target = 0; };
    const onResize = () => layout();
    window.addEventListener('pointermove', onMove, { passive: true });
    document.addEventListener('pointerleave', onLeave);
    window.addEventListener('resize', onResize);

    layout();
    requestAnimationFrame(frame);

    return {
      etch(p) { etchP = Math.max(0, Math.min(1, p)); },
      wordmarkRect() {
        const r = canvas.getBoundingClientRect();
        return { left: r.left + ox * cw, top: r.top + oy * ch, width: wmW * cw, height: wmH * ch };
      },
      ripple(x, y) {
        const r = canvas.getBoundingClientRect();
        ripples.push({ x: x - r.left, y: y - r.top, born: performance.now(), life: 1.4, speed: 340 });
      },
      relayout: layout,
      stop() {
        running = false;
        window.removeEventListener('pointermove', onMove);
        document.removeEventListener('pointerleave', onLeave);
        window.removeEventListener('resize', onResize);
      },
    };
  }

  function renderWordmarks(root = document) {
    root.querySelectorAll('pre[data-sf-word]').forEach((el) => {
      el.textContent = wordRows(el.dataset.sfWord.toUpperCase()).join('\n');
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => renderWordmarks());
  else renderWordmarks();

  window.SymbioteField = { mount, PALETTES, wordRows, renderWordmarks };
})();
