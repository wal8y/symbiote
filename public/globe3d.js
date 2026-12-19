import * as THREE from '/vendor/three/three.module.min.js';

const VERDICT_COLOR = {
  residential: '#c084fc',
  datacenter: '#f59e0b',
  tor: '#ef4444',
  listed: '#f43f5e',
  unknown: '#94a3b8',
  private: '#64748b',
};
const POLL_MS = 4000;
const HOME_KEY = 'symbiote.home';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const isLight = () => document.documentElement.getAttribute('data-theme') === 'light';

function ll2v(lat, lon, r = 1) {
  const phi = (90 - lat) * Math.PI / 180;
  const th = (lon + 180) * Math.PI / 180;
  return new THREE.Vector3(-r * Math.sin(phi) * Math.cos(th), r * Math.cos(phi), r * Math.sin(phi) * Math.sin(th));
}

function defaultHome() {
  try {
    const saved = JSON.parse(localStorage.getItem(HOME_KEY) || 'null');
    if (saved && Number.isFinite(saved.lat) && Number.isFinite(saved.lon)) return saved;
  } catch {  }
  return { lat: 35, lon: Math.max(-170, Math.min(170, -new Date().getTimezoneOffset() / 4)), guessed: true };
}

let ctx = null;
let started = false;
let pollTimer = null;
let home = defaultHome();
const seen = new Set();
const ips = new Map();
let selectedIp = null;

async function buildScene(host) {
  const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
  renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
  host.appendChild(renderer.domElement);

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(40, 1, 0.1, 100);
  camera.position.set(0, 0, 3.4);

  const world = new THREE.Group();
  scene.add(world);

  const ocean = new THREE.Mesh(
    new THREE.SphereGeometry(0.995, 64, 64),
    new THREE.MeshBasicMaterial({ color: 0x0c0618 }),
  );
  world.add(ocean);

  const glow = new THREE.Mesh(
    new THREE.SphereGeometry(1.14, 64, 64),
    new THREE.ShaderMaterial({
      uniforms: { tint: { value: new THREE.Color('#a855f7') }, strength: { value: 1.0 } },
      vertexShader: `varying vec3 vN; varying vec3 vP;
        void main(){ vN = normalize(normalMatrix * normal); vP = (modelViewMatrix * vec4(position,1.0)).xyz; gl_Position = projectionMatrix * vec4(vP,1.0); }`,
      fragmentShader: `uniform vec3 tint; uniform float strength; varying vec3 vN; varying vec3 vP;
        void main(){ float f = pow(1.0 - abs(dot(normalize(-vP), vN)), 3.0); gl_FragColor = vec4(tint, f * 0.9 * strength); }`,
      side: THREE.BackSide, transparent: true, blending: THREE.AdditiveBlending, depthWrite: false,
    }),
  );
  scene.add(glow);

  const land = await landDots();
  world.add(land);

  const spikes = new THREE.LineSegments(
    new THREE.BufferGeometry(),
    new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.95 }),
  );
  const tips = new THREE.Points(
    new THREE.BufferGeometry(),
    new THREE.PointsMaterial({ size: 0.035, vertexColors: true, sizeAttenuation: true, transparent: true, depthWrite: false }),
  );
  world.add(spikes, tips);

  const homeMarker = new THREE.Group();
  const homeDot = new THREE.Mesh(new THREE.SphereGeometry(0.018, 16, 16), new THREE.MeshBasicMaterial({ color: 0xf3e8ff }));
  const homeRing = new THREE.Mesh(
    new THREE.RingGeometry(0.03, 0.038, 48),
    new THREE.MeshBasicMaterial({ color: 0xa855f7, transparent: true, side: THREE.DoubleSide }),
  );
  homeMarker.add(homeDot, homeRing);
  world.add(homeMarker);

  const arcs = new THREE.Group();
  const rings = new THREE.Group();
  world.add(arcs, rings);

  return { renderer, scene, camera, world, ocean, glow, land, spikes, tips, homeMarker, homeRing, arcs, rings, host };
}

async function landDots() {
  const res = await fetch('/assets/countries-110m.json');
  const topo = await res.json();
  const W = 1024, H = 512;
  const canvas = document.createElement('canvas');
  canvas.width = W; canvas.height = H;
  const g = canvas.getContext('2d', { willReadFrequently: true });
  const projection = d3.geoEquirectangular().scale(W / (2 * Math.PI)).translate([W / 2, H / 2]);
  g.fillStyle = '#fff';
  g.beginPath();
  d3.geoPath(projection, g)(topojson.feature(topo, topo.objects.countries));
  g.fill();
  const img = g.getImageData(0, 0, W, H).data;
  const pos = [];
  const step = 0.9;
  for (let lat = -82; lat <= 84; lat += step) {
    const n = Math.max(1, Math.round((360 * Math.cos(lat * Math.PI / 180)) / step));
    for (let i = 0; i < n; i++) {
      const lon = -180 + (i * 360) / n;
      const x = Math.min(W - 1, Math.floor(((lon + 180) / 360) * W));
      const y = Math.min(H - 1, Math.floor(((90 - lat) / 180) * H));
      if (img[(y * W + x) * 4 + 3] > 128) {
        const v = ll2v(lat, lon, 1.001);
        pos.push(v.x, v.y, v.z);
      }
    }
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.Float32BufferAttribute(pos, 3));
  return new THREE.Points(geo, new THREE.PointsMaterial({ size: 0.0085, color: 0x9d5ce6, transparent: true, opacity: 0.9, sizeAttenuation: true }));
}

function applyTheme() {
  if (!ctx) return;
  const light = isLight();
  ctx.ocean.material.color.set(light ? '#efe7fb' : '#0c0618');
  ctx.land.material.color.set(light ? '#7e22ce' : '#9d5ce6');
  ctx.glow.material.uniforms.tint.value.set(light ? '#7e22ce' : '#a855f7');
  ctx.glow.material.uniforms.strength.value = light ? 0.6 : 1.0;
  ctx.homeMarker.children[0].material.color.set(light ? '#3b0764' : '#f3e8ff');
}

function placeHome() {
  if (!ctx) return;
  const p = ll2v(home.lat, home.lon, 1.003);
  ctx.homeMarker.position.copy(p);
  ctx.homeMarker.lookAt(p.clone().multiplyScalar(2));
  const label = $('gHomeLabel');
  if (label) label.textContent = `${home.lat.toFixed(1)}, ${home.lon.toFixed(1)}${home.guessed ? ' (guessed)' : ''}`;
}

function rebuildMarkers() {
  if (!ctx) return;
  const seg = [], segCol = [], tip = [], tipCol = [];
  const c = new THREE.Color();
  for (const [, rec] of ips) {
    const g = rec.geo;
    if (!g || !Number.isFinite(g.lat) || !Number.isFinite(g.lon)) continue;
    const h = 0.04 + Math.min(0.28, Math.log2(1 + rec.count) * 0.045);
    const a = ll2v(g.lat, g.lon, 1.002);
    const b = ll2v(g.lat, g.lon, 1.002 + h);
    c.set(VERDICT_COLOR[g.verdict] || VERDICT_COLOR.unknown);
    seg.push(a.x, a.y, a.z, b.x, b.y, b.z);
    segCol.push(c.r * 0.5, c.g * 0.5, c.b * 0.5, c.r, c.g, c.b);
    tip.push(b.x, b.y, b.z);
    tipCol.push(c.r, c.g, c.b);
  }
  ctx.spikes.geometry.dispose();
  ctx.spikes.geometry = new THREE.BufferGeometry();
  ctx.spikes.geometry.setAttribute('position', new THREE.Float32BufferAttribute(seg, 3));
  ctx.spikes.geometry.setAttribute('color', new THREE.Float32BufferAttribute(segCol, 3));
  ctx.tips.geometry.dispose();
  ctx.tips.geometry = new THREE.BufferGeometry();
  ctx.tips.geometry.setAttribute('position', new THREE.Float32BufferAttribute(tip, 3));
  ctx.tips.geometry.setAttribute('color', new THREE.Float32BufferAttribute(tipCol, 3));
  ctx.tipIps = [...ips.entries()].filter(([, r]) => r.geo && Number.isFinite(r.geo.lat)).map(([ip]) => ip);
}

function spawnArc(geo, blocked) {
  if (!ctx || !geo || !Number.isFinite(geo.lat)) return;
  const a = ll2v(geo.lat, geo.lon, 1.002);
  const b = ll2v(home.lat, home.lon, 1.002);
  const dist = a.distanceTo(b);
  if (dist < 0.01) return;
  const mid = a.clone().add(b).multiplyScalar(0.5).normalize().multiplyScalar(1 + 0.18 + dist * 0.28);
  const curve = new THREE.QuadraticBezierCurve3(a, mid, b);
  const pts = curve.getPoints(80);
  const geom = new THREE.BufferGeometry().setFromPoints(pts);
  geom.setDrawRange(0, 0);
  const color = blocked ? '#ef4444' : (VERDICT_COLOR[geo.verdict] || VERDICT_COLOR.unknown);
  const line = new THREE.Line(geom, new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.9 }));
  line.userData = { born: performance.now(), n: pts.length, blocked, origin: a };
  ctx.arcs.add(line);
  if (ctx.arcs.children.length > 60) {
    const old = ctx.arcs.children[0];
    old.geometry.dispose(); old.material.dispose(); ctx.arcs.remove(old);
  }
  if (blocked) {
    const ring = new THREE.Mesh(
      new THREE.RingGeometry(0.01, 0.016, 32),
      new THREE.MeshBasicMaterial({ color: 0xef4444, transparent: true, side: THREE.DoubleSide }),
    );
    ring.position.copy(a);
    ring.lookAt(a.clone().multiplyScalar(2));
    ring.userData = { born: performance.now() };
    ctx.rings.add(ring);
  }
}

function bindControls() {
  const el = ctx.renderer.domElement;
  const state = { drag: false, x: 0, y: 0, vx: 0, vy: 0, idleAt: 0 };
  ctx.controls = state;
  el.addEventListener('pointerdown', (e) => { state.drag = true; state.x = e.clientX; state.y = e.clientY; el.setPointerCapture(e.pointerId); });
  el.addEventListener('pointerup', (e) => { state.drag = false; state.idleAt = performance.now(); el.releasePointerCapture(e.pointerId); });
  el.addEventListener('pointermove', (e) => {
    if (state.drag) {
      state.vx = (e.clientX - state.x) * 0.005;
      state.vy = (e.clientY - state.y) * 0.005;
      ctx.world.rotation.y += state.vx;
      ctx.world.rotation.x = Math.max(-1.2, Math.min(1.2, ctx.world.rotation.x + state.vy));
      state.x = e.clientX; state.y = e.clientY;
    }
    hover(e);
  });
  el.addEventListener('wheel', (e) => {
    e.preventDefault();
    ctx.camera.position.z = Math.max(1.7, Math.min(6, ctx.camera.position.z * (1 + Math.sign(e.deltaY) * 0.08)));
  }, { passive: false });
  el.addEventListener('click', () => { if (ctx.hoverIp) select(ctx.hoverIp); });
  new ResizeObserver(resize).observe(ctx.host);
}

function hover(e) {
  const tipEl = $('gTip');
  if (!ctx.tipIps?.length) { if (tipEl) tipEl.hidden = true; return; }
  const rect = ctx.renderer.domElement.getBoundingClientRect();
  const mouse = new THREE.Vector2(((e.clientX - rect.left) / rect.width) * 2 - 1, -((e.clientY - rect.top) / rect.height) * 2 + 1);
  const ray = new THREE.Raycaster();
  ray.params.Points.threshold = 0.03;
  ray.setFromCamera(mouse, ctx.camera);
  const hit = ray.intersectObject(ctx.tips)[0];
  const front = hit && hit.point.clone().normalize().dot(ctx.camera.position.clone().normalize()) > 0.05;
  ctx.hoverIp = front ? ctx.tipIps[hit.index] : null;
  ctx.renderer.domElement.style.cursor = ctx.hoverIp ? 'pointer' : 'grab';
  if (!tipEl) return;
  if (!ctx.hoverIp) { tipEl.hidden = true; return; }
  const rec = ips.get(ctx.hoverIp);
  tipEl.hidden = false;
  tipEl.style.left = `${e.clientX - rect.left + 14}px`;
  tipEl.style.top = `${e.clientY - rect.top + 10}px`;
  tipEl.innerHTML = ipCard(ctx.hoverIp, rec, true);
}

function resize() {
  if (!ctx) return;
  const { clientWidth: w, clientHeight: h } = ctx.host;
  if (!w || !h) return;
  ctx.renderer.setSize(w, h, false);
  ctx.camera.aspect = w / h;
  ctx.camera.updateProjectionMatrix();
}

function frame(now) {
  requestAnimationFrame(frame);
  if (!ctx || !$('page-globe')?.classList.contains('active') || document.hidden) return;
  const s = ctx.controls;
  if (!s.drag) {
    if (now - s.idleAt > 2500) ctx.world.rotation.y += 0.0012;
    else { ctx.world.rotation.y += s.vx; s.vx *= 0.94; }
  }
  const pulse = (Math.sin(now / 300) + 1) / 2;
  ctx.homeRing.scale.setScalar(1 + pulse * 0.6);
  ctx.homeRing.material.opacity = 1 - pulse * 0.7;
  for (const line of [...ctx.arcs.children]) {
    const age = (now - line.userData.born) / 1000;
    const shown = Math.min(line.userData.n, Math.floor((age / 1.1) * line.userData.n));
    line.geometry.setDrawRange(0, shown);
    line.material.opacity = age < 3 ? 0.9 : Math.max(0, 0.9 - (age - 3) * 0.25);
    if (line.material.opacity <= 0) { line.geometry.dispose(); line.material.dispose(); ctx.arcs.remove(line); }
  }
  for (const ring of [...ctx.rings.children]) {
    const age = (now - ring.userData.born) / 1000;
    ring.scale.setScalar(1 + age * 5);
    ring.material.opacity = Math.max(0, 1 - age / 1.6);
    if (age > 1.6) { ring.geometry.dispose(); ring.material.dispose(); ctx.rings.remove(ring); }
  }
  ctx.renderer.render(ctx.scene, ctx.camera);
}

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

function banner(state) {
  const el = $('gCoreBanner');
  if (!el) return;
  if (state?.reachable && state?.authorized) { el.hidden = true; return; }
  el.hidden = false;
  const step = !state?.reachable
    ? 'Symbiote is not responding. Check that <code>symbiote run</code> is running, then reload.'
    : `Access to traffic data was refused: ${esc(state.error || 'unauthorized')}.`;
  el.innerHTML = `<b>Traffic data unavailable</b><p>${step}</p>`;
}

async function poll() {
  try {
    const events = await api('geo/events?limit=500');
    let changed = false;
    const fresh = [];
    for (const e of events.slice().reverse()) {
      if (!e.src_ip) continue;
      const rec = ips.get(e.src_ip) || { count: 0, blocked: 0 };
      if (!seen.has(e.id)) {
        seen.add(e.id);
        rec.count++;
        if (e.blocked) rec.blocked++;
        rec.geo = e.geo || rec.geo;
        rec.last = e;
        ips.set(e.src_ip, rec);
        fresh.push(e);
        changed = true;
      }
    }
    if (changed) rebuildMarkers();
    fresh.slice(-(started ? 12 : 25)).forEach((e, i) => setTimeout(() => spawnArc(e.geo, e.blocked), i * 120));
    started = true;
    renderFeed(events);
    renderStats();
    banner({ reachable: true, authorized: true });
  } catch (err) {
    if (err.code === 'not_configured' || err.code === 'unreachable' || /core|token/i.test(err.message)) {
      try { banner(await api('health')); } catch { banner(null); }
    }
  }
}

function renderStats() {
  const n = { residential: 0, datacenter: 0, tor: 0, listed: 0, blocked: 0 };
  for (const [, r] of ips) {
    if (n[r.geo?.verdict] !== undefined) n[r.geo.verdict]++;
    if (r.blocked) n.blocked++;
  }
  const el = $('gStats');
  if (el) {
    el.innerHTML = Object.entries(n).map(([k, v]) => `<div class="g-stat"><i style="background:${k === 'blocked' ? '#ef4444' : VERDICT_COLOR[k]}"></i><b>${v}</b><span>${k}</span></div>`).join('');
  }
  const count = $('gIpCount');
  if (count) count.textContent = ips.size;
}

function renderFeed(events) {
  const body = $('gFeed');
  if (!body) return;
  body.innerHTML = events.slice(0, 60).map((e) => {
    const g = e.geo || {};
    const place = [g.city, g.country].filter(Boolean).join(', ') || '—';
    return `<tr data-ip="${esc(e.src_ip)}" class="${e.blocked ? 'is-blocked' : ''}">
      <td><code>${esc(e.src_ip)}</code></td>
      <td><span class="g-verdict g-v-${esc(g.verdict || 'unknown')}">${esc(g.verdict || '?')}</span></td>
      <td>${esc(place)}</td>
      <td>${e.blocked ? `<b class="g-block">${esc(e.rule || 'blocked')}</b>` : esc(`${e.status ?? ''} ${e.method} ${e.path}`)}</td>
    </tr>`;
  }).join('') || '<tr><td colspan="4" class="g-empty">No traffic through the core proxy yet.</td></tr>';
}

function ipCard(ip, rec, compact) {
  const g = rec?.geo || {};
  const place = [g.city, g.country_name || g.country].filter(Boolean).join(', ') || 'unknown location';
  return `<div class="g-card">
    <div class="g-card-head"><code>${esc(ip)}</code><span class="g-verdict g-v-${esc(g.verdict || 'unknown')}">${esc(g.verdict || '?')}</span></div>
    <div>${esc(place)}</div>
    <div class="g-dim">${g.asn ? `AS${g.asn} ` : ''}${esc(g.org || '')}</div>
    ${g.datacenter ? `<div>hosting: <b>${esc(g.datacenter)}</b></div>` : ''}
    ${g.tor ? '<div class="g-block">Tor exit node</div>' : ''}
    ${g.listed ? '<div class="g-block">Spamhaus DROP listed</div>' : ''}
    ${Array.isArray(g.iocs) && g.iocs.length ? `<div class="ioc-hits">${g.iocs.map((m) => `<div class="ioc-hit">${esc(m.kind)} ${esc(m.value)} · ${esc(m.source)} · confidence ${Number(m.confidence) || 0}${m.block ? ' · blocks' : ''}</div>`).join('')}</div>` : ''}
    ${rec ? `<div class="g-dim">${rec.count} request${rec.count === 1 ? '' : 's'}${rec.blocked ? `, ${rec.blocked} blocked` : ''}${!compact && rec.last ? ` · last ${esc(rec.last.method)} ${esc(rec.last.path)}` : ''}</div>` : ''}
  </div>`;
}

function select(ip) {
  selectedIp = ip;
  const out = $('gLookupOut');
  if (out) out.innerHTML = ipCard(ip, ips.get(ip), false);
  const input = $('gLookupIp');
  if (input) input.value = ip;
}

async function lookup() {
  const ip = $('gLookupIp').value.trim();
  const out = $('gLookupOut');
  if (!ip) return;
  out.innerHTML = '<span class="g-dim">looking up…</span>';
  try {
    const geo = await api(`intel/lookup/${encodeURIComponent(ip)}`);
    out.innerHTML = ipCard(ip, { ...(ips.get(ip) || {}), geo, count: ips.get(ip)?.count || 0 }, false);
  } catch (err) {
    out.innerHTML = `<span class="g-block">${esc(err.message)}</span>`;
  }
}

async function loadPolicy() {
  try {
    const p = await api('ip-policy');
    $('gpDc').checked = p.block_datacenter;
    $('gpTor').checked = p.block_tor;
    $('gpListed').checked = p.block_listed;
    $('gpAllow').value = (p.allow || []).join('\n');
    $('gpNote').textContent = p.updated_at ? `saved ${new Date(p.updated_at).toLocaleString()}` : 'default policy: nothing blocked';
  } catch (err) {
    $('gpNote').textContent = err.message;
  }
}

async function savePolicy() {
  const note = $('gpNote');
  note.textContent = 'saving…';
  try {
    const p = await api('ip-policy', {
      method: 'POST',
      body: JSON.stringify({
        service: '*',
        block_datacenter: $('gpDc').checked,
        block_tor: $('gpTor').checked,
        block_listed: $('gpListed').checked,
        allow: $('gpAllow').value.split(/[\s,]+/).filter(Boolean),
      }),
    });
    note.textContent = `saved ${new Date(p.updated_at).toLocaleTimeString()}`;
  } catch (err) {
    note.textContent = err.message;
  }
}

async function loadIntel() {
  const el = $('gIntel');
  if (!el) return;
  try {
    const s = await api('intel/status');
    const dc = s.sources.filter((x) => x.kind === 'datacenter').reduce((a, x) => a + x.ranges, 0);
    const pick = (id) => s.sources.find((x) => x.id === id)?.ranges ?? 0;
    el.innerHTML = `
      <div class="g-kv"><span>geolocation</span><b>${esc(s.geo_db || 'not loaded')}</b></div>
      <div class="g-kv"><span>asn</span><b>${esc((s.asn_db || 'not loaded').replace(/ \(.*/, ''))}</b></div>
      <div class="g-kv"><span>datacenter ranges</span><b>${dc.toLocaleString()}</b></div>
      <div class="g-kv"><span>tor exits</span><b>${pick('tor').toLocaleString()}</b></div>
      <div class="g-kv"><span>spamhaus drop</span><b>${pick('spamhaus').toLocaleString()}</b></div>
      <div class="g-kv"><span>refreshed</span><b>${s.refreshed_at ? new Date(s.refreshed_at).toLocaleString() : 'never'}</b></div>
      <p class="g-attr">${esc(s.attribution)}</p>`;
  } catch (err) {
    el.innerHTML = `<span class="g-dim">${esc(err.message)}</span>`;
  }
}

function bindPanel() {
  $('gLookupBtn')?.addEventListener('click', lookup);
  $('gLookupIp')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') lookup(); });
  $('gpSave')?.addEventListener('click', savePolicy);
  $('gFeed')?.addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-ip]');
    if (row) select(row.dataset.ip);
  });
  $('gRefreshIntel')?.addEventListener('click', async () => {
    try { await api('intel/refresh', { method: 'POST' }); $('gIntel').insertAdjacentHTML('beforeend', '<p class="g-dim">refresh started…</p>'); }
    catch (err) { $('gIntel').insertAdjacentHTML('beforeend', `<p class="g-block">${esc(err.message)}</p>`); }
  });
  $('gHomeBtn')?.addEventListener('click', () => {
    if (!navigator.geolocation) return;
    navigator.geolocation.getCurrentPosition((pos) => {
      home = { lat: pos.coords.latitude, lon: pos.coords.longitude };
      localStorage.setItem(HOME_KEY, JSON.stringify(home));
      placeHome();
    });
  });
}

let initPromise = null;
function init() {
  if (initPromise) return initPromise;
  const host = $('globe3d');
  if (!host) return Promise.resolve();
  initPromise = (async () => {
    ctx = await buildScene(host);
    applyTheme();
    placeHome();
    bindControls();
    bindPanel();
    resize();
    requestAnimationFrame(frame);
    new MutationObserver(applyTheme).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  })().catch((err) => {
    host.innerHTML = `<div class="g-fail">3D globe unavailable: ${esc(err.message)}</div>`;
  });
  return initPromise;
}

async function activate() {
  await init();
  resize();
  loadPolicy();
  loadIntel();
  poll();
  clearInterval(pollTimer);
  pollTimer = setInterval(() => {
    if ($('page-globe')?.classList.contains('active') && !document.hidden) poll();
  }, POLL_MS);
}

window.Globe = {
  start() {  },
  activate,
  redraw: applyTheme,
};
if ($('page-globe')?.classList.contains('active')) activate();
