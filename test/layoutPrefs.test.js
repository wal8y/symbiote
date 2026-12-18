const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const { validateLayout, knownIcons } = require('../lib/layoutPrefs');
const prefsRoutes = require('../routes/prefs');

const good = {
  v: 1,
  nav: {
    groups: [
      { id: 'operations', label: 'Operations', items: [{ id: 'nav-alerts', label: '  My   alerts ', icon: 'bell' }, { id: 'nav-hunt', hidden: true }] },
      { id: 'c-k3x9', label: 'Favourites', items: [{ id: 'nav-globe' }] },
    ],
  },
  pages: { dashboard: { order: ['h:risk', 'dnaDisplay'], hidden: ['volumeHeat'], wide: ['h:risk'] } },
};

function app(user = { id: 'u-1', role: 'viewer' }) {
  const server = express();
  server.use(express.json({ limit: '1mb' }));
  server.use((req, res, next) => { req.user = user; next(); });
  server.use('/api/prefs', prefsRoutes);
  server.use((err, req, res, next) => res.status(500).json({ success: false, error: err.message }));
  return server;
}

test('icons are read from the icon set', () => {
  const icons = knownIcons();
  assert.equal(icons.has('shield-virus'), true);
  assert.equal(icons.has('bars'), true);
  assert.equal(icons.has('not-an-icon'), false);
});

test('a valid layout is normalized', () => {
  const out = validateLayout(good);
  assert.equal(out.nav.groups[0].items[0].label, 'My alerts');
  assert.equal(out.nav.groups[0].items[1].hidden, true);
  assert.deepEqual(out.pages.dashboard.hidden, ['volumeHeat']);
});

test('unknown fields, icons and bad ids are rejected', () => {
  assert.throws(() => validateLayout({ ...good, extra: 1 }), /unknown field/);
  assert.throws(() => validateLayout({ v: 2 }), /v must be 1/);
  const badIcon = structuredClone(good);
  badIcon.nav.groups[0].items[0].icon = 'skull"><script>';
  assert.throws(() => validateLayout(badIcon), /known icon/);
  const badItem = structuredClone(good);
  badItem.nav.groups[0].items[0].id = 'alerts';
  assert.throws(() => validateLayout(badItem), /id is invalid/);
  const proto = JSON.parse('{"v":1,"pages":{"dashboard":{"order":[],"__proto__":{"x":1}}}}');
  assert.throws(() => validateLayout(proto), /unknown field/);
  const badKey = structuredClone(good);
  badKey.pages.dashboard.order = ['<img src=x>'];
  assert.throws(() => validateLayout(badKey), /invalid panel key/);
});

test('labels must be short plain text', () => {
  const long = structuredClone(good);
  long.nav.groups[1].label = 'x'.repeat(41);
  assert.throws(() => validateLayout(long), /longer than 40/);
  const ctrl = structuredClone(good);
  ctrl.nav.groups[1].label = 'a\u0007b';
  assert.throws(() => validateLayout(ctrl), /control characters/);
  const empty = structuredClone(good);
  empty.nav.groups[1].label = '   ';
  assert.throws(() => validateLayout(empty), /required/);
  const dup = structuredClone(good);
  dup.nav.groups[1].items.push({ id: 'nav-alerts' });
  assert.throws(() => validateLayout(dup), /duplicated/);
});

test('layouts over 64 KB are rejected', () => {
  const big = { v: 1, pages: {} };
  for (let i = 0; i < 70; i++) big.pages[`p${i}`] = { order: Array.from({ length: 110 }, (_, j) => `k${i}-${j}-${'x'.repeat(60)}`) };
  assert.throws(() => validateLayout(big), (err) => err.status === 413);
});

test('GET returns nothing before a layout is saved', async () => {
  const res = await request(app({ id: 'fresh-user' })).get('/api/prefs/layout');
  assert.equal(res.status, 200);
  assert.equal(res.body.data.layout, null);
  assert.equal(res.body.data.owner, 'fresh-user');
});

test('PUT stores a layout per user and GET reads it back', async () => {
  const a = app({ id: 'user-a' });
  const put = await request(a).put('/api/prefs/layout').send({ layout: good });
  assert.equal(put.status, 200);
  assert.equal(put.body.data.layout.nav.groups[0].items[0].label, 'My alerts');
  const got = await request(a).get('/api/prefs/layout');
  assert.equal(got.body.data.layout.pages.dashboard.wide[0], 'h:risk');
  const other = await request(app({ id: 'user-b' })).get('/api/prefs/layout');
  assert.equal(other.body.data.layout, null);
  const cleared = await request(a).put('/api/prefs/layout').send({ layout: null });
  assert.equal(cleared.status, 200);
  const after = await request(a).get('/api/prefs/layout');
  assert.equal(after.body.data.layout, null);
});

test('PUT rejects invalid layouts with 400', async () => {
  const res = await request(app({ id: 'user-c' })).put('/api/prefs/layout').send({ layout: { v: 1, nav: { groups: 'x' } } });
  assert.equal(res.status, 400);
  assert.equal(res.body.success, false);
  const missing = await request(app({ id: 'user-c' })).put('/api/prefs/layout').send({});
  assert.equal(missing.status, 400);
});

test('requests without a user are refused', async () => {
  const res = await request(app(null)).get('/api/prefs/layout');
  assert.equal(res.status, 401);
});
