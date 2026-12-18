const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const express = require('express');
const request = require('supertest');
const accessKey = require('../lib/accessKey');
const { createAccessKeyRouter } = require('../routes/accessKey');

function tempFile() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-key-'));
  return path.join(dir, 'data', '.access-key.json');
}

function app(file, extra = {}) {
  const signed = [];
  const server = express();
  server.use(createAccessKeyRouter({
    keyFile: () => file,
    findUser: async (email) => (email === 'admin@example.com' ? { id: 'u-1', email, role: 'admin', active: true } : null),
    signIn: (res, user, secure) => {
      signed.push(user.email);
      res.cookie('auth_token', `session-for-${user.id}`, { httpOnly: true, sameSite: 'strict', secure, path: '/' });
    },
    rateLimitMax: 50,
    ...extra,
  }));
  server.get('/', (req, res) => res.send('dashboard'));
  return { server, signed };
}

test('an issued key is stored only as a hash in a private file', () => {
  const file = tempFile();
  const { key, expiresAt } = accessKey.issueKey({ email: 'Admin@Example.com', file });
  assert.match(key, accessKey.KEY_PATTERN);
  assert.equal(Buffer.from(key, 'base64url').length, 32);
  const raw = fs.readFileSync(file, 'utf8');
  assert.equal(raw.includes(key), false);
  const record = JSON.parse(raw);
  assert.equal(record.hash, accessKey.hashKey(key));
  assert.equal(record.email, 'admin@example.com');
  assert.equal(record.expiresAt, expiresAt);
  if (process.platform !== 'win32') {
    assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  }
});

test('a key can be consumed exactly once', () => {
  const file = tempFile();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file });
  assert.deepEqual(accessKey.consumeKey(key, { file })?.email, 'admin@example.com');
  assert.equal(accessKey.consumeKey(key, { file }), null);
  assert.equal(fs.existsSync(file), false);
});

test('a wrong key is refused and leaves the real key usable', () => {
  const file = tempFile();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file });
  const wrong = `${key.slice(0, -1)}${key.endsWith('A') ? 'B' : 'A'}`;
  assert.equal(accessKey.consumeKey(wrong, { file }), null);
  assert.equal(accessKey.consumeKey('short', { file }), null);
  assert.equal(accessKey.consumeKey(undefined, { file }), null);
  assert.equal(accessKey.consumeKey(['array'], { file }), null);
  assert.equal(accessKey.consumeKey(key, { file })?.email, 'admin@example.com');
});

test('an expired key is refused and removed', () => {
  const file = tempFile();
  const issuedAt = Date.now();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file, ttlMs: 1000, now: issuedAt });
  assert.equal(accessKey.consumeKey(key, { file, now: issuedAt + 1001 }), null);
  assert.equal(fs.existsSync(file), false);
});

test('issuing a new key invalidates the previous one', () => {
  const file = tempFile();
  const first = accessKey.issueKey({ email: 'admin@example.com', file });
  const second = accessKey.issueKey({ email: 'admin@example.com', file });
  assert.equal(accessKey.consumeKey(first.key, { file }), null);
  assert.equal(accessKey.consumeKey(second.key, { file })?.email, 'admin@example.com');
});

test('the dashboard link signs in once and redirects to a URL without the key', async () => {
  const file = tempFile();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file });
  const { server, signed } = app(file);

  const first = await request(server).get(`/symbioticdashboard?key=${key}`);
  assert.equal(first.status, 303);
  assert.equal(first.headers.location, '/');
  assert.equal(first.headers.location.includes(key), false);
  assert.equal(first.headers['referrer-policy'], 'no-referrer');
  assert.match(first.headers['cache-control'], /no-store/);
  const cookie = first.headers['set-cookie'].join(';');
  assert.match(cookie, /auth_token=session-for-u-1/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
  assert.deepEqual(signed, ['admin@example.com']);

  const second = await request(server).get(`/symbioticdashboard?key=${key}`);
  assert.equal(second.status, 404);
  assert.equal(second.headers['set-cookie'], undefined);
  assert.match(second.headers['cache-control'], /no-store/);
});

test('wrong, missing and expired keys get the same generic answer', async () => {
  const file = tempFile();
  const issuedAt = Date.now();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file, ttlMs: 60_000, now: issuedAt });
  let clock = issuedAt;
  const { server } = app(file, { now: () => clock });

  const missing = await request(server).get('/symbioticdashboard');
  const wrong = await request(server).get(`/symbioticdashboard?key=${'A'.repeat(43)}`);
  const doubled = await request(server).get(`/symbioticdashboard?key=${key}&key=${key}`);
  clock = issuedAt + 60_001;
  const expired = await request(server).get(`/symbioticdashboard?key=${key}`);
  for (const res of [missing, wrong, doubled, expired]) {
    assert.equal(res.status, 404);
    assert.equal(res.text, 'Not found');
    assert.equal(res.headers['set-cookie'], undefined);
  }
});

test('a key for a user that is not an active admin does not sign in', async () => {
  const file = tempFile();
  const { key } = accessKey.issueKey({ email: 'someone@example.com', file });
  const { server, signed } = app(file);
  const res = await request(server).get(`/symbioticdashboard?key=${key}`);
  assert.equal(res.status, 404);
  assert.deepEqual(signed, []);
});

test('repeated failures are rate limited', async () => {
  const file = tempFile();
  const { key } = accessKey.issueKey({ email: 'admin@example.com', file });
  const { server } = app(file, { rateLimitMax: 3 });
  for (let i = 0; i < 3; i += 1) {
    const res = await request(server).get(`/symbioticdashboard?key=${'B'.repeat(43)}`);
    assert.equal(res.status, 404);
  }
  const blocked = await request(server).get(`/symbioticdashboard?key=${key}`);
  assert.equal(blocked.status, 429);
});
