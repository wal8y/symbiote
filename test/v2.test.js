const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeEvent } = require('../lib/eventSchema');
const { isSuppressed } = require('../services/suppressionService');

test('event schema keeps the stable request fields and drops the body', () => {
  const event = normalizeEvent({
    service: 'billing',
    method: 'post',
    path: '/login?next=/',
    status: 401,
    srcIp: '203.0.113.8',
    userId: 'user-1',
    bodyHash: 'abc',
    headers: { 'user-agent': 'curl/8.0', authorization: 'secret' },
    occurredAt: '2026-12-14T00:00:00.000Z',
  });

  assert.equal(event.service, 'billing');
  assert.equal(event.method, 'POST');
  assert.equal(event.path, '/login');
  assert.equal(event.query, 'next=/');
  assert.equal(event.status, 401);
  assert.equal(event.userAgent, 'curl/8.0');
  assert.equal(event.headers.authorization, undefined);
  assert.equal(event.body, undefined);
});

test('event schema rejects a path that is not absolute', () => {
  assert.throws(() => normalizeEvent({ service: 'api', path: 'login' }), /path must start with/);
});

test('a false-positive suppression matches service, rule, and path', () => {
  const rules = [{
    service: 'billing',
    path: '/login',
    rule: 'sql_injection',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  }];

  assert.equal(isSuppressed(rules, { service: 'billing', path: '/login', rule: 'sql_injection' }), true);
  assert.equal(isSuppressed(rules, { service: 'billing', path: '/login', rule: 'xss_attempt' }), false);
  assert.equal(isSuppressed(rules, { service: 'other', path: '/login', rule: 'sql_injection' }), false);
});

test('an expired suppression does not match', () => {
  const rules = [{
    service: 'billing',
    path: '/login',
    rule: '*',
    expiresAt: new Date(Date.now() - 1000).toISOString(),
  }];
  assert.equal(isSuppressed(rules, { service: 'billing', path: '/login', rule: 'xss_attempt' }), false);
});
