const test = require('node:test');
const assert = require('node:assert/strict');

process.env.DB_ENABLED = 'false';

const RequestLogger = require('../middleware/requestLogger');
const routeLogger = require('../services/routeLogger');
const auditService = require('../services/auditService');

const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

test('request log IDs are UUIDs', async () => {
  const req = {
    method: 'GET',
    path: '/api/test',
    originalUrl: '/api/test',
    headers: { 'user-agent': 'test', 'x-forwarded-for': '203.0.113.1' },
    get(name) {
      return this.headers[name.toLowerCase()];
    },
    ip: '203.0.113.1',
    body: {},
  };
  const res = { statusCode: 200 };
  const log = await RequestLogger.logRequest(req, res, { ok: true }, Date.now() - 5);
  assert.ok(uuidRe.test(log.id));
});

test('route log IDs are UUIDs', () => {
  const req = {
    method: 'POST',
    path: '/api/test',
    originalUrl: '/api/test',
    headers: { 'user-agent': 'test', 'x-forwarded-for': '203.0.113.2' },
    ip: '203.0.113.2',
    query: {},
    params: {},
    body: {},
  };
  const res = { statusCode: 200 };
  const log = routeLogger.logRequest(req, res, { riskScore: 0 });
  assert.ok(uuidRe.test(log.id));
});

test('audit log IDs are UUIDs', async () => {
  const entry = await auditService.log({
    action: 'test.event',
    resourceType: 'test',
    resourceId: '1',
  });
  assert.ok(uuidRe.test(entry.id));
});
