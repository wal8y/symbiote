const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const request = require('supertest');
const createProtectionMiddleware = require('../middleware/protection');

test('IDS blocks malicious requests and returns findings', async () => {
  const app = express();
  app.use(express.json());
  app.use(createProtectionMiddleware({
    enableAnalysis: false,
    idsEnabled: true,
    idsBlock: true,
    idsBlockThreshold: 1,
    rateLimitPerWindow: 0,
  }));

  app.post('/api/test', (_req, res) => {
    res.json({ ok: true });
  });

  const res = await request(app)
    .post('/api/test')
    .send({ payload: 'UNION SELECT * FROM users' })
    .set('User-Agent', '');

  assert.equal(res.statusCode, 403);
  assert.equal(res.headers['x-blocked-by'], 'GhostTrace-IDS');
  assert.ok(res.body?.ids?.findings?.length);
});
