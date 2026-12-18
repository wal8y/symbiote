const test = require('node:test');
const assert = require('node:assert');
const { redact, MASK } = require('../utils/redact');

test('masks secret fields at any depth', () => {
  const out = redact({ name: 'db', connection_string: 'postgres://u:p@h/db', nested: { apiKey: 'k', list: [{ password: 'x' }] }, terminate_threats: true });
  assert.strictEqual(out.connection_string, MASK);
  assert.strictEqual(out.nested.apiKey, MASK);
  assert.strictEqual(out.nested.list[0].password, MASK);
  assert.strictEqual(out.name, 'db');
  assert.strictEqual(out.terminate_threats, true);
});

test('masks credentials embedded in URLs inside strings', () => {
  assert.strictEqual(redact({ note: 'use mysql://root:hunter2@10.0.0.5:3306/app now' }).note, `use mysql://root:${MASK}@10.0.0.5:3306/app now`);
  assert.strictEqual(redact('https://example.com/path?q=1'), 'https://example.com/path?q=1');
});
