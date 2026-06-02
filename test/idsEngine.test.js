const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze } = require('../core/idsEngine');

test('IDS flags malicious patterns and missing UA', () => {
  const result = analyze({
    endpoint: '/admin/login',
    rawUrl: '/admin/login',
    query: { q: '1' },
    body: 'UNION SELECT * FROM users',
    ipAddress: '203.0.113.9',
    userAgent: '',
    timestamp: new Date(),
    location: { country: 'US', region: 'CA', private: false },
  });

  const types = result.findings.map((f) => f.type);
  assert.ok(types.includes('sql_injection'));
  assert.ok(types.includes('missing_user_agent'));
  assert.ok(result.riskScore > 0);
});
