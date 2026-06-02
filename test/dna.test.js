const test = require('node:test');
const assert = require('node:assert/strict');
const { extractPatterns } = require('../utils/dna');

function buildReq({ ip = '203.0.113.5', ua = 'Mozilla/5.0', path = '/api/test' } = {}) {
  return {
    headers: {
      'user-agent': ua,
      'accept-language': 'en-US,en;q=0.9',
    },
    originalUrl: path,
    connection: { remoteAddress: ip },
    socket: { remoteAddress: ip },
    ip,
  };
}

test('DNA patterns include geo/time/ua buckets', () => {
  const req = buildReq();
  const patterns = extractPatterns(req);
  assert.ok(patterns.geoBucket, 'geoBucket should be present');
  assert.ok(patterns.timeBucket, 'timeBucket should be present');
  assert.ok(patterns.hourBucket, 'hourBucket should be present');
  assert.equal(patterns.ipClass, 'public');
});

test('DNA geo bucket marks private networks', () => {
  const req = buildReq({ ip: '192.168.1.20' });
  const patterns = extractPatterns(req);
  assert.equal(patterns.geoBucket, 'private');
  assert.equal(patterns.ipClass, 'private');
});
