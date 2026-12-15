const test = require('node:test');
const assert = require('node:assert/strict');
const geo = require('../services/geoService');

test('private addresses plot off the server pin', () => {
  const server = geo.getServerGeo();
  const local = geo.lookup('127.0.0.1');
  assert.equal(local.private, true);
  assert.ok(Math.abs(local.lat - server.lat) > 1);
  assert.ok(Math.abs(local.lon - server.lon) > 1);
});

test('a flagged hit is drawn as a threat', () => {
  const event = geo.formatVisitorEvent({
    ip: '8.8.8.8',
    city: 'Mountain View',
    country: 'US',
    lat: 37.4,
    lon: -122.1,
    statusCode: 403,
    threat: true,
    method: 'GET',
    path: '/search',
  });
  assert.equal(event.status, 'threat');
  assert.deepEqual(event.visitor.geo, [37.4, -122.1]);
});
