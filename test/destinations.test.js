const test = require('node:test');
const assert = require('node:assert/strict');
const { buildDelivery, enrichRequest, summarizeEnrich, getKind } = require('../lib/destinations');

const alert = {
  id: 'a1',
  title: 'sql in query',
  severity: 'high',
  service: 'billing',
  ipAddress: '203.0.113.8',
  description: 'union select',
};

test('slack is a single text message', () => {
  const out = buildDelivery({ kind: 'slack', url: 'https://hooks.slack.com/services/T/B/x' }, 'alert.created', alert);
  assert.equal(out.body.text.includes('HIGH'), true);
  assert.equal(out.body.text.includes('203.0.113.8'), true);
  assert.equal(out.headers.Authorization, undefined);
});

test('pagerduty uses the routing key and the events api when no url is set', () => {
  const out = buildDelivery({ kind: 'pagerduty', secret: 'rk-1' }, 'alert.created', alert);
  assert.equal(out.url, 'https://events.pagerduty.com/v2/enqueue');
  assert.equal(out.body.routing_key, 'rk-1');
  assert.equal(out.body.payload.severity, 'high');
  assert.equal(out.body.dedup_key, 'a1');
});

test('jira posts an issue with basic auth and does not put the token in the body', () => {
  const out = buildDelivery({
    kind: 'jira',
    url: 'https://acme.atlassian.net',
    secret: 'token',
    config: { email: 'soc@acme.test', project: 'SEC' },
  }, 'alert.created', alert);
  assert.equal(out.url, 'https://acme.atlassian.net/rest/api/2/issue');
  assert.equal(out.body.fields.project.key, 'SEC');
  assert.equal(JSON.stringify(out.body).includes('token'), false);
  assert.match(out.headers.Authorization, /^Basic /);
});

test('splunk sets the HEC token as a header', () => {
  const out = buildDelivery({
    kind: 'splunk',
    url: 'https://splunk.example:8088',
    secret: 'hec',
  }, 'alert.created', alert);
  assert.equal(out.headers.Authorization, 'Splunk hec');
  assert.equal(out.body.sourcetype, 'venom:alert');
  assert.equal(out.body.event.ipAddress, '203.0.113.8');
});

test('enrichment requests stay on the vendor host', () => {
  const vt = enrichRequest('virustotal', 'k', '203.0.113.8');
  assert.equal(new URL(vt.url).host, 'www.virustotal.com');
  assert.equal(vt.headers['x-apikey'], 'k');
  const abuse = enrichRequest('abuseipdb', 'k', '203.0.113.8');
  assert.equal(new URL(abuse.url).host, 'api.abuseipdb.com');
  const summary = summarizeEnrich('abuseipdb', { data: { abuseConfidenceScore: 12, totalReports: 3, countryCode: 'US' } });
  assert.equal(summary.confidence, 12);
  assert.equal(getKind('elastic').group, 'SIEM');
});
