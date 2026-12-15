/**
 * Outbound formats for the tools a SOC actually pages, tickets, and ships logs to.
 * Pure builders. The webhook service performs the HTTP call.
 */

const CATALOG = [
  { kind: 'slack', group: 'Notify', name: 'Slack', code: 'SLK', hint: 'Incoming webhook. One message per alert.', urlLabel: 'Webhook URL', secret: false },
  { kind: 'teams', group: 'Notify', name: 'Microsoft Teams', code: 'TMS', hint: 'Workflow or connector URL. One card per alert.', urlLabel: 'Webhook URL', secret: false },
  { kind: 'discord', group: 'Notify', name: 'Discord', code: 'DSC', hint: 'Channel webhook. One message per alert.', urlLabel: 'Webhook URL', secret: false },
  { kind: 'pagerduty', group: 'Notify', name: 'PagerDuty', code: 'PD', hint: 'Events API v2 trigger.', urlLabel: 'Events URL', secret: true, secretLabel: 'Routing key', defaultUrl: 'https://events.pagerduty.com/v2/enqueue' },
  { kind: 'opsgenie', group: 'Notify', name: 'Opsgenie', code: 'OG', hint: 'Creates an alert. Use the EU host if your account is in EU.', urlLabel: 'API URL', secret: true, secretLabel: 'API key', defaultUrl: 'https://api.opsgenie.com/v2/alerts' },
  { kind: 'jira', group: 'Ticket', name: 'Jira', code: 'JIRA', hint: 'Opens an issue in the project you name.', urlLabel: 'Site URL', secret: true, secretLabel: 'API token', fields: [{ key: 'email', label: 'Account email' }, { key: 'project', label: 'Project key' }] },
  { kind: 'servicenow', group: 'Ticket', name: 'ServiceNow', code: 'SNOW', hint: 'Inserts an incident.', urlLabel: 'Instance URL', secret: true, secretLabel: 'Password', fields: [{ key: 'username', label: 'User' }] },
  { kind: 'thehive', group: 'Ticket', name: 'TheHive', code: 'HIVE', hint: 'Creates an alert in TheHive 4 or 5.', urlLabel: 'Base URL', secret: true, secretLabel: 'API key' },
  { kind: 'splunk', group: 'SIEM', name: 'Splunk HEC', code: 'HEC', hint: 'HTTP Event Collector. sourcetype venom:alert.', urlLabel: 'Collector URL', secret: true, secretLabel: 'HEC token' },
  { kind: 'elastic', group: 'SIEM', name: 'Elasticsearch', code: 'ES', hint: 'Indexes one document. Paste the index URL.', urlLabel: 'Index URL', secret: true, secretLabel: 'ApiKey' },
  { kind: 'webhook', group: 'SIEM', name: 'Generic webhook', code: 'HOOK', hint: 'JSON POST for Sentinel, QRadar, Chronicle, or a SOAR.', urlLabel: 'URL', secret: true, secretLabel: 'Bearer token (optional)' },
  { kind: 'virustotal', group: 'Enrich', name: 'VirusTotal', code: 'VT', hint: 'IP reputation. Checked on demand, not on every alert.', secret: true, secretLabel: 'API key', enrich: true },
  { kind: 'abuseipdb', group: 'Enrich', name: 'AbuseIPDB', code: 'AIP', hint: 'IP confidence score. Checked on demand.', secret: true, secretLabel: 'API key', enrich: true },
];

const BY_KIND = new Map(CATALOG.map((item) => [item.kind, item]));

function catalog() {
  return CATALOG.map((item) => ({ ...item, fields: item.fields || [] }));
}

function getKind(kind) {
  return BY_KIND.get(kind) || null;
}

function line(alert) {
  const sev = String(alert.severity || 'medium').toUpperCase();
  const title = alert.title || 'Symbiote alert';
  const ip = alert.ipAddress ? ` ${alert.ipAddress}` : '';
  const service = alert.service ? ` [${alert.service}]` : '';
  return `${sev}${service} ${title}${ip}`;
}

function joinUrl(base, suffix) {
  const trimmed = String(base || '').replace(/\/$/, '');
  if (!trimmed) return suffix;
  if (trimmed.includes(suffix.replace(/^\//, '').split('/')[0]) && trimmed.includes('/')) {
    if (suffix.startsWith('/rest/') && trimmed.includes('/rest/')) return trimmed;
    if (suffix.startsWith('/api/now/') && trimmed.includes('/api/now/')) return trimmed;
    if (suffix.startsWith('/api/v1/') && trimmed.includes('/api/')) return trimmed;
    if (suffix.includes('collector') && trimmed.includes('collector')) return trimmed;
  }
  return trimmed + suffix;
}

function basic(user, pass) {
  return `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
}

function hiveSeverity(severity) {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 1 }[severity] || 2;
}

function pagerPriority(severity) {
  return { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', info: 'P5' }[severity] || 'P3';
}

/**
 * @returns {{ url: string, headers: Record<string, string>, body: object }}
 */
function buildDelivery(hook, eventName, alert) {
  const kind = hook.kind || 'webhook';
  const spec = getKind(kind) || getKind('webhook');
  const config = hook.config || {};
  const secret = hook.secret || '';
  const url = hook.url || spec.defaultUrl || '';
  const headers = { 'content-type': 'application/json', 'user-agent': 'venom-soc' };
  const summary = line(alert);

  if (kind === 'slack') {
    return { url, headers, body: { text: summary } };
  }
  if (kind === 'teams') {
    return {
      url,
      headers,
      body: {
        '@type': 'MessageCard',
        '@context': 'https://schema.org/extensions',
        summary,
        themeColor: alert.severity === 'critical' || alert.severity === 'high' ? 'C62828' : '15803D',
        title: summary,
        text: alert.description || eventName,
      },
    };
  }
  if (kind === 'discord') {
    return { url, headers, body: { content: summary.slice(0, 1800) } };
  }
  if (kind === 'pagerduty') {
    return {
      url: url || spec.defaultUrl,
      headers,
      body: {
        routing_key: secret,
        event_action: 'trigger',
        dedup_key: String(alert.id || summary).slice(0, 255),
        payload: {
          summary: summary.slice(0, 1024),
          source: alert.service || 'venom',
          severity: alert.severity === 'critical' || alert.severity === 'high' ? alert.severity : 'warning',
          custom_details: {
            ip: alert.ipAddress || null,
            path: alert.path || null,
            event: eventName,
          },
        },
      },
    };
  }
  if (kind === 'opsgenie') {
    return {
      url: url || spec.defaultUrl,
      headers: { ...headers, Authorization: `GenieKey ${secret}` },
      body: {
        message: summary.slice(0, 130),
        description: alert.description || eventName,
        priority: pagerPriority(alert.severity),
        source: 'Symbiote',
      },
    };
  }
  if (kind === 'jira') {
    return {
      url: joinUrl(url, '/rest/api/2/issue'),
      headers: { ...headers, Authorization: basic(config.email || '', secret) },
      body: {
        fields: {
          project: { key: config.project || 'SEC' },
          summary: summary.slice(0, 255),
          description: alert.description || summary,
          issuetype: { name: 'Task' },
        },
      },
    };
  }
  if (kind === 'servicenow') {
    return {
      url: joinUrl(url, '/api/now/table/incident'),
      headers: { ...headers, Authorization: basic(config.username || '', secret) },
      body: {
        short_description: summary.slice(0, 160),
        description: alert.description || eventName,
        urgency: alert.severity === 'critical' ? '1' : '2',
        category: 'Security',
      },
    };
  }
  if (kind === 'thehive') {
    return {
      url: joinUrl(url, '/api/v1/alert'),
      headers: { ...headers, Authorization: `Bearer ${secret}` },
      body: {
        type: 'venom',
        source: alert.service || 'venom',
        sourceRef: String(alert.id || Date.now()),
        title: summary.slice(0, 255),
        description: alert.description || eventName,
        severity: hiveSeverity(alert.severity),
      },
    };
  }
  if (kind === 'splunk') {
    return {
      url: joinUrl(url, '/services/collector/event'),
      headers: { ...headers, Authorization: `Splunk ${secret}` },
      body: { sourcetype: 'venom:alert', event: { event: eventName, ...alert } },
    };
  }
  if (kind === 'elastic') {
    const auth = secret.startsWith('ApiKey ') || secret.startsWith('Basic ') ? secret : (secret ? `ApiKey ${secret}` : '');
    return {
      url,
      headers: auth ? { ...headers, Authorization: auth } : headers,
      body: { '@timestamp': new Date().toISOString(), event: eventName, ...alert },
    };
  }

  const generic = { 'content-type': 'application/json', 'user-agent': 'venom-soc', 'x-venom-event': eventName };
  if (secret) generic.Authorization = secret.startsWith('Bearer ') ? secret : `Bearer ${secret}`;
  return {
    url,
    headers: generic,
    body: { event: eventName, sentAt: new Date().toISOString(), data: alert },
  };
}

function enrichRequest(kind, secret, ip) {
  if (kind === 'virustotal') {
    return {
      url: `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`,
      headers: { 'x-apikey': secret, 'user-agent': 'venom-soc' },
    };
  }
  if (kind === 'abuseipdb') {
    return {
      url: `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      headers: { Key: secret, Accept: 'application/json', 'user-agent': 'venom-soc' },
    };
  }
  return null;
}

function summarizeEnrich(kind, payload) {
  if (kind === 'virustotal') {
    const stats = payload?.data?.attributes?.last_analysis_stats || {};
    return {
      kind,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
    };
  }
  if (kind === 'abuseipdb') {
    const data = payload?.data || {};
    return {
      kind,
      confidence: data.abuseConfidenceScore ?? null,
      reports: data.totalReports ?? null,
      country: data.countryCode || null,
    };
  }
  return { kind };
}

module.exports = {
  catalog,
  getKind,
  buildDelivery,
  enrichRequest,
  summarizeEnrich,
};
