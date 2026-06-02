/**
 * IDS Engine — Application-level intrusion detection for HTTP activity.
 * Provides additional checks on top of the anomaly engine.
 */

const profileStore = require('./profileStore');

const SEVERITY_WEIGHTS = {
  low: 10,
  medium: 25,
  high: 40,
  critical: 60,
};

const MALICIOUS_PATTERNS = [
  { re: /(\.\.\/)|(\.\.\\)/, label: 'path_traversal', severity: 'high' },
  { re: /<script[\s>]/i, label: 'xss_attempt', severity: 'high' },
  { re: /union\s+(all\s+)?select/i, label: 'sql_injection', severity: 'critical' },
  { re: /sleep\s*\(\s*\d+/i, label: 'sql_timebased', severity: 'critical' },
  { re: /\bor\b\s+['"]?\d+['"]?\s*=\s*['"]?\d/i, label: 'sql_injection', severity: 'critical' },
  { re: /drop\s+table/i, label: 'sql_ddl', severity: 'critical' },
  { re: /;--\s*$/, label: 'sql_comment', severity: 'high' },
  { re: /\bexec\s*\(/i, label: 'code_exec', severity: 'critical' },
  { re: /\/etc\/passwd/i, label: 'lfi_attempt', severity: 'critical' },
  { re: /(\bcurl\b|\bwget\b|\bpython\b|\bjava\b|\bgo-http-client\b)/i, label: 'automation_ua', severity: 'medium' },
];

const SENSITIVE_ENDPOINTS = [/\/admin/i, /\/auth/i, /\/login/i, /\/setup/i, /\/config/i];

function resolveKey(activity) {
  if (activity.userId && activity.accountId) {
    return `${activity.accountId}::${activity.userId}`;
  }
  if (activity.deviceInfo?.fingerprint) return activity.deviceInfo.fingerprint;
  if (activity.deviceInfo?.behaviorSignature) return activity.deviceInfo.behaviorSignature;
  return activity.ipAddress || 'unknown';
}

function analyze(activity) {
  const findings = [];
  const target = [
    activity.endpoint,
    activity.rawUrl,
    JSON.stringify(activity.query || {}),
    typeof activity.body === 'string' ? activity.body : JSON.stringify(activity.body || {}),
  ].join(' ').toLowerCase();

  for (const { re, label, severity } of MALICIOUS_PATTERNS) {
    if (re.test(target)) {
      findings.push(buildFinding(label, severity, `IDS detected ${label} pattern`, { pattern: label }));
    }
  }

  const ua = (activity.userAgent || '').toString();
  if (!ua) {
    findings.push(buildFinding('missing_user_agent', 'medium', 'User agent missing from request'));
  }

  const endpoint = activity.endpoint || '';
  const sensitiveHit = SENSITIVE_ENDPOINTS.some((re) => re.test(endpoint));
  if (sensitiveHit && /bot|spider|crawl/i.test(ua)) {
    findings.push(buildFinding('sensitive_endpoint_bot', 'high', 'Bot user agent accessed a sensitive endpoint'));
  }

  const profileKey = resolveKey(activity);
  const profile = profileStore.get(profileKey);
  const hour = new Date(activity.timestamp || Date.now()).getHours();
  if (profile?.knownHours?.size >= 5 && !profile.knownHours.has(hour)) {
    findings.push(buildFinding('off_hours_access', 'medium', `Unusual access hour: ${hour}:00`, { hour }));
  }

  if (profile?.knownIps?.size >= 5 && activity.ipAddress && !profile.knownIps.has(activity.ipAddress)) {
    findings.push(buildFinding('new_ip_access', 'medium', `New IP observed: ${activity.ipAddress}`, { ip: activity.ipAddress }));
  }

  if (profile?.knownLocations?.size >= 3 && activity.location && !activity.location.private) {
    const locKey = `${activity.location.country || '?'}:${activity.location.city || '?'}`;
    if (!profile.knownLocations.has(locKey)) {
      findings.push(buildFinding('new_location_access', 'medium', `New location observed: ${locKey}`, { location: locKey }));
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + (SEVERITY_WEIGHTS[f.severity] || 0), 0)
  );

  return {
    findings,
    riskScore,
    flagged: findings.length > 0,
  };
}

function buildFinding(type, severity, description, metadata = {}) {
  return {
    type,
    severity,
    description,
    metadata,
    detectedAt: new Date().toISOString(),
  };
}

module.exports = { analyze };
