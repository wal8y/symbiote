/**
 * Venom request event. Every backend — proxy, ingest, or Express — uses this shape.
 * Bodies are not stored. Callers send a hash if they need to correlate a payload.
 */

function normalizeEvent(input = {}) {
  const service = String(input.service || process.env.SERVICE_NAME || 'default').trim().slice(0, 128);
  if (!service) throw new Error('service is required');

  const method = String(input.method || 'GET').toUpperCase().slice(0, 16);
  if (!/^[A-Z]+$/.test(method)) throw new Error('method must be an HTTP method');

  const rawPath = String(input.path || input.endpoint || '/').trim();
  const splitAt = rawPath.indexOf('?');
  const pathOnly = (splitAt === -1 ? rawPath : rawPath.slice(0, splitAt)).slice(0, 2048);
  const query = splitAt === -1 ? '' : rawPath.slice(splitAt + 1).slice(0, 2048);
  if (!pathOnly.startsWith('/')) throw new Error('path must start with /');

  let status = null;
  if (input.status != null && input.status !== '') {
    status = Number(input.status);
    if (!Number.isInteger(status) || status < 100 || status > 599) {
      throw new Error('status must be an HTTP status code');
    }
  }

  const srcIp = String(input.srcIp || input.ip || input.ipAddress || '').slice(0, 64);
  const userId = input.userId ? String(input.userId).slice(0, 128) : null;
  const headerUa = input.headers && (input.headers['user-agent'] || input.headers['User-Agent']);
  const userAgent = String(input.userAgent || headerUa || 'venom-ingest').slice(0, 512);
  const bodyHash = input.bodyHash ? String(input.bodyHash).slice(0, 128) : null;

  const occurredAt = input.occurredAt ? new Date(input.occurredAt) : new Date();
  if (Number.isNaN(occurredAt.getTime())) throw new Error('occurredAt is not a valid date');

  const headers = {};
  if (input.headers && typeof input.headers === 'object') {
    for (const key of ['user-agent', 'content-type', 'x-request-id']) {
      const value = input.headers[key] || input.headers[key.replace(/(^|-)([a-z])/g, (_, a, b) => a + b.toUpperCase())];
      if (value) headers[key] = String(value).slice(0, 512);
    }
  }

  return {
    service,
    method,
    path: pathOnly,
    query,
    status,
    srcIp,
    userId,
    userAgent,
    bodyHash,
    headers,
    occurredAt,
    blocked: !!input.blocked,
  };
}

module.exports = { normalizeEvent };
