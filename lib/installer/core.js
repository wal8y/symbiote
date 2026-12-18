async function call(base, method, path, { body, token, cookie, timeoutMs = 15000 } = {}) {
  const headers = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  if (cookie) headers.cookie = cookie;
  const res = await fetch(`${base.replace(/\/+$/, '')}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
    redirect: 'manual',
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = { raw: text.slice(0, 300) }; }
  const setCookie = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean);
  return { status: res.status, ok: res.ok, data, setCookie, headers: res.headers };
}

function errorOf(res) {
  return res.data?.error || res.data?.message || res.data?.raw || `HTTP ${res.status}`;
}

function cookieFrom(setCookie, name = 'auth_token') {
  for (const line of setCookie || []) {
    const m = new RegExp(`(?:^|;\\s*)${name}=([^;]+)`).exec(line);
    if (m && m[1]) return `${name}=${m[1]}`;
  }
  return null;
}

async function waitFor(url, { timeoutMs = 60000, intervalMs = 400, accept = (r) => r.ok } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(2000), redirect: 'manual' });
      if (accept(res)) return true;
      last = `HTTP ${res.status}`;
    } catch (err) {
      last = err.cause?.code || err.message;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`${url} did not answer in ${Math.round(timeoutMs / 1000)}s (${last})`);
}

class CoreClient {
  constructor(base) {
    this.base = base;
    this.auth = {};
  }

  async setupStatus() {
    const res = await call(this.base, 'GET', '/api/setup-status');
    if (!res.ok) throw new Error(`core setup status: ${errorOf(res)}`);
    return res.data;
  }

  async bootstrap({ email, name, password }) {
    const res = await call(this.base, 'POST', '/api/setup', { body: { email, name, password, provider: '' } });
    if (!res.ok) throw new Error(`core admin: ${errorOf(res)}`);
    this.auth = { cookie: cookieFrom(res.setCookie) };
    return res.data;
  }

  async login({ email, password }) {
    const res = await call(this.base, 'POST', '/api/login', { body: { email, password } });
    if (!res.ok) throw new Error(`core login: ${errorOf(res)}`);
    this.auth = { cookie: cookieFrom(res.setCookie) };
    return res.data;
  }

  useToken(token) {
    this.auth = { token };
  }

  async send(method, path, body, timeoutMs) {
    const res = await call(this.base, method, path, { body, ...this.auth, timeoutMs });
    if (!res.ok) throw new Error(`${method} ${path}: ${errorOf(res)}`);
    return res.data;
  }

  mintToken(email) { return this.send('POST', '/api/mcp-tokens', { email }).then((d) => d.token); }
  setAi({ provider, model, baseUrl, apiKey }) { return this.send('POST', '/api/ai', { provider, model: model || '', base_url: baseUrl || '', api_key: apiKey || '' }); }
  attachService({ name, upstream, repo }) { return this.send('POST', '/api/services', { name, upstream, repo: repo || '' }); }
  services() { return this.send('GET', '/api/services'); }
  attachDatabase({ name, connectionString, terminateThreats = false }) {
    return this.send('POST', '/api/databases', { name, connection_string: connectionString, terminate_threats: terminateThreats }, 120000);
  }
  me() { return this.send('GET', '/api/me'); }
}

async function consoleSetup(base, { email, name, password }) {
  const status = await call(base, 'GET', '/api/auth/setup-status');
  if (status.ok && status.data?.needsSetup === false) return { created: false };
  const res = await call(base, 'POST', '/api/auth/setup', { body: { email, name, password } });
  if (!res.ok) throw new Error(`console admin: ${errorOf(res)}`);
  return { created: true, user: res.data?.user };
}

async function proxyCheck(proxyBase) {
  const clean = await fetch(`${proxyBase}/`, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'symbiote-setup/1.0' } });
  const attack = await fetch(`${proxyBase}/?id=${encodeURIComponent("1' OR '1'='1' UNION SELECT password FROM users--")}`, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'symbiote-setup/1.0' } });
  return {
    clean: { status: clean.status, upstreamReached: ![502, 503].includes(clean.status) },
    attack: { status: attack.status, blocked: attack.status === 403 && attack.headers.get('x-symbiote') === 'blocked' },
  };
}

module.exports = { call, cookieFrom, waitFor, CoreClient, consoleSetup, proxyCheck };
