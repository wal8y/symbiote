const PROVIDERS = [
  { id: 'anthropic', name: 'Anthropic', model: 'claude-opus-5-5', baseUrl: 'https://api.anthropic.com', needsKey: true },
  { id: 'openai', name: 'OpenAI', model: 'gpt-4o-mini', baseUrl: 'https://api.openai.com/v1', needsKey: true },
  { id: 'gemini', name: 'Google Gemini', model: 'gemini-1.5-flash', baseUrl: 'https://generativelanguage.googleapis.com', needsKey: true },
  { id: 'deepseek', name: 'DeepSeek', model: 'deepseek-chat', baseUrl: 'https://api.deepseek.com/v1', needsKey: true },
  { id: 'ollama', name: 'Ollama (local)', model: 'llama3', baseUrl: 'http://127.0.0.1:11434', needsKey: false },
  { id: 'custom', name: 'Custom OpenAI-compatible', model: '', baseUrl: 'http://127.0.0.1:8000/v1', needsKey: true },
];

function findProvider(id) {
  return PROVIDERS.find((p) => p.id === id) || null;
}

function summaryFor(services) {
  return services.map((s) => ({
    port: s.port,
    public: s.public,
    process: s.process || null,
    container: s.container ? { image: s.container.image, name: s.container.name } : null,
    probe: s.probe ? { kind: s.probe.kind, status: s.probe.status || null, server: s.probe.server || null, poweredBy: s.probe.poweredBy || null } : null,
    portHint: s.db ? s.db.kind : null,
  }));
}

function buildPrompt(services, purpose) {
  return [
    'You label services found on a server for a security proxy installer.',
    `The operator says they are protecting: ${String(purpose || 'unspecified').slice(0, 200)}`,
    'Pick the single HTTP backend that serves the application to users, and every database port.',
    'Ignore developer tools, editors, agents and the installer itself.',
    'Answer with JSON only, no prose: {"backend": <port or null>, "databases": [<ports>], "reason": "<one short sentence>"}',
    `Services: ${JSON.stringify(summaryFor(services))}`,
  ].join('\n');
}

function extractJson(text) {
  const m = /\{[\s\S]*\}/.exec(String(text || ''));
  if (!m) return null;
  try { return JSON.parse(m[0]); } catch (_) { return null; }
}

function sanitize(answer, services) {
  if (!answer || typeof answer !== 'object') return null;
  const ports = new Set(services.map((s) => s.port));
  const backend = Number.isInteger(answer.backend) && ports.has(answer.backend) ? answer.backend : null;
  const databases = Array.isArray(answer.databases) ? answer.databases.filter((p) => Number.isInteger(p) && ports.has(p) && p !== backend) : [];
  return { backend, databases: [...new Set(databases)], reason: typeof answer.reason === 'string' ? answer.reason.slice(0, 200) : '' };
}

function request(provider, { apiKey, model, baseUrl, prompt }) {
  const meta = findProvider(provider) || findProvider('custom');
  const base = String(baseUrl || meta.baseUrl).replace(/\/+$/, '');
  const useModel = model || meta.model;
  if (provider === 'anthropic') {
    return {
      url: `${base}/v1/messages`,
      init: {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': apiKey, 'anthropic-version': '2023-06-01' },
        body: JSON.stringify({ model: useModel, max_tokens: 4096, messages: [{ role: 'user', content: prompt }] }),
      },
      read: (j) => (j.content || []).filter((b) => b.type === 'text').map((b) => b.text).join('\n'),
    };
  }
  if (provider === 'gemini') {
    return {
      url: `${base}/v1beta/models/${encodeURIComponent(useModel)}:generateContent`,
      init: {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-goog-api-key': apiKey },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: prompt }] }] }),
      },
      read: (j) => (j.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('\n'),
    };
  }
  const root = provider === 'ollama' && !/\/v1$/.test(base) ? `${base}/v1` : base;
  return {
    url: `${root}/chat/completions`,
    init: {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(apiKey ? { authorization: `Bearer ${apiKey}` } : {}) },
      body: JSON.stringify({ model: useModel, messages: [{ role: 'user', content: prompt }], temperature: 0 }),
    },
    read: (j) => j.choices?.[0]?.message?.content || '',
  };
}

async function aiMark({ provider, apiKey, model, baseUrl, services, purpose, timeoutMs = 45000, fetchImpl = fetch }) {
  if (!provider || !services.length) return null;
  const req = request(provider, { apiKey, model, baseUrl, prompt: buildPrompt(services, purpose) });
  const res = await fetchImpl(req.url, { ...req.init, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new Error(`${provider} answered HTTP ${res.status}`);
  const answer = sanitize(extractJson(req.read(await res.json())), services);
  if (!answer) throw new Error(`${provider} did not return a usable answer`);
  return answer;
}

module.exports = { PROVIDERS, findProvider, buildPrompt, extractJson, sanitize, request, aiMark };
