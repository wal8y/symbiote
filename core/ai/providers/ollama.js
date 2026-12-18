const fetch = globalThis.fetch || require('node-fetch');

async function complete({ baseUrl, model, system, user, maxTokens, temperature }) {
  const url = `${(baseUrl || 'http://localhost:11434').replace(/\/$/, '')}/api/chat`;
  let resp;
  try {
    resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        stream: false,
        options: { temperature, num_predict: maxTokens },
        messages: [
          ...(system ? [{ role: 'system', content: system }] : []),
          { role: 'user', content: user },
        ],
      }),
      signal: AbortSignal.timeout(parseInt(process.env.AI_TIMEOUT_MS || '120000', 10)),
    });
  } catch (err) {
    throw buildFetchError('Ollama', url, err);
  }

  const data = await safeJson(resp);
  if (!resp.ok) throw new Error(data?.error || `Ollama HTTP ${resp.status}`);
  const text = data.message?.content || data.response || '';
  if (data.prompt_eval_count === undefined && data.eval_count === undefined) return text;
  return {
    text,
    usage: { input: Number(data.prompt_eval_count) || 0, output: Number(data.eval_count) || 0, estimated: false },
  };
}

async function* stream({ baseUrl, model, system, user, temperature }) {
  const url = `${(baseUrl || 'http://localhost:11434').replace(/\/$/, '')}/api/chat`;
  let resp;
  try {
    resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        stream: true,
        options: { temperature },
        messages: [
          ...(system ? [{ role: 'system', content: system }] : []),
          { role: 'user', content: user },
        ],
      }),
    });
  } catch (err) {
    throw buildFetchError('Ollama stream', url, err);
  }

  if (!resp.ok) throw new Error(`Ollama stream HTTP ${resp.status}`);

  const reader = resp.body?.getReader?.();
  if (!reader) {
    const full = await complete({ baseUrl, model, system, user, temperature });
    yield typeof full === 'string' ? full : full.text;
    return;
  }

  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n').filter(Boolean);
    buffer = '';
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line);
        if (parsed.message?.content) yield parsed.message.content;
        if (parsed.done && (parsed.eval_count !== undefined || parsed.prompt_eval_count !== undefined)) {
          yield { usage: { input: Number(parsed.prompt_eval_count) || 0, output: Number(parsed.eval_count) || 0, estimated: false } };
        }
      } catch (_) { buffer += line; }
    }
  }
}

async function safeJson(resp) {
  const text = await resp.text();
  try {
    return JSON.parse(text);
  } catch (_) {
    return { message: text };
  }
}

function buildFetchError(label, url, err) {
  const detail = err?.cause?.code || err?.cause?.errno || err?.cause?.message;
  const base = err?.message || 'Fetch failed';
  const extra = detail ? ` (${detail})` : '';
  return new Error(`${label} request failed for ${url}. ${base}${extra}`);
}

module.exports = { complete, stream };
