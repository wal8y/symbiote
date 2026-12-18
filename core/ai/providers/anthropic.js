const fetch = globalThis.fetch || require('node-fetch');

async function complete({ apiKey, model, system, user, maxTokens, temperature }) {
  let resp;
  try {
    resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model,
        max_tokens: maxTokens,
        temperature,
        system: system || 'You are a helpful security analyst.',
        messages: [{ role: 'user', content: user }],
      }),
      signal: AbortSignal.timeout(parseInt(process.env.AI_TIMEOUT_MS || '60000', 10)),
    });
  } catch (err) {
    throw buildFetchError('Anthropic', 'https://api.anthropic.com/v1/messages', err);
  }

  const data = await safeJson(resp);
  if (!resp.ok) {
    throw new Error(data?.error?.message || `Anthropic HTTP ${resp.status}`);
  }
  const block = data.content?.find((b) => b.type === 'text');
  const text = block?.text || '';
  if (!data.usage) return text;
  return {
    text,
    model: data.model || model,
    usage: {
      input: (Number(data.usage.input_tokens) || 0) + (Number(data.usage.cache_creation_input_tokens) || 0) + (Number(data.usage.cache_read_input_tokens) || 0),
      output: Number(data.usage.output_tokens) || 0,
      estimated: false,
    },
  };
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

module.exports = { complete };
