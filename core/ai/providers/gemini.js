const { GoogleGenerativeAI } = require('@google/generative-ai');

async function complete({ apiKey, model, system, user, maxTokens, temperature }) {
  const genAI = new GoogleGenerativeAI(apiKey);
  const m = genAI.getGenerativeModel({
    model: model || 'gemini-2.5-flash',
    systemInstruction: system,
    generationConfig: { maxOutputTokens: maxTokens, temperature },
  });
  const result = await m.generateContent(user);
  const text = result.response.text();
  const meta = result.response.usageMetadata;
  if (!meta) return text;
  return {
    text,
    usage: { input: Number(meta.promptTokenCount) || 0, output: Number(meta.candidatesTokenCount) || 0, estimated: false },
  };
}

module.exports = { complete };
