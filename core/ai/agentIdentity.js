const AGENT_CAPABILITIES = ['read_monitor', 'investigate', 'scan', 'attach_service', 'approve_patch'];
const DEFAULT_CAPABILITIES = ['read_monitor', 'investigate'];

function coreCall() {
  return require('../../routes/core').call;
}

function cleanCapabilities(list) {
  const asked = Array.isArray(list) ? list : DEFAULT_CAPABILITIES;
  const caps = [...new Set(asked.filter((c) => AGENT_CAPABILITIES.includes(c)))];
  return caps.length ? caps : ['read_monitor'];
}

function identityName(config) {
  const base = String(config.name || config.provider || 'agent');
  const id = String(config.id || '').replace(/[^a-z0-9]/gi, '').slice(-8);
  return `${base} ${id}`.trim();
}

async function provision(config, { rotate = false, call = coreCall() } = {}) {
  if (!process.env.SYMBIOTE_CORE_TOKEN) {
    throw new Error('Agent providers need the Symbiote core: set SYMBIOTE_CORE_TOKEN so a scoped MCP identity can be created');
  }
  const capabilities = cleanCapabilities(config.options?.agent?.capabilities);
  const { status, data } = await call('POST', 'agent-identity', '', {
    name: identityName(config),
    capabilities,
    rotate,
  });
  if (status >= 400) throw new Error(`Could not create the agent identity: ${data?.error || `core HTTP ${status}`}`);
  return { email: data.email, capabilities: data.capabilities, token: data.token || null };
}

async function retire(config, { call = coreCall() } = {}) {
  if (!process.env.SYMBIOTE_CORE_TOKEN) return;
  const slug = identityName(config);
  try {
    await call('DELETE', `agent-identity/${encodeURIComponent(slug)}`, '', undefined);
  } catch (_) {  }
}

module.exports = { AGENT_CAPABILITIES, DEFAULT_CAPABILITIES, cleanCapabilities, identityName, provision, retire };
