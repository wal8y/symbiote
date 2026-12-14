const fs = require('fs');

const FILE_TO_ENV = {
  upstream: 'UPSTREAM_URL',
  service: 'SERVICE_NAME',
  proxyPort: 'PROXY_PORT',
  ingestKey: 'VENOM_INGEST_KEY',
  dashboardPort: 'PORT',
};

function applyFileConfig() {
  const file = process.env.VENOM_CONFIG;
  if (!file) return {};
  const cfg = JSON.parse(fs.readFileSync(file, 'utf8'));
  const applied = {};
  for (const [key, envName] of Object.entries(FILE_TO_ENV)) {
    if (cfg[key] == null || process.env[envName]) continue;
    process.env[envName] = String(cfg[key]);
    applied[envName] = process.env[envName];
  }
  return applied;
}

module.exports = { applyFileConfig };
