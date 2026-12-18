function getConfig() {
  if (process.env.DATABASE_URL) {
    return { dialect: 'postgres', url: process.env.DATABASE_URL, ssl: process.env.DB_SSL === 'true' };
  }
  return {
    dialect: 'sqlite',
    storage: process.env.SQLITE_PATH || './data/ghosttrace.sqlite',
  };
}

function buildSequelizeOptions(cfg) {
  if (cfg.dialect === 'sqlite') return { dialect: 'sqlite', storage: cfg.storage };
  return {
    url: cfg.url,
    dialectOptions: cfg.ssl ? { ssl: { require: true, rejectUnauthorized: false } } : {},
  };
}

function sanitizePublic(cfg) {
  return {
    dialect: cfg.dialect,
    storage: cfg.storage,
    host: cfg.host,
    port: cfg.port,
    database: cfg.database,
    hasUrl: Boolean(cfg.url),
  };
}

module.exports = { getConfig, buildSequelizeOptions, sanitizePublic };
