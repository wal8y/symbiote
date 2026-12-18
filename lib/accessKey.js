const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const KEY_BYTES = 32;
const DEFAULT_TTL_MS = 15 * 60 * 1000;
const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function defaultKeyFile() {
  return process.env.SYMBIOTE_ACCESS_KEY_FILE || path.join(process.cwd(), 'data', '.access-key.json');
}

function hashKey(key) {
  return crypto.createHash('sha256').update(String(key), 'utf8').digest('hex');
}

function writePrivate(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, file);
}

function issueKey({ email, ttlMs = DEFAULT_TTL_MS, file = defaultKeyFile(), now = Date.now() } = {}) {
  if (!email || typeof email !== 'string') throw new Error('An admin email is required to issue an access key');
  const key = crypto.randomBytes(KEY_BYTES).toString('base64url');
  const record = {
    v: 1,
    hash: hashKey(key),
    email: email.trim().toLowerCase(),
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + ttlMs).toISOString(),
  };
  writePrivate(file, `${JSON.stringify(record)}\n`);
  return { key, expiresAt: record.expiresAt, file };
}

function readRecord(file) {
  try {
    const record = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (record && typeof record.hash === 'string' && /^[0-9a-f]{64}$/.test(record.hash)) return record;
  } catch (_) {
    return null;
  }
  return null;
}

function removeQuietly(file) {
  try { fs.unlinkSync(file); } catch (_) { return false; }
  return true;
}

function consumeKey(candidate, { file = defaultKeyFile(), now = Date.now() } = {}) {
  const record = readRecord(file);
  const supplied = typeof candidate === 'string' && KEY_PATTERN.test(candidate) ? candidate : '';
  const expected = Buffer.from(record ? record.hash : hashKey('missing'), 'hex');
  const actual = Buffer.from(hashKey(supplied || crypto.randomBytes(KEY_BYTES).toString('base64url')), 'hex');
  const matches = crypto.timingSafeEqual(expected, actual);
  if (!record || !supplied || !matches) return null;
  if (!(Date.parse(record.expiresAt) > now)) {
    removeQuietly(file);
    return null;
  }
  const claim = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.used`;
  try {
    fs.renameSync(file, claim);
  } catch (_) {
    return null;
  }
  const claimed = readRecord(claim);
  removeQuietly(claim);
  if (!claimed || claimed.hash !== record.hash) return null;
  return { email: claimed.email, expiresAt: claimed.expiresAt };
}

function keyStatus({ file = defaultKeyFile(), now = Date.now() } = {}) {
  const record = readRecord(file);
  if (!record) return { active: false };
  const active = Date.parse(record.expiresAt) > now;
  return { active, email: record.email, expiresAt: record.expiresAt };
}

function revokeKey({ file = defaultKeyFile() } = {}) {
  return removeQuietly(file);
}

module.exports = {
  DEFAULT_TTL_MS,
  KEY_PATTERN,
  defaultKeyFile,
  hashKey,
  issueKey,
  consumeKey,
  keyStatus,
  revokeKey,
};
