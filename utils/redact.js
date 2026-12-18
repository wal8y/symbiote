const SECRET_KEY = /pass(word|wd)?|token|secret|api[_-]?key|connection[_-]?string|^dsn$|credential|authorization|private[_-]?key/i;
const URL_CREDENTIALS = /([a-z][a-z0-9+.-]*:\/\/[^:/?#\s@]+:)[^@\s/]+@/gi;
const MASK = '***REDACTED***';

function redactString(value) {
  return value.replace(URL_CREDENTIALS, `$1${MASK}@`);
}

function redact(value, depth = 0) {
  if (typeof value === 'string') return redactString(value);
  if (!value || typeof value !== 'object' || depth > 6) return value;
  if (Array.isArray(value)) return value.map((item) => redact(item, depth + 1));
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    out[key] = SECRET_KEY.test(key) && item != null && item !== '' ? MASK : redact(item, depth + 1);
  }
  return out;
}

module.exports = { redact, redactString, MASK };
