const crypto = require('crypto');

function validateEnvironment() {
  const isProd = process.env.NODE_ENV === 'production';
  const secret = process.env.JWT_SECRET;

  if (!secret || secret.length < 32) {
    if (isProd) {
      throw new Error('JWT_SECRET must be set to at least 32 characters in production');
    }
    const fs = require('fs');
    const file = require('path').join(__dirname, '..', 'data', '.jwt-secret');
    const saved = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
    process.env.JWT_SECRET = saved.length >= 32 ? saved : crypto.randomBytes(48).toString('hex');
    if (!saved) console.warn('[security] JWT_SECRET not set — using an ephemeral dev secret');
  }
}

module.exports = { validateEnvironment };
