const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ASSETS = path.join(__dirname, '..', 'rust', 'symbioted', 'assets', 'arcade');
const GAMES = { hexworm: 'Hexworm', volley: 'Neon Volley', stackfall: 'Stackfall' };
const VERSION = require('../package.json').version;

let cache = null;
function assets() {
  if (cache) return cache;
  const read = (name) => fs.readFileSync(path.join(ASSETS, name), 'utf8');
  const fresh = { page: read('game.html'), style: read('arcade.css'), common: read('common.js'), games: {} };
  for (const id of Object.keys(GAMES)) fresh.games[id] = read(`${id}.js`);
  if (process.env.NODE_ENV === 'production') cache = fresh;
  return fresh;
}

function safeJson(value) {
  return JSON.stringify(value).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

const versionRouter = express.Router();
const arcadeRouter = express.Router();

versionRouter.get('/', (req, res) => {
  res.json({ success: true, data: { name: 'Symbiote', version: VERSION, games: Object.keys(GAMES) } });
});

arcadeRouter.get('/:game', (req, res) => {
  const id = req.params.game;
  if (!GAMES[id]) return res.status(404).end();
  let a;
  try { a = assets(); } catch { return res.status(404).end(); }
  const nonce = crypto.randomBytes(16).toString('base64');
  const cfg = { game: id, play: true, title: GAMES[id], version: VERSION };
  const html = a.page
    .split('{{TITLE}}').join(GAMES[id])
    .split('{{NONCE}}').join(nonce)
    .replace('{{STYLE}}', () => a.style)
    .replace('{{CONFIG}}', () => safeJson(cfg))
    .replace('{{COMMON}}', () => a.common)
    .replace('{{GAME}}', () => a.games[id]);
  res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'`);
  res.setHeader('Cache-Control', 'no-store');
  res.type('html').send(html);
});

module.exports = { versionRouter, arcadeRouter };
