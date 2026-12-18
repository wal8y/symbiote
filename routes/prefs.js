const express = require('express');
const { validateLayout, LayoutError, MAX_BYTES } = require('../lib/layoutPrefs');
const { isDbReady } = require('../config/database');

const router = express.Router();
const memory = new Map();
const LAYOUT_KEY = 'layout';
let tableReady = null;

function model() {
  return require('../models/UserPreference');
}

async function ensureTable() {
  if (!tableReady) {
    tableReady = model().sync().catch((err) => {
      tableReady = null;
      throw err;
    });
  }
  return tableReady;
}

function ownerOf(req) {
  const id = req.user && (req.user.id || req.user.email);
  return id ? String(id).slice(0, 128) : '';
}

async function readLayout(userId) {
  if (!isDbReady()) return memory.get(userId) || null;
  await ensureTable();
  const row = await model().findOne({ where: { userId, key: LAYOUT_KEY } });
  if (!row) return null;
  return { layout: row.value, updatedAt: row.updatedAt.toISOString() };
}

async function writeLayout(userId, layout) {
  const updatedAt = new Date().toISOString();
  if (!isDbReady()) {
    const entry = layout ? { layout, updatedAt } : null;
    if (entry) memory.set(userId, entry);
    else memory.delete(userId);
    return entry || { layout: null, updatedAt };
  }
  await ensureTable();
  const Pref = model();
  if (!layout) {
    await Pref.destroy({ where: { userId, key: LAYOUT_KEY } });
    return { layout: null, updatedAt };
  }
  const existing = await Pref.findOne({ where: { userId, key: LAYOUT_KEY } });
  if (existing) {
    existing.value = layout;
    existing.changed('value', true);
    await existing.save();
    return { layout, updatedAt: existing.updatedAt.toISOString() };
  }
  const row = await Pref.create({ userId, key: LAYOUT_KEY, value: layout });
  return { layout, updatedAt: row.updatedAt.toISOString() };
}

router.get('/layout', async (req, res) => {
  const userId = ownerOf(req);
  if (!userId) return res.status(401).json({ success: false, error: 'Unauthorized' });
  const stored = await readLayout(userId);
  res.set('Cache-Control', 'no-store');
  res.json({
    success: true,
    data: { owner: userId, layout: stored ? stored.layout : null, updatedAt: stored ? stored.updatedAt : null },
  });
});

router.put('/layout', async (req, res) => {
  const userId = ownerOf(req);
  if (!userId) return res.status(401).json({ success: false, error: 'Unauthorized' });
  const declared = parseInt(req.get('content-length') || '0', 10);
  if (declared > MAX_BYTES) {
    return res.status(413).json({ success: false, error: 'layout is larger than 64 KB' });
  }
  const body = req.body || {};
  let layout = null;
  if (body.layout !== null) {
    try {
      layout = validateLayout(body.layout);
    } catch (err) {
      if (err instanceof LayoutError) return res.status(err.status).json({ success: false, error: err.message });
      throw err;
    }
  }
  const saved = await writeLayout(userId, layout);
  res.json({ success: true, data: { owner: userId, layout: saved.layout, updatedAt: saved.updatedAt } });
});

router._memory = memory;

module.exports = router;
