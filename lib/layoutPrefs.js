const fs = require('fs');
const path = require('path');

const MAX_BYTES = 64 * 1024;
const MAX_LABEL = 40;
const MAX_GROUPS = 30;
const MAX_ITEMS = 120;
const MAX_PAGES = 80;
const MAX_KEYS = 120;
const GROUP_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const ITEM_ID = /^nav-[a-z0-9][a-z0-9-]{0,39}$/;
const PAGE_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const PANEL_KEY = /^[A-Za-z0-9][A-Za-z0-9:_~.-]{0,79}$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;

let iconCache = null;

function knownIcons() {
  if (iconCache) return iconCache;
  const names = new Set();
  try {
    const src = fs.readFileSync(path.join(__dirname, '..', 'public', 'icons.js'), 'utf8');
    const start = src.indexOf('const ICONS = {');
    const end = src.indexOf('\n  };', start);
    const block = start >= 0 && end > start ? src.slice(start, end) : '';
    const re = /^\s{4}(?:'([a-z0-9-]+)'|([a-z0-9]+)):\s*'/gm;
    let m;
    while ((m = re.exec(block))) names.add(m[1] || m[2]);
  } catch (_) {
  }
  iconCache = names;
  return names;
}

class LayoutError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function fail(message) {
  throw new LayoutError(message);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    && Object.getPrototypeOf(value) === Object.prototype;
}

function onlyKeys(obj, allowed, where) {
  if (!isPlainObject(obj)) fail(`${where} must be an object`);
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(`${where} has an unknown field: ${key.slice(0, 40)}`);
  }
}

function label(value, where, { required }) {
  if (value === undefined || value === null) {
    if (required) fail(`${where} is required`);
    return undefined;
  }
  if (typeof value !== 'string') fail(`${where} must be text`);
  const text = value.trim().replace(/\s+/g, ' ');
  if (CONTROL.test(text)) fail(`${where} contains control characters`);
  if ([...text].length > MAX_LABEL) fail(`${where} is longer than ${MAX_LABEL} characters`);
  if (!text) {
    if (required) fail(`${where} is required`);
    return undefined;
  }
  return text;
}

function keyList(value, where) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) fail(`${where} must be a list`);
  if (value.length > MAX_KEYS) fail(`${where} has too many entries`);
  const seen = new Set();
  const out = [];
  for (const key of value) {
    if (typeof key !== 'string' || !PANEL_KEY.test(key)) fail(`${where} has an invalid panel key`);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(key);
  }
  return out;
}

function validateNav(nav) {
  if (nav === null || nav === undefined) return null;
  onlyKeys(nav, ['groups'], 'nav');
  if (!Array.isArray(nav.groups)) fail('nav.groups must be a list');
  if (nav.groups.length > MAX_GROUPS) fail('nav has too many groups');
  const icons = knownIcons();
  const groupIds = new Set();
  const itemIds = new Set();
  const groups = nav.groups.map((group, gi) => {
    const where = `nav.groups[${gi}]`;
    onlyKeys(group, ['id', 'label', 'items'], where);
    if (typeof group.id !== 'string' || !GROUP_ID.test(group.id)) fail(`${where}.id is invalid`);
    if (groupIds.has(group.id)) fail(`${where}.id is duplicated`);
    groupIds.add(group.id);
    const out = { id: group.id, label: label(group.label, `${where}.label`, { required: true }), items: [] };
    if (!Array.isArray(group.items)) fail(`${where}.items must be a list`);
    group.items.forEach((item, ii) => {
      const at = `${where}.items[${ii}]`;
      onlyKeys(item, ['id', 'label', 'icon', 'hidden'], at);
      if (typeof item.id !== 'string' || !ITEM_ID.test(item.id)) fail(`${at}.id is invalid`);
      if (itemIds.has(item.id)) fail(`${at}.id is duplicated`);
      itemIds.add(item.id);
      if (itemIds.size > MAX_ITEMS) fail('nav has too many items');
      const entry = { id: item.id };
      const text = label(item.label, `${at}.label`, { required: false });
      if (text) entry.label = text;
      if (item.icon !== undefined) {
        if (typeof item.icon !== 'string' || !icons.has(item.icon)) fail(`${at}.icon is not a known icon`);
        entry.icon = item.icon;
      }
      if (item.hidden !== undefined) {
        if (typeof item.hidden !== 'boolean') fail(`${at}.hidden must be true or false`);
        if (item.hidden) entry.hidden = true;
      }
      out.items.push(entry);
    });
    return out;
  });
  return { groups };
}

function validatePages(pages) {
  if (pages === undefined || pages === null) return {};
  if (!isPlainObject(pages)) fail('pages must be an object');
  const ids = Object.keys(pages);
  if (ids.length > MAX_PAGES) fail('pages has too many entries');
  const out = {};
  for (const id of ids) {
    if (!PAGE_ID.test(id)) fail('pages has an invalid page id');
    const where = `pages.${id}`;
    const page = pages[id];
    onlyKeys(page, ['order', 'hidden', 'wide'], where);
    const entry = {
      order: keyList(page.order, `${where}.order`),
      hidden: keyList(page.hidden, `${where}.hidden`),
      wide: keyList(page.wide, `${where}.wide`),
    };
    if (entry.order.length || entry.hidden.length || entry.wide.length) out[id] = entry;
  }
  return out;
}

function validateLayout(input) {
  let size;
  try {
    size = Buffer.byteLength(JSON.stringify(input) || '', 'utf8');
  } catch (_) {
    fail('layout is not valid JSON');
  }
  if (size > MAX_BYTES) throw new LayoutError('layout is larger than 64 KB', 413);
  onlyKeys(input, ['v', 'nav', 'pages'], 'layout');
  if (input.v !== 1) fail('layout.v must be 1');
  return { v: 1, nav: validateNav(input.nav), pages: validatePages(input.pages) };
}

module.exports = { validateLayout, knownIcons, LayoutError, MAX_BYTES };
