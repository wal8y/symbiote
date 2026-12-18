(function () {
  'use strict';

  const STORE_KEY = 'symbiote.layout.v1';
  const API = '/api/prefs/layout';
  const MAX_LABEL = 40;
  const MAX_GROUPS = 30;
  const PANEL_KEY = /^[A-Za-z0-9][A-Za-z0-9:_~.-]{0,79}$/;
  const GROUP_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
  const ITEM_ID = /^nav-[a-z0-9][a-z0-9-]{0,39}$/;
  const PAGE_ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
  const SKIP_TAGS = new Set(['SCRIPT', 'STYLE', 'TEMPLATE', 'LINK', 'META', 'NOSCRIPT']);
  const FALLBACK_ICONS = ['comment-dots', 'gauge-high', 'globe-americas', 'bell', 'file-medical', 'crosshairs', 'microscope', 'sitemap', 'fingerprint', 'shield-virus', 'database', 'terminal', 'route', 'robot', 'brain', 'sliders', 'plug', 'clipboard-list', 'users-cog'];

  const SVG = (body) => `<svg class="lk-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${body}</svg>`;
  const UI = {
    grip: SVG('<circle cx="9" cy="6" r="1"/><circle cx="15" cy="6" r="1"/><circle cx="9" cy="12" r="1"/><circle cx="15" cy="12" r="1"/><circle cx="9" cy="18" r="1"/><circle cx="15" cy="18" r="1"/>'),
    up: SVG('<path d="M6 15l6-6 6 6"/>'),
    down: SVG('<path d="M6 9l6 6 6-6"/>'),
    left: SVG('<path d="M15 6l-6 6 6 6"/>'),
    right: SVG('<path d="M9 6l6 6-6 6"/>'),
    eye: SVG('<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>'),
    eyeOff: SVG('<path d="M3 3l18 18"/><path d="M10.6 5.6A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a16 16 0 0 1-3 3.7M6.3 6.9C3.9 8.6 2.5 12 2.5 12S6 18.5 12 18.5c1.6 0 3-.4 4.2-1"/><path d="M9.9 10a2.8 2.8 0 0 0 4 4"/>'),
    edit: SVG('<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>'),
    trash: SVG('<path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13"/>'),
    wide: SVG('<path d="M3 12h18M7 8l-4 4 4 4M17 8l4 4-4 4"/>'),
    narrow: SVG('<path d="M3 12h7M14 12h7M7 8l4 4-4 4M17 8l-4 4 4 4"/>'),
    plus: SVG('<path d="M12 5v14M5 12h14"/>'),
    layout: SVG('<rect x="3.5" y="3.5" width="17" height="17"/><path d="M3.5 9.5h17M10 9.5v11"/>'),
    reset: SVG('<path d="M4 12a8 8 0 1 0 2.4-5.7L4 8.5"/><path d="M4 4v4.5h4.5"/>'),
  };

  let layout = blank();
  let meta = { owner: null, updatedAt: null };
  let customizing = false;
  let snapshot = null;
  let syncTimer = null;
  let popover = null;
  let dragItem = null;
  let navTarget = null;
  let panelDrag = null;
  let layer = null;
  let frames = new Map();
  let framePage = null;
  let lastScan = 0;
  let rafId = 0;
  let bar = null;
  let navTools = null;
  const usedKeys = new WeakMap();

  function blank() { return { v: 1, nav: null, pages: {} }; }
  function clone(value) { return JSON.parse(JSON.stringify(value)); }

  function slug(text) {
    return String(text || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
  }

  function cleanLabel(value) {
    if (typeof value !== 'string') return '';
    const text = value.replace(/[\x00-\x1f\x7f-\x9f]/g, ' ').trim().replace(/\s+/g, ' ');
    return Array.from(text).slice(0, MAX_LABEL).join('');
  }

  function iconKnown(name) {
    return typeof name === 'string' && !!(window.VenomIcons && window.VenomIcons.has && window.VenomIcons.has(name));
  }

  function iconNames() {
    const list = window.VenomIcons && typeof window.VenomIcons.names === 'function' ? window.VenomIcons.names() : FALLBACK_ICONS;
    return list.filter(iconKnown);
  }

  function iconSvg(name) {
    if (window.VenomIcons && iconKnown(name)) return window.VenomIcons.html(name);
    return '';
  }

  function keyList(value) {
    if (!Array.isArray(value)) return [];
    const out = [];
    value.forEach((key) => {
      if (typeof key === 'string' && PANEL_KEY.test(key) && !out.includes(key) && out.length < 120) out.push(key);
    });
    return out;
  }

  function sanitize(raw) {
    const out = blank();
    if (!raw || typeof raw !== 'object' || raw.v !== 1) return out;
    if (raw.nav && Array.isArray(raw.nav.groups)) {
      const seenGroups = new Set();
      const seenItems = new Set();
      const groups = [];
      raw.nav.groups.slice(0, MAX_GROUPS).forEach((group) => {
        if (!group || typeof group.id !== 'string' || !GROUP_ID.test(group.id) || seenGroups.has(group.id)) return;
        const label = cleanLabel(group.label);
        if (!label) return;
        seenGroups.add(group.id);
        const items = [];
        (Array.isArray(group.items) ? group.items : []).forEach((item) => {
          if (!item || typeof item.id !== 'string' || !ITEM_ID.test(item.id) || seenItems.has(item.id)) return;
          seenItems.add(item.id);
          const entry = { id: item.id };
          const text = cleanLabel(item.label);
          if (text) entry.label = text;
          if (iconKnown(item.icon)) entry.icon = item.icon;
          if (item.hidden === true) entry.hidden = true;
          items.push(entry);
        });
        groups.push({ id: group.id, label, items });
      });
      out.nav = { groups };
    }
    if (raw.pages && typeof raw.pages === 'object' && !Array.isArray(raw.pages)) {
      Object.keys(raw.pages).slice(0, 80).forEach((id) => {
        const page = raw.pages[id];
        if (!PAGE_ID.test(id) || !page || typeof page !== 'object') return;
        const entry = { order: keyList(page.order), hidden: keyList(page.hidden), wide: keyList(page.wide) };
        if (entry.order.length || entry.hidden.length || entry.wide.length) out.pages[id] = entry;
      });
    }
    return out;
  }

  function readCache() {
    try {
      const raw = JSON.parse(localStorage.getItem(STORE_KEY) || 'null');
      if (!raw || typeof raw !== 'object') return;
      layout = sanitize(raw.layout);
      meta = { owner: typeof raw.owner === 'string' ? raw.owner : null, updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null };
    } catch (_) {
      layout = blank();
    }
  }

  function writeCache() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({ owner: meta.owner, updatedAt: meta.updatedAt, layout }));
    } catch (_) {
    }
  }

  function isBlank(value) {
    return !value.nav && Object.keys(value.pages).length === 0;
  }

  function pushSoon() {
    clearTimeout(syncTimer);
    syncTimer = setTimeout(push, 500);
  }

  async function push() {
    const body = JSON.stringify({ layout: isBlank(layout) ? null : layout });
    try {
      const res = await fetch(API, { method: 'PUT', credentials: 'include', headers: { 'Content-Type': 'application/json' }, body });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (window.GT && res.status !== 401) window.GT.toast(`Layout not saved to your account: ${data.error || res.status}`, 'warn');
        return;
      }
      if (data && data.data && typeof data.data.owner === 'string') {
        meta.owner = data.data.owner;
        writeCache();
      }
    } catch (_) {
    }
  }

  async function pull() {
    let data;
    try {
      const res = await fetch(API, { credentials: 'include', headers: { Accept: 'application/json' } });
      if (!res.ok) return;
      data = (await res.json()).data;
    } catch (_) {
      return;
    }
    if (!data || typeof data.owner !== 'string' || !data.owner) return;
    if (customizing) return;
    const remote = data.layout ? sanitize(data.layout) : null;
    const remoteAt = typeof data.updatedAt === 'string' ? data.updatedAt : null;
    if (meta.owner && meta.owner !== data.owner) {
      layout = remote || blank();
      meta = { owner: data.owner, updatedAt: remoteAt };
      writeCache();
      applyAll();
      return;
    }
    meta.owner = data.owner;
    if (remote && (!meta.updatedAt || (remoteAt && remoteAt >= meta.updatedAt))) {
      layout = remote;
      meta.updatedAt = remoteAt;
      writeCache();
      applyAll();
      return;
    }
    writeCache();
    if (!remote && !isBlank(layout)) push();
    else if (remote && meta.updatedAt && remoteAt && remoteAt < meta.updatedAt) push();
  }

  function commit() {
    normalizeAll();
    meta.updatedAt = new Date().toISOString();
    writeCache();
    pushSoon();
  }

  function shellGroups() {
    return (window.VenomShell && Array.isArray(window.VenomShell.nav)) ? window.VenomShell.nav : [];
  }

  function defaults() {
    const groups = [];
    const items = new Map();
    shellGroups().forEach((group) => {
      let id = slug(group.label) || 'group';
      while (groups.some((g) => g.id === id)) id = `${id.slice(0, 36)}-x`;
      groups.push({ id, label: group.label, items: group.items.map((item) => item.id) });
      group.items.forEach((item) => {
        if (ITEM_ID.test(item.id)) items.set(item.id, { ...item, group: id });
      });
    });
    return { groups, items };
  }

  function resolveNav() {
    const d = defaults();
    if (!layout.nav) {
      return d.groups.map((g) => ({ id: g.id, label: g.label, custom: false, items: g.items.filter((id) => d.items.has(id)).map((id) => ({ id })) }));
    }
    const defaultIds = new Set(d.groups.map((g) => g.id));
    const placed = new Set();
    const out = layout.nav.groups.map((g) => ({
      id: g.id,
      label: g.label,
      custom: !defaultIds.has(g.id),
      items: g.items.filter((item) => {
        if (!d.items.has(item.id) || placed.has(item.id)) return false;
        placed.add(item.id);
        return true;
      }).map((item) => ({ ...item })),
    }));
    d.items.forEach((info, id) => {
      if (placed.has(id)) return;
      let group = out.find((g) => g.id === info.group);
      if (!group) {
        const def = d.groups.find((g) => g.id === info.group);
        group = { id: info.group, label: def ? def.label : 'Menu', custom: false, items: [] };
        out.push(group);
      }
      group.items.push({ id });
    });
    return out;
  }

  function navModel() {
    layout.nav = { groups: resolveNav().map((g) => ({ id: g.id, label: g.label, items: g.items })) };
    return layout.nav;
  }

  function findItem(id) {
    const groups = layout.nav ? layout.nav.groups : [];
    for (const group of groups) {
      const item = group.items.find((entry) => entry.id === id);
      if (item) return { group, item };
    }
    return null;
  }

  function navIsDefault() {
    if (!layout.nav) return true;
    const resolved = resolveNav();
    const d = defaults();
    if (resolved.length !== d.groups.length) return false;
    return resolved.every((g, i) => {
      const def = d.groups[i];
      if (g.id !== def.id || g.label !== def.label) return false;
      const ids = def.items.filter((id) => d.items.has(id));
      if (g.items.length !== ids.length) return false;
      return g.items.every((item, j) => item.id === ids[j] && !item.label && !item.icon && !item.hidden);
    });
  }

  function navRoot() { return document.getElementById('sidebarNav'); }

  function tagSections(root) {
    const untagged = [...root.querySelectorAll(':scope > nav.nav-section')].filter((sec) => !sec.dataset.lkGroup);
    if (!untagged.length) return;
    const d = defaults();
    untagged.forEach((sec, i) => {
      const label = sec.querySelector(':scope > .nav-label');
      const bySlug = label ? d.groups.find((g) => g.id === slug(label.textContent)) : null;
      const group = bySlug || d.groups[i];
      sec.dataset.lkGroup = group ? group.id : `x-${i}`;
    });
  }

  function makeBtn(act, icon, title, extra) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `lk-btn lk-ui${extra ? ` ${extra}` : ''}`;
    btn.dataset.act = act;
    btn.title = title;
    btn.setAttribute('aria-label', title);
    btn.innerHTML = icon;
    return btn;
  }

  function setGroupLabel(sec, group) {
    let label = sec.querySelector(':scope > .nav-label');
    if (!label) {
      label = document.createElement('div');
      label.className = 'nav-label';
      sec.prepend(label);
    }
    if (!customizing) {
      if (label.textContent !== group.label || label.children.length) label.textContent = group.label;
      return;
    }
    const text = document.createElement('span');
    text.className = 'lk-glabel';
    text.textContent = group.label;
    const ctl = document.createElement('span');
    ctl.className = 'lk-gctl lk-ui';
    ctl.append(makeBtn('group-rename', UI.edit, `Rename group ${group.label}`));
    if (group.custom) ctl.append(makeBtn('group-delete', UI.trash, `Delete group ${group.label}`));
    label.replaceChildren(text, ctl);
  }

  function decorate(link, item, def) {
    const label = item.label || def.label;
    const text = link.querySelector(':scope > span:not([class])');
    if (text && text.textContent !== label) text.textContent = label;
    const iconName = iconKnown(item.icon) ? item.icon : def.icon;
    const current = link.querySelector(':scope > svg.v-icon, :scope > i');
    if (current && current.getAttribute('data-icon') !== iconName && iconKnown(iconName)) {
      const holder = document.createElement('span');
      holder.innerHTML = iconSvg(iconName);
      if (holder.firstChild) current.replaceWith(holder.firstChild);
    }
    link.classList.toggle('lk-nav-hidden', !!item.hidden && !customizing);
    link.classList.toggle('lk-nav-off', !!item.hidden && customizing);
    const grip = link.querySelector(':scope > .lk-grip');
    const ctl = link.querySelector(':scope > .lk-ictl');
    if (!customizing) {
      if (grip) grip.remove();
      if (ctl) ctl.remove();
      link.removeAttribute('draggable');
      return;
    }
    link.draggable = true;
    if (!grip) {
      const g = document.createElement('span');
      g.className = 'lk-grip lk-ui';
      g.innerHTML = UI.grip;
      link.prepend(g);
    }
    const name = label;
    const box = ctl || document.createElement('span');
    box.className = 'lk-ictl lk-ui';
    box.replaceChildren(
      makeBtn('item-up', UI.up, `Move ${name} up`),
      makeBtn('item-down', UI.down, `Move ${name} down`),
      makeBtn('item-hide', item.hidden ? UI.eyeOff : UI.eye, item.hidden ? `Show ${name}` : `Hide ${name}`, item.hidden ? '' : 'is-on'),
      makeBtn('item-edit', UI.edit, `Rename or change icon of ${name}`),
    );
    if (!ctl) link.append(box);
  }

  function applyNav() {
    const root = navRoot();
    if (!root) return;
    tagSections(root);
    const d = defaults();
    const links = new Map();
    root.querySelectorAll('a.nav-item').forEach((a) => links.set(a.id, a));
    const sections = new Map();
    root.querySelectorAll(':scope > nav.nav-section').forEach((sec) => sections.set(sec.dataset.lkGroup, sec));
    const resolved = resolveNav();
    resolved.forEach((group) => {
      let sec = sections.get(group.id);
      if (!sec) {
        sec = document.createElement('nav');
        sec.className = 'nav-section';
        sec.dataset.lkGroup = group.id;
      }
      sections.delete(group.id);
      setGroupLabel(sec, group);
      let shown = 0;
      group.items.forEach((item) => {
        const link = links.get(item.id);
        const def = d.items.get(item.id);
        if (!link || !def) return;
        decorate(link, item, def);
        sec.appendChild(link);
        links.delete(item.id);
        if (!item.hidden) shown += 1;
      });
      sec.dataset.lkCount = String(shown);
      sec.classList.toggle('lk-empty', !customizing && shown === 0);
      sec.setAttribute('aria-label', group.label);
      root.appendChild(sec);
    });
    sections.forEach((sec) => {
      if (sec.querySelector('a.nav-item')) root.appendChild(sec);
      else sec.remove();
    });
    syncTitle();
  }

  function watchNav() {
    const root = navRoot();
    if (!root) return;
    new MutationObserver(() => {
      if ([...root.querySelectorAll(':scope > nav.nav-section')].some((sec) => !sec.dataset.lkGroup)) applyNav();
    }).observe(root, { childList: true });
  }

  function activeSection() {
    const page = document.querySelector('section.page.active[id^="page-"]');
    return page ? page.id.slice(5) : '';
  }

  function syncTitle() {
    const title = document.getElementById('topbarTitle');
    const section = activeSection();
    if (!title || !section || !layout.nav) return;
    const d = defaults();
    for (const [id, info] of d.items) {
      if (info.section !== section) continue;
      const found = findItem(id);
      if (found && found.item.label && title.textContent !== found.item.label) title.textContent = found.item.label;
      return;
    }
  }

  function moveItemTo(id, target) {
    const nav = navModel();
    let moving = null;
    nav.groups.forEach((group) => {
      const index = group.items.findIndex((item) => item.id === id);
      if (index >= 0) moving = group.items.splice(index, 1)[0];
    });
    if (!moving) return;
    const group = nav.groups.find((g) => g.id === target.group) || nav.groups[0];
    let index = group.items.length;
    if (target.ref) {
      const at = group.items.findIndex((item) => item.id === target.ref);
      if (at >= 0) index = target.before ? at : at + 1;
    }
    group.items.splice(index, 0, moving);
    applyNav();
  }

  function moveItemBy(id, delta) {
    const nav = navModel();
    const gi = nav.groups.findIndex((g) => g.items.some((item) => item.id === id));
    if (gi < 0) return;
    const items = nav.groups[gi].items;
    const ii = items.findIndex((item) => item.id === id);
    if (delta < 0) {
      if (ii > 0) [items[ii - 1], items[ii]] = [items[ii], items[ii - 1]];
      else if (gi > 0) nav.groups[gi - 1].items.push(items.splice(ii, 1)[0]);
    } else if (ii < items.length - 1) {
      [items[ii + 1], items[ii]] = [items[ii], items[ii + 1]];
    } else if (gi < nav.groups.length - 1) {
      nav.groups[gi + 1].items.unshift(items.splice(ii, 1)[0]);
    }
    applyNav();
  }

  function toggleItem(id) {
    navModel();
    const found = findItem(id);
    if (!found) return;
    if (found.item.hidden) delete found.item.hidden;
    else found.item.hidden = true;
    applyNav();
  }

  function newGroupId(nav) {
    let id;
    do id = `c-${Math.random().toString(36).slice(2, 8)}`; while (nav.groups.some((g) => g.id === id) || !GROUP_ID.test(id));
    return id;
  }

  function addGroup() {
    const nav = navModel();
    if (nav.groups.length >= MAX_GROUPS) {
      if (window.GT) window.GT.toast(`At most ${MAX_GROUPS} groups`, 'warn');
      return;
    }
    const id = newGroupId(nav);
    nav.groups.push({ id, label: 'New group', items: [] });
    applyNav();
    const sec = navRoot().querySelector(`nav.nav-section[data-lk-group="${id}"]`);
    if (sec) {
      sec.scrollIntoView({ block: 'nearest' });
      openGroupEditor(id, sec.querySelector('[data-act="group-rename"]') || sec);
    }
  }

  function deleteGroup(id) {
    const nav = navModel();
    const d = defaults();
    if (d.groups.some((g) => g.id === id)) return;
    nav.groups = nav.groups.filter((g) => g.id !== id);
    applyNav();
  }

  function focusAfter(selector) {
    requestAnimationFrame(() => {
      const el = document.querySelector(selector);
      if (el) el.focus();
    });
  }

  function onNavClick(e) {
    if (!customizing) return;
    const btn = e.target.closest('.lk-ui');
    if (!btn) {
      if (e.target.closest('.nav-label')) e.preventDefault();
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    const act = btn.dataset.act;
    if (!act) return;
    const link = btn.closest('a.nav-item');
    const sec = btn.closest('nav.nav-section');
    if (act === 'item-up' || act === 'item-down') {
      moveItemBy(link.id, act === 'item-up' ? -1 : 1);
      focusAfter(`#${CSS.escape(link.id)} [data-act="${act}"]`);
    } else if (act === 'item-hide') {
      toggleItem(link.id);
      focusAfter(`#${CSS.escape(link.id)} [data-act="item-hide"]`);
    } else if (act === 'item-edit') {
      openItemEditor(link.id, btn);
    } else if (act === 'group-rename') {
      openGroupEditor(sec.dataset.lkGroup, btn);
    } else if (act === 'group-delete') {
      deleteGroup(sec.dataset.lkGroup);
    }
  }

  function clearNavDrop() {
    const root = navRoot();
    if (!root) return;
    root.querySelectorAll('.lk-drop-before, .lk-drop-after, .lk-drop-into').forEach((el) => el.classList.remove('lk-drop-before', 'lk-drop-after', 'lk-drop-into'));
  }

  function onNavDragStart(e) {
    if (!customizing) return;
    const link = e.target.closest && e.target.closest('a.nav-item');
    if (!link) return;
    dragItem = link.id;
    link.classList.add('lk-dragging');
    e.dataTransfer.effectAllowed = 'move';
    try { e.dataTransfer.setData('text/plain', link.id); } catch (_) { }
  }

  function onNavDragOver(e) {
    if (!customizing || !dragItem) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    clearNavDrop();
    const over = e.target.closest('a.nav-item');
    const sec = e.target.closest('nav.nav-section');
    if (over && over.id !== dragItem) {
      const rect = over.getBoundingClientRect();
      const before = e.clientY < rect.top + rect.height / 2;
      over.classList.add(before ? 'lk-drop-before' : 'lk-drop-after');
      navTarget = { group: over.closest('nav.nav-section').dataset.lkGroup, ref: over.id, before };
    } else if (sec && !over) {
      sec.classList.add('lk-drop-into');
      const first = e.target.closest('.nav-label');
      const firstItem = sec.querySelector('a.nav-item');
      navTarget = first && firstItem ? { group: sec.dataset.lkGroup, ref: firstItem.id, before: true } : { group: sec.dataset.lkGroup, ref: null };
    } else if (!over) {
      navTarget = null;
    }
  }

  function onNavDrop(e) {
    if (!customizing || !dragItem) return;
    e.preventDefault();
    const id = dragItem;
    const target = navTarget;
    endNavDrag();
    if (target) moveItemTo(id, target);
  }

  function endNavDrag() {
    clearNavDrop();
    const root = navRoot();
    if (root) root.querySelectorAll('.lk-dragging').forEach((el) => el.classList.remove('lk-dragging'));
    dragItem = null;
    navTarget = null;
  }

  function closePopover() {
    if (!popover) return;
    const back = popover.returnFocus;
    popover.el.remove();
    document.removeEventListener('mousedown', popover.outside, true);
    popover = null;
    if (back && document.contains(back)) back.focus();
  }

  function openPopover(anchor, title, build) {
    closePopover();
    const el = document.createElement('div');
    el.className = 'lk-pop lk-ui';
    el.setAttribute('role', 'dialog');
    el.setAttribute('aria-label', title);
    const h = document.createElement('h5');
    h.textContent = title;
    el.append(h);
    build(el);
    document.body.append(el);
    const r = anchor && anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : { left: 20, right: 20, top: 20, bottom: 20 };
    const w = el.offsetWidth;
    const hgt = el.offsetHeight;
    let left = r.right + 8;
    if (left + w > window.innerWidth - 12) left = Math.max(12, r.left - w - 8);
    let top = Math.min(r.top, window.innerHeight - hgt - 12);
    el.style.left = `${Math.max(12, left)}px`;
    el.style.top = `${Math.max(12, top)}px`;
    const outside = (ev) => {
      if (!el.contains(ev.target) && !(anchor && anchor.contains && anchor.contains(ev.target))) closePopover();
    };
    document.addEventListener('mousedown', outside, true);
    el.addEventListener('keydown', (ev) => {
      if (ev.key === 'Escape') { ev.stopPropagation(); closePopover(); }
    });
    popover = { el, outside, returnFocus: anchor && anchor.focus ? anchor : null };
    const first = el.querySelector('input, select, button');
    if (first) first.focus();
    return el;
  }

  function textField(labelText, value, placeholder) {
    const wrap = document.createElement('label');
    wrap.className = 'lk-field';
    const span = document.createElement('span');
    span.textContent = labelText;
    const input = document.createElement('input');
    input.type = 'text';
    input.maxLength = MAX_LABEL;
    input.value = value;
    input.placeholder = placeholder || '';
    input.autocomplete = 'off';
    input.spellcheck = false;
    wrap.append(span, input);
    return { wrap, input };
  }

  function actionRow(buttons) {
    const row = document.createElement('div');
    row.className = 'lk-actions';
    buttons.forEach(([text, cls, fn]) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = cls;
      b.textContent = text;
      b.addEventListener('click', fn);
      row.append(b);
    });
    return row;
  }

  function openItemEditor(id, anchor) {
    navModel();
    const found = findItem(id);
    const def = defaults().items.get(id);
    if (!found || !def) return;
    let chosen = found.item.icon || def.icon;
    openPopover(anchor, 'Edit menu item', (el) => {
      const name = textField('Label', found.item.label || def.label, def.label);
      const groupWrap = document.createElement('label');
      groupWrap.className = 'lk-field';
      const gl = document.createElement('span');
      gl.textContent = 'Group';
      const select = document.createElement('select');
      layout.nav.groups.forEach((g) => {
        const opt = document.createElement('option');
        opt.value = g.id;
        opt.textContent = g.label;
        if (g.id === found.group.id) opt.selected = true;
        select.append(opt);
      });
      groupWrap.append(gl, select);
      const il = document.createElement('span');
      il.className = 'lk-field';
      il.textContent = 'Icon';
      const grid = document.createElement('div');
      grid.className = 'lk-icons';
      grid.setAttribute('role', 'listbox');
      grid.setAttribute('aria-label', 'Icon');
      iconNames().forEach((icon) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.title = icon;
        b.setAttribute('aria-label', icon);
        b.setAttribute('role', 'option');
        b.dataset.icon = icon;
        b.innerHTML = iconSvg(icon);
        const on = icon === chosen;
        b.classList.toggle('is-on', on);
        b.setAttribute('aria-selected', String(on));
        b.addEventListener('click', () => {
          chosen = icon;
          grid.querySelectorAll('button').forEach((x) => {
            const sel = x.dataset.icon === icon;
            x.classList.toggle('is-on', sel);
            x.setAttribute('aria-selected', String(sel));
          });
        });
        grid.append(b);
      });
      const save = () => {
        const text = cleanLabel(name.input.value);
        const current = findItem(id);
        if (!current) return closePopover();
        if (text && text !== def.label) current.item.label = text;
        else delete current.item.label;
        if (iconKnown(chosen) && chosen !== def.icon) current.item.icon = chosen;
        else delete current.item.icon;
        const from = current.group.id;
        closePopover();
        if (select.value !== from) moveItemTo(id, { group: select.value, ref: null });
        else applyNav();
      };
      name.input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); save(); } });
      el.append(name.wrap, groupWrap, il, grid, actionRow([
        ['Default', 'btn-sm lk-left', () => { name.input.value = def.label; chosen = def.icon; grid.querySelectorAll('button').forEach((x) => { x.classList.toggle('is-on', x.dataset.icon === def.icon); x.setAttribute('aria-selected', String(x.dataset.icon === def.icon)); }); }],
        ['Cancel', 'btn-sm', closePopover],
        ['Save', 'btn-primary', save],
      ]));
    });
  }

  function openGroupEditor(groupId, anchor) {
    const nav = navModel();
    const group = nav.groups.find((g) => g.id === groupId);
    if (!group) return;
    openPopover(anchor, 'Rename group', (el) => {
      const name = textField('Group name', group.label, '');
      const err = document.createElement('p');
      err.className = 'lk-err';
      err.hidden = true;
      const save = () => {
        const text = cleanLabel(name.input.value);
        if (!text) {
          err.textContent = 'Enter a name';
          err.hidden = false;
          name.input.focus();
          return;
        }
        const current = navModel().groups.find((g) => g.id === groupId);
        if (current) current.label = text;
        closePopover();
        applyNav();
      };
      name.input.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); save(); } });
      el.append(name.wrap, err, actionRow([['Cancel', 'btn-sm', closePopover], ['Save', 'btn-primary', save]]));
      requestAnimationFrame(() => name.input.select());
    });
  }

  function pageId(pageEl) { return pageEl.id.slice(5); }

  function isWrapper(el) {
    if (el.dataset.lkRole) return el.dataset.lkRole === 'wrap';
    let role = 'panel';
    if (!el.classList.contains('card')) {
      const kids = [...el.children].filter((c) => !SKIP_TAGS.has(c.tagName));
      if (kids.length >= 2 && kids.some((c) => c.classList.contains('card'))) role = 'wrap';
    }
    el.dataset.lkRole = role;
    return role === 'wrap';
  }

  function childElements(parent) {
    return [...parent.children].filter((c) => !SKIP_TAGS.has(c.tagName) && !c.classList.contains('lk-ui'));
  }

  function collect(container, depth, out) {
    const kids = childElements(container);
    kids.forEach((child, i) => {
      if (child.dataset.lkIdx === undefined) child.dataset.lkIdx = String(i);
      if (depth < 2 && isWrapper(child)) {
        collect(child, depth + 1, out);
        return;
      }
      if (!child.dataset.lkRole) child.dataset.lkRole = 'panel';
      out.push(child);
    });
  }

  function pathOf(el, pageEl) {
    const parts = [];
    let node = el;
    while (node && node !== pageEl) {
      parts.unshift(node.dataset.lkIdx || '0');
      node = node.parentElement;
    }
    return parts.join('.');
  }

  function headingOf(el) {
    const h = el.querySelector('h1, h2, h3, h4, h5, h6, .theme-panel-title');
    return h ? cleanLabel(h.textContent) : '';
  }

  function visibleText(el) {
    const parts = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT, {
      acceptNode: (node) => (node.parentElement && node.parentElement.closest('select, option, script, style, svg, textarea') ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
    });
    let total = 0;
    while (walker.nextNode() && total < 80) {
      const text = walker.currentNode.nodeValue.trim();
      if (text) { parts.push(text); total += text.length; }
    }
    return cleanLabel(parts.join(' '));
  }

  function nameOf(el) {
    const aria = cleanLabel(el.getAttribute('aria-label') || '');
    if (aria) return aria;
    if (el.id) return cleanLabel(el.id.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[-_]+/g, ' ').toLowerCase());
    const words = visibleText(el).split(' ').filter((w) => /[A-Za-z0-9]/.test(w)).slice(0, 4).join(' ');
    return words.length > 28 ? `${words.slice(0, 28)}…` : words;
  }

  function scan(pageEl) {
    const panels = [];
    collect(pageEl, 0, panels);
    let used = usedKeys.get(pageEl);
    if (!used) {
      used = new Set();
      usedKeys.set(pageEl, used);
    }
    panels.forEach((el) => {
      if (el.dataset.lkKey) return;
      let key = '';
      if (el.id && PANEL_KEY.test(el.id)) key = el.id;
      const heading = headingOf(el);
      if (!key && slug(heading)) key = `h:${slug(heading)}`;
      if (!key) key = `p:${pathOf(el, pageEl)}`;
      let unique = key;
      let n = 2;
      while (used.has(unique)) unique = `${key.slice(0, 74)}~${n++}`;
      used.add(unique);
      el.dataset.lkKey = unique;
      el.dataset.lkName = heading || nameOf(el) || `Panel ${pathOf(el, pageEl)}`;
    });
    return panels;
  }

  function cfgFor(section) {
    const cfg = layout.pages[section];
    return cfg || { order: [], hidden: [], wide: [] };
  }

  function byParent(panels) {
    const map = new Map();
    panels.forEach((p) => {
      const parent = p.parentElement;
      if (!map.has(parent)) map.set(parent, []);
      map.get(parent).push(p);
    });
    return map;
  }

  function sortPanels(list, cfg) {
    const rank = new Map(cfg.order.map((k, i) => [k, i]));
    const score = (el) => (rank.has(el.dataset.lkKey) ? rank.get(el.dataset.lkKey) : 1e6 + Number(el.dataset.lkIdx || 0));
    return list.slice().sort((a, b) => score(a) - score(b));
  }

  function displayOf(el) {
    try { return getComputedStyle(el).display; } catch (_) { return 'block'; }
  }

  function isGrid(el) {
    const d = displayOf(el);
    return d === 'grid' || d === 'inline-grid';
  }

  function cssMode(parent, pageEl) {
    if (parent === pageEl) return false;
    const d = displayOf(parent);
    return d === 'grid' || d === 'inline-grid' || d === 'flex' || d === 'inline-flex';
  }

  function arrange(parent, panels, cfg, pageEl) {
    const sorted = sortPanels(panels, cfg);
    const set = new Set(panels);
    const kids = childElements(parent);
    const natural = kids.slice().sort((a, b) => Number(a.dataset.lkIdx || 0) - Number(b.dataset.lkIdx || 0));
    let j = 0;
    const sequence = natural.map((k) => (set.has(k) ? sorted[j++] : k));
    const ranked = panels.some((p) => cfg.order.includes(p.dataset.lkKey));
    if (cssMode(parent, pageEl)) {
      kids.forEach((k) => {
        if (k.dataset.lkOrd) {
          k.style.order = '';
          delete k.dataset.lkOrd;
        }
      });
      if (!ranked) return;
      sequence.forEach((k, i) => {
        k.style.order = String(i);
        k.dataset.lkOrd = '1';
      });
      return;
    }
    const same = kids.length === sequence.length && kids.every((k, i) => k === sequence[i]);
    if (same) return;
    const anchor = kids[kids.length - 1].nextSibling;
    sequence.forEach((k) => parent.insertBefore(k, anchor));
  }

  function applyPage(pageEl) {
    if (!pageEl) return [];
    const section = pageId(pageEl);
    const cfg = cfgFor(section);
    const panels = scan(pageEl);
    byParent(panels).forEach((list, parent) => arrange(parent, list, cfg, pageEl));
    panels.forEach((p) => {
      const key = p.dataset.lkKey;
      p.classList.toggle('lk-hide', cfg.hidden.includes(key));
      p.classList.toggle('lk-wide', cfg.wide.includes(key) && isGrid(p.parentElement));
    });
    return panels;
  }

  function pages() {
    return [...document.querySelectorAll('section.page[id^="page-"]')].filter((p) => PAGE_ID.test(pageId(p)));
  }

  function applyPages() {
    pages().forEach(applyPage);
  }

  function applyAll() {
    applyNav();
    applyPages();
    if (customizing) rebuildFrames(true);
  }

  function pageCfg(section) {
    if (!layout.pages[section]) layout.pages[section] = { order: [], hidden: [], wide: [] };
    return layout.pages[section];
  }

  function normalizePage(section) {
    const cfg = layout.pages[section];
    if (!cfg) return;
    const pageEl = document.getElementById(`page-${section}`);
    if (pageEl && cfg.order.length) {
      const panels = scan(pageEl);
      const natural = [...byParent(panels).values()].every((list) => {
        const sorted = sortPanels(list, cfg);
        const nat = list.slice().sort((a, b) => Number(a.dataset.lkIdx || 0) - Number(b.dataset.lkIdx || 0));
        return sorted.every((el, i) => el === nat[i]);
      });
      if (natural) cfg.order = [];
    }
    if (!cfg.order.length && !cfg.hidden.length && !cfg.wide.length) delete layout.pages[section];
  }

  function normalizeAll() {
    Object.keys(layout.pages).forEach(normalizePage);
    if (navIsDefault()) layout.nav = null;
    else navModel();
  }

  function setOrder(pageEl, parent, list) {
    const section = pageId(pageEl);
    const cfg = pageCfg(section);
    const panels = scan(pageEl);
    const groups = byParent(panels);
    const order = [];
    groups.forEach((items, par) => {
      const seq = par === parent ? list : sortPanels(items, cfg);
      seq.forEach((el) => order.push(el.dataset.lkKey));
    });
    cfg.order = order;
    applyPage(pageEl);
  }

  function siblingsOf(el) {
    const pageEl = el.closest('section.page');
    const panels = scan(pageEl).filter((p) => p.parentElement === el.parentElement);
    return { pageEl, list: sortPanels(panels, cfgFor(pageId(pageEl))) };
  }

  function movePanelBy(el, delta) {
    const { pageEl, list } = siblingsOf(el);
    const visible = list.filter((p) => !p.classList.contains('lk-hide'));
    const vi = visible.indexOf(el);
    const target = visible[vi + delta];
    if (!target) return;
    const next = list.filter((p) => p !== el);
    const ti = next.indexOf(target);
    next.splice(delta < 0 ? ti : ti + 1, 0, el);
    setOrder(pageEl, el.parentElement, next);
  }

  function movePanelTo(el, target, after) {
    if (!target || target === el || target.parentElement !== el.parentElement) return;
    const { pageEl, list } = siblingsOf(el);
    const next = list.filter((p) => p !== el);
    const ti = next.indexOf(target);
    next.splice(after ? ti + 1 : ti, 0, el);
    setOrder(pageEl, el.parentElement, next);
  }

  function toggleList(section, field, key, on) {
    const cfg = pageCfg(section);
    const has = cfg[field].includes(key);
    if (on && !has) cfg[field].push(key);
    if (!on && has) cfg[field] = cfg[field].filter((k) => k !== key);
  }

  function hidePanel(el, hide) {
    const pageEl = el.closest('section.page');
    toggleList(pageId(pageEl), 'hidden', el.dataset.lkKey, hide);
    applyPage(pageEl);
    updateBar();
  }

  function toggleWide(el) {
    const pageEl = el.closest('section.page');
    const section = pageId(pageEl);
    toggleList(section, 'wide', el.dataset.lkKey, !cfgFor(section).wide.includes(el.dataset.lkKey));
    applyPage(pageEl);
  }

  function resetPage(section) {
    delete layout.pages[section];
    const pageEl = document.getElementById(`page-${section}`);
    if (pageEl) applyPage(pageEl);
    rebuildFrames(true);
    updateBar();
  }

  function ensureLayer() {
    if (layer) return layer;
    layer = document.createElement('div');
    layer.className = 'lk-layer lk-ui';
    layer.setAttribute('aria-hidden', 'false');
    document.body.append(layer);
    layer.addEventListener('click', onFrameClick);
    layer.addEventListener('dragstart', onPanelDragStart);
    return layer;
  }

  function makeFrame(el) {
    const frame = document.createElement('div');
    frame.className = 'lk-frame';
    const tag = document.createElement('span');
    tag.className = 'lk-ftag';
    tag.textContent = el.dataset.lkName || el.dataset.lkKey;
    const tools = document.createElement('div');
    tools.className = 'lk-ftools';
    tools.setAttribute('role', 'toolbar');
    tools.setAttribute('aria-label', `Panel ${el.dataset.lkName || ''}`);
    const grip = document.createElement('span');
    grip.className = 'lk-grip';
    grip.draggable = true;
    grip.title = 'Drag to reorder';
    grip.innerHTML = UI.grip;
    tools.append(grip, makeBtn('panel-prev', UI.left, 'Move earlier'), makeBtn('panel-next', UI.right, 'Move later'));
    const wide = makeBtn('panel-wide', UI.wide, 'Toggle full width');
    wide.hidden = true;
    tools.append(wide, makeBtn('panel-hide', UI.eyeOff, 'Hide panel'));
    frame.append(tag, tools);
    frame.lkEl = el;
    return frame;
  }

  function rebuildFrames(force) {
    if (!customizing) return;
    ensureLayer();
    const pageEl = document.querySelector('section.page.active[id^="page-"]');
    if (pageEl !== framePage || force) {
      framePage = pageEl;
    }
    const panels = pageEl ? scan(pageEl) : [];
    const keep = new Set();
    panels.forEach((el) => {
      if (el.classList.contains('lk-hide')) return;
      const key = el.dataset.lkKey;
      keep.add(key);
      let frame = frames.get(key);
      if (!frame || frame.lkEl !== el) {
        if (frame) frame.remove();
        frame = makeFrame(el);
        frames.set(key, frame);
        layer.append(frame);
      }
      const section = pageId(pageEl);
      const wideBtn = frame.querySelector('[data-act="panel-wide"]');
      const grid = isGrid(el.parentElement);
      wideBtn.hidden = !grid;
      const on = cfgFor(section).wide.includes(key);
      wideBtn.classList.toggle('is-on', on);
      wideBtn.innerHTML = on ? UI.narrow : UI.wide;
      wideBtn.setAttribute('aria-pressed', String(on));
    });
    frames.forEach((frame, key) => {
      if (!keep.has(key)) {
        frame.remove();
        frames.delete(key);
      }
    });
  }

  function positionFrames() {
    if (!layer) return;
    const content = document.querySelector('.content') || document.body;
    const c = content.getBoundingClientRect();
    layer.style.left = `${c.left}px`;
    layer.style.top = `${c.top}px`;
    layer.style.width = `${c.width}px`;
    layer.style.height = `${c.height}px`;
    if (layer.scrollTop || layer.scrollLeft) {
      layer.scrollTop = 0;
      layer.scrollLeft = 0;
    }
    frames.forEach((frame) => {
      const r = frame.lkEl.getBoundingClientRect();
      if (!r.width || !r.height || !frame.lkEl.isConnected) {
        frame.style.display = 'none';
        return;
      }
      frame.style.display = '';
      frame.style.transform = `translate(${Math.round(r.left - c.left)}px, ${Math.round(r.top - c.top)}px)`;
      frame.style.width = `${Math.round(r.width)}px`;
      frame.style.height = `${Math.round(r.height)}px`;
    });
  }

  function tick(ts) {
    if (!customizing) return;
    const pageEl = document.querySelector('section.page.active[id^="page-"]');
    if (pageEl !== framePage || ts - lastScan > 400) {
      rebuildFrames(false);
      updateBar();
      lastScan = ts;
    }
    positionFrames();
    rafId = requestAnimationFrame(tick);
  }

  function onFrameClick(e) {
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const frame = btn.closest('.lk-frame');
    if (!frame) return;
    const el = frame.lkEl;
    const act = btn.dataset.act;
    if (act === 'panel-prev' || act === 'panel-next') {
      movePanelBy(el, act === 'panel-prev' ? -1 : 1);
      requestAnimationFrame(() => btn.focus());
    } else if (act === 'panel-hide') {
      hidePanel(el, true);
      rebuildFrames(true);
    } else if (act === 'panel-wide') {
      toggleWide(el);
      rebuildFrames(true);
    }
  }

  function clearPanelDrop() {
    frames.forEach((f) => f.classList.remove('lk-drop-before', 'lk-drop-after', 'lk-dragging'));
  }

  function onPanelDragStart(e) {
    const grip = e.target.closest && e.target.closest('.lk-grip');
    const frame = grip && grip.closest('.lk-frame');
    if (!frame) return;
    panelDrag = { el: frame.lkEl, target: null, after: false };
    frame.classList.add('lk-dragging');
    e.dataTransfer.effectAllowed = 'move';
    try { e.dataTransfer.setData('text/plain', frame.lkEl.dataset.lkKey); } catch (_) { }
    try { e.dataTransfer.setDragImage(frame.lkEl, 20, 20); } catch (_) { }
  }

  function onDocDragOver(e) {
    if (!panelDrag) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    const el = panelDrag.el;
    const parent = el.parentElement;
    const pr = parent.getBoundingClientRect();
    frames.forEach((f) => f.classList.remove('lk-drop-before', 'lk-drop-after'));
    let best = null;
    let bestDist = Infinity;
    frames.forEach((frame) => {
      const other = frame.lkEl;
      if (other === el || other.parentElement !== parent) return;
      const r = other.getBoundingClientRect();
      if (!r.width) return;
      const dx = Math.max(r.left - e.clientX, 0, e.clientX - r.right);
      const dy = Math.max(r.top - e.clientY, 0, e.clientY - r.bottom);
      const dist = dx * dx + dy * dy;
      if (dist < bestDist) { bestDist = dist; best = { frame, r }; }
    });
    if (!best) { panelDrag.target = null; return; }
    const multiCol = best.r.width < pr.width * 0.9;
    const after = multiCol && Math.abs(e.clientY - (best.r.top + best.r.height / 2)) < best.r.height / 2
      ? e.clientX > best.r.left + best.r.width / 2
      : e.clientY > best.r.top + best.r.height / 2;
    panelDrag.target = best.frame.lkEl;
    panelDrag.after = after;
    best.frame.classList.add(after ? 'lk-drop-after' : 'lk-drop-before');
  }

  function onDocDrop(e) {
    if (!panelDrag) return;
    e.preventDefault();
    const { el, target, after } = panelDrag;
    panelDrag = null;
    clearPanelDrop();
    if (target) movePanelTo(el, target, after);
  }

  function onDocDragEnd() {
    if (panelDrag) {
      panelDrag = null;
      clearPanelDrop();
    }
    if (dragItem) endNavDrag();
  }

  function hiddenPanels() {
    const pageEl = document.querySelector('section.page.active[id^="page-"]');
    if (!pageEl) return [];
    return scan(pageEl).filter((p) => p.classList.contains('lk-hide'));
  }

  function openTray(anchor) {
    openPopover(anchor, 'Hidden panels on this page', (el) => {
      const list = hiddenPanels();
      if (!list.length) {
        const p = document.createElement('p');
        p.className = 'lk-empty-note';
        p.textContent = 'No hidden panels on this page.';
        el.append(p);
      } else {
        const box = document.createElement('div');
        box.className = 'lk-tray-list';
        list.forEach((panel) => {
          const row = document.createElement('div');
          row.className = 'lk-tray-row';
          const name = document.createElement('span');
          name.textContent = panel.dataset.lkName || panel.dataset.lkKey;
          const show = document.createElement('button');
          show.type = 'button';
          show.className = 'btn-sm';
          show.textContent = 'Show';
          show.addEventListener('click', () => {
            hidePanel(panel, false);
            rebuildFrames(true);
            row.remove();
            if (!box.children.length) closePopover();
          });
          row.append(name, show);
          box.append(row);
        });
        el.append(box);
      }
      el.append(actionRow([['Close', 'btn-sm', closePopover]]));
    });
    if (popover) {
      const r = anchor.getBoundingClientRect();
      popover.el.style.left = `${Math.max(12, Math.min(r.left, window.innerWidth - popover.el.offsetWidth - 12))}px`;
      popover.el.style.top = `${Math.max(12, r.top - popover.el.offsetHeight - 8)}px`;
    }
  }

  function barButton(text, cls, act, icon) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = cls;
    b.dataset.act = act;
    if (icon) b.innerHTML = icon;
    const span = document.createElement('span');
    span.textContent = text;
    b.append(span);
    return b;
  }

  function buildBar() {
    const el = document.createElement('div');
    el.className = 'lk-bar lk-ui';
    el.setAttribute('role', 'toolbar');
    el.setAttribute('aria-label', 'Customize layout');
    const title = document.createElement('div');
    title.className = 'lk-bar-title';
    title.innerHTML = UI.layout;
    const t = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = 'Customize layout';
    t.title = 'Drag menu items and panels, or use the arrow buttons.';
    t.append(strong);
    title.append(t);
    const sep = document.createElement('span');
    sep.className = 'lk-sep';
    el.append(
      title,
      barButton('Hidden panels', 'btn-sm', 'tray', UI.eyeOff),
      barButton('Reset page', 'btn-sm', 'reset-page', UI.reset),
      barButton('Reset', 'btn-sm', 'reset-all', UI.reset),
      sep,
      barButton('Cancel', 'btn-sm', 'cancel'),
      barButton('Done', 'btn-primary', 'done'),
    );
    el.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const act = btn.dataset.act;
      if (act === 'tray') openTray(btn);
      else if (act === 'reset-page') resetPage(activeSection());
      else if (act === 'reset-all') resetEverything(false);
      else if (act === 'cancel') exitCustomize(false);
      else if (act === 'done') exitCustomize(true);
    });
    return el;
  }

  function updateBar() {
    if (!bar) return;
    const btn = bar.querySelector('[data-act="tray"] span');
    if (btn) {
      const n = hiddenPanels().length;
      btn.textContent = n ? `Hidden panels (${n})` : 'Hidden panels';
    }
  }

  function buildNavTools() {
    const el = document.createElement('div');
    el.className = 'lk-navtools lk-ui';
    const add = document.createElement('button');
    add.type = 'button';
    add.className = 'btn-sm';
    add.innerHTML = UI.plus;
    const label = document.createElement('span');
    label.textContent = 'New group';
    add.append(label);
    add.addEventListener('click', addGroup);
    const hint = document.createElement('small');
    hint.textContent = 'Drag items between groups. Up and down arrows also cross group edges.';
    el.append(add, hint);
    return el;
  }

  function enterCustomize() {
    if (customizing) return;
    snapshot = clone(layout);
    customizing = true;
    document.body.classList.add('lk-customizing');
    const btn = document.getElementById('topbarLayoutBtn');
    if (btn) { btn.classList.add('is-on'); btn.setAttribute('aria-pressed', 'true'); }
    applyNav();
    const root = navRoot();
    if (root) {
      navTools = buildNavTools();
      root.after(navTools);
    }
    bar = buildBar();
    document.body.append(bar);
    ensureLayer();
    layer.hidden = false;
    rebuildFrames(true);
    updateBar();
    lastScan = 0;
    rafId = requestAnimationFrame(tick);
    const done = bar.querySelector('[data-act="done"]');
    if (done) done.focus();
  }

  function exitCustomize(save) {
    if (!customizing) return;
    closePopover();
    customizing = false;
    cancelAnimationFrame(rafId);
    document.body.classList.remove('lk-customizing');
    const btn = document.getElementById('topbarLayoutBtn');
    if (btn) { btn.classList.remove('is-on'); btn.setAttribute('aria-pressed', 'false'); }
    if (bar) { bar.remove(); bar = null; }
    if (navTools) { navTools.remove(); navTools = null; }
    frames.forEach((f) => f.remove());
    frames.clear();
    framePage = null;
    if (layer) layer.hidden = true;
    if (!save && snapshot) layout = snapshot;
    snapshot = null;
    applyAll();
    if (save) {
      commit();
      if (window.GT) window.GT.toast('Layout saved', 'success', 2200);
    }
  }

  function resetEverything(persist) {
    layout = blank();
    applyAll();
    updateBar();
    if (persist) {
      commit();
      if (window.GT) window.GT.toast('Layout reset to default', 'success', 2200);
    }
  }

  function addTopbarButton() {
    if (document.getElementById('topbarLayoutBtn')) return;
    const theme = document.getElementById('topbarThemeBtn');
    if (!theme) return;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.id = 'topbarLayoutBtn';
    btn.className = 'btn-sm icon-btn';
    btn.title = 'Customize layout';
    btn.setAttribute('aria-label', 'Customize layout');
    btn.setAttribute('aria-pressed', 'false');
    btn.innerHTML = UI.layout;
    btn.addEventListener('click', () => (customizing ? exitCustomize(true) : enterCustomize()));
    theme.after(btn);
  }

  function addSettingsRow() {
    const page = document.getElementById('page-settings');
    if (!page || document.getElementById('setLayoutRow')) return;
    const card = page.querySelector('.card');
    if (!card) return;
    const rows = card.querySelectorAll('.set-row');
    const row = document.createElement('div');
    row.className = 'set-row';
    row.id = 'setLayoutRow';
    const info = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = 'Layout';
    const small = document.createElement('small');
    small.textContent = 'Reorder, rename and hide menu items, and arrange the panels on each page. Saved to your account.';
    info.append(strong, small);
    const actions = document.createElement('div');
    actions.className = 'lk-setrow-actions';
    const custom = document.createElement('button');
    custom.type = 'button';
    custom.className = 'btn-sm';
    custom.id = 'setLayoutCustomize';
    custom.innerHTML = UI.layout;
    custom.append(document.createTextNode(' Customize'));
    custom.addEventListener('click', enterCustomize);
    const reset = document.createElement('button');
    reset.type = 'button';
    reset.className = 'btn-sm';
    reset.id = 'setLayoutReset';
    reset.innerHTML = UI.reset;
    reset.append(document.createTextNode(' Reset layout'));
    reset.addEventListener('click', () => {
      if (window.confirm('Reset the menu and every page layout to the default?')) {
        if (customizing) exitCustomize(false);
        resetEverything(true);
      }
    });
    actions.append(custom, reset);
    row.append(info, actions);
    const last = rows[rows.length - 1];
    if (last) last.after(row);
    else card.append(row);
  }

  function watchTitle() {
    const title = document.getElementById('topbarTitle');
    if (!title) return;
    let busy = false;
    new MutationObserver(() => {
      if (busy) return;
      busy = true;
      try {
        syncTitle();
        const pageEl = document.querySelector('section.page.active[id^="page-"]');
        if (pageEl) applyPage(pageEl);
      } finally {
        busy = false;
      }
    }).observe(title, { childList: true, characterData: true, subtree: true });
  }

  function onKey(e) {
    if (e.key === 'Escape' && customizing && !popover) {
      const tag = (e.target && e.target.tagName) || '';
      if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') exitCustomize(false);
    }
  }

  function bindNav() {
    const root = navRoot();
    if (!root) return;
    root.addEventListener('click', onNavClick, true);
    root.addEventListener('dragstart', onNavDragStart);
    root.addEventListener('dragover', onNavDragOver);
    root.addEventListener('drop', onNavDrop);
    root.addEventListener('dragend', endNavDrag);
    root.addEventListener('dragleave', (e) => {
      if (!root.contains(e.relatedTarget)) clearNavDrop();
    });
  }

  function ready() {
    addTopbarButton();
    addSettingsRow();
    applyPages();
    watchTitle();
    document.addEventListener('dragover', onDocDragOver);
    document.addEventListener('drop', onDocDrop);
    document.addEventListener('dragend', onDocDragEnd);
    document.addEventListener('keydown', onKey);
    pull();
  }

  readCache();
  applyNav();
  bindNav();
  watchNav();
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', ready);
  else ready();

  window.SymbioteLayout = {
    customize: enterCustomize,
    done: () => exitCustomize(true),
    cancel: () => exitCustomize(false),
    reset: () => resetEverything(true),
    get: () => clone(layout),
    apply: applyAll,
  };
})();
