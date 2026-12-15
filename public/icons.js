/**
 * Venom icon set. One 24px stroke family, keyed by the old Font Awesome names
 * so existing markup and innerHTML keep working.
 *
 *   VenomIcons.html('bell')
 *   VenomIcons.apply(element, 'moon')
 *   VenomIcons.upgrade(root)
 */
(function () {
  'use strict';

  const NS = 'http://www.w3.org/2000/svg';
  const SKIP = new Set(['fa', 'fas', 'fa-solid', 'fa-spin', 'fa-2x', 'fa-3x', 'fa-fw', 'fa-lg']);

  const ICONS = {
    bars: '<path d="M4 7h16M4 12h16M4 17h16"/>',
    'gauge-high': '<path d="M12 13.5 16.5 9"/><path d="M5.2 16.5a8 8 0 1 1 13.6 0"/><path d="M6.5 16.5h11"/>',
    gauge: '<path d="M12 13.5 14 8"/><path d="M5.2 16.5a8 8 0 1 1 13.6 0"/><path d="M6.5 16.5h11"/>',
    'globe-americas': '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9s1.2-6.4 3.6-9"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9s1.2-6.4 3.6-9"/>',
    bell: '<path d="M6.5 9.5a5.5 5.5 0 0 1 11 0c0 6 1.8 6.5 1.8 8H4.7c0-1.5 1.8-2 1.8-8"/><path d="M10 19.5a2 2 0 0 0 4 0"/>',
    'file-medical': '<path d="M14 3H7.5A1.5 1.5 0 0 0 6 4.5v15A1.5 1.5 0 0 0 7.5 21h9a1.5 1.5 0 0 0 1.5-1.5V7z"/><path d="M14 3v5h5M12 11v6M9 14h6"/>',
    crosshairs: '<circle cx="12" cy="12" r="6.5"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3"/><circle cx="12" cy="12" r="1.2"/>',
    sitemap: '<rect x="9" y="3" width="6" height="4" rx="1"/><rect x="3" y="17" width="6" height="4" rx="1"/><rect x="15" y="17" width="6" height="4" rx="1"/><path d="M12 7v4M12 11H6.5A1.5 1.5 0 0 0 5 12.5V17M12 11h5.5a1.5 1.5 0 0 1 1.5 1.5V17"/>',
    fingerprint: '<path d="M8 11.5V8.5a4 4 0 0 1 8 0v1.2"/><path d="M6.2 12.2a6 6 0 0 0 11.6 0"/><path d="M12 8.2v5.2"/><path d="M9.2 16.8A7.5 7.5 0 0 1 5.2 10"/><path d="M15.2 15.2c.7 1.6 1 3.2 1 4.6"/>',
    'shield-virus': '<path d="M12 3 19 6v5.5c0 4.2-2.8 7-7 8.5-4.2-1.5-7-4.3-7-8.5V6z"/><circle cx="12" cy="11" r="1.7"/><path d="M12 7.2v1.6M12 13.2v1.6M8.6 9.2l1.2.8M14.2 12.4l1.2.8M8.6 13.2l1.2-.8M14.2 9.6l1.2-.8"/>',
    'shield-halved': '<path d="M12 3 19 6v5.5c0 4.2-2.8 7-7 8.5-4.2-1.5-7-4.3-7-8.5V6z"/><path d="M12 3v17"/>',
    database: '<ellipse cx="12" cy="6.5" rx="7" ry="2.6"/><path d="M5 6.5v5.2c0 1.5 3.1 2.6 7 2.6s7-1.1 7-2.6V6.5"/><path d="M5 11.7v5.2c0 1.5 3.1 2.6 7 2.6s7-1.1 7-2.6v-5.2"/>',
    terminal: '<rect x="3.5" y="4.5" width="17" height="15" rx="2"/><path d="M7 9.5 10 12l-3 2.5M12 15.5h5"/>',
    route: '<circle cx="6" cy="6.5" r="2"/><circle cx="18" cy="17.5" r="2"/><path d="M8 6.5h5.2A3.8 3.8 0 0 1 17 10.3v2.2"/><path d="M16 17.5H10.8A3.8 3.8 0 0 1 7 13.7v-2.2"/>',
    robot: '<rect x="5" y="8.5" width="14" height="9.5" rx="2"/><path d="M12 8.5V5.5M9 13h.01M15 13h.01"/><path d="M3.5 13H5M19 13h1.5"/>',
    brain: '<path d="M9 6.5a2.8 2.8 0 0 0-2.6 3 2.8 2.8 0 0 0 .2 5.4A2.8 2.8 0 0 0 9 18"/><path d="M15 6.5a2.8 2.8 0 0 1 2.6 3 2.8 2.8 0 0 1-.2 5.4A2.8 2.8 0 0 1 15 18"/><path d="M9 6.5A3 3 0 0 1 12 4a3 3 0 0 1 3 2.5M9 18h6M12 4v14"/>',
    sliders: '<path d="M4 7h16M4 12h16M4 17h16"/><circle cx="8" cy="7" r="1.7"/><circle cx="15" cy="12" r="1.7"/><circle cx="10" cy="17" r="1.7"/>',
    plug: '<path d="M9 6.5v4M15 6.5v4"/><path d="M8 10.5h8v2a4 4 0 0 1-8 0z"/><path d="M12 16.5V20"/>',
    'clipboard-list': '<rect x="6.5" y="4.5" width="11" height="15.5" rx="1.5"/><path d="M9 4.2h6v2.2H9zM9 11h6M9 14.5h4"/>',
    'users-cog': '<circle cx="8" cy="8" r="2.6"/><path d="M3.2 18.5c.6-2.4 2.4-3.7 4.8-3.7s4.2 1.3 4.8 3.7"/><circle cx="17.2" cy="14.2" r="1.6"/><path d="M17.2 11.2v1M17.2 16.2v1M14.8 12.6l.8.5M18.8 15.2l.8.5M14.8 15.8l.8-.5M18.8 13.2l.8-.5"/>',
    users: '<circle cx="9" cy="8" r="2.7"/><path d="M3.2 18.5c.7-2.7 2.6-4 5.8-4s5.1 1.3 5.8 4"/><circle cx="17" cy="9" r="2"/><path d="M16.2 14.6c1.6.4 2.8 1.4 3.4 3.2"/>',
    'sign-out-alt': '<path d="M10 7V5.5A1.5 1.5 0 0 1 11.5 4H19v16h-7.5A1.5 1.5 0 0 1 10 18.5V17"/><path d="M14.5 12H3.5M6.5 9 3.5 12l3 3"/>',
    sun: '<circle cx="12" cy="12" r="3.5"/><path d="M12 2.5v2.2M12 19.3v2.2M4.7 4.7l1.6 1.6M17.7 17.7l1.6 1.6M2.5 12h2.2M19.3 12h2.2M4.7 19.3l1.6-1.6M17.7 6.3l1.6-1.6"/>',
    moon: '<path d="M19.5 14.2A7.4 7.4 0 1 1 9.8 4.5a6 6 0 0 0 9.7 9.7z"/>',
    'sync-alt': '<path d="M19.5 12a7.5 7.5 0 0 1-12.6 5.5L5 16"/><path d="M5 19.5V16h3.5"/><path d="M4.5 12a7.5 7.5 0 0 1 12.6-5.5L19 8"/><path d="M19 4.5V8h-3.5"/>',
    sync: '<path d="M19.5 12a7.5 7.5 0 0 1-12.6 5.5L5 16"/><path d="M5 19.5V16h3.5"/><path d="M4.5 12a7.5 7.5 0 0 1 12.6-5.5L19 8"/><path d="M19 4.5V8h-3.5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    play: '<path d="M8 5.5 18.5 12 8 18.5z"/>',
    'fire-flame-curved': '<path d="M12 3s4.8 3.6 4.8 8.2a4.8 4.8 0 0 1-9.6 0c0-1.8.9-2.8 1.8-3.6 0 1.8 1.8 2.7 1.8 2.7S10 6.6 12 3z"/>',
    'triangle-exclamation': '<path d="M12 4 21 19.5H3z"/><path d="M12 10v4.2M12 17.2h.01"/>',
    'circle-check': '<circle cx="12" cy="12" r="8.5"/><path d="M8.2 12.2 11 15l4.8-5.5"/>',
    'check-circle': '<circle cx="12" cy="12" r="8.5"/><path d="M8.2 12.2 11 15l4.8-5.5"/>',
    dna: '<path d="M7 4c3.2 3.2 5 5.2 10 9"/><path d="M17 4C13.8 7.2 12 9.2 7 13"/><path d="M8.2 6.5h7.6M7.2 9.2h9.6M8.2 15h7.6"/><path d="M7 13c3.2 3.2 5 5.2 10 7M17 13c-3.2 3.2-5 5.2-10 7"/>',
    spinner: '<path d="M12 3.5a8.5 8.5 0 1 1-6.8 3.4"/>',
    'circle-notch': '<path d="M12 3.5a8.5 8.5 0 1 1-6.8 3.4"/>',
    'satellite-dish': '<path d="M4.5 18.5A9.5 9.5 0 0 1 17.8 5.2"/><path d="M6.8 18.5A6.8 6.8 0 0 1 16 8.2"/><path d="M9 18.5A4 4 0 0 1 14.2 11"/><circle cx="6.2" cy="17.8" r="1.3"/><path d="M7 17.2 15.2 9"/>',
    filter: '<path d="M4 5.5h16l-6 6.8v5.2l-4 2V12.3z"/>',
    search: '<circle cx="11" cy="11" r="6"/><path d="m15.8 15.8 4.2 4.2"/>',
    list: '<path d="M9 7h11M9 12h11M9 17h11"/><path d="M4.5 7h.01M4.5 12h.01M4.5 17h.01"/>',
    server: '<rect x="3.5" y="4" width="17" height="6" rx="1.4"/><rect x="3.5" y="14" width="17" height="6" rx="1.4"/><path d="M7 7h.01M7 17h.01"/>',
    'network-wired': '<rect x="8.5" y="3" width="7" height="4.5" rx="1"/><rect x="3" y="16.5" width="6" height="4.5" rx="1"/><rect x="15" y="16.5" width="6" height="4.5" rx="1"/><path d="M12 7.5V11M6 16.5v-2a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v2"/>',
    link: '<path d="M10 13.2a4.2 4.2 0 0 0 6 .2l1.6-1.6a4.2 4.2 0 0 0-6-6L10.4 7"/><path d="M14 10.8a4.2 4.2 0 0 0-6-.2l-1.6 1.6a4.2 4.2 0 0 0 6 6l1.2-1.2"/>',
    'wave-square': '<path d="M3 12h4l2-5.5 4 11 2-5.5h6"/>',
    bolt: '<path d="M13 2.5 4.5 13.5H11l-.8 8 8.8-11.5H12.2z"/>',
    'paper-plane': '<path d="M20.5 3.5 3.5 11l6.2 1.8 1.8 6.2z"/><path d="m9.7 12.8 10.8-9.3"/>',
    circle: '<circle cx="12" cy="12" r="4" fill="currentColor" stroke="none"/>',
    'trash-alt': '<path d="M4.5 7h15"/><path d="M9 7V5h6v2"/><path d="M8 7.5 9 19.5h6L16 7.5"/>',
    trash: '<path d="M4.5 7h15"/><path d="M9 7V5h6v2"/><path d="M8 7.5 9 19.5h6L16 7.5"/>',
    microscope: '<path d="M6 18.5h9"/><path d="M8 18.5v-3.2l3.6-6.4 2.6 1.6-2.8 5.2"/><circle cx="15.6" cy="7.2" r="2.6"/><path d="M14 21h5.5"/>',
    'square-poll-vertical': '<rect x="4.5" y="3.5" width="15" height="17" rx="2"/><path d="M8 16.5v-3M12 16.5V8.5M16 16.5v-5"/>',
    flask: '<path d="M9 3h6M10 3v5.5L5.4 18.6A1.6 1.6 0 0 0 6.8 21h10.4a1.6 1.6 0 0 0 1.4-2.4L14 8.5V3"/><path d="M8.2 14.5h7.6"/>',
    'user-shield': '<circle cx="8.5" cy="8" r="2.6"/><path d="M3 18.5c.6-2.6 2.4-3.8 5.5-3.8.9 0 1.7.1 2.4.4"/><path d="M16 11.5 19.8 13v2.6c0 2-1.5 3.3-3.8 4.1-2.3-.8-3.8-2.1-3.8-4.1V13z"/>',
    'user-plus': '<circle cx="9" cy="8" r="2.7"/><path d="M3.2 18.5c.7-2.7 2.6-4 5.8-4s5.1 1.3 5.8 4"/><path d="M18 8.5v5M15.5 11h5"/>',
    times: '<path d="M6 6l12 12M18 6 6 18"/>',
    adjust: '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5a8.5 8.5 0 0 0 0 17z" fill="currentColor" stroke="none"/>',
    'arrow-right': '<path d="M5 12h14M13 6l6 6-6 6"/>',
    'puzzle-piece': '<path d="M8 4.5h3.2a1.6 1.6 0 1 1 0 3.2H10V10h2.6a1.6 1.6 0 1 1 0 3.2H10v2.2h1.6a1.6 1.6 0 1 1 0 3.2H8a1.6 1.6 0 0 1-1.6-1.6v-2.4H4.6a1.6 1.6 0 1 1 0-3.2h1.8V8.2H5.2A1.6 1.6 0 1 1 5.2 5H8z"/>',
    radar: '<circle cx="12" cy="12" r="1.6"/><path d="M12 12 17.5 8"/><path d="M7 6.2a8 8 0 1 0 2.2-1.6"/><path d="M8.6 8.2a5.2 5.2 0 1 0 1.5-1.2"/>',
    stop: '<rect x="6.5" y="6.5" width="11" height="11" rx="1.4"/>',
    check: '<path d="M5 12.5 9.5 17 19 7.5"/>',
    rows: '<path d="M4 6.5h16M4 12h16M4 17.5h16"/>',
    eye: '<path d="M2.5 12S6.2 6.5 12 6.5 21.5 12 21.5 12 17.8 17.5 12 17.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.6"/>',
    'angles-left': '<path d="M11 7 6 12l5 5M18 7l-5 5 5 5"/>',
    'angle-left': '<path d="M14 6.5 8 12l6 5.5"/>',
    'angle-right': '<path d="M10 6.5 16 12l-6 5.5"/>',
    'angles-right': '<path d="M6 7l5 5-5 5M13 7l5 5-5 5"/>',
    stream: '<path d="M4 7h10M4 12h16M4 17h7"/>'
  };

  function iconName(el) {
    if (!el.classList) return '';
    for (const token of el.classList) {
      if (token.startsWith('fa-') && !SKIP.has(token)) return token.slice(3);
    }
    return el.getAttribute('data-icon') || '';
  }

  function sizeClass(el) {
    if (el.classList.contains('fa-3x') || el.classList.contains('is-xl')) return 'is-xl';
    if (el.classList.contains('fa-2x') || el.classList.contains('is-lg')) return 'is-lg';
    return '';
  }

  function paint(el, name) {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.75');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    svg.setAttribute('data-icon', name);
    const classes = ['v-icon'];
    if (el.classList.contains('fa-spin') || el.classList.contains('is-spin')) classes.push('is-spin');
    const size = sizeClass(el);
    if (size) classes.push(size);
    svg.setAttribute('class', classes.join(' '));
    if (el.id) svg.id = el.id;
    if (el.getAttribute('style')) svg.setAttribute('style', el.getAttribute('style'));
    svg.innerHTML = ICONS[name];
    el.replaceWith(svg);
    return svg;
  }

  function isLegacy(el) {
    if (!el || el.nodeType !== 1 || !el.classList) return false;
    const tag = el.tagName;
    const marked = el.classList.contains('fas') || el.classList.contains('fa') || el.classList.contains('fa-solid');
    return marked && (tag === 'I' || tag === 'svg');
  }

  function upgradeEl(el) {
    if (!isLegacy(el)) return;
    const name = iconName(el);
    if (!name || !ICONS[name]) return;
    paint(el, name);
  }

  function upgrade(root) {
    if (!root || root.nodeType !== 1) return;
    if (isLegacy(root)) upgradeEl(root);
    if (root.querySelectorAll) root.querySelectorAll('i.fas, i.fa, i.fa-solid, svg.fas, svg.fa').forEach(upgradeEl);
  }

  function html(name, extraClass) {
    const body = ICONS[name] || ICONS.circle;
    const cls = ['v-icon', extraClass].filter(Boolean).join(' ');
    return `<svg class="${cls}" data-icon="${name}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">${body}</svg>`;
  }

  function apply(el, name) {
    if (!el || !ICONS[name]) return el;
    if (el.getAttribute('data-icon') === name && el.classList.contains('v-icon') && !el.classList.contains('fas')) return el;
    return paint(el, name);
  }

  const pending = new Set();
  let scheduled = false;

  function flush() {
    scheduled = false;
    const nodes = [...pending];
    pending.clear();
    nodes.forEach((node) => upgrade(node));
  }

  function queue(node) {
    if (!node || node.nodeType !== 1) return;
    pending.add(node);
    if (scheduled) return;
    scheduled = true;
    queueMicrotask(flush);
  }

  const observer = new MutationObserver((records) => {
    for (const record of records) {
      if (record.type === 'childList') {
        record.addedNodes.forEach(queue);
      } else if (record.target && isLegacy(record.target)) {
        queue(record.target);
      }
    }
  });

  function watch() {
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ['class']
    });
  }

  window.VenomIcons = {
    html,
    apply,
    upgrade,
    has: (name) => Object.prototype.hasOwnProperty.call(ICONS, name)
  };

  const root = document.body || document.documentElement;
  upgrade(root);
  watch();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => upgrade(document.body || document.documentElement));
  }
})();
