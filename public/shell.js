(function () {
  'use strict';

  const groups = [
    {
      label: 'Operations',
      items: [
        { id: 'nav-chat', section: 'chat', icon: 'comment-dots', label: 'Symbiote AI', active: true },
        { id: 'nav-dashboard', section: 'dashboard', icon: 'gauge-high', label: 'Command Center' },
        { id: 'nav-globe', section: 'globe', icon: 'globe-americas', label: 'Global Traffic' },
        { id: 'nav-alerts', section: 'alerts', icon: 'bell', label: 'Alert Queue', badge: 'alertBadge' },
        { id: 'nav-incidents', section: 'incidents', icon: 'file-medical', label: 'Incidents' },
        { id: 'nav-playbooks', section: 'playbooks', icon: 'bolt', label: 'Playbooks', badge: 'playbookBadge' },
        { id: 'nav-hunt', section: 'hunt', icon: 'crosshairs', label: 'Threat Hunt' },
        { id: 'nav-requests', section: 'requests', icon: 'microscope', label: 'Request Inspector' },
        { id: 'nav-defense', section: 'defense', icon: 'shield-halved', label: 'Active Defense' },
        { id: 'nav-infra', section: 'infra', icon: 'server', label: 'Infrastructure' },
        { id: 'nav-mitre', section: 'mitre', icon: 'sitemap', label: 'MITRE ATT&CK' },
        { id: 'nav-detections', section: 'detections', icon: 'radar', label: 'Detections' }
      ]
    },
    {
      label: 'Intelligence',
      items: [
        { id: 'nav-profiles', section: 'profiles', icon: 'fingerprint', label: 'Behavioral Profiles' },
        { id: 'nav-threats', section: 'threats', icon: 'shield-virus', label: 'Live Telemetry' },
        { id: 'nav-databases', section: 'databases', icon: 'shield-virus', label: 'Database Security' },
        { id: 'nav-sources', section: 'sources', icon: 'database', label: 'Data Sources' },
        { id: 'nav-logs', section: 'logs', icon: 'terminal', label: 'Request Logs' },
        { id: 'nav-routes', section: 'routes', icon: 'route', label: 'Route Monitor' }
      ]
    },
    {
      label: 'Platform',
      items: [
        { id: 'nav-ai-settings', section: 'ai-settings', icon: 'robot', label: 'AI Engine' },
        { id: 'nav-analyze', section: 'analyze', icon: 'brain', label: 'AI Triage' },
        { id: 'nav-policies', section: 'policies', icon: 'sliders', label: 'Policies' },
        { id: 'nav-integrations', section: 'integrations', icon: 'plug', label: 'Integrations' },
        { id: 'nav-audit', section: 'audit', icon: 'clipboard-list', label: 'Audit Trail' },
        { id: 'nav-reports', section: 'reports', icon: 'square-poll-vertical', label: 'Reports' },
        { id: 'nav-settings', section: 'settings', icon: 'sliders', label: 'Settings' },
        { id: 'nav-users', section: 'users', icon: 'users-cog', label: 'Team', hidden: true }
      ]
    }
  ];

  function iconNode(name) {
    const holder = document.createElement('span');
    holder.innerHTML = window.VenomIcons
      ? window.VenomIcons.html(name)
      : `<i class="fas fa-${name}"></i>`;
    return holder.firstChild;
  }

  function mount() {
    const root = document.getElementById('sidebarNav');
    if (!root) return;
    root.replaceChildren();
    groups.forEach((group) => {
      const nav = document.createElement('nav');
      nav.className = 'nav-section';
      const label = document.createElement('div');
      label.className = 'nav-label';
      label.textContent = group.label;
      nav.appendChild(label);
      group.items.forEach((item) => {
        const link = document.createElement('a');
        link.href = '#';
        link.className = 'nav-item' + (item.active ? ' active' : '');
        link.dataset.section = item.section;
        link.id = item.id;
        if (item.hidden) link.style.display = 'none';
        link.append(iconNode(item.icon));
        const text = document.createElement('span');
        text.textContent = item.label;
        link.appendChild(text);
        if (item.badge) {
          const badge = document.createElement('span');
          badge.className = 'nav-badge';
          badge.id = item.badge;
          badge.textContent = '0';
          link.appendChild(badge);
        }
        nav.appendChild(link);
      });
      root.appendChild(nav);
    });
  }

  function add(groupLabel, item) {
    let group = groups.find((entry) => entry.label === groupLabel);
    if (!group) {
      group = { label: groupLabel, items: [] };
      groups.push(group);
    }
    group.items.push(item);
    mount();
    return item;
  }

  window.VenomShell = { nav: groups, mount, add };
  mount();
})();
