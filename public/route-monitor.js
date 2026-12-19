(() => {
'use strict';

const h = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const get = async (url) => {
  const res = await fetch(url, { credentials: 'include' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
};
const active = () => document.getElementById('page-routes')?.classList.contains('active');

window.RouteMonitor = {
  currentPage: 0,
  pageSize: 50,
  allLogs: [],
  currentTab: 'logs',

  async init() {
    const page = document.getElementById('page-routes');
    page?.addEventListener('click', (event) => {
      const el = event.target.closest('button');
      if (!el || !page.contains(el)) return;
      if (el.dataset.rm === 'refresh') this.refresh();
      else if (el.dataset.tab) this.switchTab(el.dataset.tab);
      else if (el.dataset.rmPage !== undefined) this.changePage(Number(el.dataset.rmPage));
      else if (el.dataset.rmView) this.viewLog(el.dataset.rmView);
    });
    let timer = null;
    const filter = () => { clearTimeout(timer); timer = setTimeout(() => this.applyFilters(), 250); };
    ['routeFilterPath', 'routeFilterIP'].forEach((id) => document.getElementById(id)?.addEventListener('input', filter));
    ['routeFilterMethod', 'routeFilterBlocked'].forEach((id) => document.getElementById(id)?.addEventListener('change', filter));
    if (active()) await this.refresh();
    setInterval(() => { if (active() && !document.hidden) this.refresh(); }, 10000);
    if (page) {
      new MutationObserver(() => { if (active()) this.refresh(); }).observe(page, { attributes: true, attributeFilter: ['class'] });
    }
  },

  async refresh() {
    await this.loadStats();
    if (this.currentTab === 'logs') {
      await this.loadLogs();
    } else {
      await this.loadRoutes();
    }
  },

  async loadStats() {
    try {
      const data = await get('/api/routes/stats');
      
      if (data.success && data.stats) {
        document.getElementById('routeStatTotal').textContent = data.stats.totalRequests || 0;
        document.getElementById('routeStatBlocked').textContent = data.stats.blockedRequests || 0;
        document.getElementById('routeStatHighRisk').textContent = data.stats.highRiskRequests || 0;
        document.getElementById('routeStatIPs').textContent = data.stats.uniqueIPs || 0;
        document.getElementById('routeStatRegistered').textContent = data.stats.registeredRoutes || 0;
      }
    } catch (error) {
      console.error('[RouteMonitor] Failed to load stats:', error);
    }
  },

  async loadLogs() {
    try {
      const filters = {
        method: document.getElementById('routeFilterMethod')?.value || '',
        path: document.getElementById('routeFilterPath')?.value || '',
        ip: document.getElementById('routeFilterIP')?.value || '',
        blocked: document.getElementById('routeFilterBlocked')?.value || '',
        limit: 1000
      };

      const params = new URLSearchParams();
      Object.entries(filters).forEach(([key, val]) => {
        if (val) params.append(key, val);
      });

      const data = await get(`/api/routes/logs?${params}`);
      
      if (data.success) {
        this.allLogs = data.logs || [];
        this.currentPage = 0;
        this.renderLogs();
      }
    } catch (error) {
      console.error('[RouteMonitor] Failed to load logs:', error);
      const tbody = document.getElementById('routeLogsBody');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; padding: 2rem; color: var(--danger);">Failed to load logs</td></tr>';
      }
    }
  },

  renderLogs() {
    const tbody = document.getElementById('routeLogsBody');
    if (!tbody) return;

    const start = this.currentPage * this.pageSize;
    const end = start + this.pageSize;
    const pageLogs = this.allLogs.slice(start, end);

    if (pageLogs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; padding: 2rem; color: var(--text-secondary);">No requests logged yet</td></tr>';
      document.getElementById('routeLogsPagination').innerHTML = '';
      return;
    }

    tbody.innerHTML = pageLogs.map(log => {
      const time = new Date(log.timestamp).toLocaleTimeString();
      const date = new Date(log.timestamp).toLocaleDateString();
      const methodClass = this.getMethodClass(log.method);
      const riskClass = this.getRiskClass(log.riskScore);
      const statusDisplay = log.blocked 
        ? '<span class="badge badge-danger">BLOCKED</span>' 
        : `<span style="color: ${(log.statusCode || 200) >= 400 ? 'var(--danger)' : 'var(--success)'}">${h(log.statusCode || '-')}</span>`;

      return `
        <tr>
          <td><small>${date}<br>${time}</small></td>
          <td><span class="badge ${methodClass}">${h(log.method)}</span></td>
          <td><code style="font-size: 0.875rem;" title="${h(log.fullUrl || log.path)}">${h(this.truncate(log.fullUrl || log.path, 50))}</code></td>
          <td><code style="font-size: 0.875rem;">${h(log.ip)}</code></td>
          <td><span class="badge ${riskClass}">${h(log.riskScore || 0)}</span></td>
          <td>${statusDisplay}</td>
          <td>
            <button class="btn-sm" data-rm-view="${h(log.id)}">
              <i class="fas fa-eye"></i>
            </button>
          </td>
        </tr>
      `;
    }).join('');

    this.renderPagination();
  },

  renderPagination() {
    const totalPages = Math.ceil(this.allLogs.length / this.pageSize);
    const pagination = document.getElementById('routeLogsPagination');
    if (!pagination) return;
    
    if (totalPages <= 1) {
      pagination.innerHTML = '';
      return;
    }

    const buttons = [];
    
    buttons.push(`
      <button class="btn-sm" data-rm-page="0" ${this.currentPage === 0 ? 'disabled' : ''}>
        <i class="fas fa-angles-left"></i>
      </button>
    `);
    
    buttons.push(`
      <button class="btn-sm" data-rm-page="${this.currentPage - 1}" ${this.currentPage === 0 ? 'disabled' : ''}>
        <i class="fas fa-angle-left"></i>
      </button>
    `);
    
    buttons.push(`<span class="badge" style="padding: 0.5rem 1rem;">Page ${this.currentPage + 1} / ${totalPages}</span>`);
    
    buttons.push(`
      <button class="btn-sm" data-rm-page="${this.currentPage + 1}" ${this.currentPage >= totalPages - 1 ? 'disabled' : ''}>
        <i class="fas fa-angle-right"></i>
      </button>
    `);
    
    buttons.push(`
      <button class="btn-sm" data-rm-page="${totalPages - 1}" ${this.currentPage >= totalPages - 1 ? 'disabled' : ''}>
        <i class="fas fa-angles-right"></i>
      </button>
    `);

    pagination.innerHTML = buttons.join('');
  },

  changePage(page) {
    this.currentPage = page;
    this.renderLogs();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  },

  async loadRoutes() {
    try {
      const data = await get('/api/routes/routes');
      
      const tbody = document.getElementById('routeRoutesBody');
      if (!tbody) return;
      
      if (data.success && data.routes && data.routes.length > 0) {
        tbody.innerHTML = data.routes.map(route => {
          const methodClass = this.getMethodClass(route.method);
          const registered = new Date(route.registeredAt).toLocaleString();
          const lastReq = route.lastRequest ? new Date(route.lastRequest).toLocaleString() : 'Never';
          
          return `
            <tr>
              <td><span class="badge ${methodClass}">${h(route.method)}</span></td>
              <td><code>${h(route.path)}</code></td>
              <td><small>${registered}</small></td>
              <td><span class="badge">${route.requestCount || 0}</span></td>
              <td><small>${lastReq}</small></td>
            </tr>
          `;
        }).join('');
      } else {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; padding: 2rem; color: var(--text-secondary);">No routes seen yet. Send traffic through the Symbiote proxy and the routes it serves appear here.</td></tr>';
      }
    } catch (error) {
      console.error('[RouteMonitor] Failed to load routes:', error);
      const tbody = document.getElementById('routeRoutesBody');
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; padding: 2rem; color: var(--danger);">Failed to load routes</td></tr>';
      }
    }
  },

  switchTab(tab) {
    this.currentTab = tab;
    
    document.querySelectorAll('#page-routes .tab-btn').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tab);
    });
    
    document.getElementById('routeTabLogs').classList.toggle('active', tab === 'logs');
    document.getElementById('routeTabRoutes').classList.toggle('active', tab === 'routes');
    
    if (tab === 'routes') {
      this.loadRoutes();
    } else {
      this.loadLogs();
    }
  },

  applyFilters() {
    this.currentPage = 0;
    this.loadLogs();
  },

  async viewLog(id) {
    try {
      const data = await get(`/api/routes/logs/${encodeURIComponent(id)}`);
      
      if (data.success && data.log) {
        const log = data.log;
        const details = `
Request Details
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Time: ${new Date(log.timestamp).toLocaleString()}
Method: ${log.method}
Path: ${log.fullUrl}
IP: ${log.ip}
User Agent: ${log.userAgent}

Risk Score: ${log.riskScore}
Threat Level: ${log.threatLevel}
Blocked: ${log.blocked ? 'YES' : 'NO'}
Status Code: ${log.statusCode}

Query Params: ${JSON.stringify(log.query, null, 2)}

Service: ${log.service || '-'}
Rules: ${(log.anomalies || []).join(', ') || 'none'}
        `.trim();
        
        alert(details);
      }
    } catch (error) {
      console.error('[RouteMonitor] Failed to load log details:', error);
      alert('Failed to load log details');
    }
  },

  getMethodClass(method) {
    const classes = {
      'GET': 'badge-success',
      'POST': 'badge-primary',
      'PUT': 'badge-warning',
      'DELETE': 'badge-danger',
      'PATCH': 'badge-info',
      'USE': 'badge-info',
    };
    return classes[method] || 'badge';
  },

  getRiskClass(score) {
    if (score >= 90) return 'badge-danger';
    if (score >= 70) return 'badge-warning';
    if (score >= 50) return 'badge-info';
    return 'badge-success';
  },

  truncate(str, len) {
    return str && str.length > len ? str.substring(0, len) + '...' : str;
  }
};

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => {
    window.RouteMonitor.init();
  });
} else {
  window.RouteMonitor.init();
}

})();
