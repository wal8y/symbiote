(function () {
  'use strict';

  const api = (path, opts = {}) => window.apiFetch(path, { context: 'Access', ...opts });
  const send = (path, method, body) => api(path, { method, body: JSON.stringify(body || {}) });
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const toast = (msg, type) => window.GT?.toast ? window.GT.toast(msg, type || 'info') : null;
  const when = (t) => (t ? new Date(t).toLocaleString() : '—');

  let tab = 'members';
  let data = null;
  let sso = null;
  let presets = [];
  let editingProvider = null;
  let editingRole = null;
  let lastToken = null;

  function ensureLayout() {
    const page = document.getElementById('page-users');
    if (!page || page.dataset.accessReady) return page;
    page.dataset.accessReady = '1';
    const wrapper = page.querySelector('.pb-table-wrapper');
    const bar = document.createElement('div');
    bar.className = 'ac-tabs';
    bar.id = 'acTabs';
    bar.setAttribute('role', 'tablist');
    [['members', 'Members'], ['roles', 'Roles'], ['tokens', 'API tokens'], ['sso', 'Single sign-on'], ['policy', 'Security policy']].forEach(([id, label]) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.dataset.acTab = id;
      b.setAttribute('role', 'tab');
      b.textContent = label;
      bar.appendChild(b);
    });
    const addRow = page.querySelector('#addUserBtn')?.parentElement;
    if (addRow) addRow.before(bar); else page.prepend(bar);
    if (wrapper) {
      wrapper.id = 'acMembers';
      wrapper.dataset.acPanel = 'members';
      if (addRow) { addRow.dataset.acPanel = 'members'; }
      const header = wrapper.querySelector('.pb-table-header');
      if (header) {
        header.style.gridTemplateColumns = '';
        header.classList.add('ac-cols');
        header.innerHTML = '<span>Name / Email</span><span>Role</span><span>Sign-in</span><span>2FA</span><span>Last login</span><span>Actions</span>';
      }
    }
    const legacy = document.getElementById('usersGrid');
    if (legacy) {
      legacy.hidden = true;
      const grid = document.createElement('div');
      grid.id = 'acGrid';
      grid.className = 'pb-table-body';
      legacy.after(grid);
      let timer = null;
      new MutationObserver(() => {
        clearTimeout(timer);
        timer = setTimeout(loadUsers, 50);
      }).observe(legacy, { childList: true });
    }
    ['roles', 'tokens', 'sso', 'policy'].forEach((id) => {
      const panel = document.createElement('div');
      panel.className = 'card ac-panel';
      panel.dataset.acPanel = id;
      panel.id = 'acPanel-' + id;
      page.appendChild(panel);
    });
    bar.addEventListener('click', (e) => {
      const b = e.target.closest('[data-ac-tab]');
      if (b) { tab = b.dataset.acTab; render(); }
    });
    page.addEventListener('click', onClick);
    page.addEventListener('change', onChange);
    page.addEventListener('submit', onSubmit);
    return page;
  }

  function showTab() {
    document.querySelectorAll('#acTabs [data-ac-tab]').forEach((b) => {
      const on = b.dataset.acTab === tab;
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('#page-users [data-ac-panel]').forEach((p) => {
      p.hidden = p.dataset.acPanel !== tab;
    });
  }

  async function loadUsers() {
    const page = ensureLayout();
    if (!page) return;
    try {
      const [overview, providers] = await Promise.all([
        api('/api/access/overview'),
        api('/api/sso/providers'),
      ]);
      data = overview;
      sso = providers;
      if (!presets.length) presets = (await api('/api/sso/presets')).presets || [];
      render();
    } catch (err) {
      const grid = document.getElementById('acGrid');
      if (grid) grid.innerHTML = `<div class="empty-state"><p>${esc(err.message)}</p></div>`;
    }
  }

  function roleOptions(selected) {
    const opts = (data.presets || []).map((p) => `<option value="${esc(p.id)}" ${selected === p.id ? 'selected' : ''}>${esc(p.name[0].toUpperCase() + p.name.slice(1))}</option>`);
    (data.roles || []).forEach((r) => opts.push(`<option value="custom:${esc(r.id)}" ${selected === 'custom:' + r.id ? 'selected' : ''}>${esc(r.name)}</option>`));
    return opts.join('');
  }

  function render() {
    if (!data) return;
    showTab();
    if (tab === 'members') renderMembers();
    if (tab === 'roles') renderRoles();
    if (tab === 'tokens') renderTokens();
    if (tab === 'sso') renderSso();
    if (tab === 'policy') renderPolicy();
  }

  function renderMembers() {
    const grid = document.getElementById('acGrid');
    if (!grid) return;
    const users = data.users || [];
    if (!users.length) {
      grid.innerHTML = '<div class="empty-state"><p>No team members yet</p></div>';
      return;
    }
    const self = window._currentUser?.id;
    grid.innerHTML = users.map((u) => {
      const selected = u.customRole ? 'custom:' + u.customRole.id : u.role;
      const sso = (u.sso || []).map((i) => `<span class="ac-badge" title="${esc(i.subject)}">${esc(i.providerName || 'SSO')}</span>`).join('');
      const source = u.authSource === 'sso' ? '' : '<span class="ac-badge ac-dim">Password</span>';
      const glass = u.breakGlass ? '<span class="ac-badge ac-warn" title="Allowed to use a password while SSO-only mode is on">Break-glass</span>' : '';
      const mfa = u.mfaEnabled ? '<span class="ac-badge ac-ok">On</span>' : (u.authSource === 'sso' ? '<span class="ac-dim">IdP</span>' : '<span class="ac-dim">Off</span>');
      return `<div class="pb-table-row ac-cols ac-row">
        <div>
          <div class="ac-name">${esc(u.name)} ${u.active ? '' : '<span class="ac-badge ac-bad">Disabled</span>'}</div>
          <div class="ac-mono">${esc(u.email)}</div>
        </div>
        <div><select class="ac-select" data-role-user="${esc(u.id)}" aria-label="Role for ${esc(u.email)}">${roleOptions(selected)}</select></div>
        <div class="ac-badges">${source}${sso}${glass}</div>
        <div>${mfa}</div>
        <div class="ac-small">${esc(when(u.lastLoginAt))}${u.activeTokens ? `<div class="ac-dim">${u.activeTokens} token${u.activeTokens > 1 ? 's' : ''}</div>` : ''}</div>
        <div class="ac-actions">
          <button class="btn-xs" data-edit="${esc(u.id)}">Edit</button>
          ${u.mfaEnabled ? `<button class="btn-xs" data-reset-mfa="${esc(u.id)}">Reset 2FA</button>` : ''}
          ${(u.sso || []).length ? `<button class="btn-xs" data-unlink="${esc(u.id)}">Unlink SSO</button>` : ''}
          ${self === u.id ? '' : `<button class="btn-xs ac-danger" data-del="${esc(u.id)}">Del</button>`}
        </div>
      </div>`;
    }).join('');
  }

  function capChecks(name, selected, limit) {
    return (data.capabilities || []).filter((c) => !limit || limit.includes(c.id)).map((c) => `<label class="ac-cap"><input type="checkbox" name="${name}" value="${esc(c.id)}" ${selected.includes(c.id) ? 'checked' : ''}><span><strong>${esc(c.label)}</strong><small>${esc(c.description)}</small></span></label>`).join('');
  }

  function renderRoles() {
    const panel = document.getElementById('acPanel-roles');
    const capLabel = (id) => (data.capabilities.find((c) => c.id === id) || { label: id }).label;
    const builtIns = (data.presets || []).map((p) => `<tr><td><strong>${esc(p.name)}</strong> <span class="ac-badge ac-dim">built-in</span></td><td>${p.capabilities.map((c) => `<span class="ac-chip">${esc(capLabel(c))}</span>`).join('')}</td><td></td></tr>`).join('');
    const custom = (data.roles || []).map((r) => {
      const members = (data.users || []).filter((u) => u.customRole?.id === r.id).length;
      return `<tr><td><strong>${esc(r.name)}</strong><div class="ac-dim">${esc(r.description)}</div></td><td>${r.capabilities.map((c) => `<span class="ac-chip">${esc(capLabel(c))}</span>`).join('')}<div class="ac-dim">${members} member${members === 1 ? '' : 's'}</div></td><td><div class="ac-actions"><button class="btn-xs" data-edit-role="${esc(r.id)}">Edit</button><button class="btn-xs ac-danger" data-del-role="${esc(r.id)}">Delete</button></div></td></tr>`;
    }).join('');
    const r = editingRole || { name: '', description: '', capabilities: ['read_monitor'] };
    panel.innerHTML = `
      <h4 class="ac-title">Roles</h4>
      <p class="ac-note">Built-in roles are fixed. Custom roles are named capability sets; editing one updates every member at once.</p>
      <table class="ac-table"><thead><tr><th>Role</th><th>Capabilities</th><th></th></tr></thead><tbody>${builtIns}${custom}</tbody></table>
      <form id="acRoleForm" class="ac-form">
        <h4 class="ac-title">${editingRole ? 'Edit role' : 'New custom role'}</h4>
        <div class="ac-grid2">
          <label>Name<input name="name" required maxlength="48" value="${esc(r.name)}"></label>
          <label>Description<input name="description" maxlength="240" value="${esc(r.description)}"></label>
        </div>
        <div class="ac-caps">${capChecks('cap', r.capabilities)}</div>
        <div class="ac-row-actions">
          ${editingRole ? '<button type="button" class="btn-sm" data-cancel-role>Cancel</button>' : ''}
          <button type="submit" class="btn-primary btn-sm">${editingRole ? 'Save role' : 'Create role'}</button>
        </div>
      </form>`;
  }

  async function renderTokens() {
    const panel = document.getElementById('acPanel-tokens');
    panel.innerHTML = '<p class="ac-note">Loading tokens…</p>';
    const res = await api('/api/access/tokens?all=true');
    const users = data.users || [];
    const rows = (res.tokens || []).map((t) => `<tr class="${t.status !== 'active' ? 'ac-muted' : ''}">
      <td><strong>${esc(t.name)}</strong><div class="ac-mono">${esc(t.prefix ? t.prefix + '…' : '')}</div></td>
      <td class="ac-mono">${esc(t.userEmail || t.userId)}</td>
      <td>${t.scopes ? t.scopes.map((s) => `<span class="ac-chip">${esc(s)}</span>`).join('') : '<span class="ac-dim">all of the user\'s capabilities</span>'}</td>
      <td class="ac-small">${esc(t.expiresAt ? when(t.expiresAt) : 'never')}</td>
      <td class="ac-small">${esc(when(t.lastUsedAt))}</td>
      <td><span class="ac-badge ${t.status === 'active' ? 'ac-ok' : 'ac-bad'}">${esc(t.status)}</span></td>
      <td>${t.status === 'active' ? `<button class="btn-xs ac-danger" data-revoke="${esc(t.id)}">Revoke</button>` : ''}</td>
    </tr>`).join('');
    panel.innerHTML = `
      <h4 class="ac-title">API and MCP tokens</h4>
      <p class="ac-note">Tokens act as their user, limited to the chosen scopes. They are shown once when created and stored only as a hash.</p>
      ${lastToken ? `<div class="ac-secret"><div><strong>New token for ${esc(lastToken.email)}</strong> — copy it now, it will not be shown again.</div><code id="acTokenValue">${esc(lastToken.token)}</code><button class="btn-xs" type="button" data-copy-token>Copy</button></div>` : ''}
      <div class="ac-scroll"><table class="ac-table"><thead><tr><th>Name</th><th>User</th><th>Scopes</th><th>Expires</th><th>Last used</th><th>Status</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="7" class="ac-dim">No tokens yet</td></tr>'}</tbody></table></div>
      <form id="acTokenForm" class="ac-form">
        <h4 class="ac-title">New token</h4>
        <div class="ac-grid3">
          <label>User<select name="userId">${users.filter((u) => u.active).map((u) => `<option value="${esc(u.id)}" ${u.id === window._currentUser?.id ? 'selected' : ''}>${esc(u.email)}</option>`).join('')}</select></label>
          <label>Name<input name="name" maxlength="80" placeholder="CI pipeline" required></label>
          <label>Expires in days (0 = never)<input name="days" type="number" min="0" max="3650" value="90"></label>
        </div>
        <p class="ac-note">Scopes (leave all unchecked for the user's full capabilities):</p>
        <div class="ac-caps">${capChecks('scope', [])}</div>
        <div class="ac-row-actions"><button type="submit" class="btn-primary btn-sm">Create token</button></div>
      </form>`;
  }

  function providerForm() {
    const p = editingProvider || {};
    const preset = presets.find((x) => x.id === (p.preset || 'generic')) || presets[presets.length - 1] || { config: {} };
    const c = { ...(preset.config || {}), ...(p.config || {}) };
    const rules = (c.roleRules || []).concat([{ value: '', role: 'admin' }]);
    const roleSelect = (name, value) => `<select name="${name}">${roleOptions(value)}</select>`;
    return `<form id="acSsoForm" class="ac-form">
      <h4 class="ac-title">${p.id ? 'Edit provider' : 'Add identity provider'}</h4>
      <div class="ac-grid3">
        <label>Preset<select name="preset">${presets.map((x) => `<option value="${esc(x.id)}" ${x.id === preset.id ? 'selected' : ''}>${esc(x.label)}</option>`).join('')}</select></label>
        <label>Button name<input name="name" required maxlength="80" value="${esc(p.name || preset.label || '')}"></label>
        <label class="ac-check"><input type="checkbox" name="enabled" ${p.enabled === false ? '' : 'checked'}> Enabled</label>
      </div>
      <p class="ac-note" id="acPresetHint">${esc(preset.hint || '')}</p>
      <div class="ac-grid2">
        <label>Issuer URL<input name="issuer" required value="${esc(p.issuer || preset.issuer || '')}" placeholder="https://idp.example.com"></label>
        <label>Client ID<input name="clientId" required value="${esc(p.clientId || '')}"></label>
        <label>Client secret<input name="clientSecret" type="password" autocomplete="new-password" placeholder="${p.hasSecret ? 'stored encrypted; leave blank to keep' : 'leave blank for a public PKCE client'}"></label>
        <label>Scopes<input name="scopes" value="${esc(c.scopes || 'openid email profile')}"></label>
        <label>Groups claim<input name="groupsClaim" value="${esc(c.groupsClaim || 'groups')}" placeholder="groups or realm_access.roles"></label>
        <label>Default role<select name="defaultRole">${roleOptions(c.defaultRole || 'viewer')}</select></label>
        <label>Allowed email domains<input name="allowedDomains" value="${esc((c.allowedDomains || []).join(', '))}" placeholder="corp.example, example.org (empty = any)"></label>
        <label>Extra endpoint hosts<input name="extraHosts" value="${esc((c.extraHosts || []).join(', '))}" placeholder="only if token/keys live on another host"></label>
      </div>
      <p class="ac-note">Group or claim value → role (the highest matching role wins):</p>
      <div class="ac-rules">${rules.map((r, i) => `<div class="ac-rule"><input name="ruleValue${i}" value="${esc(r.value || '')}" placeholder="group or claim value"><input name="ruleClaim${i}" value="${esc(r.claim || '')}" placeholder="claim (default: groups claim)">${roleSelect('ruleRole' + i, r.role)}</div>`).join('')}</div>
      <div class="ac-flags">
        <label class="ac-check"><input type="checkbox" name="jitProvisioning" ${c.jitProvisioning === false ? '' : 'checked'}> Create accounts on first sign-in</label>
        <label class="ac-check"><input type="checkbox" name="linkByEmail" ${c.linkByEmail === false ? '' : 'checked'}> Link existing accounts by verified email</label>
        <label class="ac-check"><input type="checkbox" name="requireVerifiedEmail" ${c.requireVerifiedEmail === false ? '' : 'checked'}> Require email_verified</label>
        <label class="ac-check"><input type="checkbox" name="syncRoleOnLogin" ${c.syncRoleOnLogin === false ? '' : 'checked'}> Update role from claims at every sign-in</label>
        <label class="ac-check"><input type="checkbox" name="useUserinfo" ${c.useUserinfo ? 'checked' : ''}> Read the userinfo endpoint</label>
        <label class="ac-check"><input type="checkbox" name="tokenPost" ${c.tokenAuth === 'post' ? 'checked' : ''}> Send the client secret in the form body</label>
      </div>
      <div class="ac-row-actions">
        ${p.id ? '<button type="button" class="btn-sm" data-cancel-sso>Cancel</button>' : ''}
        <button type="submit" class="btn-primary btn-sm">${p.id ? 'Save provider' : 'Add provider'}</button>
      </div>
    </form>`;
  }

  function renderSso() {
    const panel = document.getElementById('acPanel-sso');
    const list = (sso.providers || []).map((p) => `<tr>
      <td><strong>${esc(p.name)}</strong><div class="ac-dim">${esc((presets.find((x) => x.id === p.preset) || {}).label || p.preset)}</div></td>
      <td class="ac-mono">${esc(p.issuer)}</td>
      <td>${p.linkedUsers}</td>
      <td><span class="ac-badge ${p.enabled ? 'ac-ok' : 'ac-dim'}">${p.enabled ? 'Enabled' : 'Off'}</span></td>
      <td><div class="ac-actions"><button class="btn-xs" data-test-sso="${esc(p.id)}">Test</button><button class="btn-xs" data-edit-sso="${esc(p.id)}">Edit</button><button class="btn-xs ac-danger" data-del-sso="${esc(p.id)}">Delete</button></div></td>
    </tr><tr hidden id="acTest-${esc(p.id)}"><td colspan="5" class="ac-test"></td></tr>`).join('');
    panel.innerHTML = `
      <h4 class="ac-title">Single sign-on (OpenID Connect)</h4>
      <p class="ac-note">Register this redirect URI with your identity provider:</p>
      <div class="ac-secret"><code>${esc(sso.redirectUri)}</code><button class="btn-xs" type="button" data-copy="${esc(sso.redirectUri)}">Copy</button></div>
      <table class="ac-table"><thead><tr><th>Provider</th><th>Issuer</th><th>Linked users</th><th>Status</th><th></th></tr></thead><tbody>${list || '<tr><td colspan="5" class="ac-dim">No providers yet</td></tr>'}</tbody></table>
      ${providerForm()}`;
  }

  function renderPolicy() {
    const panel = document.getElementById('acPanel-policy');
    const p = data.policy || {};
    const roles = (data.presets || []).map((r) => ({ id: r.id, name: r.name })).concat((data.roles || []).map((r) => ({ id: 'custom:' + r.id, name: r.name })));
    panel.innerHTML = `<form id="acPolicyForm" class="ac-form ac-form-flat">
      <h4 class="ac-title">Security policy</h4>
      <div class="set-row"><div><strong>SSO-only mode</strong><small>Hide the password form and reject password sign-in except for the break-glass accounts below.</small></div>
        <label class="check"><input type="checkbox" class="switch" name="ssoOnly" ${p.ssoOnly ? 'checked' : ''}> On</label></div>
      <label>Break-glass admin emails<input name="breakGlass" value="${esc((p.breakGlassEmails || []).join(', '))}" placeholder="admin@example.com"></label>
      <p class="ac-note">Local admin accounts that may still sign in with a password (and their 2FA) when SSO is down.</p>
      <p class="ac-note"><strong>Require two-factor authentication</strong> for local password accounts with these roles. Users without it enrol at their next sign-in.</p>
      <div class="ac-flags">${roles.map((r) => `<label class="ac-check"><input type="checkbox" name="mfaRole" value="${esc(r.id)}" ${(p.mfaRequiredRoles || []).includes(r.id) ? 'checked' : ''}> ${esc(r.name)}</label>`).join('')}</div>
      <label>Public console URL (optional)<input name="publicUrl" value="${esc(p.publicUrl || '')}" placeholder="https://soc.example.com"></label>
      <p class="ac-note">Used to build the SSO redirect URI behind a reverse proxy.</p>
      <div class="ac-row-actions"><button type="submit" class="btn-primary btn-sm">Save policy</button></div>
    </form>`;
  }

  function list(text) {
    return String(text || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  }

  async function onSubmit(e) {
    const form = e.target;
    if (!form.id?.startsWith('ac')) return;
    e.preventDefault();
    const f = new FormData(form);
    try {
      if (form.id === 'acRoleForm') {
        const body = { name: f.get('name'), description: f.get('description'), capabilities: f.getAll('cap') };
        if (editingRole) await send('/api/access/roles/' + encodeURIComponent(editingRole.id), 'PUT', body);
        else await send('/api/access/roles', 'POST', body);
        toast(editingRole ? 'Role saved' : 'Role created', 'success');
        editingRole = null;
        await loadUsers();
      } else if (form.id === 'acTokenForm') {
        const scopes = f.getAll('scope');
        const out = await send('/api/access/tokens', 'POST', { userId: f.get('userId'), name: f.get('name'), scopes: scopes.length ? scopes : null, expiresInDays: Number(f.get('days') || 0) });
        lastToken = { token: out.token, email: out.info?.userEmail };
        await renderTokens();
      } else if (form.id === 'acSsoForm') {
        const rules = [];
        for (let i = 0; f.has('ruleValue' + i); i++) {
          const value = String(f.get('ruleValue' + i) || '').trim();
          if (value) rules.push({ value, claim: String(f.get('ruleClaim' + i) || '').trim() || null, role: f.get('ruleRole' + i) });
        }
        const body = {
          name: f.get('name'), preset: f.get('preset'), issuer: f.get('issuer'), clientId: f.get('clientId'),
          clientSecret: f.get('clientSecret') ? f.get('clientSecret') : null,
          enabled: f.get('enabled') === 'on',
          config: {
            scopes: f.get('scopes'), groupsClaim: f.get('groupsClaim'), defaultRole: f.get('defaultRole'), roleRules: rules,
            allowedDomains: list(f.get('allowedDomains')), extraHosts: list(f.get('extraHosts')),
            jitProvisioning: f.get('jitProvisioning') === 'on', linkByEmail: f.get('linkByEmail') === 'on',
            requireVerifiedEmail: f.get('requireVerifiedEmail') === 'on', syncRoleOnLogin: f.get('syncRoleOnLogin') === 'on',
            useUserinfo: f.get('useUserinfo') === 'on', tokenAuth: f.get('tokenPost') === 'on' ? 'post' : 'basic',
            emailClaim: (editingProvider?.config?.emailClaim) || (presets.find((x) => x.id === f.get('preset'))?.config?.emailClaim) || 'email',
          },
        };
        if (editingProvider?.id) await send('/api/sso/providers/' + encodeURIComponent(editingProvider.id), 'PUT', body);
        else await send('/api/sso/providers', 'POST', body);
        toast('Identity provider saved', 'success');
        editingProvider = null;
        await loadUsers();
      } else if (form.id === 'acPolicyForm') {
        await send('/api/auth/policy', 'PUT', {
          ssoOnly: f.get('ssoOnly') === 'on', breakGlassEmails: list(f.get('breakGlass')),
          mfaRequiredRoles: f.getAll('mfaRole'), publicUrl: String(f.get('publicUrl') || '').trim() || null,
        });
        toast('Security policy saved', 'success');
        await loadUsers();
      }
    } catch (_) {}
  }

  async function onChange(e) {
    const sel = e.target.closest('[data-role-user]');
    if (sel) {
      try {
        await send('/api/access/users/' + encodeURIComponent(sel.dataset.roleUser) + '/role', 'PUT', { role: sel.value });
        toast('Role updated', 'success');
      } catch (_) {}
      await loadUsers();
      return;
    }
    if (e.target.name === 'preset' && e.target.form?.id === 'acSsoForm') {
      const preset = presets.find((x) => x.id === e.target.value);
      editingProvider = { ...(editingProvider || {}), preset: e.target.value, name: preset?.label, issuer: preset?.issuer, config: { ...(preset?.config || {}) } };
      renderSso();
    }
  }

  async function onClick(e) {
    const t = e.target.closest('button');
    if (!t) return;
    const user = (id) => (data.users || []).find((u) => u.id === id);
    try {
      if (t.dataset.edit) {
        window.openUserModal ? window.openUserModal(user(t.dataset.edit)) : null;
      } else if (t.dataset.del) {
        if (!confirm('Remove this user?')) return;
        await api('/api/auth/users/' + encodeURIComponent(t.dataset.del), { method: 'DELETE' });
        await loadUsers();
      } else if (t.dataset.resetMfa) {
        if (!confirm('Turn off two-factor authentication for this user? They will need to enrol again.')) return;
        await api('/api/access/users/' + encodeURIComponent(t.dataset.resetMfa) + '/mfa', { method: 'DELETE' });
        toast('Two-factor authentication reset', 'success');
        await loadUsers();
      } else if (t.dataset.unlink) {
        if (!confirm('Unlink single sign-on identities from this user?')) return;
        await api('/api/access/users/' + encodeURIComponent(t.dataset.unlink) + '/sso', { method: 'DELETE' });
        await loadUsers();
      } else if (t.dataset.editRole) {
        editingRole = (data.roles || []).find((r) => r.id === t.dataset.editRole) || null;
        renderRoles();
      } else if ('cancelRole' in t.dataset) {
        editingRole = null;
        renderRoles();
      } else if (t.dataset.delRole) {
        if (!confirm('Delete this role? Members keep their current capabilities.')) return;
        await api('/api/access/roles/' + encodeURIComponent(t.dataset.delRole), { method: 'DELETE' });
        await loadUsers();
      } else if (t.dataset.revoke) {
        if (!confirm('Revoke this token? Anything using it stops working immediately.')) return;
        await api('/api/access/tokens/' + encodeURIComponent(t.dataset.revoke), { method: 'DELETE' });
        toast('Token revoked', 'success');
        await renderTokens();
      } else if ('copyToken' in t.dataset) {
        await navigator.clipboard?.writeText(lastToken?.token || '');
        toast('Copied', 'success');
      } else if (t.dataset.copy) {
        await navigator.clipboard?.writeText(t.dataset.copy);
        toast('Copied', 'success');
      } else if (t.dataset.editSso) {
        editingProvider = (sso.providers || []).find((p) => p.id === t.dataset.editSso) || null;
        renderSso();
      } else if ('cancelSso' in t.dataset) {
        editingProvider = null;
        renderSso();
      } else if (t.dataset.delSso) {
        if (!confirm('Delete this provider? Linked identities are removed; accounts stay.')) return;
        await api('/api/sso/providers/' + encodeURIComponent(t.dataset.delSso), { method: 'DELETE' });
        await loadUsers();
      } else if (t.dataset.testSso) {
        const row = document.getElementById('acTest-' + t.dataset.testSso);
        const cell = row?.querySelector('td');
        if (!row || !cell) return;
        row.hidden = false;
        cell.textContent = 'Testing discovery and keys…';
        try {
          const r = await api('/api/sso/providers/' + encodeURIComponent(t.dataset.testSso) + '/test', { method: 'POST', body: '{}', silent: true });
          cell.innerHTML = `<span class="ac-badge ac-ok">OK</span> ${r.keys} signing key(s), algorithms ${esc((r.algorithms || []).join(', ') || 'unspecified')}, PKCE ${r.pkce ? 'yes' : 'not advertised'}, logout ${r.endSession ? 'supported' : 'not advertised'}`;
        } catch (err) {
          cell.innerHTML = `<span class="ac-badge ac-bad">Failed</span> ${esc(err.message)}`;
        }
      }
    } catch (_) {}
  }

  async function mountSecurityCard() {
    const page = document.getElementById('page-settings');
    if (!page || document.getElementById('acSecurity')) return;
    const card = document.createElement('div');
    card.className = 'card ac-security';
    card.id = 'acSecurity';
    const about = page.querySelector('.about-card');
    if (about) about.before(card); else page.appendChild(card);
    card.addEventListener('click', onSecurityClick);
    card.addEventListener('submit', onSecuritySubmit);
    await renderSecurity();
  }

  let secState = { enroll: null, codes: null, token: null };

  async function renderSecurity() {
    const card = document.getElementById('acSecurity');
    if (!card) return;
    let mfa = {};
    let tokens = [];
    try {
      mfa = await api('/api/auth/mfa', { silent: true });
      tokens = (await api('/api/access/tokens', { silent: true })).tokens || [];
    } catch (_) {}
    const codes = secState.codes ? `<div class="ac-secret ac-codes"><div><strong>Recovery codes</strong> — save them now. Each works once.</div><div class="ac-code-grid">${secState.codes.map((c) => `<code>${esc(c)}</code>`).join('')}</div></div>` : '';
    let mfaBlock;
    if (!mfa.eligible && mfa.authSource === 'sso') {
      mfaBlock = '<p class="ac-note">You sign in with single sign-on; two-factor authentication is handled by your identity provider.</p>';
    } else if (mfa.enabled) {
      mfaBlock = `<div class="set-row"><div><strong>Two-factor authentication</strong><small>On since ${esc(when(mfa.enabledAt))}. ${mfa.recoveryLeft} recovery code(s) left.${mfa.required ? ' Required by your role.' : ''}</small></div><span class="ac-badge ac-ok">On</span></div>
        <form id="acMfaRegen" class="ac-inline"><input name="code" placeholder="Current code" autocomplete="one-time-code" required><button class="btn-sm" type="submit">New recovery codes</button></form>
        ${mfa.required ? '' : '<form id="acMfaOff" class="ac-inline"><input name="password" type="password" placeholder="Password" required autocomplete="current-password"><input name="code" placeholder="Code" required><button class="btn-sm ac-danger" type="submit">Turn off</button></form>'}`;
    } else if (secState.enroll) {
      mfaBlock = `<div class="ac-enroll"><div class="ac-qr">${secState.enroll.qrSvg || ''}</div><div>
        <p class="ac-note">Scan with Google Authenticator, 1Password, Authy or any TOTP app, or enter the key manually:</p>
        <code class="ac-mono">${esc(secState.enroll.secret)}</code>
        <form id="acMfaConfirm" class="ac-inline"><input name="code" inputmode="numeric" placeholder="6-digit code" required autocomplete="one-time-code"><button class="btn-primary btn-sm" type="submit">Turn on</button></form></div></div>`;
    } else {
      mfaBlock = `<div class="set-row"><div><strong>Two-factor authentication</strong><small>Ask for a code from an authenticator app at sign-in.${mfa.required ? ' Your role requires it.' : ''}</small></div><button class="btn-sm" type="button" data-mfa-start>Set up</button></div>`;
    }
    const rows = tokens.map((t) => `<tr class="${t.status !== 'active' ? 'ac-muted' : ''}"><td>${esc(t.name)}</td><td>${t.scopes ? esc(t.scopes.join(', ')) : 'all'}</td><td class="ac-small">${esc(t.expiresAt ? when(t.expiresAt) : 'never')}</td><td><span class="ac-badge ${t.status === 'active' ? 'ac-ok' : 'ac-bad'}">${esc(t.status)}</span></td><td>${t.status === 'active' ? `<button class="btn-xs ac-danger" type="button" data-my-revoke="${esc(t.id)}">Revoke</button>` : ''}</td></tr>`).join('');
    card.innerHTML = `<h4 class="theme-panel-title"><i class="fas fa-lock"></i> Account security</h4>
      ${mfaBlock}${codes}
      <h4 class="ac-title" style="margin-top:14px">My API tokens</h4>
      ${secState.token ? `<div class="ac-secret"><div><strong>New token</strong> — copy it now.</div><code>${esc(secState.token)}</code></div>` : ''}
      <div class="ac-scroll"><table class="ac-table"><thead><tr><th>Name</th><th>Scopes</th><th>Expires</th><th>Status</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="ac-dim">No tokens</td></tr>'}</tbody></table></div>
      <form id="acMyToken" class="ac-inline"><input name="name" placeholder="Token name" required maxlength="80"><input name="days" type="number" min="0" max="3650" value="90" title="Expires in days (0 = never)"><button class="btn-sm" type="submit">Create token</button></form>`;
  }

  async function onSecurityClick(e) {
    const t = e.target.closest('button');
    if (!t) return;
    try {
      if ('mfaStart' in t.dataset) {
        secState.enroll = await send('/api/auth/mfa/enroll', 'POST', {});
        await renderSecurity();
      } else if (t.dataset.myRevoke) {
        await api('/api/access/tokens/' + encodeURIComponent(t.dataset.myRevoke), { method: 'DELETE' });
        await renderSecurity();
      }
    } catch (_) {}
  }

  async function onSecuritySubmit(e) {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      if (e.target.id === 'acMfaConfirm') {
        const out = await send('/api/auth/mfa/confirm', 'POST', { code: f.get('code') });
        secState = { enroll: null, codes: out.recoveryCodes, token: null };
        toast('Two-factor authentication is on', 'success');
      } else if (e.target.id === 'acMfaRegen') {
        const out = await send('/api/auth/mfa/recovery-codes', 'POST', { code: f.get('code') });
        secState.codes = out.recoveryCodes;
      } else if (e.target.id === 'acMfaOff') {
        await send('/api/auth/mfa/disable', 'POST', { password: f.get('password'), code: f.get('code') });
        secState = { enroll: null, codes: null, token: null };
        toast('Two-factor authentication is off', 'success');
      } else if (e.target.id === 'acMyToken') {
        const out = await send('/api/access/tokens', 'POST', { name: f.get('name'), expiresInDays: Number(f.get('days') || 0) });
        secState.token = out.token;
      }
      await renderSecurity();
    } catch (_) {}
  }

  window.SymbioteAccess = { loadUsers, renderSecurity };

  function hookNavigate() {
    const orig = window.navigate;
    if (typeof orig !== 'function') return setTimeout(hookNavigate, 200);
    if (orig._accessPatched) return;
    const wrapped = function (page) {
      const out = orig.apply(this, arguments);
      if (page === 'users' && window._currentUser?.role === 'admin') loadUsers();
      if (page === 'settings') renderSecurity();
      return out;
    };
    wrapped._accessPatched = true;
    wrapped._socPatched = orig._socPatched;
    window.navigate = wrapped;
  }

  function boot() {
    ensureLayout();
    mountSecurityCard();
    setTimeout(hookNavigate, 0);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
