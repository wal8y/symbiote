const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const { Tui, Prompter } = require('./tui');
const discovery = require('./discover');
const ai = require('./ai');
const takeover = require('./takeover');
const service = require('./service');
const proc = require('./processes');
const core = require('./core');
const store = require('./state');
const accessKey = require('../accessKey');

const STEPS = ['scan', 'intelligence', 'mark', 'admin', 'inject', 'access'];
const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

function isWindowsAdmin() {
  if (process.platform !== 'win32') return false;
  return spawnSync('net', ['session'], { stdio: 'ignore', windowsHide: true }).status === 0;
}

function which(bin) {
  const dirs = (process.env.PATH || '').split(path.delimiter).concat(['/usr/sbin', '/sbin', '/usr/local/sbin']);
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', ''] : [''];
  for (const d of dirs) for (const e of exts) {
    try { if (fs.statSync(path.join(d, bin + e)).isFile()) return path.join(d, bin + e); } catch (_) { }
  }
  return null;
}

function detectFirewall() {
  if (process.platform === 'linux') {
    if (which('nft')) return { firewall: 'nft' };
    if (which('iptables')) return { firewall: 'iptables', ipv6: Boolean(which('ip6tables')) };
    return { firewall: null };
  }
  if (process.platform === 'darwin') return { firewall: 'pf' };
  return { firewall: null };
}

function slug(text, fallback = 'backend') {
  const s = String(text || '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
  return s || fallback;
}

function lanAddress() {
  for (const list of Object.values(os.networkInterfaces())) {
    for (const a of list || []) if (a.family === 'IPv4' && !a.internal) return a.address;
  }
  return null;
}

function links(state, key) {
  const port = state.ports.console;
  const hosts = [];
  if (state.publicHost) hosts.push(state.publicHost);
  hosts.push('localhost');
  const lan = lanAddress();
  if (state.bind?.console !== '127.0.0.1' && lan && !hosts.includes(lan)) hosts.push(lan);
  return [...new Set(hosts)].map((h) => `http://${h}:${port}/symbioticdashboard?key=${key}`);
}

function mcpSnippets(state, token) {
  const bin = state.binary;
  const dataDir = state.paths.coreData;
  const json = JSON.stringify({ mcpServers: { symbiote: { command: bin, args: ['mcp'], env: { DATA_DIR: dataDir, SYMBIOTE_MCP_TOKEN: token } } } }, null, 2);
  const q = takeover.quoteArg;
  return {
    'claude-code': `claude mcp add symbiote -e DATA_DIR=${q(dataDir)} -e SYMBIOTE_MCP_TOKEN=${token} -- ${q(bin)} mcp`,
    'claude-desktop': `claude_desktop_config.json:\n${json}`,
    cursor: `.cursor/mcp.json:\n${json}`,
  };
}

function loadAnswers(file) {
  if (!file) return {};
  const text = fs.readFileSync(file, 'utf8');
  const data = JSON.parse(text);
  if (!data || typeof data !== 'object') throw new Error('The answers file must hold a JSON object');
  return data;
}

async function privileged(tui, prompter, steps, { dryRun, captures, reason }) {
  const ctx = { dryRun, isRoot: isRoot(), platform: process.platform, captures };
  const needs = steps.some((s) => s.privileged);
  if (dryRun) return takeover.runSteps(steps, ctx);
  if (needs && process.platform === 'win32' && !isWindowsAdmin()) {
    tui.warn(`${reason} needs an elevated (Run as administrator) terminal. Skipping; run the commands above from one.`);
    return { ok: false, skipped: true, captures: captures || {}, results: [] };
  }
  if (needs && process.platform !== 'win32' && !ctx.isRoot) {
    if (!which('sudo')) {
      tui.warn(`${reason} needs root and sudo is not installed. Run the commands above as root.`);
      return { ok: false, skipped: true, captures: captures || {}, results: [] };
    }
    tui.note(`${reason} needs root. sudo will ask for your password.`);
    const resume = tui.suspend();
    const v = spawnSync('sudo', ['-v'], { stdio: 'inherit' });
    resume();
    if (v.status !== 0) {
      tui.warn('sudo was not authorised. Nothing privileged was run.');
      return { ok: false, skipped: true, captures: captures || {}, results: [] };
    }
  }
  return takeover.runSteps(steps, ctx);
}

class Wizard {
  constructor(L, opts = {}) {
    this.L = L;
    this.opts = opts;
    this.tui = new Tui({ fullscreen: opts.fullscreen, recolor: opts.recolor, motion: opts.motion, color: opts.color });
    this.prompter = new Prompter(this.tui, { answers: loadAnswers(opts.answers), yes: Boolean(opts.yes) });
    this.cli = opts.cli;
    this.dryRun = Boolean(opts.dryRun);
    this.final = [];
  }

  async run() {
    const { tui } = this;
    tui.open('Symbiote');
    try {
      await this.intro();
      const state = this.initialState();
      const scan = await this.scan(state);
      const intel = await this.intelligence();
      const mark = await this.mark(state, scan, intel);
      const admin = await this.admin(state);
      await this.inject(state, { scan, intel, mark, admin });
      await this.access(state, admin, intel);
      if (tui.interactive && tui.fullscreen) {
        tui.line('');
        await this.prompter.text('done', 'Press Enter to close this screen. The link stays printed in your terminal.', { def: '' });
      }
    } finally {
      tui.close();
    }
    for (const line of this.final) process.stdout.write(`${line}\n`);
  }

  async intro() {
    const { tui } = this;
    tui.screen('scan', STEPS);
    await tui.typewrite('a symbiote is looking for a host.', 'hover', 18);
    tui.line('');
    tui.note('This wizard finds the service you want to protect, connects an AI provider or MCP client,');
    tui.note('creates your administrator, then injects Symbiote in front of the backend. Nothing changes');
    tui.note('on this machine without your yes, and `symbiote uninject` undoes everything it applies.');
    tui.line('');
  }

  initialState() {
    const existing = store.load(this.L.stateFile);
    const state = existing || { v: 1, createdAt: new Date().toISOString() };
    state.paths = { home: this.L.home, config: this.L.config, app: this.L.app, coreData: this.L.coreData, consoleData: this.L.consoleData, keyFile: this.L.keyFile, logs: this.L.logs };
    state.secrets = {
      ingestKey: state.secrets?.ingestKey || store.randomSecret(),
      coreJwt: state.secrets?.coreJwt || store.randomSecret(),
      consoleJwt: state.secrets?.consoleJwt || store.randomSecret(),
      consoleToken: state.secrets?.consoleToken || '',
      mcpToken: state.secrets?.mcpToken || '',
    };
    state.changes = state.changes || [];
    return state;
  }

  async scan(state) {
    const { tui, prompter } = this;
    const own = state.ports ? Object.values(state.ports) : [];
    const result = await tui.task('scanning listening services and containers', async (sub) => {
      sub('reading the socket table');
      const r = await discovery.discover({ exclude: own });
      sub(`${r.services.length} services via ${r.source}`);
      return r;
    });
    tui.line('');
    if (!result.services.length) tui.warn('No listening TCP services were found. You can enter a backend URL by hand.');
    for (const s of result.services) {
      const tag = s.port === result.guess.backend ? tui.paint.bold('lit', ' backend?') : s.role === 'database' ? tui.paint.bold('hover', ' database') : '';
      tui.write(`    ${tui.paint('crest', String(s.port).padStart(5))}  ${tui.paint('text', discovery.describe(s))}${tag}\n`);
    }
    tui.line('');
    const purpose = await prompter.text('purpose', 'What are you protecting? (for example "billing API")', {
      def: 'my web application',
      validate: (v) => (String(v).length > 200 ? 'Keep it under 200 characters' : null),
    });
    state.purpose = purpose;
    return result;
  }

  async intelligence() {
    const { tui, prompter } = this;
    tui.screen('intelligence', STEPS);
    tui.title('Intelligence');
    tui.note('An AI provider powers investigations and the console assistant, and marks your backend and');
    tui.note('databases in the next step. Keys are stored encrypted by the Symbiote core.');
    tui.line('');
    const options = ai.PROVIDERS.map((p) => ({ value: p.id, label: p.name, hint: p.model ? `default model ${p.model}` : 'bring your own model' }));
    options.push({ value: 'skip', label: 'Skip for now', hint: 'rule-based detection still runs' });
    const provider = await prompter.choose('provider', 'AI provider', options, 'skip');
    const out = { provider: provider === 'skip' ? null : provider };
    if (out.provider) {
      const meta = ai.findProvider(out.provider);
      if (out.provider === 'ollama' || out.provider === 'custom') {
        out.baseUrl = await prompter.text('baseUrl', 'Base URL', { def: meta.baseUrl, validate: (v) => (/^https?:\/\/\S+$/.test(v) ? null : 'Enter an http(s) URL') });
      }
      out.model = await prompter.text('model', 'Model', { def: meta.model || undefined, validate: (v) => (v ? null : 'A model name is required') });
      if (meta.needsKey) {
        out.apiKey = await prompter.secret('apiKey', `${meta.name} API key (hidden)`, { validate: (v) => (v && v.length >= 8 ? null : 'Paste the API key') });
      }
    }
    tui.line('');
    out.mcp = await prompter.choose('mcp', 'Connect an MCP client so an agent can operate Symbiote?', [
      { value: 'none', label: 'No' },
      { value: 'claude-code', label: 'Claude Code' },
      { value: 'claude-desktop', label: 'Claude Desktop' },
      { value: 'cursor', label: 'Cursor' },
      { value: 'all', label: 'Show all three' },
    ], 'none');
    return out;
  }

  async mark(state, scan, intel) {
    const { tui, prompter } = this;
    tui.screen('mark', STEPS);
    tui.title('Mark the host');
    let marks = { ...scan.guess, reason: 'port numbers, HTTP probes and process names' };
    if (intel.provider && scan.services.length) {
      try {
        const answer = await tui.task(`asking ${ai.findProvider(intel.provider).name} to mark the backend and databases`, () => ai.aiMark({
          provider: intel.provider, apiKey: intel.apiKey, model: intel.model, baseUrl: intel.baseUrl, services: scan.services, purpose: state.purpose,
        }));
        marks = { backend: answer.backend ?? marks.backend, databases: answer.databases.length ? answer.databases : marks.databases, reason: answer.reason || 'AI', by: 'ai' };
      } catch (err) {
        tui.warn(`The AI could not mark the services (${err.message}). Using the local guess.`);
      }
    }
    tui.note(`Marked by ${marks.by === 'ai' ? 'AI' : 'heuristics'}: ${marks.reason}`);
    tui.line('');

    const http = scan.services.filter((s) => s.role !== 'database').sort((a, b) => (b.score - a.score) || (a.port - b.port));
    const options = http.map((s) => ({ value: String(s.port), label: `port ${s.port}`, hint: discovery.describe(s) }));
    options.push({ value: 'url', label: 'Enter a backend URL by hand' });
    options.push({ value: 'none', label: 'No backend now', hint: 'attach one later from the console' });
    const picked = await prompter.choose('backend', 'Which service is the backend Symbiote should sit in front of?', options, marks.backend ? String(marks.backend) : 'url');
    let backend = null;
    if (picked === 'url') {
      const url = await prompter.text('backendUrl', 'Backend URL', {
        def: 'http://127.0.0.1:3000',
        validate: (v) => {
          try { const u = new URL(v); return /^https?:$/.test(u.protocol) && u.hostname ? null : 'Use http:// or https://'; } catch (_) { return 'Not a URL'; }
        },
      });
      const u = new URL(url);
      const port = Number(u.port || (u.protocol === 'https:' ? 443 : 80));
      const local = ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname);
      backend = { url: url.replace(/\/+$/, ''), port, local, service: scan.services.find((s) => s.port === port) || null };
    } else if (picked !== 'none') {
      const s = scan.services.find((x) => String(x.port) === String(picked));
      backend = { url: `http://127.0.0.1:${s.port}`, port: s.port, local: true, service: s };
    }
    if (backend) {
      const def = slug(backend.service?.container?.composeService || backend.service?.container?.name || state.purpose);
      backend.name = await prompter.text('serviceName', 'Name for this service', { def, validate: (v) => (NAME_RE.test(v) ? null : 'Use 1-64 letters, digits, dots, dashes or underscores') });
    }

    const databases = [];
    const dbServices = scan.services.filter((s) => s.role === 'database' || marks.databases.includes(s.port));
    if (dbServices.length) {
      tui.line('');
      tui.line('Databases', 'crest');
      tui.note('The database guard audits PostgreSQL and MySQL/MariaDB with a read-only session. Give it a');
      tui.note('connection string for an account you create for Symbiote, or leave it blank to skip.');
    }
    for (const s of dbServices) {
      const kind = s.db?.kind || 'unknown';
      if (!s.db?.guard) {
        tui.note(`port ${s.port}: ${s.db?.label || 'database'} is listed but not yet supported by the database guard.`);
        continue;
      }
      const dsn = await prompter.secret(`db.${s.port}`, `${s.db.label} on port ${s.port}: connection string (hidden, blank to skip)`, { def: '' });
      if (!dsn) continue;
      if (!/^(postgres(ql)?|mysql|mariadb):\/\//.test(dsn)) {
        tui.warn(`port ${s.port}: expected a postgres:// or mysql:// URL, skipping.`);
        continue;
      }
      const name = await prompter.text(`dbName.${s.port}`, 'Name for this database', { def: slug(`${backend?.name || 'app'}-${kind}`), validate: (v) => (NAME_RE.test(v) ? null : 'Use letters, digits, dots, dashes or underscores') });
      databases.push({ port: s.port, kind, name, dsn });
    }

    tui.line('');
    const ports = state.ports || {};
    const avoid = scan.services.map((s) => s.port);
    const coreDefault = ports.core || await proc.pickPort(7701, { avoid });
    const proxyDefault = ports.proxy || await proc.pickPort(8081, { avoid: [...avoid, coreDefault] });
    const consoleDefault = ports.console || await proc.pickPort(3001, { avoid: [...avoid, coreDefault, proxyDefault] });
    const portCheck = (v) => (Number.isInteger(Number(v)) && Number(v) > 0 && Number(v) < 65536 ? null : 'Enter a port number');
    state.ports = {
      core: Number(await prompter.text('ports.core', 'Core API port', { def: String(coreDefault), validate: portCheck })),
      proxy: Number(await prompter.text('ports.proxy', 'Proxy port', { def: String(proxyDefault), validate: portCheck })),
      console: Number(await prompter.text('ports.console', 'Console port', { def: String(consoleDefault), validate: portCheck })),
    };
    const bindConsole = await prompter.choose('consoleBind', 'Who can reach the console?', [
      { value: '0.0.0.0', label: 'This machine and the network', hint: 'sign-in and the one-time key still required' },
      { value: '127.0.0.1', label: 'This machine only' },
    ], state.bind?.console || '0.0.0.0');
    state.bind = { core: '0.0.0.0', console: bindConsole };
    state.backend = backend ? { name: backend.name, url: backend.url, port: backend.port, local: backend.local, container: backend.service?.container || null, public: Boolean(backend.service?.public) } : null;
    return { backend, databases };
  }

  async admin(state) {
    const { tui, prompter } = this;
    tui.screen('admin', STEPS);
    tui.title('Administrator');
    tui.note('This account signs in to the console and owns the Symbiote core.');
    tui.line('');
    const email = String(await prompter.text('adminEmail', 'Email', { def: state.admin?.email, validate: (v) => (EMAIL_RE.test(String(v || '')) ? null : 'Enter a valid email') })).toLowerCase();
    const name = await prompter.text('adminName', 'Name', { def: state.admin?.name || 'Administrator' });
    let password;
    for (;;) {
      password = await prompter.secret('adminPassword', 'Password (12+ characters, hidden)', { validate: (v) => (v && v.length >= 12 && v.length <= 128 ? null : 'Use 12 to 128 characters') });
      const again = prompter.has('adminPassword') || prompter.yes ? password : await prompter.secret('adminPassword2', 'Repeat password');
      if (again === password) break;
      tui.fail('The passwords do not match.');
    }
    state.admin = { email, name };
    return { email, name, password };
  }

  save(state) {
    if (this.dryRun) return state;
    return store.save(this.L.stateFile, state);
  }

  async inject(state, ctx) {
    const { tui, prompter } = this;
    const { intel, mark, admin } = ctx;
    tui.screen('inject', STEPS);
    await tui.typewrite('injecting symbiote...', 'crest', 45);
    tui.line('');

    const binary = state.binary && fs.existsSync(state.binary) ? state.binary : proc.resolveBinary(this.L);
    if (!binary) throw new Error('The Symbiote core binary is missing. Re-run the installer, or build it with: cargo build --release -p symbioted --manifest-path rust/Cargo.toml');
    state.binary = binary;

    const plan = this.planTakeover(state);
    if (this.dryRun) {
      tui.warn('Dry run: nothing is started and nothing on this machine changes.');
      this.showPlan(plan);
      await takeover.runSteps(plan?.apply || [], { dryRun: true, isRoot: isRoot(), platform: process.platform });
      return;
    }

    await tui.task('sealing secrets in the config directory', async () => { this.save(state); });

    const coreBase = `http://127.0.0.1:${state.ports.core}`;
    const consoleBase = `http://127.0.0.1:${state.ports.console}`;
    await proc.stopDetached(this.L);
    await tui.task('starting the symbiote core', async (sub) => {
      const started = proc.startDetached(this.L, this.cli);
      sub(`pid ${started.pid}`);
      await core.waitFor(`${coreBase}/api/health`, { timeoutMs: 90000 });
    });

    const client = new core.CoreClient(coreBase);
    await tui.task('binding the administrator to the core', async (sub) => {
      const status = await client.setupStatus();
      if (status.needs_setup) {
        sub('creating the first administrator');
        await client.bootstrap(admin);
      } else {
        sub('core already has users, signing in');
        await client.login(admin);
      }
    });
    await tui.task('minting tokens for the console and MCP', async () => {
      state.secrets.consoleToken = await client.mintToken(admin.email);
      if (intel.mcp !== 'none' || !state.secrets.mcpToken) state.secrets.mcpToken = await client.mintToken(admin.email);
      this.save(state);
    });
    if (intel.provider) {
      await tui.task(`wiring ${ai.findProvider(intel.provider).name} into the core`, () => client.setAi(intel)).catch((err) => tui.warn(`AI provider not saved: ${err.message}`));
    }
    await tui.task('linking the console to the core', async () => {
      await proc.stopDetached(this.L);
      proc.startDetached(this.L, this.cli);
      await core.waitFor(`${coreBase}/api/health`, { timeoutMs: 90000 });
      await core.waitFor(`${consoleBase}/api/auth/setup-status`, { timeoutMs: 90000, accept: (r) => r.status < 500 });
    });
    await tui.task('creating the console administrator', () => core.consoleSetup(consoleBase, admin));

    tui.line('');
    await tui.typewrite('symbiote is exploring entity...', 'crest', 45);
    tui.line('');

    if (mark.backend) {
      const upstream = plan ? plan.upstream : mark.backend.url;
      await tui.task(`attaching ${mark.backend.name} (${upstream})`, () => client.attachService({ name: mark.backend.name, upstream }));
    }
    for (const db of mark.databases) {
      await tui.task(`registering database ${db.name} and running its first audit`, () => client.attachDatabase({ name: db.name, connectionString: db.dsn }))
        .catch((err) => tui.warn(`${db.name}: ${err.message}`));
    }
    if (mark.backend) {
      const proxyBase = `http://127.0.0.1:${state.ports.proxy}`;
      const check = await tui.task('sending a clean request and an injection probe through the proxy', () => core.proxyCheck(proxyBase)).catch(() => null);
      if (check) {
        if (check.clean.upstreamReached) tui.ok(`clean request reached ${mark.backend.name} (HTTP ${check.clean.status})`);
        else tui.warn(`clean request did not reach the backend (HTTP ${check.clean.status})`);
        if (check.attack.blocked) tui.ok('SQL injection probe was blocked (HTTP 403)');
        else tui.warn(`SQL injection probe was not blocked (HTTP ${check.attack.status})`);
      }
    }

    if (plan) await this.applyTakeover(state, plan, client);
    await this.offerService(state);
    this.save(state);
  }

  planTakeover(state) {
    const b = state.backend;
    if (!b || !b.local) return null;
    const fw = detectFirewall();
    if (process.platform !== 'win32' && !fw.firewall) return null;
    let docker = null;
    if (b.container) {
      let composeText = null;
      if (b.container.composeFile) {
        try { composeText = fs.readFileSync(b.container.composeFile, 'utf8'); } catch (_) { composeText = null; }
      }
      docker = { name: b.container.name, containerPort: b.container.containerPort, service: b.container.composeService, composeFile: composeText != null ? b.container.composeFile : null, composeText };
    }
    return takeover.planTakeover({ platform: process.platform, publicPort: b.port, proxyPort: state.ports.proxy, privatePort: b.port + 10000, firewall: fw.firewall, ipv6: fw.ipv6 !== false, docker });
  }

  showPlan(plan) {
    const { tui } = this;
    if (!plan) return;
    tui.line('');
    tui.title('Port takeover');
    for (const l of plan.summary) tui.line(l);
    if (plan.manual) for (const l of plan.manual) tui.line(`• ${l}`, 'hover');
    tui.line('');
    tui.line('Commands:', 'crest');
    for (const step of plan.apply) tui.code(takeover.renderStep(step, { isRoot: isRoot(), platform: plan.platform }));
    tui.line('');
    tui.line('Undo (symbiote uninject):', 'crest');
    for (const step of plan.undo) tui.code(takeover.renderStep(step, { isRoot: isRoot(), platform: plan.platform }));
    if (plan.docker?.composeChanges?.length) {
      tui.line('');
      tui.line(`Compose change in ${plan.docker.composeFile}:`, 'crest');
      for (const c of plan.docker.composeChanges) {
        tui.code(`- ${c.before.trim()}`);
        tui.code(`+ ${c.after.trim()}`);
      }
    }
    tui.line('');
  }

  async applyTakeover(state, plan, client) {
    const { tui, prompter } = this;
    tui.screen('inject', STEPS);
    this.showPlan(plan);
    if (!state.backend.public && plan.mechanism !== 'rebind') {
      tui.note(`Port ${plan.publicPort} only listens on loopback, so the outside world cannot reach it directly.`);
    }
    const yes = await prompter.confirm('applyTakeover', `Apply the port takeover for port ${plan.publicPort} now?`, false);
    state.takeover = { plan, applied: false, decidedAt: new Date().toISOString() };
    if (!yes) {
      tui.note(`Skipped. Clients can use the proxy on port ${state.ports.proxy}; run \`symbiote inject\` to take the port later.`);
      return;
    }
    if (plan.mechanism === 'rebind') {
      for (const l of plan.manual) tui.line(`• ${l}`, 'hover');
      await prompter.confirm('backendMoved', `Is the backend now answering on 127.0.0.1:${plan.upstreamPort}?`, true);
      const free = await proc.portFree(plan.publicPort);
      if (!free) {
        tui.warn(`Port ${plan.publicPort} is still taken. Move the backend first, then run \`symbiote inject\`.`);
        return;
      }
      state.ports.proxy = plan.publicPort;
      this.save(state);
      await tui.task('moving the proxy onto the public port', async () => {
        await proc.stopDetached(this.L);
        proc.startDetached(this.L, this.cli);
        await core.waitFor(`http://127.0.0.1:${state.ports.core}/api/health`, { timeoutMs: 90000 });
        await client.attachService({ name: state.backend.name, upstream: plan.upstream });
      });
    }
    const run = await privileged(tui, prompter, plan.apply, { reason: 'The port takeover' });
    state.takeover = { plan, applied: run.ok && !run.skipped, captures: run.captures, results: run.results, appliedAt: new Date().toISOString() };
    if (state.takeover.applied) tui.ok(`port ${plan.publicPort} now flows through Symbiote`);
    else if (!run.skipped) tui.fail(`takeover failed at: ${run.failed}`);
    if (plan.docker?.composeChanges?.length) {
      const edit = await prompter.confirm('editCompose', `Edit ${plan.docker.composeFile} so the container only publishes on 127.0.0.1?`, false);
      if (edit) {
        const change = takeover.applyComposeEdit(plan.docker.composeFile, plan, this.L.backups);
        if (change.changed) {
          state.changes.push({ kind: 'compose', file: change.file, backup: change.backup, at: new Date().toISOString() });
          tui.ok(`edited ${change.file} (backup ${change.backup})`);
          tui.note(`Recreate the container to use it: ${plan.docker.recreate}`);
        }
      }
    } else if (plan.docker?.advice) {
      for (const l of plan.docker.advice) tui.note(l);
    }
    this.save(state);
  }

  async offerService(state) {
    const { tui, prompter } = this;
    let p;
    try {
      p = service.plan({ cli: this.cli, home: this.L.home, config: this.L.config, logs: this.L.logs, takeover: state.takeover?.applied ? state.takeover.plan : null });
    } catch (err) {
      tui.note(err.message);
      return;
    }
    tui.line('');
    tui.line('Keep Symbiote running after a reboot', 'crest');
    for (const l of service.describe(p)) tui.code(l);
    const yes = await prompter.confirm('installService', 'Install this now?', false);
    if (!yes) {
      tui.note('Skipped. Run `symbiote start` after a reboot, or `symbiote service install` later.');
      return;
    }
    const result = await installService(this.L, p, { tui, prompter, cli: this.cli });
    state.service = { kind: p.kind, installed: result.ok, undo: p.undo, files: p.files.map((f) => f.path), at: new Date().toISOString() };
    for (const n of p.notes) tui.note(n);
  }

  async access(state, admin, intel) {
    const { tui } = this;
    tui.screen('access', STEPS);
    if (this.dryRun) {
      tui.note('Dry run: no access key was issued.');
      return;
    }
    const issued = accessKey.issueKey({ email: admin.email, file: this.L.keyFile });
    const urls = links(state, issued.key);
    tui.title('Symbiote is attached.');
    tui.line('Open this link once to sign in. It works one time and expires in 15 minutes:', 'text');
    tui.line('');
    for (const u of urls) tui.line(u, 'crest');
    tui.line('');
    const out = this.final;
    out.push('', 'Symbiote is attached.', '', 'One-time dashboard link (single use, expires in 15 minutes):');
    for (const u of urls) out.push(`  ${u}`);
    out.push('', `Proxy:    http://localhost:${state.ports.proxy}${state.takeover?.applied ? `  (and port ${state.takeover.plan.publicPort} via takeover)` : ''}`);
    out.push(`Console:  http://localhost:${state.ports.console}`);
    out.push('New link: symbiote key    Status: symbiote status    Undo: symbiote uninject');
    if (intel.mcp && intel.mcp !== 'none' && state.secrets.mcpToken) {
      const snippets = mcpSnippets(state, state.secrets.mcpToken);
      const wanted = intel.mcp === 'all' ? Object.keys(snippets) : [intel.mcp];
      out.push('', 'MCP client configuration (contains a secret token):');
      for (const k of wanted) {
        tui.line(`MCP: ${k}`, 'crest');
        tui.code(snippets[k]);
        out.push(`[${k}]`, snippets[k]);
      }
    }
    state.lastKeyIssuedAt = new Date().toISOString();
    this.save(state);
  }
}

async function installService(L, p, { tui, prompter }) {
  await proc.stopDetached(L);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-svc-'));
  const steps = [];
  for (const f of p.files) {
    if (f.privileged) {
      const tmp = path.join(tmpDir, crypto.randomBytes(4).toString('hex'));
      fs.writeFileSync(tmp, f.content, { mode: 0o644 });
      steps.push({ desc: `Create ${path.dirname(f.path)}`, cmd: ['mkdir', '-p', path.dirname(f.path)], privileged: true });
      steps.push({ desc: `Install ${f.path}`, cmd: ['install', '-m', '0644', tmp, f.path], privileged: true });
    } else {
      fs.mkdirSync(path.dirname(f.path), { recursive: true });
      fs.writeFileSync(f.path, f.content, { mode: 0o644 });
      tui.ok(`wrote ${f.path}`);
    }
  }
  if (p.files.some((f) => f.privileged) && p.kind === 'systemd') steps.push({ desc: 'Reload systemd', cmd: ['systemctl', 'daemon-reload'], privileged: true });
  const userSteps = p.apply.filter((s) => !s.privileged);
  const rootSteps = [...steps, ...p.apply.filter((s) => s.privileged)];
  const a = await takeover.runSteps(userSteps, { isRoot: isRoot(), platform: process.platform });
  const b = rootSteps.length ? await privileged(tui, prompter, rootSteps, { reason: 'Restoring the port takeover at boot' }) : { ok: true };
  fs.rmSync(tmpDir, { recursive: true, force: true });
  if (a.ok) tui.ok('Symbiote starts automatically now');
  else tui.warn(`service install failed: ${a.failed}`);
  if (!a.ok) proc.startDetached(L, require.resolve('../../bin/symbiote.js'));
  return { ok: a.ok && b.ok !== false };
}

module.exports = { Wizard, installService, privileged, detectFirewall, links, mcpSnippets, isRoot, STEPS };
