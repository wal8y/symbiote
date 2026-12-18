#!/usr/bin/env node
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { layout } = require('../lib/installer/paths');
const store = require('../lib/installer/state');
const proc = require('../lib/installer/processes');
const takeover = require('../lib/installer/takeover');
const service = require('../lib/installer/service');
const accessKey = require('../lib/accessKey');
const { Tui, Prompter } = require('../lib/installer/tui');
const { Wizard, installService, privileged, links, isRoot } = require('../lib/installer/wizard');

const CLI = __filename;

const HELP = `symbiote <command>

  setup        Interactive setup: discover, connect AI or MCP, create the admin, inject
               --window        open the wizard in a new themed terminal window
               --answers FILE  read answers from a JSON file
               --yes           accept defaults for anything not answered
               --dry-run       show what would change without starting or changing anything
               --plain         no full-screen mode or colours
  key          Issue a new one-time dashboard link (--ttl MINUTES, --host NAME)
  status       Show what is running and what Symbiote changed
  start        Start the core and console in the background
  stop         Stop them
  up           Run the core and console in the foreground (used by services)
  inject       Apply the saved port takeover (--dry-run, --yes)
  uninject     Undo the port takeover and other changes (--dry-run, --yes, --all)
  service      install | remove the boot service
  run | mcp    Run the core binary directly`;

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=', 2);
      if (v !== undefined) out[k] = v;
      else if (['answers', 'ttl', 'host'].includes(k)) { out[k] = argv[i + 1]; i += 1; }
      else out[k] = true;
    } else out._.push(a);
  }
  return out;
}

function requireState(L) {
  const state = store.load(L.stateFile);
  if (!state || !state.ports) {
    console.error('Symbiote is not set up yet. Run: symbiote setup');
    process.exit(1);
  }
  return state;
}

function openWindow(args) {
  const full = [process.execPath, CLI, ...args, '--hold'];
  const attempts = [];
  if (process.platform === 'linux') {
    if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return false;
    attempts.push(['x-terminal-emulator', '-T', 'Symbiote', '-e', ...full]);
    attempts.push(['gnome-terminal', '--title=Symbiote', '--', ...full]);
    attempts.push(['konsole', '-e', ...full]);
    attempts.push(['xfce4-terminal', '-T', 'Symbiote', '-x', ...full]);
    attempts.push(['kitty', '--title', 'Symbiote', ...full]);
    attempts.push(['alacritty', '-t', 'Symbiote', '-e', ...full]);
    attempts.push(['xterm', '-T', 'Symbiote', '-bg', '#07040d', '-fg', '#c084fc', '-e', ...full]);
  } else if (process.platform === 'darwin') {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-')), 'Symbiote.command');
    fs.writeFileSync(file, `#!/bin/sh\nexec ${full.map(takeover.quoteArg).join(' ')}\n`, { mode: 0o700 });
    attempts.push(['open', '-a', 'Terminal', file]);
  } else if (process.platform === 'win32') {
    attempts.push(['wt', 'new-tab', '--title', 'Symbiote', ...full]);
    attempts.push(['cmd', '/c', 'start', 'Symbiote', ...full]);
  }
  for (const cmd of attempts) {
    const r = spawnSync(process.platform === 'win32' ? 'where' : 'which', [cmd[0]], { stdio: 'ignore' });
    if (r.status !== 0) continue;
    const child = spawn(cmd[0], cmd.slice(1), { detached: true, stdio: 'ignore', windowsHide: false });
    child.on('error', () => {});
    child.unref();
    return true;
  }
  return false;
}

async function cmdSetup(args, L) {
  if (args.window && !args.hold) {
    const rest = process.argv.slice(3).filter((a) => a !== '--window');
    if (openWindow(['setup', ...rest])) {
      console.log('Opened the Symbiote setup in a new terminal window.');
      return;
    }
    console.log('No terminal window could be opened here; continuing in this terminal.');
  }
  const plain = Boolean(args.plain);
  const wizard = new Wizard(L, {
    cli: CLI,
    answers: args.answers,
    yes: args.yes,
    dryRun: args['dry-run'],
    fullscreen: plain ? false : undefined,
    recolor: plain ? false : undefined,
    motion: plain ? false : undefined,
    color: plain ? 'none' : undefined,
  });
  await wizard.run();
  if (args.hold && process.stdin.isTTY) {
    process.stdout.write('\nPress Enter to close this window.');
    await new Promise((r) => process.stdin.once('data', r));
  }
}

function cmdKey(args, L) {
  const state = requireState(L);
  if (!state.admin?.email) throw new Error('No administrator recorded. Run: symbiote setup');
  const ttl = args.ttl ? Number(args.ttl) : 15;
  if (!Number.isFinite(ttl) || ttl < 1 || ttl > 1440) throw new Error('--ttl must be between 1 and 1440 minutes');
  const issued = accessKey.issueKey({ email: state.admin.email, file: state.paths?.keyFile || L.keyFile, ttlMs: ttl * 60000 });
  if (args.host) state.publicHost = String(args.host);
  console.log(`One-time dashboard link for ${state.admin.email} (single use, expires ${issued.expiresAt}):`);
  for (const u of links(state, issued.key)) console.log(`  ${u}`);
  console.log('Any earlier link no longer works.');
}

async function probe(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(2000), redirect: 'manual' });
    return `HTTP ${r.status}`;
  } catch (err) {
    return 'down';
  }
}

async function cmdStatus(args, L) {
  const state = requireState(L);
  const pid = proc.readPid(L);
  const key = accessKey.keyStatus({ file: state.paths?.keyFile || L.keyFile });
  const lines = [
    `config      ${L.stateFile}`,
    `supervisor  ${pid ? `running (pid ${pid})` : 'not started by `symbiote start`'}`,
    `core        http://127.0.0.1:${state.ports.core}  ${await probe(`http://127.0.0.1:${state.ports.core}/api/health`)}`,
    `proxy       http://127.0.0.1:${state.ports.proxy}  ${await probe(`http://127.0.0.1:${state.ports.proxy}/health`)}`,
    `console     http://127.0.0.1:${state.ports.console}  ${await probe(`http://127.0.0.1:${state.ports.console}/api/auth/setup-status`)}`,
    `backend     ${state.backend ? `${state.backend.name} -> ${state.takeover?.plan?.upstream || state.backend.url}` : 'none'}`,
    `takeover    ${state.takeover?.applied ? `applied (${state.takeover.plan.mechanism}, port ${state.takeover.plan.publicPort} -> ${state.takeover.plan.proxyPort})` : state.takeover ? 'planned, not applied (symbiote inject)' : 'none'}`,
    `service     ${state.service?.installed ? state.service.kind : 'not installed'}`,
    `access key  ${key.active ? `one unused link, expires ${key.expiresAt}` : 'none active (symbiote key)'}`,
  ];
  for (const c of state.changes || []) lines.push(`change      ${c.kind} ${c.file} (backup ${c.backup})`);
  console.log(lines.join('\n'));
}

function plainUi(args) {
  const tui = new Tui({ fullscreen: false, motion: false });
  return { tui, prompter: new Prompter(tui, { yes: Boolean(args.yes), answers: args.yes ? { confirm: 'y' } : {} }) };
}

async function cmdInject(args, L) {
  const state = requireState(L);
  const plan = state.takeover?.plan;
  if (!plan) throw new Error('No takeover plan is saved. Run: symbiote setup');
  const { tui, prompter } = plainUi(args);
  for (const l of plan.summary) tui.line(l);
  for (const step of plan.apply) tui.code(takeover.renderStep(step, { isRoot: isRoot(), platform: plan.platform }));
  if (plan.mechanism === 'rebind') for (const l of plan.manual) tui.line(`• ${l}`);
  if (args['dry-run']) return;
  if (!(await prompter.confirm('confirm', 'Apply these changes?', false))) return;
  const run = await privileged(tui, prompter, plan.apply, { reason: 'The port takeover' });
  state.takeover = { ...state.takeover, applied: run.ok && !run.skipped, captures: run.captures, appliedAt: new Date().toISOString() };
  store.save(L.stateFile, state);
  if (state.takeover.applied) tui.ok(`port ${plan.publicPort} now flows through Symbiote`);
  else if (!run.skipped) { tui.fail(`failed at: ${run.failed}`); process.exitCode = 1; }
}

async function cmdUninject(args, L) {
  const state = requireState(L);
  const { tui, prompter } = plainUi(args);
  const dryRun = Boolean(args['dry-run']);
  const plan = state.takeover?.plan;
  const steps = state.takeover?.applied ? plan.undo : [];
  const compose = (state.changes || []).filter((c) => c.kind === 'compose');
  const removeService = Boolean(args.all) && state.service?.installed;
  if (!steps.length && !compose.length && !removeService && !args.all) {
    tui.line('Nothing to undo: no takeover is applied and no files were changed.');
    return;
  }
  tui.line('Symbiote will undo:');
  for (const s of steps) tui.code(takeover.renderStep(s, { isRoot: isRoot(), platform: plan.platform, captures: state.takeover.captures || {} }));
  for (const c of compose) tui.code(`restore ${c.file} from ${c.backup}`);
  if (removeService) for (const s of state.service.undo) tui.code(s.remove ? `remove ${s.remove}` : `${s.privileged ? 'sudo ' : ''}${s.cmd.map(takeover.quoteArg).join(' ')}`);
  if (args.all) tui.code('stop the Symbiote core and console');
  if (plan?.restore) for (const l of plan.restore) tui.line(`• ${l}`);
  if (dryRun) {
    await takeover.runSteps(steps, { dryRun: true, isRoot: isRoot(), platform: process.platform, captures: state.takeover?.captures });
    for (const c of compose) takeover.restoreBackup(c, { dryRun: true });
    tui.line('Dry run: nothing was changed.');
    return;
  }
  if (!(await prompter.confirm('confirm', 'Undo these changes?', false))) return;
  if (steps.length) {
    const run = await privileged(tui, prompter, steps, { reason: 'Removing the port takeover', captures: state.takeover.captures });
    if (run.skipped) { process.exitCode = 1; return; }
    if (!run.ok) { tui.fail(`failed at: ${run.failed}`); process.exitCode = 1; return; }
    state.takeover = { ...state.takeover, applied: false, undoneAt: new Date().toISOString() };
    tui.ok('port takeover removed');
  }
  const kept = [];
  for (const c of state.changes || []) {
    if (c.kind !== 'compose') { kept.push(c); continue; }
    const r = takeover.restoreBackup(c);
    if (r.ok) tui.ok(`restored ${c.file}; recreate the container to publish the port again`);
    else { tui.fail(`${c.file}: ${r.reason}`); kept.push(c); }
  }
  state.changes = kept;
  if (removeService) {
    for (const s of state.service.undo) {
      if (s.remove) { try { fs.unlinkSync(s.remove); } catch (_) { } continue; }
      if (s.privileged) await privileged(tui, prompter, [s], { reason: 'Removing the boot unit' });
      else await takeover.runSteps([s], { isRoot: isRoot(), platform: process.platform });
    }
    state.service = { ...state.service, installed: false };
    tui.ok('boot service removed');
  }
  if (args.all) {
    await proc.stopDetached(L);
    tui.ok('Symbiote stopped');
  }
  store.save(L.stateFile, state);
}

async function cmdService(args, L) {
  const state = requireState(L);
  const { tui, prompter } = plainUi(args);
  const sub = args._[1];
  if (sub === 'install') {
    const p = service.plan({ cli: CLI, home: L.home, config: L.config, logs: L.logs, takeover: state.takeover?.applied ? state.takeover.plan : null });
    for (const l of service.describe(p)) tui.code(l);
    if (args['dry-run'] || !(await prompter.confirm('confirm', 'Install this?', false))) return;
    const r = await installService(L, p, { tui, prompter });
    state.service = { kind: p.kind, installed: r.ok, undo: p.undo, files: p.files.map((f) => f.path), at: new Date().toISOString() };
    for (const n of p.notes) tui.note(n);
    store.save(L.stateFile, state);
    return;
  }
  if (sub === 'remove') return cmdUninject({ ...args, all: true }, L);
  throw new Error('Use: symbiote service install | remove');
}

function cmdUp(L) {
  const state = requireState(L);
  const s = proc.supervise(state, L, { onExit: (code) => process.exit(code) });
  const stop = () => s.stop();
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

async function cmdStart(L) {
  requireState(L);
  const r = proc.startDetached(L, CLI);
  console.log(r.already ? `Already running (pid ${r.pid}).` : `Started (pid ${r.pid}). Logs: ${L.logs}`);
}

function cmdBinary(args, L) {
  const state = store.load(L.stateFile);
  const binary = state?.binary || proc.resolveBinary(L);
  if (!binary) throw new Error('The symbiote core binary was not found.');
  const env = { ...process.env };
  if (state) {
    if (!env.DATA_DIR) env.DATA_DIR = L.coreData;
    if (args._[0] === 'run') Object.assign(env, proc.daemonEnv(state, L), process.env.DATA_DIR ? { DATA_DIR: process.env.DATA_DIR } : {});
  }
  const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit', env });
  child.on('exit', (code) => process.exit(code ?? 1));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const L = layout();
  const cmd = args._[0] || 'help';
  switch (cmd) {
    case 'setup': return cmdSetup(args, L);
    case 'key': return cmdKey(args, L);
    case 'status': return cmdStatus(args, L);
    case 'start': return cmdStart(L);
    case 'stop': console.log((await proc.stopDetached(L)) ? 'Stopped.' : 'Not running.'); return undefined;
    case 'up': return cmdUp(L);
    case 'inject': return cmdInject(args, L);
    case 'uninject': return cmdUninject(args, L);
    case 'service': return cmdService(args, L);
    case 'run':
    case 'mcp': return cmdBinary(args, L);
    case 'help':
    case '--help':
    case '-h': console.log(HELP); return undefined;
    default:
      console.error(`Unknown command ${cmd}\n\n${HELP}`);
      process.exitCode = 2;
      return undefined;
  }
}

main().catch((err) => {
  if (err.code === 'CANCELLED') {
    console.error('\nCancelled. Nothing further was changed.');
    process.exit(130);
  }
  console.error(`symbiote: ${err.message}`);
  process.exit(1);
});
