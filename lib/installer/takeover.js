const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const NFT_TABLE = 'symbiote';
const PF_ANCHOR = 'com.apple/250.SymbioteTakeover';
const COMMENT = 'symbiote-takeover';
const WIN_RULE = 'Symbiote proxy';

function port(value, label) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(`${label} must be a TCP port between 1 and 65535`);
  return n;
}

function nftScript({ publicPort, proxyPort }) {
  const pub = port(publicPort, 'public port');
  const prox = port(proxyPort, 'proxy port');
  return [
    `table inet ${NFT_TABLE} {}`,
    `delete table inet ${NFT_TABLE}`,
    `table inet ${NFT_TABLE} {`,
    '\tchain prerouting {',
    '\t\ttype nat hook prerouting priority -110; policy accept;',
    `\t\tiifname != "lo" tcp dport ${pub} redirect to :${prox} comment "${COMMENT}"`,
    '\t}',
    '}',
    '',
  ].join('\n');
}

function iptablesRule(bin, action, { publicPort, proxyPort }) {
  const pub = String(port(publicPort, 'public port'));
  const prox = String(port(proxyPort, 'proxy port'));
  const where = action === 'insert' ? ['-I', 'PREROUTING', '1'] : action === 'check' ? ['-C', 'PREROUTING'] : ['-D', 'PREROUTING'];
  return [bin, '-t', 'nat', ...where, '!', '-i', 'lo', '-p', 'tcp', '--dport', pub,
    '-m', 'comment', '--comment', COMMENT, '-j', 'REDIRECT', '--to-ports', prox];
}

function pfRules({ publicPort, proxyPort }) {
  const pub = port(publicPort, 'public port');
  const prox = port(proxyPort, 'proxy port');
  return [
    `rdr pass on ! lo0 inet proto tcp from any to any port ${pub} -> 127.0.0.1 port ${prox}`,
    `rdr pass on ! lo0 inet6 proto tcp from any to any port ${pub} -> ::1 port ${prox}`,
    '',
  ].join('\n');
}

function linuxPlan({ publicPort, proxyPort, firewall = 'nft', ipv6 = true }) {
  const ports = { publicPort, proxyPort };
  if (firewall === 'nft') {
    return {
      mechanism: 'nftables',
      apply: [{ desc: `Redirect external TCP ${publicPort} to the Symbiote proxy on ${proxyPort}`, cmd: ['nft', '-f', '-'], input: nftScript(ports), privileged: true }],
      undo: [{ desc: `Remove the nftables table inet ${NFT_TABLE}`, cmd: ['nft', 'delete', 'table', 'inet', NFT_TABLE], privileged: true, optional: true }],
      verify: { cmd: ['nft', 'list', 'table', 'inet', NFT_TABLE], privileged: true },
      persist: { kind: 'nft', file: '/etc/symbiote/takeover.nft', content: nftScript(ports) },
    };
  }
  if (firewall === 'iptables') {
    const bins = ipv6 ? ['iptables', 'ip6tables'] : ['iptables'];
    return {
      mechanism: 'iptables',
      apply: bins.map((bin) => ({ desc: `${bin}: redirect external TCP ${publicPort} to ${proxyPort}`, cmd: iptablesRule(bin, 'insert', ports), privileged: true })),
      undo: bins.map((bin) => ({ desc: `${bin}: remove the Symbiote redirect`, cmd: iptablesRule(bin, 'delete', ports), privileged: true, optional: true })),
      verify: { cmd: iptablesRule('iptables', 'check', ports), privileged: true },
      persist: { kind: 'iptables', commands: bins.map((bin) => iptablesRule(bin, 'insert', ports)), stop: bins.map((bin) => iptablesRule(bin, 'delete', ports)) },
    };
  }
  throw new Error('No supported firewall found. Install nftables or iptables.');
}

function macPlan({ publicPort, proxyPort }) {
  const rules = pfRules({ publicPort, proxyPort });
  return {
    mechanism: 'pf',
    apply: [
      { desc: `Load the pf anchor ${PF_ANCHOR} that redirects TCP ${publicPort} to ${proxyPort}`, cmd: ['pfctl', '-a', PF_ANCHOR, '-f', '-'], input: rules, privileged: true },
      { desc: 'Enable pf and keep a reference token for undo', cmd: ['pfctl', '-E'], privileged: true, capture: { name: 'pfToken', pattern: 'Token\\s*:\\s*(\\d+)' } },
    ],
    undo: [
      { desc: `Flush the pf anchor ${PF_ANCHOR}`, cmd: ['pfctl', '-a', PF_ANCHOR, '-F', 'all'], privileged: true, optional: true },
      { desc: 'Release the pf enable reference taken by Symbiote', cmd: ['pfctl', '-X', '{pfToken}'], privileged: true, optional: true, requires: 'pfToken' },
    ],
    verify: { cmd: ['pfctl', '-a', PF_ANCHOR, '-s', 'nat'], privileged: true },
    persist: { kind: 'pf', file: '/etc/symbiote/takeover.pf', content: rules, anchor: PF_ANCHOR },
  };
}

function windowsPlan({ publicPort, privatePort }) {
  const pub = port(publicPort, 'public port');
  const priv = port(privatePort, 'private port');
  if (pub === priv) throw new Error('The private port must differ from the public port');
  return {
    mechanism: 'rebind',
    manual: [
      `Stop the backend and start it on 127.0.0.1:${priv} instead of port ${pub}.`,
      `Most frameworks read the port from the environment, for example: set PORT=${priv} and HOST=127.0.0.1.`,
      `Symbiote's proxy then listens on port ${pub} and forwards clean traffic to 127.0.0.1:${priv}.`,
    ],
    apply: [{
      desc: `Allow inbound TCP ${pub} to the Symbiote proxy in Windows Firewall`,
      cmd: ['netsh', 'advfirewall', 'firewall', 'add', 'rule', `name=${WIN_RULE}`, 'dir=in', 'action=allow', 'protocol=TCP', `localport=${pub}`],
      privileged: true,
      optional: true,
    }],
    undo: [{
      desc: 'Remove the Symbiote Windows Firewall rule',
      cmd: ['netsh', 'advfirewall', 'firewall', 'delete', 'rule', `name=${WIN_RULE}`],
      privileged: true,
      optional: true,
    }],
    restore: [`Move the backend back to port ${pub} after Symbiote releases it.`],
  };
}

const PORT_LINE = /^(\s*-\s*)(["']?)(?:(0\.0\.0\.0|\[::\]|::):)?(\d{1,5}):(\d{1,5})(\/tcp)?\2(\s*(?:#.*)?)$/;

function composeEdit(text, { publicPort, containerPort }) {
  const pub = port(publicPort, 'public port');
  const lines = String(text).split('\n');
  const changes = [];
  const out = lines.map((line, index) => {
    const m = PORT_LINE.exec(line);
    if (!m) return line;
    const [, lead, quote, , hostPort, target, proto = '', tail] = m;
    if (Number(hostPort) !== pub) return line;
    if (containerPort && Number(target) !== Number(containerPort)) return line;
    const q = quote || '"';
    const next = `${lead}${q}127.0.0.1:${hostPort}:${target}${proto}${q}${tail}`;
    changes.push({ line: index + 1, before: line, after: next });
    return next;
  });
  return { changed: changes.length > 0, changes, text: out.join('\n') };
}

function dockerRunAdvice({ publicPort, containerPort, name }) {
  const pub = port(publicPort, 'public port');
  const target = containerPort ? port(containerPort, 'container port') : pub;
  return [
    `Recreate ${name || 'the container'} with -p 127.0.0.1:${pub}:${target} instead of -p ${pub}:${target}`,
    'so the container is only reachable from this host and every outside request passes through Symbiote.',
  ];
}

function planTakeover(opts) {
  const { platform = process.platform, publicPort, proxyPort } = opts;
  const pub = port(publicPort, 'public port');
  let plan;
  if (platform === 'linux') {
    plan = { ...linuxPlan({ ...opts, publicPort: pub, proxyPort: port(proxyPort, 'proxy port') }), proxyPort: Number(proxyPort), upstreamPort: pub };
  } else if (platform === 'darwin') {
    plan = { ...macPlan({ publicPort: pub, proxyPort: port(proxyPort, 'proxy port') }), proxyPort: Number(proxyPort), upstreamPort: pub };
  } else if (platform === 'win32') {
    const privatePort = opts.privatePort || pub + 10000;
    plan = { ...windowsPlan({ publicPort: pub, privatePort }), proxyPort: pub, upstreamPort: Number(privatePort) };
  } else {
    throw new Error(`Port takeover is not supported on ${platform}`);
  }
  plan.platform = platform;
  plan.publicPort = pub;
  plan.upstream = `http://127.0.0.1:${plan.upstreamPort}`;
  if (opts.docker) {
    plan.docker = { ...opts.docker };
    if (opts.docker.composeFile && opts.docker.composeText != null) {
      const edit = composeEdit(opts.docker.composeText, { publicPort: pub, containerPort: opts.docker.containerPort });
      plan.docker.composeChanges = edit.changes;
      plan.docker.recreate = opts.docker.service
        ? `docker compose -f ${quoteArg(opts.docker.composeFile)} up -d ${opts.docker.service}`
        : `docker compose -f ${quoteArg(opts.docker.composeFile)} up -d`;
    } else {
      plan.docker.advice = dockerRunAdvice({ publicPort: pub, containerPort: opts.docker.containerPort, name: opts.docker.name });
    }
  }
  plan.summary = summarize(plan);
  return plan;
}

function summarize(plan) {
  const lines = [];
  if (plan.mechanism === 'rebind') {
    lines.push(`The backend moves to 127.0.0.1:${plan.upstreamPort}; Symbiote's proxy takes public port ${plan.publicPort}.`);
  } else {
    lines.push(`Outside traffic to port ${plan.publicPort} is redirected to the Symbiote proxy on port ${plan.proxyPort} (${plan.mechanism}).`);
    lines.push(`Traffic from this host is not redirected, so the proxy reaches the backend at ${plan.upstream}.`);
    lines.push('No application code or configuration changes.');
  }
  if (plan.docker?.composeChanges?.length) {
    lines.push(`Docker: ${plan.docker.composeFile} publishes the port on 127.0.0.1 only (${plan.docker.composeChanges.length} line change).`);
  } else if (plan.docker?.advice) {
    lines.push(...plan.docker.advice);
  }
  return lines;
}

function quoteArg(arg) {
  const s = String(arg);
  if (/^[\w@%+=:,./-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

function substitute(cmd, captures) {
  return cmd.map((part) => part.replace(/\{(\w+)\}/g, (_, name) => (captures[name] != null ? String(captures[name]) : `{${name}}`)));
}

function withPrivilege(cmd, step, ctx) {
  if (!step.privileged || ctx.isRoot || ctx.platform === 'win32') return cmd;
  return ['sudo', ...cmd];
}

function renderStep(step, ctx = {}) {
  const cmd = withPrivilege(substitute(step.cmd, ctx.captures || {}), step, ctx);
  const line = cmd.map(quoteArg).join(' ');
  if (step.input == null) return line;
  return `${line} <<'EOF'\n${step.input.replace(/\n$/, '')}\nEOF`;
}

function defaultExec(cmd, { input }) {
  const result = spawnSync(cmd[0], cmd.slice(1), {
    input,
    stdio: [input != null ? 'pipe' : 'inherit', 'pipe', 'pipe'],
    encoding: 'utf8',
    windowsHide: true,
  });
  return {
    status: result.error ? 127 : result.status,
    stdout: result.stdout || '',
    stderr: result.error ? result.error.message : result.stderr || '',
  };
}

async function runSteps(steps, ctx = {}) {
  const captures = { ...(ctx.captures || {}) };
  const results = [];
  const exec = ctx.exec || defaultExec;
  const log = ctx.log || (() => {});
  for (const step of steps) {
    if (step.requires && captures[step.requires] == null) {
      results.push({ step: step.desc, skipped: true });
      continue;
    }
    const cmd = withPrivilege(substitute(step.cmd, captures), step, { ...ctx, captures });
    log(step, cmd);
    if (ctx.dryRun) {
      results.push({ step: step.desc, dryRun: true, command: renderStep(step, { ...ctx, captures }) });
      continue;
    }
    const out = await exec(cmd, { input: step.input });
    const ok = out.status === 0;
    if (ok && step.capture) {
      const m = new RegExp(step.capture.pattern).exec(`${out.stdout}\n${out.stderr}`);
      if (m) captures[step.capture.name] = m[1];
    }
    results.push({ step: step.desc, ok, status: out.status, stderr: out.stderr.trim().slice(0, 500) });
    if (!ok && !step.optional) {
      return { ok: false, captures, results, failed: step.desc };
    }
  }
  return { ok: true, captures, results };
}

function applyComposeEdit(file, plan, backupDir) {
  const text = fs.readFileSync(file, 'utf8');
  const edit = composeEdit(text, { publicPort: plan.publicPort, containerPort: plan.docker?.containerPort });
  if (!edit.changed) return { changed: false };
  fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
  const backup = path.join(backupDir, `${path.basename(file)}.${Date.now()}.bak`);
  fs.copyFileSync(file, backup);
  fs.chmodSync(backup, 0o600);
  fs.writeFileSync(file, edit.text);
  return { changed: true, backup, file, changes: edit.changes };
}

function restoreBackup(change, { dryRun } = {}) {
  if (!change || !change.backup || !change.file) return { ok: false, reason: 'no backup recorded' };
  if (dryRun) return { ok: true, dryRun: true, command: `cp ${quoteArg(change.backup)} ${quoteArg(change.file)}` };
  if (!fs.existsSync(change.backup)) return { ok: false, reason: `backup ${change.backup} is missing` };
  fs.copyFileSync(change.backup, change.file);
  return { ok: true };
}

module.exports = {
  NFT_TABLE,
  PF_ANCHOR,
  COMMENT,
  nftScript,
  iptablesRule,
  pfRules,
  linuxPlan,
  macPlan,
  windowsPlan,
  composeEdit,
  planTakeover,
  renderStep,
  runSteps,
  quoteArg,
  applyComposeEdit,
  restoreBackup,
};
