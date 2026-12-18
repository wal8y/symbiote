const os = require('os');
const path = require('path');
const { quoteArg } = require('./takeover');

const UNIT = 'symbiote.service';
const TAKEOVER_UNIT = 'symbiote-takeover.service';
const AGENT_LABEL = 'dev.symbiote.console';
const PF_LABEL = 'dev.symbiote.takeover';
const TASK = 'Symbiote';

function systemdQuote(arg) {
  const s = String(arg);
  return /^[\w@%+=:,./-]+$/.test(s) ? s : `"${s.replace(/(["\\])/g, '\\$1')}"`;
}

function systemdUserUnit({ node, cli, home, config }) {
  return [
    '[Unit]',
    'Description=Symbiote security console and proxy',
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    `ExecStart=${[node, cli, 'up'].map(systemdQuote).join(' ')}`,
    `Environment=${systemdQuote(`SYMBIOTE_HOME=${home}`)}`,
    `Environment=${systemdQuote(`SYMBIOTE_CONFIG_DIR=${config}`)}`,
    'Restart=on-failure',
    'RestartSec=3',
    'NoNewPrivileges=yes',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');
}

function systemdTakeoverUnit(persist) {
  const lines = ['[Unit]', 'Description=Symbiote port takeover rules', 'After=network-pre.target nftables.service', 'Before=network-online.target', '', '[Service]', 'Type=oneshot', 'RemainAfterExit=yes'];
  if (persist.kind === 'nft') {
    lines.push(`ExecStart=/usr/sbin/nft -f ${persist.file}`);
    lines.push('ExecStop=-/usr/sbin/nft delete table inet symbiote');
  } else {
    for (const cmd of persist.commands) lines.push(`ExecStart=/usr/sbin/${cmd[0]} ${cmd.slice(1).map(systemdQuote).join(' ')}`);
    for (const cmd of persist.stop) lines.push(`ExecStop=-/usr/sbin/${cmd[0]} ${cmd.slice(1).map(systemdQuote).join(' ')}`);
  }
  lines.push('', '[Install]', 'WantedBy=multi-user.target', '');
  return lines.join('\n');
}

function xml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function plist({ label, args, env = {}, logs, keepAlive = true }) {
  const envXml = Object.entries(env).map(([k, v]) => `\t\t<key>${xml(k)}</key>\n\t\t<string>${xml(v)}</string>`).join('\n');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    `\t<key>Label</key>\n\t<string>${xml(label)}</string>`,
    `\t<key>ProgramArguments</key>\n\t<array>\n${args.map((a) => `\t\t<string>${xml(a)}</string>`).join('\n')}\n\t</array>`,
    envXml ? `\t<key>EnvironmentVariables</key>\n\t<dict>\n${envXml}\n\t</dict>` : null,
    '\t<key>RunAtLoad</key>\n\t<true/>',
    keepAlive ? '\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>' : null,
    logs ? `\t<key>StandardOutPath</key>\n\t<string>${xml(logs)}</string>\n\t<key>StandardErrorPath</key>\n\t<string>${xml(logs)}</string>` : null,
    '</dict>',
    '</plist>',
    '',
  ].filter(Boolean).join('\n');
}

function windowsTaskCommand({ node, cli }) {
  return `"${node}" "${cli}" up`;
}

function plan({ platform = process.platform, node = process.execPath, cli, home, config, logs, takeover, uid = typeof process.getuid === 'function' ? process.getuid() : 0, userHome = os.homedir() }) {
  if (platform === 'linux') {
    const unitPath = path.join(userHome, '.config', 'systemd', 'user', UNIT);
    const out = {
      kind: 'systemd',
      files: [{ path: unitPath, content: systemdUserUnit({ node, cli, home, config }), privileged: false }],
      apply: [
        { desc: 'Reload systemd user units', cmd: ['systemctl', '--user', 'daemon-reload'] },
        { desc: 'Start Symbiote now and at every login', cmd: ['systemctl', '--user', 'enable', '--now', UNIT] },
      ],
      undo: [
        { desc: 'Stop and disable the Symbiote user unit', cmd: ['systemctl', '--user', 'disable', '--now', UNIT], optional: true },
        { desc: 'Remove the unit file', remove: unitPath },
        { desc: 'Reload systemd user units', cmd: ['systemctl', '--user', 'daemon-reload'], optional: true },
      ],
      notes: [`To keep Symbiote running after you log out, run: loginctl enable-linger ${os.userInfo().username}`],
    };
    if (takeover?.persist) {
      const unitFile = `/etc/systemd/system/${TAKEOVER_UNIT}`;
      const files = [{ path: unitFile, content: systemdTakeoverUnit(takeover.persist), privileged: true }];
      if (takeover.persist.file) files.push({ path: takeover.persist.file, content: takeover.persist.content, privileged: true });
      out.files.push(...files);
      out.apply.push({ desc: 'Restore the port takeover at boot', cmd: ['systemctl', 'enable', TAKEOVER_UNIT], privileged: true });
      out.undo.unshift(
        { desc: 'Disable the boot-time takeover unit', cmd: ['systemctl', 'disable', TAKEOVER_UNIT], privileged: true, optional: true },
        ...files.map((f) => ({ desc: `Remove ${f.path}`, cmd: ['rm', '-f', f.path], privileged: true, optional: true })),
        { desc: 'Reload systemd', cmd: ['systemctl', 'daemon-reload'], privileged: true, optional: true },
      );
    }
    return out;
  }
  if (platform === 'darwin') {
    const agentPath = path.join(userHome, 'Library', 'LaunchAgents', `${AGENT_LABEL}.plist`);
    const out = {
      kind: 'launchd',
      files: [{ path: agentPath, content: plist({ label: AGENT_LABEL, args: [node, cli, 'up'], env: { SYMBIOTE_HOME: home, SYMBIOTE_CONFIG_DIR: config }, logs: path.join(logs, 'launchd.log') }), privileged: false }],
      apply: [{ desc: 'Load the Symbiote launch agent', cmd: ['launchctl', 'bootstrap', `gui/${uid}`, agentPath] }],
      undo: [
        { desc: 'Unload the Symbiote launch agent', cmd: ['launchctl', 'bootout', `gui/${uid}/${AGENT_LABEL}`], optional: true },
        { desc: 'Remove the launch agent', remove: agentPath },
      ],
      notes: [],
    };
    if (takeover?.persist) {
      const daemonPath = `/Library/LaunchDaemons/${PF_LABEL}.plist`;
      const content = plist({ label: PF_LABEL, args: ['/sbin/pfctl', '-E', '-a', takeover.persist.anchor, '-f', takeover.persist.file], keepAlive: false });
      out.files.push({ path: takeover.persist.file, content: takeover.persist.content, privileged: true }, { path: daemonPath, content, privileged: true });
      out.apply.push({ desc: 'Restore the pf redirect at boot', cmd: ['launchctl', 'bootstrap', 'system', daemonPath], privileged: true, optional: true });
      out.undo.unshift(
        { desc: 'Unload the boot-time pf daemon', cmd: ['launchctl', 'bootout', `system/${PF_LABEL}`], privileged: true, optional: true },
        { desc: `Remove ${daemonPath}`, cmd: ['rm', '-f', daemonPath, takeover.persist.file], privileged: true, optional: true },
      );
    }
    return out;
  }
  if (platform === 'win32') {
    return {
      kind: 'schtasks',
      files: [],
      apply: [{ desc: 'Start Symbiote at logon with a scheduled task', cmd: ['schtasks', '/Create', '/TN', TASK, '/SC', 'ONLOGON', '/RL', 'LIMITED', '/TR', windowsTaskCommand({ node, cli }), '/F'] }],
      undo: [{ desc: 'Remove the scheduled task', cmd: ['schtasks', '/Delete', '/TN', TASK, '/F'], optional: true }],
      notes: ['To run Symbiote as a Windows service before anyone logs on, wrap the same command with a service manager such as NSSM:', `nssm install Symbiote ${windowsTaskCommand({ node, cli })}`],
    };
  }
  throw new Error(`Service install is not supported on ${platform}`);
}

function describe(p) {
  const lines = [];
  for (const f of p.files) lines.push(`write ${f.path}${f.privileged ? ' (as root)' : ''}`);
  for (const s of p.apply) lines.push(`${s.privileged ? 'sudo ' : ''}${s.cmd.map(quoteArg).join(' ')}`);
  return lines;
}

module.exports = { UNIT, TAKEOVER_UNIT, AGENT_LABEL, PF_LABEL, TASK, systemdUserUnit, systemdTakeoverUnit, plist, plan, describe };
