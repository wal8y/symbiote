const os = require('os');
const path = require('path');

function configDir(env = process.env, platform = process.platform) {
  if (env.SYMBIOTE_CONFIG_DIR) return path.resolve(env.SYMBIOTE_CONFIG_DIR);
  const home = env.HOME || env.USERPROFILE || os.homedir();
  if (platform === 'win32') return path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Symbiote');
  if (platform === 'darwin') return path.join(home, 'Library', 'Application Support', 'Symbiote');
  return path.join(env.XDG_CONFIG_HOME || path.join(home, '.config'), 'symbiote');
}

function homeDir(env = process.env) {
  if (env.SYMBIOTE_HOME) return path.resolve(env.SYMBIOTE_HOME);
  return path.join(env.HOME || env.USERPROFILE || os.homedir(), '.symbiote');
}

function appRoot() {
  return path.resolve(__dirname, '..', '..');
}

function layout(env = process.env, platform = process.platform) {
  const home = homeDir(env);
  const config = configDir(env, platform);
  const exe = platform === 'win32' ? 'symbiote.exe' : 'symbiote';
  return {
    home,
    config,
    app: appRoot(),
    stateFile: path.join(config, 'state.json'),
    backups: path.join(config, 'backups'),
    logs: path.join(home, 'logs'),
    run: path.join(home, 'run'),
    coreData: path.join(home, 'data', 'core'),
    consoleData: path.join(home, 'data', 'console'),
    keyFile: path.join(home, 'data', 'console', 'data', '.access-key.json'),
    binCandidates: [
      env.SYMBIOTE_BIN,
      path.join(home, 'bin', exe),
      path.join(appRoot(), 'rust', 'target', 'release', exe),
      path.join(appRoot(), 'rust', 'target', 'debug', exe),
    ].filter(Boolean),
  };
}

module.exports = { configDir, homeDir, appRoot, layout };
