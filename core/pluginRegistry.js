const fs = require('fs');
const path = require('path');

class PluginRegistry {
  constructor() {
    this._plugins = new Map();
    this._hooks = {
      beforeAnalyze: [],
      afterAnalyze: [],
      onBlock: [],
      onAllow: [],
    };
  }

  register(plugin) {
    if (!plugin?.name) throw new Error('Plugin must have a name');
    if (typeof plugin?.detect !== 'function') throw new Error('Plugin must export a detect(activity, profile) function');
    this._plugins.set(plugin.name, plugin);
    console.log(`[PluginRegistry] Registered plugin: ${plugin.name} v${plugin.version || '?'}`);
    return this;
  }

  unregister(name) {
    this._plugins.delete(name);
    return this;
  }

  on(event, fn) {
    if (!this._hooks[event]) this._hooks[event] = [];
    this._hooks[event].push(fn);
    return this;
  }

  async emit(event, ...args) {
    for (const fn of (this._hooks[event] || [])) {
      try { await fn(...args); } catch (_) { }
    }
  }

  getDetectors() {
    return [...this._plugins.values()];
  }

  loadDirectory(dir) {
    if (!fs.existsSync(dir)) return;
    const files = fs.readdirSync(dir).filter(f => f.endsWith('.js'));
    for (const file of files) {
      try {
        const plugin = require(path.join(dir, file));
        if (plugin?.name && typeof plugin?.detect === 'function') {
          this.register(plugin);
        }
      } catch (e) {
        console.warn(`[PluginRegistry] Failed to load plugin ${file}:`, e.message);
      }
    }
  }

  list() {
    return [...this._plugins.values()].map(p => ({
      name: p.name,
      version: p.version || '?',
      description: p.description || '',
    }));
  }
}

const pluginRegistry = new PluginRegistry();

pluginRegistry.loadDirectory(path.join(__dirname, '..', 'plugins'));

module.exports = { pluginRegistry, PluginRegistry };
