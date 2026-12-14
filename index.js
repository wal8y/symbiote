/**
 * Venom — proxy and event ingest for any HTTP backend, plus a SOC console.
 *
 *   const venom = require('venom-soc');
 *   await venom.init();
 *   app.use('/api', venom.secure({ path: '/api', app }));
 *
 * @see https://github.com/Khaledghost/venom
 */

const venom = {
  init: require('./lib/init'),
  secure: require('./lib/middleware'),
  version: require('./package.json').version,
};

module.exports = venom;
module.exports.default = venom;
