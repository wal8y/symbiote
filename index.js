const venom = {
  init: require('./lib/init'),
  secure: require('./lib/middleware'),
  version: require('./package.json').version,
};

module.exports = venom;
module.exports.default = venom;
