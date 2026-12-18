const test = require('node:test');
const fs = require('fs');
const os = require('os');
const path = require('path');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'symbiote-bridge-db-'));
process.env.SQLITE_PATH = path.join(tmp, 'bridge.sqlite');

const database = require('../config/database');
database.isDbReady = () => true;
const { sequelize } = database;
require('../models');

const bridgeModule = require('../services/coreAlertBridge');
const alertService = require('../services/alertService');
const incidentService = require('../services/incidentService');
const { register } = require('./coreAlertBridge.shared');

test.before(async () => {
  await sequelize.sync();
});

test.after(async () => {
  await sequelize.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

register(test, { label: 'sqlite', alertService, incidentService, bridgeModule });
