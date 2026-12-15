const { DataTypes } = require('sequelize');
const { sequelize } = require('../config/database');
const { jsonType } = require('./dbTypes');

const WebhookEndpoint = sequelize.define('WebhookEndpoint', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  name: { type: DataTypes.STRING(128), allowNull: false },
  kind: { type: DataTypes.STRING(32), allowNull: false, defaultValue: 'webhook' },
  url: { type: DataTypes.STRING(2048), allowNull: false, defaultValue: '' },
  config: { type: jsonType(), defaultValue: {} },
  secret: { type: DataTypes.STRING(512), allowNull: true },
  events: { type: jsonType(), defaultValue: ['alert.created'] },
  enabled: { type: DataTypes.BOOLEAN, defaultValue: true },
}, {
  tableName: 'webhook_endpoints',
});

module.exports = WebhookEndpoint;
