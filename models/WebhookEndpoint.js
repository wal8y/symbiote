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
  url: { type: DataTypes.STRING(2048), allowNull: false },
  events: { type: jsonType(), defaultValue: ['alert.created'] },
  enabled: { type: DataTypes.BOOLEAN, defaultValue: true },
}, {
  tableName: 'webhook_endpoints',
});

module.exports = WebhookEndpoint;
