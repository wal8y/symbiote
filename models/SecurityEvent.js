const { DataTypes } = require('sequelize');
const { sequelize } = require('../config/database');
const { jsonType } = require('./dbTypes');

const SecurityEvent = sequelize.define('SecurityEvent', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  service: { type: DataTypes.STRING(128), allowNull: false },
  method: { type: DataTypes.STRING(16), allowNull: false },
  path: { type: DataTypes.STRING(2048), allowNull: false },
  query: { type: DataTypes.STRING(2048), allowNull: true },
  status: { type: DataTypes.INTEGER, allowNull: true },
  srcIp: { type: DataTypes.STRING(64), allowNull: true },
  userId: { type: DataTypes.STRING(128), allowNull: true },
  userAgent: { type: DataTypes.STRING(512), allowNull: true },
  bodyHash: { type: DataTypes.STRING(128), allowNull: true },
  headers: { type: jsonType(), defaultValue: {} },
  blocked: { type: DataTypes.BOOLEAN, defaultValue: false },
  occurredAt: { type: DataTypes.DATE, allowNull: false },
}, {
  tableName: 'security_events',
  updatedAt: false,
  indexes: [
    { fields: ['service', 'occurredAt'] },
    { fields: ['srcIp'] },
  ],
});

module.exports = SecurityEvent;
