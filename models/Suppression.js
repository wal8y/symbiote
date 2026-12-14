const { DataTypes } = require('sequelize');
const { sequelize } = require('../config/database');

const Suppression = sequelize.define('Suppression', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  service: { type: DataTypes.STRING(128), allowNull: false },
  path: { type: DataTypes.STRING(2048), allowNull: false },
  rule: { type: DataTypes.STRING(128), allowNull: false },
  expiresAt: { type: DataTypes.DATE, allowNull: true },
  note: { type: DataTypes.TEXT, allowNull: true },
  alertId: { type: DataTypes.STRING(64), allowNull: true },
}, {
  tableName: 'suppressions',
  indexes: [{ fields: ['service', 'rule'] }],
});

module.exports = Suppression;
