const { DataTypes } = require('sequelize');
const { sequelize } = require('../config/database');
const { jsonType } = require('./dbTypes');

const AiUsage = sequelize.define('AiUsage', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  scope: { type: DataTypes.STRING(16), allowNull: false },
  key: { type: DataTypes.STRING(128), allowNull: false },
  day: { type: DataTypes.STRING(10), allowNull: false },
  data: { type: jsonType(), allowNull: true },
}, {
  tableName: 'ai_usage',
  indexes: [{ unique: true, fields: ['scope', 'key', 'day'] }],
});

module.exports = AiUsage;
