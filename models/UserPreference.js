const { DataTypes } = require('sequelize');
const { sequelize } = require('../config/database');
const { jsonType } = require('./dbTypes');

const UserPreference = sequelize.define('UserPreference', {
  id: {
    type: DataTypes.UUID,
    defaultValue: DataTypes.UUIDV4,
    primaryKey: true,
  },
  userId: { type: DataTypes.STRING(128), allowNull: false },
  key: { type: DataTypes.STRING(64), allowNull: false },
  value: { type: jsonType(), allowNull: true },
}, {
  tableName: 'user_preferences',
  indexes: [{ unique: true, fields: ['userId', 'key'] }],
});

module.exports = UserPreference;
