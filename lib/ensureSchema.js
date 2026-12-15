const { DataTypes } = require('sequelize');

function tableNames(tables) {
  return tables.map((table) => {
    if (typeof table === 'string') return table;
    return table.tableName || table.name || '';
  });
}

async function ensureSchema(sequelize) {
  const qi = sequelize.getQueryInterface();
  const names = tableNames(await qi.showAllTables());
  if (!names.includes('alerts')) return;

  const columns = await qi.describeTable('alerts');
  if (!columns.service) {
    await qi.addColumn('alerts', 'service', {
      type: DataTypes.STRING(128),
      allowNull: true,
    });
  }

  if (!names.includes('webhook_endpoints')) return;
  const hooks = await qi.describeTable('webhook_endpoints');
  if (!hooks.kind) {
    await qi.addColumn('webhook_endpoints', 'kind', { type: DataTypes.STRING(32), allowNull: true, defaultValue: 'webhook' });
  }
  if (!hooks.config) {
    await qi.addColumn('webhook_endpoints', 'config', { type: DataTypes.JSON, allowNull: true });
  }
  if (!hooks.secret) {
    await qi.addColumn('webhook_endpoints', 'secret', { type: DataTypes.STRING(512), allowNull: true });
  }
}

module.exports = { ensureSchema };
