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
}

module.exports = { ensureSchema };
