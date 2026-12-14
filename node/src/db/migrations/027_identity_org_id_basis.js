// Consensus-affecting: hashed strip-when-absent (dag.js _canonIdentity), so rows
// without it keep their state-root leaf and the column lands as a rolling upgrade.

"use strict";

const TABLE = "identities";
const COLUMN = "org_id_basis";

exports.up = async (knex) => {
  if (!(await knex.schema.hasColumn(TABLE, COLUMN))) {
    await knex.schema.alterTable(TABLE, t => {
      t.string(COLUMN, 16).nullable();
    });
  }
};

exports.down = async (knex) => {
  if (await knex.schema.hasColumn(TABLE, COLUMN)) {
    await knex.schema.alterTable(TABLE, t => {
      t.dropColumn(COLUMN);
    });
  }
};
