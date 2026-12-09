// Consensus-affecting. `identities.org_id_basis` is hashed into state_merkle_root
// with the strip-when-absent rule (dag.js _canonIdentity, `|| undefined`), so rows
// that never carry it keep their exact leaf and the column lands as a normal rolling
// upgrade. Only lab_issued orgs, and later ones flipped to registry, set it.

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
