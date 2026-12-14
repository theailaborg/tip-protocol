// consensus-affecting: org_members.extra_roles is in the canonical row
// (strip-when-absent, so rows written before this column, and every
// one-role row, hash as before). It holds a member's further roster roles
// from a signed ORG_MEMBER_INVITED, joined by ",", or null.

"use strict";

const TABLE_NAME = "org_members";
const COLUMN = "extra_roles";

exports.up = async (knex) => {
  if (!(await knex.schema.hasColumn(TABLE_NAME, COLUMN))) {
    await knex.schema.table(TABLE_NAME, t => { t.string(COLUMN, 255).nullable(); });
  }
};

exports.down = async (knex) => {
  if (await knex.schema.hasColumn(TABLE_NAME, COLUMN)) {
    await knex.schema.table(TABLE_NAME, t => { t.dropColumn(COLUMN); });
  }
};
