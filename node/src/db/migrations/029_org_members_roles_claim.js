// consensus-affecting: org_members.roles_claim is in the canonical row
// (strip-when-absent, so every row never changed by ORG_MEMBER_ROLES_CHANGED
// hashes as before). It holds the signed changed_at of the last role change
// applied to the membership (node 2.9.26), or null. A role change must be
// later than it, so an older public signature cannot undo a newer change.

"use strict";

const TABLE_NAME = "org_members";
const COLUMN = "roles_claim";

exports.up = async (knex) => {
  if (!(await knex.schema.hasColumn(TABLE_NAME, COLUMN))) {
    await knex.schema.table(TABLE_NAME, t => { t.bigInteger(COLUMN).nullable(); });
  }
};

exports.down = async (knex) => {
  if (await knex.schema.hasColumn(TABLE_NAME, COLUMN)) {
    await knex.schema.table(TABLE_NAME, t => { t.dropColumn(COLUMN); });
  }
};
