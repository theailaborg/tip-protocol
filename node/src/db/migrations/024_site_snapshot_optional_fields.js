// consensus-affecting: site_snapshots is canonical state. A snapshot built from page
// fingerprints alone carries no wacz_hash or ai_signals_hash, and origin_code is the
// owner's origin statement; each is null when absent and left out of the canonical row.

"use strict";

const TABLE_NAME = "site_snapshots";
const ORIGIN_COLUMN = "origin_code";
const NOW_OPTIONAL = ["wacz_hash", "ai_signals_hash"];

exports.up = async (knex) => {
  if (!(await knex.schema.hasTable(TABLE_NAME))) return;
  if (!(await knex.schema.hasColumn(TABLE_NAME, ORIGIN_COLUMN))) {
    await knex.schema.table(TABLE_NAME, t => { t.string(ORIGIN_COLUMN, 2).nullable(); });
  }
  // An earlier 017 created these NOT NULL; 017 now creates them nullable. SQLite stores rebuild from it.
  if (knex.client.config.client === "pg") {
    for (const c of NOW_OPTIONAL) await knex.raw(`ALTER TABLE ${TABLE_NAME} ALTER COLUMN ${c} DROP NOT NULL`);
  }
};

exports.down = async (knex) => {
  if (!(await knex.schema.hasTable(TABLE_NAME))) return;
  if (await knex.schema.hasColumn(TABLE_NAME, ORIGIN_COLUMN)) {
    await knex.schema.table(TABLE_NAME, t => { t.dropColumn(ORIGIN_COLUMN); });
  }
};
