// node-local: off-DAG 32-bit PDQ key index for public content lookups (advisory,
// never in state_merkle_root). See src/perceptual/key32.js for the key layout.
//
// phash_key32: one row per (key, code). The primary key leads with
// (profile, modality, key), so a lookup is one index range read per key.
// phash_key32_state: the backfill cursor over phash_code rows written before
// this table existed, so a restart resumes where it stopped.

"use strict";

const KEYS = "phash_key32";
const STATE = "phash_key32_state";

exports.up = async (knex) => {
  if (!(await knex.schema.hasTable(KEYS))) {
    await knex.schema.createTable(KEYS, (t) => {
      t.string("profile", 64).notNullable();
      t.string("modality", 16).notNullable();
      t.bigInteger("key").notNullable();
      t.string("tip_ctid", 512).notNullable();
      t.integer("component_idx").notNullable();
      t.integer("frame").notNullable();
      t.primary(["profile", "modality", "key", "tip_ctid", "component_idx", "frame"]);
    });
  }
  if (!(await knex.schema.hasTable(STATE))) {
    await knex.schema.createTable(STATE, (t) => {
      t.integer("id").notNullable();
      t.boolean("done").notNullable().defaultTo(false);
      t.string("after_ctid", 512);
      t.integer("after_component_idx");
      t.integer("after_frame");
      t.bigInteger("rows_done").notNullable().defaultTo(0);
      t.primary(["id"]);
    });
  }
};

exports.down = async (knex) => {
  await knex.schema.dropTableIfExists(STATE);
  await knex.schema.dropTableIfExists(KEYS);
};
