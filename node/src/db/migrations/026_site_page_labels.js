// Node-local, off-DAG. Each page keeps its own origin label (from its pack line, or the
// record's label in a legacy pack), when that label was first given and whether it was
// changed, so a later snapshot cannot relabel it outside the content rule. The site index
// is cleared so every snapshot is indexed again in seq order and the label state is built
// the same way on every node.

"use strict";

const PAGE = "site_page";
const PART = "site_page_part";
const INGEST = "site_ingest";
const INDEX_TABLES = ["perceptual_fingerprint", "minhash_band", "phash_code", "document_passage"];
const SITE_KEY_PATTERN = "site:%";

exports.up = async (knex) => {
  if (!(await knex.schema.hasTable(PAGE))) return;
  if (await knex.schema.hasColumn(PAGE, "origin_code")) return;
  await knex.schema.table(PAGE, t => {
    t.string("origin_code", 2).nullable();
    t.bigInteger("origin_at").nullable();
    t.integer("origin_changes").notNullable().defaultTo(0);
  });
  if (await knex.schema.hasTable(INGEST)) {
    await knex.schema.table(INGEST, t => {
      t.text("labels").nullable();
      t.string("site_label", 2).nullable();
    });
  }
  for (const table of INDEX_TABLES) {
    if (await knex.schema.hasTable(table)) await knex(table).where("tip_ctid", "like", SITE_KEY_PATTERN).del();
  }
  if (await knex.schema.hasTable(PART)) await knex(PART).del();
  await knex(PAGE).del();
  if (await knex.schema.hasTable(INGEST)) await knex(INGEST).del();
};

exports.down = async (knex) => {
  if (!(await knex.schema.hasTable(PAGE))) return;
  if (!(await knex.schema.hasColumn(PAGE, "origin_code"))) return;
  await knex.schema.table(PAGE, t => {
    t.dropColumn("origin_code");
    t.dropColumn("origin_at");
    t.dropColumn("origin_changes");
  });
  if ((await knex.schema.hasTable(INGEST)) && (await knex.schema.hasColumn(INGEST, "labels"))) {
    await knex.schema.table(INGEST, t => {
      t.dropColumn("labels");
      t.dropColumn("site_label");
    });
  }
};
