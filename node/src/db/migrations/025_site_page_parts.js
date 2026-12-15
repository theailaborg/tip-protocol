// node-local: per page version, where each part's index rows are stored and the hash a later
// version compares to reuse them. Replaces 022's one pointer per page, which existing pages
// keep as their text part with no hash: the next snapshot indexes them once, then reuses.

"use strict";

const TABLE = "site_page_part";
const PAGE = "site_page";
const IDX_STORE = "idx_site_page_part_store";
const IDX_SNAPSHOT = "idx_site_page_part_snapshot";
const IDX_PAGE_INDEX_KEY = "idx_site_page_index_key";

async function _indexExists(knex, name) {
  const client = knex.client.config.client;
  try {
    if (client === "better-sqlite3" || client === "sqlite3") {
      const r = await knex.raw("SELECT 1 AS x FROM sqlite_master WHERE type='index' AND name = ?", [name]);
      return Array.isArray(r) ? r.length > 0 : !!(r && r.length);
    }
    if (client === "pg") {
      const r = await knex.raw("SELECT 1 FROM pg_class WHERE relkind='i' AND relname = ?", [name]);
      return r.rowCount > 0 || (r.rows && r.rows.length > 0);
    }
    if (client === "mysql2" || client === "mysql") {
      const r = await knex.raw("SELECT 1 FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ?", [name]);
      const rows = Array.isArray(r) ? r[0] : r;
      return !!(rows && rows.length);
    }
    if (client === "mssql") {
      const r = await knex.raw("SELECT 1 AS x FROM sys.indexes WHERE name = ?", [name]);
      const rows = r && (r.rows || r);
      return !!(rows && rows.length);
    }
    if (client === "oracledb") {
      const r = await knex.raw("SELECT 1 FROM user_indexes WHERE index_name = ?", [name.toUpperCase()]);
      const rows = r && (r.rows || r);
      return !!(rows && rows.length);
    }
  } catch {
    // fall through
  }
  return false;
}

exports.up = async (knex) => {
  if (!(await knex.schema.hasTable(TABLE))) {
    await knex.schema.createTable(TABLE, t => {
      t.string("page_key", 96).notNullable();
      t.string("store_key", 128).notNullable();
      t.string("part_hash", 64).nullable();
      t.string("kind", 16).notNullable();
      t.bigInteger("seq").notNullable();
      t.string("snapshot_tx", 64).notNullable();
      t.primary(["page_key", "store_key"]);
    });
  }
  if (!(await _indexExists(knex, IDX_STORE))) {
    await knex.schema.table(TABLE, t => { t.index(["store_key", "seq"], IDX_STORE); });
  }
  if (!(await _indexExists(knex, IDX_SNAPSHOT))) {
    await knex.schema.table(TABLE, t => { t.index("snapshot_tx", IDX_SNAPSHOT); });
  }
  if (!(await knex.schema.hasTable(PAGE)) || !(await knex.schema.hasColumn(PAGE, "index_key"))) return;
  await knex.raw(
    `INSERT INTO ${TABLE} (page_key, store_key, part_hash, kind, seq, snapshot_tx)
     SELECT page_key, COALESCE(index_key, page_key), NULL, 'text', seq, snapshot_tx FROM ${PAGE}
     WHERE offsite = 0 AND page_key NOT IN (SELECT page_key FROM ${TABLE})`,
  );
  if (await _indexExists(knex, IDX_PAGE_INDEX_KEY)) {
    await knex.schema.table(PAGE, t => { t.dropIndex("index_key", IDX_PAGE_INDEX_KEY); });
  }
  await knex.schema.table(PAGE, t => {
    t.dropColumn("index_key");
    t.dropColumn("index_hash");
  });
};

exports.down = async (knex) => {
  if ((await knex.schema.hasTable(PAGE)) && !(await knex.schema.hasColumn(PAGE, "index_key"))) {
    await knex.schema.table(PAGE, t => {
      t.string("index_key", 96).nullable();
      t.string("index_hash", 64).nullable();
    });
    if (await knex.schema.hasTable(TABLE)) {
      await knex.raw(
        `UPDATE ${PAGE} SET index_key = (SELECT p.store_key FROM ${TABLE} p
         WHERE p.page_key = ${PAGE}.page_key AND p.kind = 'text')`,
      );
    }
    if (!(await _indexExists(knex, IDX_PAGE_INDEX_KEY))) {
      await knex.schema.table(PAGE, t => { t.index("index_key", IDX_PAGE_INDEX_KEY); });
    }
  }
  if (await knex.schema.hasTable(TABLE)) await knex.schema.dropTable(TABLE);
};
