"use strict";

/**
 * @file @tip-protocol/node/src/db/odd-rows.js
 * @description Rows a table cannot hold exactly as they are in memory: a text too long for
 * its column, a character the database refuses, a number of the wrong kind, a missing value
 * where one is required. Such a row is kept whole, as JSON, in the table `odd_rows`, and is
 * read back from there, so what a node holds after a restart is what it held before.
 *
 * What a column can hold is read from the database itself at boot, so there is no list of
 * columns to keep in step with the migrations.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

const crypto = require("crypto");
const { isPlain } = require("../lib/db-text");

const TABLE = "odd_rows";
// An index entry has a size limit (about 2,700 bytes in Postgres), whatever its column allows.
const INDEXED_TEXT_BYTES = 2000;
const INDEXED_TEXT = new Set(["owner_heads.entity_key"]);
const INT4_MAX = 2147483647;

function _kind(type) {
  const t = String(type || "").toLowerCase();
  if (/char|text|clob/.test(t)) return "text";
  if (/bigint|int8/.test(t)) return "bigint";
  if (/int/.test(t)) return "int";
  if (/double|float8|^float$/.test(t)) return "double";
  return null;   // not checked
}

class OddRows {
  constructor() {
    this._cols = new Map();   // table -> { column: { kind, max, nullable } }
    this._rows = new Map();   // table -> Map(key -> row)
  }

  // Made here and not by a migration: Knex refuses to start on a database that lists a
  // migration the running release does not have, and going back a release must stay possible.
  async load(knex, tables) {
    if (!(await knex.schema.hasTable(TABLE))) {
      await knex.schema.createTable(TABLE, (t) => {
        t.string("table_name", 64).notNullable();
        t.string("row_key", 64).notNullable();
        t.text("row_json", "longtext").notNullable();
        t.primary(["table_name", "row_key"]);
      });
    }
    for (const table of tables) {
      const info = await knex(table).columnInfo();
      const cols = {};
      for (const [name, c] of Object.entries(info)) {
        const kind = _kind(c.type);
        let max = kind === "text" && Number(c.maxLength) > 0 ? Number(c.maxLength) : Infinity;
        if (INDEXED_TEXT.has(`${table}.${name}`)) max = INDEXED_TEXT_BYTES;
        cols[name] = { kind, max, nullable: c.nullable !== false };
      }
      this._cols.set(table, cols);
    }
    this._rows.clear();
    for (const r of await knex(TABLE).select("*")) this._of(r.table_name).set(r.row_key, _parse(r.row_json));
  }

  _of(table) {
    let m = this._rows.get(table);
    if (!m) { m = new Map(); this._rows.set(table, m); }
    return m;
  }

  // The same whatever order the key columns are named in.
  static key(pks, row) {
    return crypto.createHash("sha256").update(JSON.stringify([...pks].sort().map((c) => row[c]))).digest("hex");
  }

  has(table) { const m = this._rows.get(table); return !!m && m.size > 0; }
  get(table, key) { const m = this._rows.get(table); return m && m.get(key); }
  // Copies: the caller's rows go on to live in the in-memory store.
  all(table) { const m = this._rows.get(table); return m ? [...m.values()].map((r) => ({ ...r })) : []; }

  /**
   * The first column of `row` its table cannot hold exactly, or null. A `whole` row must
   * have every column: one read back from here lost those that were undefined.
   */
  misfit(table, row, whole = false) {
    const cols = this._cols.get(table);
    if (!cols) return null;
    for (const name of Object.keys(whole ? cols : row)) {
      const c = cols[name];
      if (c && !_fits(c, row[name])) return name;
    }
    return null;
  }

  async put(k, table, key, row) {
    const row_json = JSON.stringify(row);
    await k(TABLE).where({ table_name: table, row_key: key }).del();
    await k(TABLE).insert({ table_name: table, row_key: key, row_json });
    this._of(table).set(key, _parse(row_json));
  }

  /** Leaves it out of memory only. */
  forget(table, key) { this._rows.get(table)?.delete(key); }

  async remove(k, table, key) {
    const m = this._rows.get(table);
    if (!m || !m.has(key)) return;
    await k(TABLE).where({ table_name: table, row_key: key }).del();
    m.delete(key);
  }

  async removeWhere(k, table, test) {
    if (!this.has(table)) return;
    for (const [key, row] of [...this._rows.get(table)]) if (test(row)) await this.remove(k, table, key);
  }

  /** Rows on disk per table, for the check of memory against the database. */
  async counts(k) {
    const out = {};
    for (const r of await k(TABLE).select("table_name").count({ n: "*" }).groupBy("table_name")) out[r.table_name] = Number(r.n);
    return out;
  }
}

// Bytes are written as JSON writes a Buffer.
function _parse(json) {
  const row = JSON.parse(json);
  for (const [name, v] of Object.entries(row)) {
    if (v && v.type === "Buffer" && Array.isArray(v.data)) row[name] = Buffer.from(v.data);
  }
  return row;
}

function _fits(c, v) {
  if (v === undefined) return false;   // would come back as null
  if (v === null) return c.nullable;
  switch (c.kind) {
    // Counted in bytes: never less than the characters a database counts.
    case "text": return typeof v === "string" && isPlain(v) && (c.max === Infinity || Buffer.byteLength(v) <= c.max);
    case "bigint": return Number.isSafeInteger(v);
    case "int": return Number.isInteger(v) && Math.abs(v) <= INT4_MAX;
    case "double": return typeof v === "number" && Number.isFinite(v);
    default: return true;
  }
}

module.exports = { OddRows, TABLE };
