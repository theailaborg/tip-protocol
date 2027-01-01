/**
 * @file @tip-protocol/node/src/db/knex-adapter.js
 * @description Async Knex adapter for server-side DBs (Postgres, MariaDB, MSSQL, Oracle).
 *
 * Mirror pattern: all reads go to an in-memory MemoryStore (sync, no await
 * needed at call sites). All writes go to: (1) the mirror immediately, and
 * (2) the DB asynchronously via fire-and-forget. The only async surface is
 * migrate() which must be awaited once at startup.
 *
 * This keeps every dag.js call-site synchronous — the 27 test files that use
 * initDAG() with ":memory:" continue to work without changes.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

// MemoryStore is exported from dag.js. dag.js does NOT require knex-adapter at
// load time (only inside initDAGAsync), so by the time knex-adapter.js first
// loads, dag.js is fully cached — no circular-dep hazard.
const { key32Rows } = require("../perceptual/key32");
const { MemoryStore, _computePrevFor, _computeExpectedOwnerHead, _noteSealedTx } = require("../dag");
const { subjectTipId } = require("../tx-attribution");
const { nowMs } = require("../../../shared/time");
const { canonicalJson } = require("../../../shared/crypto");
const { SNAPSHOT_BULK_CHUNK_ROWS, BULK_INSERT_CHUNK_ROWS, UPLOAD_SESSION_STATE, TEXT_LSH, DOCUMENT_MATCH } = require("../../../shared/constants");
const { noteText } = require("../lib/db-text");
const { OddRows } = require("./odd-rows");
const { DB_WRITE_BACKPRESSURE_MS, DB_WRITE_STALL_FAIL_STOP_MS, DB_WATCHDOG_TICK_MS, DB_PARITY_PROBE_INTERVAL_MS } = require("../../../shared/local-config");

// ─── BIGINT → JS Number coercion (driver-agnostic, every Knex backend) ───────
// Every SQL driver TIP supports returns BIGINT differently in JS land:
//
//   pg:        INT8 → string  (precision-loss avoidance; JS Number can't
//                              hold 2^63 safely, so the driver punts)
//   mysql2:    BIGINT → string when supportBigNumbers is unset (same reason)
//   tedious:   BIGINT → string by default
//   oracledb:  NUMBER(19,0) → string (unless precision fits in JS safe int)
//   better-sqlite3 (used by the SQLite dag.js path, NOT Knex): INTEGER
//              → JS Number natively — no fix needed there.
//
// Every TIP bigint column carries either an epoch-ms timestamp (max ≈ 1.78e12
// — three orders of magnitude under MAX_SAFE_INTEGER) or a counter (round,
// rotation_number, consensus_index — all well below 2^32). None can ever
// approach the precision boundary, so coercing all BIGINT reads to Number is
// safe AND fixes a class of bugs where:
//   - the in-memory mirror hydrates with "1779253012162" (string) instead of
//     the integer, so `Number.isFinite(row.registered_at)` returns false in
//     the prescan-review trigger and the content is silently skipped;
//   - downstream arithmetic like `registered_at + decision_window_ms`
//     becomes a JS string concatenation ("1779253012162" + 172800000 =
//     "1779253012162172800000") instead of integer addition;
//   - the boundary timestamp middleware skips conversion (its `typeof v ===
//     "number"` value-gate rejects the string), leaking raw bigint strings
//     to API clients.
//
// Two layers of defence:
//
//   1. Driver-level type parsers / casts where the driver supports them
//      (pg setTypeParser + mysql2 connection typeCast). Zero per-row cost
//      once registered — values arrive in JS land already as Number.
//
//   2. Knex postProcessResponse fallback (_coerceBigIntRow below) catches
//      anything the driver layer missed — by-column-name allow-list so
//      it never touches VARCHAR fields that happen to contain digit-only
//      content. Universal: runs for every Knex query result regardless
//      of which driver is underneath.
//
// All TIP bigInteger columns either match the timestamp pattern (`*_at`,
// `*_at_ms`, `timestamp`, `cert_timestamp`, `last_updated`) or are explicit
// counters added to BIGINT_COLUMN_NAMES below.

// Pg-level parser — registered at module load so every pg connection
// (including the one Knex builds further down) inherits it. Idempotent:
// setTypeParser overwrites silently if called twice.
try {
  // OID 20 = int8 (bigint). Numeric literal avoids depending on the
  // pgTypes.builtins map shape.
  require("pg").types.setTypeParser(20, v => v === null ? null : Number(v));
} catch { /* pg not installed in this build — skip */ }

// Column-name allow-list for the Knex postProcessResponse fallback.
// `BIGINT_COLUMN_PATTERN` matches the codebase's timestamp naming
// conventions; `BIGINT_COLUMN_NAMES` lists extra explicit columns that
// don't follow the pattern. Together they identify exactly the columns
// declared as `t.bigInteger(...)` in the Knex schema.
const BIGINT_COLUMN_PATTERN = /^(timestamp|cert_timestamp|last_updated|.+_at|.+_at_ms)$/;
const BIGINT_COLUMN_NAMES = new Set([
  // bigInteger columns the pattern does not name
  "valid_from_ts", "valid_to_ts",
]);

const NOTE_CHARS = 2000;
const ADVISORY_QUEUE_MAX = 10000;        // writes, and
const ADVISORY_QUEUE_MAX_ROWS = 250_000; // rows of the writes that wait behind the first
const ADVISORY_WRITE_TIMEOUT_MS = 60_000;
const LOG_ROWS_MAX = 200;   // rows in one statement: a parameter for each value, and databases limit those
const LOG_BYTES_MAX = 4 * 1024 * 1024;   // and their size: a certificate can hold megabytes
const _rowBytes = (row) => Object.values(row).reduce((n, v) => n + (typeof v === "string" ? Buffer.byteLength(v) : 8), 0);

// Every table read into memory at boot (see _hydrate), with its primary key.
const PRIMARY_KEYS = {
  transactions: ["tx_id"], identities: ["tip_id"], content: ["tip_ctid"], scores: ["tip_id"], prescan_jobs: ["job_id"],
  upload_sessions: ["session_id"], dedup_registry: ["dedup_hash"], revocations: ["tip_id"], verification_providers: ["vp_id"],
  nodes: ["node_id"], entity_keys: ["entity_type", "entity_id", "valid_from_ts"], certificates: ["hash"], owner_heads: ["entity_key"],
  commits: ["round"], votes_seen: ["round", "author"], mempool: ["tx_id"], tx_rejections: ["tx_id"], dispute_details: ["evidence_hash"],
  domain_bindings: ["domain"], platform_links: ["id"], org_members: ["invite_tx_id"], pending_domain_claims: ["domain"],
  consensus_meta: ["key"], committee_history: ["rotation_number"], interests_registry: ["slug"],
  protocol_params: ["param_key", "effective_from_height"], rotation_participation: ["node_id", "rotation_number", "bucket"],
  prescan_reviews: ["review_id"],
};
const HYDRATED_TABLES = Object.keys(PRIMARY_KEYS);

function _isBigintColumn(key) {
  return BIGINT_COLUMN_PATTERN.test(key) || BIGINT_COLUMN_NAMES.has(key);
}

function _coerceBigIntRow(row) {
  if (!row || typeof row !== "object" || Array.isArray(row)) return row;
  for (const key of Object.keys(row)) {
    const v = row[key];
    if (typeof v === "string" && _isBigintColumn(key) && /^-?\d+$/.test(v)) {
      const n = Number(v);
      if (Number.isSafeInteger(n)) row[key] = n;
    } else if (typeof v === "bigint") {
      // Some drivers (mysql2 with supportBigNumbers, oracledb with
      // certain configs) return BIGINT as a JS bigint. Same safe-integer
      // guarantee — coerce to Number.
      const n = Number(v);
      if (Number.isSafeInteger(n)) row[key] = n;
    }
  }
  return row;
}

function _knexPostProcessResponse(result) {
  if (!result) return result;
  if (Array.isArray(result)) {
    for (const row of result) _coerceBigIntRow(row);
    return result;
  }
  return _coerceBigIntRow(result);
}

// mysql2 connection-level type cast: applied per-cell on the result path,
// coerces BIGINT (MYSQL_TYPE_LONGLONG = 8) to JS Number before it reaches
// the Knex layer. Mirrors the pg type parser above.
function _mysql2TypeCast(field, next) {
  if (field.type === "LONGLONG" || field.type === "BIGINT") {
    const s = field.string();
    if (s === null) return null;
    const n = Number(s);
    return Number.isSafeInteger(n) ? n : s;
  }
  return next();
}

// ─── Schema helpers ───────────────────────────────────────────────────────────
// Uses the Knex schema builder instead of raw DDL so the same code runs on
// PostgreSQL, MariaDB, MySQL, MSSQL, and Oracle without driver-specific SQL.
//
// Key decisions:
//  • ID / reference columns use string(col, 512) → VARCHAR(512), which can be
//    a primary key on every driver (raw TEXT PRIMARY KEY fails on MariaDB).
//  • Large payload columns (data, public_key, batch_data …) use text() →
//    TEXT / MEDIUMTEXT / CLOB depending on the driver.
//  • "tip_ctid" is used instead of "ctid" because PostgreSQL reserves "ctid"
//    as a system column. The adapter maps tip_ctid ↔ ctid transparently.
//  • All tables are created via Knex migrations (src/db/migrations/). migrate()
//    calls knex.migrate.latest() which is idempotent — safe to call on every boot.

function _id(t, col) { return t.string(col, 512); }
function _pk(t, col) { return t.string(col, 512).primary(); }

// Detect duplicate-key errors across the supported drivers. We need this
// because Postgres's ON CONFLICT(col) only catches conflicts on the named
// column — a violation of any OTHER unique index on the same table still
// throws. Tables like `commits` carry multiple unique constraints (PK on
// round + unique on consensus_index), so we fall back to recognising the
// generic duplicate-key signal and swallowing it for "ignore" inserts.
//
//   Postgres   error.code === "23505"
//   MariaDB    error.code === "ER_DUP_ENTRY" (1062)  — Knex passes through
//   SQLite     error.code === "SQLITE_CONSTRAINT_UNIQUE" or PRIMARYKEY
//   Oracle     ORA-00001 in message
//   SQL Server error.number 2627/2601 OR "Cannot insert duplicate key"
function _isDuplicateKeyError(err) {
  if (!err) return false;
  const code = err.code || "";
  if (code === "23505") return true;                          // postgres
  if (code === "ER_DUP_ENTRY" || err.errno === 1062) return true;  // mariadb/mysql
  if (typeof code === "string" && code.startsWith("SQLITE_CONSTRAINT")) return true;
  if (err.number === 2627 || err.number === 2601) return true;     // mssql
  const msg = err.message || "";
  return /ORA-00001/.test(msg)
    || /Cannot insert duplicate key/.test(msg)
    || /duplicate key value violates unique constraint/.test(msg);
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function _j(v) {
  try { return JSON.parse(v || "null"); } catch { return null; }
}

function _parseTxRow(row) {
  // PG returns `bigint` columns as STRING (node-pg default — JS Number
  // can't safely hold the full bigint range). Coerce to Number here so
  // the mirror has consistent numeric timestamps regardless of whether
  // a tx arrived via live saveTx (numeric) or hydrate (string). Without
  // this, the activity-feed sort hits NaN on mixed comparisons and
  // string-timestamped txs drift out of order.
  return {
    tx_id: row.tx_id,
    tx_type: row.tx_type,
    data: _j(row.data) || {},
    timestamp: row.timestamp != null ? Number(row.timestamp) : row.timestamp,
    signature: row.signature || null,
    subject_tip_id: row.subject_tip_id || null,
  };
}

function _parseCertRow(row) {
  return {
    hash: row.hash,
    round: row.round,
    author_node_id: row.author_node_id,
    batch: _j(row.batch_data) || {},
    acknowledgments: _j(row.acknowledgments) || [],
    parent_hashes: _j(row.parent_hashes) || [],
    signature: row.signature,
    timestamp: Number(row.timestamp || 0),
  };
}

function _parseCommitRow(row) {
  return {
    round: row.round,
    anchor_cert_hash: row.anchor_cert_hash,
    leader_node_id: row.leader_node_id,
    committee: _j(row.committee) || [],
    support_count: row.support_count,
    consensus_index: row.consensus_index,
    committed_at: row.committed_at,
    state_merkle_root: row.state_merkle_root,
    txs_merkle_root: row.txs_merkle_root,
    ack_signer_ids: _j(row.ack_signer_ids) || [],
    ack_signatures: _j(row.ack_signatures) || [],
    ack_signed_ats: _j(row.ack_signed_ats) || [],
    cert_timestamp: Number(row.cert_timestamp || 0),
    anchor_batch_hash: row.anchor_batch_hash || null,
  };
}

// ─── KnexAdapter ─────────────────────────────────────────────────────────────

class KnexAdapter {
  constructor(driver, config, log) {
    this.log = log || { info: () => { }, warn: () => { }, error: () => { } };
    this.mirror = new MemoryStore();

    // Map driver aliases to Knex client names
    const clientMap = { postgres: "pg", mariadb: "mysql2", mysql: "mysql2", mssql: "mssql", sqlserver: "mssql", oracle: "oracledb" };
    const client = clientMap[driver] || driver;

    let connection;
    if (config.dbUrl) {
      connection = config.dbUrl;
    } else if (driver === "oracle" || driver === "oracledb") {
      const host = config.dbHost || process.env.DB_HOST || "localhost";
      const port = config.dbPort || Number(process.env.DB_PORT || 1521);
      const svc = config.dbName || process.env.DB_NAME || "FREEPDB1";
      connection = {
        connectString: `${host}:${port}/${svc}`,
        user: config.dbUser || process.env.DB_USER || "tip",
        password: config.dbPassword || process.env.DB_PASSWORD || "",
      };
    } else if (client === "better-sqlite3") {
      // File-SQLite via Knex: a real transaction-capable backend used to
      // exercise the Knex write path (incl. runInTransaction atomicity)
      // without a server DB. Production uses pg/mysql2/mssql/oracledb above.
      connection = { filename: config.dbName || ":memory:" };
    } else {
      connection = {
        host: config.dbHost || process.env.DB_HOST || "localhost",
        port: config.dbPort || Number(process.env.DB_PORT || (driver === "postgres" ? 5432 : driver === "mssql" || driver === "sqlserver" ? 1433 : 3306)),
        database: config.dbName || process.env.DB_NAME || "tip_protocol",
        user: config.dbUser || process.env.DB_USER || "tip",
        password: config.dbPassword || process.env.DB_PASSWORD || "",
      };
      if (config.dbSsl || process.env.DB_SSL === "true") {
        connection.ssl = {
          rejectUnauthorized: config.dbSslRejectUnauthorized !== false && process.env.DB_SSL_REJECT_UNAUTHORIZED !== "false",
        };
      }
      // Driver-level BIGINT coercion for mysql2/mariadb (see _mysql2TypeCast
      // banner). The pg type parser is registered at module load; mssql
      // and oracledb fall through to the universal postProcessResponse
      // fallback wired below.
      if (client === "mysql2") {
        connection.typeCast = _mysql2TypeCast;
      }
    }

    const knex = require("knex");
    this.knex = knex({
      client,
      connection,
      useNullAsDefault: client === "better-sqlite3",
      pool: {
        min: config.dbPoolMin != null ? config.dbPoolMin : Number(process.env.DB_POOL_MIN || 2),
        // Four at least: the state, the log of the rounds and the search index write on one each, and reads need one.
        max: Math.max(4, config.dbPoolMax != null ? config.dbPoolMax : Number(process.env.DB_POOL_MAX || 10)),
      },
      acquireConnectionTimeout: 10000,
      // Universal BIGINT → Number fallback. Runs after the driver-level
      // parser / typeCast (no-op when the driver already returned Number),
      // catches mssql / oracledb / any future driver that doesn't have a
      // native hook configured. By-column-name allow-list so VARCHAR
      // fields holding digit-only content (e.g. a stringly-typed numeric
      // id) are never touched.
      postProcessResponse: _knexPostProcessResponse,
      migrations: {
        directory: require("path").join(__dirname, "migrations"),
        loadExtensions: [".js"],
      },
    });
    this._isOracleDB = (driver === "oracle" || driver === "oracledb");
    // SQL Server also doesn't support Knex's .onConflict() — use INSERT + catch duplicate-key
    this._noOnConflict = this._isOracleDB || driver === "mssql" || driver === "sqlserver";

    this._odd = new OddRows();   // rows their table cannot hold exactly
    this._advisoryChain = Promise.resolve();
    this._advisoryDepth = 0;
    this._advisoryRows = 0;
    this._ffPendingSince = [];
    this._logPendingSince = [];
    this._logLastSettledMs = 0;
    this._logGroup = null;      // writes of the log that have not begun
    this._logWaits = 0;         // the log waits for the state queue
    this._ffWaits = 0;          // the state queue waits for the log
    this._logAwaited = null;    // what the state queue already waits for
    this._dropping = new Map(); // "table|id" -> the last commit, not on disk yet, that drops this row of the log
    this._txDrops = null;
    this._ffLastSettledMs = nowMs();
    this._parityLastOkMs = 0;
    this._parityMismatchSince = 0;   // first time a still-unresolved mismatch was seen
    this._overloaded = false;   // set by the watchdog when memory outruns disk
  }

  // Write queue is behind but still draining: callers refuse new work so it
  // catches up, instead of exiting and losing the un-persisted txs.
  isPersistenceOverloaded() { return this._overloaded; }

  // Armed at node boot, not construction: constructor timers leak into test
  // and tooling processes and fail-stop them spuriously. The _ff chain
  // fail-stops on errors but a HANG runs split-brained (2026-07-10), hence both.
  startPersistenceGuards() {
    if (this._ffWatchdog) return;
    this._ffWatchdog = setInterval(() => {
      const s = this.persistenceStats();
      // Overloaded but still draining: backpressure only, never exit (exiting
      // drops the un-persisted in-memory txs, the loss we are preventing).
      this._overloaded = s.oldest_pending_ms > DB_WRITE_BACKPRESSURE_MS;
      // True wedge: nothing drained for the fail-stop window (a real hang, not
      // backlog). Only this exits, so anti-entropy resyncs from peers.
      if (s.queue_depth > 0 && s.last_settled_age_ms > DB_WRITE_STALL_FAIL_STOP_MS) {
        this.log.error(`KnexAdapter: persistence wedged, no write settled for ${Math.round(s.last_settled_age_ms / 1000)}s (queue depth ${s.queue_depth}), fail-stop`);
        process.exit(78);
      }
      if (this._overloaded) {
        this.log.warn(`KnexAdapter: persistence overloaded (queue ${s.queue_depth}, oldest ${Math.round(s.oldest_pending_ms / 1000)}s, draining), backpressure engaged`);
      }
    }, DB_WATCHDOG_TICK_MS);
    this._ffWatchdog.unref?.();
    this._parityTimer = setInterval(() => this._enqueueParityProbe(), DB_PARITY_PROBE_INTERVAL_MS);
    this._parityTimer.unref?.();
  }

  persistenceStats() {
    const now = nowMs();
    // One queue that goes on must not hide that the other hangs; one that waits for the other goes on when that does.
    const logAt = Math.max(this._logPendingSince[0] || 0, this._logLastSettledMs, this._logWaits ? this._ffLastSettledMs : 0);
    const logSettledAgeMs = this._logPendingSince.length ? now - logAt : 0;
    const ffAt = Math.max(this._ffPendingSince[0] || 0, this._ffLastSettledMs, this._ffWaits ? this._logLastSettledMs : 0);
    const ffSettledAgeMs = this._ffPendingSince.length ? now - ffAt : 0;
    return {
      queue_depth: this._ffPendingSince.length + this._logPendingSince.length,
      oldest_pending_ms: Math.max(0, ...[this._ffPendingSince, this._logPendingSince].filter((q) => q.length > 0).map((q) => now - q[0])),
      last_settled_age_ms: Math.max(ffSettledAgeMs, logSettledAgeMs),
      parity_last_ok_age_ms: this._parityLastOkMs ? now - this._parityLastOkMs : -1,
    };
  }

  // Every SMT-backed canonical table; counts catch lost or extra rows.
  _paritySnapshot() {
    return {
      transactions: this.mirror._txs.size,
      commits: this.mirror._commits.size,
      identities: this.mirror._identities.size,
      content: this.mirror._content.size,
      scores: this.mirror._scores.size,
      revocations: this.mirror._revocations.size,
      verification_providers: this.mirror._vps.size,
      nodes: this.mirror._nodes.size,
      entity_keys: this.mirror._entityKeys.size,
      interests_registry: this.mirror._interestsRegistry.size,
      prescan_reviews: this.mirror._prescanReviews.size,
      domain_bindings: this.mirror._domainBindings.size,
      owner_heads: this.mirror._ownerHeads.size,
      platform_links: this.mirror._platformLinks.size,
      org_members: this.mirror._orgMembers.size,
    };
  }

  async _parityMismatches(expected) {
    const bad = [];
    const odd = await this._odd.counts((t) => this._k(t));
    for (const [table, want] of Object.entries(expected)) {
      const row = await this._k(table).count({ n: "*" }).first();
      const got = Number(row && row.n) + (odd[table] || 0);
      if (got !== want) bad.push(`${table}(mirror=${want} db=${got})`);
    }
    return bad;
  }

  _enqueueParityProbe() {
    if (this._bulkInstall || this._txBuffer || !this.mirror) return;
    this._ff(async () => this._evaluateParity(await this._parityMismatches(this._paritySnapshot())));
  }

  // A mismatch while writes are in flight is a transient race (mirror counted a
  // write whose DB write has not landed) and self-heals. Exit only when the
  // mismatch is real: it shows at a QUIESCENT queue (no in-flight write can
  // explain it), or it never clears for the fail-stop window (backstop, matches
  // the write-stall threshold; backpressure normally forces a quiescent read
  // well before this).
  _evaluateParity(bad) {
    if (bad.length === 0) { this._parityMismatchSince = 0; this._parityLastOkMs = nowMs(); return; }
    // _ffPendingSince still holds this probe task itself, so <= 1 means no
    // pending writes remain to explain the mismatch.
    const quiescent = this._ffPendingSince.length <= 1;
    if (quiescent) {
      this.log.error(`KnexAdapter parity probe: ${bad.join(", ")} diverged at quiescent queue, memory and DB diverged, fail-stop`);
      process.exit(78);
    }
    if (!this._parityMismatchSince) this._parityMismatchSince = nowMs();
    if (nowMs() - this._parityMismatchSince > DB_WRITE_STALL_FAIL_STOP_MS) {
      this.log.error(`KnexAdapter parity probe: ${bad.join(", ")} unresolved for ${Math.round((nowMs() - this._parityMismatchSince) / 1000)}s, fail-stop`);
      process.exit(78);
    }
    this.log.warn(`KnexAdapter parity probe: ${bad.join(", ")} with ${this._ffPendingSince.length - 1} writes in flight, re-verifying`);
    setTimeout(() => {
      if (this._bulkInstall || this._txBuffer || !this.mirror) return;
      this._ff(async () => this._evaluateParity(await this._parityMismatches(this._paritySnapshot())));
    }, DB_WATCHDOG_TICK_MS).unref?.();
  }

  // ── Startup ────────────────────────────────────────────────────────────────

  /** Open one connection: tells a database that is not up yet from one that refuses a migration. */
  async connect() {
    const { client } = this.knex;
    await client.releaseConnection(await client.acquireConnection());
  }

  async migrate() {
    await this.knex.migrate.latest();
    await this._odd.load(this.knex, HYDRATED_TABLES);
    await this._dropStaleOddRows();
    await this._hydrate();
    this.log.info("KnexAdapter: schema ready, mirror hydrated");
  }

  /** The state as a start builds it, without a write: for a check on a database a node may be using. */
  async hydrateOnly() {
    if (await this.knex.schema.hasTable("odd_rows")) {
      await this._odd.load(this.knex, HYDRATED_TABLES);
      await this._dropStaleOddRows({ onDisk: false });
    }
    await this._hydrate();
  }

  // This release never leaves a row in both places. An earlier release does not know odd_rows: a row
  // it wrote while it ran on this database is the newer of the two.
  async _dropStaleOddRows({ onDisk = true } = {}) {
    for (const [table, pks] of Object.entries(PRIMARY_KEYS)) {
      for (const row of this._odd.all(table)) {
        const pk = Object.fromEntries(pks.map((c) => [c, row[c]]));
        if (this._odd.misfit(table, pk)) continue;   // no row of the table can have this key
        const key = OddRows.key(pks, row);
        const held = await this.knex(table).where(pk).first();
        if (!held || OddRows.key(pks, held) !== key) continue;
        if (onDisk) await this._odd.remove(this.knex, table, key); else this._odd.forget(table, key);
        this.log.warn(`KnexAdapter: a ${table} row was in its table and in odd_rows, the one in the table stays`);
      }
    }
  }

  async _allRows(table) {
    return [...await this.knex(table).select("*"), ...this._odd.all(table)];
  }

  async _hydrate() {
    // Transactions
    const txRows = await this._allRows("transactions");
    for (const row of txRows) {
      const tx = _parseTxRow(row);
      const subj = row.subject_tip_id || subjectTipId(tx) || null;
      this.mirror._txs.set(tx.tx_id, { ...tx, subject_tip_id: subj });
    }

    // Identities
    const idRows = await this._allRows("identities");
    for (const row of idRows) {
      let interests = [];
      if (typeof row.interests === "string" && row.interests.length > 0) {
        try { interests = JSON.parse(row.interests); } catch { interests = []; }
      }
      this.mirror._identities.set(row.tip_id, {
        ...row,
        founding: !!row.founding,
        reviewer_consent: !!row.reviewer_consent,
        juror_consent: !!row.juror_consent,
        expert_consent: !!row.expert_consent,
        interests,
      });
    }

    // Content — JSON-encoded columns (authors, extras, registered_urls) must be
    // decoded on read; the mirror expects arrays/objects, not JSON strings.
    const _decodeJson = (s, fallback) => {
      if (typeof s !== "string" || !s.length) return fallback;
      try { return JSON.parse(s); } catch { return fallback; }
    };
    const contentRows = await this._allRows("content");
    for (const row of contentRows) {
      const urls = _decodeJson(row.registered_urls, []);
      const authors = _decodeJson(row.authors, []);
      const extras = _decodeJson(row.extras, {});
      const media = _decodeJson(row.media, []);
      const mapped = {
        ...row,
        ctid: row.tip_ctid,
        prescan_flagged: !!row.prescan_flagged,
        prescan_overall_degraded: !!row.prescan_overall_degraded,
        override: !!row.override,
        registered_urls: Array.isArray(urls) ? urls : [],
        authors: Array.isArray(authors) ? authors : [],
        extras: (extras && typeof extras === "object" && !Array.isArray(extras)) ? extras : {},
        media: Array.isArray(media) ? media : [],
        media_canonical_hash: typeof row.media_canonical_hash === "string" ? row.media_canonical_hash : null,
        parent_url: row.parent_url ?? null,
      };
      delete mapped.tip_ctid;
      this.mirror._content.set(mapped.ctid, mapped);
    }

    // Scores
    const scoreRows = await this._allRows("scores");
    for (const row of scoreRows) {
      this.mirror._scores.set(row.tip_id, { score: row.score, offense_count: row.offense_count, last_updated: row.last_updated });
    }

    // Prescan jobs — DB column is `tip_ctid` (Postgres reserved-word
    // workaround); the mirror expects `ctid`. Without this hydration,
    // any claimed/queued jobs that survived a restart become invisible
    // to claimPrescanJob() and the queue's stuck-claim recovery never
    // fires — orphans sit forever.
    const prescanJobRows = await this._allRows("prescan_jobs");
    for (const row of prescanJobRows) {
      this.mirror._prescanJobs.set(row.job_id, {
        job_id: row.job_id,
        ctid: row.tip_ctid,
        payload: row.payload,
        status: row.status,
        claimed_at: row.claimed_at,
        claimed_by: row.claimed_by,
        retries: row.retries,
        last_error: row.last_error,
        created_at: row.created_at,
        completed_at: row.completed_at,
        retry_after: Number(row.retry_after) || 0,
        classifier_job_id: row.classifier_job_id || null,
        classifier_job_at: row.classifier_job_at == null ? null : Number(row.classifier_job_at),
        classifier_polls: Number(row.classifier_polls) || 0,
      });
    }

    // Upload sessions — node-local ephemeral chunked-upload state.
    // Hydrating the mirror lets reads stay sync while writes are async.
    const uploadSessionRows = await this._allRows("upload_sessions");
    for (const row of uploadSessionRows) {
      this.mirror._uploadSessions.set(row.session_id, {
        session_id: row.session_id,
        upload_id: row.upload_id,
        s3_key: row.s3_key,
        content_hash: row.content_hash,
        mime: row.mime,
        size: row.size,
        signer_tip_id: row.signer_tip_id,
        timestamp: row.timestamp,
        signature: row.signature,
        parts_json: row.parts_json,
        completed_size: row.completed_size,
        state: row.state || UPLOAD_SESSION_STATE.UPLOADING,
        result_json: row.result_json || null,
        checksum_algorithm: row.checksum_algorithm || null,
        created_at: row.created_at,
        expires_at: row.expires_at,
      });
    }

    // Dedup registry
    const dedupRows = await this._allRows("dedup_registry");
    if (!this.mirror._dedupCreated) this.mirror._dedupCreated = new Map();
    if (!this.mirror._dedupTipId) this.mirror._dedupTipId = new Map();
    for (const row of dedupRows) {
      this.mirror._dedup.add(row.dedup_hash);
      this.mirror._dedupCreated.set(row.dedup_hash, row.created_at);
      if (row.tip_id) this.mirror._dedupTipId.set(row.dedup_hash, row.tip_id);
    }

    // Revocations
    const revocRows = await this._allRows("revocations");
    for (const row of revocRows) {
      this.mirror._revocations.set(row.tip_id, { ...row });
    }

    // Verification providers
    const vpRows = await this._allRows("verification_providers");
    for (const row of vpRows) {
      this.mirror._vps.set(row.vp_id, { ...row });
    }

    // Nodes
    const nodeRows = await this._allRows("nodes");
    for (const row of nodeRows) {
      this.mirror._nodes.set(row.node_id, { ...row });
    }

    // GH #60 — entity_keys (single source of truth for keys across all time)
    const keyRows = await this._allRows("entity_keys");
    for (const row of keyRows) {
      this.mirror._entityKeys.set(
        `${row.entity_type}:${row.entity_id}:${row.valid_from_ts}`,
        {
          entity_type: row.entity_type,
          entity_id: row.entity_id,
          public_key: row.public_key,
          algorithm: row.algorithm || "ml-dsa-65",
          valid_from_ts: row.valid_from_ts,
          valid_to_ts: row.valid_to_ts ?? null,
          source_tx_id: row.source_tx_id,
        },
      );
    }

    // Certificates
    const certRows = await this._allRows("certificates");
    for (const row of certRows) {
      const cert = _parseCertRow(row);
      this.mirror._certs.set(cert.hash, cert);
    }

    // Owner-chain heads: without hydration a restarted node boots with empty
    // heads while peers hold the real ones, forking commit validation.
    const ownerHeadRows = await this._allRows("owner_heads");
    for (const row of ownerHeadRows) {
      this.mirror._ownerHeads.set(row.entity_key, row.tx_id);
    }

    // Commits
    const commitRows = await this._allRows("commits");
    for (const row of commitRows) {
      const commit = _parseCommitRow(row);
      this.mirror._commits.set(commit.round, commit);
    }

    // Votes seen
    const voteRows = await this._allRows("votes_seen");
    if (!this.mirror._votes) this.mirror._votes = new Map();
    for (const row of voteRows) {
      this.mirror._votes.set(`${row.round}:${row.author}`, { round: row.round, author: row.author, batch_hash: row.batch_hash });
    }

    // Mempool
    const mempoolRows = await this._allRows("mempool");
    for (const row of mempoolRows) {
      const tx = _j(row.tx_data) || {};
      this.mirror._mempool.set(row.tx_id, { tx, subject_tip_id: row.subject_tip_id });
    }

    // Tx rejections
    const rejRows = await this._allRows("tx_rejections");
    for (const row of rejRows) {
      this.mirror._txRejections.set(row.tx_id, { ...row });
    }

    // Dispute details (off-chain dispute body)
    const detailRows = await this._allRows("dispute_details");
    for (const row of detailRows) {
      this.mirror._disputeDetails.set(row.evidence_hash, { ...row });
    }

    // Domain bindings (canonical)
    const bindingRows = await this._allRows("domain_bindings");
    for (const row of bindingRows) {
      this.mirror._domainBindings.set(row.domain, { ...row });
    }

    // Platform links (canonical)
    const plRows = await this._allRows("platform_links");
    if (!this.mirror._platformLinks) this.mirror._platformLinks = new Map();
    for (const row of plRows) {
      this.mirror._platformLinks.set(row.id, { ...row });
    }

    // Org members (canonical)
    const omRows = await this._allRows("org_members");
    for (const row of omRows) {
      this.mirror._orgMembers.set(row.invite_tx_id, { ...row });
    }

    // Pending domain claims (per-node local)
    const pendingRows = await this._allRows("pending_domain_claims");
    for (const row of pendingRows) {
      this.mirror._domainPending.set(row.domain, { ...row });
    }

    // Consensus meta
    const metaRows = await this._allRows("consensus_meta");
    if (!this.mirror._consensusMeta) this.mirror._consensusMeta = new Map();
    for (const row of metaRows) {
      this.mirror._consensusMeta.set(row.key, row.value);
    }

    // Committee history
    const rotRows = await this._allRows("committee_history");
    if (!this.mirror._committeeHistory) this.mirror._committeeHistory = new Map();
    for (const row of rotRows) {
      this.mirror._committeeHistory.set(row.rotation_number, {
        rotation_number: row.rotation_number,
        effective_round: row.effective_round,
        committee: _j(row.committee) || [],
        prev_rotation: row.prev_rotation == null ? null : row.prev_rotation,
        signer_node_ids: _j(row.signer_node_ids) || [],
        signatures: _j(row.signatures) || [],
        payload_hash: row.payload_hash || null,
        committed_at: row.committed_at,
      });
    }

    // Interests registry
    const interestRows = await this._allRows("interests_registry");
    if (!this.mirror._interestsRegistry) this.mirror._interestsRegistry = new Map();
    for (const row of interestRows) {
      this.mirror._interestsRegistry.set(row.slug, {
        slug: row.slug,
        label: row.label,
        category: row.category,
        registered_at: row.registered_at,
        registered_by_vp_id: row.registered_by_vp_id || null,
        tx_id: row.tx_id || null,
      });
    }

    // Protocol params (#39). The DB already holds the canonical-JSON `value`
    // string; the mirror's saveProtocolParam re-canonicalises, so we parse
    // back to the raw scalar before handing it in (parse → save → identical
    // string), keeping the mirror byte-identical to the DB.
    const ppRows = await this._allRows("protocol_params");
    for (const row of ppRows) {
      this.mirror.saveProtocolParam({
        param_key: row.param_key,
        value: JSON.parse(row.value),
        effective_from_height: Number(row.effective_from_height),
        update_tx_id: row.update_tx_id,
      });
    }

    // Rotation participation
    const rpRows = await this._allRows("rotation_participation");
    if (!this.mirror._rotationParticipation) this.mirror._rotationParticipation = new Map();
    for (const row of rpRows) {
      this.mirror._rotationParticipation.set(`${row.node_id}|${row.rotation_number}|${row.bucket ?? 0}`, row.count);
    }

    // Prescan reviews. tip_ctid → ctid translation on hydrate (same
    // pattern as the content table — tip_ctid used because PostgreSQL
    // reserves "ctid" as a system column).
    const prRows = await this._allRows("prescan_reviews");
    if (!this.mirror._prescanReviews) this.mirror._prescanReviews = new Map();
    for (const row of prRows) {
      this.mirror._prescanReviews.set(row.review_id, {
        review_id: row.review_id,
        ctid: row.tip_ctid,
        creator_tip_id: row.creator_tip_id,
        assigned_reviewer: row.assigned_reviewer || null,
        triggered_at_round: row.triggered_at_round,
        triggered_at_ms: row.triggered_at_ms ?? null,
        decided_at_round: row.decided_at_round == null ? null : row.decided_at_round,
        confirmed_at_round: row.confirmed_at_round == null ? null : row.confirmed_at_round,
        confirmed_at_ms: row.confirmed_at_ms ?? null,
        state: row.state,
        decision_note: row.decision_note || null,
        suggested_origin: row.suggested_origin || null,
      });
    }

    // Rebuild the incremental SMT from the canonical walk: hydration fills
    // dedup_registry via a plain Set (no _smtSync), silently drifting the
    // committed root from the reference (prod incident 2026-07-08). O(state), once per boot.
    this.mirror.rebuildStateTree();
  }

  // ── Fire-and-forget ────────────────────────────────────────────────────────
  //
  // FIFO chain ordering: writes to the SAME row from the SAME tick (e.g. two
  // SCORE_UPDATE txs in one anchor batch both targeting the same tip_id) used
  // to race — both `setScore` calls would dispatch independent promises, the
  // older write could land last, and the SQL row would diverge from the
  // synchronously-updated in-memory mirror. Chaining every write off the
  // previous one's settle-time guarantees order matches call order, so the
  // final SQL state matches the mirror. Failures are swallowed per-write so a
  // single bad write doesn't poison the chain for everyone behind it.
  _ff(fn) {
    // Bulk install: run the write NOW so _dbInsert buffers the row for batchInsert. Anything else
    // it returns (a lazy delete builder, an async write) must still run, and flush() awaits it.
    if (this._bulkInstall) {
      // A builder made now would bind to a transaction still mid-flush and run after it ends.
      const prevTrx = this._activeTrx;
      this._activeTrx = null;
      let pending;
      this._buffering = true;   // a write queued before the install began is made in its place, never buffered
      try { pending = fn(); } finally { this._activeTrx = prevTrx; this._buffering = false; }
      if (pending && typeof pending.then === "function") {
        this._chainBulkPass();   // rows buffered before this write land before it
        this._chainWrite(() => pending);
      }
      return;
    }
    // Inside runInTransaction(fn): buffer the write so it joins the single
    // transaction flushed afterwards, instead of firing on its own connection.
    if (this._txBuffer) { this._txBuffer.push(fn); return; }
    this._chainWrite(fn);
  }

  _advisory(table) {
    return this.knex(table).timeout(ADVISORY_WRITE_TIMEOUT_MS, { cancel: !!this.knex.client.canCancelQuery });
  }

  // An update or a delete. Unlike an insert it is never buffered by a bulk install, so there
  // it takes its place in the chain after the rows buffered before it.
  _ffOp(fn) {
    if (this._bulkInstall) { this._chainBulkPass(); this._chainWrite(fn); return; }
    this._ff(fn);
  }

  _chainWrite(fn) {
    this._ffPendingSince.push(nowMs());
    this._ffChain = (this._ffChain || Promise.resolve())
      .then(() => fn())
      .catch(err => {
        if (_isDuplicateKeyError(err)) return;   // idempotent re-write, benign
        this._failStop("write failed", err);
      })
      .finally(() => {
        this._ffPendingSince.shift();
        this._ffLastSettledMs = nowMs();
      });
  }

  // The log of the rounds, in the order things happened: what a node must not forget once it has said it (its votes,
  // its own batch) and what that builds on (certificates, waiting records). It has a queue and a connection of its own,
  // so a long commit does not hold it back. It starts with the first vote or batch that asks for it; until then these
  // rows go through the state queue. The disk is always a state the node was in: a commit waits for the log before it.
  _logTail() {
    let tail = this._logChain || this._logAfter(Promise.resolve(this._ffChain).catch(() => {}));
    if (this._logBehind && !this._txBuffer) {   // the last of its rows went through the state queue
      this._logBehind = false;
      this._logGroup = null;
      const state = this.flushState();
      tail = tail.then(() => this._logAfter(state));
    }
    return tail;
  }

  async _logAfter(state) {
    this._logWaits++;
    try { return await state; } finally { this._logWaits--; this._logLastSettledMs = nowMs(); }
  }

  /** What the state queue gets next comes after what the log holds now. */
  _stateAfterLog() {
    const log = this._logChain;
    if (!log || this._txBuffer || log === this._logAwaited) return;   // a transaction waits for the log itself
    this._logAwaited = log;
    this._ffOp(() => this._ffAfter(log));
  }

  async _ffAfter(log) {
    if (!log) return;
    this._ffWaits++;
    try { await log; } finally { this._ffWaits--; this._ffLastSettledMs = nowMs(); }
  }

  /** A row a commit on its way drops: a write to it comes after that commit, as it does in memory. */
  _logAfterDrops(table, ids) {
    if (!this._txBuffer && this._dropping.size > 0 && ids.some((id) => this._dropping.has(`${table}|${id}`))) this._logBehind = true;
  }

  // Writes that wait for their turn go together, in one transaction, and new rows of one table in one statement.
  // Within it only the order of the writes to one table matters.
  _logWrite(table, write) {
    this._logPendingSince.push(nowMs());
    const tail = this._logTail();
    const waiting = this._logGroup;
    const entry = write.row ? { table, rows: [write.row], bytes: _rowBytes(write.row) } : { table, run: write.run };
    if (waiting) {
      waiting.size++;
      const before = waiting.writes.findLast((w) => w.table === table);
      if (write.row && before && before.rows && before.rows.length < LOG_ROWS_MAX && before.bytes + entry.bytes <= LOG_BYTES_MAX) {
        before.rows.push(write.row);
        before.bytes += entry.bytes;
      } else waiting.writes.push(entry);
      return;
    }
    const group = this._logGroup = { size: 1, writes: [entry] };
    const run = async (db) => {
      const k = (t) => db(t).timeout(DB_WRITE_STALL_FAIL_STOP_MS);
      for (const w of group.writes) {
        await (w.run ? w.run(k) : this._dbInsertRows(w.table, w.rows, k));
        this._logLastSettledMs = nowMs();
      }
    };
    this._logChain = tail
      .then(() => {
        if (this._logGroup === group) this._logGroup = null;
        return group.writes.length === 1 ? run(this.knex) : this.knex.transaction(run);
      })
      .catch((err) => this._failStop("write failed", err))
      .finally(() => {
        this._logPendingSince.splice(0, group.size);
        this._logLastSettledMs = nowMs();
      });
  }

  /** New rows, one there already left as it is; in one statement where the database can. */
  async _dbInsertRows(table, rows, k) {
    if (!this._noOnConflict) return this._dbInsertNow(table, [], rows, "ignore", k);
    for (const row of rows) await this._dbInsertNow(table, [], row, "ignore", k);
  }

  /** A row of the log. `start`: a vote or an own batch from the activation, which the log begins with. */
  _logInsert(table, pkCols, row, onConflict, start = false) {
    // Odd rows, transactions and bulk installs belong to the state queue: the log goes on after it.
    const pks = Array.isArray(pkCols) ? pkCols : [pkCols];
    const key = `${table}|${row[pks[0]]}`;
    if ((this._logChain || start) && !this._txBuffer && !this._bulkInstall && !this._odd.misfit(table, row)) {
      this._logAfterDrops(table, [row[pks[0]]]);
      this._dropping.delete(key);   // the row is there again after that commit: the next drop is one of its own
      if (onConflict === "ignore") return this._logWrite(table, { row });
      return this._logWrite(table, { run: async (k) => {
        await this._dbInsertNow(table, pkCols, row, onConflict, k);
        await this._odd.remove(k, table, OddRows.key(pks, row));   // the value before this one, if its column could not hold it
      } });
    }
    this._dropping.delete(key);
    if (this._txDrops) this._txDrops.delete(key);
    this._stateAfterLog();
    this._ff(() => this._dbInsert(table, pkCols, row, onConflict));
    if (this._logChain || start) this._logBehind = true;
  }

  /** Rows of the log that go, by id: never ahead of the write that made them. */
  _logDrop(table, col, ids) {
    // What a commit on its way drops goes with it: dropped again, all the log gets next would wait for that commit.
    if (!this._txBuffer) ids = ids.filter((id) => !this._dropping.has(`${table}|${id}`));
    if (ids.length === 0) return;
    if (this._logChain && !this._txBuffer && !this._bulkInstall && !this._odd.has(table)) {
      return this._logWrite(table, { run: (k) => this._dropByIds(table, col, ids, k) });
    }
    this._stateAfterLog();
    this._ffOp(() => this._dropByIds(table, col, ids));
    if (this._logChain && !this._txBuffer) this._logBehind = true;
    if (this._txDrops) for (const id of ids) this._txDrops.add(`${table}|${id}`);
  }

  /** Runs fn once everything the log holds now is on disk. */
  whenStored(fn) {
    if (!this._logChain && !this._logBehind) return fn();
    this._logChain = this._logTail().then(fn).catch((err) => this.log.error(`KnexAdapter step after a stored write failed: ${err.message}`));
  }

  /** Settles once every waiting record taken so far is on disk. */
  stored() {
    if (this._bulkInstall) { this._chainBulkPass(); return Promise.all([this._ffChain, this._logChain]); }
    return this._logChain && !this._logBehind ? this._logChain : Promise.all([this._ffChain, this._logChain]);
  }

  // A lost persistence write means this node rebuilds DIVERGENT state
  // at its next restart (live incident 2026-07-04: disk-full dropped
  // rows silently, node forked after restart). Fail-stop: crash loudly
  // now; restart + anti-entropy resync self-heal from peers.
  _failStop(what, err) {
    this.log.error(`KnexAdapter ${what} , persistence lost, fail-stop: ${err.message}`);
    process.exit(78);
  }

  // The perceptual index is an advisory, node-local search aid: a row it cannot hold is
  // left out with a warning, never a reason to stop the node. Its writes have a queue and a
  // connection of their own, with a time limit each, so a slow one holds nothing else up.
  _advisoryWrite(table, fn, rows = 1) {
    if (this._advisoryDepth >= ADVISORY_QUEUE_MAX || (this._advisoryDepth > 0 && this._advisoryRows + rows > ADVISORY_QUEUE_MAX_ROWS)) {
      this.log.warn(`${table} write skipped (search may miss this item): the queue is full`);
      return;
    }
    this._advisoryDepth++;
    this._advisoryRows += rows;
    this._advisoryChain = this._advisoryChain
      .then(fn)
      .catch((err) => this.log.warn(`${table} write skipped (search may miss this item): ${err.message}`))
      .finally(() => { this._advisoryDepth--; this._advisoryRows -= rows; });
  }

  // Active connection for writes: the running transaction (during a
  // runInTransaction flush) else the pooled knex. Lets every write route
  // through one transaction connection without threading `trx` by hand (C-2).
  _k(table) { return (this._activeTrx || this.knex)(table); }

  // Oracle and SQL Server don't support Knex's .onConflict(). For 'merge' we
  // use UPDATE-first: if the row already exists update it directly (no race);
  // only INSERT when the UPDATE affects 0 rows. If a concurrent writer sneaks
  // in between the 0-row UPDATE and our INSERT, the duplicate-key catch fires
  // a second UPDATE so our value still wins.
  _dbInsert(table, pkCols, row, onConflict) {
    // Snapshot bulk install: collect the row (with its pk + conflict mode) for a
    // per-table chunked INSERT in _flushBulkBuffers , ~100x fewer round-trips than
    // the per-row path (the difference between finishing inside the download
    // deadline and timing out on a large, WAN-served snapshot). Conflict handling
    // is preserved there because non-state tables (transactions/certs/commits)
    // aren't cleared and collide with genesis-seeded rows. Returns nothing, so
    // _ff chains no per-row promise for a buffered row.
    if (this._bulkInstall && this._buffering) {
      let buf = this._bulkInstall.get(table);
      if (!buf) { buf = { pkCols, onConflict, rows: [] }; this._bulkInstall.set(table, buf); }
      buf.rows.push(row);
      return undefined;
    }
    return this._putRow(table, pkCols, row, onConflict);
  }

  // One row, into its table or, when the table cannot hold it exactly, into odd_rows.
  async _putRow(table, pkCols, row, onConflict) {
    const pks = Array.isArray(pkCols) ? pkCols : [pkCols];
    const fits = !this._odd.misfit(table, row);
    if (fits && !this._odd.has(table)) return this._dbInsertNow(table, pkCols, row, onConflict);

    const key = OddRows.key(pks, row);
    const pk = Object.fromEntries(pks.map((c) => [c, row[c]]));
    const pkFits = !this._odd.misfit(table, pk);
    const odd = this._odd.get(table, key);
    if (fits && !odd) return this._dbInsertNow(table, pkCols, row, onConflict);
    const write = async (k) => {
      const held = odd || (pkFits ? await k(table).where(pk).first() : null);
      if (onConflict !== "merge" && held) return;
      const full = { ...held, ...row };
      const column = this._odd.misfit(table, full, !!odd);
      if (column) {
        if (!odd) this.log.info(`a ${table} row is kept in odd_rows: its ${column} does not fit the column`);
        await this._odd.put(k, table, key, full);
        if (held && !odd) await k(table).where(pk).del();
      } else {
        await this._dbInsertNow(table, pkCols, full, "merge", k);
        await this._odd.remove(k, table, key);
      }
    };
    // All of it or none: a row must never be in both tables, or in neither.
    if (this._activeTrx) return write((t) => this._k(t));
    return this.knex.transaction((trx) => write((t) => trx(t)));
  }

  // Changes some columns of one row, found by its primary key.
  async _patchRow(table, pk, patch) {
    const pks = Object.keys(pk);
    const change = typeof patch === "function" ? patch : () => patch;
    const odd = this._odd.has(table) ? this._odd.get(table, OddRows.key(pks, pk)) : null;
    if (odd) return this._putRow(table, pks, { ...odd, ...change(odd) }, "merge");
    if (this._odd.misfit(table, pk)) return;   // no row can be there
    if (typeof patch !== "function" && !this._odd.misfit(table, patch)) return this._k(table).where(pk).update(patch);
    const held = await this._k(table).where(pk).first();
    if (held) return this._putRow(table, pks, { ...held, ...change(held) }, "merge");
  }

  // Deletes from the table and from odd_rows alike: `narrow` picks the rows in SQL, `test` in memory.
  async _dropRows(table, narrow, test) {
    await this._odd.removeWhere((t) => this._k(t), table, test);
    await narrow(this._k(table)).del();
  }

  // `where` is the row's whole primary key.
  async _dropRow(table, where) {
    await this._odd.remove((t) => this._k(t), table, OddRows.key(Object.keys(where), where));
    if (!this._odd.misfit(table, where)) await this._k(table).where(where).del();
  }

  async _dropByIds(table, col, ids, k = (t) => this._k(t)) {
    const set = new Set(ids);
    const sql = ids.filter((id) => !this._odd.misfit(table, { [col]: id }));
    await this._odd.removeWhere(k, table, (r) => set.has(r[col]));
    for (let i = 0; i < sql.length; i += SNAPSHOT_BULK_CHUNK_ROWS) {
      await k(table).whereIn(col, sql.slice(i, i + SNAPSHOT_BULK_CHUNK_ROWS)).del();
    }
  }

  async _dbInsertNow(table, pkCols, row, onConflict, k = (t) => this._k(t)) {
    if (!this._noOnConflict) {
      const pks = Array.isArray(pkCols) ? pkCols : [pkCols];
      const q = k(table).insert(row);
      const promise = onConflict === "merge" ? q.onConflict(pks.length === 1 ? pks[0] : pks).merge() : q.onConflict().ignore();
      // Some tables carry MULTIPLE unique constraints (e.g. commits has PK
      // on round AND a unique index on consensus_index). ON CONFLICT(col)
      // only catches conflicts on `col`, and an error from any OTHER unique
      // index would undo the whole transaction it happens in. "ignore" names
      // no column, so a conflict on any of them just leaves the row out.
      return promise.catch(err => {
        if (onConflict === "ignore" && _isDuplicateKeyError(err)) return;
        throw err;
      });
    }
    // Oracle / mssql path: UPDATE-first for merge, INSERT+ignore for ignore
    if (onConflict === "merge") {
      const pks = Array.isArray(pkCols) ? pkCols : [pkCols];
      const nonPk = Object.keys(row).filter(k => !pks.includes(k));
      if (nonPk.length > 0) {
        const updates = {};
        nonPk.forEach(k => { updates[k] = row[k]; });
        let q = k(table);
        pks.forEach(pk => { q = q.where(pk, row[pk]); });
        const affected = await q.update(updates);
        if (affected === 0) {
          await k(table).insert(row).catch(async err => {
            if (!_isDuplicateKeyError(err)) throw err;
            // Concurrent writer inserted between our 0-row UPDATE and INSERT;
            // re-apply our update so our value wins.
            let q2 = k(table);
            pks.forEach(pk => { q2 = q2.where(pk, row[pk]); });
            return q2.update(updates);
          });
        }
        return;
      }
    }
    // 'ignore' or no non-PK columns to update: INSERT and swallow duplicate
    return k(table).insert(row).catch(err => {
      if (!_isDuplicateKeyError(err)) throw err;
    });
  }

  // ── Transactions ───────────────────────────────────────────────────────────

  saveTx(tx) {
    this.mirror.saveTx(tx);
    const entry = this.mirror._txs.get(tx.tx_id);
    const row = {
      tx_id: tx.tx_id,
      tx_type: tx.tx_type,
      data: JSON.stringify(tx.data || {}),
      timestamp: tx.timestamp,
      signature: tx.signature || null,
      subject_tip_id: (entry && entry.subject_tip_id) || null,
      local_inserted_at: nowMs(),
    };
    this._ff(() => this._dbInsert("transactions", "tx_id", row, "ignore"));
  }

  getTx(id) { return this.mirror.getTx(id); }
  getAllTxs() { return this.mirror.getAllTxs(); }
  count() { return this.mirror.count(); }
  getTxsByType(t) { return this.mirror.getTxsByType(t); }
  getTxsByTypeAndCtid(t, c) { return this.mirror.getTxsByTypeAndCtid(t, c); }
  getTxsByTipId(id) { return this.mirror.getTxsByTipId(id); }
  getTxsBySubject(id) { return this.mirror.getTxsBySubject(id); }
  verifyLookupIndexes() { return this.mirror.verifyLookupIndexes(); }
  getRecentPrev() { return this.mirror.getRecentPrev ? this.mirror.getRecentPrev() : []; }

  *iterateAllTransactions() { yield* this.mirror.iterateAllTransactions(); }
  transactionIdSet() { return this.mirror.transactionIdSet(); }

  // ── Identities ─────────────────────────────────────────────────────────────

  saveIdentity(rec) {
    this.mirror.saveIdentity(rec);
    // GH #60: public_key + algorithm auto-route to entity_keys (single
    // source of truth). The mirror handles in-memory; PG path persists
    // here by calling _saveActiveEntityKeyToDb. root_public_key dropped.
    if (rec.public_key) {
      this._saveActiveEntityKeyToDb({
        entity_type: "identity",
        entity_id: rec.tip_id,
        public_key: rec.public_key,
        algorithm: rec.algorithm || "ml-dsa-65",
        valid_from_ts: rec.registered_at,
        source_tx_id: rec.tx_id || `genesis:${rec.tip_id}`,
      });
    }
    const row = {
      tip_id: rec.tip_id,
      region: rec.region || "US",
      vp_id: rec.vp_id || null,
      verification_tier: rec.verification_tier || "T1",
      score_display_mode: rec.score_display_mode || "TIER_ONLY",
      tip_id_type: rec.tip_id_type || "personal",
      founding: rec.founding ? 1 : 0,
      status: rec.status || "active",
      reviewer_consent: rec.reviewer_consent ? 1 : 0,
      juror_consent: rec.juror_consent ? 1 : 0,
      expert_consent: rec.expert_consent ? 1 : 0,
      interests: JSON.stringify(Array.isArray(rec.interests) ? rec.interests : []),
      registered_at: rec.registered_at,
      creator_name: rec.creator_name || null,
      biometric_commit: rec.biometric_commit || null,
      tx_id: rec.tx_id || null,
      org_type: rec.org_type || null,
      org_id_basis: rec.org_id_basis || null,
    };
    this._ff(() => this._dbInsert("identities", "tip_id", row, "merge"));
  }

  getIdentity(id) { return this.mirror.getIdentity(id); }
  getAllIdentities() { return this.mirror.getAllIdentities(); }
  identityCount() { return this.mirror.identityCount(); }

  // ── entity_keys (GH #60) ─────────────────────────────────────────────────
  // Insert-only write for initial entity registration (REGISTER_IDENTITY,
  // VP_REGISTERED, NODE_REGISTERED). Uses ON CONFLICT DO NOTHING so
  // concurrent fire-and-forgets from UPDATE_PROFILE or snapshot-replay
  // are silently dropped — those call saveIdentity with the current active
  // key and registered_at, but entity_keys are already correct (managed by
  // saveEntityKey from the KEY_ROTATED / KEY_RECOVERY commit handler).
  //
  // The old "close active row + insert new" pattern here raced with
  // saveEntityKey fire-and-forgets: if this ff executed before the
  // saveEntityKey writes landed in Postgres it found the pre-rotation key
  // as the only active row, decided the key had changed, and inserted a
  // duplicate active row at valid_from_ts=registered_at. Using "ignore"
  // eliminates the race — the first write wins, all later ones are no-ops.
  _saveActiveEntityKeyToDb({ entity_type, entity_id, public_key, algorithm, valid_from_ts, source_tx_id }) {
    this._ff(() => this._dbInsert(
      "entity_keys",
      ["entity_type", "entity_id", "valid_from_ts"],
      { entity_type, entity_id, public_key, algorithm, valid_from_ts, valid_to_ts: null, source_tx_id },
      "ignore",
    ));
  }

  saveEntityKey(rec) {
    this.mirror.saveEntityKey(rec);
    this._ff(() => this._dbInsert(
      "entity_keys",
      ["entity_type", "entity_id", "valid_from_ts"],
      {
        entity_type: rec.entity_type,
        entity_id: rec.entity_id,
        public_key: rec.public_key,
        algorithm: rec.algorithm || "ml-dsa-65",
        valid_from_ts: rec.valid_from_ts,
        valid_to_ts: rec.valid_to_ts == null ? null : rec.valid_to_ts,
        source_tx_id: rec.source_tx_id,
      },
      "merge",
    ));
  }
  getActiveKey(entity_type, entity_id) { return this.mirror.getActiveKey(entity_type, entity_id); }
  getKeyValidAt(entity_type, entity_id, timestamp) { return this.mirror.getKeyValidAt(entity_type, entity_id, timestamp); }
  getEntityKeyHistory(t, i) { return this.mirror.getEntityKeyHistory(t, i); }
  *iterateEntityKeys() { yield* this.mirror.iterateEntityKeys(); }
  clearEntityKeys() {
    this.mirror.clearEntityKeys();
    this._ffOp(() => this._dropRows("entity_keys", (q) => q, () => true));
  }

  // ── Content ────────────────────────────────────────────────────────────────

  saveContent(rec) {
    this.mirror.saveContent(rec);
    const urls = Array.isArray(rec.registered_urls) ? rec.registered_urls : [];
    const authors = Array.isArray(rec.authors) ? rec.authors : [];
    const extras = (rec.extras && typeof rec.extras === "object" && !Array.isArray(rec.extras)) ? rec.extras : {};
    const row = {
      tip_ctid: rec.ctid,
      origin_code: rec.origin_code,
      content_hash: rec.content_hash,
      author_tip_id: rec.author_tip_id,
      signer_tip_id: rec.signer_tip_id,
      authors: JSON.stringify(authors),
      attribution_mode: rec.attribution_mode || "self",
      extras: JSON.stringify(extras),
      cna_version: rec.cna_version,
      status: rec.status || "verified",
      dispute_count: rec.dispute_count || 0,
      verification_count: rec.verification_count || 0,
      prescan_flagged: rec.prescan_flagged ? 1 : 0,
      prescan_probability: typeof rec.prescan_probability === "number" ? rec.prescan_probability : 0,
      prescan_tier: rec.prescan_tier || "low",
      prescan_status: rec.prescan_status || "completed",
      prescan_completed_at: typeof rec.prescan_completed_at === "number" ? rec.prescan_completed_at : null,
      prescan_assigned_node_id: rec.prescan_assigned_node_id || null,
      prescan_content_type: rec.prescan_content_type || null,
      prescan_overall_degraded: rec.prescan_overall_degraded ? 1 : 0,
      content_type_hint: rec.content_type_hint || null,
      override: rec.override ? 1 : 0,
      registered_at: rec.registered_at,
      registered_urls: JSON.stringify(urls),
      media: JSON.stringify(Array.isArray(rec.media) ? rec.media : []),
      media_canonical_hash: typeof rec.media_canonical_hash === "string" ? rec.media_canonical_hash : null,
      tx_id: rec.tx_id || null,
      parent_url: rec.parent_url ?? null,
    };
    this._ff(() => this._dbInsert("content", "tip_ctid", row, "merge"));
  }

  getContent(ctid) { return this.mirror.getContent(ctid); }
  contentCount() { return this.mirror.contentCount(); }
  getContentByStatus(s) { return this.mirror.getContentByStatus(s); }
  getContentWithMediaBefore(cutoffMs) { return this.mirror.getContentWithMediaBefore(cutoffMs); }
  getReferencedMediaIds() { return this.mirror.getReferencedMediaIds(); }
  listContent(opts) { return this.mirror.listContent(opts); }
  summarizeContent(opts) { return this.mirror.summarizeContent(opts); }
  countEmailsByAuthors(authors, fromMs, toMs) { return this.mirror.countEmailsByAuthors(authors, fromMs, toMs); }
  getContentByAuthor(id) { return this.mirror.getContentByAuthor(id); }
  getContentBylined(id) { return this.mirror.getContentBylined(id); }
  getContentByHash(h) { return this.mirror.getContentByHash(h); }
  getContentByMediaId(id) { return this.mirror.getContentByMediaId(id); }
  getCleanRecordEligible(cutoff) { return this.mirror.getCleanRecordEligible(cutoff); }
  hasVerification(ctid, tipId) { return this.mirror.hasVerification(ctid, tipId); }
  hasDispute(ctid, tipId) { return this.mirror.hasDispute(ctid, tipId); }

  // ── Dispute details (off-chain dispute body) ──────────────────────────────
  // Per-node store, NOT consensus state. Mirrors the in-memory map and
  // writes through to Knex so disputes survive restart.
  saveDisputeDetails(rec) {
    const fresh = this.mirror.saveDisputeDetails(rec);
    if (fresh) {
      this._ff(() => this._dbInsert("dispute_details", "evidence_hash", {
        evidence_hash: rec.evidence_hash,
        disputer_tip_id: rec.disputer_tip_id,
        payload_json: rec.payload_json,
        signature: rec.signature,
        local_inserted_at: rec.local_inserted_at,
      }, "ignore"));
    }
    return fresh;
  }
  getDisputeDetails(hash) { return this.mirror.getDisputeDetails(hash); }
  hasDisputeDetails(hash) { return this.mirror.hasDisputeDetails(hash); }
  deleteDisputeDetails(hash) {
    const removed = this.mirror.deleteDisputeDetails(hash);
    if (removed) {
      this._ffOp(() => this._dropRow("dispute_details", { evidence_hash: hash }));
    }
    return removed;
  }

  // ── Prescan jobs (node-local async classifier queue) ────────────────────
  // Per-node store, NOT consensus state. Mirrors the in-memory map and
  // writes through to Knex so jobs survive worker / API restart.
  enqueuePrescanJob(rec) {
    const fresh = this.mirror.enqueuePrescanJob(rec);
    if (fresh) {
      this._ff(() => this._dbInsert("prescan_jobs", "job_id", {
        job_id: rec.job_id,
        tip_ctid: rec.ctid,
        payload: rec.payload,
        status: "queued",
        claimed_at: null,
        claimed_by: null,
        retries: 0,
        last_error: null,
        created_at: rec.created_at,
        completed_at: null,
        retry_after: 0,
        classifier_job_id: null,
        classifier_job_at: null,
        classifier_polls: 0,
      }, "ignore"));
    }
    return fresh;
  }
  // ── Perceptual index writes (off-DAG, advisory; written to the DB only, NOT
  // mirrored: the matcher queries knex directly, never the sync mirror). ──────
  // The app keeps using `ctid`; the DB column is `tip_ctid` (Postgres reserves
  // `ctid`), so map ctid -> tip_ctid on write and tip_ctid -> ctid on read,
  // exactly like content / prescan_jobs.
  savePerceptualFingerprint(rec) {
    const { ctid, ...rest } = rec;
    this._advisoryWrite("perceptual_fingerprint", () => this._dbInsertNow("perceptual_fingerprint", ["tip_ctid", "component_idx"], { tip_ctid: ctid, ...rest }, "merge", (t) => this._advisory(t)));
  }
  // One statement per chunk: a full perceptual set as a single insert exceeds
  // per-statement limits (Postgres 65535 bind params; SQLite 500 UNION ALL
  // terms), failing the whole write and fail-stopping the node.
  async _chunkedInsertIgnore(table, rows, conflictCols) {
    for (let i = 0; i < rows.length; i += BULK_INSERT_CHUNK_ROWS) {
      await this._advisory(table).insert(rows.slice(i, i + BULK_INSERT_CHUNK_ROWS)).onConflict(conflictCols).ignore();
    }
  }
  saveMinhashBands(rows) {
    if (!rows || !rows.length) return;
    const mapped = rows.map(({ ctid, ...rest }) => ({ tip_ctid: ctid, ...rest }));
    this._advisoryWrite("minhash_band", () => this._chunkedInsertIgnore("minhash_band", mapped,
      ["profile", "band_idx", "band_hash", "tip_ctid"]), mapped.length);
  }
  savePhashCodes(rows) {
    if (!rows || !rows.length) return;
    const mapped = rows.map(({ ctid, ...rest }) => ({ tip_ctid: ctid, ...rest }));
    // INSERT OR IGNORE on (tip_ctid, component_idx, frame): a re-ingest of the
    // same content (frames fixed per ctid) is skipped, not duplicated.
    this._advisoryWrite("phash_code", () => this._chunkedInsertIgnore("phash_code", mapped,
      ["tip_ctid", "component_idx", "frame"]), mapped.length);
    const keys = key32Rows(rows.map(({ ctid, ...rest }) => ({ tip_ctid: ctid, ...rest })));
    if (keys.length) {
      // Advisory, node-local index: never on the fail-stop persistence chain.
      // Written after the codes above; a failure only warns
      // (the record is still found by the register-time check and /similar).
      this._advisoryWrite("phash_key32", () => this._chunkedInsertIgnore("phash_key32", keys,
        ["profile", "modality", "key", "tip_ctid", "component_idx", "frame"]), keys.length);
    }
  }
  // 32-bit key candidate-gen for public lookups (see perceptual/key32.js): one
  // primary-key range read per key, then the matching codes, at most `limit`.
  // No DISTINCT or ORDER BY, so the LIMIT stops the read early and bounds the
  // work; duplicates (a code holding several probed keys) are dropped here.
  async findPhashKey32Candidates(profile, modality, keys, limit, opts = {}) {
    if (!keys || !keys.length) return [];
    let q = this.knex("phash_key32 as k")
      .join("phash_code as p", function () {
        this.on("p.tip_ctid", "=", "k.tip_ctid").andOn("p.component_idx", "=", "k.component_idx").andOn("p.frame", "=", "k.frame");
      })
      .where({ "k.profile": profile, "k.modality": modality })
      .whereIn("k.key", keys)
      .select("p.tip_ctid", "p.component_idx", "p.profile", "p.modality", "p.frame", "p.ts", "p.quality", "p.pdq");
    if (opts.minQuality != null) q = q.andWhere("p.quality", ">=", opts.minQuality);
    if (limit) q = q.limit(Math.floor(limit));
    if (opts.timeoutMs) q = q.timeout(opts.timeoutMs, { cancel: true });
    const seen = new Set();
    const out = [];
    for (const { tip_ctid, ...rest } of await q) {
      const id = `${tip_ctid}|${rest.component_idx}|${rest.frame}`;
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({ ctid: tip_ctid, ...rest });
    }
    return out;
  }
  phashKey32Ready() { return this._phashKey32Ready === true; }
  // Keys for phash_code rows written before phash_key32 existed, in batches off
  // the request path, resuming from a saved cursor. New rows get keys on write,
  // so once the walk reaches the end the index is complete. Until then lookups
  // use the 16-bit index (phashKey32Ready() is false).
  async backfillPhashKey32({ batch = 5000, pauseMs = 20, log = this.log } = {}) {
    const k = this.knex;
    let st = await k("phash_key32_state").where({ id: 1 }).first();
    if (!st) {
      await k("phash_key32_state").insert({ id: 1, done: false, rows_done: 0 }).onConflict("id").ignore();
      st = await k("phash_key32_state").where({ id: 1 }).first();
    }
    if (st.done === true || st.done === 1) { this._phashKey32Ready = true; return { done: true, rows: Number(st.rows_done) }; }
    let after = st.after_ctid != null ? [st.after_ctid, st.after_component_idx, st.after_frame] : null;
    let total = Number(st.rows_done) || 0;
    for (;;) {
      let q = k("phash_code").select("tip_ctid", "component_idx", "frame", "profile", "modality", "quality", "pdq")
        .orderBy([{ column: "tip_ctid" }, { column: "component_idx" }, { column: "frame" }]).limit(batch);
      if (after) {
        // The leading tip_ctid >= bound lets every driver use the primary key
        // as a range; without it each batch rescanned the table from the start.
        q = q.where("tip_ctid", ">=", after[0]).andWhere(function () {
          this.where("tip_ctid", ">", after[0])
            .orWhere(function () { this.where("tip_ctid", after[0]).andWhere("component_idx", ">", after[1]); })
            .orWhere(function () { this.where("tip_ctid", after[0]).andWhere("component_idx", after[1]).andWhere("frame", ">", after[2]); });
        });
      }
      const rows = await q;
      if (!rows.length) break;
      const keys = key32Rows(rows);
      await this._chunkedInsertIgnore("phash_key32", keys, ["profile", "modality", "key", "tip_ctid", "component_idx", "frame"]);
      const last = rows[rows.length - 1];
      after = [last.tip_ctid, last.component_idx, last.frame];
      total += rows.length;
      await k("phash_key32_state").where({ id: 1 }).update({
        after_ctid: after[0], after_component_idx: after[1], after_frame: after[2], rows_done: total,
      });
      if (rows.length < batch) break;
      if (pauseMs) await new Promise((r) => setTimeout(r, pauseMs));
    }
    await k("phash_key32_state").where({ id: 1 }).update({ done: true, rows_done: total });
    this._phashKey32Ready = true;
    if (log && log.info) log.info(`phash_key32: backfill complete (${total} codes)`);
    return { done: true, rows: total };
  }
  async getPerceptualFingerprint(ctid, componentIdx = 0) {
    const row = await this.knex("perceptual_fingerprint").where({ tip_ctid: ctid, component_idx: componentIdx }).first();
    if (!row) return null;
    const { tip_ctid, ...rest } = row;
    return { ctid: tip_ctid, ...rest };
  }
  async getPerceptualFingerprints(ctid) {
    const rows = await this.knex("perceptual_fingerprint").where({ tip_ctid: ctid }).orderBy("component_idx");
    return rows.map(({ tip_ctid, ...rest }) => ({ ctid: tip_ctid, ...rest }));
  }
  async getTextFingerprintsByCtids(ctids) {
    const out = [];
    for (let i = 0; i < ctids.length; i += TEXT_LSH.READ_CHUNK_ROWS) {
      const rows = await this.knex("perceptual_fingerprint")
        .where({ modality: "text" })
        .whereIn("tip_ctid", ctids.slice(i, i + TEXT_LSH.READ_CHUNK_ROWS));
      for (const { tip_ctid, ...rest } of rows) out.push({ ctid: tip_ctid, ...rest });
    }
    return out;
  }
  // Text components, then each document's own text as modality "document", merged
  // in keyset order: the first `limit` of the two sorted scans is the next page.
  async getPerceptualModalities(ctids) {
    const out = [];
    for (let i = 0; i < ctids.length; i += DOCUMENT_MATCH.READ_CHUNK_ROWS) {
      const rows = await this.knex("perceptual_fingerprint")
        .whereIn("tip_ctid", ctids.slice(i, i + DOCUMENT_MATCH.READ_CHUNK_ROWS))
        .select("tip_ctid", "component_idx", "modality");
      for (const r of rows) out.push({ ctid: r.tip_ctid, component_idx: r.component_idx, modality: r.modality });
    }
    return out;
  }
  async listTextFingerprintsAfter(afterCtid, afterIdx, limit) {
    const rows = await this.knex("perceptual_fingerprint")
      .where({ modality: "text" })
      .whereRaw("(tip_ctid, component_idx) > (?, ?)", [afterCtid, afterIdx])
      .orderBy([{ column: "tip_ctid" }, { column: "component_idx" }])
      .limit(limit)
      .select("tip_ctid", "component_idx", "modality", "profile", "fingerprint");
    return rows.map(({ tip_ctid, ...rest }) => ({ ctid: tip_ctid, ...rest }));
  }
  async listDocumentTextsAfter(afterCtid, afterIdx, limit) {
    const rows = await this.knex("document_text").whereNotNull("text")
      .whereRaw("(tip_ctid, component_idx) > (?, ?)", [afterCtid, afterIdx])
      .orderBy([{ column: "tip_ctid" }, { column: "component_idx" }])
      .limit(limit)
      .select("tip_ctid", "component_idx", "profile", "text");
    return rows.map((d) => ({ ctid: d.tip_ctid, component_idx: d.component_idx, modality: "document", profile: d.profile, fingerprint: d.text }));
  }
  saveDocumentText(row) {
    const { ctid, ...rest } = row;
    this._advisoryWrite("document_text", () => this._advisory("document_text").insert({ tip_ctid: ctid, ...rest }).onConflict(["tip_ctid", "component_idx"]).ignore());
  }
  saveDocumentPassages(rows) {
    if (!rows || !rows.length) return;
    const mapped = rows.map(({ ctid, ...rest }) => ({ tip_ctid: ctid, ...rest }));
    this._advisoryWrite("document_passage", () => this._chunkedInsertIgnore("document_passage", mapped,
      ["profile", "passage_key", "owner", "tip_ctid", "component_idx"]), mapped.length);
  }
  async findDocumentsByTextHash(profile, textHash) {
    const rows = await this.knex("document_text").where({ profile, text_hash: textHash }).select("tip_ctid", "component_idx");
    return rows.map((r) => ({ ctid: r.tip_ctid, component_idx: r.component_idx }));
  }
  async countDocumentPassageOwners(profile, keys, excludeOwner) {
    const out = [];
    for (let i = 0; i < keys.length; i += DOCUMENT_MATCH.READ_CHUNK_ROWS) {
      const rows = await this.knex("document_passage").where({ profile })
        .whereIn("passage_key", keys.slice(i, i + DOCUMENT_MATCH.READ_CHUNK_ROWS))
        .groupBy("passage_key")
        .select("passage_key", this.knex.raw("COUNT(DISTINCT CASE WHEN owner <> ? THEN owner END) AS owners", [excludeOwner || ""]));
      for (const r of rows) out.push({ passage_key: r.passage_key, owners: Number(r.owners) });
    }
    return out;
  }
  async findDocumentPassageCandidates(profile, keys) {
    const shared = new Map();
    for (let i = 0; i < keys.length; i += DOCUMENT_MATCH.READ_CHUNK_ROWS) {
      const rows = await this.knex("document_passage").where({ profile })
        .whereIn("passage_key", keys.slice(i, i + DOCUMENT_MATCH.READ_CHUNK_ROWS))
        .groupBy("tip_ctid", "component_idx").select("tip_ctid", "component_idx").count({ shared: "*" });
      for (const r of rows) {
        const key = `${r.tip_ctid}|${r.component_idx}`;
        const c = shared.get(key);
        if (c) c.shared += Number(r.shared); else shared.set(key, { ctid: r.tip_ctid, component_idx: r.component_idx, shared: Number(r.shared) });
      }
    }
    return [...shared.values()];
  }
  async getDocumentTextsByCtids(ctids) {
    const out = [];
    for (let i = 0; i < ctids.length; i += DOCUMENT_MATCH.READ_CHUNK_ROWS) {
      const rows = await this.knex("document_text").whereNotNull("text")
        .whereIn("tip_ctid", ctids.slice(i, i + DOCUMENT_MATCH.READ_CHUNK_ROWS))
        .select("tip_ctid", "component_idx", "text");
      for (const r of rows) out.push({ ctid: r.tip_ctid, component_idx: r.component_idx, text: r.text });
    }
    return out;
  }
  // One round trip for every band: a seek per band in sequence cost a Postgres
  // round trip each, inside record fetches and registrations.
  async findMinhashCandidates(profile, bandHashes, limit, opts = {}) {
    if (!bandHashes.length) return [];
    let q = this.knex("minhash_band")
      .where({ profile })
      .whereIn(["band_idx", "band_hash"], bandHashes.map((h, i) => [i, h]))
      .distinct("tip_ctid");
    if (limit) q = q.limit(Math.floor(limit));
    if (limit && opts.timeoutMs) q = q.timeout(opts.timeoutMs, { cancel: true });
    const rows = await q;
    return rows.map((r) => r.tip_ctid);
  }
  async findPhashCandidates(profile, modality, queryKeys, limit, opts = {}) {
    let q = this.knex("phash_code")
      .where({ profile, modality })
      .andWhere(function () {
        for (let i = 0; i < 16; i++) this.orWhereIn(`c${i}`, queryKeys[i]);
      })
      ;
    // A bounded (lookup) read takes rows in index order and stops at the limit;
    // the register path keeps its full, ordered, de-duplicated read.
    if (limit) {
      q = q.select("tip_ctid", "component_idx", "profile", "modality", "frame", "ts", "quality", "pdq").limit(Math.floor(limit));
      if (opts.minQuality != null) q = q.andWhere("quality", ">=", opts.minQuality);
      if (opts.timeoutMs) q = q.timeout(opts.timeoutMs, { cancel: true });
    } else {
      q = q.distinct("tip_ctid", "component_idx", "profile", "modality", "frame", "ts", "quality", "pdq")
        .orderBy([{ column: "tip_ctid" }, { column: "frame" }, { column: "pdq" }]);
    }
    const rows = await q;
    return rows.map(({ tip_ctid, ...rest }) => ({ ctid: tip_ctid, ...rest }));
  }
  async getPhashCodesByCtid(ctid) {
    const rows = await this.knex("phash_code").where({ tip_ctid: ctid })
      .select("tip_ctid", "profile", "modality", "frame", "ts", "quality", "pdq")
      .orderBy([{ column: "component_idx" }, { column: "frame" }]);
    return rows.map(({ tip_ctid, ...rest }) => ({ ctid: tip_ctid, ...rest }));
  }
  // ── Audio (inverted landmark index, surrogate clip_id) ────────────────────
  async getOrCreateAudioClip(ctid, componentIdx, landmarkCount) {
    await this.knex("audio_clip")
      .insert({ tip_ctid: ctid, component_idx: componentIdx, landmark_count: landmarkCount })
      .onConflict(["tip_ctid", "component_idx"]).merge(["landmark_count"]);
    const row = await this.knex("audio_clip").where({ tip_ctid: ctid, component_idx: componentIdx }).first("clip_id");
    return row.clip_id;
  }
  saveAudioLandmarks(rows) {
    if (!rows || !rows.length) return;
    this._advisoryWrite("audio_landmark", () => this._chunkedInsertIgnore("audio_landmark", rows,
      ["profile", "hash", "clip_id", "t"]), rows.length);
  }
  async findAudioCandidates(profile, hashes, limit, opts = {}) {
    if (!hashes || !hashes.length) return [];
    let q = this.knex("audio_landmark").where({ profile }).whereIn("hash", hashes)
      .select("clip_id", "hash", "t");
    // Bounded (lookup) reads follow the (profile, hash) index and stop at the
    // limit, so a cap thins every clip alike instead of keeping the oldest.
    if (limit) {
      q = q.limit(Math.floor(limit));
      if (opts.timeoutMs) q = q.timeout(opts.timeoutMs, { cancel: true });
    } else {
      q = q.orderBy([{ column: "clip_id" }, { column: "t" }]);
    }
    return q;
  }
  async getAudioClip(clipId) {
    const row = await this.knex("audio_clip").where({ clip_id: clipId }).first();
    if (!row) return null;
    const { tip_ctid, ...rest } = row;
    return { ctid: tip_ctid, ...rest };
  }
  getPrescanJob(jobId) { return this.mirror.getPrescanJob(jobId); }
  getPrescanJobByCtid(ctid) { return this.mirror.getPrescanJobByCtid(ctid); }
  countPendingPrescanJobs() { return this.mirror.countPendingPrescanJobs(); }
  claimPrescanJob(opts) {
    const claimed = this.mirror.claimPrescanJob(opts);
    if (claimed) {
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: claimed.job_id }, {
        status: "claimed",
        claimed_at: claimed.claimed_at,
        claimed_by: claimed.claimed_by,
      }));
    }
    return claimed;
  }
  markPrescanJobDone(jobId, opts) {
    const changed = this.mirror.markPrescanJobDone(jobId, opts);
    if (changed) {
      this._ffOp(() => this._dropRow("prescan_jobs", { job_id: jobId }));
    }
    return changed;
  }
  markPrescanJobFailed(jobId, opts) {
    const changed = this.mirror.markPrescanJobFailed(jobId, opts);
    if (changed) {
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: jobId }, { status: "failed", completed_at: opts.completedAt, last_error: noteText(opts.lastError || null, NOTE_CHARS) }));
    }
    return changed;
  }
  releasePrescanJobForRetry(jobId, opts) {
    const changed = this.mirror.releasePrescanJobForRetry(jobId, opts);
    if (changed) {
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: jobId }, (r) => ({
        status: "queued",
        claimed_at: null,
        claimed_by: null,
        last_error: noteText(opts.lastError || null, NOTE_CHARS),
        retry_after: opts.retryAfter || 0,
        retries: r.retries + 1,
      })));
    }
    return changed;
  }
  setPrescanJobClassifierRef(jobId, opts) {
    const changed = this.mirror.setPrescanJobClassifierRef(jobId, opts);
    if (changed) {
      const row = this.mirror.getPrescanJob(jobId);
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: jobId }, { classifier_job_id: row.classifier_job_id || null, classifier_job_at: row.classifier_job_at ?? null }));
    }
    return changed;
  }
  deferPrescanJobForPoll(jobId, opts) {
    const changed = this.mirror.deferPrescanJobForPoll(jobId, opts);
    if (changed) {
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: jobId }, {
        status: "queued",
        claimed_at: null,
        claimed_by: null,
        last_error: noteText(opts.note || null, NOTE_CHARS),
        classifier_polls: opts.polls,
        retry_after: opts.retryAfter || 0,
      }));
    }
    return changed;
  }
  getPrescanJobByClassifierRef(classifierJobId) { return this.mirror.getPrescanJobByClassifierRef(classifierJobId); }
  wakePrescanJob(jobId) {
    const changed = this.mirror.wakePrescanJob(jobId);
    if (changed) {
      this._ffOp(() => this._patchRow("prescan_jobs", { job_id: jobId }, { retry_after: 0 }));
    }
    return changed;
  }

  // ── Upload sessions (node-local ephemeral chunked-upload state) ───────────
  createUploadSession(session) {
    const row = {
      session_id: session.session_id,
      upload_id: session.upload_id,
      s3_key: session.s3_key,
      content_hash: session.content_hash,
      mime: session.mime,
      size: session.size,
      signer_tip_id: session.signer_tip_id,
      timestamp: session.timestamp,
      signature: session.signature,
      parts_json: JSON.stringify(session.parts || []),
      completed_size: session.completed_size || 0,
      state: session.state || UPLOAD_SESSION_STATE.UPLOADING,
      result_json: session.result ? JSON.stringify(session.result) : null,
      checksum_algorithm: session.checksum_algorithm || null,
      created_at: session.created_at,
      expires_at: session.expires_at,
    };
    this.mirror.createUploadSession(session);
    this._ff(() => this._dbInsert("upload_sessions", "session_id", row, "ignore"));
    return session;
  }
  getUploadSession(sessionId) {
    return this.mirror.getUploadSession(sessionId);
  }
  updateUploadSession(sessionId, patch) {
    const updated = this.mirror.updateUploadSession(sessionId, patch);
    if (updated) {
      const updates = {};
      if (patch.parts !== undefined) updates.parts_json = JSON.stringify(patch.parts || []);
      if (patch.completed_size !== undefined) updates.completed_size = patch.completed_size;
      if (patch.expires_at !== undefined) updates.expires_at = patch.expires_at;
      if (patch.state !== undefined) updates.state = patch.state;
      if (patch.result !== undefined) updates.result_json = patch.result ? JSON.stringify(patch.result) : null;
      if (Object.keys(updates).length > 0) {
        this._ffOp(() => this._patchRow("upload_sessions", { session_id: sessionId }, updates));
      }
    }
    return updated;
  }
  deleteUploadSession(sessionId) {
    this.mirror.deleteUploadSession(sessionId);
    this._ffOp(() => this._dropRow("upload_sessions", { session_id: sessionId }));
  }
  cleanupExpiredUploadSessions(beforeMs = nowMs()) {
    const removed = this.mirror.cleanupExpiredUploadSessions(beforeMs);
    this._ffOp(() => this._dropRows("upload_sessions", (q) => q.where("expires_at", "<", beforeMs), (r) => r.expires_at < beforeMs));
    return removed;
  }
  listExpiredUploadSessions(beforeMs = nowMs()) {
    // Read-only: caller deletes each row via deleteUploadSession after aborting S3.
    return this.mirror.listExpiredUploadSessions(beforeMs);
  }
  listUploadSessionsByState(state) {
    return this.mirror.listUploadSessionsByState(state);
  }
  generateUploadSessionId() {
    return this.mirror.generateUploadSessionId();
  }

  updateContentStatus(ctid, status) {
    this.mirror.updateContentStatus(ctid, status);
    this._ffOp(() => this._patchRow("content", { tip_ctid: ctid }, { status }));
  }

  updateContentOrigin(ctid, originCode, status) {
    this.mirror.updateContentOrigin(ctid, originCode, status);
    this._ffOp(() => this._patchRow("content", { tip_ctid: ctid }, { origin_code: originCode, status }));
  }

  updateContentUrls(ctid, registeredUrls) {
    this.mirror.updateContentUrls(ctid, registeredUrls);
    const urls = Array.isArray(registeredUrls) ? registeredUrls : [];
    this._ffOp(() => this._patchRow("content", { tip_ctid: ctid }, { registered_urls: JSON.stringify(urls) }));
  }

  incrementContentCounter(ctid, field) {
    if (field !== "verification_count" && field !== "dispute_count") return;
    this.mirror.incrementContentCounter(ctid, field);
    this._ffOp(() => (this._odd.has("content")
      ? this._patchRow("content", { tip_ctid: ctid }, (r) => ({ [field]: (Number(r[field]) || 0) + 1 }))
      : this._k("content").where("tip_ctid", ctid).increment(field, 1)));
  }

  // ── Scores ─────────────────────────────────────────────────────────────────

  setScore(tipId, score, offenseCount, lastUpdatedISO) {
    this.mirror.setScore(tipId, score, offenseCount, lastUpdatedISO);
    // Persist what the mirror holds: it clamps to [0, 1000], and boot hashes the DB value.
    const held = this.mirror.getScore(tipId);
    const row = { tip_id: tipId, score: held.score, offense_count: held.offense_count, last_updated: held.last_updated };
    this._ff(() => this._dbInsert("scores", "tip_id", row, "merge"));
  }

  getScore(id) { return this.mirror.getScore(id); }

  // ── Dedup registry ─────────────────────────────────────────────────────────

  addDedupHash(hash, createdAt, tipId) {
    this.mirror.addDedupHash(hash, createdAt, tipId);
    // A snapshot brings the time as text; the column holds a number.
    const at = typeof createdAt === "string" && String(Number(createdAt)) === createdAt ? Number(createdAt) : createdAt;
    this._ff(() => this._dbInsert("dedup_registry", "dedup_hash", { dedup_hash: hash, created_at: at, tip_id: tipId || null }, "ignore"));
  }

  hasDedupHash(h) { return this.mirror.hasDedupHash(h); }
  getDedupEntry(h) { return this.mirror.getDedupEntry(h); }
  getDedupRegistration(h) { return this.mirror.getDedupRegistration(h); }
  dedupCount() { return this.mirror.dedupCount(); }

  // ── Canonical state iterator (§14 snapshot-sync) ──────────────────────────

  *iterateCanonicalState(opts) { yield* this.mirror.iterateCanonicalState(opts); }
  stateRoot() { return this.mirror.stateRoot(); }
  setOwnerHead(entityKey, txId) {
    this.mirror.setOwnerHead(entityKey, txId);
    this._ff(() => this._dbInsert("owner_heads", "entity_key", { entity_key: entityKey, tx_id: txId }, "merge"));
  }
  getOwnerHead(entityKey) { return this.mirror.getOwnerHead(entityKey); }
  // Owner-chain prev assignment + validation , delegate to the SAME shared
  // helpers the initDAG facade uses, over this adapter's mirror, so prev is
  // assigned and validated identically on every store.
  prevFor(txType, data) { return _computePrevFor(this.mirror, txType, data); }
  expectedOwnerHead(owner) { return _computeExpectedOwnerHead(this.mirror, owner); }
  noteSealedTx(txType, data, txId) { return _noteSealedTx(this.mirror, txType, data, txId); }
  isPendingSealedTx(txId) { return this.mirror.isPendingSealedTx(txId); }
  resetPendingOwnerHead(entityKey) { return this.mirror.resetPendingOwnerHead(entityKey); }
  // Pending-head primitives: _buildDagHandle's helpers probe these directly
  // with silent no-op fallbacks , missing them killed burst chaining on
  // Postgres (every seal fell back to the committed head, 2026-07-12).
  notePendingOwnerHead(entityKey, txId) { return this.mirror.notePendingOwnerHead(entityKey, txId); }
  getPendingOwnerHead(entityKey) { return this.mirror.getPendingOwnerHead(entityKey); }
  rebuildStateTree() { return this.mirror.rebuildStateTree(); }

  clearCanonicalState() {
    this.mirror.clearCanonicalState();
    // Mirror is the authoritative source for computeStateMerkleRoot; DB cleanup
    // is for restart persistence. Every table that iterateCanonicalState yields
    // MUST be deleted, otherwise leftover rows survive a snapshot install and
    // contribute to state_merkle_root -> permanent Merkle divergence.
    //
    // Buffered via _ff so, during a snapshot install (clearCanonicalState +
    // row rebuild, both inside runInTransaction), the deletes join the SAME
    // transaction as the rebuild: clear + rebuild are all-or-nothing, so a
    // failed install can never leave canonical state wiped (#58/#91).
    // Serialized (not Promise.all) so they run on the single transaction
    // connection rather than racing across the pool.
    const CANONICAL_TABLES = [
      "identities", "content", "scores", "dedup_registry", "revocations",
      "verification_providers", "nodes",
      "entity_keys", // GH #60 — entity_keys is canonical state too.
      "platform_links", "org_members", "domain_bindings", "prescan_reviews", "interests_registry",
      "protocol_params", // #39 — canonical state, cleared + rebuilt on install
      "owner_heads",
    ];
    this._ffOp(async () => {
      for (const t of CANONICAL_TABLES) await this._dropRows(t, (q) => q, () => true);
    });
  }

  // DB where-clause for one canonical row; DB pk columns differ from the
  // mirror pk string (content: tip_ctid vs ctid; composites split back out).
  _canonicalWhere(table, row) {
    switch (table) {
      case "identities": return { tip_id: row.tip_id };
      case "content": return { tip_ctid: row.ctid };
      case "scores": return { tip_id: row.tip_id };
      case "dedup_registry": return { dedup_hash: row.dedup_hash };
      case "revocations": return { tip_id: row.tip_id };
      case "domain_bindings": return { domain: row.domain };
      case "platform_links": return { id: row.id };
      case "org_members": return { invite_tx_id: row.invite_tx_id };
      case "verification_providers": return { vp_id: row.vp_id };
      case "nodes": return { node_id: row.node_id };
      case "entity_keys": return {
        entity_type: row.entity_type, entity_id: row.entity_id, valid_from_ts: row.valid_from_ts,
      };
      case "prescan_reviews": return { review_id: row.review_id };
      case "interests_registry": return { slug: row.slug };
      case "owner_heads": return { entity_key: row.entity_key };
      case "protocol_params": return {
        param_key: String(row.param_key), effective_from_height: Number(row.effective_from_height),
      };
      default: return null;
    }
  }

  deleteCanonicalRow(table, row) {
    const removed = this.mirror.deleteCanonicalRow(table, row);
    const where = this._canonicalWhere(table, row);
    if (where) this._ffOp(() => this._dropRow(table, where));
    return removed;
  }

  pruneCanonicalStateExcept(keepByTable) {
    const doomed = this.mirror.pruneCanonicalStateExcept(keepByTable);
    if (doomed.length > 0) {
      this._ffOp(async () => {
        for (const { table, row } of doomed) {
          const where = this._canonicalWhere(table, row);
          if (where) await this._dropRow(table, where);
        }
      });
    }
    return doomed;
  }

  // ── Revocations ────────────────────────────────────────────────────────────

  addRevocation(id, type, ts, txId) {
    this.mirror.addRevocation(id, type, ts, txId);
    this._ff(() => this._dbInsert("revocations", "tip_id", { tip_id: id, tx_type: type, timestamp: ts, tx_id: txId }, "ignore"));
    // Keep identities.status in sync with the revocations table so Postgres
    // reflects the same state as the in-memory mirror (which tracks revocations
    // separately). Without this, nodes that didn't originate the REVOKE_* tx
    // would show status='active' even after a revocation committed.
    this._ffOp(() => this._patchRow("identities", { tip_id: id }, { status: "revoked" }));
  }

  isRevoked(id) { return this.mirror.isRevoked(id); }
  getRevocation(id) { return this.mirror.getRevocation(id); }
  getRevocations(since) { return this.mirror.getRevocations(since); }

  // ── Domain bindings (canonical) + pending claims (local-only) ─────────────

  saveDomainBinding(rec) {
    this.mirror.saveDomainBinding(rec);
    const row = {
      domain: rec.domain,
      tip_id: rec.tip_id,
      binding_state: rec.binding_state,
      method: rec.method,
      claimed_at: rec.claimed_at,
      verified_at: rec.verified_at,
      expires_at: rec.expires_at,
      consecutive_failures: typeof rec.consecutive_failures === "number" ? rec.consecutive_failures : 0,
      node_id: rec.node_id,
      claim_signature: rec.claim_signature,
      binding_signature: rec.binding_signature,
      tx_id: rec.tx_id,
    };
    this._ff(() => this._dbInsert("domain_bindings", "domain", row, "merge"));
  }

  getDomainBinding(domain) { return this.mirror.getDomainBinding(domain); }
  getDomainBindingsByTipId(tipId) { return this.mirror.getDomainBindingsByTipId(tipId); }
  getAllDomainBindings() { return this.mirror.getAllDomainBindings(); }

  // ── Platform links (canonical, in state_merkle_root) ─────────────────────

  savePlatformLink(rec) {
    this.mirror.savePlatformLink(rec);
    const row = {
      id: rec.id,
      tip_id: rec.tip_id,
      platform: rec.platform,
      handle: rec.handle ?? null,
      profile_url: rec.profile_url,
      status: rec.status || "active",
      linked_at: rec.linked_at,
      verified_at: rec.verified_at,
      unlinked_at: rec.unlinked_at ?? null,
      unlink_tx_id: rec.unlink_tx_id ?? null,
      node_id: rec.node_id,
      tx_id: rec.tx_id,
    };
    this._ff(() => this._dbInsert("platform_links", "id", row, "merge"));
  }

  updatePlatformLinkStatus(tipId, platform, update) {
    this.mirror.updatePlatformLinkStatus(tipId, platform, update);
    this._ffOp(() => this._patchRow("platform_links", { id: `${tipId}::${platform}` }, update));
  }

  getPlatformLink(tipId, platform) { return this.mirror.getPlatformLink(tipId, platform); }
  getPlatformLinksByTipId(tipId) { return this.mirror.getPlatformLinksByTipId(tipId); }

  // ── Org members (canonical, in state_merkle_root) ─────────────────────────

  saveOrgMember(rec) {
    this.mirror.saveOrgMember(rec);
    const row = {
      invite_tx_id: rec.invite_tx_id,
      org_tip_id: rec.org_tip_id,
      member_tip_id: rec.member_tip_id,
      role: rec.role,
      extra_roles: rec.extra_roles ?? null,
      roles_claim: rec.roles_claim ?? null,
      status: rec.status,
      invited_at: rec.invited_at,
      invited_claim: rec.invited_claim ?? null,
      accepted_at: rec.accepted_at ?? null,
      add_tx_id: rec.add_tx_id ?? null,
      removed_at: rec.removed_at ?? null,
      remove_tx_id: rec.remove_tx_id ?? null,
      removed_by: rec.removed_by ?? null,
    };
    this._ff(() => this._dbInsert("org_members", "invite_tx_id", row, "merge"));
  }

  getOrgMember(inviteTxId) { return this.mirror.getOrgMember(inviteTxId); }
  getOrgMemberByAddTxId(addTxId) { return this.mirror.getOrgMemberByAddTxId(addTxId); }
  getOrgMembersByOrg(orgTipId) { return this.mirror.getOrgMembersByOrg(orgTipId); }
  getOrgMembersByMember(memberTipId) { return this.mirror.getOrgMembersByMember(memberTipId); }

  savePendingDomainClaim(rec) {
    this.mirror.savePendingDomainClaim(rec);
    const row = {
      domain: rec.domain,
      tip_id: rec.tip_id,
      method: rec.method,
      claimed_at: rec.claimed_at,
      signature: rec.signature,
      received_at: rec.received_at,
    };
    this._ff(() => this._dbInsert("pending_domain_claims", "domain", row, "merge"));
  }

  getPendingDomainClaim(domain) { return this.mirror.getPendingDomainClaim(domain); }

  deletePendingDomainClaim(domain) {
    const removed = this.mirror.deletePendingDomainClaim(domain);
    if (removed) {
      this._ffOp(() => this._dropRow("pending_domain_claims", { domain }));
    }
    return removed;
  }

  // ── Verification Providers ─────────────────────────────────────────────────

  saveVP(rec) {
    this.mirror.saveVP(rec);
    // GH #60 — auto-route public_key + algorithm to entity_keys.
    if (rec.public_key) {
      this._saveActiveEntityKeyToDb({
        entity_type: "vp",
        entity_id: rec.vp_id,
        public_key: rec.public_key,
        algorithm: rec.algorithm || "ml-dsa-65",
        valid_from_ts: rec.registered_at,
        source_tx_id: rec.tx_id || `genesis:${rec.vp_id}`,
      });
    }
    const row = {
      vp_id: rec.vp_id,
      name: rec.name,
      jurisdiction: rec.jurisdiction || "US",
      jurisdiction_tier: rec.jurisdiction_tier || "green",
      status: rec.status || "active",
      registered_at: rec.registered_at,
    };
    this._ff(() => this._dbInsert("verification_providers", "vp_id", row, "merge"));
  }

  getVP(id) { return this.mirror.getVP(id); }
  getAllVPs() { return this.mirror.getAllVPs(); }

  // ── Nodes ──────────────────────────────────────────────────────────────────

  saveNode(rec) {
    this.mirror.saveNode(rec);
    // GH #60 — auto-route public_key + algorithm to entity_keys.
    if (rec.public_key) {
      this._saveActiveEntityKeyToDb({
        entity_type: "node",
        entity_id: rec.node_id,
        public_key: rec.public_key,
        algorithm: rec.algorithm || "ml-dsa-65",
        valid_from_ts: rec.registered_at,
        source_tx_id: rec.tx_id || `genesis:${rec.node_id}`,
      });
    }
    const row = {
      node_id: rec.node_id,
      name: rec.name || null,
      status: rec.status || "active",
      api_endpoint: rec.api_endpoint || null,
      operated_by: rec.operated_by || null,
      updated_at: null,  // null for new nodes (no update committed yet)
      registered_at: rec.registered_at,
    };
    this._ff(() => this._dbInsert("nodes", "node_id", row, "merge"));
  }

  updateNodeEndpoint(nodeId, apiEndpoint, timestamp) {
    this.mirror.updateNodeEndpoint(nodeId, apiEndpoint, timestamp);
    this._ffOp(() => this._patchRow("nodes", { node_id: nodeId }, {
      api_endpoint: apiEndpoint || null,
      updated_at: timestamp ?? null,
    }));
  }

  getNode(id) { return this.mirror.getNode(id); }
  getAllNodes() { return this.mirror.getAllNodes(); }

  // ── Certificates ──────────────────────────────────────────────────────────

  saveCertificate(cert) {
    this.mirror.saveCertificate(cert);
    const row = {
      hash: cert.hash,
      round: cert.round,
      author_node_id: cert.author_node_id,
      batch_data: JSON.stringify(cert.batch),
      acknowledgments: JSON.stringify(cert.acknowledgments),
      parent_hashes: JSON.stringify(cert.parent_hashes || []),
      signature: cert.signature,
      timestamp: Number(cert.timestamp || 0),
      local_inserted_at: nowMs(),
    };
    this._logInsert("certificates", "hash", row, "ignore");
  }

  getCertificate(hash) { return this.mirror.getCertificate(hash); }
  getCertificatesByRound(round) { return this.mirror.getCertificatesByRound(round); }
  *iterateCertsByAuthor(a) { yield* this.mirror.iterateCertsByAuthor(a); }
  getCertificateByAuthorRound(a, r) { return this.mirror.getCertificateByAuthorRound(a, r); }
  getLatestRound() { return this.mirror.getLatestRound(); }
  getEarliestCertRound() { return this.mirror.getEarliestCertRound(); }
  getCertificatesFromRound(from) { return this.mirror.getCertificatesFromRound(from); }
  // §14/#49 — certs-in-range iterator used by snapshot streaming. Mirrors
  // the SQLiteStore generator. Delegates to the in-memory mirror, which has
  // the full cert window post-_hydrate.
  *iterateCertsByRoundRange(from, to) { yield* this.mirror.iterateCertsByRoundRange(from, to); }
  certificateCount() { return this.mirror.certificateCount(); }
  transactionCount() { return this.mirror.transactionCount(); }
  getAllCertificateHashes() { return this.mirror.getAllCertificateHashes(); }

  pruneCertificatesBefore(cutoffRound) {
    const n = this.mirror.pruneCertificatesBefore(cutoffRound);
    this._stateAfterLog();
    this._ffOp(() => this._dropRows("certificates", (q) => q.where("round", "<", cutoffRound), (r) => r.round < cutoffRound));
    return n;
  }

  incrementalVacuum(_maxPages) { /* no-op for server DBs */ }

  // ── Commit checkpoints ─────────────────────────────────────────────────────

  saveCommit(rec) {
    this.mirror.saveCommit(rec);
    const row = this._commitRow(rec);
    this._ff(() => this._dbInsert("commits", "round", row, "ignore"));
  }

  // Snapshot install, before the streamed history is saved: awaited, so no buffered commit row
  // can land ahead of the delete, and local rows cannot collide with it on consensus_index.
  async clearCommits() {
    this.mirror.clearCommits();
    await this.flushState();
    try {
      await this._dropRows("commits", (q) => q, () => true);
    } catch (err) {
      this.log.error(`KnexAdapter commit history clear failed , persistence lost, fail-stop: ${err.message}`);
      process.exit(78);
    }
  }

  _commitRow(rec) {
    return {
      round: rec.round,
      anchor_cert_hash: rec.anchor_cert_hash,
      leader_node_id: rec.leader_node_id,
      committee: JSON.stringify(rec.committee || []),
      support_count: rec.support_count,
      consensus_index: rec.consensus_index,
      committed_at: rec.committed_at,
      state_merkle_root: rec.state_merkle_root,
      txs_merkle_root: rec.txs_merkle_root,
      ack_signer_ids: JSON.stringify(rec.ack_signer_ids || []),
      ack_signatures: JSON.stringify(rec.ack_signatures || []),
      ack_signed_ats: JSON.stringify(rec.ack_signed_ats || []),
      cert_timestamp: Number(rec.cert_timestamp || 0),
      anchor_batch_hash: rec.anchor_batch_hash || null,
      local_inserted_at: nowMs(),
    };
  }

  getCommit(round) { return this.mirror.getCommit(round); }
  getCommitAtOrBefore(round) { return this.mirror.getCommitAtOrBefore(round); }
  getLatestCommit() { return this.mirror.getLatestCommit(); }
  getCommitsFromRound(from) { return this.mirror.getCommitsFromRound(from); }
  getCommitsInRoundRange(from, to, limit) { return this.mirror.getCommitsInRoundRange(from, to, limit); }
  getLatestConsensusIndex() { return this.mirror.getLatestConsensusIndex(); }

  // `first`: a value of the log (see _logTail).
  setConsensusMeta(key, value, first = false) {
    this.mirror.setConsensusMeta(key, value);
    if (first) return this._logInsert("consensus_meta", "key", { key, value: String(value) }, "merge", true);
    this._ff(() => this._dbInsert("consensus_meta", "key", { key, value: String(value) }, "merge"));
  }

  getConsensusMeta(key) { return this.mirror.getConsensusMeta(key); }

  *iterateAllCommitsExcept(latestRound) { yield* this.mirror.iterateAllCommitsExcept(latestRound); }

  // ── Equivocation defense ──────────────────────────────────────────────────

  recordSeenVote(round, author, batchHash, first = false) {
    const isNew = this.mirror.recordSeenVote(round, author, batchHash);
    if (isNew) this._logInsert("votes_seen", ["round", "author"], { round, author, batch_hash: batchHash, local_inserted_at: nowMs() }, "ignore", first);
    return isNew;
  }

  getSeenVote(round, author) { return this.mirror.getSeenVote(round, author); }

  pruneVotesSeenBefore(cutoffRound) {
    const n = this.mirror.pruneVotesSeenBefore(cutoffRound);
    this._stateAfterLog();
    this._ffOp(() => this._dropRows("votes_seen", (q) => q.where("round", "<", cutoffRound), (r) => r.round < cutoffRound));
    return n;
  }

  // ── Persistent Mempool ─────────────────────────────────────────────────────

  saveMempoolTx(tx) {
    this.mirror.saveMempoolTx(tx);
    this._logInsert("mempool", "tx_id", {
      tx_id: tx.tx_id,
      tx_data: JSON.stringify(tx),
      subject_tip_id: subjectTipId(tx) || null,
      received_at: nowMs(),
    }, "ignore");
  }

  getMempoolTx(txId) { return this.mirror.getMempoolTx(txId); }
  getMempoolTxs() { return this.mirror.getMempoolTxs(); }
  getMempoolTxsByTipId(tipId) { return this.mirror.getMempoolTxsByTipId(tipId); }

  deleteMempoolTx(txId) {
    this.mirror.deleteMempoolTx(txId);
    this._logDrop("mempool", "tx_id", [txId]);
  }

  pruneSupersededContentTxs() {
    const ids = this.mirror.pruneSupersededContentTxs();
    if (ids.length > 0) this._ffOp(() => this._dropByIds("transactions", "tx_id", ids));
    return ids;
  }
  async pruneCommitteeRotationsAfter(rotationNumber) {
    const removed = this.mirror.pruneCommitteeRotationsAfter(rotationNumber);
    if (removed.length === 0) return removed;
    await this.flushState();
    try {
      await this._dropRows("committee_history", (q) => q.where("rotation_number", ">", rotationNumber), (r) => r.rotation_number > rotationNumber);
    } catch (err) {
      this.log.error(`KnexAdapter rotation history prune failed , persistence lost, fail-stop: ${err.message}`);
      process.exit(78);
    }
    return removed;
  }
  async pruneTransactionsExcept(keepIds) {
    const ids = this.mirror.pruneTransactionsExcept(keepIds);
    await this.flushState();
    try {
      await this._dropByIds("transactions", "tx_id", ids);
    } catch (err) {
      this.log.error(`KnexAdapter tx history prune failed , persistence lost, fail-stop: ${err.message}`);
      process.exit(78);
    }
    return ids;
  }
  deleteMempoolTxs(txIds) {
    this.mirror.deleteMempoolTxs(txIds);
    if (txIds.length > 0) {
      this._logDrop("mempool", "tx_id", txIds);
    }
  }

  clearStaleMempoolTxs(beforeUnixSec) {
    // MemoryStore is a no-op; for DB we clean expired rows
    this._ffOp(() => this._dropRows("mempool", (q) => q.where("received_at", "<", beforeUnixSec), (r) => r.received_at < beforeUnixSec));
  }

  mempoolCount() { return this.mirror.mempoolCount(); }

  // ── Tx Rejections ─────────────────────────────────────────────────────────

  saveTxRejection(rec) {
    const inserted = this.mirror.saveTxRejection(rec);
    if (inserted) {
      const at = rec.rejected_at_ms != null ? rec.rejected_at_ms : nowMs();
      const txData = rec.tx_data == null ? null
        : (typeof rec.tx_data === "string" ? rec.tx_data : JSON.stringify(rec.tx_data));
      const subj = rec.tx_data && typeof rec.tx_data === "object" ? noteText(subjectTipId(rec.tx_data), 512) : null;
      this._ff(() => this._dbInsert("tx_rejections", "tx_id", {
        tx_id: rec.tx_id,
        reason: rec.reason,
        reason_detail: rec.reason_detail || null,
        rejected_at_ms: at,
        rejected_at_round: rec.rejected_at_round || null,
        dropper_node_id: rec.dropper_node_id,
        tx_type: rec.tx_type || null,
        origin_node_id: rec.origin_node_id || null,
        tx_data: txData,
        subject_tip_id: subj,
      }, "merge"));   // the mirror decided: a new row, or a judgment in the place of another
    }
    return inserted;
  }

  getTxRejection(txId) { return this.mirror.getTxRejection(txId); }
  deleteTxRejection(txId) {
    if (!this.mirror.deleteTxRejection(txId)) return false;
    this._ffOp(() => this._dropRow("tx_rejections", { tx_id: txId }));   // in turn with the writes of saveTxRejection
    return true;
  }
  getTxRejectionsByReason(reason, opts) { return this.mirror.getTxRejectionsByReason(reason, opts); }
  getTxRejectionsByTipId(tipId) { return this.mirror.getTxRejectionsByTipId(tipId); }
  countTxRejections() { return this.mirror.countTxRejections(); }

  // ── DB Transactions (C-2 / #91) ─────────────────────────────────────────────
  // The mirror writes inside fn() are synchronous + atomic (Map ops). The DB
  // writes are queued via _ff(). We BUFFER those queued writes during fn() and
  // flush them as ONE knex.transaction() so a crash or a mid-batch failure can
  // never leave a partially-written round / snapshot on the server DB (which on
  // restart rehydrates a divergent mirror -> state_merkle_root fork -> halt;
  // #58 was this). No pool connection is held during fn() (writes are buffered,
  // not executed), so the old "wrap fn() in knex.transaction()" pool-exhaustion
  // deadlock can't happen: the transaction opens AFTER fn() returns and runs
  // every buffered write on its single connection (via this._k / this._activeTrx).
  runInTransaction(fn) {
    // Nested: join the enclosing transaction; a throw drops only this call's writes (an SQLite savepoint).
    if (this._txBuffer) {
      const mark = this._txBuffer.length;
      const drops = [...this._txDrops];
      try { return fn(); } catch (err) {
        this._txBuffer.length = mark;
        this._txDrops.clear();
        for (const key of drops) this._txDrops.add(key);
        throw err;
      }
    }
    const buffer = [];
    const prevBuffer = this._txBuffer;
    this._txBuffer = buffer;
    const drops = this._txDrops = new Set();
    let result;
    try {
      result = fn();   // sync: mirror writes + buffered DB writes; may throw
    } finally {
      this._txBuffer = prevBuffer;
      this._txDrops = null;
    }
    // A synchronous throw above propagates here (buffer discarded, nothing
    // flushed) — all-or-nothing, matching the SQLite path.
    if (buffer.length > 0) {
      const log = this._logChain;   // what this commit builds on is stored before it
      if (log) for (const key of drops) this._dropping.set(key, buffer); else drops.clear();
      this._ffPendingSince.push(nowMs());
      this._ffChain = (this._ffChain || Promise.resolve())
        .then(() => this._ffAfter(log))
        .then(() => this.knex.transaction(async (trx) => {
          const prevTrx = this._activeTrx;
          this._activeTrx = trx;
          try {
            for (const w of buffer) await w();   // any throw rolls back the lot
          } finally {
            this._activeTrx = prevTrx;
          }
        }))
        // The whole round is missing on disk. Rounds written after it would leave a hole that a
        // restart cannot see; stopping here, the restart goes on from the round before.
        .catch(err => this._failStop("transaction rolled back", err))
        .finally(() => {
          this._ffPendingSince.shift();
          this._ffLastSettledMs = nowMs();
          for (const key of drops) if (this._dropping.get(key) === buffer) this._dropping.delete(key);
        });
    }
    return result;
  }

  // ── Backfill ──────────────────────────────────────────────────────────────
  // Mirror is hydrated with correct subject_tip_ids during migrate().
  // Schedule async DB backfill for any null rows (non-critical).

  backfillSubjectTipId(_subjectTipIdFn) {
    this._backfillSubjectTipIdAsync().catch(err =>
      this.log.warn(`subject_tip_id DB backfill failed: ${err.message}`)
    );
    return { transactions: 0, mempool: 0, tx_rejections: 0 };
  }

  async _backfillSubjectTipIdAsync() {
    const nullTxs = await this.knex("transactions").select("tx_id", "tx_type", "data").whereNull("subject_tip_id");
    for (const row of nullTxs) {
      const subj = subjectTipId({ tx_type: row.tx_type, data: _j(row.data) || {} });
      if (subj && !this._odd.misfit("transactions", { subject_tip_id: subj })) await this.knex("transactions").where("tx_id", row.tx_id).update({ subject_tip_id: subj });
    }
    const nullMp = await this.knex("mempool").select("tx_id", "tx_data").whereNull("subject_tip_id");
    for (const row of nullMp) {
      const tx = _j(row.tx_data) || {};
      const subj = subjectTipId(tx);
      if (subj && !this._odd.misfit("mempool", { subject_tip_id: subj })) await this.knex("mempool").where("tx_id", row.tx_id).update({ subject_tip_id: subj });
    }
    const nullRej = await this.knex("tx_rejections").select("tx_id", "tx_data").whereNull("subject_tip_id");
    for (const row of nullRej) {
      const tx = _j(row.tx_data) || {};
      const subj = subjectTipId(tx);
      if (subj && !this._odd.misfit("tx_rejections", { subject_tip_id: subj })) await this.knex("tx_rejections").where("tx_id", row.tx_id).update({ subject_tip_id: subj });
    }
  }

  // ── Committee history ──────────────────────────────────────────────────────

  saveCommitteeRotation(rec) {
    this.mirror.saveCommitteeRotation(rec);
    const row = {
      rotation_number: rec.rotation_number,
      effective_round: rec.effective_round,
      committee: JSON.stringify(rec.committee || []),
      prev_rotation: rec.prev_rotation == null ? null : rec.prev_rotation,
      signer_node_ids: JSON.stringify(rec.signer_node_ids || []),
      signatures: JSON.stringify(rec.signatures || []),
      payload_hash: rec.payload_hash || null,
      committed_at: rec.committed_at || nowMs(),
      local_inserted_at: nowMs(),
    };
    this._ff(() => this._dbInsert("committee_history", "rotation_number", row, "merge"));
  }

  getCommitteeRotation(n) { return this.mirror.getCommitteeRotation(n); }
  getLatestRotation() { return this.mirror.getLatestRotation(); }
  getCommitteeAtRound(r) { return this.mirror.getCommitteeAtRound(r); }
  *getRotationsFromGenesis() { yield* this.mirror.getRotationsFromGenesis(); }

  // ── Interests registry ─────────────────────────────────────────────────────

  saveInterest(rec) {
    this.mirror.saveInterest(rec);
    const row = {
      slug: rec.slug,
      label: rec.label,
      category: rec.category,
      registered_at: rec.registered_at,
      registered_by_vp_id: rec.registered_by_vp_id || null,
      tx_id: rec.tx_id || null,
      local_inserted_at: nowMs(),
    };
    this._ff(() => this._dbInsert("interests_registry", "slug", row, "merge"));
  }

  getInterest(slug) { return this.mirror.getInterest(slug); }
  getAllInterests() { return this.mirror.getAllInterests(); }
  interestCount() { return this.mirror.interestCount(); }

  // ── Protocol params (#39) ───────────────────────────────────────────────────
  // The mirror canonicalises `value` from the raw scalar; the DB row must hold
  // the IDENTICAL string, so encode once here and reuse it. INSERT OR IGNORE
  // (rows immutable per (param_key, effective_from_height)).
  saveProtocolParam(rec) {
    this.mirror.saveProtocolParam(rec);
    const row = {
      param_key: String(rec.param_key),
      value: canonicalJson(rec.value),
      effective_from_height: Number(rec.effective_from_height),
      update_tx_id: String(rec.update_tx_id),
    };
    this._ff(() => this._dbInsert("protocol_params", ["param_key", "effective_from_height"], row, "ignore"));
  }
  getProtocolParam(key, height) { return this.mirror.getProtocolParam(key, height); }
  getProtocolParamAt(key, height) { return this.mirror.getProtocolParamAt(key, height); }
  getActiveProtocolParams(height) { return this.mirror.getActiveProtocolParams(height); }

  // ── Prescan reviews ────────────────────────────────────────────────────────

  savePrescanReview(rec) {
    this.mirror.savePrescanReview(rec);
    // ctid → tip_ctid on save (PostgreSQL system-column collision).
    const row = {
      review_id: rec.review_id,
      tip_ctid: rec.ctid,
      creator_tip_id: rec.creator_tip_id,
      assigned_reviewer: rec.assigned_reviewer || null,
      triggered_at_round: rec.triggered_at_round,
      triggered_at_ms: rec.triggered_at_ms == null ? null : rec.triggered_at_ms,
      decided_at_round: rec.decided_at_round == null ? null : rec.decided_at_round,
      confirmed_at_round: rec.confirmed_at_round == null ? null : rec.confirmed_at_round,
      confirmed_at_ms: rec.confirmed_at_ms == null ? null : rec.confirmed_at_ms,
      state: rec.state || "triggered",
      decision_note: rec.decision_note || null,
      suggested_origin: rec.suggested_origin || null,
    };
    this._ff(() => this._dbInsert("prescan_reviews", "review_id", row, "merge"));
  }

  getPrescanReview(reviewId) { return this.mirror.getPrescanReview(reviewId); }
  getOpenPrescanReviewByCtid(ctid) { return this.mirror.getOpenPrescanReviewByCtid(ctid); }
  getPrescanReviewsByReviewer(tipId) { return this.mirror.getPrescanReviewsByReviewer(tipId); }
  getPrescanReviewsByCtid(ctid) { return this.mirror.getPrescanReviewsByCtid(ctid); }
  // Trigger-facing scan methods — read from the in-memory mirror.
  // The mirror is canonical for these (the trigger runs at every
  // round-end and needs O(1) read access); SQL-side equivalents
  // would be redundant.
  getContentsNeedingReview(nowMs) { return this.mirror.getContentsNeedingReview(nowMs); }
  getContentsStuckInPrescan(failOpenCutoffMs) { return this.mirror.getContentsStuckInPrescan(failOpenCutoffMs); }
  getReviewsNeedingAutoEscalation(nowMs) { return this.mirror.getReviewsNeedingAutoEscalation(nowMs); }
  getReviewsNeedingAutoRecuse(nowMs) { return this.mirror.getReviewsNeedingAutoRecuse(nowMs); }
  listTriggeredPrescanReviews() { return this.mirror.listTriggeredPrescanReviews(); }

  // ── Rotation participation ─────────────────────────────────────────────────

  incrementRotationParticipation(nodeId, rotationNumber, bucket = 0) {
    this.mirror.incrementRotationParticipation(nodeId, rotationNumber, bucket);
    const count = (this.mirror._rotationParticipation.get(`${nodeId}|${rotationNumber}|${bucket}`) || 0);
    this._ff(() => this._dbInsert("rotation_participation",
      ["node_id", "rotation_number", "bucket"],
      { node_id: nodeId, rotation_number: rotationNumber, bucket, count },
      "merge"
    ));
  }

  getRotationParticipation(n) { return this.mirror.getRotationParticipation(n); }

  pruneRotationParticipationBefore(n) {
    const removed = this.mirror.pruneRotationParticipationBefore(n);
    this._ffOp(() => this._dropRows("rotation_participation", (q) => q.where("rotation_number", "<", n), (r) => r.rotation_number < n));
    return removed;
  }

  setRotationParticipation(nodeId, rotationNumber, bucket, count) {
    this.mirror.setRotationParticipation(nodeId, rotationNumber, bucket, count);
    this._ff(() => this._dbInsert("rotation_participation",
      ["node_id", "rotation_number", "bucket"],
      { node_id: nodeId, rotation_number: rotationNumber, bucket: bucket ?? 0, count },
      "merge"
    ));
  }

  deleteRotationParticipationByRotation(rotationNumber) {
    const removed = this.mirror.deleteRotationParticipationByRotation(rotationNumber);
    this._ffOp(() => this._dropRows("rotation_participation", (q) => q.where({ rotation_number: rotationNumber }), (r) => r.rotation_number === rotationNumber));
    return removed;
  }

  *iterateRotationParticipationForSnapshot() {
    yield* this.mirror.iterateRotationParticipationForSnapshot();
  }

  // ── Lifecycle ──────────────────────────────────────────────────────────────

  /**
   * Wait for all fire-and-forget DB writes (_ff chain) to settle. Called
   * during shutdown so the last few writes from in-flight workers (e.g.
   * prescan_jobs.markDone) actually land in Postgres before the process
   * exits. Without this, a worker that finished a classifier call milliseconds
   * before SIGTERM would emit PRESCAN_COMPLETED but the queue's "done" mark
   * would race with process exit and lose, leaving an orphaned 'claimed' row
   * for the claim-timeout safety net to recover.
   */
  async flush() {
    await this.flushState();
    await this._advisoryChain;   // each of its writes has a time limit
  }

  async flushState() {
    this._chainBulkPass();
    // Both as they are now: a later commit may wait for the log, and the log for this.
    const log = this._logChain, state = this._ffChain;
    if (log) await log;
    if (state) {
      try { await state; } catch { /* per-write errors already logged */ }
    }
  }

  // Bulk rows ride the write chain: each pass takes the rows buffered when it is queued, so
  // concurrent flushers never share a batch and a buffered insert keeps its place before later writes.
  _chainBulkPass() {
    if (!this._bulkInstall) return;
    const taken = [];
    for (const [table, buf] of this._bulkInstall) {
      if (buf.rows.length > 0) taken.push([table, buf.pkCols, buf.onConflict, buf.rows.splice(0)]);
    }
    if (taken.length === 0) return;
    this._chainWrite(async () => {
      for (const [table, pkCols, onConflict, rows] of taken) await this._insertBulkRows(table, pkCols, onConflict, rows);
      // Bulk rows bypass the per-row path; a stale clock read the first post-install
      // write as a multi-minute stall and fail-stopped a healthy node.
      this._ffLastSettledMs = nowMs();
    });
  }

  // batchInsert each table's buffer (chunked under the bind-parameter cap). A
  // failed chunk fail-stops: a partial snapshot rehydrates a divergent mirror on
  // restart, and the crash marker keeps the node in syncing either way.
  async _flushBulkBuffers(buffers = this._bulkInstall) {
    if (!buffers) return;
    for (const [table, buf] of buffers) {
      const rows = buf.rows.splice(0);
      if (rows.length > 0) await this._insertBulkRows(table, buf.pkCols, buf.onConflict, rows);
    }
    // Bulk rows bypass the _ff chain; a stale clock read the first post-install
    // write as a multi-minute stall and fail-stopped a healthy node.
    this._ffLastSettledMs = nowMs();
  }

  async _insertBulkRows(table, pkCols, onConflict, rows) {
    // transactions/certs/commits are not cleared before install and the joiner's
    // genesis seed already wrote the genesis rows, so the full-history stream
    // collides on tx_id: insert with ON CONFLICT (skip the dupes), never fail-stop.
    const pks = Array.isArray(pkCols) ? pkCols : [pkCols];
    const conflictTarget = pks.length === 1 ? pks[0] : pks;
    // Postgres rejects one upsert statement touching a key twice; collapse
    // the buffer to one row per key (same as applying in order): the last for
    // "merge", the first for "ignore".
    const byPk = new Map();
    for (const r of rows) {
      const key = JSON.stringify(pks.map(c => r[c]));
      if (onConflict === "merge" || !byPk.has(key)) byPk.set(key, r);
    }
    let rowsOut = [...byPk.values()];
    try {
      // One key, one row here, so the few that go through odd_rows can be written first.
      const special = new Set(rowsOut.filter((r) => this._odd.misfit(table, r)
        || (this._odd.has(table) && this._odd.get(table, OddRows.key(pks, r)))));
      if (special.size > 0) {
        for (const r of special) await this._putRow(table, pkCols, r, onConflict);
        rowsOut = rowsOut.filter((r) => !special.has(r));
      }
      for (let i = 0; i < rowsOut.length; i += SNAPSHOT_BULK_CHUNK_ROWS) {
        const chunk = rowsOut.slice(i, i + SNAPSHOT_BULK_CHUNK_ROWS);
        // "ignore" names no column: a conflict on another unique index must not lose the chunk.
        const q = this._k(table).insert(chunk);
        await (onConflict === "merge" ? q.onConflict(conflictTarget).merge() : q.onConflict().ignore())
          .catch(err => { if (!_isDuplicateKeyError(err)) throw err; });
      }
    } catch (err) {
      this._failStop(`bulk install failed on ${table}`, err);
    }
  }

  beginBulkInstall() { this._bulkInstall = new Map(); }
  // Rows buffered after the last flush (a concurrent writer) are already in the mirror, so they
  // join the write chain instead of being dropped.
  endBulkInstall() {
    this._chainBulkPass();
    this._bulkInstall = null;
  }

  close() {
    clearInterval(this._ffWatchdog);
    clearInterval(this._parityTimer);
    try { this.knex.destroy(); } catch { /* ignore */ }
  }
}

module.exports = { KnexAdapter, PRIMARY_KEYS };
