/**
 * @file tests/store-conformance.test.js
 * @description Store conformance suite — the executable contract every DAG
 * store implementation must satisfy. One spec, run via describe.each against
 * each store factory, so any behavioral divergence between implementations
 * fails CI here instead of forking the network at runtime.
 *
 * Contract groups:
 *   1.  Transactions — addTx auto-fill, tamper rejection, ordered iteration
 *   2.  Identity + entity_keys — round-trip, key routing, rotation history
 *   3.  Scores / dedup — determinism guards (caller must pass tx-derived
 *       timestamps), clamping, first-write-wins on duplicate dedup hashes
 *   4.  Revocations — registry row + identity status flip
 *   5.  Content — round-trip + status transitions
 *   6.  Mempool — round-trip, bulk delete, counts
 *   7.  Prescan jobs — lifecycle transitions, oldest-first claim, stuck-claim
 *       recovery, single-winner claim (pins the contract any future async
 *       store implementation must preserve)
 *   8.  Upload sessions — node-local ephemeral chunked-upload state
 *   9.  Certificates / commits / votes_seen — idempotency, GC cutoffs,
 *       first-wins equivocation defense
 *   10. Committee history — replace-by-rotation_number, effective_round
 *       boundary semantics
 *   11. Domain bindings + platform links — round-trip, partial update merge
 *   12. Canonical state — clearCanonicalState completeness (incl. the dedup
 *       tip_id registry), reconcile primitives (deleteCanonicalRow /
 *       pruneCanonicalStateExcept exactness + root sync), cross-store
 *       deterministic iteration
 *   13. runInTransaction — rollback-on-throw. Implementations that are
 *       known no-ops are pinned with test.failing so the gap stays visible
 *       in CI output and flips to a hard failure the moment a fix lands
 *       (the failing-marker must then be removed).
 *
 * Adding a store: append a factory row to STORES. Adding a store method:
 * add its contract cases here once — every implementation is then held to
 * them automatically.
 *
 * The Knex/Postgres adapter runs this same spec when TIP_CONFORMANCE_PG=1
 * (CI postgres profile provides a scratch database); it is skipped locally.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");

const SRC = path.resolve(__dirname, "../src");
const SHARED = path.resolve(__dirname, "../../shared");
const { initDAG, initDAGAsync, canonicalPk } = require(path.join(SRC, "dag"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const { canonicalJson } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));

// ── Store factories ────────────────────────────────────────────────────────

let tmpDir;
let fileSeq = 0;
const openDags = [];

beforeAll(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tip-store-conformance-"));
});

afterAll(async () => {
  for (const dag of openDags) {
    try { await dag.flush(); dag.close(); } catch { /* already closed */ }
  }
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function track(dag) {
  openDags.push(dag);
  return dag;
}

// caps.atomicRollback: whether runInTransaction provides real rollback-on-throw.
// memory=false is the documented no-op (`dag.js` MemoryStore.runInTransaction);
// pinned below with test.failing until the storage rework lands.
const STORES = [
  ["memory", async () => track(initDAG({ dbPath: ":memory:" })), { atomicRollback: false }],
  ["sqlite", async () => track(initDAG({ dbPath: path.join(tmpDir, `conformance-${fileSeq++}.db`) })), { atomicRollback: true }],
];

if (process.env.TIP_CONFORMANCE_PG === "1") {
  const { randomBytes } = require("crypto");
  const { pg } = require("../knexfile");
  const admin = require("knex")(pg);
  const stores = new Map();

  // A new adapter hydrates any rows left by the previous test. Give each
  // store its own schema, including every connection in its pool.
  async function makePgDag() {
    const schema = `tip_conformance_${randomBytes(8).toString("hex")}`;
    await admin.schema.createSchema(schema);
    stores.set(schema, null);
    const dag = await initDAGAsync({
      dbDriver: "postgres",
      dbUrl: { ...pg.connection, options: `-c search_path=${schema}` },
    });
    stores.set(schema, dag);
    // Startup can fall back to memory if the adapter fails to load.
    expect(dag._store.knex).toBeDefined();
    return dag;
  }

  afterEach(async () => {
    for (const [schema, dag] of stores) {
      try {
        await dag?.flush();
      } finally {
        dag?.close();
        await admin.schema.dropSchema(schema, true);
        stores.delete(schema);
      }
    }
  });
  afterAll(() => admin.destroy());

  STORES.push([
    "knex-pg",
    makePgDag,
    { atomicRollback: false },
  ]);
}

// ── Fixtures ───────────────────────────────────────────────────────────────

let seq = 0;
const uniq = (prefix) => `${prefix}-${nowMs().toString(36)}-${seq++}`;
// A unique 64-hex id: the Postgres store keeps rows across tests, so fixed ids collide there.
const uniqHex = () => require("crypto").randomBytes(32).toString("hex");

const T0 = 1773532800000; // fixed base timestamp (genesis epoch) for deterministic rows

function identityRec(tipId, overrides = {}) {
  return {
    tip_id: tipId,
    status: "active",
    registered_at: T0,
    verification_tier: "VERIFIED",
    region: "US",
    public_key: `pk-${tipId}`,
    algorithm: "ml-dsa-65",
    biometric_commit: "a".repeat(64),
    ...overrides,
  };
}

function contentRec(ctid, authorTipId, overrides = {}) {
  return {
    ctid,
    author_tip_id: authorTipId,
    signer_tip_id: authorTipId,
    content_hash: `hash-${ctid}`,
    origin_code: "OH",
    cna_version: "2.2",
    status: "active",
    registered_at: T0,
    ...overrides,
  };
}

function prescanJob(jobId, createdAt) {
  return { job_id: jobId, ctid: uniq("ct"), payload: JSON.stringify({ kind: "text" }), created_at: createdAt };
}

function uploadSession(sessionId, overrides = {}) {
  const createdAt = nowMs();
  return {
    session_id: sessionId,
    upload_id: `up-${sessionId}`,
    s3_key: `media/${sessionId.slice(0, 2)}/${sessionId.slice(2)}.bin`,
    content_hash: "a".repeat(64),
    mime: "video/mp4",
    size: 12345,
    signer_tip_id: uniq("id"),
    timestamp: T0,
    signature: "ab",
    parts: [],
    completed_size: 0,
    created_at: createdAt,
    expires_at: createdAt + 86400000,
    ...overrides,
  };
}

function certRec(round, author, overrides = {}) {
  const batchHash = uniq("bh");
  return {
    hash: uniq("cert"),
    round,
    author_node_id: author,
    batch: { hash: batchHash, round, author_node_id: author, txs: [] },
    acknowledgments: [],
    parent_hashes: [],
    signature: `sig-${batchHash}`,
    timestamp: T0 + round,
    ...overrides,
  };
}

function commitRec(round, overrides = {}) {
  return {
    round,
    anchor_cert_hash: `anchor-${round}`,
    leader_node_id: "n1",
    committee: ["n1", "n2"],
    support_count: 2,
    consensus_index: round,
    committed_at: T0 + round,
    state_merkle_root: `sr-${round}`,
    txs_merkle_root: `tr-${round}`,
    ack_signer_ids: ["n1", "n2"],
    ack_signatures: ["s1", "s2"],
    ack_signed_ats: [T0, T0],
    anchor_batch_hash: `ab-${round}`,
    cert_timestamp: T0 + round,
    ...overrides,
  };
}

// ═══════════════════════════════════════════════════════════════════════════

describe.each(STORES)("store contract: %s", (storeName, makeDag, caps) => {
  const atomic = caps.atomicRollback ? test : test.failing;

  // ── 1. Transactions ──────────────────────────────────────────────────────

  test("addTx auto-fills timestamp/tx_id and getTx round-trips", async () => {
    const dag = await makeDag();
    const before = dag.count();
    const tx = dag.addTx({ tx_type: "TEST_EVENT", data: { n: 1 } });

    expect(tx.tx_id).toBeTruthy();
    expect(tx.timestamp).toBeGreaterThan(0);
    expect(dag.count()).toBe(before + 1);

    const got = dag.getTx(tx.tx_id);
    expect(got.tx_type).toBe("TEST_EVENT");
    expect(got.data).toEqual({ n: 1 });
    expect(got.timestamp).toBe(tx.timestamp);
  });

  test("addTx rejects a tampered tx whose tx_id no longer matches canonical form", async () => {
    const dag = await makeDag();
    const tx = dag.addTx({ tx_type: "TEST_EVENT", data: { n: 2 } });
    expect(() => dag.addTx({ ...tx, data: { n: 999 } })).toThrow(/tx_id mismatch/);
  });

  test("iterateAllTransactions yields every tx ordered by tx_id", async () => {
    const dag = await makeDag();
    for (let i = 0; i < 5; i++) dag.addTx({ tx_type: "TEST_EVENT", data: { i } });

    const ids = [...dag.iterateAllTransactions()].map(t => t.tx_id);
    expect(ids).toEqual([...ids].sort());
    expect(ids).toHaveLength(dag.count());
    expect(new Set(ids).size).toBe(ids.length);
  });

  test("transactionIdSet holds exactly the stored tx ids", async () => {
    const dag = await makeDag();
    for (let i = 0; i < 5; i++) dag.addTx({ tx_type: "TEST_EVENT", data: { i, set: true } });
    await dag.flush();
    const all = [...dag.iterateAllTransactions()].map(t => t.tx_id);
    const set = dag.transactionIdSet();
    expect(set.size).toBe(all.length);
    for (const id of all) expect(set.has(id)).toBe(true);
  });

  // ── 2. Identity + entity_keys ────────────────────────────────────────────

  test("saveIdentity/getIdentity round-trips fields and routes public_key into entity_keys", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-id");
    dag.saveIdentity(identityRec(tipId));

    const got = dag.getIdentity(tipId);
    expect(got.tip_id).toBe(tipId);
    expect(got.status).toBe("active");
    expect(got.registered_at).toBe(T0);
    expect(got.verification_tier).toBe("VERIFIED");
    expect(got.public_key).toBe(`pk-${tipId}`);
    expect(got.algorithm).toBe("ml-dsa-65");
    expect(got.biometric_commit).toBe("a".repeat(64));

    const active = dag.getActiveKey("identity", tipId);
    expect(active).toEqual(expect.objectContaining({ public_key: `pk-${tipId}`, algorithm: "ml-dsa-65" }));
  });

  // SQLite re-saves with INSERT OR REPLACE and an explicit column list, so a
  // column missing there is silently reset by the next sparse update.
  test("org_id_basis round-trips and survives a later re-save of the row", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-id-lab");
    dag.saveIdentity(identityRec(tipId, { tip_id_type: "organization", org_id_basis: "lab_issued" }));
    expect(dag.getIdentity(tipId).org_id_basis).toBe("lab_issued");

    const { public_key, algorithm, ...attrs } = dag.getIdentity(tipId);
    dag.saveIdentity({ ...attrs, creator_name: "Renamed in a profile update" });
    expect(dag.getIdentity(tipId).org_id_basis).toBe("lab_issued");

    const plain = uniq("US-id-reg");
    dag.saveIdentity(identityRec(plain, { tip_id_type: "organization" }));
    expect(dag.getIdentity(plain).org_id_basis ?? null).toBe(null);
  });

  test("identity saved without biometric_commit round-trips as nullish (both stores)", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-id-nobc");
    const rec = identityRec(tipId);
    delete rec.biometric_commit;
    dag.saveIdentity(rec);
    // Absent on input: MemoryStore yields undefined, SQLite/Knex yield null.
    // _canonIdentity normalizes both to null, so state_merkle_root stays in
    // parity across stores — pin the nullish contract here.
    expect(dag.getIdentity(tipId).biometric_commit ?? null).toBe(null);
  });

  test("key rotation closes the prior key and getKeyValidAt selects by timestamp", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-rot");
    dag.saveIdentity(identityRec(tipId, { registered_at: T0 }));
    dag.saveIdentity(identityRec(tipId, { registered_at: T0 + 1000, public_key: `pk2-${tipId}` }));

    expect(dag.getActiveKey("identity", tipId).public_key).toBe(`pk2-${tipId}`);
    expect(dag.getKeyValidAt("identity", tipId, T0 + 500).public_key).toBe(`pk-${tipId}`);
    expect(dag.getKeyValidAt("identity", tipId, T0 + 1500).public_key).toBe(`pk2-${tipId}`);
    // The commit-time retirement rule reads valid_to_ts off the resolved record.
    expect(Number(dag.getKeyValidAt("identity", tipId, T0 + 500).valid_to_ts)).toBe(T0 + 1000);
    expect(dag.getKeyValidAt("identity", tipId, T0 + 1500).valid_to_ts == null).toBe(true);

    // Re-saving the same active key must not append a duplicate history row
    const rowsBefore = [...dag.iterateEntityKeys()].filter(r => r.entity_id === tipId).length;
    dag.saveIdentity(identityRec(tipId, { registered_at: T0 + 1000, public_key: `pk2-${tipId}` }));
    const rowsAfter = [...dag.iterateEntityKeys()].filter(r => r.entity_id === tipId).length;
    expect(rowsAfter).toBe(rowsBefore);
  });

  test("re-saving a rotated identity with its current key leaves entity_keys unchanged", async () => {
    // KEY_ROTATED closes the registration key at the rotation time and opens
    // the new key there. A later UPDATE_PROFILE re-saves the identity record,
    // which still carries the current public_key and registered_at. That
    // re-save must not touch the key history on any store, or the stores'
    // state roots part.
    const dag = await makeDag();
    const tipId = uniq("US-resave");
    const T_ROT = T0 + 1000;
    dag.saveIdentity(identityRec(tipId, { registered_at: T0 }));
    const open = dag.getEntityKeyHistory("identity", tipId).find(r => r.valid_to_ts == null);
    dag.saveEntityKey({ ...open, entity_type: "identity", entity_id: tipId, valid_to_ts: T_ROT });
    dag.saveEntityKey({
      entity_type: "identity", entity_id: tipId, public_key: `pk2-${tipId}`,
      algorithm: "ml-dsa-65", valid_from_ts: T_ROT, valid_to_ts: null, source_tx_id: "tx-rotation",
    });
    const history = () => dag.getEntityKeyHistory("identity", tipId)
      .map(r => [r.public_key, Number(r.valid_from_ts), r.valid_to_ts == null ? null : Number(r.valid_to_ts)]);
    const before = history();
    expect(before).toEqual([[`pk-${tipId}`, T0, T_ROT], [`pk2-${tipId}`, T_ROT, null]]);

    // The UPDATE_PROFILE re-save: the merged record, current key, original registered_at.
    dag.saveIdentity({ ...identityRec(tipId, { registered_at: T0, public_key: `pk2-${tipId}` }), juror_opt_in: true });

    expect(history()).toEqual(before);
    expect(dag.getKeyValidAt("identity", tipId, T0 + 500).public_key).toBe(`pk-${tipId}`);
    expect(dag.getActiveKey("identity", tipId).public_key).toBe(`pk2-${tipId}`);
  });

  test("identityCount reflects saved identities (metrics accessor)", async () => {
    const dag = await makeDag();
    const before = dag.identityCount();
    dag.saveIdentity(identityRec(uniq("US-cnt")));
    dag.saveIdentity(identityRec(uniq("US-cnt")));
    expect(dag.identityCount()).toBe(before + 2);
    // Re-saving an existing tip_id is an upsert, not a new row.
    const tipId = uniq("US-cnt");
    dag.saveIdentity(identityRec(tipId));
    dag.saveIdentity(identityRec(tipId, { registered_at: T0 + 1 }));
    expect(dag.identityCount()).toBe(before + 3);
  });

  // ── 3. Scores / dedup determinism guards ─────────────────────────────────

  test("setScore requires a caller-supplied timestamp and clamps to [0, 1000]", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-score");

    expect(() => dag.setScore(tipId, 500, 0)).toThrow(/lastUpdated/);

    dag.setScore(tipId, 1500, 2, T0);
    expect(dag.getScore(tipId)).toEqual(expect.objectContaining({ score: 1000, offense_count: 2, last_updated: T0 }));

    dag.setScore(tipId, -50, 0, T0 + 1);
    expect(dag.getScore(tipId).score).toBe(0);
  });

  test("addDedupHash requires createdAt, round-trips, and first write wins on duplicates", async () => {
    const dag = await makeDag();
    const hash = uniq("dedup");
    const tipId = uniq("US-dd");

    expect(() => dag.addDedupHash(hash)).toThrow(/createdAt/);

    dag.addDedupHash(hash, 1111, tipId);
    expect(dag.hasDedupHash(hash)).toBe(true);
    expect(dag.getDedupRegistration(hash)).toEqual({ dedup_hash: hash, created_at: 1111, tip_id: tipId });

    dag.addDedupHash(hash, 2222, uniq("US-other"));
    expect(dag.getDedupRegistration(hash)).toEqual({ dedup_hash: hash, created_at: 1111, tip_id: tipId });
  });

  // ── 4. Revocations ───────────────────────────────────────────────────────

  test("addRevocation records the revocation and flips the identity status", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-rev");
    dag.saveIdentity(identityRec(tipId));

    expect(dag.isRevoked(tipId)).toBe(false);
    dag.addRevocation(tipId, "IDENTITY_REVOKED", T0 + 10, uniq("tx"));

    expect(dag.isRevoked(tipId)).toBe(true);
    expect(dag.getRevocation(tipId)).toEqual(expect.objectContaining({ tip_id: tipId, tx_type: "IDENTITY_REVOKED", timestamp: T0 + 10 }));
    expect(dag.getIdentity(tipId).status).toBe("revoked");
  });

  // ── 5. Content ───────────────────────────────────────────────────────────

  test("content round-trips and status transitions are visible via getContentByStatus", async () => {
    const dag = await makeDag();
    const author = uniq("US-auth");
    const ctid = uniq("ct");
    dag.saveContent(contentRec(ctid, author));

    expect(dag.getContent(ctid)).toEqual(expect.objectContaining({ ctid, author_tip_id: author, status: "active" }));
    expect(dag.getContentByAuthor(author).map(c => c.ctid)).toContain(ctid);

    dag.updateContentStatus(ctid, "disputed");
    expect(dag.getContent(ctid).status).toBe("disputed");
    expect(dag.getContentByStatus("disputed").map(c => c.ctid)).toContain(ctid);
  });

  test("contentCount reflects saved content rows (metrics accessor)", async () => {
    const dag = await makeDag();
    const before = dag.contentCount();
    const author = uniq("US-auth");
    dag.saveContent(contentRec(uniq("ct-cnt"), author));
    dag.saveContent(contentRec(uniq("ct-cnt"), author));
    expect(dag.contentCount()).toBe(before + 2);
    // Re-saving an existing ctid is an upsert, not a new row.
    const ctid = uniq("ct-cnt");
    dag.saveContent(contentRec(ctid, author));
    dag.saveContent(contentRec(ctid, author, { status: "disputed" }));
    expect(dag.contentCount()).toBe(before + 3);
  });

  // ── 6. Mempool ───────────────────────────────────────────────────────────

  test("mempool round-trips, counts, and bulk-deletes", async () => {
    const dag = await makeDag();
    const before = dag.mempoolCount();
    const txs = [1, 2, 3].map(n => ({ tx_id: uniq("mtx"), tx_type: "TEST_EVENT", data: { n }, timestamp: T0 + n }));
    for (const tx of txs) dag.saveMempoolTx(tx);

    expect(dag.mempoolCount()).toBe(before + 3);
    expect(dag.getMempoolTx(txs[0].tx_id)).toEqual(expect.objectContaining({ tx_id: txs[0].tx_id }));

    dag.deleteMempoolTxs([txs[0].tx_id, txs[1].tx_id]);
    expect(dag.mempoolCount()).toBe(before + 1);
    expect(dag.getMempoolTx(txs[0].tx_id)).toBeNull();
    expect(dag.getMempoolTx(txs[2].tx_id)).not.toBeNull();
  });

  // ── 7. Prescan jobs ──────────────────────────────────────────────────────

  test("prescan job lifecycle: enqueue dedup, oldest-first claim, stuck recovery, transitions", async () => {
    const dag = await makeDag();
    const older = prescanJob(uniq("job"), T0);
    const newer = prescanJob(uniq("job"), T0 + 100);
    // Claims are gated on the content row existing (REGISTER_CONTENT committed)
    dag.saveContent(contentRec(older.ctid, uniq("a")));
    dag.saveContent(contentRec(newer.ctid, uniq("a")));

    expect(dag.enqueuePrescanJob(older)).toBe(true);
    expect(dag.enqueuePrescanJob(older)).toBe(false);
    expect(dag.enqueuePrescanJob(newer)).toBe(true);

    const claimed = dag.claimPrescanJob({ workerId: "w1", now: T0 + 1000, claimTimeoutMs: 5000 });
    expect(claimed.job_id).toBe(older.job_id);
    expect(claimed.status).toBe("claimed");
    expect(claimed.claimed_by).toBe("w1");

    // A claimed job within its timeout window is not reclaimable
    const second = dag.claimPrescanJob({ workerId: "w2", now: T0 + 2000, claimTimeoutMs: 5000 });
    expect(second.job_id).toBe(newer.job_id);
    expect(dag.claimPrescanJob({ workerId: "w3", now: T0 + 2000, claimTimeoutMs: 5000 })).toBeNull();

    // Stuck-claim recovery after the timeout elapses
    const stuck = dag.claimPrescanJob({ workerId: "w4", now: T0 + 20000, claimTimeoutMs: 5000 });
    expect([older.job_id, newer.job_id]).toContain(stuck.job_id);

    expect(dag.markPrescanJobDone(older.job_id, { completedAt: T0 + 30000 })).toBe(true);
    expect(dag.getPrescanJob(older.job_id)).toBeNull();   // success deletes the row (retention fix)

    expect(dag.releasePrescanJobForRetry(newer.job_id, { lastError: "boom" })).toBe(true);
    expect(dag.getPrescanJob(newer.job_id)).toEqual(expect.objectContaining({ status: "queued", retries: 1, last_error: "boom", claimed_by: null }));
  });

  test("prescan classifier job ref: set, look up, defer without a retry, wake, clear", async () => {
    const dag = await makeDag();
    const job = prescanJob(uniq("job"), T0);
    dag.saveContent(contentRec(job.ctid, uniq("a")));
    dag.enqueuePrescanJob(job);
    dag.claimPrescanJob({ workerId: "w1", now: T0 + 1000, claimTimeoutMs: 60000 });

    const ref = uniq("cj");
    expect(dag.setPrescanJobClassifierRef(job.job_id, { classifierJobId: ref, startedAt: T0 + 1000 })).toBe(true);
    expect(dag.getPrescanJobByClassifierRef(ref).job_id).toBe(job.job_id);

    expect(dag.deferPrescanJobForPoll(job.job_id, { retryAfter: T0 + 60000, polls: 1, note: "awaiting_classifier_job" })).toBe(true);
    const deferred = dag.getPrescanJob(job.job_id);
    expect(deferred).toEqual(expect.objectContaining({ status: "queued", retries: 0, classifier_job_id: ref, classifier_polls: 1 }));
    expect(Number(deferred.classifier_job_at)).toBe(T0 + 1000);

    // Deferred until retry_after; a callback wake makes it claimable now
    expect(dag.claimPrescanJob({ workerId: "w2", now: T0 + 2000, claimTimeoutMs: 60000 })).toBeNull();
    expect(dag.wakePrescanJob(job.job_id)).toBe(true);
    expect(dag.claimPrescanJob({ workerId: "w2", now: T0 + 2000, claimTimeoutMs: 60000 }).job_id).toBe(job.job_id);

    // Clearing the ref keeps the budget start
    expect(dag.setPrescanJobClassifierRef(job.job_id, { classifierJobId: null, startedAt: T0 + 5000 })).toBe(true);
    const cleared = dag.getPrescanJob(job.job_id);
    expect(cleared.classifier_job_id).toBeNull();
    expect(Number(cleared.classifier_job_at)).toBe(T0 + 1000);
    expect(dag.getPrescanJobByClassifierRef(ref)).toBeNull();
  });

  test("claim is single-winner: one queued job is never handed to two claimants", async () => {
    const dag = await makeDag();
    const job = prescanJob(uniq("job"), T0);
    dag.saveContent(contentRec(job.ctid, uniq("a")));
    dag.enqueuePrescanJob(job);

    const claims = await Promise.all(
      ["w1", "w2", "w3", "w4", "w5"].map(async (workerId) =>
        dag.claimPrescanJob({ workerId, now: T0 + 1000, claimTimeoutMs: 60000 })
      )
    );

    const winners = claims.filter(Boolean);
    expect(winners).toHaveLength(1);
    expect(winners[0].job_id).toBe(job.job_id);
  });

  // ── 8. Upload sessions (node-local ephemeral chunked-upload state) ───────

  test("createUploadSession / getUploadSession round-trip", async () => {
    const dag = await makeDag();
    const s = uploadSession(uniq("session"));
    dag.createUploadSession(s);

    const got = dag.getUploadSession(s.session_id);
    expect(got.session_id).toBe(s.session_id);
    expect(got.upload_id).toBe(s.upload_id);
    expect(got.content_hash).toBe(s.content_hash);
    expect(got.parts).toEqual([]);
    expect(got.completed_size).toBe(0);
  });

  test("updateUploadSession merges parts and completed_size", async () => {
    const dag = await makeDag();
    const s = uploadSession(uniq("session"));
    dag.createUploadSession(s);

    const updated = dag.updateUploadSession(s.session_id, {
      parts: [{ part_number: 1, etag: "e1" }],
      completed_size: 1024,
    });
    expect(updated.parts).toEqual([{ part_number: 1, etag: "e1" }]);
    expect(updated.completed_size).toBe(1024);

    const got = dag.getUploadSession(s.session_id);
    expect(got.completed_size).toBe(1024);
  });

  test("updateUploadSession persists finalize state + result; listUploadSessionsByState finds it", async () => {
    const dag = await makeDag();
    const s = uploadSession(uniq("session"));
    dag.createUploadSession(s);
    expect(dag.getUploadSession(s.session_id).state).toBe("uploading");
    expect(dag.getUploadSession(s.session_id).result).toBeNull();

    dag.updateUploadSession(s.session_id, { state: "finalizing" });
    expect(dag.listUploadSessionsByState("finalizing").map(x => x.session_id)).toContain(s.session_id);

    const updated = dag.updateUploadSession(s.session_id, { state: "complete", result: { media_id: "m1", size: 12345 } });
    expect(updated.state).toBe("complete");
    const got = dag.getUploadSession(s.session_id);
    expect(got.state).toBe("complete");
    expect(got.result).toEqual({ media_id: "m1", size: 12345 });
    expect(dag.listUploadSessionsByState("finalizing").map(x => x.session_id)).not.toContain(s.session_id);
    expect(dag.listUploadSessionsByState("complete").map(x => x.session_id)).toContain(s.session_id);
  });

  test("upload session keeps its checksum mode; absent means null", async () => {
    const dag = await makeDag();
    const plain = uploadSession(uniq("session"));
    dag.createUploadSession(plain);
    expect(dag.getUploadSession(plain.session_id).checksum_algorithm).toBeNull();
    const crc = uploadSession(uniq("session"), { checksum_algorithm: "crc32" });
    dag.createUploadSession(crc);
    expect(dag.getUploadSession(crc.session_id).checksum_algorithm).toBe("crc32");
  });

  test("deleteUploadSession removes the session", async () => {
    const dag = await makeDag();
    const s = uploadSession(uniq("session"));
    dag.createUploadSession(s);
    expect(dag.getUploadSession(s.session_id)).not.toBeNull();

    dag.deleteUploadSession(s.session_id);
    expect(dag.getUploadSession(s.session_id)).toBeNull();
  });

  test("getUploadSession returns null and deletes an expired session", async () => {
    const dag = await makeDag();
    const s = uploadSession(uniq("session"), { expires_at: nowMs() - 1000 });
    dag.createUploadSession(s);
    expect(dag.getUploadSession(s.session_id)).toBeNull();
  });

  test("cleanupExpiredUploadSessions removes only expired rows", async () => {
    const dag = await makeDag();
    const expired = uploadSession(uniq("session"), { expires_at: nowMs() - 1000 });
    const live = uploadSession(uniq("session"), { expires_at: nowMs() + 3600000 });
    dag.createUploadSession(expired);
    dag.createUploadSession(live);

    expect(dag.cleanupExpiredUploadSessions(nowMs())).toBe(1);
    expect(dag.getUploadSession(expired.session_id)).toBeNull();
    expect(dag.getUploadSession(live.session_id)).not.toBeNull();
  });

  test("listExpiredUploadSessions returns expired rows (with upload_id/s3_key) without deleting", async () => {
    const dag = await makeDag();
    const expired = uploadSession(uniq("session"), { expires_at: nowMs() - 1000 });
    const live = uploadSession(uniq("session"), { expires_at: nowMs() + 3600000 });
    dag.createUploadSession(expired);
    dag.createUploadSession(live);

    const rows = dag.listExpiredUploadSessions(nowMs());
    const ids = rows.map(r => r.session_id);
    expect(ids).toContain(expired.session_id);
    expect(ids).not.toContain(live.session_id);
    const row = rows.find(r => r.session_id === expired.session_id);
    expect(row.upload_id).toBe(expired.upload_id); // fields cleanup needs to abort S3
    expect(row.s3_key).toBe(expired.s3_key);
    // read-only: a second call still returns it (unlike cleanup, which deletes)
    expect(dag.listExpiredUploadSessions(nowMs()).map(r => r.session_id)).toContain(expired.session_id);
  });

  test("generateUploadSessionId returns 32-char lowercase hex", () => {
    const dag = initDAG({ dbPath: ":memory:" });
    track(dag);
    const id = dag.generateUploadSessionId();
    expect(id).toMatch(/^[0-9a-f]{32}$/);
  });

  // ── 9. Certificates / commits / votes_seen ──────────────────────────────

  test("certificates round-trip and pruneCertificatesBefore removes only rounds below the cutoff", async () => {
    const dag = await makeDag();
    const c1 = certRec(10, "node-a");
    const c2 = certRec(11, "node-a");
    const c3 = certRec(12, "node-b");
    for (const c of [c1, c2, c3]) dag.saveCertificate(c);

    expect(dag.getCertificate(c1.hash)).toEqual(expect.objectContaining({ hash: c1.hash, round: 10 }));
    expect(dag.getCertificatesByRound(11).map(c => c.hash)).toContain(c2.hash);
    expect(dag.getCertificateByAuthorRound("node-b", 12).hash).toBe(c3.hash);

    const pruned = dag.pruneCertificatesBefore(12);
    expect(pruned).toBe(2);
    expect(dag.getCertificate(c1.hash)).toBeNull();
    expect(dag.getCertificate(c3.hash)).not.toBeNull();
  });

  test("saveCommit is idempotent per round and consensus_meta replaces per key", async () => {
    const dag = await makeDag();
    dag.saveCommit(commitRec(50, { anchor_cert_hash: "a1" }));
    dag.saveCommit(commitRec(50, { anchor_cert_hash: "OVERWRITE", committee: ["nX"], consensus_index: 99 }));

    const commit = dag.getCommit(50);
    expect(commit.anchor_cert_hash).toBe("a1");
    expect(commit.committee).toEqual(["n1", "n2"]);
    expect(dag.getLatestCommit().round).toBeGreaterThanOrEqual(50);

    expect(dag.getConsensusMeta(`k-${storeName}`)).toBeNull();
    dag.setConsensusMeta(`k-${storeName}`, "v1");
    dag.setConsensusMeta(`k-${storeName}`, "v2");
    expect(dag.getConsensusMeta(`k-${storeName}`)).toBe("v2");
  });

  test("votes_seen is first-wins per (round, author) — equivocation defense", async () => {
    const dag = await makeDag();
    expect(dag.recordSeenVote(7, "node-a", "batch-1")).toBe(true);
    expect(dag.recordSeenVote(7, "node-a", "batch-EQUIVOCATION")).toBe(false);
    expect(dag.getSeenVote(7, "node-a")).toEqual(expect.objectContaining({ batch_hash: "batch-1" }));

    dag.recordSeenVote(8, "node-a", "batch-2");
    expect(dag.pruneVotesSeenBefore(8)).toBe(1);
    expect(dag.getSeenVote(7, "node-a")).toBeNull();
    expect(dag.getSeenVote(8, "node-a")).not.toBeNull();
  });

  // ── 10. Committee history ─────────────────────────────────────────────────

  test("committee rotations replace by rotation_number and resolve by effective_round boundary", async () => {
    const dag = await makeDag();
    const mkRotation = (rn, effectiveRound, committee) => ({
      rotation_number: rn, effective_round: effectiveRound, committee,
      prev_rotation: rn - 1, signer_node_ids: committee, signatures: [], payload_hash: `ph-${rn}`, committed_at: T0,
    });
    dag.saveCommitteeRotation(mkRotation(7, 100, ["n1", "n2", "n3"]));
    dag.saveCommitteeRotation(mkRotation(8, 200, ["n2", "n3", "n4"]));

    expect(dag.getCommitteeAtRound(150).rotation_number).toBe(7);
    expect(dag.getCommitteeAtRound(200).rotation_number).toBe(8);
    expect(dag.getCommitteeRotation(8).committee).toEqual(["n2", "n3", "n4"]);

    dag.saveCommitteeRotation(mkRotation(8, 200, ["nA", "nB", "nC"]));
    expect(dag.getCommitteeRotation(8).committee).toEqual(["nA", "nB", "nC"]);

    const rotations = [...dag.getRotationsFromGenesis()].map(r => r.rotation_number);
    expect(rotations).toEqual([...rotations].sort((a, b) => a - b));
  });

  test("pruneCommitteeRotationsAfter drops only the rotations past the given one", async () => {
    const dag = await makeDag();
    const mkRotation = (rn, effectiveRound) => ({
      rotation_number: rn, effective_round: effectiveRound, committee: ["n1", "n2", "n3"],
      prev_rotation: rn - 1, signer_node_ids: ["n1", "n2", "n3"], signatures: [], payload_hash: `ph-${rn}`, committed_at: T0,
    });
    dag.saveCommitteeRotation(mkRotation(17, 1000));
    dag.saveCommitteeRotation(mkRotation(18, 2000));
    dag.saveCommitteeRotation(mkRotation(19, 3000));

    expect((await dag.pruneCommitteeRotationsAfter(17)).sort((a, b) => a - b)).toEqual([18, 19]);
    await dag.flush();
    expect(dag.getCommitteeRotation(18)).toBeFalsy();
    expect(dag.getCommitteeRotation(17)).toBeTruthy();
    expect(dag.getLatestRotation().rotation_number).toBe(17);
    expect(await dag.pruneCommitteeRotationsAfter(17)).toEqual([]);
  });

  // ── 11. Domain bindings + platform links ────────────────────────────────

  test("domain bindings and platform links round-trip; link status update merges", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-link");
    const domain = `${uniq("example")}.org`;

    dag.saveDomainBinding({
      domain, tip_id: tipId, binding_state: "bound", method: "dns-txt",
      claimed_at: T0, verified_at: T0 + 1, expires_at: T0 + 1000, consecutive_failures: 0,
      node_id: "n1", claim_signature: "cs", binding_signature: "bs", tx_id: uniq("tx"),
    });
    expect(dag.getDomainBinding(domain)).toEqual(expect.objectContaining({ domain, tip_id: tipId, binding_state: "bound" }));
    expect(dag.getDomainBindingsByTipId(tipId).map(b => b.domain)).toContain(domain);

    dag.savePlatformLink({
      id: `${tipId}::youtube`, tip_id: tipId, platform: "youtube", handle: "@x",
      profile_url: "https://youtube.com/@x", status: "active", linked_at: T0, verified_at: T0,
      unlinked_at: null, unlink_tx_id: null, node_id: "n1", tx_id: uniq("tx"),
    });
    expect(dag.getPlatformLink(tipId, "youtube")).toEqual(expect.objectContaining({ platform: "youtube", status: "active" }));

    dag.updatePlatformLinkStatus(tipId, "youtube", { status: "unlinked", unlinked_at: T0 + 5, unlink_tx_id: uniq("tx") });
    const updated = dag.getPlatformLink(tipId, "youtube");
    expect(updated.status).toBe("unlinked");
    expect(updated.handle).toBe("@x");
  });

  test("org members round-trip; a re-save merges the status change; lookups by org, member and add_tx_id", async () => {
    const dag = await makeDag();
    const org = uniq("GB-org");
    const member = uniq("IN-member");
    const inviteTxId = uniq("tx");
    const addTxId = uniq("tx");

    dag.saveOrgMember({
      invite_tx_id: inviteTxId, org_tip_id: org, member_tip_id: member, role: "author",
      status: "invited", invited_at: T0, invited_claim: T0 - 5, accepted_at: null, add_tx_id: null,
      removed_at: null, remove_tx_id: null, removed_by: null,
    });
    expect(dag.getOrgMember(inviteTxId)).toEqual(expect.objectContaining({ status: "invited", role: "author" }));
    expect(Number(dag.getOrgMember(inviteTxId).invited_claim)).toBe(T0 - 5);
    expect(dag.getOrgMembersByOrg(org).map(r => r.member_tip_id)).toEqual([member]);
    expect(dag.getOrgMembersByMember(member).map(r => r.org_tip_id)).toEqual([org]);
    expect(dag.getOrgMemberByAddTxId(addTxId)).toBeNull();

    dag.saveOrgMember({ ...dag.getOrgMember(inviteTxId), status: "active", accepted_at: T0 + 5, add_tx_id: addTxId });
    const active = dag.getOrgMemberByAddTxId(addTxId);
    expect(active).toEqual(expect.objectContaining({ invite_tx_id: inviteTxId, status: "active", role: "author" }));
    expect(Number(active.accepted_at)).toBe(T0 + 5);

    dag.saveOrgMember({ ...active, status: "removed", removed_at: T0 + 9, remove_tx_id: uniq("tx"), removed_by: member });
    expect(dag.getOrgMember(inviteTxId).status).toBe("removed");
    expect([...dag.iterateCanonicalState()].filter(r => r.table === "org_members")).toHaveLength(1);
    expect(dag.deleteCanonicalRow("org_members", { invite_tx_id: inviteTxId })).toBe(true);
    expect(dag.getOrgMember(inviteTxId)).toBeNull();
  });

  test("site snapshots: round-trip, latest and newest-first paging per domain, a repeat save is ignored, delete moves the head", async () => {
    const dag = await makeDag();
    const hex = (c) => c.repeat(64);
    const snap = (domain, seq, prev, txId) => ({
      tx_id: txId, domain, seq, prev_snapshot_tx: prev, root: hex("a"), page_count: 30,
      template_hash: hex("b"), profile: "cf-web-1", wacz_hash: hex("c"), pack_hash: hex("d"),
      ai_signals_hash: hex("e"), captured_at: T0 + seq, signer_tip_id: "tip://id/US-aaaaaaaaaaaaaaaa",
      witness_vp_id: seq === 2 ? "tip://vp/US-0e7db4040667073a" : null, registered_at: T0 + 10 * seq,
    });
    const ids = [uniqHex(), uniqHex(), uniqHex()];
    const other = uniqHex();
    const a = uniq("a"), b = uniq("b");
    dag.saveSiteSnapshot(snap(a, 1, null, ids[0]));
    dag.saveSiteSnapshot(snap(a, 2, ids[0], ids[1]));
    dag.saveSiteSnapshot(snap(a, 3, ids[1], ids[2]));
    dag.saveSiteSnapshot(snap(b, 1, null, other));

    expect(dag.getSiteSnapshot(ids[1])).toEqual(snap(a, 2, ids[0], ids[1]));
    expect(dag.getSiteSnapshot("0".repeat(64))).toBeNull();
    expect(dag.getLatestSiteSnapshot(a).tx_id).toBe(ids[2]);
    expect(dag.getLatestSiteSnapshot(b).tx_id).toBe(other);
    expect(dag.getLatestSiteSnapshot(uniq("c"))).toBeNull();
    expect(dag.listSiteSnapshots(a, { limit: 2 }).map(r => r.seq)).toEqual([3, 2]);
    expect(dag.listSiteSnapshots(a, { before: 2, limit: 5 }).map(r => r.seq)).toEqual([1]);

    dag.saveSiteSnapshot({ ...snap(a, 2, ids[0], ids[1]), root: hex("f") });
    expect(dag.getSiteSnapshot(ids[1]).root).toBe(hex("a"));

    const mine = new Set([...ids, other]);
    expect([...dag.iterateCanonicalState()].filter(r => r.table === "site_snapshots" && mine.has(r.row.tx_id)).map(r => r.row.tx_id))
      .toEqual([...mine].sort());
    expect(dag.deleteCanonicalRow("site_snapshots", { tx_id: ids[2] })).toBe(true);
    expect(dag.getLatestSiteSnapshot(a).tx_id).toBe(ids[1]);
  });

  test("perceptual fingerprints: a batch save keeps rows already present and adds the rest", async () => {
    const dag = await makeDag();
    const fp = (ctid, idx, q) => ({
      ctid, component_idx: idx, modality: "image", profile: "cf-image-1", pipeline: "{}", quality: q,
      fingerprint: JSON.stringify({ q }), created_at: T0,
    });
    const a = uniq("site:a");
    dag.savePerceptualFingerprint(fp(a, 0, 10));
    dag.savePerceptualFingerprints([fp(a, 0, 99), fp(a, 1, 20), fp(a, 2, 30)]);
    dag.savePerceptualFingerprints([]);
    if (typeof dag.flush === "function") await dag.flush();
    const q = async (i) => Number((await dag.getPerceptualFingerprint(a, i)).quality);
    expect([await q(0), await q(1), await q(2)]).toEqual([10, 20, 30]);
  });

  test("site index rows: deleting by ctid removes fingerprints, bands, picture codes and passages of those ctids only", async () => {
    const dag = await makeDag();
    const { buildIngestRows } = require(path.join(SRC, "perceptual", "ingest"));
    const a = uniq("site:a"), b = uniq("site:b");
    for (const c of [a, b]) {
      const img = buildIngestRows({ kind: "image", profile: "cf-image-1", pdq: "ab".repeat(32), quality: 90 }, { ctid: c, componentIdx: 1, createdAt: T0 });
      dag.savePerceptualFingerprints([img.fingerprint]);
      dag.savePhashCodes(img.codes);
      dag.saveMinhashBands([{ profile: "cf-text-3", band_idx: 0, band_hash: 111, ctid: c }]);
      dag.saveDocumentPassages([{ profile: "cf-web-1", passage_key: "aaaaaaaaaaaa", owner: "tip://id/US-aaaaaaaaaaaaaaaa", ctid: c, component_idx: 0, unit: null }]);
    }
    if (typeof dag.flush === "function") await dag.flush();
    dag.deleteSiteIndexRows([a]);
    dag.deleteSiteIndexRows([]);
    if (typeof dag.flush === "function") await dag.flush();
    expect(await dag.getPerceptualFingerprint(a, 1)).toBeNull();
    expect(await dag.getPerceptualFingerprint(b, 1)).not.toBeNull();
    expect(await dag.getPhashCodesByCtid(a)).toEqual([]);
    expect((await dag.getPhashCodesByCtid(b)).length).toBe(1);
    const ours = (ctids) => ctids.filter((c) => c === a || c === b);
    expect(ours(await dag.findMinhashCandidates("cf-text-3", [111]))).toEqual([b]);
    expect(ours((await dag.findDocumentPassageCandidates("cf-web-1", ["aaaaaaaaaaaa"])).map((r) => r.ctid))).toEqual([b]);
  });

  test("passage lookups: keys spanning several read chunks give the same owners and shared counts", async () => {
    const dag = await makeDag();
    const { DOCUMENT_MATCH } = require(path.join(SHARED, "constants"));
    const n = DOCUMENT_MATCH.READ_CHUNK_ROWS * 2 + 7;
    const tag = (nowMs() % 0xffffff).toString(16).padStart(6, "0");
    const keys = Array.from({ length: n }, (_, i) => tag + i.toString(16).padStart(6, "0"));
    const a = uniq("site:a"), b = uniq("site:b");
    const ownerA = "tip://id/US-aaaaaaaaaaaaaaaa", ownerB = "tip://id/GB-bbbbbbbbbbbbbbbb";
    const bKeys = keys.filter((_, i) => i % 3 === 0);
    const row = (ctid, owner, k) => ({ profile: "cf-web-1", passage_key: k, owner, ctid, component_idx: 0, unit: null });
    dag.saveDocumentPassages([...keys.map((k) => row(a, ownerA, k)), ...bKeys.map((k) => row(b, ownerB, k))]);
    if (typeof dag.flush === "function") await dag.flush();

    const owners = await dag.countDocumentPassageOwners("cf-web-1", keys, ownerA);
    expect(owners).toHaveLength(n);
    expect(owners.filter((r) => r.owners === 1)).toHaveLength(bKeys.length);
    expect(owners.filter((r) => r.owners === 0)).toHaveLength(n - bKeys.length);
    const shared = Object.fromEntries((await dag.findDocumentPassageCandidates("cf-web-1", keys)).map((r) => [r.ctid, r.shared]));
    expect(shared).toEqual({ [a]: n, [b]: bKeys.length });
  });

  test("listContent urls: rows registering any of the URLs, each matched exactly as url is", async () => {
    const dag = await makeDag();
    const site = `https://${uniq("site")}.example`;
    const a = uniq("ct-a"), b = uniq("ct-b"), c = uniq("ct-c");
    dag.saveContent(contentRec(a, uniq("au"), { registered_at: T0 + 2, registered_urls: [`${site}/x`, `${site}/y`] }));
    dag.saveContent(contentRec(b, uniq("au"), { registered_at: T0 + 1, registered_urls: [`${site}/z`] }));
    dag.saveContent(contentRec(c, uniq("au"), { registered_at: T0, registered_urls: [`${site}/x-more`, `${site}/Z`] }));
    const ids = (urls) => dag.listContent({ urls, limit: 10 }).map((r) => r.ctid);
    expect(ids([`${site}/y`, `${site}/z`])).toEqual([a, b]);
    expect(ids([`${site}/x`])).toEqual([a]);
    expect(ids([`${site}/q`, `${site}/x-mor`])).toEqual([]);
    expect(ids([])).toEqual([]);
  });

  test("site page parts: saved once per page and store key, listed per snapshot and page, newest holder and last seq per store key", async () => {
    const dag = await makeDag();
    const hex = (c) => c.repeat(64);
    const tx1 = uniq("tx1"), tx2 = uniq("tx2");
    const k1 = `site:${tx1}:0123456789abcdef`, k2 = `site:${tx2}:0123456789abcdef`;
    const part = (pageKey, storeKey, kind, seq, snapshotTx, hash = hex("3")) => ({ page_key: pageKey, store_key: storeKey, part_hash: hash, kind, seq, snapshot_tx: snapshotTx });
    dag.saveSitePageParts([part(k1, k1, "text", 1, tx1), part(k1, `${k1}#i1`, "image", 1, tx1, hex("4"))]);
    dag.saveSitePageParts([part(k2, k1, "text", 2, tx2), part(k2, `${k2}#i1`, "image", 2, tx2, hex("5")), part(k2, k1, "text", 2, tx2, hex("6"))]);
    if (typeof dag.flush === "function") await dag.flush();

    const pick = (rows) => rows.map((r) => [r.page_key, r.store_key, r.part_hash, r.kind, Number(r.seq), r.snapshot_tx]);
    expect(pick(await dag.listSitePageParts(tx2))).toEqual([[k2, k1, hex("3"), "text", 2, tx2], [k2, `${k2}#i1`, hex("5"), "image", 2, tx2]]);
    expect(pick(await dag.getSitePageParts(k1))).toEqual([[k1, k1, hex("3"), "text", 1, tx1], [k1, `${k1}#i1`, hex("4"), "image", 1, tx1]]);
    expect((await dag.getSitePartHolder(k1)).page_key).toBe(k2);
    expect(await dag.getSitePartLastSeq(k1)).toBe(2);
    expect(await dag.getSitePartLastSeq(`${k1}#i1`)).toBe(1);
    expect(await dag.getSitePartHolder(`site:${hex("c")}:0000000000000000`)).toBeNull();
    expect(await dag.getSitePartLastSeq(`site:${hex("c")}:0000000000000000`)).toBeNull();

    dag.deleteSitePageParts([{ page_key: k2, store_key: k1 }]);
    if (typeof dag.flush === "function") await dag.flush();
    expect(await dag.getSitePartLastSeq(k1)).toBe(1);
    expect(pick(await dag.listSitePageParts(tx2))).toEqual([[k2, `${k2}#i1`, hex("5"), "image", 2, tx2]]);
  });

  test("site pages: saved once, read back and deleted", async () => {
    const dag = await makeDag();
    const hex = (c) => c.repeat(64);
    const tx = uniq("tx");
    const key = `site:${tx}:0123456789abcdef`;
    const page = { page_key: key, snapshot_tx: tx, domain: "p.example", seq: 1, url: "https://p.example/",
      text_hash: hex("1"), page_hash: hex("2"), offsite: false, changed: null, kept: null, paragraph_keys: "a b", proof: null, created_at: T0 };
    dag.saveSitePages([page]);
    dag.saveSitePages([{ ...page, paragraph_keys: "c" }]);
    if (typeof dag.flush === "function") await dag.flush();
    expect(await dag.getSitePage(key)).toEqual(expect.objectContaining({ url: "https://p.example/", paragraph_keys: "a b" }));
    expect((await dag.listSitePages(tx)).map((r) => r.page_key)).toEqual([key]);
    dag.deleteSitePages([key]);
    if (typeof dag.flush === "function") await dag.flush();
    expect(await dag.getSitePage(key)).toBeNull();
  });

  test("site snapshots: visibility is kept on a private row and absent from a public one", async () => {
    const dag = await makeDag();
    const hex = (c) => c.repeat(64);
    const snap = (txId, over = {}) => ({
      tx_id: txId, domain: "p.example", seq: 1, prev_snapshot_tx: null, root: hex("a"), page_count: 30,
      template_hash: hex("b"), profile: "cf-web-1", wacz_hash: hex("c"), pack_hash: hex("d"),
      ai_signals_hash: hex("e"), captured_at: T0, signer_tip_id: "tip://id/US-aaaaaaaaaaaaaaaa",
      witness_vp_id: null, registered_at: T0 + 10, ...over,
    });
    const [priv, pub] = [uniqHex(), uniqHex()].sort();
    dag.saveSiteSnapshot(snap(priv, { visibility: "private" }));
    dag.saveSiteSnapshot(snap(pub, { domain: "q.example", visibility: null }));
    expect(dag.getSiteSnapshot(priv)).toEqual(snap(priv, { visibility: "private" }));
    expect(dag.getSiteSnapshot(pub)).not.toHaveProperty("visibility");
    const rows = [...dag.iterateCanonicalState()].filter(r => r.table === "site_snapshots" && (r.row.tx_id === priv || r.row.tx_id === pub)).map(r => r.row);
    expect(rows.map(r => r.visibility)).toEqual(["private", undefined]);
  });

  test("domain attestations: one row per (domain, node), a newer attestation replaces it, per-domain and since listings", async () => {
    const dag = await makeDag();
    const att = (domain, node, verifiedAt, over = {}) => ({
      domain, node_id: node, tip_id: "tip://id/US-aaaaaaaaaaaaaaaa", claimed_at: T0, claimed_method: "dns",
      verified_at: verifiedAt, tx_id: `${node.slice(-1)}${domain[0]}`.repeat(32), ...over,
    });
    dag.saveDomainAttestation(att("a.example", "tip://node/n2", T0 + 20));
    dag.saveDomainAttestation(att("a.example", "tip://node/n1", T0 + 10));
    dag.saveDomainAttestation(att("b.example", "tip://node/n1", T0 + 5));
    dag.saveDomainAttestation(att("a.example", "tip://node/n1", T0 + 30, { claimed_at: T0 + 1, tx_id: "f".repeat(64) }));

    expect(dag.getDomainAttestation("a.example", "tip://node/n1")).toEqual(att("a.example", "tip://node/n1", T0 + 30, { claimed_at: T0 + 1, tx_id: "f".repeat(64) }));
    expect(dag.getDomainAttestation("a.example", "tip://node/n9")).toBeNull();
    expect(dag.listDomainAttestations("a.example").map(r => [r.node_id, r.verified_at])).toEqual([["tip://node/n1", T0 + 30], ["tip://node/n2", T0 + 20]]);
    expect(dag.listDomainAttestations("c.example")).toEqual([]);
    expect(dag.listDomainAttestationsSince(T0 + 10).map(r => `${r.domain} ${r.node_id}`)).toEqual(["a.example tip://node/n1", "a.example tip://node/n2"]);

    expect([...dag.iterateCanonicalState()].filter(r => r.table === "domain_attestations").map(r => `${r.row.domain} ${r.row.node_id}`))
      .toEqual(["a.example tip://node/n1", "a.example tip://node/n2", "b.example tip://node/n1"]);
    expect(dag.deleteCanonicalRow("domain_attestations", { domain: "a.example", node_id: "tip://node/n2" })).toBe(true);
    expect(dag.listDomainAttestations("a.example").map(r => r.node_id)).toEqual(["tip://node/n1"]);
  });

  test("site pages and ingest state (node-local): first page write wins, ingest upserts, due list skips done and future", async () => {
    const dag = await makeDag();
    const page = (key, tx, url, over = {}) => ({
      page_key: key, snapshot_tx: tx, domain: "a.example", seq: 1, url, text_hash: "a".repeat(64), page_hash: "b".repeat(64),
      offsite: false, changed: null, kept: null, paragraph_keys: "k1 k2", created_at: T0, ...over,
    });
    const tx = uniqHex();
    const k1 = `site:${tx}:1`, k2 = `site:${tx}:2`;
    const [s2, s3, s4] = [uniqHex(), uniqHex(), uniqHex()];
    dag.saveSitePages([page(k2, tx, "https://a.example/b", { offsite: true }), page(k1, tx, "https://a.example/a", { changed: true, kept: 0.5 })]);
    dag.saveSitePages([page(k1, tx, "https://a.example/a", { text_hash: "f".repeat(64) })]);
    await dag.flush();
    const a = await dag.getSitePage(k1);
    expect([a.url, a.text_hash, Number(a.changed), Number(a.kept), Number(a.offsite)]).toEqual(["https://a.example/a", "a".repeat(64), 1, 0.5, 0]);
    expect(Number((await dag.getSitePage(k2)).offsite)).toBe(1);
    expect(await dag.getSitePage(`site:${tx}:none`)).toBeNull();
    expect((await dag.listSitePages(tx)).map(r => r.page_key)).toEqual([k1, k2]);

    const ingest = (snap, seq, state, next) => ({ snapshot_tx: snap, domain: "a.example", seq, state, attempts: 1, next_attempt_at: next, last_error: null, pages: null, offsite: null, source: null, updated_at: T0 });
    dag.saveSiteIngest(ingest(s2, 2, "failed", T0 + 100));
    dag.saveSiteIngest(ingest(s3, 1, "pending", T0));
    dag.saveSiteIngest(ingest(s4, 3, "done", 0));
    dag.saveSiteIngest({ ...ingest(s3, 1, "done", 0), pages: 30, offsite: 1, source: "https://archive.test" });
    await dag.flush();
    expect(await dag.getSiteIngest(s3)).toEqual(expect.objectContaining({ state: "done", source: "https://archive.test" }));
    const due = async (at) => (await dag.listSiteIngestsDue(at)).map(r => r.snapshot_tx).filter(t => [s2, s3, s4].includes(t));
    expect(await due(T0 + 100)).toEqual([s2]);
    expect(await due(T0 + 99)).toEqual([]);
    expect(dag.getSiteSnapshot(tx)).toBeNull();
  });

  test("site page labels persist and a snapshot's pages page by URL, filtered by label and address text", async () => {
    const dag = await makeDag();
    const tx = uniqHex();
    const page = (n, url, over = {}) => ({
      page_key: `site:${tx}:${n}`, snapshot_tx: tx, domain: "a.example", seq: 1, url, text_hash: "a".repeat(64), page_hash: "b".repeat(64),
      offsite: false, changed: null, kept: null, paragraph_keys: "", created_at: T0, ...over,
    });
    dag.saveSitePages([
      page(1, "https://a.example/p_1", { origin_code: "OH", origin_at: T0, origin_changes: 0 }),
      page(2, "https://a.example/p_2", { origin_code: "AA", origin_at: T0, origin_changes: 1 }),
      page(3, "https://a.example/pq1"),
    ]);
    dag.saveSiteIngest({ snapshot_tx: tx, domain: "a.example", seq: 1, state: "done", attempts: 1, next_attempt_at: 0, labels: '{"OH":1}', site_label: "OH", updated_at: T0 });
    await dag.flush();
    const two = await dag.getSitePage(`site:${tx}:2`);
    expect([two.origin_code, Number(two.origin_at), Number(two.origin_changes)]).toEqual(["AA", T0, 1]);
    expect((await dag.getSitePage(`site:${tx}:3`)).origin_code ?? null).toBeNull();
    expect(await dag.getSiteIngest(tx)).toEqual(expect.objectContaining({ labels: '{"OH":1}', site_label: "OH" }));
    const urls = async (opts) => (await dag.listSitePagesPaged(tx, { limit: 10, ...opts })).map((r) => r.url.slice(-3));
    expect(await urls({})).toEqual(["p_1", "p_2", "pq1"]);
    expect(await urls({ limit: 1, cursor: "https://a.example/p_1" })).toEqual(["p_2"]);
    expect(await urls({ label: "none" })).toEqual(["pq1"]);
    expect(await urls({ label: "OH" })).toEqual(["p_1"]);
    expect(await urls({ q: "P_1" })).toEqual(["p_1"]);
  });

  test("bylined content: credited in authors[] without being author_tip_id, in both the lookup and the list filter", async () => {
    const dag = await makeDag();
    const org = uniq("GB-org");
    const member = uniq("IN-member");
    const byline = (ct) => ({ ...contentRec(ct, org), authors: [
      { key_mode: "attribution", role: "byline", signed: false, tip_id: org, tip_id_type: "organization" },
      { key_mode: "attribution", role: "byline", signed: false, tip_id: member, tip_id_type: "personal" },
    ] });
    const own = uniq("ct"), bylined = uniq("ct"), solo = uniq("ct");
    dag.saveContent({ ...contentRec(own, member), authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id: member, tip_id_type: "personal" }] });
    dag.saveContent(byline(bylined));
    dag.saveContent({ ...contentRec(solo, org), authors: [{ key_mode: "attribution", role: "byline", signed: false, tip_id: org, tip_id_type: "organization" }] });

    expect(dag.getContentBylined(member).map(c => c.ctid)).toEqual([bylined]);
    expect(dag.getContentBylined(org)).toEqual([]);
    expect(dag.getContentByAuthor(member).map(c => c.ctid)).toEqual([own]);
    expect(dag.listContent({ bylined: member, limit: 10 }).map(c => c.ctid)).toEqual([bylined]);
    expect(dag.listContent({ author: member, limit: 10 }).map(c => c.ctid)).toEqual([own]);
    // A prefix of the id must not match (exact JSON element match).
    expect(dag.getContentBylined(member.slice(0, -2))).toEqual([]);
  });

  test("My Content sections: kind, date range, search and the monthly summary agree on every store", async () => {
    const dag = await makeDag();
    const me = uniq("US-me");
    const other = uniq("US-other");
    const NOV1 = Date.UTC(2026, 10, 1); // 2026-11-01T00:00Z
    const H = 3600 * 1000;
    const rows = [
      // ctid suffix, registered_at, extras, urls
      ["post-a", NOV1 + 5 * H, { title: "Budget Review 2026" }, ["https://www.LinkedIn.com/posts/a"]],
      ["post-b", NOV1 + 2 * H, { title: "Café opening" }, ["https://youtu.be/xyz"]],
      ["mail-a", NOV1 + 4 * H, { email: { v: 1 } }, []],
      ["mail-b", NOV1 - 2 * H, { email: { v: 1 } }, []], // Oct 31 22:00Z, Nov 1 in UTC+3
      ["arr-not-mail", NOV1 - 30 * 24 * H, { email: ["x"], title: 42 }, ["https://example.com/a%b_c"]],
    ];
    const ct = {};
    for (const [k, at, extras, urls] of rows) {
      // Base-36 timestamps in searchable IDs can match "ab" or "42".
      ct[k] = `ct-${k}`;
      dag.saveContent(contentRec(ct[k], me, { registered_at: at, extras, registered_urls: urls }));
    }
    dag.saveContent(contentRec(uniq("ct-theirs"), other, { registered_at: NOV1 + H, extras: { email: {} } }));
    const ids = (opts) => dag.listContent({ author: me, limit: 50, ...opts }).map(c => c.ctid);

    expect(ids({ kind: "email" })).toEqual([ct["mail-a"], ct["mail-b"]]);
    expect(ids({ kind: "post" })).toEqual([ct["post-a"], ct["post-b"], ct["arr-not-mail"]]);
    // from inclusive, to exclusive.
    expect(ids({ from: NOV1 + 2 * H, to: NOV1 + 5 * H })).toEqual([ct["mail-a"], ct["post-b"]]);
    expect(ids({ kind: "post", from: NOV1 })).toEqual([ct["post-a"], ct["post-b"]]);
    expect(ids({ to: NOV1 })).toEqual([ct["mail-b"], ct["arr-not-mail"]]);
    // Search: ASCII-folded title, url, ctid; a non-string title is ignored;
    // % and _ are literal; a non-ASCII letter only matches itself.
    expect(ids({ q: "budget" })).toEqual([ct["post-a"]]);
    expect(ids({ q: "linkedin" })).toEqual([ct["post-a"]]);
    expect(ids({ q: "youtu" })).toEqual([ct["post-b"]]);
    expect(ids({ q: "café" })).toEqual([ct["post-b"]]);
    expect(ids({ q: "a%b_c" })).toEqual([ct["arr-not-mail"]]);
    expect(ids({ q: "a%b" })).toEqual([ct["arr-not-mail"]]);
    expect(ids({ q: "ab" })).toEqual([]);
    expect(ids({ q: "42" })).toEqual([]);
    expect(ids({ q: ct["mail-b"].slice(-6).toLowerCase() })).toEqual([ct["mail-b"]]);
    // Filters page with the cursor like any other list.
    const first = dag.listContent({ author: me, kind: "post", limit: 1 });
    expect(first.map(c => c.ctid)).toEqual([ct["post-a"], ct["post-b"]]);
    const next = dag.listContent({ author: me, kind: "post", limit: 1, cursor: { t: first[0].registered_at, c: first[0].ctid } });
    expect(next.map(c => c.ctid)).toEqual([ct["post-b"], ct["arr-not-mail"]]);

    expect(dag.summarizeContent({ author: me })).toEqual({
      total: 5, posts: 3, emails: 2, latest_at: NOV1 + 5 * H,
      months: [
        { month: "2026-11", posts: 2, emails: 1 },
        { month: "2026-10", posts: 1, emails: 1 },
      ],
    });
    // Moscow (UTC+3) moves mail-b (Oct 31 22:00Z) into November.
    expect(dag.summarizeContent({ author: me, tz: "Europe/Moscow" }).months).toEqual([
      { month: "2026-11", posts: 2, emails: 2 },
      { month: "2026-10", posts: 1, emails: 0 },
    ]);
    // Daylight saving: read in November (EST, UTC-5), a record made at 00:30
    // EDT on Aug 1 (04:30Z) is still August. A fixed -300 offset said July.
    const dst = uniq("US-dst");
    const AUG1 = Date.UTC(2026, 7, 1, 4, 30);
    dag.saveContent(contentRec(uniq("ct-aug"), dst, { registered_at: AUG1, extras: {} }));
    dag.saveContent(contentRec(uniq("ct-jul"), dst, { registered_at: AUG1 - 3600000, extras: {} })); // 23:30 EDT Jul 31
    expect(dag.summarizeContent({ author: dst, tz: "America/New_York" }).months).toEqual([
      { month: "2026-08", posts: 1, emails: 0 },
      { month: "2026-07", posts: 1, emails: 0 },
    ]);
    expect(dag.summarizeContent({ author: uniq("US-nobody") })).toEqual({ total: 0, posts: 0, emails: 0, latest_at: null, months: [] });
  });

  // ── 12. Canonical state ──────────────────────────────────────────────────

  test("clearCanonicalState leaves zero canonical rows", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-clear");
    dag.saveIdentity(identityRec(tipId));
    dag.saveContent(contentRec(uniq("ct"), tipId));
    dag.setScore(tipId, 500, 0, T0);
    dag.addDedupHash(uniq("dedup"), T0, tipId);

    expect([...dag.iterateCanonicalState()].length).toBeGreaterThan(0);
    dag.clearCanonicalState();

    expect([...dag.iterateCanonicalState()]).toHaveLength(0);
    expect(dag.getIdentity(tipId)).toBeNull();
    expect(dag.dedupCount()).toBe(0);
  });

  test("clearCanonicalState wipes the dedup tip_id registry — stale mappings must not survive reinstall", async () => {
    const dag = await makeDag();
    const hash = uniq("dedup");

    dag.addDedupHash(hash, 1111, uniq("US-old"));
    dag.clearCanonicalState();

    // Reinstall the same hash with no tip_id (pre-§dedup-tipId snapshots);
    // a leaked mapping here diverges state_merkle_root across peers.
    dag.addDedupHash(hash, 1111, null);
    expect(dag.getDedupRegistration(hash).tip_id).toBeNull();
  });

  test("getDedupEntry / getProtocolParamAt return exact canonical rows or null", async () => {
    const dag = await makeDag();
    const hash = uniq("dedup");
    dag.addDedupHash(hash, 1234, "tip://id/US-x");
    expect(dag.getDedupEntry(hash)).toEqual({ dedup_hash: hash, created_at: "1234", tip_id: "tip://id/US-x" });
    expect(dag.getDedupEntry(uniq("missing"))).toBeNull();

    const key = uniq("pp");
    dag.saveProtocolParam({ param_key: key, value: 7, effective_from_height: 3, update_tx_id: "aa" });
    expect(dag.getProtocolParamAt(key, 3)).toEqual({ param_key: key, value: "7", effective_from_height: 3, update_tx_id: "aa" });
    expect(dag.getProtocolParamAt(key, 4)).toBeNull();
  });

  test("pruneCanonicalStateExcept deletes exactly the rows absent from the keep-set", async () => {
    const dag = await makeDag();
    const keepId = uniq("US-keep");
    const dropId = uniq("US-drop");
    dag.saveIdentity(identityRec(keepId));

    // Baseline = genesis bootstrap + keepId. Everything added after this
    // point simulates diverged-fork rows the reconcile must remove.
    const baseline = [...dag.iterateCanonicalState()];
    const baselineRoot = computeStateMerkleRoot(dag);

    dag.saveIdentity(identityRec(dropId));
    dag.saveContent(contentRec(uniq("ct"), dropId));
    dag.addDedupHash(uniq("dedup"), T0, dropId);
    dag.saveProtocolParam({ param_key: uniq("pp"), value: 7, effective_from_height: 3, update_tx_id: "aa" });

    // Surgical single-row delete round-trips.
    expect(dag.deleteCanonicalRow("identities", { tip_id: dropId })).toBe(true);
    expect(dag.getIdentity(dropId)).toBeNull();
    dag.saveIdentity(identityRec(dropId));

    const keep = new Map();
    for (const { table, row } of baseline) {
      if (!keep.has(table)) keep.set(table, new Set());
      keep.get(table).add(canonicalPk(table, row));
    }
    const pruned = dag.pruneCanonicalStateExcept(keep);
    expect(pruned.length).toBeGreaterThan(0);
    expect(dag.getIdentity(dropId)).toBeNull();
    expect(dag.getIdentity(keepId)).toBeTruthy();

    // Post-prune state is byte-identical to the baseline, proving every
    // delete kept the SMT/root in sync.
    expect([...dag.iterateCanonicalState()]).toEqual(baseline);
    expect(computeStateMerkleRoot(dag)).toBe(baselineRoot);
  });

  // ── 13. runInTransaction ─────────────────────────────────────────────────

  atomic("runInTransaction rolls back every write when the callback throws", async () => {
    const dag = await makeDag();
    const tipId = uniq("US-txn");

    expect(() =>
      dag.runInTransaction(() => {
        dag.saveIdentity(identityRec(tipId));
        dag.setScore(tipId, 700, 0, T0);
        throw new Error("mid-commit crash");
      })
    ).toThrow("mid-commit crash");

    expect(dag.getIdentity(tipId)).toBeNull();
    expect(dag.getScore(tipId)).toBeNull();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Cross-store determinism: identical logical state must canonicalize to an
// identical row sequence on every implementation — this is the property
// state_merkle_root stands on. Insertion order is deliberately shuffled.
// ═══════════════════════════════════════════════════════════════════════════

test("cross-store: identical state yields identical canonical sequences regardless of insert order", () => {
  const a = track(initDAG({ dbPath: ":memory:" }));
  const b = track(initDAG({ dbPath: path.join(tmpDir, `conformance-cross-${fileSeq++}.db`) }));

  const tip1 = "US-cross-1";
  const tip2 = "US-cross-2";

  // Same rows, different insertion order
  a.saveIdentity(identityRec(tip1));
  a.saveIdentity(identityRec(tip2));
  a.saveContent(contentRec("ct-cross-1", tip1));
  a.setScore(tip1, 500, 0, T0);
  a.addDedupHash("dedup-cross-1", T0, tip1);

  b.addDedupHash("dedup-cross-1", T0, tip1);
  b.setScore(tip1, 500, 0, T0);
  b.saveContent(contentRec("ct-cross-1", tip1));
  b.saveIdentity(identityRec(tip2));
  b.saveIdentity(identityRec(tip1));

  const canon = (dag) => [...dag.iterateCanonicalState()].map(({ table, row }) => `${table}:${canonicalJson(row)}`);
  expect(canon(a)).toEqual(canon(b));
});
