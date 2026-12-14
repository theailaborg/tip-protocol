/**
 * @file tests/consensus/update-profile-after-rotation.test.js
 * @description After KEY_ROTATED, an UPDATE_PROFILE re-saves the
 * identity record with its current public_key and its original
 * registered_at. On the SQLite store that re-save used to rewrite
 * entity_keys (the new key back-dated to registration, the old key gone),
 * so a SQLite node's state root parted from the memory and Postgres nodes'.
 * The same transactions on a memory DAG and a SQLite DAG must leave the
 * same key history and the same state root.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const fs = require("fs");
const os = require("os");

const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair, computeTxId, shake256 } = require(path.join(SHARED, "crypto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { seedAnchorTx } = require(path.join(__dirname, "..", "helpers", "seed-anchor-tx"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const keyRotatedSchema = require(path.join(SRC, "schemas", "key-rotated"));
const updateProfileSchema = require(path.join(SRC, "schemas", "update-profile"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test-profile-after-rotation";
const VP_ID = "tip://vp/v1";
const ALICE = "tip://id/US-a11ce0000000420a";
const BASE_TS = 1767225600000;

function store(dbPath, keys) {
  const dag = initDAG({ dbPath });
  dag.saveNode({ node_id: NODE_ID, name: "t", public_key: keys.node.publicKey, status: "active", registered_at: BASE_TS });
  dag.saveVP({ vp_id: VP_ID, name: "test-vp", jurisdiction: "US", jurisdiction_tier: "green", public_key: keys.vp.publicKey, status: "active", registered_at: BASE_TS });
  dag.saveIdentity({
    tip_id: ALICE, region: "US", public_key: keys.old.publicKey, root_public_key: "00", vp_id: VP_ID,
    verification_tier: "T1", founding: false, status: "active", tip_id_type: "personal", registered_at: BASE_TS,
    tx_id: seedAnchorTx(dag, "REGISTER_IDENTITY", { tip_id: ALICE }),
  });
  dag.setScore(ALICE, 500, 0, BASE_TS);
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: keys.node.privateKey };
  return { dag, handler: createCommitHandler({ dag, scoring: initScoring(dag, config), config }) };
}

function rotationTx(dag, keys, ts, effectiveAt) {
  const fields = {
    algorithm: "ml-dsa-65", effective_at: effectiveAt, new_public_key: keys.new.publicKey,
    old_key_fingerprint: shake256(keys.old.publicKey).slice(0, 32), tip_id: ALICE,
  };
  const tx = { tx_type: TX_TYPES.KEY_ROTATED, timestamp: ts, prev: [], data: { ...fields },
    signature: keyRotatedSchema.sign(keyRotatedSchema.buildSigningPayload(fields), keys.old.privateKey) };
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = computeTxId(tx);
  return tx;
}

function profileTx(dag, keys, ts) {
  const data = { tip_id: ALICE, juror_consent: true };
  const tx = { tx_type: TX_TYPES.UPDATE_PROFILE, timestamp: ts, prev: [], data,
    signature: updateProfileSchema.sign(updateProfileSchema.buildSigningPayload(data), keys.new.privateKey) };
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = computeTxId(tx);
  return tx;
}

const history = dag => dag.getEntityKeyHistory("identity", ALICE)
  .map(r => [r.public_key, Number(r.valid_from_ts), r.valid_to_ts == null ? null : Number(r.valid_to_ts)]);

describe("UPDATE_PROFILE after KEY_ROTATED on memory and SQLite", () => {
  test("both stores keep the same key history and reach the same state root", () => {
    const keys = { node: generateMLDSAKeypair(), vp: generateMLDSAKeypair(), old: generateMLDSAKeypair(), new: generateMLDSAKeypair() };
    const dbPath = path.join(os.tmpdir(), `tip-gh420-${nowMs()}-${Math.random().toString(36).slice(2)}.db`);
    const stores = [store(":memory:", keys), store(dbPath, keys)];
    try {
      const tRot = nowMs() - 120_000;
      const rotation = rotationTx(stores[0].dag, keys, tRot, tRot);
      for (const s of stores) {
        expect(s.handler.commitOrderedTxs([rotation], 1, { certTimestamp: tRot + 1000 }).committed).toBe(1);
      }
      const afterRotation = stores.map(s => history(s.dag));
      expect(afterRotation[1]).toEqual(afterRotation[0]);
      expect(afterRotation[0]).toEqual([[keys.old.publicKey, BASE_TS, tRot], [keys.new.publicKey, tRot, null]]);

      const tProfile = nowMs() - 60_000;
      const profile = profileTx(stores[0].dag, keys, tProfile);
      for (const s of stores) {
        expect(s.handler.commitOrderedTxs([profile], 2, { certTimestamp: tProfile + 1000 }).committed).toBe(1);
        expect(s.dag.getIdentity(ALICE).juror_consent).toBe(true);
      }

      // The profile update changes identity attributes only.
      for (const s of stores) expect(history(s.dag)).toEqual(afterRotation[0]);
      expect(stores[1].dag.getKeyValidAt("identity", ALICE, BASE_TS + 1000).public_key).toBe(keys.old.publicKey);
      const [mem, sql] = stores.map(s => computeStateMerkleRoot(s.dag));
      expect(sql).toBe(mem);
    } finally {
      try { stores[1].dag.close?.(); } catch { /* ignore */ }
      for (const ext of ["", "-wal", "-shm"]) { try { fs.unlinkSync(dbPath + ext); } catch { /* ignore */ } }
    }
  });
});
