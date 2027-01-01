/**
 * @file tests/consensus/verified-marks.test.js
 * @description A record whose signature this node verified earlier commits the
 * same way as on a node that verifies it at commit. From the deterministic-
 * commit activation a mark counts only for the signatures and keys it covers.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const fs = require("fs");
const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId, shake256, mldsaVerify } = require(path.join(SHARED, "crypto"));
const { TX_TYPES } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { createVerifiedMarks } = require(path.join(SRC, "consensus", "verified-marks"));
const invited = require(path.join(SRC, "schemas", "org-member-invited"));
const keyRotated = require(path.join(SRC, "schemas", "key-rotated"));

const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
const NODE_ID = "tip://node/aaaaaaaaaaaaaaa1";
const ORG = "tip://id/GB-400d3636845c06f2";
const ALICE = "tip://id/IND-1aeb5ec0aa16cb20";
const NOW = 1_798_000_000_000;
const REG = 1_767_225_600_000;
let nodeKp, oldKey, newKey, aliceKey, saved;

beforeAll(async () => {
  await initCrypto();
  [nodeKp, oldKey, newKey, aliceKey] = [1, 2, 3, 4].map(() => generateMLDSAKeypair());
});
beforeEach(() => { saved = process.env[ENV]; process.env[ENV] = "9"; jest.spyOn(Date, "now").mockReturnValue(NOW + 3000); });
afterEach(() => {
  jest.restoreAllMocks();
  if (saved === undefined) delete process.env[ENV]; else process.env[ENV] = saved;
});

function node(cap = 100) {
  const dag = initDAG({ dbPath: ":memory:" });
  dag.saveNode({ node_id: NODE_ID, name: "n", public_key: nodeKp.publicKey, status: "active", registered_at: REG });
  for (const [id, kp, type] of [[ORG, oldKey, "organization"], [ALICE, aliceKey, "personal"]]) {
    dag.saveIdentity({
      tip_id: id, region: "US", public_key: kp.publicKey, vp_id: "tip://vp/v1", verification_tier: "T1",
      founding: false, status: "active", tip_id_type: type, registered_at: REG, tx_id: "seed" + id.slice(-8),
    });
    dag.setScore(id, 500, 0, REG);
  }
  const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey, orgMembersActivationMs: 0 };
  const marks = createVerifiedMarks({ dag, cap });
  const handler = createCommitHandler({
    dag, scoring: initScoring(dag, config), config, isLocallyVerified: (_id, tx, round) => marks.consume(tx, round),
  });
  const commit = (tx, round, certTimestamp = NOW) => handler.commitOrderedTxs([tx], round, { certTimestamp }).committed;
  return { dag, marks, commit };
}

// What the node does when a batch arrives.
function preVerify(n, tx) {
  const c = n.marks.resolve(tx);
  const ok = c.ok && c.inputs.every((i) => mldsaVerify(i.message, i.signature, i.publicKey));
  if (ok) n.marks.mark(tx.tx_id, c.inputs);
  return ok;
}

function rotation() {
  const data = {
    algorithm: "ml-dsa-65", effective_at: NOW - 5000, new_public_key: newKey.publicKey,
    old_key_fingerprint: shake256(oldKey.publicKey).slice(0, 32), tip_id: ORG,
  };
  const tx = { tx_type: TX_TYPES.KEY_ROTATED, timestamp: NOW - 5000, data, prev: [], signature: keyRotated.sign(keyRotated.buildSigningPayload(data), oldKey.privateKey) };
  tx.tx_id = computeTxId(tx);
  return tx;
}

function invite(kp) {
  const data = { org_tip_id: ORG, member_tip_id: ALICE, role: "author", invited_at: NOW - 4000 };
  const tx = { tx_type: TX_TYPES.ORG_MEMBER_INVITED, timestamp: NOW - 4000, data, prev: [], signature: invited.sign(invited.buildSigningPayload(data), kp.privateKey) };
  tx.tx_id = computeTxId(tx);
  return tx;
}

describe("a record verified before its commit", () => {
  test("a key change committed in between gives the same answer with and without the mark", () => {
    const rot = rotation(), inv = invite(oldKey);
    const marked = node(), plain = node();
    expect(preVerify(marked, inv)).toBe(true);
    for (const n of [marked, plain]) expect(n.commit(rot, 10)).toBe(1);
    expect(marked.commit(inv, 12, NOW + 2000)).toBe(plain.commit(inv, 12, NOW + 2000));
    expect(marked.dag.stateRoot()).toBe(plain.dag.stateRoot());
  });

  test("a copy with another signature is not covered by the mark", () => {
    const good = invite(oldKey), other = { ...good, signature: "ab".repeat(3309) };
    const marked = node(), plain = node();
    expect(preVerify(marked, good)).toBe(true);
    expect(marked.commit(other, 10)).toBe(0);
    expect(plain.commit(other, 10)).toBe(0);
    expect(marked.dag.stateRoot()).toBe(plain.dag.stateRoot());
  });

  test("an unchanged record still skips the second signature check, once", () => {
    const inv = invite(oldKey), n = node();
    preVerify(n, inv);
    expect(n.marks.consume(inv, 10)).toBe(true);
    expect(n.marks.consume(inv, 10)).toBe(false);
  });

  test("a mark that names no inputs counts before the activation only", () => {
    const inv = invite(oldKey), n = node();
    n.marks.mark(inv.tx_id);
    expect(n.marks.consume(inv, 8)).toBe(true);
    n.marks.mark(inv.tx_id);
    expect(n.marks.consume(inv, 9)).toBe(false);
  });

  test("the oldest mark goes first at the cap, and a repeated mark takes no extra place", () => {
    const n = node(2);
    for (const id of ["a", "b", "b", "c"]) n.marks.mark(id);
    expect(n.marks.size()).toBe(2);
    expect([..."abc"].map((id) => n.marks.consume({ tx_id: id }, 1))).toEqual([false, true, true]);
  });

  test("the node hands the record, the round and the records' time to the commit", () => {
    const src = fs.readFileSync(path.join(SRC, "consensus", "index.js"), "utf8");
    expect(src).toContain("isLocallyVerified: (_txId, tx, round) => _verifiedMarks.consume(tx, round)");
    expect(src).toContain("_verifiedMarks.mark(tx.tx_id, collected.inputs)");
    expect(src).toContain("if (Number.isFinite(activationWave())) _preVerifyIncomingTxs([tx]);");
    expect(src).toContain("recordsTime: opts.recordsTime");
  });
});
