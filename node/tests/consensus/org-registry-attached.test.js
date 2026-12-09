/**
 * @file tests/consensus/org-registry-attached.test.js
 * @description ORG_REGISTRY_ATTACHED through the real commit path: a lab_issued
 * organization gets its registry number's dedup hash attached to the SAME
 * TIP-ID and flips to "registry". Only once, only for lab_issued orgs, only by
 * the VP that registered the org, only with the org's cosignature, only after
 * activation, and never for a hash some identity already holds.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, SIGNED_BY_KIND } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const registerIdentitySchema = require(path.join(SRC, "schemas", "register-identity"));
const attachSchema = require(path.join(SRC, "schemas", "org-registry-attached"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test-org-attach";
const VP_ID = "tip://vp/v-org-attach";
const OTHER_VP_ID = "tip://vp/v-org-attach-other";
const OPENS = 1790000000000;
const T_REG = OPENS + 1000;
const T_ATTACH = OPENS + 5000;
const ZK = { pi_a: ["1"], pi_b: [["1"]], pi_c: ["1"] };

let seq = 0;
const nextHash = () => String(30000000000000000000n + BigInt(++seq));
const nextTipId = () => `tip://id/US-${String(++seq).padStart(16, "0")}`;

function _setup() {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  const vpKp = generateMLDSAKeypair();
  const otherVpKp = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: 1767225600000 });
  for (const [vp_id, kp] of [[VP_ID, vpKp], [OTHER_VP_ID, otherVpKp]]) {
    dag.saveVP({
      vp_id, name: vp_id, jurisdiction: "US", jurisdiction_tier: "green",
      public_key: kp.publicKey, status: "active", registered_at: 1767225600000,
    });
  }
  const config = {
    nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey,
    labIssuedOrgsActivationMs: OPENS,
  };
  const handler = createCommitHandler({ dag, scoring: initScoring(dag, config), config });
  return { dag, vpKp, otherVpKp, handler };
}

function _finish(dag, tx) {
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = computeTxId(tx);
  return tx;
}

function _registerTx(fx, extra = {}) {
  const orgKp = generateMLDSAKeypair();
  const data = {
    tip_id: nextTipId(), region: "US", public_key: orgKp.publicKey, vp_id: VP_ID,
    verification_tier: "T1", dedup_hash: nextHash(), zk_proof: ZK,
    tip_id_type: "organization", creator_name: "IETE PAC USA", org_id_basis: "lab_issued",
    ...extra,
  };
  const sig = registerIdentitySchema.sign(registerIdentitySchema.buildSigningPayload(data), fx.vpKp.privateKey);
  return { orgKp, tx: _finish(fx.dag, { tx_type: TX_TYPES.REGISTER_IDENTITY, timestamp: T_REG, prev: [], data, signature: sig }) };
}

function _registered(fx, extra) {
  const { orgKp, tx } = _registerTx(fx, extra);
  expect(fx.handler.commitOrderedTxs([tx], 1, { certTimestamp: T_REG }).committed).toBe(1);
  return { orgKp, org: tx.data, registerTxId: tx.tx_id };
}

function _attachTx(fx, { tipId, orgKp, vpKp = fx.vpKp, vpId = VP_ID, dedupHash = nextHash(), cosignKp = orgKp, timestamp = T_ATTACH }) {
  const body = { tip_id: tipId, dedup_hash: dedupHash, vp_id: vpId, zk_proof: ZK };
  const payload = attachSchema.buildSigningPayload(body);
  return _finish(fx.dag, {
    tx_type: TX_TYPES.ORG_REGISTRY_ATTACHED,
    timestamp,
    prev: [],
    data: {
      ...payload,
      cosignatures: [{ signer_kind: SIGNED_BY_KIND.SUBJECT, signer_ref: tipId, signature: attachSchema.sign(payload, cosignKp.privateKey) }],
    },
    signature: attachSchema.sign(payload, vpKp.privateKey),
  });
}

const commit = (fx, txs, cert = T_ATTACH, round = 2) => fx.handler.commitOrderedTxs(txs, round, { certTimestamp: cert });

// ═══════════════════════════════════════════════════════════════════════════
describe("attaching the registry number", () => {
  test("the new hash maps to the same TIP-ID and the org becomes registry", () => {
    const fx = _setup();
    const { orgKp, org, registerTxId } = _registered(fx);
    const keyBefore = fx.dag.getActiveKey("identity", org.tip_id);
    const rootBefore = computeStateMerkleRoot(fx.dag);

    const tx = _attachTx(fx, { tipId: org.tip_id, orgKp });
    expect(commit(fx, [tx]).committed).toBe(1);

    expect(fx.dag.getDedupRegistration(tx.data.dedup_hash).tip_id).toBe(org.tip_id);
    expect(fx.dag.getDedupRegistration(org.dedup_hash).tip_id).toBe(org.tip_id);
    const row = fx.dag.getIdentity(org.tip_id);
    expect(row.org_id_basis).toBe("registry");
    expect(row.tx_id).toBe(registerTxId);
    expect(row.creator_name).toBe("IETE PAC USA");
    expect(fx.dag.getActiveKey("identity", org.tip_id)).toEqual(keyBefore);
    expect(computeStateMerkleRoot(fx.dag)).not.toBe(rootBefore);
  });

  test("a second attach after the flip is refused", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx);
    expect(commit(fx, [_attachTx(fx, { tipId: org.tip_id, orgKp })]).committed).toBe(1);
    expect(commit(fx, [_attachTx(fx, { tipId: org.tip_id, orgKp, timestamp: T_ATTACH + 1000 })], T_ATTACH + 1000, 3).committed).toBe(0);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("refusals", () => {
  test("before activation", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx);
    expect(commit(fx, [_attachTx(fx, { tipId: org.tip_id, orgKp })], OPENS - 1).committed).toBe(0);
    expect(fx.dag.getIdentity(org.tip_id).org_id_basis).toBe("lab_issued");
  });

  test("an organization that already rests on a registry number", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx, { org_id_basis: undefined });
    expect(commit(fx, [_attachTx(fx, { tipId: org.tip_id, orgKp })]).committed).toBe(0);
  });

  test("a VP other than the one that registered the org", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx);
    const tx = _attachTx(fx, { tipId: org.tip_id, orgKp, vpKp: fx.otherVpKp, vpId: OTHER_VP_ID });
    expect(commit(fx, [tx]).committed).toBe(0);
  });

  test("a hash another identity already holds", () => {
    const fx = _setup();
    const first = _registered(fx);
    const second = _registered(fx);
    const tx = _attachTx(fx, { tipId: second.org.tip_id, orgKp: second.orgKp, dedupHash: first.org.dedup_hash });
    expect(commit(fx, [tx]).committed).toBe(0);
    expect(fx.dag.getIdentity(second.org.tip_id).org_id_basis).toBe("lab_issued");
  });

  test("a cosignature that is not the organization's", () => {
    const fx = _setup();
    const { org } = _registered(fx);
    const tx = _attachTx(fx, { tipId: org.tip_id, orgKp: generateMLDSAKeypair() });
    expect(commit(fx, [tx]).committed).toBe(0);
  });

  test("no cosignature at all", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx);
    const tx = _attachTx(fx, { tipId: org.tip_id, orgKp });
    tx.data = { ...tx.data, cosignatures: [] };
    tx.tx_id = computeTxId(tx);
    expect(commit(fx, [tx]).committed).toBe(0);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Phase 1 validates the whole batch before anything is written, so the batch
// itself must stop two claims on one org or one hash.
describe("one batch", () => {
  test("two attaches for the same org: only the first commits", () => {
    const fx = _setup();
    const { orgKp, org } = _registered(fx);
    const a = _attachTx(fx, { tipId: org.tip_id, orgKp });
    const b = _attachTx(fx, { tipId: org.tip_id, orgKp, timestamp: T_ATTACH + 1 });
    expect(commit(fx, [a, b]).committed).toBe(1);
    expect(fx.dag.getDedupRegistration(a.data.dedup_hash).tip_id).toBe(org.tip_id);
    expect(fx.dag.getDedupRegistration(b.data.dedup_hash)).toBeFalsy();
  });

  test.each([["attach first", true], ["registration first", false]])(
    "an attach and a registration claiming one hash: only the first commits (%s)", (_label, attachFirst) => {
      const fx = _setup();
      const { orgKp, org } = _registered(fx);
      const hash = nextHash();
      const attach = _attachTx(fx, { tipId: org.tip_id, orgKp, dedupHash: hash });
      const { tx: register } = _registerTx(fx, { dedup_hash: hash, org_id_basis: undefined });
      register.timestamp = T_ATTACH;
      register.tx_id = computeTxId(register);
      const res = commit(fx, attachFirst ? [attach, register] : [register, attach]);
      expect(res.committed).toBe(1);
      const owner = fx.dag.getDedupRegistration(hash).tip_id;
      expect(owner).toBe(attachFirst ? org.tip_id : register.data.tip_id);
    },
  );
});

// ═══════════════════════════════════════════════════════════════════════════
// The flip re-saves the identity row. SQLite's saveIdentity re-writes the active
// key when the record carries one with a different valid_from_ts, so on a rotated
// org a careless re-save would change entity_keys there but not in memory.
describe("stores agree after a rotated org is attached", () => {
  const os = require("os");
  const fs = require("fs");
  const { nowMs } = require(path.join(SHARED, "time"));

  function _dagWith(dbPath, keys) {
    const dag = initDAG({ dbPath });
    dag.saveNode({ node_id: NODE_ID, name: "test", public_key: keys.node.publicKey, status: "active", registered_at: 1767225600000 });
    dag.saveVP({
      vp_id: VP_ID, name: VP_ID, jurisdiction: "US", jurisdiction_tier: "green",
      public_key: keys.vp.publicKey, status: "active", registered_at: 1767225600000,
    });
    const config = { nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: keys.node.privateKey, labIssuedOrgsActivationMs: OPENS };
    return { dag, vpKp: keys.vp, handler: createCommitHandler({ dag, scoring: initScoring(dag, config), config }) };
  }

  function _rotate(dag, tipId, newKp, at) {
    const prev = dag.getActiveKey("identity", tipId);
    const history = dag.getEntityKeyHistory("identity", tipId);
    const open = history.find(r => r.valid_to_ts == null);
    dag.saveEntityKey({ ...open, entity_type: "identity", entity_id: tipId, valid_to_ts: at });
    dag.saveEntityKey({
      entity_type: "identity", entity_id: tipId, public_key: newKp.publicKey,
      algorithm: prev.algorithm, valid_from_ts: at, valid_to_ts: null, source_tx_id: "tx-rotation",
    });
  }

  test("memory and SQLite reach the same state root", () => {
    const keys = { node: generateMLDSAKeypair(), vp: generateMLDSAKeypair() };
    const dbPath = path.join(os.tmpdir(), `tip-attach-${nowMs()}-${Math.random().toString(36).slice(2)}.db`);
    const stores = [_dagWith(":memory:", keys), _dagWith(dbPath, keys)];
    try {
      const { orgKp, tx: register } = _registerTx(stores[0]);
      const newKp = generateMLDSAKeypair();
      const T_ROT = T_REG + 1000;
      for (const s of stores) {
        expect(s.handler.commitOrderedTxs([register], 1, { certTimestamp: T_REG }).committed).toBe(1);
        _rotate(s.dag, register.data.tip_id, newKp, T_ROT);
      }
      expect(orgKp.publicKey).not.toBe(newKp.publicKey);
      const attach = _attachTx(stores[0], { tipId: register.data.tip_id, orgKp: newKp });
      for (const s of stores) expect(commit(s, [attach]).committed).toBe(1);

      const [mem, sql] = stores.map(s => computeStateMerkleRoot(s.dag));
      expect(sql).toBe(mem);
      expect(stores[1].dag.getActiveKey("identity", register.data.tip_id).public_key).toBe(newKp.publicKey);
      expect(stores[1].dag.getIdentity(register.data.tip_id).org_id_basis).toBe("registry");
    } finally {
      try { stores[1].dag.close?.(); } catch { /* ignore */ }
      for (const ext of ["", "-wal", "-shm"]) { try { fs.unlinkSync(dbPath + ext); } catch { /* ignore */ } }
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// snarkjs parses "0123" as 123, so a padded copy of a held hash passes its proof.
// The dedup check compares strings, so only one spelling may ever be accepted.
describe("canonical dedup hashes", () => {
  const { BN254_SCALAR_FIELD } = require(path.join(SHARED, "constants"));
  const base = { tip_id: "tip://id/US-0000000000000001", vp_id: VP_ID, zk_proof: ZK };

  test.each([
    ["a leading zero", "0123"],
    ["the field order itself", BN254_SCALAR_FIELD.toString()],
    ["a sign", "+123"],
    ["a non-string", 123],
  ])("the schema refuses %s", (_label, v) => {
    expect(() => attachSchema.buildSigningPayload({ ...base, dedup_hash: v }))
      .toThrow(expect.objectContaining({ code: "dedup_hash_invalid" }));
  });

  test("the bound is the curve order snarkjs verifies against", async () => {
    const { buildBn128 } = await import("ffjavascript");
    const curve = await buildBn128(true);
    try {
      expect(BN254_SCALAR_FIELD).toBe(BigInt(curve.r.toString()));
    } finally {
      await curve.terminate();
    }
  }, 60000);

  test("the largest field element and zero are accepted", () => {
    expect(() => attachSchema.buildSigningPayload({ ...base, dedup_hash: (BN254_SCALAR_FIELD - 1n).toString() })).not.toThrow();
    expect(() => attachSchema.buildSigningPayload({ ...base, dedup_hash: "0" })).not.toThrow();
  });

  test("a padded copy of a hash another identity holds is refused at commit", () => {
    const fx = _setup();
    const first = _registered(fx);
    const second = _registered(fx);
    const raw = { dedup_hash: `0${first.org.dedup_hash}`, tip_id: second.org.tip_id, vp_id: VP_ID, zk_proof: ZK };
    const tx = _finish(fx.dag, {
      tx_type: TX_TYPES.ORG_REGISTRY_ATTACHED, timestamp: T_ATTACH, prev: [],
      data: { ...raw, cosignatures: [{ signer_kind: SIGNED_BY_KIND.SUBJECT, signer_ref: second.org.tip_id, signature: attachSchema.sign(raw, second.orgKp.privateKey) }] },
      signature: attachSchema.sign(raw, fx.vpKp.privateKey),
    });
    expect(commit(fx, [tx]).committed).toBe(0);
    expect(fx.dag.getIdentity(second.org.tip_id).org_id_basis).toBe("lab_issued");
  });
});
