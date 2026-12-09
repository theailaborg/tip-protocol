/**
 * @file tests/consensus/org-id-basis.test.js
 * @description REGISTER_IDENTITY's optional `org_id_basis` ("lab_issued"): an
 * organization registered with a VP-issued ID because it has no registry
 * number yet. A commit-rule change, so the field is refused before activation
 * on both the API and the commit path, the activation is judged on the anchor
 * certificate's time, and identities without it keep their signed bytes and
 * their state-root leaf.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");

const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");

const { initCrypto, generateMLDSAKeypair, computeTxId, canonicalJson } = require(path.join(SHARED, "crypto"));
const { TX_TYPES, ORG_ID_BASIS, LAB_ISSUED_ORGS } = require(path.join(SHARED, "constants"));
const { initDAG } = require(path.join(SRC, "dag"));
const { initScoring } = require(path.join(SRC, "scoring"));
const { createCommitHandler } = require(path.join(SRC, "consensus", "commit-handler"));
const { computeStateMerkleRoot } = require(path.join(SRC, "consensus", "state-root"));
const registerIdentitySchema = require(path.join(SRC, "schemas", "register-identity"));

beforeAll(async () => { await initCrypto(); });

const NODE_ID = "tip://node/test-org-id-basis";
const VP_ID = "tip://vp/v-org-id-basis";
const OPENS = 1790000000000;
const BEFORE = OPENS - 60000;
const AFTER = OPENS + 60000;

function _setup(activationMs = OPENS) {
  const dag = initDAG({ dbPath: ":memory:" });
  const nodeKp = generateMLDSAKeypair();
  const vpKp = generateMLDSAKeypair();
  dag.saveNode({ node_id: NODE_ID, name: "test", public_key: nodeKp.publicKey, status: "active", registered_at: 1767225600000 });
  dag.saveVP({
    vp_id: VP_ID, name: "test-vp", jurisdiction: "US", jurisdiction_tier: "green",
    public_key: vpKp.publicKey, status: "active", registered_at: 1767225600000,
  });
  const config = {
    nodeId: NODE_ID, nodeRegisteredId: NODE_ID, nodePrivateKey: nodeKp.privateKey,
    labIssuedOrgsActivationMs: activationMs,
  };
  const handler = createCommitHandler({ dag, scoring: initScoring(dag, config), config });
  return { dag, vpKp, handler };
}

let seq = 0;
function _orgData(extra = {}) {
  seq += 1;
  return {
    tip_id: `tip://id/US-${String(seq).padStart(16, "0")}`,
    region: "US",
    public_key: generateMLDSAKeypair().publicKey,
    vp_id: VP_ID,
    verification_tier: "T1",
    dedup_hash: String(20000000000000000000n + BigInt(seq)),
    zk_proof: { pi_a: ["1"], pi_b: [["1"]], pi_c: ["1"] },
    tip_id_type: "organization",
    creator_name: "IETE PAC USA",
    ...extra,
  };
}

function _tx(dag, vpKp, data, timestamp) {
  const payload = registerIdentitySchema.buildSigningPayload(data);
  const tx = {
    tx_type: TX_TYPES.REGISTER_IDENTITY, timestamp, prev: [], data,
    signature: registerIdentitySchema.sign(payload, vpKp.privateKey),
  };
  tx.prev = dag.prevFor(tx.tx_type, tx.data);
  tx.tx_id = computeTxId(tx);
  return tx;
}

const LAB = { org_id_basis: ORG_ID_BASIS.LAB_ISSUED };

// ═══════════════════════════════════════════════════════════════════════════
describe("signed payload", () => {
  test("lab_issued is signed on an organization", () => {
    const p = registerIdentitySchema.buildSigningPayload(_orgData(LAB));
    expect(p.org_id_basis).toBe("lab_issued");
  });

  test("absent, the payload is byte-identical to one built before the field existed", () => {
    const data = _orgData();
    const p = registerIdentitySchema.buildSigningPayload(data);
    expect(Object.keys(p)).not.toContain("org_id_basis");
    expect(canonicalJson(registerIdentitySchema.buildSigningPayload({ ...data, org_id_basis: null })))
      .toBe(canonicalJson(p));
  });

  test("a person cannot carry it", () => {
    expect(() => registerIdentitySchema.buildSigningPayload(_orgData({ ...LAB, tip_id_type: "personal" })))
      .toThrow(expect.objectContaining({ code: "org_field_on_person" }));
  });

  test.each(["registry", "LAB_ISSUED", "", 1, true])("registration refuses org_id_basis=%p", (v) => {
    expect(() => registerIdentitySchema.buildSigningPayload(_orgData({ org_id_basis: v })))
      .toThrow(expect.objectContaining({ status: 400 }));
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("API gate", () => {
  const dag = { getVP: () => ({ status: "active" }) };
  const body = () => ({ ..._orgData(LAB), vp_signature: "aa" });

  test("refused before activation with a precise code", () => {
    expect(() => registerIdentitySchema.validateRequest(body(), { dag, now: BEFORE, labIssuedOrgsActivationMs: OPENS }))
      .toThrow(expect.objectContaining({ status: 409, code: "org_id_basis_not_open" }));
  });

  test("accepted from activation", () => {
    expect(() => registerIdentitySchema.validateRequest(body(), { dag, now: OPENS, labIssuedOrgsActivationMs: OPENS }))
      .not.toThrow();
  });

  test("without an override the mainnet constant decides", () => {
    const at = LAB_ISSUED_ORGS.ACTIVATION_MS;
    expect(() => registerIdentitySchema.validateRequest(body(), { dag, now: at - 1 }))
      .toThrow(expect.objectContaining({ code: "org_id_basis_not_open" }));
    expect(() => registerIdentitySchema.validateRequest(body(), { dag, now: at })).not.toThrow();
  });

  test("registrations without the field are never gated", () => {
    expect(() => registerIdentitySchema.validateRequest(
      { ..._orgData(), vp_signature: "aa" }, { dag, now: BEFORE, labIssuedOrgsActivationMs: OPENS },
    )).not.toThrow();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("commit", () => {
  test("before activation the tx is dropped and no identity is written", () => {
    const fx = _setup();
    const data = _orgData(LAB);
    const res = fx.handler.commitOrderedTxs([_tx(fx.dag, fx.vpKp, data, BEFORE)], 1, { certTimestamp: BEFORE });
    expect(res.committed).toBe(0);
    expect(fx.dag.getIdentity(data.tip_id)).toBeNull();
  });

  test("from activation the flag is persisted on the identity row", () => {
    const fx = _setup();
    const data = _orgData(LAB);
    const res = fx.handler.commitOrderedTxs([_tx(fx.dag, fx.vpKp, data, AFTER)], 1, { certTimestamp: AFTER });
    expect(res.committed).toBe(1);
    const row = fx.dag.getIdentity(data.tip_id);
    expect(row.org_id_basis).toBe("lab_issued");
    expect(row.tip_id_type).toBe("organization");
  });

  // tx.timestamp is chosen by the submitter; the certificate time is the same on every node.
  test("activation is judged on the certificate time, not the tx timestamp", () => {
    const early = _setup();
    const backdated = _orgData(LAB);
    expect(early.handler.commitOrderedTxs([_tx(early.dag, early.vpKp, backdated, AFTER)], 1, { certTimestamp: BEFORE }).committed).toBe(0);

    const late = _setup();
    const forwarded = _orgData(LAB);
    expect(late.handler.commitOrderedTxs([_tx(late.dag, late.vpKp, forwarded, BEFORE)], 1, { certTimestamp: AFTER }).committed).toBe(1);
  });

  test("an org registered without the field stores none", () => {
    const fx = _setup();
    const data = _orgData();
    expect(fx.handler.commitOrderedTxs([_tx(fx.dag, fx.vpKp, data, BEFORE)], 1, { certTimestamp: BEFORE }).committed).toBe(1);
    expect(fx.dag.getIdentity(data.tip_id).org_id_basis ?? null).toBeNull();
  });

  test("the field added to a signed tx after signing is refused", () => {
    const fx = _setup();
    const data = _orgData();
    const tx = _tx(fx.dag, fx.vpKp, data, AFTER);
    tx.data = { ...tx.data, org_id_basis: "lab_issued" };
    tx.tx_id = computeTxId(tx);
    expect(fx.handler.commitOrderedTxs([tx], 1, { certTimestamp: AFTER }).committed).toBe(0);
    expect(fx.dag.getIdentity(data.tip_id)).toBeNull();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe("state root", () => {
  const base = {
    tip_id: "tip://id/US-0rgidbasis000001", region: "US", public_key: "aa", vp_id: VP_ID,
    verification_tier: "T1", tip_id_type: "organization", founding: false, status: "active",
    registered_at: 1767225600000, tx_id: "tx-org",
  };

  function _canonRow(dag, tipId) {
    for (const { table, row } of dag.iterateCanonicalState()) {
      if (table === "identities" && row.tip_id === tipId) return canonicalJson(row);
    }
    return null;
  }

  // Mutation guard: `|| null` in _canonIdentity would change every existing leaf.
  test("an identity without the flag canonicalizes without the key", () => {
    const d = initDAG({ dbPath: ":memory:" });
    d.saveIdentity({ ...base });
    expect(_canonRow(d, base.tip_id)).not.toContain("org_id_basis");
  });

  test("the flag is bound into the root", () => {
    const roots = [undefined, "lab_issued", "registry"].map((v) => {
      const d = initDAG({ dbPath: ":memory:" });
      d.saveIdentity({ ...base, ...(v ? { org_id_basis: v } : {}) });
      return computeStateMerkleRoot(d);
    });
    expect(new Set(roots).size).toBe(3);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// From activation a registration's dedup hash must be canonical, so a padded copy
// of a held hash cannot mint a second identity. Before activation nothing changes.
describe("canonical dedup hash at registration", () => {
  const padded = () => {
    const data = _orgData();
    return { ...data, dedup_hash: `0${data.dedup_hash}` };
  };

  test("API refuses a padded hash from activation, not before", () => {
    const dag = { getVP: () => ({ status: "active" }) };
    const body = { ...padded(), vp_signature: "aa" };
    expect(() => registerIdentitySchema.validateRequest(body, { dag, now: OPENS, labIssuedOrgsActivationMs: OPENS }))
      .toThrow(expect.objectContaining({ code: "dedup_hash_invalid" }));
    expect(() => registerIdentitySchema.validateRequest(body, { dag, now: BEFORE, labIssuedOrgsActivationMs: OPENS }))
      .not.toThrow();
  });

  test("commit refuses a padded hash from activation and keeps accepting it before", () => {
    const after = _setup();
    expect(after.handler.commitOrderedTxs([_tx(after.dag, after.vpKp, padded(), AFTER)], 1, { certTimestamp: AFTER }).committed).toBe(0);
    const before = _setup();
    expect(before.handler.commitOrderedTxs([_tx(before.dag, before.vpKp, padded(), BEFORE)], 1, { certTimestamp: BEFORE }).committed).toBe(1);
  });
});
