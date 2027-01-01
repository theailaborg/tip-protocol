/**
 * @file tests/sync/snapshot-requeue-cluster.test.js
 * @description A TIP-ID and its revocation, known to one node only until a
 * snapshot install removed them there, end on every node of a running network:
 * the TIP-ID registered and revoked, the state the same on all. Proposed in
 * one batch the revocation would be refused for good, because a commit judges
 * every record of an anchor against the state before that anchor.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

jest.mock("../../../shared/crypto", () => require("../helpers/fast-crypto")(jest.requireActual("../../../shared/crypto")));

const { initCrypto, generateMLDSAKeypair, computeTxId, signBody } = require("../../../shared/crypto");
const { nowMs } = require("../../../shared/time");
const { loadTypes } = require("../../src/network/proto");
const { canonicalPk } = require("../../src/dag");
const { computeStateMerkleRoot } = require("../../src/consensus/state-root");
const { TX_SIGNATURE_REGISTRY } = require("../../src/schemas/_registry");
const reg = require("../../src/schemas/register-identity");
const { createInProcessCluster } = require("../helpers/cluster");
const { ENV } = require("../helpers/det-scenarios");

const VP = "tip://vp/v1", X = "tip://id/US-1234567890abcdef";
const GATE = "TIP_SEALED_REQUEUE_ACTIVATION_MS";
const envBefore = { [ENV]: process.env[ENV], [GATE]: process.env[GATE] };
let cluster;

beforeAll(async () => {
  for (const m of ["log", "info", "warn", "error", "debug"]) jest.spyOn(console, m).mockImplementation(() => { });
  await initCrypto(); await loadTypes();
  process.env[GATE] = "0";
});
afterAll(() => {
  jest.restoreAllMocks();
  for (const [k, v] of Object.entries(envBefore)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
});
beforeEach(() => { process.env[ENV] = "1"; jest.useFakeTimers({ doNotFake: ["setImmediate", "nextTick", "queueMicrotask"] }); });
afterEach(() => { if (cluster) cluster.stop(); cluster = null; jest.useRealTimers(); });

function pair(vp) {
  const data = { tip_id: X, region: "US", public_key: "00", vp_id: VP, verification_tier: "T1", dedup_hash: "12345678901234567890", zk_proof: { pi_a: ["1"], pi_b: [["1"]], pi_c: ["1"] }, social_attested: false };
  const identity = { tx_type: "REGISTER_IDENTITY", timestamp: nowMs(), prev: [], data, signature: reg.sign(reg.buildSigningPayload(data), vp.privateKey) };
  identity.tx_id = computeTxId(identity);
  const rd = { tx_type: "REVOKE_VOLUNTARY", tip_id: X, issuing_vp_id: VP, reason_code: "user_request" };
  const revoke = { tx_type: "REVOKE_VOLUNTARY", timestamp: nowMs() + 1, prev: [], data: rd, signature: signBody(TX_SIGNATURE_REGISTRY.REVOKE_VOLUNTARY.buildSigningPayload(rd), vp.privateKey) };
  revoke.tx_id = computeTxId(revoke);
  return { identity, revoke };
}

const stateKeys = (dag) => {
  const keep = new Map();
  for (const { table, row } of dag.iterateCanonicalState()) { if (!keep.has(table)) keep.set(table, new Set()); keep.get(table).add(canonicalPk(table, row)); }
  return keep;
};
const has = (n) => [!!n.dag.getIdentity(X), !!n.dag.isRevoked(X)];

/** Four nodes; one node's identity and its revocation are gone everywhere, and that node installs a snapshot. */
async function removedByAnInstall() {
  cluster = createInProcessCluster({ nodeCount: 4 });
  const vp = generateMLDSAKeypair();
  for (const n of cluster.nodes) n.dag.saveVP({ vp_id: VP, name: "vp1", jurisdiction: "US", jurisdiction_tier: "green", public_key: vp.publicKey, status: "active", registered_at: 1767225600000 });
  await cluster.tickRounds(4);
  const before = cluster.nodes.map((n) => stateKeys(n.dag));
  const { identity, revoke } = pair(vp);
  const [n0] = cluster.nodes;
  n0.submitTx(identity);
  await cluster.tickRounds(14);
  n0.submitTx(revoke);
  await cluster.tickRounds(45);                      // both certificates are old enough to go back at once
  expect(cluster.nodes.map(has)).toEqual(cluster.nodes.map(() => [true, true]));

  // As if only node 0 had committed them, and its install then took the others' state: gone on every node.
  cluster.nodes.forEach((n, i) => {
    n.dag.pruneCanonicalStateExcept(before[i]);
    n.dag.pruneTransactionsExcept(new Set());
  });
  expect(cluster.nodes.map(has)).toEqual(cluster.nodes.map(() => [false, false]));
  n0.narwhal.enterSyncMode();
  const at = n0.narwhal.currentRound() - 1;
  n0.narwhal.markSnapshotInstalled(at, at);
  n0.narwhal.exitSyncMode(at);
  return n0;
}

/** A node pulls what another has, as anti-entropy does it. */
const pull = (to, from) => {
  const n = cluster.nodes[to];
  n.narwhal.enterSyncMode();
  cluster.syncPull(to, from);
  n.narwhal.exitSyncMode(cluster.nodes[from].dag.getLatestRound());
};

const onEveryNode = () => {
  expect(cluster.nodes.map(has)).toEqual(cluster.nodes.map(() => [true, true]));
  expect(new Set(cluster.nodes.map((n) => computeStateMerkleRoot(n.dag))).size).toBe(1);
};

test("before the activation too, its certificates lost for 200 rounds", async () => {
  process.env[ENV] = "99999";
  const n0 = await removedByAnInstall();
  cluster.setTransform(0, (t, buf) => (t === "certificates" ? null : buf));
  await cluster.tickRounds(200);
  cluster.setTransform(0, null);
  for (const i of [1, 2, 3]) cluster.syncPull(i, 0);
  await cluster.tickRounds(200);
  onEveryNode();
  expect(n0.narwhal.stats().sealedAwaitingCommit).toBe(0);
});

test("the node is carried forward by 70 rounds eight times, before anyone has its certificates", async () => {
  await removedByAnInstall();
  cluster.setTransform(0, (t, buf) => (t === "certificates" ? null : buf));
  for (let k = 0; k < 8; k++) {
    await cluster.tickRounds(4 + (k % 4));
    cluster.partition(0);
    await cluster.tickRounds(70);
    cluster.heal(0);
    pull(0, 1);
    await cluster.tickRounds(3);
  }
  cluster.setTransform(0, null);
  await cluster.tickRounds(150);
  onEveryNode();
});

test.each([[null, 0], ["mempool", 130], ["certificates", 200]])("one node's identity and its revocation, removed by an install, are on every node again (its %s messages lost for %i rounds)", async (topic, rounds) => {
  const n0 = await removedByAnInstall();
  if (rounds) cluster.setTransform(0, (t, buf) => (t === topic ? null : buf));
  await cluster.tickRounds(rounds);
  if (rounds) {
    expect(cluster.nodes.slice(1).map(has)).toEqual(cluster.nodes.slice(1).map(() => [false, false]));
    cluster.setTransform(0, null);
  }
  await cluster.tickRounds(120);
  onEveryNode();
  expect(n0.narwhal.stats().sealedAwaitingCommit).toBe(0);
});
