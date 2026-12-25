/**
 * @file tests/sync/snapshot-install-cut.test.js
 * @description An install that breaks off at any point leaves either this node's old
 * history or a marker that asks for a whole install: never a committee
 * change without its record, never the peer's commits with the old anchor.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared"), SRC = path.resolve(__dirname, "../../src");
const { initCrypto, shake256, computeTxId } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createSnapshotHandler } = require(path.join(SRC, "sync", "snapshot-handler"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { SNAPSHOT_INSTALL_MARKER_KEY, SNAPSHOT_INSTALL_BATCH_ROWS } = require(path.join(SHARED, "constants"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { attemptInstall } = require("../helpers/snapshot-install");
beforeAll(async () => { await initCrypto(); await loadTypes(); });
beforeEach(() => { for (const m of ["log", "warn", "error"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterEach(() => jest.restoreAllMocks());
const T0 = 1767225600000;

test.each([
  ["the node is behind by a committee change only", true, 0],
  ["the node is behind by records too", false, 0],
  ["more records than are written at once", true, 2 * SNAPSHOT_INSTALL_BATCH_ROWS],
])("%s", async (_n, sameState, records) => {
  const bad = [];
  let runs = 0;
  const fx = buildCommittedDag({ committeeSize: 2, round: 40, seedTxs: 2, seedCertsFromRound: 10,
    preCommitMutate: (d) => d.saveIdentity({ tip_id: "tip://id/US-sharedrow001", status: "active", created_at: T0 }) });
  const src = fx.sourceDag, head = src.getLatestCommit();
  // The head commit is a committee change: committee_history is not in the state root, so the commit before it has the same root.
  src.saveCommit({ ...head, round: 20, consensus_index: 0, anchor_cert_hash: shake256("earlier"), anchor_batch_hash: shake256("earlier-b") });
  const last = src.getLatestRotation(), n = last.rotation_number + 1;
  const rot = { tx_type: "COMMITTEE_ROTATION", timestamp: T0 + 9, prev: [], data: { rotation_number: n, payload_hash: shake256("rot"), effective_round: 100 } };
  rot.tx_id = computeTxId(rot); rot.signature = "00";
  src.addTx(rot);
  src.saveCommitteeRotation({ ...last, rotation_number: n, effective_round: 100, prev_rotation: n - 1, payload_hash: shake256("rot"), committed_at: T0 });

  for (let i = 0; i < records; i++) {
    const tx = { tx_type: "REVOKE_VOLUNTARY", timestamp: T0 + 10 + i, prev: [], data: { tip_id: `tip://id/US-${shake256(`r${i}`).slice(0, 16)}`, reason_code: "user_request" }, signature: "00" };
    src.addTx({ ...tx, tx_id: computeTxId(tx) });
  }

  for (let f = 0.02; f < 1; f += records ? 0.08 : 0.02) {
    const dest = initDAG({ dbPath: ":memory:" });
    for (const k of fx.committeeKeys) dest.saveNode({ node_id: k.nodeId, name: `node ${k.nodeId.slice(-1)}`, public_key: k.publicKey, status: "active", registered_at: T0 });
    if (sameState) dest.saveIdentity({ tip_id: "tip://id/US-sharedrow001", status: "active", created_at: T0 });
    dest.saveCommit({ ...head, round: 8, consensus_index: 1, anchor_cert_hash: shake256("own"), anchor_batch_hash: shake256("own-b"), state_merkle_root: dest.stateRoot() });
    dest.setConsensusMeta("det_last_applied_wave", 3);
    await attemptInstall(src, dest, { chunkSize: 4096, truncateAfterFraction: f }).catch(() => { });
    const marker = dest.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY);
    if (!marker) continue;
    runs++;
    const h = createSnapshotHandler({ dag: dest, network: { node: {} } });
    const r = await h.resolveStaleInstallMarker();
    // A record of the peer that is here without what its commit did: the commit would later pass it over.
    const ghost = (!!dest.getTx(rot.tx_id) && !dest.getCommitteeRotation(n)) || dest.getTxsByType("REVOKE_VOLUNTARY").length > 0;
    const foreign = !dest.getCommit(8) && dest.getConsensusMeta("det_last_applied_wave") === "3";
    if (r === "cleared" && (ghost || foreign)) bad.push([f.toFixed(2), ghost, foreign]);
  }
  expect(runs).toBeGreaterThan(records ? 8 : 20);
  expect(bad).toEqual([]);
}, 120000);

describe("each write of the anchor or the marker refused", () => {
  const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND", before = process.env[ENV];
  let fx;
  beforeAll(() => { process.env[ENV] = "1"; fx = buildCommittedDag({ committeeSize: 2, round: 40, seedTxs: 2 }); });
  afterAll(() => { if (before === undefined) delete process.env[ENV]; else process.env[ENV] = before; });

  async function installWith(refused) {
    const dest = initDAG({ dbPath: ":memory:" });
    for (const k of fx.committeeKeys) dest.saveNode({ node_id: k.nodeId, name: k.nodeId, public_key: k.publicKey, status: "active", registered_at: T0 });
    dest.setConsensusMeta("det_last_applied_wave", 3); dest.setConsensusMeta("det_last_applied_anchor", "old");
    const ids = fx.committeeKeys.map((k) => k.nodeId).sort();
    const bullshark = () => createBullshark({ dag: dest, getNodeIds: () => ids, onOrderedTxs: () => ({}), proposer: null, onMissingCertsTimeout() { } });
    const b = bullshark(), write = dest.setConsensusMeta;
    let writes = 0;
    dest.setConsensusMeta = (k, v, f) => { if (refused(++writes)) throw new Error("disk full"); return write(k, v, f); };
    await attemptInstall(fx.sourceDag, dest, { chunkSize: 4096, destOptions: { bullshark: b, onSnapshotInstalled: (r, i, t) => b.alignToSnapshot(r, i, t) } }).catch(() => { });
    dest.setConsensusMeta = write;
    await createSnapshotHandler({ dag: dest, network: { node: {} } }).resolveStaleInstallMarker();
    const next = bullshark();                       // as at the next start
    return { dest, writes, at: [next.lastCommittedRound(), next.stats().consensusIndex, next.detLastAnchorTime(), next.detAppliedAnchors().length] };
  }

  test.each([["once", (k) => (n) => n === k], ["from there on", (k) => (n) => n >= k]])("%s: no marker only with the snapshot's anchor, or the old state", async (_what, refuse) => {
    const whole = await installWith(() => false);
    expect(whole.dest.getLatestCommit().round).toBe(40);
    for (let k = 1; k <= whole.writes; k++) {
      const { dest, at } = await installWith(refuse(k));
      const head = dest.getLatestCommit();
      if (dest.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || !head || head.round !== 40) continue;
      expect([k, at]).toEqual([k, whole.at]);
    }
  }, 60000);
});
