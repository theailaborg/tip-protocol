/**
 * @file tests/sync/snapshot-unfinished-install.test.js
 * @description An install that did not finish is ended by another whole one, also from
 * a ready peer that is not ahead. One that is itself waiting is never a source: what it
 * holds may be far behind what this node had already taken part in.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SHARED = path.resolve(__dirname, "../../../shared");
const SRC = path.resolve(__dirname, "../../src");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createSnapshotHandler } = require(path.join(SRC, "sync", "snapshot-handler"));
const { createAntiEntropy } = require(path.join(SRC, "consensus", "anti-entropy"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { loadTypes } = require(path.join(SRC, "network", "proto"));
const { nowMs } = require(path.join(SHARED, "time"));
const { SNAPSHOT_INSTALL_MARKER_KEY } = require(path.join(SHARED, "constants"));
const { buildCommittedDag } = require("../helpers/commit-builder");
const { createStreamPair } = require("../helpers/stream-pair");

beforeAll(async () => { await initCrypto(); await loadTypes(); });
beforeEach(() => { for (const m of ["log", "warn", "error"]) jest.spyOn(console, m).mockImplementation(() => { }); });
afterEach(() => jest.restoreAllMocks());

const LOG = { info() { }, debug() { }, warn() { }, error() { }, notice() { } };
const SELF = "COMMITTEE_NODE_1", PEER = "COMMITTEE_NODE_0";

function makeNode(dag, selfId, keys, peers) {
  const kp = keys.find((k) => k.nodeId === selfId);
  const ids = keys.map((k) => k.nodeId).sort();
  const network = {
    TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "b" }, publish() { }, node: {}, handle: async () => { },
    authorizedPeers: () => peers.map,
    openStream: async (peerId, proto) => {
      const { client, server } = createStreamPair();
      const p = peers.nodes[peerId];
      if (String(proto).includes("snapshot")) { p.snapshot._handleIncomingSnapshot(server, "me"); }
      else p.ae._handleIncomingSyncStatus({ stream: server, connection: { remotePeer: { toString: () => "me" } } });
      return client;
    },
  };
  const bullshark = createBullshark({ dag, getNodeIds: () => ids, onOrderedTxs: () => ({ committed: 0 }), proposer: null, onMissingCertsTimeout() { } });
  const narwhal = createNarwhal({
    dag, mempool: createMempool(dag), network,
    config: { nodeId: selfId, nodeRegisteredId: selfId, nodePrivateKey: kp.privateKey, nodePublicKey: kp.publicKey },
    getNodeKey: (id) => (dag.getNode(id) || {}).public_key || null, getNodeCount: () => ids.length, getCommittee: () => ids,
    onCommit() { }, onCertSaved() { },
  });
  const snapshot = createSnapshotHandler({
    dag, network, isAuthorizedPeer: () => true, bullshark, narwhal,
    onSnapshotInstalled: (r, i, t) => { const s = bullshark.alignToSnapshot(r || 0, i || 0, t || 0); bullshark.resetBftTimeFloor(); return s; },
  });
  const ae = createAntiEntropy({
    network, snapshotHandler: snapshot, narwhal, isAuthorizedPeer: () => true, log: LOG,
    syncHandler: { syncFromPeer: async () => ({ imported: 0, fromRound: 0, toRound: 0, peerLatestRound: 0 }) },
    getSelfNodeId: () => selfId,
    getConsensusState: () => {
      const l = dag.getLatestCommit();
      return { round: narwhal.currentRound(), committed_round: bullshark.lastCommittedRound(), consensus_index: bullshark.stats().consensusIndex || 0,
        state_merkle_root: dag.stateRoot(), txs_merkle_root: l?.txs_merkle_root || "", cert_merkle_root: "",
        attested_head_round: Number(l?.round || 0), attested_head_root: l?.state_merkle_root || "" };
    },
  });
  return { dag, bullshark, narwhal, snapshot, ae, network };
}

async function run({ refuse, restart, peerLower = false, peerWaits = false, ends = true }) {
  const fx = buildCommittedDag({ committeeSize: 2, round: 40, seedTxs: 3 });
  const peers = { map: { "peer-S": PEER }, nodes: {} };
  const src = peers.nodes["peer-S"] = makeNode(fx.sourceDag, PEER, fx.committeeKeys, { map: {}, nodes: {} });
  const destDag = initDAG({ dbPath: ":memory:" });
  for (const k of fx.committeeKeys) destDag.saveNode({ node_id: k.nodeId, name: k.nodeId, public_key: k.publicKey, status: "active", registered_at: 1767225600000 });
  const a = makeNode(destDag, SELF, fx.committeeKeys, peers);
  const real = destDag.setConsensusMeta;
  destDag.setConsensusMeta = (k, v, f) => { if (refuse(k, v)) throw new Error("database or disk is full"); return real(k, v, f); };
  a.narwhal.enterSyncMode();
  await expect(a.snapshot.requestSnapshotFromPeer("peer-S", { requesterNodeId: SELF })).rejects.toThrow();
  destDag.setConsensusMeta = real;                       // the disk is well again
  expect(destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY)).toMatch(/:final$/);
  let b = a;
  if (restart) {                                         // as consensus/index.js start() does it
    b = makeNode(destDag, SELF, fx.committeeKeys, peers);
    await b.snapshot.recoverInterruptedInstall();
    b.narwhal.enterSyncMode();
  }
  if (peerLower) {                                       // the node it came from is gone; this one had not applied that last commit yet
    const low = buildCommittedDag({ committeeSize: 2, round: 38, seedTxs: 3 });
    peers.nodes["peer-S"] = makeNode(low.sourceDag, PEER, low.committeeKeys, { map: {}, nodes: {} });
  }
  if (peerWaits) peers.nodes["peer-S"].narwhal.enterSyncMode();
  b.ae._setRunning(true);
  let t = nowMs();
  const clock = jest.spyOn(Date, "now").mockImplementation(() => t);
  for (let i = 0; i < 900 && b.narwhal.joinState() === "syncing"; i++) {   // an hour of anti-entropy ticks
    t += 4000;
    await b.ae._runOnce();
    await new Promise((r) => setImmediate(r));
  }
  clock.mockRestore();
  for (const n of [a, b, src]) { n.ae.stop(); n.narwhal.stop(); }
  expect(b.narwhal.joinState() !== "syncing").toBe(ends);
  expect(destDag.getConsensusMeta(SNAPSHOT_INSTALL_MARKER_KEY) || "").toBe(ends ? "" : "in_progress:40:final");
}
const markerClear = (k, v) => k === SNAPSHOT_INSTALL_MARKER_KEY && v === "";
const position = (k) => k === "last_consensus_index";


test.each([
  ["stopped before the marker is cleared, then started again", { refuse: markerClear, restart: true }],
  ["the store refuses the position once, no restart", { refuse: position, restart: false }],
  ["stopped, and the only node left is one commit lower", { refuse: markerClear, restart: true, peerLower: true }],
  ["stopped, and the only node left waits as well: it goes on waiting", { refuse: markerClear, restart: true, peerWaits: true, ends: false }],
  ["stopped, and the only node left waits and is one commit lower: it goes on waiting", { refuse: markerClear, restart: true, peerLower: true, peerWaits: true, ends: false }],
])("%s", (_what, how) => run(how), 60000);
