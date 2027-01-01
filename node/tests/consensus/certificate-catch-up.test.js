/**
 * @file tests/consensus/certificate-catch-up.test.js
 * @description A node restarted while the network keeps committing rejoins with
 * certificates when its history is a prefix of the peers'.
 *
 * Its state root then differs from the peers' live root although nothing is
 * wrong. The joining node asks a peer for the state root it had at the joining
 * node's own round: the same root means "only behind" (pull certificates), any
 * other answer keeps the snapshot install.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { CONSENSUS } = require(path.join(SHARED, "protocol-constants"));
const { nowMs, toIso } = require(path.join(SHARED, "time"));
const { createStreamPair } = require("../helpers/stream-pair");

// The rule is off by default in tests; these tests switch it per case.
let mockActivation = 11;
jest.mock("../../src/consensus/deterministic-commit", () => ({
  ...jest.requireActual("../../src/consensus/deterministic-commit"),
  activeAtRound: (r) => mockActivation !== null && Number(r) >= mockActivation,
}));

const { createAntiEntropy } = require(path.join(SRC, "consensus", "anti-entropy"));
const { onPeerAuthorized } = require(path.join(SRC, "consensus", "peer-sync"));
const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { initCrypto, shake256 } = require(path.join(SHARED, "crypto"));
const { loadTypes, encode, decode } = require(path.join(SRC, "network", "proto"));

const TOLERANCE = CONSENSUS.SYNC_FROM_PEER_TOLERANCE_ROUNDS;
const OURS = "aa".repeat(32);
const THEIRS = "bb".repeat(32);      // the peer's live root: it committed more since
const OTHER = "cc".repeat(32);

beforeAll(async () => { await initCrypto(); await loadTypes(); });
beforeEach(() => { mockActivation = 11; });

function fakeNarwhal(joinState = "syncing") {
  const calls = { enter: 0, exit: [] };
  let state = joinState;
  return {
    enterSyncMode: () => { calls.enter++; state = "syncing"; },
    exitSyncMode: (round) => { calls.exit.push(round); state = "ready"; },
    joinState: () => state,
    _calls: calls,
  };
}

/** A node in sync mode at round 100 and a ready peer `ahead` rounds further on. */
function joiner({ ahead = 200, base = 80, atRound = 100, atRoot = OURS, peerJoin = "ready", stateRoot = OURS, pull, oldestPullAt, installing = false } = {}) {
  const narwhal = fakeNarwhal();
  const pulls = [];
  const snapshots = [];
  const self = { round: 100, committed_round: 100, state_merkle_root: stateRoot, ordering_base_round: base };
  const syncHandler = {
    syncFromPeer: async (peerId, opts) => { pulls.push(opts); return pull ? pull(self) : { imported: 9, fromRound: opts.fromRound, toRound: 300, peerLatestRound: 300 }; },
    ...(oldestPullAt ? { oldestPullAt } : {}),
  };
  const snapshotHandler = {
    isInstalling: () => installing,
    requestSnapshotFromPeer: async () => { snapshots.push(1); return { round: 290, peer_committed_round: 300, rows_installed: 1 }; },
  };
  const ae = createAntiEntropy({
    network: { authorizedPeers: () => ({ "peer-1": "tip://node/peer" }), openStream: async () => { throw new Error("not used"); } },
    syncHandler, snapshotHandler, narwhal,
    getSelfNodeId: () => "tip://node/self",
    getConsensusState: () => ({ ...self }),
    log: { info() { }, debug() { }, warn() { }, error() { }, notice() { } },
  });
  const peer = {
    node_id: "tip://node/peer", round: 100 + ahead + 2, committed_round: 100 + ahead, join_state: peerJoin,
    state_merkle_root: THEIRS, at_round: atRound, at_state_root: atRoot,
  };
  const step = () => ae.checkAndReconcile("peer-1", { ...peer }, { ...self });
  return { narwhal, pulls, snapshots, self, peer, step, ae };
}

describe("a syncing node behind a ready peer", () => {
  test("the peer had our state at our round: the certificates are pulled, no snapshot", async () => {
    const n = joiner();
    await n.step();
    expect(n.pulls).toEqual([{ fromRound: 99 }]);  // with the two rounds that may be incomplete here
    expect(n.snapshots).toHaveLength(0);
    expect(n.narwhal._calls.exit).toEqual([]);     // still too far behind to take part
  });

  test("an anchor that waits for an older certificate: the pull starts below that one", async () => {
    const n = joiner();
    n.self.parked_gap_round = 91;
    await n.step();
    n.self.parked_gap_round = 104;                 // not further back than our own round
    await n.step();
    expect(n.pulls).toEqual([{ fromRound: 90 }, { fromRound: 99 }]);
  });

  test("close enough with our state in the peer's history: ready, no snapshot", async () => {
    const n = joiner({ ahead: TOLERANCE });
    await n.step();
    expect(n.narwhal._calls.exit).toEqual([100]);
    expect(n.pulls).toHaveLength(0);
    expect(n.snapshots).toHaveLength(0);
  });

  test("one round further than the tolerance is not ready yet", async () => {
    const n = joiner({ ahead: TOLERANCE + 1 });
    await n.step();
    expect(n.narwhal._calls.exit).toEqual([]);
    expect(n.pulls).toHaveLength(1);
  });

  test.each([
    ["the peer had another state at our round", { atRoot: OTHER }],
    ["the peer had no commit yet at our round", { atRoot: "" }],
    ["a peer that does not know the question", { atRound: 0, atRoot: "" }],
    ["an answer about another round", { atRound: 98 }],
    ["our state is no longer the one we asked about", { stateRoot: OTHER }],
    ["a snapshot install is already running", { installing: true }],
  ])("%s: never ready on certificates", async (_name, opts) => {
    for (const ahead of [TOLERANCE, 200]) {
      const n = joiner({ ...opts, ahead });
      await n.step();
      expect(n.narwhal._calls.exit.filter((r) => r === 100 && n.snapshots.length === 0 && !opts.installing)).toEqual([]);
      expect(n.pulls.filter((p) => p.fromRound === 99)).toHaveLength(0);
      if (!opts.installing) expect(n.snapshots).toHaveLength(1);
    }
  });

  test("a node that resumed before the activation round keeps the snapshot, also when it is past it by now", async () => {
    mockActivation = 81;                           // it resumed at round 80, the last one before it
    const n = joiner();
    await n.step();
    expect(n.snapshots).toHaveLength(1);
    const m = joiner({ base: 82 });
    await m.step();
    expect(m.snapshots).toHaveLength(0);
    mockActivation = null;                         // no activation set
    const o = joiner({ ahead: TOLERANCE });
    await o.step();
    expect(o.snapshots).toHaveLength(1);
  });

  test("a peer that is itself still syncing is no witness", async () => {
    for (const peerJoin of ["syncing", "catching_up"]) {
      const n = joiner({ ahead: TOLERANCE, peerJoin });
      await n.step();
      expect(n.narwhal._calls.exit).toEqual([]);
      expect(n.pulls).toHaveLength(0);
    }
  });

  test("a pull that is already running is waited for, but not for ever", async () => {
    const running = joiner({ oldestPullAt: () => nowMs() - 1000 });
    await running.step();
    expect(running.pulls).toHaveLength(0);
    expect(running.snapshots).toHaveLength(0);
    const stuck = joiner({ oldestPullAt: () => nowMs() - CONSENSUS.SELF_SYNC_DIVERGENCE_GRACE_MS - 1000 });
    await stuck.step();
    expect(stuck.snapshots).toHaveLength(1);
  });

  test("three pulls that bring no commit end in the snapshot; a commit starts the count again", async () => {
    const n = joiner();
    for (let i = 0; i < 3; i++) await n.step();
    expect(n.pulls).toHaveLength(3);
    expect(n.snapshots).toHaveLength(0);
    n.self.committed_round = 102; n.peer.at_round = 102;       // one commit further
    await n.step();
    expect(n.pulls).toHaveLength(4);
    expect(n.snapshots).toHaveLength(0);
    for (let i = 0; i < 3; i++) await n.step();
    expect(n.snapshots).toHaveLength(1);
  });

  test("a peer that no longer has the certificates sends the node to a snapshot, as before", async () => {
    const n = joiner({ pull: () => ({ imported: 0, snapshotRequired: true, earliestAvailableRound: 250 }) });
    await n.step();
    expect(n.snapshots).toHaveLength(1);
  });
});

describe("the question and its answer (/tip/sync-status)", () => {
  function pair({ rootAt = () => OURS, committed = 300, authorized = true } = {}) {
    const { client, server } = createStreamPair();
    const log = { info() { }, debug() { }, warn() { }, error() { }, notice() { } };
    const responder = createAntiEntropy({
      network: {}, getSelfNodeId: () => "tip://node/peer", log,
      getConsensusState: () => ({ round: 302, committed_round: committed, state_merkle_root: THEIRS }),
      getStateRootAt: rootAt, isAuthorizedPeer: () => authorized,
    });
    const asker = createAntiEntropy({
      network: { authorizedPeers: () => ({ "peer-1": "tip://node/peer" }), openStream: async () => client },
      getSelfNodeId: () => "tip://node/self", getConsensusState: () => ({}), log,
    });
    const answer = responder._handleIncomingSyncStatus({ stream: server, connection: { remotePeer: { toString: () => "peer-0" } } });
    return { asker, answer };
  }

  test("the peer's state root at the round asked about comes back", async () => {
    const asked = [];
    const { asker, answer } = pair({ rootAt: (r) => { asked.push(r); return OURS; } });
    const [status] = await Promise.all([asker.queryPeer("peer-1", { atRound: 100 }), answer]);
    expect(asked).toEqual([100]);
    expect(status).toMatchObject({ at_round: 100, at_state_root: OURS, state_merkle_root: THEIRS, committed_round: 300 });
  });

  test("a round the peer has not committed yet is not answered", async () => {
    const { asker, answer } = pair({ committed: 99 });
    const [status] = await Promise.all([asker.queryPeer("peer-1", { atRound: 100 }), answer]);
    expect(status).toMatchObject({ at_round: 0, at_state_root: null, committed_round: 99 });
  });

  test("the plain probe is the same empty message as before, and gets no answer about a round", async () => {
    expect(encode("SyncStatusRequest", {})).toHaveLength(0);
    const { asker, answer } = pair();
    const [status] = await Promise.all([asker.queryPeer("peer-1"), answer]);
    expect(status).toMatchObject({ at_round: 0, at_state_root: null, committed_round: 300 });
  });

  test("a request that cannot be read is answered as the plain probe", async () => {
    const { client, server } = createStreamPair();
    const responder = createAntiEntropy({
      network: {}, getSelfNodeId: () => "tip://node/peer", getConsensusState: () => ({ committed_round: 300 }),
      getStateRootAt: () => OURS, log: { info() { }, debug() { }, warn() { }, error() { }, notice() { } },
    });
    const done = responder._handleIncomingSyncStatus({ stream: server, connection: {} });
    await client.sink([Buffer.from([0xff, 0xff, 0xff])]);
    const chunks = [];
    for await (const chunk of client.source) chunks.push(chunk.subarray ? chunk.subarray() : chunk);
    await done;
    const msg = decode("SyncStatusResponse", Buffer.concat(chunks));
    expect(Number(msg.committedRound)).toBe(300);
    expect(Number(msg.atRound)).toBe(0);
  });

  test("only a syncing node asks", async () => {
    for (const [joinState, expected] of [["ready", 0], ["catching_up", 0], ["syncing", 100]]) {
      const sent = [];
      const ae = createAntiEntropy({
        network: {
          authorizedPeers: () => ({ "peer-1": "tip://node/peer" }),
          openStream: async () => ({ sink: async ([buf]) => { sent.push(Number(decode("SyncStatusRequest", buf).atRound)); }, source: (async function* () { })(), close() { } }),
        },
        syncHandler: { syncFromPeer: async () => ({}) }, narwhal: fakeNarwhal(joinState),
        getSelfNodeId: () => "tip://node/self",
        getConsensusState: () => ({ committed_round: 100, state_merkle_root: OURS }),
        log: { info() { }, debug() { }, warn() { }, error() { }, notice() { } },
      });
      ae._setRunning(true);
      await ae._runOnce();
      ae._setRunning(false);
      expect(sent).toEqual([expected]);
    }
  });
});

describe("the bootstrap sync after a peer is authorized", () => {
  /** Runs onPeerAuthorized for a node at round 100 whose pull brings it to `reached`. */
  async function bootstrap({ reached = 296, peerAt = 300, heldRoot = OURS, answersAt = true, liveRoot = OURS, headRoot = OURS, peerJoin = "ready", base = 100, joinState = "ready" } = {}) {
    const narwhal = fakeNarwhal(joinState);
    let committed = 100;
    const asked = [], pulls = [];
    await onPeerAuthorized("peer-1", "tip://node/peer", {
      nodeId: "tip://node/self", narwhal, snapshotHandler: null,
      commitHandler: { commitOrderedTxs: () => ({ committed: 0 }) },
      syncHandler: { syncFromPeer: async (_p, { fromRound }) => { pulls.push(fromRound); return { imported: 9, fromRound, toRound: reached + 2, peerLatestRound: reached + 2 }; } },
      bullshark: { lastCommittedRound: () => committed, orderingBaseRound: () => base, driveCommit: () => { committed = reached; }, markOrderedUpTo() { } },
      dag: { getLatestRound: () => 102, getLatestCommit: () => ({ round: 90, state_merkle_root: headRoot }), stateRoot: () => liveRoot },
      queryPeerStatus: async (_p, { atRound = 0 } = {}) => {
        asked.push(atRound);
        return {
          committed_round: peerAt, state_merkle_root: THEIRS, join_state: peerJoin,
          at_round: answersAt ? atRound : 0, at_state_root: answersAt && atRound ? heldRoot : "",
        };
      },
    });
    return { narwhal, asked, pulls };
  }

  test("after the pull our state is in the peer's history and close to its head: ready", async () => {
    const { narwhal, asked } = await bootstrap();
    expect(asked).toEqual([0, 296]);               // the plain probe first, then our round after the pull
    expect(narwhal.joinState()).toBe("ready");
    expect(narwhal._calls.exit).toEqual([298]);
  });

  test("still far behind after a slow pull: stays syncing for the rest", async () => {
    const { narwhal } = await bootstrap({ peerAt: 296 + TOLERANCE + 1 });
    expect(narwhal.joinState()).toBe("syncing");
  });

  test.each([
    ["the peer had another state at our round", { heldRoot: OTHER }],
    ["the peer does not know the question", { answersAt: false }],
    ["our live state is not the one the peer had", { liveRoot: OTHER }],
    ["the peer is itself still syncing", { peerJoin: "syncing" }],
    ["neither side has a state root", { liveRoot: "", heldRoot: "" }],
    ["we resumed before the activation round", { base: 10 }],
  ])("%s: stays syncing", async (_name, opts) => {
    const { narwhal } = await bootstrap(opts);
    expect(narwhal.joinState()).toBe("syncing");
    expect(narwhal._calls.exit).toEqual([]);
  });

  test("with no activation round nothing changes", async () => {
    mockActivation = null;
    const { narwhal } = await bootstrap();
    expect(narwhal.joinState()).toBe("syncing");
  });

  // The node holds certificates up to round 102.
  test.each([
    ["the last two stored rounds are asked for again", {}, 101],
    ["a node that resumed before the activation round asks for what it does not hold", { base: 10 }, 103],
    ["a node still catching up after a snapshot asks for what it does not hold", { joinState: "catching_up" }, 103],
  ])("%s", async (_name, opts, from) => {
    expect((await bootstrap(opts)).pulls).toEqual([from]);
  });
});

describe("the certificate pulls of the sync handler", () => {
  test("it knows since when the oldest one runs, and forgets it when it ends or fails", async () => {
    const dag = initDAG({ dbPath: ":memory:" });
    const open = [];
    const sync = createSyncHandler({ dag, network: { node: {}, openStream: () => new Promise((_res, rej) => open.push(rej)) } });
    expect(sync.oldestPullAt()).toBe(0);
    const before = nowMs();
    const first = sync.syncFromPeer("peer-1", { fromRound: 1 }).catch((e) => e);
    const since = sync.oldestPullAt();
    expect(since).toBeGreaterThanOrEqual(before);
    const second = sync.syncFromPeer("peer-2", { fromRound: 1 }).catch((e) => e);
    expect(sync.oldestPullAt()).toBe(since);
    open[0](new Error("closed")); await first;
    expect(sync.oldestPullAt()).toBeGreaterThanOrEqual(since);
    open[1](new Error("closed")); await second;
    expect(sync.oldestPullAt()).toBe(0);
  });
});

describe("end to end: real certificates, commits and state roots", () => {
  const ENV = "TIP_DETERMINISTIC_COMMIT_ACTIVATION_ROUND";
  const NODES = ["a", "b", "c", "d"].map((x) => `tip://node/${x}`);
  const T = CONSENSUS.BFT_TIME_GENESIS_MS + 10_000_000;
  const STOPPED = 40;
  const quiet = { info() { }, debug() { }, warn() { }, error() { }, notice() { } };
  beforeEach(() => { mockActivation = 5; process.env[ENV] = "5"; });
  afterEach(() => { delete process.env[ENV]; });

  /** Every node makes one certificate a round, each with one record, on top of all of the round before. */
  function certificates(rounds) {
    const byRound = [[]];
    for (let r = 1; r <= rounds; r++) {
      byRound.push(NODES.map((author) => {
        const parents = byRound[r - 1].map((c) => c.hash);
        const batchHash = shake256(`batch:${r}:${author}`);
        return {
          hash: shake256(`cert:${r}:${author}`), round: r, author_node_id: author, parent_hashes: parents, timestamp: T + r * 1000,
          batch: { hash: batchHash, round: r, author_node_id: author, parent_hashes: parents, signature: "00", txs: [{ tx_id: shake256(`tx:${r}:${author}`), tx_type: "TEST", timestamp: T + r, prev: [], data: {}, signature: "00" }] },
          acknowledgments: [], signature: "00",
        };
      }));
    }
    return byRound;
  }

  /** One node: a store and the commit code on it. A committed record changes the state. */
  function node(dag = initDAG({ dbPath: ":memory:" })) {
    const bullshark = createBullshark({
      dag, getNodeIds: () => NODES,
      onOrderedTxs: (txs, round) => {
        for (const t of txs) dag.setScore(t.tx_id, 500, 0, toIso(T + round * 1000));
        return { committed: txs.length, dropped: 0 };
      },
    });
    const live = (certs, r) => { for (const c of certs) dag.saveCertificate(c); if (r % 2 === 0) bullshark.onRoundComplete(certs, r); };
    const state = () => ({ round: dag.getLatestRound(), committed_round: bullshark.lastCommittedRound(), state_merkle_root: dag.stateRoot() });
    return { dag, bullshark, live, state };
  }

  /** The peer went on to `peerRounds`; ours stopped at round 40 before the last certificate of it arrived, and is started again. */
  function stoppedAndRestarted(peerRounds) {
    const certs = certificates(peerRounds + 10);
    const peer = node();
    for (let r = 1; r <= peerRounds; r++) peer.live(certs[r], r);
    const before = node();
    for (let r = 1; r <= STOPPED; r++) before.live(r === STOPPED ? certs[r].slice(0, 3) : certs[r], r);
    const ours = node(before.dag);
    const narwhal = fakeNarwhal("ready");
    const snapshots = [];
    const pulls = [];
    const run = {};
    const serving = createSyncHandler({ dag: peer.dag, network: { handle: () => { } } });
    const syncHandler = createSyncHandler({
      dag: ours.dag,
      onCertsImported: (r) => { ours.bullshark.recheckParkedAnchor(); ours.bullshark.driveCommit(r); if (run.afterPull) run.afterPull(); },   // as index.js wires it
      network: { node: {}, openStream: async () => { const p = createStreamPair(); serving.handleIncomingSync(p.server, "ours"); return p.client; } },
    });
    const answering = createAntiEntropy({
      network: {}, getSelfNodeId: () => "tip://node/peer", getConsensusState: peer.state, log: quiet,
      getStateRootAt: (r) => peer.dag.getCommitAtOrBefore(r)?.state_merkle_root || "",
    });
    const ae = createAntiEntropy({
      network: {
        authorizedPeers: () => ({ "peer-1": "tip://node/peer" }),
        openStream: async () => { const p = createStreamPair(); answering._handleIncomingSyncStatus({ stream: p.server, connection: {} }); return p.client; },
      },
      syncHandler: { ...syncHandler, syncFromPeer: (p, o) => { pulls.push(o.fromRound); return syncHandler.syncFromPeer(p, o); } },
      snapshotHandler: { requestSnapshotFromPeer: async () => { snapshots.push(1); throw new Error("no snapshot in this test"); } },
      narwhal, getSelfNodeId: () => "tip://node/self", log: quiet,
      getConsensusState: () => ({
        ...ours.state(), ordering_base_round: ours.bullshark.orderingBaseRound?.(), parked_gap_round: ours.bullshark.parkedAnchorGap()?.round || 0,
      }),
    });
    const authorized = () => onPeerAuthorized("peer-1", "tip://node/peer", {
      syncHandler: { ...syncHandler, syncFromPeer: (p, o) => { pulls.push(o.fromRound); return syncHandler.syncFromPeer(p, o); } },
      snapshotHandler: null, commitHandler: null, dag: ours.dag, narwhal, bullshark: ours.bullshark, nodeId: "tip://node/self",
      queryPeerStatus: ae.queryPeer,
    });
    const tick = async () => { ae._setRunning(true); await ae._runOnce(); ae._setRunning(false); };
    const goesOn = (from, to) => { for (let r = from; r <= to; r++) peer.live(certs[r], r); };
    return Object.assign(run, { peer, ours, narwhal, snapshots, pulls, authorized, tick, goesOn });
  }

  test("a node restarted while the peers went on rejoins with certificates, on the same state, without a snapshot", async () => {
    const n = stoppedAndRestarted(120);
    expect(n.ours.state().state_merkle_root).not.toBe(n.peer.state().state_merkle_root);
    await n.authorized();
    expect(n.narwhal.joinState()).toBe("ready");
    expect(n.snapshots).toHaveLength(0);
    expect(n.ours.state()).toEqual(n.peer.state());
    expect(n.pulls).toEqual([STOPPED - 1]);          // one pull, with the round that was still incomplete
  });

  test("the rounds a node ordered itself begin where it resumed, or at its last snapshot", async () => {
    const n = stoppedAndRestarted(120);
    await n.authorized();
    expect(n.ours.bullshark.lastCommittedRound()).toBeGreaterThan(STOPPED);
    expect(n.ours.bullshark.orderingBaseRound()).toBe(STOPPED);
    n.ours.bullshark.alignToSnapshot(90, 45);
    expect(n.ours.bullshark.orderingBaseRound()).toBe(90);
  });

  test("the peer committed more while the certificates were on their way: ready all the same", async () => {
    const n = stoppedAndRestarted(120);
    n.afterPull = () => n.goesOn(121, 130);
    await n.authorized();
    expect(n.peer.state().committed_round).toBeGreaterThan(n.ours.state().committed_round);
    expect(n.peer.state().state_merkle_root).not.toBe(n.ours.state().state_merkle_root);
    expect(n.narwhal.joinState()).toBe("ready");
    expect(n.snapshots).toHaveLength(0);
    expect(n.peer.dag.getCommitAtOrBefore(n.ours.state().committed_round).state_merkle_root).toBe(n.ours.state().state_merkle_root);
  });

  test("the periodic check does the same when the first pull did not come through", async () => {
    const n = stoppedAndRestarted(120);
    n.narwhal.enterSyncMode();
    await n.tick();                                   // pulls, incomplete round included
    expect(n.narwhal.joinState()).toBe("syncing");
    await n.tick();                                   // same state as the peer: ready
    expect(n.narwhal.joinState()).toBe("ready");
    expect(n.pulls).toEqual([STOPPED - 1]);
    expect(n.snapshots).toHaveLength(0);
    expect(n.ours.state()).toEqual(n.peer.state());
  });

  test("a node whose state really differs is never ready on certificates and asks for the snapshot", async () => {
    const n = stoppedAndRestarted(120);
    n.ours.dag.setScore("ff".repeat(32), 1, 0, toIso(T));   // one row the network does not have
    await n.authorized();
    expect(n.narwhal.joinState()).toBe("syncing");
    n.goesOn(121, 130);
    await n.tick();
    expect(n.snapshots.length).toBeGreaterThan(0);
    expect(n.pulls).toHaveLength(1);                  // no further certificates
  });
});
