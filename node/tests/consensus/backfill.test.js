/**
 * @file tests/consensus/backfill.test.js
 * @description Restart back-fill: a node that missed certificates while it was
 * down pulls them from a peer and resumes parked certificates and a parked
 * anchor, instead of skipping that anchor for good.
 *
 * © 2026 The AI Lab Intelligence Unobscured, Inc.
 * License: TIPCL-1.0
 */

"use strict";

const { nowMs } = require("../../../shared/time");
const path = require("path");
const SRC = path.resolve(__dirname, "../../src");
const SHARED = path.resolve(__dirname, "../../../shared");
const { initCrypto, generateMLDSAKeypair } = require(path.join(SHARED, "crypto"));
const { createBackfill } = require(path.join(SRC, "consensus", "backfill"));
const { initDAG } = require(path.join(SRC, "dag"));
const { createMempool } = require(path.join(SRC, "consensus", "mempool"));
const { createNarwhal } = require(path.join(SRC, "consensus", "narwhal"));
const { createBullshark } = require(path.join(SRC, "consensus", "bullshark"));
const { createBatch, createBatchAck, createCertificate } = require(path.join(SRC, "consensus", "certificate"));
const { serializeCertificate } = require(path.join(SRC, "consensus", "certificate-codec"));
const { loadTypes, encode } = require(path.join(SRC, "network", "proto"));
const { getActiveCommittee } = require(path.join(SRC, "consensus", "participants"));

beforeAll(async () => { await initCrypto(); await loadTypes(); });

const log = { info: () => { }, warn: () => { }, debug: () => { } };

describe("back-fill loop", () => {
  function fakes({ pending = null, anchor = null, ready = true, peers = ["peerA", "peerB"], fail = false } = {}) {
    const calls = [];
    let rechecks = 0;
    const narwhal = {
      oldestPendingCert: () => pending,
      recheckPendingCerts: () => { rechecks++; return 0; },
      joinState: () => (ready ? "ready" : "syncing"),
    };
    const bullshark = { parkedAnchorGap: () => anchor, recheckParkedAnchor: () => false };
    const bf = createBackfill({
      narwhal, bullshark, log, peers: () => peers, afterMs: 3000,
      syncFromPeer: async (peer, opts) => { calls.push({ peer, ...opts }); if (fail) throw new Error("down"); return { imported: 7 }; },
    });
    return { bf, calls, rechecks: () => rechecks };
  }

  test("nothing parked: no pull", async () => {
    const f = fakes();
    expect(await f.bf.tick()).toBeNull();
    expect(f.calls).toEqual([]);
  });

  test("a peer that never finishes its answer does not keep the others from being asked", async () => {
    jest.useFakeTimers();
    try {
      const calls = [], open = {};
      const bf = createBackfill({
        narwhal: { oldestPendingCert: () => ({ round: 100, ageMs: 5000 }), recheckPendingCerts: () => 0, joinState: () => "ready" },
        bullshark: { parkedAnchorGap: () => null, recheckParkedAnchor: () => false },
        log, peers: () => ["slow", "good"],
        syncFromPeer: (peer) => { calls.push(peer); return peer === "slow" ? new Promise((done) => { open.slow = done; }) : Promise.resolve({ imported: 7 }); },
      });
      bf.start();
      await jest.advanceTimersByTimeAsync(5000);
      expect(calls).toEqual(["slow"]);
      await jest.advanceTimersByTimeAsync(29000);
      expect(calls).toEqual(["slow"]);                       // a pull in progress is given its time
      await jest.advanceTimersByTimeAsync(11000);
      expect(calls).toEqual(["slow", "good", "good"]);       // then the others, and never a second pull at the slow one
      expect(bf.stats().backfill_imported).toBe(14);
      open.slow({ imported: 1 });
      await jest.advanceTimersByTimeAsync(10000);
      expect(calls.slice(3)).toContain("slow");              // finished: it can be asked again
      bf.stop();
    } finally { jest.useRealTimers(); }
  });

  test("a gap younger than the wait is left to gossip", async () => {
    const f = fakes({ pending: { round: 100, ageMs: 1000 } });
    expect(await f.bf.tick()).toBeNull();
    expect(f.calls).toEqual([]);
  });

  test("an old gap pulls from just below it, rotating peers, then re-checks", async () => {
    const f = fakes({ pending: { round: 100, ageMs: 5000 }, anchor: { round: 97, ageMs: 4000 } });
    const r = await f.bf.tick();
    expect(r).toEqual({ pulled: 7, fromRound: 96, peer: "peerA" });
    await f.bf.tick();
    expect(f.calls.map(c => c.peer)).toEqual(["peerA", "peerB"]);
    expect(f.rechecks()).toBeGreaterThanOrEqual(4);   // before and after each pull
    expect(f.bf.stats()).toMatchObject({ backfill_runs: 2, backfill_imported: 14, backfill_failures: 0 });
  });

  test("a joining node does not back-fill", async () => {
    const f = fakes({ pending: { round: 100, ageMs: 9000 }, ready: false });
    expect(await f.bf.tick()).toBeNull();
    expect(f.calls).toEqual([]);
  });

  test("a failed pull is counted and retried next time", async () => {
    const f = fakes({ pending: { round: 100, ageMs: 9000 }, fail: true });
    expect(await f.bf.tick()).toBeNull();
    expect(f.bf.stats().backfill_failures).toBe(1);
    await f.bf.tick();
    expect(f.calls.length).toBe(2);
  });
});

describe("end to end: back-fill through the real catch-up sync", () => {
  const { createSyncHandler } = require(path.join(SRC, "sync", "sync-handler"));
  const { createStreamPair } = require("../helpers/stream-pair");
  const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c";

  test("a node missing certificates from its downtime pulls them and its parked certificate resumes", async () => {
    const kp = { [A]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair() };
    const mk = () => {
      const dag = initDAG({ inMemory: true });
      for (const id of [A, B, C]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
      dag.saveCommitteeRotation({
        rotation_number: 1, effective_round: 1,
        committee: [A, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
        prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-backfill-e2e", committed_at: 1767225600000,
      });
      return dag;
    };
    const cert = (round, author, parents) => {
      const b = createBatch(round, author, [], kp[author].privateKey, parents);
      const acks = [author, author === A ? B : A].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey));
      return createCertificate(round, author, b, acks, parents, kp[author].privateKey);
    };
    const peerDag = mk();
    const myDag = mk();
    // Rounds 10..12 exist on the peer; this node was down for round 11.
    const r10 = [A, B].map(a => cert(10, a, []));
    const r11 = [A, B].map(a => cert(11, a, r10.map(c => c.hash)));
    const r12 = [A, B].map(a => cert(12, a, r11.map(c => c.hash)));
    [...r10, ...r11, ...r12].forEach(c => peerDag.saveCertificate(c));
    r10.forEach(c => myDag.saveCertificate(c));

    const narwhal = createNarwhal({
      dag: myDag, mempool: createMempool({ dag: myDag }),
      network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
      config: { nodeId: C, nodeRegisteredId: C, nodePrivateKey: kp[C].privateKey, nodePublicKey: kp[C].publicKey },
      getNodeKey: (id) => myDag.getNode(id)?.public_key || null,
      getNodeCount: () => 3,
      getCommittee: (r) => getActiveCommittee(myDag, r != null ? r : 1),
      onCommit: () => { }, onCertSaved: () => { },
    });
    narwhal.start();
    narwhal.exitSyncMode(999);
    // Round 12 arrives by gossip and is parked: its round-11 parents are missing.
    for (const c of r12) await narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(c)));
    expect(narwhal.pendingCertCount()).toBe(2);

    const server = createSyncHandler({ dag: peerDag, network: { handle: () => { } } });
    const client = createSyncHandler({
      dag: myDag,
      network: { handle: () => { }, openStream: async () => { const pair = createStreamPair(); server.handleIncomingSync(pair.server, "me"); return pair.client; } },
    });
    const bf = createBackfill({
      narwhal: { ...narwhal, oldestPendingCert: () => ({ ...narwhal.oldestPendingCert(), ageMs: 10000 }) },
      bullshark: null,
      syncFromPeer: (peer, opts) => client.syncFromPeer(peer, opts),
      peers: () => ["peer"], log, afterMs: 3000,
    });
    const r = await bf.tick();
    expect(r.fromRound).toBe(10);
    expect(r.pulled).toBeGreaterThanOrEqual(2);
    expect(narwhal.pendingCertCount()).toBe(0);
    for (const c of [...r11, ...r12]) expect(myDag.getCertificate(c.hash)).toBeTruthy();
    narwhal.stop();
  });
});

describe("parked certificates and a parked anchor resume after a back-fill", () => {
  const A = "tip://node/a", B = "tip://node/b", C = "tip://node/c";

  function setup() {
    const kp = { [A]: generateMLDSAKeypair(), [B]: generateMLDSAKeypair(), [C]: generateMLDSAKeypair() };
    const dag = initDAG({ inMemory: true });
    for (const id of [A, B, C]) dag.saveNode({ node_id: id, name: id, public_key: kp[id].publicKey, status: "active", registered_at: 1767225600000 });
    dag.saveCommitteeRotation({
      rotation_number: 1, effective_round: 1,
      committee: [A, B, C].map((id) => ({ node_id: id, public_key: kp[id].publicKey })),
      prev_rotation: 0, signer_node_ids: [], signatures: [], payload_hash: "test-backfill", committed_at: 1767225600000,
    });
    const cert = (round, author, parents) => {
      const b = createBatch(round, author, [], kp[author].privateKey, parents);
      const acks = [author, author === A ? B : A].map((id) => createBatchAck(b.hash, id, nowMs(), kp[id].privateKey));
      return createCertificate(round, author, b, acks, parents, kp[author].privateKey);
    };
    return { kp, dag, cert };
  }

  test("narwhal: a certificate parked for a parent stored later by sync is processed on re-check", async () => {
    const { kp, dag, cert } = setup();
    const narwhal = createNarwhal({
      dag, mempool: createMempool({ dag }),
      network: { TOPICS: { MEMPOOL: "m", CERTIFICATES: "c", CONSENSUS: "x" }, publish: () => { }, authorizedPeers: () => ({}) },
      config: { nodeId: C, nodeRegisteredId: C, nodePrivateKey: kp[C].privateKey, nodePublicKey: kp[C].publicKey },
      getNodeKey: (id) => dag.getNode(id)?.public_key || null,
      getNodeCount: () => 3,
      getCommittee: (r) => getActiveCommittee(dag, r != null ? r : 1),
      onCommit: () => { }, onCertSaved: () => { },
    });
    narwhal.start();
    narwhal.exitSyncMode(999);
    const parent = cert(50, A, []);
    const held = cert(50, C, []);                  // already stored: with it the child has a parent quorum
    dag.saveCertificate(held);
    const child = cert(51, B, [parent.hash, held.hash]);
    await narwhal.handleIncomingCertificate(encode("Certificate", serializeCertificate(child)));
    expect(narwhal.pendingCertCount()).toBe(1);
    expect(narwhal.oldestPendingCert().round).toBe(51);
    dag.saveCertificate(parent);                 // landed through sync, not gossip
    expect(narwhal.recheckPendingCerts()).toBe(1);
    expect(narwhal.pendingCertCount()).toBe(0);
    expect(dag.getCertificate(child.hash)).toBeTruthy();
    narwhal.stop();
  });

  test("bullshark: a parked anchor reports its gap and resumes once the missing parents are stored", () => {
    const { dag, cert } = setup();
    const ordered = [];
    const bullshark = createBullshark({
      dag,
      getNodeIds: (r) => getActiveCommittee(dag, r),
      onOrderedTxs: (txs, round) => { ordered.push(round); return { committed: 0, dropped: 0 }; },
    });
    // Wave with propose round 3 (leader by round-robin), its history reaches a
    // round-1 certificate the node does not hold.
    const r1 = [cert(1, A, []), cert(1, B, []), cert(1, C, [])];
    const r2 = [A, B, C].map(a => cert(2, a, r1.map(c => c.hash)));
    const r3 = [A, B, C].map(a => cert(3, a, r2.map(c => c.hash)));
    const r4 = [A, B, C].map(a => cert(4, a, r3.map(c => c.hash)));
    [r1[1], r1[2], ...r2, ...r3, ...r4].forEach(c => dag.saveCertificate(c));   // r1[0] missing
    bullshark.onRoundComplete(r4, 4);
    const gap = bullshark.parkedAnchorGap();
    expect(gap).not.toBeNull();
    expect(gap.round).toBe(1);
    expect(bullshark.recheckParkedAnchor()).toBe(false);   // still missing
    dag.saveCertificate(r1[0]);                             // back-filled
    expect(bullshark.recheckParkedAnchor()).toBe(true);
    expect(bullshark.parkedAnchorGap()).toBeNull();
    expect(bullshark.stats().metrics.anchors_committed).toBeGreaterThan(0);
  });
});
